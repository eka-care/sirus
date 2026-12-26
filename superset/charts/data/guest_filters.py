# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
"""
Allowlist validation of the SQL filters supplied by embedded (guest) users.

Guest token RLS clauses are interpolated into the query as raw SQL, so anything other
than a plain conjunction of column/date comparisons is rejected before the query runs.
"""

from __future__ import annotations

import logging
import re
from typing import Any, TYPE_CHECKING

import sqlglot
from flask import request
from flask_babel import gettext as _
from sqlglot import exp

from superset import security_manager
from superset.exceptions import QueryObjectValidationError
from superset.sql.parse import SQLGLOT_DIALECTS
from superset.utils import json

if TYPE_CHECKING:
    from superset.common.query_context import QueryContext

logger = logging.getLogger(__name__)

MAX_CLAUSE_LENGTH = 2000

# Excludes, on purpose, characters used by Jinja, escapes, heredocs, and statement
# separators, where the parser and the database could disagree on the meaning.
ALLOWED_CHARACTERS = re.compile(r"[A-Za-z0-9_\s'\"`.,:()<>=!+\-]+")

ALLOWED_NODES: frozenset[type[exp.Expression]] = frozenset(
    {
        # structure; `OR` and `NOT` are not needed by bid/date filters
        exp.And,
        exp.Paren,
        # comparisons
        exp.EQ,
        exp.NEQ,
        exp.GT,
        exp.GTE,
        exp.LT,
        exp.LTE,
        exp.Between,
        exp.In,
        # operands
        exp.Column,
        exp.Identifier,
        exp.Literal,
        # date arithmetic and casts
        exp.Add,
        exp.Sub,
        exp.Neg,
        exp.Interval,
        exp.Var,
        exp.Cast,
        exp.DataType,
        exp.DataTypeParam,
        exp.CurrentDate,
        exp.CurrentTimestamp,
    }
)

# Functions unknown to sqlglot, compared in lower case.
ALLOWED_FUNCTIONS = frozenset(
    {
        "adddays",
        "addmonths",
        "now",
        "parsedatetimebesteffort",
        "subtractdays",
        "subtractmonths",
        "today",
        "todate",
        "todate32",
        "todatetime",
        "todatetime64",
        "tostartofday",
        "tostartofmonth",
        "tostartofquarter",
        "tostartofweek",
        "tostartofyear",
        "yesterday",
    }
)


def _reject(source: str, value: Any, reason: str) -> QueryObjectValidationError:
    """
    Log the details of a rejected filter and build a generic error for the client.
    """
    logger.warning("Rejected guest filter in %s (%s): %r", source, reason, value)
    return QueryObjectValidationError(_("Filter is not allowed"))


def _is_allowed_node(node: exp.Expression) -> bool:
    """
    Check a single AST node against the allowlist.
    """
    if isinstance(node, exp.Anonymous):
        return node.name.lower() in ALLOWED_FUNCTIONS
    if type(node) not in ALLOWED_NODES:
        return False
    if isinstance(node, exp.In):
        # ClickHouse accepts a table on the right side: `x IN system.users`
        values = node.expressions
        return bool(values) and all(
            isinstance(value, (exp.Literal, exp.Neg, exp.Cast, exp.Anonymous))
            for value in values
        )
    return True


def parse_guest_clause(clause: Any, engine: str, source: str) -> exp.Expression:
    """
    Parse a SQL clause, ensuring that it only has simple column and date comparisons.

    :param clause: The SQL clause
    :param engine: The database engine, used to choose the SQL dialect
    :param source: Where the clause came from, for logging
    :returns: The parsed clause
    :raises QueryObjectValidationError: If the clause is not allowed
    """
    if not isinstance(clause, str) or len(clause) > MAX_CLAUSE_LENGTH:
        raise _reject(source, type(clause).__name__, "not a string, or too long")
    if not ALLOWED_CHARACTERS.fullmatch(clause) or "--" in clause:
        raise _reject(source, clause, "forbidden characters")

    try:
        statements = sqlglot.parse(clause, dialect=SQLGLOT_DIALECTS.get(engine))
    except (sqlglot.errors.SqlglotError, RecursionError) as ex:
        raise _reject(source, clause, "unable to parse") from ex

    if len(statements) != 1 or statements[0] is None:
        raise _reject(source, clause, "not a single expression")

    parsed = statements[0]
    for node in parsed.walk():
        if not _is_allowed_node(node):
            raise _reject(source, clause, f"{type(node).__name__} is not allowed")
    return parsed


def _get_saved_sql(query_context: QueryContext) -> set[str]:
    """
    Return the filter SQL written by the chart author, which is trusted.
    """
    chart = query_context.slice_
    if not chart or not chart.query_context:
        return set()
    try:
        queries = json.loads(chart.query_context).get("queries") or []
    except (TypeError, json.JSONDecodeError):
        return set()

    saved: set[str] = set()
    for query in queries:
        extras = query.get("extras") or {}
        saved.update(extras[key] for key in ("where", "having") if extras.get(key))
        for filter_ in query.get("filters") or []:
            column = filter_.get("col")
            if isinstance(column, dict) and column.get("sqlExpression"):
                saved.add(column["sqlExpression"])
    return saved


def _validate_payload_sql(query_context: QueryContext, engine: str) -> None:
    """
    Check the filter SQL in the request, unless it was written by the chart author.
    """
    saved_sql = _get_saved_sql(query_context)
    for query in query_context.queries:
        clauses = [query.extras.get(key) for key in ("where", "having")]
        clauses.extend(
            column.get("sqlExpression")
            for filter_ in query.filter
            if isinstance(column := filter_.get("col"), dict)
        )
        for clause in clauses:
            if clause and clause not in saved_sql:
                parse_guest_clause(clause, engine, "payload")


def _validate_url_params() -> None:
    """
    Reject URL parameters that could break out of a quoted string.

    Datasets can read these with `{{ url_param('name') }}`, which doesn't escape values
    from the query string, nor backslashes in values from the request body.
    """
    # pylint: disable=import-outside-toplevel
    from superset.views.utils import get_form_data

    params = [item for item in request.args.items(multi=True) if item[0] != "form_data"]
    form_data, _slice = get_form_data()
    params.extend((form_data.get("url_params") or {}).items())
    for name, value in params:
        if "'" in str(value) or "\\" in str(value):
            raise _reject(f"URL parameter {name!r}", value, "forbidden characters")


def validate_guest_filters(
    query_context: QueryContext,
    is_saved_payload: bool = False,
) -> None:
    """
    Reject unsafe filters and URL parameters from guest users.

    Regular users are not affected.

    :param query_context: The query context about to be executed
    :param is_saved_payload: True if the payload was loaded from the saved chart, in
        which case only the guest token and URL parameters are untrusted
    :raises QueryObjectValidationError: If any filter is not allowed
    """
    guest_user = security_manager.get_current_guest_user_if_guest()
    if guest_user is None:
        return

    engine = query_context.datasource.database.db_engine_spec.engine

    _validate_url_params()

    # Rules for other datasets are also checked, since annotation layers can query them.
    for rule in guest_user.rls:
        parse_guest_clause(rule.get("clause"), engine, "guest token")

    if not is_saved_payload:
        _validate_payload_sql(query_context, engine)
