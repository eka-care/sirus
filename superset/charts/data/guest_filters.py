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
from flask_babel import gettext as _
from sqlglot import exp

from superset import security_manager
from superset.exceptions import QueryObjectValidationError
from superset.sql.parse import SQLGLOT_DIALECTS
from superset.utils import json
from superset.utils.core import FilterOperator

if TYPE_CHECKING:
    from superset.common.query_context import QueryContext
    from superset.common.query_object import QueryObject
    from superset.connectors.sqla.models import BaseDatasource

logger = logging.getLogger(__name__)

# Every guest query must be restricted to a single value of this column.
REQUIRED_COLUMN = "bid"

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


def _requires_column(parsed: exp.Expression) -> bool:
    """
    Check that a clause has a top level `REQUIRED_COLUMN = <literal>` condition.

    Nested comparisons don't count: `(bid = 'a') = 0` doesn't restrict to `a`.
    """
    while isinstance(parsed, exp.Paren):
        parsed = parsed.this
    if isinstance(parsed, exp.And):
        return _requires_column(parsed.left) or _requires_column(parsed.right)
    return (
        isinstance(parsed, exp.EQ)
        and isinstance(parsed.left, exp.Column)
        and parsed.left.name == REQUIRED_COLUMN
        and isinstance(parsed.right, exp.Literal)
        and bool(parsed.right.name)
    )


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


def _has_required_filter(query: QueryObject, datasource: BaseDatasource) -> bool:
    """
    Check that a query has a `REQUIRED_COLUMN == <value>` filter.
    """
    # filters on unknown columns are silently ignored by the query builder
    return REQUIRED_COLUMN in datasource.column_names and any(
        filter_.get("col") == REQUIRED_COLUMN
        and filter_.get("op") == FilterOperator.EQUALS
        and filter_.get("val")
        for filter_ in query.filter
    )


def validate_guest_filters(
    query_context: QueryContext,
    is_saved_payload: bool = False,
) -> None:
    """
    Reject unsafe filters from guest users, and require a filter on `REQUIRED_COLUMN`.

    Regular users are not affected.

    :param query_context: The query context about to be executed
    :param is_saved_payload: True if the payload was loaded from the saved chart, in
        which case only the guest token is untrusted
    :raises QueryObjectValidationError: If any filter is not allowed
    """
    guest_user = security_manager.get_current_guest_user_if_guest()
    if guest_user is None:
        return

    datasource = query_context.datasource
    engine = datasource.database.db_engine_spec.engine

    # Rules for other datasets are also checked, since annotation layers can query them.
    has_required_rule = False
    for rule in guest_user.rls:
        parsed = parse_guest_clause(rule.get("clause"), engine, "guest token")
        dataset = rule.get("dataset")
        if not dataset or str(dataset) == str(datasource.id):
            has_required_rule = has_required_rule or _requires_column(parsed)

    if not is_saved_payload:
        _validate_payload_sql(query_context, engine)

    for query in query_context.queries:
        if not has_required_rule and not _has_required_filter(query, datasource):
            raise _reject("query", query.filter, f"missing {REQUIRED_COLUMN} filter")
