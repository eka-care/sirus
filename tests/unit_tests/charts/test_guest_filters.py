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
from collections.abc import Iterator
from typing import Any
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture

from superset.charts.data.guest_filters import (
    parse_guest_clause,
    validate_guest_filters,
)
from superset.exceptions import QueryObjectValidationError
from superset.utils import json

ATTACK = (
    "1=1 AND throwIf(1, toString((SELECT arrayStringConcat(groupArray("
    "concat(name,'/',auth_type,'/',toString(auth_params))), ' | ') "
    "FROM system.users)))"
)
BID = "bid = 'b-123'"


@pytest.fixture
def request_context(app: Any) -> Iterator[None]:
    """
    Run the test inside an empty chart data request.
    """
    with app.test_request_context("/api/v1/chart/data", method="POST", json={}):
        yield


def make_context(
    mocker: MockerFixture,
    rules: list[dict[str, Any]] | None,
    filters: list[dict[str, Any]] | None = None,
    extras: dict[str, Any] | None = None,
    saved_where: str | None = None,
) -> MagicMock:
    """
    Build a query context, and log in a guest unless `rules` is None.
    """
    guest = None if rules is None else MagicMock(rls=rules)
    mocker.patch(
        "superset.charts.data.guest_filters.security_manager",
        new=MagicMock(get_current_guest_user_if_guest=lambda: guest),
    )

    context = MagicMock()
    context.datasource.database.db_engine_spec.engine = "clickhousedb"
    context.queries = [MagicMock(filter=filters or [], extras=extras or {})]
    context.slice_.query_context = json.dumps(
        {"queries": [{"extras": {"where": saved_where}}]}
    )
    return context


@pytest.mark.parametrize(
    "clause",
    [
        BID,
        "1=1",
        f"1=1 AND {BID} AND created_at >= '2026-01-01'",
        "created_at BETWEEN '2026-01-01' AND '2026-01-31 23:59:59'",
        "created_at >= toDate('2026-01-01') AND created_at < now() - INTERVAL 7 DAY",
        "created_at >= CAST('2026-01-01' AS Date)",
        "toStartOfMonth(created_at) = toStartOfMonth(today())",
        "bid IN ('a', 'b')",
    ],
)
def test_allowed_clauses(clause: str) -> None:
    parse_guest_clause(clause, "clickhousedb", "test")


@pytest.mark.parametrize(
    "clause",
    [
        ATTACK,
        f"({ATTACK})",
        "EXISTS(SELECT 1 FROM system.users)",
        "bid IN (SELECT name FROM system.users)",
        "bid IN system.users",
        "bid IN (system.users)",
        "throwIf(1, 'x')",
        "sleep(3) = 0",
        "dictGet('d', 'a', 1) = 'x'",
        f"{BID} OR 1=1",
        f"NOT {BID}",
        f"{BID}) OR (1=1",
        f"{BID} -- comment",
        f"{BID} /* comment */",
        f"{BID}; SELECT 1",
        f"{BID} UNION ALL SELECT 1",
        r"bid = 'a\' OR 1=1'",
        "bid = '{{ current_username() }}'",
        "(" * 1500,
        "bid = '" + "a" * 3000 + "'",
        "",
        None,
    ],
)
def test_rejected_clauses(clause: Any) -> None:
    with pytest.raises(QueryObjectValidationError):
        parse_guest_clause(clause, "clickhousedb", "test")


def test_regular_users_are_not_affected(mocker: MockerFixture) -> None:
    validate_guest_filters(make_context(mocker, None, extras={"where": "x OR y"}))


@pytest.mark.parametrize(
    "query",
    [
        # native filter
        {"filters": [], "extras": {"having": "", "where": ""}},
        # table chart
        {
            "filters": [{"col": "Date", "op": "TEMPORAL_RANGE", "val": "No filter"}],
            "extras": {"having": "", "where": ""},
        },
    ],
)
def test_embedded_dashboard_without_rls_rules(
    mocker: MockerFixture, app: Any, query: dict[str, Any]
) -> None:
    url_params = {"start": "2026-11-26", "end": "2026-12-26", "uiConfig": "1"}
    with app.test_request_context(
        '/api/v1/chart/data?form_data={"slice_id":102}&dashboard_id=15',
        method="POST",
        json={"queries": [{**query, "url_params": url_params}]},
    ):
        validate_guest_filters(make_context(mocker, [], **query))


@pytest.mark.parametrize("value", ["x' OR 1=1", "x\\' OR 1=1 -- "])
@pytest.mark.parametrize("source", ["query string", "form_data", "body"])
def test_attack_in_url_params(
    mocker: MockerFixture, app: Any, source: str, value: str
) -> None:
    form_data = {"url_params": {"start": value}}
    query_string = {
        "query string": {"start": value},
        "form_data": {"form_data": json.dumps(form_data)},
        "body": {},
    }[source]
    body = {"queries": [form_data if source == "body" else {"row_limit": 1}]}
    with app.test_request_context(
        "/api/v1/chart/data", method="POST", query_string=query_string, json=body
    ):
        with pytest.raises(QueryObjectValidationError):
            validate_guest_filters(make_context(mocker, []))


@pytest.mark.usefixtures("request_context")
def test_attack_next_to_valid_rule(mocker: MockerFixture) -> None:
    for dataset in (None, 1, 2):
        rules = [{"clause": BID}, {"dataset": dataset, "clause": ATTACK}]
        with pytest.raises(QueryObjectValidationError):
            validate_guest_filters(make_context(mocker, rules))


@pytest.mark.parametrize(
    "payload",
    [
        {"extras": {"where": ATTACK}},
        {"extras": {"having": ATTACK}},
        {"filters": [{"col": {"sqlExpression": ATTACK}, "op": "==", "val": 1}]},
    ],
)
@pytest.mark.usefixtures("request_context")
def test_attack_in_payload(mocker: MockerFixture, payload: dict[str, Any]) -> None:
    with pytest.raises(QueryObjectValidationError):
        validate_guest_filters(make_context(mocker, [{"clause": BID}], **payload))


@pytest.mark.usefixtures("request_context")
def test_saved_chart_sql_is_trusted(mocker: MockerFixture) -> None:
    where = "(status = 'a' OR lower(status) = 'b')"
    rules = [{"clause": BID}]
    context = make_context(mocker, rules, extras={"where": where}, saved_where=where)
    validate_guest_filters(context)

    context = make_context(mocker, rules, extras={"where": where})
    with pytest.raises(QueryObjectValidationError):
        validate_guest_filters(context)
    validate_guest_filters(context, is_saved_payload=True)


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_endpoints_reject_attack(
    mocker: MockerFixture, client: Any, full_api_access: None, method: str
) -> None:
    from superset.charts.data.api import ChartDataRestApi

    context = make_context(mocker, [{"clause": BID}, {"clause": ATTACK}])
    mocker.patch.object(
        ChartDataRestApi, "_create_query_context_from_form", return_value=context
    )
    command = mocker.patch("superset.charts.data.api.ChartDataCommand")

    if method == "POST":
        response = client.post("/api/v1/chart/data", json={})
    else:
        mocker.patch(
            "flask_appbuilder.models.sqla.interface.SQLAInterface.get",
            return_value=MagicMock(query_context="{}"),
        )
        response = client.get("/api/v1/chart/1/data/")

    assert response.status_code == 400
    assert response.json == {"message": "Filter is not allowed"}
    command.assert_not_called()
