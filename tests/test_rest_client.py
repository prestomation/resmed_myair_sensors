"""REST client tests run against scripted myAir HTTP endpoints."""

from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import replace
import datetime as dt
import logging
import re
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from aiohttp import ClientResponse, ClientResponseError, ClientSession, web
from aiohttp.http_exceptions import HttpProcessingError
from aiohttp.test_utils import TestServer
from freezegun.api import FrozenDateTimeFactory
import jwt
from multidict import CIMultiDict
import pytest

from custom_components.resmed_myair.client.auth import MyAirAuthSession
from custom_components.resmed_myair.client.myair_client import (
    AuthenticationError,
    IncompleteAccountError,
    MyAirConfig,
    ParsingError,
    ServiceUnavailableError,
    StaleSessionError,
)
from custom_components.resmed_myair.client.regions import EU_CONFIG, NA_CONFIG, get_region_config
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import AUTH_NEEDS_MFA, AUTHN_SUCCESS, REGION_EU, REGION_NA

_CONFIG = MyAirConfig("user@example.com", "account-password", REGION_NA, "device-cookie")
_NIGHT = dt.date(2026, 1, 8)


def _id_token(claims: dict[str, str]) -> str:
    """Sign an ID token as myAir's identity provider would.

    Args:
        claims (dict[str, str]): Claims carried by the token.

    Returns:
        str: Encoded JWT.
    """
    return jwt.encode(claims, "test-key-that-is-32-bytes-long!!", algorithm="HS256")


class _MyAir:
    """Scripted myAir endpoints behind a ``ClientSession``-shaped double."""

    def __init__(self) -> None:
        """Accept a password login for an account whose last token has expired."""
        self.replies: dict[str, Any] = {
            "authn": {"status": AUTHN_SUCCESS, "sessionToken": "session-token"},
            "verify": {"status": AUTHN_SUCCESS, "sessionToken": "session-token"},
            "introspect": {"active": False},
            "token": {
                "access_token": "access-token",
                "id_token": _id_token({"myAirCountryId": "US"}),
            },
            "authorize": None,
        }
        self.redirect: str | None = "https://myair.resmed.com#code=auth-code&state=abcdef"
        self.cookies: list[str] = []
        self.requests: list[tuple[str, str, dict[str, Any]]] = []
        self.session = MagicMock(spec=ClientSession, get=self._request, post=self._request)

    def _request(self, url: str, **kwargs: Any) -> AsyncMock:
        """Record a request and reply from the script for its endpoint.

        Args:
            url (str): Requested URL; its last path segment names the endpoint.
            **kwargs (Any): Request options passed to aiohttp.

        Returns:
            AsyncMock: Context manager yielding the scripted response.
        """
        endpoint = url.partition("?")[0].rpartition("/")[2]
        self.requests.append((endpoint, url, kwargs))
        reply = self.replies[endpoint]
        response = MagicMock(spec=ClientResponse, status=200, headers=CIMultiDict())
        # An exception in the script is raised by json(); anything else is returned.
        response.json = AsyncMock(side_effect=[reply])
        if endpoint == "authorize":
            for cookie in self.cookies:
                response.headers.add("set-cookie", cookie)
            if self.redirect is not None:
                response.headers["location"] = self.redirect
        context = AsyncMock()
        context.__aenter__.return_value = response
        context.__aexit__.return_value = None
        return context

    def endpoints(self) -> list[str]:
        """List the requested endpoints in order.

        Returns:
            list[str]: Endpoint names.
        """
        return [endpoint for endpoint, _, _ in self.requests]


@pytest.fixture
def myair() -> _MyAir:
    """Return scripted myAir endpoints.

    Returns:
        _MyAir: Endpoints that accept a password login.
    """
    return _MyAir()


@pytest.fixture
def client(myair: _MyAir) -> RESTClient:
    """Return a client that can query GraphQL without signing in first.

    Args:
        myair (_MyAir): Scripted myAir endpoints.

    Returns:
        RESTClient: Client for a North American account.
    """
    client = RESTClient(_CONFIG, myair.session)
    client._graphql.country_code = "US"
    return client


def test_get_region_config_raises_for_unknown_region() -> None:
    """Fail for an unknown region instead of signing in to another one."""
    with pytest.raises(ValueError, match="Unsupported myAir region"):
        get_region_config("unexpected")


@pytest.mark.parametrize(("region", "config"), [(REGION_NA, NA_CONFIG), (REGION_EU, EU_CONFIG)])
async def test_login_uses_the_accounts_region(myair: _MyAir, region: str, config: Any) -> None:
    """Sign in and query through the endpoints of the account's region.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        region (str): Region of the account.
        config (Any): Expected endpoint settings.
    """
    client = RESTClient(_CONFIG._replace(region=region), myair.session)
    myair.replies["graphql"] = {"data": {"getPatientWrapper": {"dailyTherapyData": None}}}

    assert await client.connect() == AUTHN_SUCCESS
    assert await client.get_nightly_therapy_timeline(_NIGHT) is None

    assert [url for _, url, _ in myair.requests] == [
        config.authn_url,
        config.authorize_url,
        config.token_url,
        config.graphql_url,
    ]
    headers = myair.requests[-1][2]["headers"]
    assert headers["Authorization"] == "Bearer access-token"
    assert (headers["rmdproduct"], headers["rmdcountry"]) == (config.product, "US")
    assert myair.requests[1][2]["params"]["sessionToken"] == "session-token"


@pytest.mark.parametrize(
    ("active", "force", "expected"),
    [
        (True, False, ["introspect"]),
        (False, False, ["introspect", "authn", "authorize", "token"]),
        (True, True, ["authn", "authorize", "token"]),
    ],
    ids=["active", "expired", "forced"],
)
async def test_connect_reuses_only_an_active_token(
    myair: _MyAir, client: RESTClient, active: bool, force: bool, expected: list[str]
) -> None:
    """Sign in again only when the saved token expired or a fresh login is forced.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        active (bool): Whether myAir still accepts the saved token.
        force (bool): Whether the caller requires a fresh login.
        expected (list[str]): Endpoints expected after the first login.
    """
    await client.connect()
    myair.requests.clear()
    myair.replies["introspect"] = {"active": active}

    # Callers such as the coordinator refresh omit ``force``, so its default must not force a login.
    assert await (client.connect(force=True) if force else client.connect()) == AUTHN_SUCCESS

    assert myair.endpoints() == expected


_DEFAULT_MFA_URL = NA_CONFIG.mfa_url()


@pytest.mark.parametrize(
    ("challenge", "expected_url"),
    [
        ({}, _DEFAULT_MFA_URL),
        ({"_embedded": {"factors": "not-a-list"}}, _DEFAULT_MFA_URL),
        ({"_embedded": {"factors": []}}, _DEFAULT_MFA_URL),
        ({"_embedded": {"factors": [None]}}, _DEFAULT_MFA_URL),
        (
            {"_embedded": {"factors": [{"id": "", "_links": {"verify": {"href": ""}}}]}},
            _DEFAULT_MFA_URL,
        ),
        (
            {"_embedded": {"factors": [{"id": 1, "_links": {"verify": {"href": 2}}}]}},
            _DEFAULT_MFA_URL,
        ),
        (
            {"_embedded": {"factors": [{"id": "factor", "_links": None}]}},
            NA_CONFIG.mfa_url("factor"),
        ),
        (
            {"_embedded": {"factors": [{"id": "factor", "_links": {"verify": None}}]}},
            NA_CONFIG.mfa_url("factor"),
        ),
        (
            {
                "_embedded": {
                    "factors": [{"id": "x", "_links": {"verify": {"href": "https://okta/verify"}}}]
                }
            },
            "https://okta/verify?rememberDevice=true",
        ),
    ],
    ids=[
        "no-factors",
        "factors-not-list",
        "factors-empty",
        "factor-not-mapping",
        "blank-values",
        "wrong-types",
        "id-without-links",
        "id-without-verify-link",
        "verify-link",
    ],
)
async def test_mfa_code_is_requested_from_the_advertised_factor(
    myair: _MyAir, client: RESTClient, challenge: dict[str, Any], expected_url: str
) -> None:
    """Request the MFA email from myAir's factor, or the region's default one.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        challenge (dict[str, Any]): Factor details in the login reply.
        expected_url (str): URL that should receive the MFA request.
    """
    myair.replies["authn"] = {"status": AUTH_NEEDS_MFA, "stateToken": "state-token", **challenge}

    assert await client.connect(initial=True) == AUTH_NEEDS_MFA

    _, url, request = myair.requests[-1]
    assert url == expected_url
    assert request["json"] == {"passCode": "", "stateToken": "state-token"}


async def test_mfa_outside_setup_requires_reauthentication(
    myair: _MyAir, client: RESTClient
) -> None:
    """Fail a background login that needs MFA without emailing a code.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
    """
    myair.replies["authn"] = {"status": AUTH_NEEDS_MFA, "stateToken": "state-token"}

    with pytest.raises(AuthenticationError, match="Re-Verify MFA"):
        await client.connect()

    assert myair.endpoints() == ["authn"]


async def test_mfa_login_keeps_secrets_out_of_debug_logs(
    myair: _MyAir, caplog: pytest.LogCaptureFixture
) -> None:
    """Complete an MFA login, adopting a new device token without logging credentials.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        caplog (pytest.LogCaptureFixture): Captured debug logs.
    """
    client = RESTClient(_CONFIG, myair.session)
    myair.replies["authn"] = {"status": AUTH_NEEDS_MFA, "stateToken": "state-token"}
    myair.replies["verify"] |= {
        "sessionToken": "mfa-session-token",
        "_embedded": {"verification": {"passCode": "nested-code"}},
    }
    myair.cookies = ["DT=rotated-cookie; Path=/", "sid=sid-cookie; Path=/"]

    with caplog.at_level(logging.DEBUG):
        await client.connect(initial=True)
        assert await client.verify_mfa_and_get_access_token("654321") == AUTHN_SUCCESS

    assert myair.requests[2][2]["json"] == {"passCode": "654321", "stateToken": "state-token"}
    assert client.device_token == "rotated-cookie"
    assert "Changing Device Token" in caplog.text
    assert myair.requests[3][2]["params"]["sessionToken"] == "mfa-session-token"
    for secret in (
        "account-password",
        "654321",
        "nested-code",
        "state-token",
        "session-token",
        "mfa-session-token",
        "auth-code",
        "code_verifier",
        "access-token",
        myair.replies["token"]["id_token"],
        "rotated-cookie",
        "sid-cookie",
    ):
        assert secret not in caplog.text


@pytest.mark.parametrize(
    ("cookies", "expected"),
    [
        (["dt=device; Path=/", "SID=session; Path=/"], {"DT": "device", "sid": "session"}),
        (["other=value; Path=/; HttpOnly"], {}),
        ([], {}),
    ],
    ids=["any-case", "unrelated", "none"],
)
async def test_login_sends_the_cookies_myair_sets(
    myair: _MyAir, cookies: list[str], expected: dict[str, str]
) -> None:
    """Fetch a device cookie before a first login and send it with the password.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        cookies (list[str]): ``Set-Cookie`` headers in myAir's reply.
        expected (dict[str, str]): Cookies expected with the login.
    """
    client = RESTClient(_CONFIG._replace(device_token=None), myair.session)
    myair.cookies = cookies

    await client.connect()

    assert myair.endpoints()[:2] == ["authorize", "authn"]
    assert myair.requests[1][2]["cookies"] == expected
    assert client.device_token == expected.get("DT")


@pytest.mark.parametrize(
    ("endpoint", "reply", "error", "message"),
    [
        ("authn", {}, AuthenticationError, "Cannot get status in authn step"),
        ("authn", {"status": "LOCKED_OUT"}, AuthenticationError, "Unknown status in authn step"),
        ("authn", {"status": AUTHN_SUCCESS}, AuthenticationError, "Cannot get sessionToken"),
        ("authn", {"status": AUTH_NEEDS_MFA}, AuthenticationError, "Cannot get stateToken"),
        ("verify", {}, AuthenticationError, "Cannot get status in verify_mfa step"),
        ("verify", {"status": "FAIL"}, AuthenticationError, "Unknown status in verify_mfa step"),
        ("verify", {"status": AUTHN_SUCCESS}, AuthenticationError, "Cannot get sessionToken"),
        ("redirect", None, ParsingError, "Unable to get location"),
        ("redirect", "https://myair#error=denied", ParsingError, "Authorization code missing"),
        ("token", {"id_token": "id"}, ParsingError, "access_token not in token_dict"),
        ("token", {"access_token": "access"}, ParsingError, "id_token not in token_dict"),
    ],
)
async def test_login_rejects_incomplete_replies(
    myair: _MyAir,
    client: RESTClient,
    endpoint: str,
    reply: Any,
    error: type[Exception],
    message: str,
) -> None:
    """Stop a login at the first reply that lacks what the next step needs.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        endpoint (str): Login step that replies incompletely.
        reply (Any): Incomplete reply, or the redirect location.
        error (type[Exception]): Expected exception.
        message (str): Expected error message.
    """
    if endpoint == "redirect":
        myair.redirect = reply
    else:
        myair.replies[endpoint] = reply

    login = (
        client.verify_mfa_and_get_access_token("123456")
        if endpoint == "verify"
        else client.connect(initial=True)
    )
    with pytest.raises(error, match=message):
        await login


@pytest.mark.parametrize("verified", [True, False])
async def test_is_email_verified(myair: _MyAir, client: RESTClient, verified: bool) -> None:
    """Report the account's email-verification flag.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        verified (bool): Flag returned by myAir.
    """
    myair.replies["userinfo"] = {"email_verified": verified}

    assert await client.is_email_verified() is verified


async def test_is_email_verified_rejects_empty_reply(myair: _MyAir, client: RESTClient) -> None:
    """Report an empty email-check reply as a parsing error, which config flows handle.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
    """
    myair.replies["userinfo"] = None

    with pytest.raises(ParsingError):
        await client.is_email_verified()


_UNAUTHORIZED = {"errorInfo": {"errorType": "unauthorized", "errorCode": "401"}}


@pytest.mark.parametrize(
    ("step", "initial", "error", "expected", "message"),
    [
        ("authn", False, _UNAUTHORIZED, AuthenticationError, "unauthorized: 401"),
        ("gql_query", True, _UNAUTHORIZED, AuthenticationError, "unauthorized: 401"),
        (
            "gql_query",
            False,
            {"errorInfo": {"errorType": "badRequest", "errorCode": "onboardingFlowInProgress"}},
            IncompleteAccountError,
            "onboardingFlowInProgress",
        ),
        (
            "gql_query",
            False,
            {"errorInfo": {"errorType": "badRequest", "errorCode": "other"}},
            HttpProcessingError,
            "badRequest: other",
        ),
        ("authn", False, {"message": "custom message"}, HttpProcessingError, "custom message"),
        ("authn", False, {"foo": "bar"}, HttpProcessingError, "'foo': 'bar'"),
        ("authn", False, {"errorInfo": None}, HttpProcessingError, "Unable to parse error message"),
        ("authn", False, None, HttpProcessingError, "Unable to parse error message"),
    ],
    ids=[
        "login-unauthorized",
        "setup-unauthorized",
        "incomplete-account",
        "other-bad-request",
        "message-only",
        "unknown-shape",
        "empty-error-info",
        "null-error",
    ],
)
async def test_error_replies_map_to_recovery_paths(
    step: str,
    initial: bool,
    error: dict[str, Any] | None,
    expected: type[Exception],
    message: str,
) -> None:
    """Raise the exception that selects the right recovery for a myAir error.

    Args:
        step (str): Request that returned the error.
        initial (bool): Whether the request is part of setup.
        error (dict[str, Any] | None): First entry of the reply's error list.
        expected (type[Exception]): Expected exception type.
        message (str): Text expected in the exception message.
    """
    response = MagicMock(spec=ClientResponse, status=400, headers=CIMultiDict())

    with pytest.raises(expected) as err:
        await MyAirAuthSession.resmed_response_error_check(
            step, response, {"errors": [error]}, initial
        )

    assert type(err.value) is expected
    assert message in str(err.value)


@pytest.mark.parametrize(
    ("additional_info", "outage_end", "message"),
    [
        (
            # Outage window myAir returned during its 2026-11-05 maintenance.
            {"serverOutage": {"startTime": 1793897314, "endTime": 1793908114}},
            dt.datetime(2026, 11, 5, 19, 48, 34, tzinfo=dt.UTC),
            "gql_query step: myAir is offline for scheduled maintenance until 2026-11-05 19:48 UTC",
        ),
        (None, None, "gql_query step: myAir is temporarily unavailable (serviceUnavailable)"),
        (
            {"serverOutage": {"endTime": "soon"}},
            None,
            "gql_query step: myAir is temporarily unavailable (serviceUnavailable)",
        ),
        (
            {"serverOutage": {"endTime": 10**20}},
            None,
            "gql_query step: myAir is temporarily unavailable (serviceUnavailable)",
        ),
    ],
    ids=["maintenance-window", "no-window", "unreadable-window", "out-of-range-window"],
)
async def test_outage_reply_reports_when_myair_returns(
    myair: _MyAir,
    client: RESTClient,
    additional_info: dict[str, Any] | None,
    outage_end: dt.datetime | None,
    message: str,
) -> None:
    """Describe an outage and its end without dumping the payload.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        additional_info (dict[str, Any] | None): Outage details in the error.
        outage_end (dt.datetime | None): Expected end of the outage.
        message (str): Expected error message.
    """
    error_info = {
        "errorType": "serviceUnavailable",
        "errorCode": "serviceUnavailable",
        "additionalInfo": additional_info,
    }
    myair.replies["graphql"] = {"data": None, "errors": [{"errorInfo": error_info}]}

    with pytest.raises(ServiceUnavailableError) as err:
        await client.get_user_device_data()

    assert (str(err.value), err.value.outage_end) == (message, outage_end)


@pytest.mark.parametrize(
    ("id_token", "message"),
    [
        (None, "country_code not defined"),
        ("not-a-jwt", "Unable to decode id_token"),
        (_id_token({}), "myAirCountryId not found"),
    ],
    ids=["missing", "malformed", "no-country"],
)
async def test_query_requires_a_country_from_the_id_token(
    myair: _MyAir, id_token: str | None, message: str
) -> None:
    """Fail before querying when the ID token does not name the account's country.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        id_token (str | None): ID token from the last login.
        message (str): Expected error message.
    """
    client = RESTClient(_CONFIG, myair.session)
    client._auth.id_token = id_token

    with pytest.raises(ParsingError, match=message):
        await client.get_user_device_data()

    assert myair.requests == []


async def test_timeline_request_selects_summary_and_event_fields(
    myair: _MyAir, client: RESTClient
) -> None:
    """Request every field the Nightly Therapy Timeline is built from.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
    """
    myair.replies["graphql"] = {"data": {"getPatientWrapper": {"dailyTherapyData": None}}}

    await client.get_nightly_therapy_timeline(_NIGHT)

    document = myair.requests[-1][2]["json"]
    assert document["operationName"] == "GetDailyTherapyData"
    assert document["variables"] == {"startDate": "2026-01-08", "endDate": "2026-01-08"}
    selection = re.search(
        r"dailyTherapyData\([^)]*\)\s*\{(?P<summary>[^{}]*)"
        r"respiratoryEvents\s*\{(?P<respiratory>[^}]*)\}\s*"
        r"therapyStatusEvents\s*\{(?P<status>[^}]*)\}",
        document["query"],
    )
    assert selection is not None
    assert set(selection["summary"].split()) == {
        "date",
        "ahi",
        "totalSecondsInApnea",
        "totalUsageHours",
    }
    assert set(selection["respiratory"].split()) == {
        "startDate",
        "endDate",
        "durationSeconds",
        "eventType",
    }
    assert set(selection["status"].split()) == {"date", "eventType"}


async def test_timeline_range_keeps_only_requested_nights(
    myair: _MyAir, client: RESTClient
) -> None:
    """Return every night in the range and ignore records without a requested date.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
    """
    dates = ["2026-01-05", "2026-01-06", None, "not-a-date", "2026-01-08", "2026-01-09"]
    myair.replies["graphql"] = {
        "data": {"getPatientWrapper": {"dailyTherapyData": [{"date": item} for item in dates]}}
    }

    timelines = await client.get_nightly_therapy_timelines(dt.date(2026, 1, 6), _NIGHT)

    assert [timeline.assigned_date.isoformat() for timeline in timelines] == [
        "2026-01-06",
        "2026-01-08",
    ]
    assert myair.requests[-1][2]["json"]["variables"] == {
        "startDate": "2026-01-06",
        "endDate": "2026-01-08",
    }


async def test_sleep_record_request_covers_the_last_month(
    myair: _MyAir, client: RESTClient, freezer: FrozenDateTimeFactory
) -> None:
    """Request the month ending today and keep every returned field.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        freezer (FrozenDateTimeFactory): Clock controlling today's date.
    """
    freezer.move_to("2024-07-31 12:00:00")
    raw = {"startDate": "2024-07-01", "totalUsage": 123, "ahi": 1.2, "__typename": "SleepRecord"}
    myair.replies["graphql"] = {"data": {"getPatientWrapper": {"sleepRecords": {"items": [raw]}}}}

    (record,) = await client.get_sleep_records()

    assert record.raw == raw
    query = myair.requests[-1][2]["json"]["query"]
    assert 'sleepRecords(startMonth: "2024-07-01", endMonth: "2024-07-31")' in query


@pytest.mark.parametrize(
    ("masks", "mask_code"),
    [
        ([{"maskCode": "MASK123"}], "MASK123"),
        ([{}, {"maskCode": ""}, {"maskCode": "MASK123"}], "MASK123"),
        ([123, {"maskCode": 123}], None),
        ([], None),
        ("not-a-list", None),
    ],
    ids=["first", "first-usable", "malformed", "empty", "not-a-list"],
)
async def test_device_data_includes_an_optional_mask_code(
    myair: _MyAir, client: RESTClient, masks: object, mask_code: str | None
) -> None:
    """Return the device even when its mask details are unusable.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        masks (object): Mask details in the reply.
        mask_code (str | None): Expected mask code.
    """
    device = {"serialNumber": "12345", "localizedName": "My CPAP"}
    myair.replies["graphql"] = {
        "data": {"getPatientWrapper": {"fgDevices": [device], "masks": masks}}
    }

    result = await client.get_user_device_data()

    assert result.raw == device | ({"maskCode": mask_code} if mask_code else {})


@pytest.mark.parametrize(
    ("method", "wrapper", "error", "message"),
    [
        ("get_sleep_records", None, StaleSessionError, "Patient Sleep Records"),
        ("get_sleep_records", {}, StaleSessionError, "Patient Sleep Records"),
        ("get_sleep_records", {"sleepRecords": {}}, StaleSessionError, "not a list"),
        ("get_sleep_records", {"sleepRecords": {"items": "text"}}, ParsingError, "not a list"),
        ("get_sleep_records", {"sleepRecords": {"items": [123]}}, ParsingError, "not a mapping"),
        ("get_user_device_data", "text", ParsingError, "User Device Data"),
        ("get_user_device_data", {}, StaleSessionError, "User Device Data"),
        ("get_user_device_data", {"fgDevices": []}, ParsingError, "User Device Data"),
        ("get_user_device_data", {"fgDevices": ["text"]}, ParsingError, "not a dict"),
        ("get_nightly_therapy_timeline", {}, ParsingError, "nightly timeline list"),
        (
            "get_nightly_therapy_timeline",
            {"dailyTherapyData": {}},
            ParsingError,
            "nightly timeline list",
        ),
    ],
)
async def test_malformed_data_is_not_mistaken_for_a_stale_session(
    myair: _MyAir,
    client: RESTClient,
    method: str,
    wrapper: object,
    error: type[Exception],
    message: str,
) -> None:
    """Treat absent members as a stale session, and malformed ones as unreadable.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        method (str): Client method reading the reply.
        wrapper (object): ``getPatientWrapper`` member of the reply.
        error (type[Exception]): Expected exception type.
        message (str): Expected error message.
    """
    myair.replies["graphql"] = {"data": {"getPatientWrapper": wrapper}}
    arguments = [_NIGHT] if method == "get_nightly_therapy_timeline" else []

    with pytest.raises(error, match=message) as err:
        await getattr(client, method)(*arguments)

    assert type(err.value) is error


@pytest.mark.parametrize("method", ["get_user_device_data", "get_sleep_records"])
async def test_unauthorized_refresh_reports_a_stale_session(
    myair: _MyAir, client: RESTClient, method: str
) -> None:
    """Let the coordinator sign in again when a login expires between refreshes.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        method (str): Client method the coordinator calls at each refresh.
    """
    myair.replies["graphql"] = {"errors": [_UNAUTHORIZED]}

    with pytest.raises(StaleSessionError, match="unauthorized: 401"):
        await getattr(client, method)()


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (ValueError("invalid JSON"), "Invalid myAir GraphQL JSON response"),
        ([], "Invalid myAir GraphQL response"),
        ({"errors": ""}, "Invalid myAir GraphQL errors"),
    ],
    ids=["invalid-json", "not-an-object", "invalid-errors"],
)
async def test_query_rejects_invalid_graphql_body(
    myair: _MyAir, client: RESTClient, body: object, message: str
) -> None:
    """Report an unreadable GraphQL reply as a parsing error.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
        body (object): Decoded reply, or the failure to decode it.
        message (str): Expected error message.
    """
    myair.replies["graphql"] = body

    with pytest.raises(ParsingError, match=message):
        await client.get_user_device_data()


def _undefined_field(field: str) -> dict[str, Any]:
    """Build the GraphQL reply that rejects a field missing from the schema.

    Args:
        field (str): Sleep Record field the endpoint does not define.

    Returns:
        dict[str, Any]: Reply containing the validation error.
    """
    message = (
        f"Validation error of type FieldUndefined: Field '{field}' in type 'SleepRecord' is "
        f"undefined @ 'getPatientWrapper/sleepRecords/items/{field}'"
    )
    return {"errors": [{"errorType": "ValidationError", "message": message}]}


class _GraphQLServer:
    """Local HTTP endpoint that applies aiohttp's real status handling."""

    def __init__(self) -> None:
        """Start without a rejection, returning one Sleep Record."""
        self.rejection: Callable[[], web.Response] | None = None
        self.queries: list[str] = []
        self.url = ""

    async def handle(self, request: web.Request) -> web.Response:
        """Reply to a Sleep Record query, rejecting the index fields when scripted.

        Args:
            request (web.Request): GraphQL request.

        Returns:
            web.Response: Scripted rejection or one Sleep Record.
        """
        query = (await request.json())["query"]
        self.queries.append(query)
        record = {"startDate": "2026-11-25", "ahi": 1.3}
        if "apneaIndex" in query:
            if self.rejection is not None:
                return self.rejection()
            record |= {"apneaIndex": 0, "hypopneaIndex": 1.2}
        return web.json_response(
            {"data": {"getPatientWrapper": {"sleepRecords": {"items": [record]}}}}
        )

    def client(self, session: ClientSession) -> RESTClient:
        """Build a client that queries this server.

        Args:
            session (ClientSession): Session whose status policy is under test.

        Returns:
            RESTClient: Client that needs no login.
        """
        client = RESTClient(_CONFIG, session)
        client._graphql.country_code = "US"
        client._graphql._region_config = replace(NA_CONFIG, graphql_url=self.url)
        return client


@pytest.fixture
async def graphql_server(socket_enabled: None) -> AsyncIterator[_GraphQLServer]:
    """Run a local GraphQL endpoint.

    Args:
        socket_enabled (None): Allow connections to the local server.

    Yields:
        _GraphQLServer: The running endpoint.
    """
    endpoint = _GraphQLServer()
    app = web.Application()
    app.router.add_post("/graphql", endpoint.handle)
    async with TestServer(app) as server:
        endpoint.url = str(server.make_url("/graphql"))
        yield endpoint


async def _check_status(response: ClientResponse) -> None:
    """Apply a callable session status policy.

    Args:
        response (ClientResponse): Response being checked.
    """
    response.raise_for_status()


type _StatusPolicy = bool | Callable[[ClientResponse], Awaitable[None]]


@pytest.mark.parametrize(
    ("field", "status", "policy"),
    [("apneaIndex", 200, True), ("hypopneaIndex", 400, True), ("apneaIndex", 400, _check_status)],
    ids=["http-200", "http-400", "http-400-callable-policy"],
)
async def test_undefined_index_falls_back_until_the_client_reloads(
    graphql_server: _GraphQLServer, field: str, status: int, policy: _StatusPolicy
) -> None:
    """Keep other nightly data when an endpoint lacks an index, and probe again on reload.

    Args:
        graphql_server (_GraphQLServer): Local GraphQL endpoint.
        field (str): Index field the endpoint rejects.
        status (int): HTTP status of the rejection.
        policy (_StatusPolicy): Status policy of the client session.
    """
    graphql_server.rejection = lambda: web.json_response(_undefined_field(field), status=status)

    async with ClientSession(raise_for_status=policy) as session:
        client = graphql_server.client(session)
        for _ in range(2):
            (record,) = await client.get_sleep_records()
            assert record.raw == {"startDate": "2026-11-25", "ahi": 1.3}

        first, fallback, later = (query.split() for query in graphql_server.queries)
        indexes = ["apneaIndex", "hypopneaIndex"]
        assert [name for name in first if name not in indexes] == fallback == later
        assert {"ahi", *indexes} <= set(first)

        graphql_server.rejection = None
        (record,) = await graphql_server.client(session).get_sleep_records()
        assert (record.raw["apneaIndex"], record.raw["hypopneaIndex"]) == (0, 1.2)


@pytest.mark.parametrize(
    ("body", "policy"),
    [
        ('{"errors": [{"message": "unavailable"}]}', True),
        ('{"errors": [{"message": "unavailable"}]}', _check_status),
        ("[]", True),
        ("{", True),
    ],
    ids=["other-error", "other-error-callable-policy", "not-an-object", "invalid-json"],
)
async def test_other_bad_requests_follow_the_session_status_policy(
    graphql_server: _GraphQLServer, body: str, policy: _StatusPolicy
) -> None:
    """Raise aiohttp's error for an HTTP 400 that does not reject an index field.

    Args:
        graphql_server (_GraphQLServer): Local GraphQL endpoint.
        body (str): Body of the HTTP 400 reply.
        policy (_StatusPolicy): Status policy of the client session.
    """
    graphql_server.rejection = lambda: web.Response(
        text=body, status=400, content_type="application/json"
    )

    async with ClientSession(raise_for_status=policy) as session:
        with pytest.raises(ClientResponseError) as err:
            await graphql_server.client(session).get_sleep_records()

    assert err.value.status == 400
    assert len(graphql_server.queries) == 1


async def test_undefined_required_field_is_not_retried(myair: _MyAir, client: RESTClient) -> None:
    """Report a rejected field that the original Sleep Record query also needs.

    Args:
        myair (_MyAir): Scripted myAir endpoints.
        client (RESTClient): Client under test.
    """
    myair.replies["graphql"] = _undefined_field("ahi")

    with pytest.raises(HttpProcessingError, match="Field 'ahi'"):
        await client.get_sleep_records()

    assert myair.endpoints() == ["graphql"]
