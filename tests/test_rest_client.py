"""REST client tests that protect auth, GraphQL, and parsing behavior."""

import asyncio
import datetime as dt
from http import HTTPStatus
import inspect
import json
import logging
import re
from types import SimpleNamespace
from typing import Any, Never
from unittest.mock import AsyncMock, MagicMock

from aiohttp import ClientResponse, ClientResponseError, ClientSession
from aiohttp.http_exceptions import HttpProcessingError
from homeassistant.helpers.aiohttp_client import HassClientResponse
from multidict import CIMultiDict, CIMultiDictProxy
import pytest

from custom_components.resmed_myair.client import rest_client as rest_client_module
from custom_components.resmed_myair.client.auth import MyAirAuthSession, _mfa_challenge_metadata
from custom_components.resmed_myair.client.graphql import MyAirGraphQLClient
from custom_components.resmed_myair.client.myair_client import (
    AuthenticationError,
    IncompleteAccountError,
    MyAirConfig,
    ServiceUnavailableError,
    StaleSessionError,
)
from custom_components.resmed_myair.client.regions import (
    EU_CONFIG,
    NA_CONFIG,
    RegionConfig,
    get_region_config,
)
from custom_components.resmed_myair.client.rest_client import ParsingError, RESTClient
from custom_components.resmed_myair.const import AUTH_NEEDS_MFA, AUTHN_SUCCESS, REGION_EU, REGION_NA
from custom_components.resmed_myair.models import MyAirDevice, MyAirSleepRecord
from tests.conftest import make_mock_aiohttp_context_manager, make_mock_aiohttp_response


@pytest.mark.parametrize(
    ("region", "expected_product", "expected_redirect_url", "expected_authn_url"),
    [
        (
            REGION_NA,
            "myAir",
            "https://myair.resmed.com",
            "https://resmed-ext-1.okta.com/api/v1/authn",
        ),
        (
            REGION_EU,
            "myAir EU",
            "https://myair.resmed.eu",
            "https://id.resmed.eu/api/v1/authn",
        ),
    ],
)
def test_get_region_config_returns_expected_settings(
    region: str,
    expected_product: str,
    expected_redirect_url: str,
    expected_authn_url: str,
) -> None:
    """Region lookups return the expected ResMed endpoint set.

    Args:
        region (str): Region identifier whose endpoint configuration is under
            test.
        expected_product (str): Product label expected for the selected region.
        expected_redirect_url (str): OAuth redirect endpoint expected for the
            selected region.
        expected_authn_url (str): Authentication endpoint expected for the
            selected region.
    """
    config = get_region_config(region)

    assert isinstance(config, RegionConfig)
    assert config.product == expected_product
    assert config.oauth_redirect_url == expected_redirect_url
    assert config.authn_url == expected_authn_url


def test_get_region_config_raises_for_unknown_region() -> None:
    """Unknown region values fail instead of silently selecting another region."""
    with pytest.raises(ValueError, match="Unsupported myAir region"):
        get_region_config("unexpected")


@pytest.mark.parametrize(
    ("attribute_name", "expected_type"),
    [
        ("_auth", MyAirAuthSession),
        ("_graphql", MyAirGraphQLClient),
    ],
)
def test_rest_client_owns_collaborator_wrappers(
    config_na: MyAirConfig,
    session: MagicMock,
    attribute_name: str,
    expected_type: type[object],
) -> None:
    """RESTClient builds dedicated auth and GraphQL wrappers.

    Args:
        config_na (MyAirConfig): Client configuration used to construct the
            REST client.
        session (MagicMock): HTTP session stand-in passed to both wrappers.
        attribute_name (str): Collaborator attribute selected for this case.
        expected_type (type[object]): Wrapper type expected on the selected
            client attribute.
    """
    client = RESTClient(config_na, session)

    assert isinstance(getattr(client, attribute_name), expected_type)
    assert client.device_token == config_na.device_token


@pytest.mark.parametrize(
    ("region", "expected_config"), [(REGION_NA, NA_CONFIG), (REGION_EU, EU_CONFIG)]
)
def test_rest_client_init_region(
    region: str, expected_config: RegionConfig, session: MagicMock
) -> None:
    """RESTClient initialization selects the expected regional settings.

    Args:
        region (str): Region used to build the client configuration.
        expected_config (RegionConfig): Regional auth settings expected after
            initialization.
        session (MagicMock): HTTP session stand-in supplied to the client.
    """
    config = MyAirConfig(username="user", password="pass", region=region, device_token="token")
    client = RESTClient(config, session)
    assert client._auth.region_config == expected_config
    assert client._auth.email_factor_id == expected_config.email_factor_id
    assert client._auth.mfa_url.startswith("https://")


@pytest.mark.parametrize(
    ("property_name", "new_value"),
    [
        ("json_headers", {"Accept": "application/json"}),
        ("region_config", EU_CONFIG),
        ("email_factor_id", "email-factor-id"),
    ],
)
def test_auth_session_property_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    property_name: str,
    new_value: object,
) -> None:
    """Auth session properties expose owned mutable request state.

    Args:
        config_na (MyAirConfig): Base configuration used to construct the auth
            session.
        session (MagicMock): HTTP session stand-in used by the auth session.
        property_name (str): Auth property selected for the assignment case.
        new_value (object): Replacement value whose propagation is verified.
    """
    auth = MyAirAuthSession(config_na, session)

    setattr(auth, property_name, new_value)

    assert getattr(auth, property_name) == new_value
    if property_name == "region_config":
        assert isinstance(new_value, RegionConfig)
        assert auth.email_factor_id == new_value.email_factor_id
        assert auth.mfa_url == new_value.mfa_url(new_value.email_factor_id)


@pytest.mark.parametrize(
    ("authn_dict", "expected_factor_id", "expected_mfa_url"),
    [
        ({}, NA_CONFIG.email_factor_id, NA_CONFIG.mfa_url(NA_CONFIG.email_factor_id)),
        (
            {"_embedded": {"factors": "not-a-list"}},
            NA_CONFIG.email_factor_id,
            NA_CONFIG.mfa_url(NA_CONFIG.email_factor_id),
        ),
        (
            {"_embedded": {"factors": []}},
            NA_CONFIG.email_factor_id,
            NA_CONFIG.mfa_url(NA_CONFIG.email_factor_id),
        ),
        (
            {"_embedded": {"factors": [None]}},
            NA_CONFIG.email_factor_id,
            NA_CONFIG.mfa_url(NA_CONFIG.email_factor_id),
        ),
        (
            {"_embedded": {"factors": [{"id": "factor-id", "_links": None}]}},
            "factor-id",
            NA_CONFIG.mfa_url("factor-id"),
        ),
        (
            {"_embedded": {"factors": [{"id": "factor-id", "_links": {"verify": None}}]}},
            "factor-id",
            NA_CONFIG.mfa_url("factor-id"),
        ),
    ],
)
def test_mfa_challenge_metadata_handles_partial_okta_payloads(
    authn_dict: dict[str, object], expected_factor_id: str, expected_mfa_url: str
) -> None:
    """MFA metadata parsing keeps regional defaults unless Okta supplies valid fields.

    Args:
        authn_dict (dict[str, object]): Partial Okta authentication payload
            selected for the metadata parsing case.
        expected_factor_id (str): Factor identifier expected after applying the
            payload and regional fallback.
        expected_mfa_url (str): Verification endpoint expected for the selected
            factor metadata.
    """
    assert _mfa_challenge_metadata(authn_dict, NA_CONFIG) == (
        expected_factor_id,
        expected_mfa_url,
    )


@pytest.mark.parametrize("case", ["device_token", "cookies"])
def test_properties_variants(case: str, config_na: MyAirConfig, session: MagicMock) -> None:
    """Device-token and cookie properties mirror the client state.

    Args:
        case (str): Property scenario selected for this parametrized case.
        config_na (MyAirConfig): Client configuration containing the initial
            device token.
        session (MagicMock): HTTP session stand-in supplied to the client.
    """
    client = RESTClient(config_na, session)
    if case == "device_token":
        assert client.device_token == "token"
    else:
        client._auth.device_token = "dt"
        client._auth.cookie_sid = "sid"
        cookies = client._auth.cookies
        assert cookies["DT"] == "dt"
        assert cookies["sid"] == "sid"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("initial_dt", "initial_sid", "cookie_headers", "expected_dt", "expected_sid", "expect_warn"),
    [
        # Sets both DT and sid
        (None, None, ["DT=abc; Path=/", "sid=xyz; Path=/"], "abc", "xyz", False),
        # No change if cookies are the same
        ("abc", "xyz", ["DT=abc; Path=/", "sid=xyz; Path=/"], "abc", "xyz", False),
        # Case-insensitive cookie names should work too
        (None, None, ["dt=abc; Path=/", "SID=xyz; Path=/"], "abc", "xyz", False),
        # DT was None, should update DT
        (None, "xyz", ["DT=abc; Path=/", "sid=xyz; Path=/"], "abc", "xyz", False),
        # SID changes
        ("abc", "xyz", ["DT=abc; Path=/", "sid=def; Path=/"], "abc", "def", False),
        # Not DT or sid, should not update
        (None, None, ["othercookie=othervalue; Path=/; HttpOnly"], None, None, False),
        # DT changes and initial_dt is not None, should warn without logging token values
        (
            "oldtoken",
            "oldsid",
            ["DT=newtoken; Path=/", "sid=sidvalue; Path=/"],
            "newtoken",
            "sidvalue",
            True,
        ),
    ],
)
async def test_extract_and_update_cookies_variants(
    initial_dt: str | None,
    initial_sid: str | None,
    cookie_headers: list[str],
    expected_dt: str | None,
    expected_sid: str | None,
    expect_warn: bool,
    caplog: pytest.LogCaptureFixture,
    config_na: MyAirConfig,
    session: MagicMock,
) -> None:
    """Cookie extraction updates state, handles casing, and logs rotations safely.

    Args:
        initial_dt (str | None): Existing device-token cookie before extraction.
        initial_sid (str | None): Existing session cookie before extraction.
        cookie_headers (list[str]): Response cookie headers selected for this
            extraction case.
        expected_dt (str | None): Device-token value expected after extraction.
        expected_sid (str | None): Session-cookie value expected after
            extraction.
        expect_warn (bool): Whether the case should log a token-rotation
            warning.
        caplog (pytest.LogCaptureFixture): Captured logs used to verify safe
            cookie-rotation diagnostics.
        config_na (MyAirConfig): Base client configuration for the auth session.
        session (MagicMock): HTTP session stand-in supplied to the client.
    """
    # MyAirConfig is a NamedTuple (immutable) so use _replace to change device_token
    config = config_na._replace(device_token=None)
    client = RESTClient(config, session)
    client._auth.device_token = initial_dt
    client._auth.cookie_sid = initial_sid

    with caplog.at_level(logging.DEBUG):
        await client._auth._extract_and_update_cookies(cookie_headers)
    assert client._auth.device_token == expected_dt
    assert client._auth.cookie_sid == expected_sid
    if expect_warn:
        assert "Changing Device Token" in caplog.text
        assert "oldtoken" not in caplog.text
        assert "newtoken" not in caplog.text
        assert "sidvalue" not in caplog.text
    else:
        assert "Changing Device Token" not in caplog.text

    # Check sid update logging when sid changed from a non-None value
    if initial_sid is not None and expected_sid is not None and initial_sid != expected_sid:
        assert "Updating to new sid cookie" in caplog.text
    else:
        assert "Updating to new sid cookie" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "resp_dict", "expected_exception"),
    [
        (
            401,
            {"errors": [{"errorInfo": {"errorType": "unauthorized", "errorCode": "401"}}]},
            AuthenticationError,
        ),
        (
            400,
            {
                "errors": [
                    {
                        "errorInfo": {
                            "errorType": "badRequest",
                            "errorCode": "onboardingFlowInProgress",
                        }
                    }
                ]
            },
            IncompleteAccountError,
        ),
        (400, {"errors": [None]}, HttpProcessingError),
    ],
)
async def test_resmed_response_error_check_variants(
    status: int, resp_dict: dict[str, object], expected_exception: type[BaseException]
) -> None:
    """Response error parsing maps auth and incomplete-account failures correctly.

    Args:
        status (int): HTTP status selected for the response-error case.
        resp_dict (dict[str, object]): Error payload returned by the endpoint.
        expected_exception (type[BaseException]): Exception class expected for
            the payload and status combination.
    """
    response = MagicMock(spec=ClientResponse)
    response.status = status
    response.headers = CIMultiDict()
    with pytest.raises(expected_exception):
        await MyAirAuthSession.resmed_response_error_check("authn", response, resp_dict)


# Shape of the GraphQL error myAir returned during its 2026-11-05 maintenance window.
MAINTENANCE_ERROR_INFO: dict[str, object] = {
    "success": False,
    "errorType": "serviceUnavailable",
    "errorCode": "serviceUnavailable",
    "localizedError": (
        "myAir is scheduled to be offline for system maintenance between Nov 5, 2026, "
        "4:48:34\u202fPM UTC and Nov 5, 2026, 7:48:34\u202fPM UTC. You may experience a delay "
        "in receiving new sleep data during this time."
    ),
    "additionalInfo": {
        "serverOutage": {
            "localizedErrorTemplate": (
                "myAir is scheduled to be offline for system maintenance between $startTime "
                "and $endTime. You may experience a delay in receiving new sleep data during "
                "this time."
            ),
            "startTime": 1793897314,
            "endTime": 1793908114,
        }
    },
}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error_info", "expected_end", "expected_message"),
    [
        (
            MAINTENANCE_ERROR_INFO,
            dt.datetime(2026, 11, 5, 19, 48, 34, tzinfo=dt.UTC),
            "gql_query step: myAir is offline for scheduled maintenance until 2026-11-05 19:48 UTC",
        ),
        (
            {"errorType": "serviceUnavailable", "errorCode": "serviceUnavailable"},
            None,
            "gql_query step: myAir is temporarily unavailable (serviceUnavailable)",
        ),
        (
            {
                "errorType": "serviceUnavailable",
                "errorCode": "serviceUnavailable",
                "additionalInfo": {"serverOutage": {"endTime": "soon"}},
            },
            None,
            "gql_query step: myAir is temporarily unavailable (serviceUnavailable)",
        ),
        (
            {
                "errorType": "serviceUnavailable",
                "errorCode": "serviceUnavailable",
                "additionalInfo": {"serverOutage": {"endTime": 10**20}},
            },
            None,
            "gql_query step: myAir is temporarily unavailable (serviceUnavailable)",
        ),
    ],
    ids=["maintenance_window", "no_window", "unreadable_window", "out_of_range_window"],
)
async def test_resmed_response_error_check_service_unavailable(
    error_info: dict[str, object],
    expected_end: dt.datetime | None,
    expected_message: str,
) -> None:
    """A myAir outage raises a readable error instead of dumping the payload.

    Args:
        error_info (dict[str, object]): ``errorInfo`` returned by myAir.
        expected_end (dt.datetime | None): Outage end expected on the error.
        expected_message (str): Error message expected for the outage.
    """
    response = MagicMock(spec=ClientResponse)
    response.status = 200
    response.headers = CIMultiDict()
    resp_dict = {
        "data": {"getPatientWrapper": None},
        "errors": [{"path": ["getPatientWrapper"], "errorInfo": error_info, "message": "Error"}],
    }

    with pytest.raises(ServiceUnavailableError) as exc_info:
        await MyAirAuthSession.resmed_response_error_check("gql_query", response, resp_dict)

    assert str(exc_info.value) == expected_message
    assert exc_info.value.outage_end == expected_end


@pytest.mark.asyncio
@pytest.mark.parametrize(
    (
        "json_value",
        "expected_status",
        "expect_session_token",
        "expect_state_token",
        "expect_email_factor_id",
        "expect_mfa_url_prefix",
    ),
    [
        (
            {"status": "SUCCESS", "sessionToken": "abc"},
            "SUCCESS",
            "abc",
            None,
            None,
            None,
        ),
        (
            {
                "status": "MFA_REQUIRED",
                "stateToken": "state",
                "_embedded": {
                    "factors": [
                        {"id": "factorid", "_links": {"verify": {"href": "https://verify"}}}
                    ]
                },
            },
            "MFA_REQUIRED",
            None,
            "state",
            "factorid",
            "https://verify",
        ),
    ],
)
async def test_authn_check_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    json_value: dict[str, object],
    expected_status: str | None,
    expect_session_token: str | None,
    expect_state_token: str | None,
    expect_email_factor_id: str | None,
    expect_mfa_url_prefix: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Auth checks handle success and MFA-required payloads.

    Args:
        config_na (MyAirConfig): Client configuration used by the auth check.
        session (MagicMock): HTTP session stand-in for the auth request.
        json_value (dict[str, object]): Authentication response payload for the
            status scenario.
        expected_status (str | None): Status expected from the auth check.
        expect_session_token (str | None): Session token expected for success.
        expect_state_token (str | None): State token expected for MFA flow.
        expect_email_factor_id (str | None): MFA factor identifier expected for
            the MFA payload.
        expect_mfa_url_prefix (str | None): Verification URL prefix expected for
            the MFA payload.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response helpers.
    """
    client = RESTClient(config_na, session)
    mock_response = make_mock_aiohttp_response(json_value=json_value)
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    status = await client._auth._authn_check()

    assert status == expected_status
    if expect_session_token is not None:
        assert client._auth.session_token == expect_session_token
    if expect_state_token is not None:
        assert client._auth.state_token == expect_state_token
    if expect_email_factor_id is not None:
        assert client._auth.email_factor_id == expect_email_factor_id
    if expect_mfa_url_prefix is not None:
        assert client._auth.mfa_url.startswith(expect_mfa_url_prefix)


@pytest.mark.asyncio
@pytest.mark.parametrize("json_value", [{}, {"status": "UNKNOWN"}])
async def test_authn_check_invalid_status_raises(
    config_na: MyAirConfig,
    session: MagicMock,
    json_value: dict[str, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalid auth status payloads raise `AuthenticationError`.

    Args:
        config_na (MyAirConfig): Client configuration used by the auth check.
        session (MagicMock): HTTP session stand-in for the auth request.
        json_value (dict[str, object]): Invalid authentication response payload.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response helpers.
    """
    client = RESTClient(config_na, session)
    mock_response = make_mock_aiohttp_response(json_value=json_value)
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    with pytest.raises(AuthenticationError):
        await client._auth._authn_check()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("verify_return", "expect_exception", "expected_status"),
    [
        ("SUCCESS", False, "SUCCESS"),
        ("FAIL", True, None),
    ],
)
async def test_verify_mfa_and_get_access_token_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    verify_return: str,
    expect_exception: bool,
    expected_status: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MFA verification either returns the status or raises on failure.

    Args:
        config_na (MyAirConfig): Client configuration used by the MFA flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        verify_return (str): Stubbed status returned by MFA verification.
        expect_exception (bool): Whether the returned status should trigger an
            authentication error.
        expected_status (str | None): Status expected when verification succeeds.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for MFA methods.
    """
    client = RESTClient(config_na, session)
    # use monkeypatch to replace instance methods
    client_verify = AsyncMock(return_value=verify_return)
    client_get_access = AsyncMock()
    monkeypatch.setattr(client._auth, "_verify_mfa", client_verify)
    monkeypatch.setattr(client._auth, "_get_access_token", client_get_access)
    if expect_exception:
        with pytest.raises(AuthenticationError):
            await client.verify_mfa_and_get_access_token("123456")
    else:
        status = await client.verify_mfa_and_get_access_token("123456")
        assert status == expected_status


@pytest.mark.asyncio
@pytest.mark.parametrize("cookie_dt", ["dt", "cookie"])
async def test_connect_access_token_active_variants(
    config_na: MyAirConfig, session: MagicMock, cookie_dt: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Active access tokens short-circuit connect to `AUTHN_SUCCESS`.

    Args:
        config_na (MyAirConfig): Client configuration used by the connection.
        session (MagicMock): HTTP session stand-in supplied to the client.
        cookie_dt (str): Existing device-token cookie used by this case.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for access-token
            checks and auth calls.
    """
    client = RESTClient(config_na, session)
    client._auth.device_token = cookie_dt
    client._auth.access_token = "token"
    # use monkeypatch to replace instance methods
    monkeypatch.setattr(client._auth, "_is_access_token_active", AsyncMock(return_value=True))
    monkeypatch.setattr(client._auth, "_authn_check", AsyncMock())
    monkeypatch.setattr(client._auth, "_get_access_token", AsyncMock())
    result = await client.connect()
    assert result == AUTHN_SUCCESS


@pytest.mark.asyncio
async def test_connect_authn_success(
    config_na: MyAirConfig, session: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Connect performs auth checks before requesting a new access token.

    Args:
        config_na (MyAirConfig): Client configuration used by the connection.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the auth flow.
    """
    client = RESTClient(config_na, session)
    client._auth.device_token = "dt"
    client._auth.access_token = None
    monkeypatch.setattr(client._auth, "_is_access_token_active", AsyncMock(return_value=False))
    monkeypatch.setattr(client._auth, "_authn_check", AsyncMock(return_value="SUCCESS"))
    get_access_token_mock = AsyncMock()
    monkeypatch.setattr(client._auth, "_get_access_token", get_access_token_mock)
    result = await client.connect()
    get_access_token_mock.assert_called_once()
    assert result == "SUCCESS"


@pytest.mark.asyncio
async def test_connect_force_bypasses_active_token(
    config_na: MyAirConfig, session: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forced connections authenticate without trusting token introspection.

    Args:
        config_na (MyAirConfig): Client configuration used by the connection.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the auth flow.
    """
    client = RESTClient(config_na, session)
    client._auth.device_token = "dt"
    client._auth.access_token = "token"
    is_active_mock = AsyncMock(return_value=True)
    authn_mock = AsyncMock(return_value="SUCCESS")
    get_access_token_mock = AsyncMock()
    monkeypatch.setattr(client._auth, "_is_access_token_active", is_active_mock)
    monkeypatch.setattr(client._auth, "_authn_check", authn_mock)
    monkeypatch.setattr(client._auth, "_get_access_token", get_access_token_mock)

    result = await client.connect(force=True)

    assert result == "SUCCESS"
    is_active_mock.assert_not_awaited()
    authn_mock.assert_awaited_once()
    get_access_token_mock.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("initial", "expect_trigger", "expect_result", "expect_raises"),
    [
        (True, True, "MFA_REQUIRED", False),
        (False, False, None, True),
    ],
)
async def test_connect_needs_mfa_parametrized(
    config_na: MyAirConfig,
    session: MagicMock,
    initial: bool,
    expect_trigger: bool,
    expect_result: object,
    expect_raises: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Connect triggers MFA only on the initial auth path that requires it.

    Args:
        config_na (MyAirConfig): Client configuration used by the connection.
        session (MagicMock): HTTP session stand-in supplied to the client.
        initial (bool): Whether the connection is using the initial-auth path.
        expect_trigger (bool): Whether MFA triggering should occur in this case.
        expect_result (object): Successful connection result expected by the
            case.
        expect_raises (bool): Whether refresh handling should raise an auth
            error for the MFA status.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for auth methods.
    """
    client = RESTClient(config_na, session)
    client._auth.device_token = "dt"
    client._auth.access_token = None
    monkeypatch.setattr(client._auth, "_is_access_token_active", AsyncMock(return_value=False))
    monkeypatch.setattr(client._auth, "_authn_check", AsyncMock(return_value="MFA_REQUIRED"))
    trigger_mfa_mock = AsyncMock()
    monkeypatch.setattr(client._auth, "_trigger_mfa", trigger_mfa_mock)
    monkeypatch.setattr(client._auth, "_get_access_token", AsyncMock())

    if expect_raises:
        with pytest.raises(AuthenticationError):
            await client.connect(initial=initial)
    else:
        result = await client.connect(initial=initial)
        assert result == expect_result

    # trigger_mfa should be awaited only when expected
    if expect_trigger:
        trigger_mfa_mock.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("uses_mfa", "expect_warn"),
    [
        (False, False),
        (True, True),
    ],
)
async def test_connect_initial_dt_and_warning_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    caplog: pytest.LogCaptureFixture,
    uses_mfa: bool,
    expect_warn: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Connect fetches an initial DT cookie and warns when MFA is active.

    Args:
        config_na (MyAirConfig): Client configuration used by the connection.
        session (MagicMock): HTTP session stand-in supplied to the client.
        caplog (pytest.LogCaptureFixture): Captured logs used to inspect the MFA
            warning.
        uses_mfa (bool): Whether the auth session is configured for MFA.
        expect_warn (bool): Whether the missing-device-token warning is expected.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for auth methods.
    """
    client = RESTClient(config_na, session)
    client._auth.device_token = None
    client._auth.uses_mfa = uses_mfa
    client._auth.access_token = None
    get_initial_dt_mock = AsyncMock()
    monkeypatch.setattr(client._auth, "_get_initial_dt", get_initial_dt_mock)
    monkeypatch.setattr(client._auth, "_is_access_token_active", AsyncMock(return_value=False))
    monkeypatch.setattr(client._auth, "_authn_check", AsyncMock(return_value="SUCCESS"))
    monkeypatch.setattr(client._auth, "_get_access_token", AsyncMock())
    with caplog.at_level(logging.WARNING):
        await client.connect()

    get_initial_dt_mock.assert_called_once()
    if expect_warn:
        assert "Device Token isn't set" in caplog.text
    else:
        assert "Device Token isn't set" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("initial", "expect_trigger", "expect_result", "expect_raises"),
    [
        (True, True, AUTH_NEEDS_MFA, False),
        (False, False, None, True),
    ],
)
async def test_connect_status_needs_mfa_parametrized(
    config_na: MyAirConfig,
    session: MagicMock,
    initial: bool,
    expect_trigger: bool,
    expect_result: object,
    expect_raises: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Connect handles `AUTH_NEEDS_MFA` consistently across initial and refresh paths.

    Args:
        config_na (MyAirConfig): Client configuration used by the connection.
        session (MagicMock): HTTP session stand-in supplied to the client.
        initial (bool): Whether the connection is using the initial-auth path.
        expect_trigger (bool): Whether MFA triggering should occur in this case.
        expect_result (object): Successful connection result expected by the
            case.
        expect_raises (bool): Whether refresh handling should raise an auth
            error for the MFA status.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for auth methods.
    """
    client = RESTClient(config_na, session)
    client._auth.device_token = "cookie"
    client._auth.access_token = None
    monkeypatch.setattr(client._auth, "_is_access_token_active", AsyncMock(return_value=False))
    monkeypatch.setattr(client._auth, "_authn_check", AsyncMock(return_value=AUTH_NEEDS_MFA))
    trigger_mfa_mock = AsyncMock()
    monkeypatch.setattr(client._auth, "_trigger_mfa", trigger_mfa_mock)
    monkeypatch.setattr(client._auth, "_get_access_token", AsyncMock())

    if expect_raises:
        with pytest.raises(AuthenticationError):
            await client.connect(initial=initial)
    else:
        status = await client.connect(initial=initial)
        assert status == expect_result

    if expect_trigger:
        trigger_mfa_mock.assert_awaited_once()

    assert client._auth.uses_mfa is True


@pytest.mark.asyncio
async def test_resmed_response_error_check_gql_query_not_initial_raises_stale_session() -> None:
    """Unauthorized GraphQL errors during refresh mark the session as stale."""
    # Prepare a fake response and error dict
    response = MagicMock(spec=ClientResponse)
    response.status = 401
    response.headers = CIMultiDict()

    resp_dict = {"errors": [{"errorInfo": {"errorType": "unauthorized", "errorCode": "401"}}]}

    with pytest.raises(StaleSessionError) as exc:
        await MyAirAuthSession.resmed_response_error_check(
            step="gql_query", response=response, resp_dict=resp_dict, initial=False
        )
    assert "Getting unauthorized error on gql_query step" in str(exc.value)


@pytest.mark.asyncio
async def test_resmed_response_error_check_no_errors_key() -> None:
    """Responses without an `errors` key pass through the checker unchanged."""
    response = MagicMock(spec=ClientResponse)
    response.status = 200
    response.headers = {}

    resp_dict = {"data": {"some": "value"}}

    # Should not raise any exception
    await MyAirAuthSession.resmed_response_error_check(
        step="any_step", response=response, resp_dict=resp_dict, initial=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("json_value", "match"),
    [
        (
            {
                "status": AUTH_NEEDS_MFA,
                "_embedded": {
                    "factors": [{"id": "some_id", "_links": {"verify": {"href": "url"}}}]
                },
            },
            "Cannot get stateToken in authn step",
        ),
        (
            {"status": AUTHN_SUCCESS},
            "Cannot get sessionToken in authn step",
        ),
    ],
)
async def test_authn_check_raises_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    json_value: dict[str, object],
    match: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Auth payloads missing required tokens raise `AuthenticationError`.

    Args:
        config_na (MyAirConfig): Client configuration used by the auth check.
        session (MagicMock): HTTP session stand-in for the auth request.
        json_value (dict[str, object]): Authentication payload missing a
            required token.
        match (object): Error-message pattern expected for the missing token.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response helpers.
    """
    client = RESTClient(config_na, session)

    mock_response = make_mock_aiohttp_response(json_value=json_value)

    # Patch session.post and resmed_response_error_check to not raise
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    with pytest.raises(AuthenticationError, match=match):
        await client._auth._authn_check()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "resp_json", "call_arg", "post_assert", "expected"),
    [
        ("_trigger_mfa", {"status": "MFA_CHALLENGE_SENT"}, None, True, None),
        (
            "_verify_mfa",
            {"status": AUTHN_SUCCESS, "sessionToken": "dummy_session_token"},
            "123456",
            False,
            AUTHN_SUCCESS,
        ),
    ],
)
async def test_mfa_methods_success_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    method: object,
    resp_json: object,
    call_arg: object,
    post_assert: object,
    expected: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MFA trigger and verification helpers succeed on valid payloads.

    Args:
        config_na (MyAirConfig): Client configuration used by the MFA flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        method (object): Auth helper selected by the parametrized case.
        resp_json (object): Successful response payload returned by the helper.
        call_arg (object): Optional verification code passed to the helper.
        post_assert (object): Whether the case should assert the POST call.
        expected (object): Expected status returned by verification.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.state_token = "dummy_state_token"
    client._auth.mfa_url = "https://example.com/mfa"
    client._auth.json_headers = {"Content-Type": "application/json"}
    client._auth.device_token = None
    client._auth.cookie_sid = None

    mock_response = make_mock_aiohttp_response(json_value=resp_json)

    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    # execute
    if call_arg is None:
        # _trigger_mfa
        await client._auth._trigger_mfa()
        if post_assert:
            session.post.assert_called_once()
            mock_response.json.assert_awaited_once()
    else:
        # _verify_mfa
        status = await client._auth._verify_mfa(call_arg)
        assert status == expected
        assert client._auth.session_token == resp_json.get("sessionToken")


@pytest.mark.asyncio
async def test_json_headers_assignment_forwards_to_auth_trigger_mfa(
    config_na: MyAirConfig,
    session: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assign auth JSON headers and verify the delegated request uses them.

    Args:
        config_na (MyAirConfig): Client configuration used by the auth flow.
        session (MagicMock): HTTP session stand-in used for the MFA request.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.state_token = "dummy_state_token"
    client._auth.mfa_url = "https://example.com/mfa"
    client._auth.json_headers = {"Content-Type": "application/json"}
    mock_response = make_mock_aiohttp_response(json_value={"status": "MFA_CHALLENGE_SENT"})
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())

    await client._auth._trigger_mfa()

    assert client._auth.json_headers == {"Content-Type": "application/json"}
    assert session.post.call_args.kwargs["headers"] == {"Content-Type": "application/json"}


@pytest.mark.asyncio
async def test_verify_mfa_debug_logs_do_not_expose_mfa_secrets(
    config_na: MyAirConfig,
    session: MagicMock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MFA debug logging avoids verification code and state token values.

    Args:
        config_na (MyAirConfig): Client configuration used by the MFA flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        caplog (pytest.LogCaptureFixture): Captured debug logs inspected for
            secret values.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.state_token = "dummy_state_token"
    client._auth.mfa_url = "https://example.com/mfa"
    mock_response = make_mock_aiohttp_response(
        json_value={"status": AUTHN_SUCCESS, "sessionToken": "dummy_session_token"}
    )
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())

    with caplog.at_level(logging.DEBUG):
        await client._auth._verify_mfa("654321")

    assert "654321" not in caplog.text
    assert "dummy_state_token" not in caplog.text


@pytest.mark.asyncio
async def test_trigger_mfa_debug_logs_do_not_expose_auth_flow_secrets(
    config_na: MyAirConfig,
    session: MagicMock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MFA trigger debug logging avoids state, session, and passcode values.

    Args:
        config_na (MyAirConfig): Client configuration used by the MFA flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        caplog (pytest.LogCaptureFixture): Captured debug logs inspected for
            secret values.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.state_token = "dummy_state_token"
    client._auth.mfa_url = "https://example.com/mfa"
    mock_response = make_mock_aiohttp_response(
        json_value={
            "status": "MFA_CHALLENGE_SENT",
            "stateToken": "response_state_token",
            "sessionToken": "response_session_token",
            "_embedded": {"verification": {"passCode": "nested_pass_code"}},
        }
    )
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    error_check = AsyncMock()
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", error_check)

    with caplog.at_level(logging.DEBUG):
        await client._auth._trigger_mfa()

    mock_response.json.assert_awaited_once()
    error_check.assert_awaited_once_with(
        "trigger_mfa",
        mock_response,
        {
            "status": "MFA_CHALLENGE_SENT",
            "stateToken": "response_state_token",
            "sessionToken": "response_session_token",
            "_embedded": {"verification": {"passCode": "nested_pass_code"}},
        },
    )
    assert "response_state_token" not in caplog.text
    assert "response_session_token" not in caplog.text
    assert "nested_pass_code" not in caplog.text


@pytest.mark.asyncio
async def test_get_access_token_debug_logs_do_not_expose_oauth_secrets(
    config_na: MyAirConfig,
    session: MagicMock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OAuth debug logging avoids session token, auth code, and verifier values.

    Args:
        config_na (MyAirConfig): Client configuration used by the OAuth flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        caplog (pytest.LogCaptureFixture): Captured debug logs inspected for
            secret values.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for OAuth responses
            and cookie extraction.
    """
    client = RESTClient(config_na, session)
    client._auth.session_token = "dummy_session_token"

    mock_code_res = make_mock_aiohttp_response()
    mock_code_res.headers = MagicMock()
    mock_code_res.headers.getall = MagicMock(return_value=[])
    mock_code_res.headers.get = MagicMock(return_value="https://redirect#code=secret_auth_code")
    mock_token_res = make_mock_aiohttp_response(
        json_value={"access_token": "access_token_value", "id_token": "id_token_value"}
    )
    session.get.return_value = make_mock_aiohttp_context_manager(mock_code_res)
    session.post.return_value = make_mock_aiohttp_context_manager(mock_token_res)
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.urldefrag",
        lambda *a, **k: MagicMock(fragment="code=secret_auth_code"),
    )
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.parse_qs",
        lambda *a, **k: {"code": ["secret_auth_code"]},
    )
    monkeypatch.setattr(client._auth, "_extract_and_update_cookies", AsyncMock())
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())

    with caplog.at_level(logging.DEBUG):
        await client._auth._get_access_token()

    assert "dummy_session_token" not in caplog.text
    assert "secret_auth_code" not in caplog.text
    assert "code_verifier" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("json_value", "match"),
    [
        ({}, "Cannot get status in verify_mfa step"),
        ({"status": AUTHN_SUCCESS}, "Cannot get sessionToken in verify_mfa step"),
        ({"status": "FAIL"}, "Unknown status in verify_mfa step: FAIL"),
    ],
)
async def test_verify_mfa_raises_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    json_value: dict[str, object],
    match: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invalid MFA verification responses raise `AuthenticationError`.

    Args:
        config_na (MyAirConfig): Client configuration used by the MFA flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        json_value (dict[str, object]): Invalid verification response payload.
        match (object): Error-message pattern expected for the invalid payload.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.state_token = "dummy_state_token"
    client._auth.mfa_url = "https://example.com/mfa"
    client._auth.json_headers = {"Content-Type": "application/json"}
    client._auth.device_token = None
    client._auth.cookie_sid = None

    mock_response = make_mock_aiohttp_response(json_value=json_value)

    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    with pytest.raises(AuthenticationError, match=match):
        await client._auth._verify_mfa("123456")


@pytest.mark.asyncio
async def test_get_access_token_success(
    config_na: MyAirConfig, session: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Successful token exchange stores the access and ID tokens.

    Args:
        config_na (MyAirConfig): Client configuration used by the OAuth flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for redirect parsing,
            cookies, and response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.session_token = "dummy_session_token"
    client._auth.json_headers = {"Content-Type": "application/json"}
    client._auth.device_token = None
    client._auth.cookie_sid = None

    # Mock the GET authorize response (with location header behavior) and POST token response
    mock_code_res = make_mock_aiohttp_response()
    # give headers behavior expected by the code under test
    mock_code_res.headers = MagicMock()
    mock_code_res.headers.getall = MagicMock(return_value=["https://redirect#code=abc123"])
    mock_code_res.headers.get = MagicMock(return_value="https://redirect#code=abc123")

    mock_token_res = make_mock_aiohttp_response(
        json_value={"access_token": "access_token_value", "id_token": "id_token_value"}
    )

    # Patch urldefrag and parse_qs to simulate code extraction
    session.get.return_value = make_mock_aiohttp_context_manager(mock_code_res)
    session.post.return_value = make_mock_aiohttp_context_manager(mock_token_res)
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.urldefrag",
        lambda *a, **k: MagicMock(fragment="code=abc123"),
    )
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.parse_qs",
        lambda *a, **k: {"code": ["the_code"]},
    )
    mock_extract = AsyncMock()
    monkeypatch.setattr(client._auth, "_extract_and_update_cookies", mock_extract)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())

    await client._auth._get_access_token()
    mock_extract.assert_awaited_once()
    assert client._auth.access_token == "access_token_value"
    assert client._auth.id_token == "id_token_value"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("redirect_location", "fragment", "parsed_fragment", "match_msg"),
    [
        (None, "", {}, "Unable to get location from code_res"),
        (
            "https://redirect#error=access_denied",
            "error=access_denied",
            {"error": ["access_denied"]},
            "Authorization code missing",
        ),
    ],
)
async def test_get_access_token_raises_on_invalid_authorization_redirect(
    config_na: MyAirConfig,
    session: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
    redirect_location: str | None,
    fragment: str,
    parsed_fragment: dict[str, list[str]],
    match_msg: str,
) -> None:
    """Invalid authorization redirects raise `ParsingError` before token exchange.

    Args:
        config_na (MyAirConfig): Client configuration used by the OAuth flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for redirect parsing
            and response checks.
        redirect_location (str | None): Location header value selected for the
            redirect case.
        fragment (str): URL fragment supplied to the parser stub.
        parsed_fragment (dict[str, list[str]]): Parsed fragment mapping used by
            the authorization-code branch.
        match_msg (str): Error-message pattern expected from the invalid
            redirect.
    """
    client = RESTClient(config_na, session)
    client._auth.session_token = "dummy_session_token"
    client._auth.json_headers = {"Content-Type": "application/json"}

    mock_code_res = make_mock_aiohttp_response()
    mock_code_res.headers = MagicMock()
    mock_code_res.headers.getall = MagicMock(return_value=[])
    mock_code_res.headers.get = MagicMock(return_value=redirect_location)

    session.get.return_value = make_mock_aiohttp_context_manager(mock_code_res)
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.urldefrag",
        lambda *a, **k: MagicMock(fragment=fragment),
    )
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.parse_qs",
        lambda *a, **k: parsed_fragment,
    )
    monkeypatch.setattr(client._auth, "_extract_and_update_cookies", AsyncMock())
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())

    with pytest.raises(ParsingError, match=match_msg):
        await client._auth._get_access_token()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("token_json", "match_msg"),
    [
        ({"id_token": "id_token_value"}, "access_token not in token_dict"),
        ({"access_token": "access_token_value"}, "id_token not in token_dict"),
    ],
)
async def test_get_access_token_raises_on_missing_token_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    token_json: object,
    match_msg: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Token responses missing required keys raise `ParsingError`.

    Args:
        config_na (MyAirConfig): Client configuration used by the OAuth flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        token_json (object): Token response missing one required token field.
        match_msg (object): Error-message pattern expected for the missing
            token field.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for redirect parsing
            and response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.session_token = "dummy_session_token"
    client._auth.json_headers = {"Content-Type": "application/json"}
    client._auth.device_token = None
    client._auth.cookie_sid = None

    mock_code_res = make_mock_aiohttp_response()
    # Provide headers with location behavior expected by code under test
    mock_code_res.headers = MagicMock()
    # Provide header accessors used by production code
    mock_code_res.headers.getall = MagicMock(return_value=["https://redirect#code=abc123"])
    mock_code_res.headers.get = MagicMock(return_value="https://redirect#code=abc123")
    mock_code_res.json = AsyncMock()

    mock_token_res = make_mock_aiohttp_response(json_value=token_json)

    session.get.return_value = make_mock_aiohttp_context_manager(mock_code_res)
    monkeypatch.setattr(
        session, "post", lambda *args, **kwargs: make_mock_aiohttp_context_manager(mock_token_res)
    )
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.urldefrag",
        lambda *a, **k: MagicMock(fragment="code=abc123"),
    )
    monkeypatch.setattr(
        "custom_components.resmed_myair.client.auth.parse_qs",
        lambda *a, **k: {"code": ["the_code"]},
    )
    monkeypatch.setattr(client._auth, "_extract_and_update_cookies", AsyncMock())
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    with pytest.raises(ParsingError, match=match_msg):
        await client._auth._get_access_token()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("jwt_behavior", "post_json", "expect_exception", "expected_country"),
    [
        ("valid", {"data": {"foo": "bar"}}, False, "US"),
        ("invalid", None, True, None),
    ],
)
async def test_gql_query_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    jwt_behavior: object,
    post_json: object,
    expect_exception: bool,
    expected_country: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GraphQL queries decode country data and surface JWT failures.

    Args:
        config_na (MyAirConfig): Client configuration used by the query.
        session (MagicMock): HTTP session stand-in supplied to the client.
        jwt_behavior (object): JWT decoder scenario selected for the query case.
        post_json (object): GraphQL response payload returned by the POST stub.
        expect_exception (bool): Whether the decoder scenario should fail.
        expected_country (object): Country value expected after JWT decoding.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for JWT and HTTP
            behavior.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._auth.id_token = "idtoken"
    client._graphql.country_code = None

    if jwt_behavior == "valid":
        # jwt.decode returns a payload including myAirCountryId
        monkeypatch.setattr(
            "custom_components.resmed_myair.client.graphql.jwt.decode",
            lambda *a, **k: {"myAirCountryId": expected_country},
        )
        monkeypatch.setattr(
            session,
            "post",
            lambda *args, **kwargs: make_mock_aiohttp_context_manager(
                MagicMock(json=AsyncMock(return_value=post_json))
            ),
        )
        monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
        result = await client._gql_query("op", "query")
        assert result == post_json
        assert client._graphql.country_code == expected_country
    else:

        def bad_decode(*a: object, **k: object) -> Never:
            """Simulate a JWT decoder failure while preserving monkeypatch signature.

            Args:
                *a (object): Positional arguments passed by the GraphQL client.
                **k (object): Keyword arguments passed by the GraphQL client.

            Returns:
                Never: This helper always raises instead of returning.

            Raises:
                ValueError: Always raised to drive the parsing-error branch.
            """
            raise ValueError("bad jwt")

        monkeypatch.setattr(
            "custom_components.resmed_myair.client.graphql.jwt.decode",
            bad_decode,
        )
        with pytest.raises(ParsingError, match="Unable to decode id_token into jwt_data"):
            await client._gql_query("op", "query")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("id_token", "jwt_behavior", "match"),
    [
        (
            "idtoken",
            {"side_effect": ValueError("bad jwt")},
            "Unable to decode id_token into jwt_data",
        ),
        ("idtoken", {"return_value": {}}, "myAirCountryId not found in jwt_data"),
        (None, None, "country_code not defined and id_token not present to identify it"),
    ],
)
async def test_gql_query_failure_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    id_token: object,
    jwt_behavior: object,
    match: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GraphQL query failures cover JWT decode, missing country, and missing ID token.

    Args:
        config_na (MyAirConfig): Client configuration used by the query.
        session (MagicMock): HTTP session stand-in supplied to the client.
        id_token (object): Optional ID token selected for the failure case.
        jwt_behavior (object): Decoder behavior selected for the token case.
        match (object): Error-message pattern expected from the failure.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for JWT behavior.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._auth.id_token = id_token
    client._graphql.country_code = None

    if id_token is not None and jwt_behavior is not None:
        # Configure jwt.decode according to jwt_behavior dict
        if "side_effect" in jwt_behavior:

            def side(*a: object, **k: object) -> Never:
                """Raise the configured JWT decode error for this parameter set.

                Args:
                    *a (object): Positional arguments passed by the GraphQL client.
                    **k (object): Keyword arguments passed by the GraphQL client.

                Returns:
                    Never: This helper always raises instead of returning.

                Raises:
                    ValueError: The decode error supplied by the test case.
                """
                raise ValueError(str(jwt_behavior["side_effect"]))

            monkeypatch.setattr(
                "custom_components.resmed_myair.client.graphql.jwt.decode",
                side,
            )
            with pytest.raises(ParsingError, match=match):
                await client._gql_query("op", "query")
        else:
            monkeypatch.setattr(
                "custom_components.resmed_myair.client.graphql.jwt.decode",
                lambda *a, **k: jwt_behavior.get("return_value", {}),
            )
            with pytest.raises(ParsingError, match=match):
                await client._gql_query("op", "query")
    else:
        # No id_token provided -> immediate failure
        with pytest.raises(ParsingError, match=match):
            await client._gql_query("op", "query")


@pytest.mark.asyncio
async def test_gql_query_graphql_error(config_na: MyAirConfig, session: MagicMock) -> None:
    """GraphQL unauthorized responses map to `ParsingError`.

    Args:
        config_na (MyAirConfig): Client configuration used by the query.
        session (MagicMock): HTTP session stand-in supplied to the client.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._auth.id_token = None
    client._graphql.country_code = "US"

    mock_res = MagicMock(spec=ClientResponse)
    mock_res.json = AsyncMock(
        return_value={"errors": [{"errorInfo": {"errorType": "unauthorized", "errorCode": "401"}}]}
    )

    session.post.return_value = make_mock_aiohttp_context_manager(mock_res)
    with pytest.raises(StaleSessionError, match="unauthorized: 401"):
        await client._gql_query("op", "query")


async def test_timeline_request_selects_summary_and_event_fields(
    config_na: MyAirConfig, session: MagicMock
) -> None:
    """Send the full Nightly Therapy Timeline selection to the GraphQL endpoint.

    Args:
        config_na (MyAirConfig): Configuration used by the timeline client.
        session (MagicMock): HTTP session capturing the outbound GraphQL request.
    """
    client = RESTClient(config_na, session)
    client._graphql.country_code = "US"
    response = MagicMock(spec=ClientResponse)
    response.json = AsyncMock(
        return_value={
            "data": {
                "getPatientWrapper": {
                    "dailyTherapyData": [
                        {
                            "date": "2026-01-08",
                            "ahi": 0.6,
                            "totalSecondsInApnea": 12,
                            "totalUsageHours": 7,
                            "respiratoryEvents": [],
                            "therapyStatusEvents": [],
                        }
                    ]
                }
            }
        }
    )
    session.post.return_value = make_mock_aiohttp_context_manager(response)

    timeline = await client.get_nightly_therapy_timeline(dt.date(2026, 1, 8))
    assert timeline is not None and timeline.total_seconds_in_apnea == 12

    document = session.post.call_args.kwargs["json"]
    assert document["operationName"] == "GetDailyTherapyData"
    assert document["variables"] == {"startDate": "2026-01-08", "endDate": "2026-01-08"}
    selection = re.search(r"dailyTherapyData\s*\([^)]*\)\s*\{", document["query"])
    assert selection is not None
    fields = document["query"][selection.end() :]
    respiratory = re.search(r"respiratoryEvents\s*\{([^}]*)\}", fields)
    status = re.search(r"therapyStatusEvents\s*\{([^}]*)\}", fields)
    assert respiratory is not None
    assert status is not None
    summary = re.sub(r"\{[^{}]*\}", "", fields)
    assert {"date", "ahi", "totalSecondsInApnea", "totalUsageHours"} <= set(
        re.findall(r"\w+", summary)
    )
    assert {"startDate", "endDate", "durationSeconds", "eventType"} <= set(respiratory[1].split())
    assert {"date", "eventType"} <= set(status[1].split())


@pytest.mark.parametrize(
    ("body", "expected_message"),
    [
        (ValueError("invalid JSON"), "Invalid myAir GraphQL JSON response"),
        ([], "Invalid myAir GraphQL response"),
        ({"errors": ""}, "Invalid myAir GraphQL errors"),
    ],
    ids=["invalid-json", "non-object", "invalid-errors"],
)
async def test_timeline_request_rejects_invalid_graphql_response_body(
    config_na: MyAirConfig,
    session: MagicMock,
    body: object,
    expected_message: str,
) -> None:
    """Timeline requests translate malformed GraphQL response bodies to parsing errors.

    Args:
        config_na (MyAirConfig): Configuration used by the timeline client.
        session (MagicMock): HTTP session supplying the malformed response.
        body (object): Decoded body or a JSON decoding failure.
        expected_message (str): Parsing error message expected for the case.
    """
    client = RESTClient(config_na, session)
    client._graphql.country_code = "US"
    response = MagicMock(spec=ClientResponse)
    if isinstance(body, ValueError):
        response.json = AsyncMock(side_effect=body)
    else:
        response.json = AsyncMock(return_value=body)
    session.post.return_value = make_mock_aiohttp_context_manager(response)

    with pytest.raises(ParsingError, match=expected_message):
        await client.get_nightly_therapy_timeline(dt.date(2026, 1, 8))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "wrapper",
    [{}, {"dailyTherapyData": {}}],
    ids=["missing", "non-list"],
)
async def test_timeline_request_rejects_missing_or_non_list_daily_data(
    config_na: MyAirConfig,
    session: MagicMock,
    wrapper: dict[str, object],
) -> None:
    """Timeline data must be a list when myAir does not return explicit null.

    Args:
        config_na (MyAirConfig): Configuration used by the timeline client.
        session (MagicMock): HTTP session supplying the malformed response.
        wrapper (dict[str, object]): Patient wrapper with missing or invalid
            nightly timeline data.
    """
    client = RESTClient(config_na, session)
    client._graphql.country_code = "US"
    response = MagicMock(spec=ClientResponse)
    response.json = AsyncMock(return_value={"data": {"getPatientWrapper": wrapper}})
    session.post.return_value = make_mock_aiohttp_context_manager(response)

    with pytest.raises(ParsingError, match="Invalid or missing nightly timeline list"):
        await client.get_nightly_therapy_timeline(dt.date(2026, 1, 8))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "mock_response", "expected"),
    [
        (
            "get_sleep_records",
            {
                "data": {
                    "getPatientWrapper": {
                        "sleepRecords": {
                            "items": [
                                {
                                    "startDate": "2024-07-01",
                                    "totalUsage": 123,
                                    "sleepScore": 90,
                                    "usageScore": 80,
                                    "ahiScore": 70,
                                    "maskScore": 60,
                                    "leakScore": 50,
                                    "ahi": 1.2,
                                    "maskPairCount": 1,
                                    "leakPercentile": 5,
                                    "sleepRecordPatientId": "abc",
                                    "__typename": "SleepRecord",
                                }
                            ]
                        }
                    }
                }
            },
            [
                {
                    "startDate": "2024-07-01",
                    "totalUsage": 123,
                    "sleepScore": 90,
                    "usageScore": 80,
                    "ahiScore": 70,
                    "maskScore": 60,
                    "leakScore": 50,
                    "ahi": 1.2,
                    "maskPairCount": 1,
                    "leakPercentile": 5,
                    "sleepRecordPatientId": "abc",
                    "__typename": "SleepRecord",
                }
            ],
        ),
        (
            "get_user_device_data",
            {
                "data": {
                    "getPatientWrapper": {
                        "fgDevices": [
                            {
                                "serialNumber": "12345",
                                "deviceType": "CPAP",
                                "lastSleepDataReportTime": "2024-07-01T00:00:00Z",
                                "localizedName": "My CPAP",
                                "fgDeviceManufacturerName": "ResMed",
                                "fgDevicePatientId": "abc",
                                "__typename": "FgDevice",
                            }
                        ]
                    }
                }
            },
            {
                "serialNumber": "12345",
                "deviceType": "CPAP",
                "lastSleepDataReportTime": "2024-07-01T00:00:00Z",
                "localizedName": "My CPAP",
                "fgDeviceManufacturerName": "ResMed",
                "fgDevicePatientId": "abc",
                "__typename": "FgDevice",
            },
        ),
    ],
)
async def test_data_fetch_success_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    method_name: object,
    mock_response: object,
    expected: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Data fetch helpers return typed models for sleep records and device data.

    Args:
        config_na (MyAirConfig): Client configuration used by the data fetch.
        session (MagicMock): HTTP session stand-in supplied to the client.
        method_name (object): Client method selected by the data shape case.
        mock_response (object): GraphQL response payload supplied to the method.
        expected (object): Parsed model values expected from the response.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the GraphQL query.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._graphql.country_code = "US"
    monkeypatch.setattr(client, "_gql_query", AsyncMock(return_value=mock_response))
    target = client._auth if method_name == "_is_access_token_active" else client
    result = await getattr(target, method_name)()
    if method_name == "get_sleep_records":
        assert isinstance(result, list)
        assert isinstance(result[0], MyAirSleepRecord)
        assert result[0].total_usage_minutes == expected[0]["totalUsage"]  # type: ignore[index]
        assert result[0].raw == expected[0]
    else:
        assert isinstance(result, MyAirDevice)
        assert result.raw == expected
        assert result.serial_number == expected.get("serialNumber")
        assert result.native_value("serialNumber") == expected.get("serialNumber")


@pytest.mark.asyncio
async def test_get_sleep_records_uses_local_date_range(
    config_na: MyAirConfig, session: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sleep-record queries use the local month window.

    Args:
        config_na (MyAirConfig): Client configuration used by the query.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for deterministic time
            and GraphQL responses.
    """

    class FixedDateTime(dt.datetime):
        """DateTime class with deterministic now() for query-window assertions."""

        @classmethod
        def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:
            """Return a fixed timezone-aware timestamp for the date window.

            Args:
                tz (dt.tzinfo | None): Time zone applied to the fixed
                    timestamp.

            Returns:
                dt.datetime: Fixed timestamp used by the query-window
                    assertion.
            """
            return cls(2024, 7, 31, 12, tzinfo=tz)

    client = RESTClient(config_na, session)
    monkeypatch.setattr(rest_client_module.dt, "datetime", FixedDateTime)
    gql_query = AsyncMock(
        return_value={"data": {"getPatientWrapper": {"sleepRecords": {"items": []}}}}
    )
    monkeypatch.setattr(client, "_gql_query", gql_query)

    await client.get_sleep_records()

    gql_query.assert_awaited_once()
    query = gql_query.await_args.args[1]
    assert 'sleepRecords(startMonth: "2024-07-01", endMonth: "2024-07-31")' in query


@pytest.mark.parametrize(("field", "status"), [("apneaIndex", 200), ("hypopneaIndex", 400)])
async def test_sleep_record_query_falls_back_for_undefined_index(
    config_na: MyAirConfig, session: MagicMock, field: str, status: int
) -> None:
    """Keep AHI available on endpoints that lack an index and probe again with a new client.

    Args:
        config_na (MyAirConfig): Credentials and region for the simulated client.
        session (MagicMock): HTTP session returning the simulated AppSync responses.
        field (str): Optional field rejected by the endpoint.
        status (int): Status of the GraphQL validation response.
    """
    client = RESTClient(config_na, session)
    client._graphql.country_code = "US"
    undefined = make_mock_aiohttp_context_manager(
        {
            "errors": [
                {
                    "errorType": "ValidationError",
                    "message": f"Validation error of type FieldUndefined: Field '{field}' "
                    f"in type 'SleepRecord' is undefined @ 'getPatientWrapper/sleepRecords/items/{field}'",
                }
            ]
        },
        status=status,
    )
    record = {"startDate": "2026-11-25", "ahi": 1.3}
    original = make_mock_aiohttp_context_manager(
        {"data": {"getPatientWrapper": {"sleepRecords": {"items": [record]}}}}
    )
    expanded = make_mock_aiohttp_context_manager(
        {
            "data": {
                "getPatientWrapper": {
                    "sleepRecords": {"items": [{**record, "apneaIndex": 0, "hypopneaIndex": 1.2}]}
                }
            }
        }
    )
    session.post.side_effect = [undefined, original, original, expanded]

    for _ in range(2):
        (sleep_record,) = await client.get_sleep_records()
        assert sleep_record.native_value("ahi") == 1.3
        assert "apneaIndex" not in sleep_record.raw
        assert "hypopneaIndex" not in sleep_record.raw

    reloaded_client = RESTClient(config_na, session)
    reloaded_client._graphql.country_code = "US"
    (sleep_record,) = await reloaded_client.get_sleep_records()
    assert sleep_record.native_value("apneaIndex") == 0
    assert sleep_record.native_value("hypopneaIndex") == 1.2
    assert sleep_record.native_value("ahi") == 1.3

    first_query, fallback_query, next_query, reloaded_query = (
        request.kwargs["json"]["query"].split() for request in session.post.call_args_list
    )
    index_fields = {"apneaIndex", "hypopneaIndex"}
    assert {"ahi", *index_fields} <= set(first_query)
    assert [field for field in first_query if field not in index_fields] == fallback_query
    assert "ahi" in next_query and index_fields.isdisjoint(next_query)
    assert {"ahi", *index_fields} <= set(reloaded_query)


@pytest.mark.parametrize("use_callable_policy", [False, True])
async def test_sleep_record_http_400_respects_session_status_policy(
    config_na: MyAirConfig, use_callable_policy: bool
) -> None:
    """Inspect only index validation errors before aiohttp applies its status policy.

    Args:
        config_na (MyAirConfig): Credentials and region for the simulated client.
        use_callable_policy (bool): Whether the session status policy is callable.
    """
    calls: list[str] = []
    index_rejection = {
        "errors": [
            {
                "errorType": "ValidationError",
                "message": "Validation error of type FieldUndefined: Field 'apneaIndex' "
                "in type 'SleepRecord' is undefined @ 'getPatientWrapper/sleepRecords/items/apneaIndex'",
            }
        ]
    }
    unrelated_error = {"errors": [{"message": "myAir is unavailable"}]}
    response_body: dict[str, object] | list[object] | None = index_rejection
    response_bytes: bytes | None = None
    status_policy_calls: list[ClientResponse] = []

    async def status_policy(response: ClientResponse) -> None:
        """Apply aiohttp's normal status check and record the response.

        Args:
            response (ClientResponse): Response whose status is being checked.
        """
        status_policy_calls.append(response)
        response.raise_for_status()

    async def graphql(request: Any, handler: Any) -> ClientResponse:
        """Return an in-memory response through aiohttp's real request path.

        Args:
            request (Any): Aiohttp request intercepted by the test middleware.
            handler (Any): Next middleware or request handler in the chain.

        Returns:
            ClientResponse: Simulated GraphQL response with its real HTTP status.
        """
        query = json.loads(await request.body.as_bytes())["query"]
        calls.append(query)
        if "apneaIndex" in query:
            status = 400
            body = response_body
        else:
            status = 200
            body = {
                "data": {
                    "getPatientWrapper": {
                        "sleepRecords": {"items": [{"startDate": "2026-11-25", "ahi": 1.3}]}
                    }
                }
            }
        response_options: dict[str, Any] = {}
        # Older supported Home Assistant releases pin an aiohttp without this argument.
        if "stream_writer" in inspect.signature(ClientResponse).parameters:
            response_options["stream_writer"] = SimpleNamespace(output_size=0)
        response = request.response_class(
            request.method,
            request.url,
            writer=None,
            continue100=None,
            timer=None,
            request_info=request.request_info,
            traces=[],
            loop=asyncio.get_running_loop(),
            session=http_session,
            **response_options,
        )
        response.status = status
        response.reason = HTTPStatus(status).phrase
        response._headers = CIMultiDictProxy(CIMultiDict({"Content-Type": "application/json"}))
        response._body = response_bytes if response_bytes is not None else json.dumps(body).encode()
        return response

    async with ClientSession(
        raise_for_status=status_policy if use_callable_policy else True,
        response_class=HassClientResponse,
        middlewares=[graphql],
    ) as http_session:
        client = RESTClient(config_na, http_session)
        client._graphql.country_code = "US"

        (sleep_record,) = await client.get_sleep_records()
        assert sleep_record.native_value("ahi") == 1.3
        assert len(calls) == 2
        assert "apneaIndex" in calls[0]
        assert "apneaIndex" not in calls[1]

        response_body = unrelated_error
        next_client = RESTClient(config_na, http_session)
        next_client._graphql.country_code = "US"
        with pytest.raises(ClientResponseError) as error:
            await next_client.get_sleep_records()
        assert error.value.status == 400
        assert len(calls) == 3

        for body, raw_body in (([], None), (None, b"{")):
            response_body = body
            response_bytes = raw_body
            with pytest.raises(ClientResponseError) as error:
                await next_client.get_sleep_records()
            assert error.value.status == 400

        assert len(calls) == 5
        if use_callable_policy:
            assert [response.status for response in status_policy_calls] == [
                HTTPStatus.OK,
                HTTPStatus.BAD_REQUEST,
                HTTPStatus.BAD_REQUEST,
                HTTPStatus.BAD_REQUEST,
            ]
        else:
            assert not status_policy_calls


async def test_sleep_record_query_propagates_unrelated_graphql_error(
    config_na: MyAirConfig, session: MagicMock
) -> None:
    """Keep errors from legacy Sleep Record fields on the normal error path.

    Args:
        config_na (MyAirConfig): Credentials and region for the simulated client.
        session (MagicMock): HTTP session returning the simulated AppSync response.
    """
    client = RESTClient(config_na, session)
    client._graphql.country_code = "US"
    session.post.return_value = make_mock_aiohttp_context_manager(
        {
            "errors": [
                {
                    "errorType": "ValidationError",
                    "message": "Validation error of type FieldUndefined: Field 'ahi' "
                    "in type 'SleepRecord' is undefined @ 'getPatientWrapper/sleepRecords/items/ahi'",
                }
            ]
        }
    )

    with pytest.raises(HttpProcessingError, match="Field 'ahi'"):
        await client.get_sleep_records()
    session.post.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mock_response", "match_msg"),
    [
        ({"data": {"getPatientWrapper": {}}}, "Error getting Patient Sleep Records"),
        (
            {"data": {"getPatientWrapper": {"sleepRecords": {"items": "notalist"}}}},
            "Returned records is not a list",
        ),
    ],
)
async def test_get_sleep_records_failure_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    mock_response: object,
    match_msg: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sleep-record fetches raise `ParsingError` for malformed payloads.

    Args:
        config_na (MyAirConfig): Client configuration used by the data fetch.
        session (MagicMock): HTTP session stand-in supplied to the client.
        mock_response (object): Malformed GraphQL response payload selected for
            the case.
        match_msg (object): Error-message pattern expected from the malformed
            response.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the GraphQL query.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._graphql.country_code = "US"
    monkeypatch.setattr(client, "_gql_query", AsyncMock(return_value=mock_response))
    with pytest.raises(ParsingError, match=match_msg):
        await client.get_sleep_records()


@pytest.mark.asyncio
async def test_get_sleep_records_raises_parsing_error_for_non_mapping_items(
    config_na: MyAirConfig,
    session: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sleep-record list items must be mappings before model parsing.

    Args:
        config_na (MyAirConfig): Client configuration used by the data fetch.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the GraphQL query.
    """
    client = RESTClient(config_na, session)
    mock_response = {"data": {"getPatientWrapper": {"sleepRecords": {"items": [123]}}}}
    monkeypatch.setattr(client, "_gql_query", AsyncMock(return_value=mock_response))

    with pytest.raises(ParsingError, match="Returned record item is not a mapping"):
        await client.get_sleep_records()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mock_response", "match_msg"),
    [
        ({"data": "not-a-mapping"}, "Error getting User Device Data"),
        ({"data": {"getPatientWrapper": {}}}, "Error getting User Device Data"),
        (
            {"data": {"getPatientWrapper": {"fgDevices": []}}},
            "Error getting User Device Data",
        ),
        (
            {"data": {"getPatientWrapper": {"fgDevices": ["notadict"]}}},
            "Returned data is not a dict",
        ),
        (
            {
                "data": {
                    "getPatientWrapper": {
                        "fgDevices": ["notadict"],
                        "masks": [{"maskCode": "MASK123"}],
                    }
                }
            },
            "Returned data is not a dict",
        ),
    ],
)
async def test_get_user_device_data_failure_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    mock_response: object,
    match_msg: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Device-data fetches raise `ParsingError` for malformed payloads.

    Args:
        config_na (MyAirConfig): Client configuration used by the data fetch.
        session (MagicMock): HTTP session stand-in supplied to the client.
        mock_response (object): Malformed GraphQL response payload selected for
            the case.
        match_msg (object): Error-message pattern expected from the malformed
            response.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the GraphQL query.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._graphql.country_code = "US"
    monkeypatch.setattr(client, "_gql_query", AsyncMock(return_value=mock_response))
    with pytest.raises(ParsingError, match=match_msg):
        await client.get_user_device_data()


@pytest.mark.asyncio
async def test_get_user_device_data_empty_list_is_not_stale_session(
    config_na: MyAirConfig, session: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A present but empty device list remains a non-auth parsing failure.

    Args:
        config_na (MyAirConfig): Client configuration used by the data fetch.
        session (MagicMock): HTTP session stand-in supplied to the client.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the GraphQL query.
    """
    client = RESTClient(config_na, session)
    response = {"data": {"getPatientWrapper": {"fgDevices": []}}}
    monkeypatch.setattr(client, "_gql_query", AsyncMock(return_value=response))

    with pytest.raises(ParsingError) as exc:
        await client.get_user_device_data()

    assert type(exc.value) is ParsingError


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("masks", "expect_warning", "expected_mask"),
    [
        ([{"maskCode": "MASK123"}], False, "MASK123"),
        ([{"maskCode": ""}], False, None),
        ([{}, {"maskCode": "MASK123"}], False, "MASK123"),
        ([{"maskCode": ""}, {"maskCode": "MASK123"}], False, "MASK123"),
        ([], True, None),
        ("not-a-list", True, None),
        ([123], True, None),
        ([{}], True, None),
        ([{"maskCode": 123}], True, None),
    ],
)
async def test_get_user_device_data_masks_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    masks: object,
    expect_warning: object,
    expected_mask: object,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Device-data mask handling preserves valid masks and warns on misses.

    Args:
        config_na (MyAirConfig): Client configuration used by the data fetch.
        session (MagicMock): HTTP session stand-in supplied to the client.
        masks (object): Mask payload selected to exercise valid and missing
            mask-code handling.
        expect_warning (object): Whether the selected mask payload should log a
            warning.
        expected_mask (object): Mask code expected in the resulting device data.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for the GraphQL query.
        caplog (pytest.LogCaptureFixture): Captured logs used to inspect mask
            warnings.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "access"
    client._graphql.country_code = "US"

    device = {"serialNumber": "12345"}
    mock_response = {"data": {"getPatientWrapper": {"fgDevices": [device], "masks": masks}}}
    monkeypatch.setattr(client, "_gql_query", AsyncMock(return_value=mock_response))

    with caplog.at_level(logging.WARNING):
        result = await client.get_user_device_data()

    if expect_warning:
        assert "Error getting User Mask Data" in caplog.text
    else:
        assert "Error getting User Mask Data" not in caplog.text

    if expected_mask:
        assert result.raw["maskCode"] == expected_mask
    else:
        assert "maskCode" not in result.raw


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("cookie_headers", "expected_extract_arg"),
    [
        (["DT=token; Path=/;"], ["DT=token; Path=/;"]),
        ([], []),
    ],
)
async def test_get_initial_dt_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    cookie_headers: list[str],
    expected_extract_arg: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Initial DT extraction handles present and missing cookie headers.

    Args:
        config_na (MyAirConfig): Client configuration used by the auth flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        cookie_headers (list[str]): Initial response cookie headers selected for
            the extraction case.
        expected_extract_arg (object): Cookie headers expected by the extraction
            helper.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for cookie extraction.
    """
    client = RESTClient(config_na, session)
    mock_headers = MagicMock()
    mock_headers.getall = MagicMock(return_value=cookie_headers)
    mock_response = MagicMock()
    mock_response.headers = mock_headers

    session.get.return_value = make_mock_aiohttp_context_manager(mock_response)
    mock_extract = AsyncMock()
    monkeypatch.setattr(client._auth, "_extract_and_update_cookies", mock_extract)
    await client._auth._get_initial_dt()
    session.get.assert_called_once()
    mock_extract.assert_called_once_with(expected_extract_arg)


@pytest.mark.asyncio
async def test_resmed_response_error_check_not_bad_request() -> None:
    """Non-matching response errors do not become incomplete-account failures."""
    # Prepare a fake response and error dict
    resp_dict = {
        "errors": [{"errorInfo": {"errorType": "someOtherType", "errorCode": "someOtherCode"}}]
    }
    response = MagicMock(spec=ClientResponse)
    response.status = 400
    response.headers = CIMultiDict()

    # Should raise HttpProcessingError, not IncompleteAccountError
    with pytest.raises(HttpProcessingError) as exc:
        await MyAirAuthSession.resmed_response_error_check("gql_query", response, resp_dict)
    # Ensure the error message does not mention onboardingFlowInProgress or equipmentNotAssigned
    assert "onboardingFlowInProgress" not in str(exc.value)
    assert "equipmentNotAssigned" not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "authn_dict",
    [
        {
            "status": "MFA_REQUIRED",
            "stateToken": "token123",
        },
        {
            "status": "MFA_REQUIRED",
            "stateToken": "token123",
            "_embedded": None,
        },
        {
            "status": "MFA_REQUIRED",
            "stateToken": "token123",
            "_embedded": {"factors": [{"id": "", "_links": {"verify": {"href": ""}}}]},
        },
        {
            "status": "MFA_REQUIRED",
            "stateToken": "token123",
            "_embedded": {"factors": [{"id": 123, "_links": {"verify": {"href": 456}}}]},
        },
    ],
)
async def test_authn_check_uses_region_mfa_defaults_for_malformed_factor_metadata(
    authn_dict: object, session: MagicMock, config_na: MyAirConfig
) -> None:
    """Auth checks fall back to regional MFA metadata when Okta omits factor details.

    Args:
        authn_dict (object): MFA-required payload with malformed factor metadata.
        session (MagicMock): HTTP session stand-in supplied to the auth session.
        config_na (MyAirConfig): Base client configuration for regional defaults.
    """
    # MyAirConfig is a NamedTuple (immutable) so use _replace to change device_token
    config = config_na._replace(device_token=None)
    client = RESTClient(config, session)

    # Patch session.post to return a mock response with .json() returning authn_dict
    mock_response = make_mock_aiohttp_response(json_value=authn_dict)
    session.post.return_value = make_mock_aiohttp_context_manager(mock_response)

    result = await client._auth._authn_check()
    assert client._auth.email_factor_id == client._auth.region_config.email_factor_id
    assert client._auth.mfa_url == client._auth.region_config.mfa_url(
        client._auth.region_config.email_factor_id
    )
    assert result == "MFA_REQUIRED"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("returned_token", "expect_log", "expect_change"),
    [
        ("abc123", False, False),
        ("newtoken456", True, True),
    ],
)
async def test_get_access_token_token_change_and_logging(
    config_na: MyAirConfig,
    session: MagicMock,
    caplog: pytest.LogCaptureFixture,
    returned_token: object,
    expect_log: object,
    expect_change: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Token rotation logging distinguishes unchanged and updated access tokens.

    Args:
        config_na (MyAirConfig): Client configuration used by the OAuth flow.
        session (MagicMock): HTTP session stand-in supplied to the client.
        caplog (pytest.LogCaptureFixture): Captured logs used to inspect token
            rotation diagnostics.
        returned_token (object): Access token returned by the token endpoint.
        expect_log (object): Whether the changed-token case should log an update.
        expect_change (object): Whether the client token should be replaced.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    # MyAirConfig is a NamedTuple (immutable) so create a modified copy
    config = config_na._replace(device_token=None)
    client = RESTClient(config, session)

    # Set up the client with an existing access token
    client._auth.access_token = "abc123"

    # Patch the GET to authorize_url to return a location header with a code
    headers = MagicMock()
    headers.get.return_value = "https://redirect#code=thecode"
    headers.getall.return_value = []
    mock_code_res = make_mock_aiohttp_response(json_value=None, headers=headers)
    session.get.return_value = make_mock_aiohttp_context_manager(mock_code_res)

    # Patch the POST to token_url to return a token_dict with the parametrized access_token
    mock_token_res = make_mock_aiohttp_response(
        json_value={"access_token": returned_token, "id_token": "idtoken"}
    )
    session.post.return_value = make_mock_aiohttp_context_manager(mock_token_res)

    # Patch error check to do nothing and always capture INFO logs
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    with caplog.at_level(logging.INFO):
        await client._auth._get_access_token()

    # Assert token updated only when expected
    expected_token = "abc123" if not expect_change else returned_token
    assert client._auth.access_token == expected_token

    # Ensure logging behavior matches expectation
    if expect_log:
        assert "Obtained new access token" in caplog.text
    else:
        assert "Obtained new access token" not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method_name", "session_method", "response_json", "expected"),
    [
        ("_is_access_token_active", "post", {"active": True}, True),
        ("_is_access_token_active", "post", {"active": False}, False),
        ("is_email_verified", "get", {"email_verified": True}, True),
        ("is_email_verified", "get", {"email_verified": False}, False),
    ],
)
async def test_status_helpers_variants(
    config_na: MyAirConfig,
    session: MagicMock,
    method_name: object,
    session_method: object,
    response_json: object,
    expected: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Small auth endpoint helpers return the expected boolean states.

    Args:
        config_na (MyAirConfig): Client configuration used by the endpoint call.
        session (MagicMock): HTTP session stand-in supplied to the client.
        method_name (object): Auth helper selected by the status case.
        session_method (object): HTTP verb selected for the helper call.
        response_json (object): Endpoint response payload containing the status.
        expected (object): Boolean result expected from the helper.
        monkeypatch (pytest.MonkeyPatch): Patching fixture for response checks.
    """
    client = RESTClient(config_na, session)
    client._auth.access_token = "token"
    mock_res = make_mock_aiohttp_response(json_value=response_json, headers={})
    mock_res.status = 200
    # Attach the context manager as the return value of the appropriate session method
    if session_method == "post":
        session.post.return_value = make_mock_aiohttp_context_manager(mock_res)
    else:
        session.get.return_value = make_mock_aiohttp_context_manager(mock_res)
    monkeypatch.setattr(MyAirAuthSession, "resmed_response_error_check", AsyncMock())
    target = client._auth if method_name == "_is_access_token_active" else client
    result = await getattr(target, method_name)()
    assert result is expected


async def test_is_email_verified_rejects_empty_response(
    config_na: MyAirConfig, session: MagicMock
) -> None:
    """Report an empty email-check reply as a parsing error, which config flows handle.

    Args:
        config_na (MyAirConfig): Client configuration used by the request.
        session (MagicMock): HTTP session stand-in supplied to the client.
    """
    session.get = MagicMock(return_value=make_mock_aiohttp_context_manager(None))

    with pytest.raises(ParsingError):
        await RESTClient(config_na, session).is_email_verified()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("resp_dict", "expected_substring"),
    [
        ({"errors": [{"message": "custom error message"}]}, "custom error message"),
        ({"errors": [{"foo": "bar"}]}, "'foo': 'bar'"),
        ({"errors": [{"errorInfo": None}]}, "Unable to parse error message"),
    ],
)
async def test_resmed_response_error_check_parsing_variants(
    resp_dict: dict[str, object], expected_substring: object
) -> None:
    """Response-error parsing falls back cleanly across malformed payloads.

    Args:
        resp_dict (dict[str, object]): Error payload shape selected for parsing.
        expected_substring (object): Message fragment expected in the raised
            processing error.
    """
    response = MagicMock(spec=ClientResponse)
    response.status = 400
    response.headers = CIMultiDict()

    with pytest.raises(HttpProcessingError) as exc:
        await MyAirAuthSession.resmed_response_error_check("any_step", response, resp_dict)
    assert expected_substring in str(exc.value)
