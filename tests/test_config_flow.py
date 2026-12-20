"""Config-flow tests run through Home Assistant's flow manager with real entries."""

from collections.abc import Iterator
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aiohttp import ClientError
from aiohttp.http_exceptions import HttpProcessingError
from homeassistant.config_entries import (
    SOURCE_REAUTH,
    SOURCE_RECONFIGURE,
    SOURCE_USER,
    ConfigFlowResult,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
import pytest

from custom_components.resmed_myair.client.myair_client import (
    AuthenticationError,
    IncompleteAccountError,
    MyAirConfig,
    ParsingError,
    ServiceUnavailableError,
)
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import (
    AUTH_NEEDS_MFA,
    AUTHN_SUCCESS,
    CONF_DEVICE_TOKEN,
    CONF_PASSWORD,
    CONF_REGION,
    CONF_USER_NAME,
    CONF_VERIFICATION_CODE,
    DOMAIN,
    REGION_EU,
    REGION_NA,
)
from custom_components.resmed_myair.models import MyAirDevice
from tests.common import MockConfigEntry

TRANSLATIONS_PATH = Path(__file__).parents[1] / "custom_components/resmed_myair/translations"
_LOGIN_STEPS = {
    SOURCE_USER: "user",
    SOURCE_REAUTH: "reauth_confirm",
    SOURCE_RECONFIGURE: "reconfigure",
}
_MFA_STEPS = {
    SOURCE_USER: "verify_mfa",
    SOURCE_REAUTH: "reauth_verify_mfa",
    SOURCE_RECONFIGURE: "reconfigure_verify_mfa",
}
_STORED_DATA = {
    CONF_USER_NAME: "old@example.com",
    CONF_PASSWORD: "old-password",
    CONF_REGION: REGION_NA,
    CONF_DEVICE_TOKEN: "old-token",
}

pytestmark = pytest.mark.usefixtures("enable_custom_integrations")
every_source = pytest.mark.parametrize("source", list(_LOGIN_STEPS))
update_sources = pytest.mark.parametrize("source", [SOURCE_REAUTH, SOURCE_RECONFIGURE])
login_or_mfa = pytest.mark.parametrize("mfa", [False, True], ids=["login", "mfa"])


@pytest.fixture
def myair() -> Iterator[SimpleNamespace]:
    """Simulate a myAir account that accepts every login, and entry setup.

    Yields:
        SimpleNamespace: Mocks for each client method and for entry setup.
    """
    device = MyAirDevice.from_api(
        {
            "serialNumber": "SN123",
            "fgDeviceManufacturerName": "ResMed",
            "localizedName": "Bedroom CPAP",
        }
    )
    with (
        patch.object(RESTClient, "connect", autospec=True, return_value=AUTHN_SUCCESS) as connect,
        patch.object(
            RESTClient, "verify_mfa_and_get_access_token", return_value=AUTHN_SUCCESS
        ) as verify_mfa,
        patch.object(RESTClient, "get_user_device_data", return_value=device) as get_device,
        patch.object(
            RESTClient, "is_email_verified", autospec=True, return_value=True
        ) as is_email_verified,
        patch.object(RESTClient, "device_token", "new-token"),
        patch("custom_components.resmed_myair.async_setup_entry", return_value=True) as setup_entry,
    ):
        yield SimpleNamespace(
            connect=connect,
            verify_mfa=verify_mfa,
            get_device=get_device,
            is_email_verified=is_email_verified,
            setup_entry=setup_entry,
        )


def _add_entry(hass: HomeAssistant, unique_id: str | None = "SN123") -> MockConfigEntry:
    """Add an existing myAir entry to Home Assistant.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the entry.
        unique_id (str | None): Configured serial, or ``None`` for a legacy entry.

    Returns:
        MockConfigEntry: Entry that reauth or reconfigure can update.
    """
    entry = MockConfigEntry(
        domain=DOMAIN, data=_STORED_DATA, unique_id=unique_id, version=2, minor_version=2
    )
    entry.add_to_hass(hass)
    return entry


async def _submit(
    hass: HomeAssistant,
    myair: SimpleNamespace,
    source: str,
    entry: MockConfigEntry | None = None,
    *,
    mfa: bool = False,
) -> ConfigFlowResult:
    """Start a flow and submit new credentials, then the MFA code when required.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        source (str): Flow source: user, reauth, or reconfigure.
        entry (MockConfigEntry | None): Entry being updated; added when not given.
        mfa (bool): Whether myAir asks for an MFA code after the login.

    Returns:
        ConfigFlowResult: Result of the last submitted form.
    """
    flows = hass.config_entries.flow
    credentials = {CONF_USER_NAME: "new@example.com", CONF_PASSWORD: "new-password"}
    if source != SOURCE_REAUTH:
        credentials[CONF_REGION] = REGION_EU
    if source == SOURCE_USER:
        form = await flows.async_init(DOMAIN, context={"source": source})
    else:
        entry = entry or _add_entry(hass)
        start = entry.start_reauth_flow if source == SOURCE_REAUTH else entry.start_reconfigure_flow
        form = await start(hass)
    assert (form["step_id"], form["errors"]) == (_LOGIN_STEPS[source], {})

    if mfa:
        myair.connect.return_value = AUTH_NEEDS_MFA
    result = await flows.async_configure(form["flow_id"], credentials)
    if mfa:
        assert (result["step_id"], result["errors"]) == (_MFA_STEPS[source], {})
        result = await flows.async_configure(form["flow_id"], {CONF_VERIFICATION_CODE: "123456"})
        myair.verify_mfa.assert_awaited_once_with("123456")
    await hass.async_block_till_done()
    return result


@pytest.mark.parametrize("language", ["de", "en", "es", "fr"])
def test_config_flow_abort_reasons_have_translations(language: str) -> None:
    """Translate every reason a flow can abort with.

    Args:
        language (str): Translation language code.
    """
    translations = json.loads((TRANSLATIONS_PATH / f"{language}.json").read_text())

    for reason in (
        "already_configured",
        "incomplete_account",
        "incomplete_account_verify_email",
        "reauth_successful",
        "reconfigure_successful",
        "wrong_account",
    ):
        assert translations["config"]["abort"][reason]


@login_or_mfa
async def test_setup_creates_entry(hass: HomeAssistant, myair: SimpleNamespace, mfa: bool) -> None:
    """Create an entry for the account's device without storing the MFA code.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        mfa (bool): Whether myAir asks for an MFA code.
    """
    result = await _submit(hass, myair, SOURCE_USER, mfa=mfa)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = result["result"]
    assert (entry.title, entry.unique_id) == ("ResMed-Bedroom CPAP", "SN123")
    assert entry.data == {
        CONF_USER_NAME: "new@example.com",
        CONF_PASSWORD: "new-password",
        CONF_REGION: REGION_EU,
        CONF_DEVICE_TOKEN: "new-token",
    }
    # The initial login may trigger an MFA email; later refreshes may not.
    assert myair.connect.call_args.kwargs == {"initial": True}


@login_or_mfa
async def test_setup_rejects_configured_device(
    hass: HomeAssistant, myair: SimpleNamespace, mfa: bool
) -> None:
    """Keep the existing entry when its device is added a second time.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        mfa (bool): Whether myAir asks for an MFA code.
    """
    entry = _add_entry(hass)

    result = await _submit(hass, myair, SOURCE_USER, mfa=mfa)

    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "already_configured")
    assert hass.config_entries.async_entries(DOMAIN) == [entry]
    assert entry.data == _STORED_DATA
    myair.setup_entry.assert_not_awaited()


@pytest.mark.parametrize("unique_id", ["SN123", None], ids=["same-device", "legacy-entry"])
@login_or_mfa
@update_sources
async def test_update_saves_credentials_and_reloads(
    hass: HomeAssistant,
    myair: SimpleNamespace,
    source: str,
    mfa: bool,
    unique_id: str | None,
) -> None:
    """Save new credentials, fill in a legacy entry's serial, and reload the entry.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        source (str): Flow source updating the entry.
        mfa (bool): Whether myAir asks for an MFA code.
        unique_id (str | None): Serial stored before the update.
    """
    entry = _add_entry(hass, unique_id)

    result = await _submit(hass, myair, source, entry, mfa=mfa)

    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, f"{source}_successful")
    region = REGION_NA if source == SOURCE_REAUTH else REGION_EU
    assert entry.unique_id == "SN123"
    assert entry.data == {
        CONF_USER_NAME: "new@example.com",
        CONF_PASSWORD: "new-password",
        CONF_REGION: region,
        CONF_DEVICE_TOKEN: "new-token",
    }
    # The remembered token is sent with the new credentials to avoid another MFA prompt.
    client = myair.connect.call_args.args[0]
    assert client._config == MyAirConfig("new@example.com", "new-password", region, "old-token")
    myair.setup_entry.assert_awaited_once()


@login_or_mfa
@update_sources
async def test_update_rejects_another_device(
    hass: HomeAssistant, myair: SimpleNamespace, source: str, mfa: bool
) -> None:
    """Leave the entry unchanged when the account reports a different device.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        source (str): Flow source updating the entry.
        mfa (bool): Whether myAir asks for an MFA code.
    """
    entry = _add_entry(hass, "SN999")

    result = await _submit(hass, myair, source, entry, mfa=mfa)

    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "wrong_account")
    assert (entry.unique_id, entry.data) == ("SN999", _STORED_DATA)
    myair.setup_entry.assert_not_awaited()


async def test_reconfigure_legacy_entry_rejects_serial_of_another_entry(
    hass: HomeAssistant, myair: SimpleNamespace
) -> None:
    """Keep a legacy entry unchanged when its device already has its own entry.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
    """
    _add_entry(hass)
    legacy = _add_entry(hass, unique_id=None)

    result = await _submit(hass, myair, SOURCE_RECONFIGURE, legacy)

    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "already_configured")
    assert (legacy.unique_id, legacy.data) == (None, _STORED_DATA)


@pytest.mark.parametrize("missing_serial", [False, True], ids=["rejected", "missing-serial"])
@login_or_mfa
@every_source
async def test_failed_login_keeps_form_open(
    hass: HomeAssistant, myair: SimpleNamespace, source: str, mfa: bool, missing_serial: bool
) -> None:
    """Show the active form again when a login fails or returns no device serial.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        source (str): Flow source submitting the login.
        mfa (bool): Whether the failure follows the MFA code instead of the password.
        missing_serial (bool): Whether the login succeeds but the device has no serial.
    """
    if missing_serial:
        myair.get_device.return_value = MyAirDevice.from_api({"localizedName": "CPAP"})
    else:
        (myair.verify_mfa if mfa else myair.connect).side_effect = AuthenticationError("rejected")

    result = await _submit(hass, myair, source, mfa=mfa)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == (_MFA_STEPS if mfa else _LOGIN_STEPS)[source]
    assert result["errors"] == {"base": "mfa_error" if mfa else "authentication_error"}


@pytest.mark.parametrize(
    "error",
    [ParsingError("unreadable"), HttpProcessingError(), ServiceUnavailableError("maintenance")],
    ids=lambda error: type(error).__name__,
)
async def test_login_request_errors_keep_form_open(
    hass: HomeAssistant, myair: SimpleNamespace, error: Exception
) -> None:
    """Let the user retry after myAir fails to answer the login.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        error (Exception): Failure raised by the myAir client.
    """
    myair.connect.side_effect = error

    result = await _submit(hass, myair, SOURCE_USER)

    assert (result["step_id"], result["errors"]) == ("user", {"base": "authentication_error"})


@login_or_mfa
@every_source
async def test_incomplete_account_names_unverified_email(
    hass: HomeAssistant, myair: SimpleNamespace, source: str, mfa: bool
) -> None:
    """Tell the user to verify their email when that is why the account is incomplete.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        source (str): Flow source submitting the login.
        mfa (bool): Whether myAir asks for an MFA code.
    """
    myair.get_device.side_effect = IncompleteAccountError("onboarding")
    myair.is_email_verified.return_value = False

    result = await _submit(hass, myair, source, mfa=mfa)

    assert (result["type"], result["reason"]) == (
        FlowResultType.ABORT,
        "incomplete_account_verify_email",
    )


@pytest.mark.parametrize(
    "email_check",
    [
        [True],
        ParsingError("unreadable"),
        ClientError("transport failure"),
        TimeoutError("timed out"),
    ],
    ids=["verified", "unreadable-check", "failed-check", "timed-out-check"],
)
@login_or_mfa
async def test_incomplete_account_without_unverified_email(
    hass: HomeAssistant, myair: SimpleNamespace, mfa: bool, email_check: list[bool] | Exception
) -> None:
    """Report only unfinished setup unless myAir confirms the email is unverified.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        mfa (bool): Whether myAir asks for an MFA code.
        email_check (list[bool] | Exception): Outcome of the email-verification request.
    """
    myair.get_device.side_effect = IncompleteAccountError("onboarding")
    myair.is_email_verified.side_effect = email_check

    result = await _submit(hass, myair, SOURCE_USER, mfa=mfa)

    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, "incomplete_account")
    myair.is_email_verified.assert_awaited_once()


@every_source
async def test_incomplete_account_after_retry_checks_the_current_login(
    hass: HomeAssistant, myair: SimpleNamespace, source: str
) -> None:
    """Check the email of the account that just logged in, not an earlier attempt's.

    Args:
        hass (HomeAssistant): Home Assistant instance running the flow.
        myair (SimpleNamespace): Simulated myAir account.
        source (str): Flow source submitting the logins.
    """
    # A device without a serial number returns the first login to its form.
    myair.get_device.side_effect = [
        MyAirDevice.from_api({}),
        IncompleteAccountError("onboarding"),
    ]
    myair.is_email_verified.return_value = False
    form = await _submit(hass, myair, source)
    assert form["errors"] == {"base": "authentication_error"}
    credentials = {CONF_USER_NAME: "other@example.com", CONF_PASSWORD: "other-password"}
    if source != SOURCE_REAUTH:
        credentials[CONF_REGION] = REGION_EU

    result = await hass.config_entries.flow.async_configure(form["flow_id"], credentials)

    assert (result["type"], result["reason"]) == (
        FlowResultType.ABORT,
        "incomplete_account_verify_email",
    )
    client = myair.connect.await_args.args[0]
    assert client._config.username == "other@example.com"
    myair.is_email_verified.assert_awaited_once_with(client)
