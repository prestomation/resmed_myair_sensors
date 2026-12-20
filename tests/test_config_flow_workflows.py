"""Workflow-level config-flow tests for setup and reauth paths."""

from unittest.mock import AsyncMock, MagicMock, patch

from aiohttp import ClientError
from homeassistant.config_entries import SOURCE_REAUTH, SOURCE_RECONFIGURE, SOURCE_USER
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
import pytest

from custom_components.resmed_myair import config_flow
from custom_components.resmed_myair.client.myair_client import IncompleteAccountError
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.config_flow import (
    AUTHN_SUCCESS,
    CONF_DEVICE_TOKEN,
    CONF_PASSWORD,
    CONF_REGION,
    CONF_USER_NAME,
    CONF_VERIFICATION_CODE,
    REGION_EU,
    REGION_NA,
    MyAirConfigFlow,
)
from custom_components.resmed_myair.const import DOMAIN
from custom_components.resmed_myair.models import MyAirDevice
from tests.common import MockConfigEntry


@pytest.fixture(autouse=True)
def configure_hass(enable_custom_integrations: None) -> None:
    """Use the real Home Assistant config-entry manager.

    Args:
        enable_custom_integrations (None): Allow loading the custom component.
    """


def _device(serial_number: str = "SN123") -> MyAirDevice:
    """Return a typed myAir device for config-flow workflow tests.

    Args:
        serial_number (str): Device serial number returned by the fake myAir API.

    Returns:
        MyAirDevice: Device model used by setup and reauth flow assertions.
    """
    return MyAirDevice.from_api(
        {
            "serialNumber": serial_number,
            "fgDeviceManufacturerName": "ResMed",
            "localizedName": "Bedroom CPAP",
        }
    )


def _flow(hass: MagicMock, context: dict[str, str] | None = None) -> MyAirConfigFlow:
    """Create a config flow bound to the test Home Assistant instance.

    Args:
        hass (MagicMock): Test Home Assistant instance.
        context (dict[str, str] | None): Optional config-flow context.

    Returns:
        MyAirConfigFlow: Configured myAir config flow.
    """
    flow = MyAirConfigFlow()
    flow.hass = hass
    flow.context = context or {}
    return flow


@pytest.mark.asyncio
async def test_initial_setup_mfa_workflow_sets_unique_id_and_persists_token(
    hass: MagicMock,
    myair_client: RESTClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify initial setup carries login state through MFA and registers the device serial.

    Args:
        hass (MagicMock): Home Assistant double used for config-entry operations.
        myair_client (RESTClient): Client carrying MFA state and the remembered token.
        monkeypatch (pytest.MonkeyPatch): Patch manager for setup and MFA helpers.
    """
    myair_client.device_token = "remembered-device-token"
    get_device = AsyncMock(return_value=("MFA_REQUIRED", None, myair_client))
    get_mfa_device = AsyncMock(return_value=(AUTHN_SUCCESS, _device()))
    monkeypatch.setattr(config_flow, "get_device", get_device)
    monkeypatch.setattr(config_flow, "get_mfa_device", get_mfa_device)
    hass.config_entries.async_entry_for_domain_unique_id = MagicMock(return_value=None)
    flow = _flow(hass)
    flow.async_set_unique_id = AsyncMock(wraps=flow.async_set_unique_id)

    mfa_form = await flow.async_step_user(
        {
            CONF_USER_NAME: "user@example.com",
            CONF_PASSWORD: "initial-password",
            CONF_REGION: REGION_EU,
        }
    )
    result = await flow.async_step_verify_mfa({CONF_VERIFICATION_CODE: "123456"})

    assert mfa_form["type"] == "form"
    assert mfa_form["step_id"] == "verify_mfa"
    assert result["type"] == "create_entry"
    assert result["title"] == "ResMed-Bedroom CPAP"
    assert result["data"] == {
        CONF_USER_NAME: "user@example.com",
        CONF_PASSWORD: "initial-password",
        CONF_REGION: REGION_EU,
        CONF_DEVICE_TOKEN: "remembered-device-token",
    }
    get_device.assert_awaited_once_with(
        hass,
        "user@example.com",
        "initial-password",
        REGION_EU,
        None,
    )
    get_mfa_device.assert_awaited_once_with(myair_client, "123456")
    flow.async_set_unique_id.assert_awaited_once_with("SN123")


@pytest.mark.asyncio
async def test_reauth_mfa_workflow_updates_entry_and_reloads(
    hass: MagicMock,
    myair_client: RESTClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify reauth carries stored data through confirm, MFA, update, and reload.

    Args:
        hass (MagicMock): Home Assistant double used for entry lookup and updates.
        myair_client (RESTClient): Client carrying the replacement remembered token.
        monkeypatch (pytest.MonkeyPatch): Patch manager for setup and MFA helpers.
    """
    entry_data = {
        CONF_USER_NAME: "old@example.com",
        CONF_PASSWORD: "old-password",
        CONF_REGION: REGION_NA,
        CONF_DEVICE_TOKEN: "old-token",
    }
    config_entry = MockConfigEntry(
        domain="resmed_myair",
        title="ResMed-Bedroom CPAP",
        data=entry_data,
        entry_id="existing-entry",
        unique_id="SN123",
        version=2,
    )
    myair_client.device_token = "new-token"
    get_device = AsyncMock(return_value=("MFA_REQUIRED", None, myair_client))
    get_mfa_device = AsyncMock(return_value=(AUTHN_SUCCESS, _device()))
    monkeypatch.setattr(config_flow, "get_device", get_device)
    monkeypatch.setattr(config_flow, "get_mfa_device", get_mfa_device)
    hass.config_entries.async_get_known_entry = MagicMock(return_value=config_entry)
    hass.config_entries.async_update_entry = MagicMock()
    hass.config_entries.async_schedule_reload = MagicMock()
    flow = _flow(hass, {"source": SOURCE_REAUTH, "entry_id": config_entry.entry_id})

    confirm_form = await flow.async_step_reauth(dict(entry_data))
    mfa_form = await flow.async_step_reauth_confirm(
        {
            CONF_USER_NAME: "new@example.com",
            CONF_PASSWORD: "new-password",
        }
    )
    result = await flow.async_step_reauth_verify_mfa({CONF_VERIFICATION_CODE: "654321"})

    assert confirm_form["type"] == "form"
    assert confirm_form["step_id"] == "reauth_confirm"
    assert mfa_form["type"] == "form"
    assert mfa_form["step_id"] == "reauth_verify_mfa"
    assert result["type"] == "abort"
    assert result["reason"] == "reauth_successful"
    get_device.assert_awaited_once_with(
        hass,
        "new@example.com",
        "new-password",
        REGION_NA,
        "old-token",
    )
    get_mfa_device.assert_awaited_once_with(myair_client, "654321")
    _, kwargs = hass.config_entries.async_update_entry.call_args
    assert kwargs["entry"] is config_entry
    assert kwargs["data"] == {
        CONF_USER_NAME: "new@example.com",
        CONF_PASSWORD: "new-password",
        CONF_REGION: REGION_NA,
        CONF_DEVICE_TOKEN: "new-token",
    }
    hass.config_entries.async_schedule_reload.assert_called_once_with("existing-entry")


@pytest.mark.asyncio
async def test_reconfigure_mfa_workflow_updates_entry_and_reloads(
    hass: MagicMock,
    myair_client: RESTClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify reconfigure carries updated setup data through MFA, update, and reload.

    Args:
        hass (MagicMock): Home Assistant double used for entry lookup and updates.
        myair_client (RESTClient): Client carrying the replacement remembered token.
        monkeypatch (pytest.MonkeyPatch): Patch manager for setup and MFA helpers.
    """
    entry_data = {
        CONF_USER_NAME: "old@example.com",
        CONF_PASSWORD: "old-password",
        CONF_REGION: REGION_NA,
        CONF_DEVICE_TOKEN: "old-token",
    }
    config_entry = MockConfigEntry(
        domain="resmed_myair",
        title="ResMed-Bedroom CPAP",
        data=entry_data,
        entry_id="existing-entry",
        unique_id="SN123",
        version=2,
    )
    myair_client.device_token = "new-token"
    get_device = AsyncMock(return_value=("MFA_REQUIRED", None, myair_client))
    get_mfa_device = AsyncMock(return_value=(AUTHN_SUCCESS, _device()))
    monkeypatch.setattr(config_flow, "get_device", get_device)
    monkeypatch.setattr(config_flow, "get_mfa_device", get_mfa_device)
    hass.config_entries.async_get_known_entry = MagicMock(return_value=config_entry)
    hass.config_entries.async_update_entry = MagicMock()
    hass.config_entries.async_schedule_reload = MagicMock()
    flow = _flow(hass, {"source": SOURCE_RECONFIGURE, "entry_id": config_entry.entry_id})

    mfa_form = await flow.async_step_reconfigure(
        {
            CONF_USER_NAME: "new@example.com",
            CONF_PASSWORD: "new-password",
            CONF_REGION: REGION_EU,
        }
    )
    result = await flow.async_step_reconfigure_verify_mfa({CONF_VERIFICATION_CODE: "654321"})

    assert mfa_form["type"] == "form"
    assert mfa_form["step_id"] == "reconfigure_verify_mfa"
    assert result["type"] == "abort"
    assert result["reason"] == "reconfigure_successful"
    get_device.assert_awaited_once_with(
        hass,
        "new@example.com",
        "new-password",
        REGION_EU,
        "old-token",
    )
    get_mfa_device.assert_awaited_once_with(myair_client, "654321")
    _, kwargs = hass.config_entries.async_update_entry.call_args
    assert kwargs["entry"] is config_entry
    assert kwargs["data"] == {
        CONF_USER_NAME: "new@example.com",
        CONF_PASSWORD: "new-password",
        CONF_REGION: REGION_EU,
        CONF_DEVICE_TOKEN: "new-token",
    }
    hass.config_entries.async_schedule_reload.assert_called_once_with("existing-entry")


@pytest.mark.parametrize("source", [SOURCE_USER, SOURCE_REAUTH, SOURCE_RECONFIGURE])
@pytest.mark.parametrize(
    ("earlier_login", "email_check", "reason"),
    [
        (False, [False], "incomplete_account_verify_email"),
        (False, [True], "incomplete_account"),
        (False, ClientError("unavailable"), "incomplete_account"),
        (True, [False], "incomplete_account_verify_email"),
    ],
    ids=["unverified", "verified", "check_failed", "unverified_after_retry"],
)
async def test_incomplete_account_without_mfa_checks_current_login_email(
    hass: HomeAssistant,
    source: str,
    earlier_login: bool,
    email_check: list[bool] | ClientError,
    reason: str,
) -> None:
    """Choose the abort reason from the account that just logged in, not an earlier attempt.

    Args:
        hass (HomeAssistant): Home Assistant instance running the real flow manager.
        source (str): Flow source submitting the login.
        earlier_login (bool): Whether another account's login failed first in the same flow.
        email_check (list[bool] | ClientError): Outcome of the email-verification request.
        reason (str): Expected abort reason.
    """
    credentials = {CONF_USER_NAME: "user@example.com", CONF_PASSWORD: "password"}
    entry_data = {**credentials, CONF_REGION: REGION_NA}
    context = {"source": source}
    if source != SOURCE_USER:
        entry = MockConfigEntry(domain=DOMAIN, data=entry_data, unique_id="SN123", version=2)
        entry.add_to_hass(hass)
        context["entry_id"] = entry.entry_id
    if source != SOURCE_REAUTH:
        credentials[CONF_REGION] = REGION_NA
    # A device without a serial number returns the earlier login to its form.
    earlier_devices = [MyAirDevice.from_api({})] if earlier_login else []

    with (
        patch.object(RESTClient, "connect", autospec=True, return_value=AUTHN_SUCCESS) as connect,
        patch.object(
            RESTClient,
            "get_user_device_data",
            side_effect=[*earlier_devices, IncompleteAccountError("onboarding")],
        ),
        patch.object(
            RESTClient, "is_email_verified", autospec=True, side_effect=email_check
        ) as is_email_verified,
    ):
        form = await hass.config_entries.flow.async_init(
            DOMAIN, context=context, data=entry_data if source == SOURCE_REAUTH else None
        )
        if earlier_login:
            form = await hass.config_entries.flow.async_configure(
                form["flow_id"], credentials | {CONF_USER_NAME: "earlier@example.com"}
            )
            assert form["errors"] == {"base": "authentication_error"}
        result = await hass.config_entries.flow.async_configure(form["flow_id"], credentials)

    assert (result["type"], result["reason"]) == (FlowResultType.ABORT, reason)
    is_email_verified.assert_awaited_once_with(connect.await_args.args[0])
