"""Home Assistant workflow tests for sensors when myAir refreshes fail or lack data."""

from datetime import timedelta
from unittest.mock import AsyncMock, patch

from aiohttp import ClientConnectionError
from homeassistant.config_entries import SOURCE_REAUTH
from homeassistant.const import STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
import pytest

from custom_components.resmed_myair.client.graphql import MyAirGraphQLClient
from custom_components.resmed_myair.client.myair_client import (
    AuthenticationError,
    ParsingError,
    ServiceUnavailableError,
)
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import (
    CONF_PASSWORD,
    CONF_REGION,
    CONF_USER_NAME,
    DOMAIN,
    REGION_NA,
)
from custom_components.resmed_myair.models import MyAirDevice, MyAirSleepRecord
from tests.common import MockConfigEntry

_DATE = "2026-01-08"
_DEVICE = MyAirDevice.from_api(
    {"serialNumber": "SN123", "lastSleepDataReportTime": "2026-01-09T06:00:00+00:00"}
)
_RECORD = MyAirSleepRecord.from_api(
    {
        "startDate": _DATE,
        "totalUsage": 420,
        "ahi": 0.6,
        "apneaIndex": 0.1,
        "hypopneaIndex": 0.2,
        "maskPairCount": 2,
        "leakPercentile": 4,
        "sleepScore": 90,
        "usageScore": 60,
        "leakScore": 20,
        "ahiScore": 5,
        "maskScore": 5,
    }
)
_TIMELINE = {
    "data": {"getPatientWrapper": {"dailyTherapyData": [{"date": _DATE, "totalSecondsInApnea": 8}]}}
}


@pytest.fixture(autouse=True)
def configure_hass(enable_custom_integrations: None) -> None:
    """Use the real Home Assistant config-entry manager and registries.

    Args:
        enable_custom_integrations (None): Allow loading the custom component.
    """


async def _load_every_sensor(hass: HomeAssistant) -> MockConfigEntry:
    """Load a myAir entry with every sensor enabled, opt-in ones included.

    Args:
        hass (HomeAssistant): Home Assistant instance.

    Returns:
        MockConfigEntry: Loaded entry.
    """
    entry = MockConfigEntry(
        domain=DOMAIN,
        data={CONF_USER_NAME: "test@example.com", CONF_PASSWORD: "dummy", CONF_REGION: REGION_NA},
        unique_id="SN123",
        version=2,
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    registry = er.async_get(hass)
    for sensor in er.async_entries_for_config_entry(registry, entry.entry_id):
        registry.async_update_entity(sensor.entity_id, disabled_by=None)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    return entry


def _snapshot(
    hass: HomeAssistant, entry: MockConfigEntry
) -> dict[str, tuple[str, dict[str, object]]]:
    """Read the state and attributes of every sensor registered for an entry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        entry (MockConfigEntry): Entry that owns the sensors.

    Returns:
        dict[str, tuple[str, dict[str, object]]]: State and attributes by entity ID.
    """
    snapshot = {}
    for sensor in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id):
        state = hass.states.get(sensor.entity_id)
        assert state is not None
        snapshot[sensor.entity_id] = (state.state, dict(state.attributes))
    return snapshot


@pytest.mark.parametrize(
    ("error", "starts_reauth"),
    [
        (
            ServiceUnavailableError("Maintenance", dt_util.utcnow() + timedelta(hours=2)),
            False,
        ),
        (ClientConnectionError("Network down"), False),
        (AuthenticationError("Login rejected"), True),
    ],
    ids=["planned-outage", "network-error", "login-failure"],
)
async def test_every_sensor_is_unavailable_until_a_refresh_succeeds(
    hass: HomeAssistant, error: Exception, starts_reauth: bool
) -> None:
    """Make every sensor, opt-in ones included, unavailable after a failed refresh.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        error (Exception): Failure raised while connecting to myAir.
        starts_reauth (bool): Whether the failure asks the user to sign in again.
    """
    connect = AsyncMock()
    with (
        patch.object(RESTClient, "connect", connect),
        patch.object(RESTClient, "get_user_device_data", return_value=_DEVICE),
        patch.object(RESTClient, "get_sleep_records", return_value=[_RECORD]),
        patch.object(MyAirGraphQLClient, "query", return_value=_TIMELINE),
    ):
        entry = await _load_every_sensor(hass)
        loaded = _snapshot(hass, entry)
        assert not {STATE_UNAVAILABLE, STATE_UNKNOWN} & {state for state, _ in loaded.values()}

        connect.side_effect = error
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        failed = _snapshot(hass, entry)
        assert {state for state, _ in failed.values()} == {STATE_UNAVAILABLE}
        flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
        assert [flow["context"]["source"] for flow in flows] == [SOURCE_REAUTH] * starts_reauth

        connect.side_effect = None
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert _snapshot(hass, entry) == loaded


async def test_every_sensor_is_unknown_while_a_successful_refresh_lacks_its_data(
    hass: HomeAssistant,
) -> None:
    """Keep every sensor available without a value until myAir returns its data.

    Args:
        hass (HomeAssistant): Home Assistant instance.
    """
    missing = ParsingError("No data")
    with (
        patch.object(RESTClient, "connect"),
        patch.object(RESTClient, "get_user_device_data", side_effect=missing) as device,
        patch.object(RESTClient, "get_sleep_records", side_effect=missing) as records,
        patch.object(MyAirGraphQLClient, "query", return_value=_TIMELINE),
    ):
        entry = await _load_every_sensor(hass)
        assert {state for state, _ in _snapshot(hass, entry).values()} == {STATE_UNKNOWN}

        device.side_effect = records.side_effect = None
        device.return_value = _DEVICE
        records.return_value = [_RECORD]
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        states = {state for state, _ in _snapshot(hass, entry).values()}
        assert not {STATE_UNAVAILABLE, STATE_UNKNOWN} & states
