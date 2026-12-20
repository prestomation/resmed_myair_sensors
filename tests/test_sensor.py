"""Sensor tests for registration, published values, and availability."""

from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

from homeassistant.const import ATTR_UNIT_OF_MEASUREMENT, STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
import pytest

from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import DOMAIN
from custom_components.resmed_myair.models import (
    MyAirCoordinatorData,
    MyAirDevice,
    MyAirSleepRecord,
)
from custom_components.resmed_myair.sensor import MyAirUsageSensor
from tests.common import MockConfigEntry, myair_entry


def _states(hass: HomeAssistant, entry: MockConfigEntry) -> dict[str, tuple[str, str | None]]:
    """Read the state and unit of each of the entry's enabled sensors.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        entry (MockConfigEntry): Entry that owns the sensors.

    Returns:
        dict[str, tuple[str, str | None]]: State and unit keyed by sensor key.
    """
    states = {}
    for item in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id):
        if (state := hass.states.get(item.entity_id)) is not None:
            key = item.unique_id.removeprefix(f"{DOMAIN}_SN123_")
            states[key] = (state.state, state.attributes.get(ATTR_UNIT_OF_MEASUREMENT))
    return states


@pytest.mark.usefixtures("enable_custom_integrations")
async def test_sensors_publish_the_latest_sleep_record(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Register every sensor, keep detail sensors opt-in, and follow the newest record.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the myAir responses.
    """
    older = {"startDate": "2024-06-01", "totalUsage": 60, "ahi": 17, "sleepScore": 10}
    latest = {
        "startDate": "2024-06-02",
        "totalUsage": 120,
        "ahi": 1.8,
        "maskPairCount": 2,
        "leakPercentile": 4.5,
        "sleepScore": 95,
        "apneaIndex": 0.25,
        "hypopneaIndex": 0.5,
        "usageScore": 66,
        "leakScore": 17,
        "ahiScore": 3,
        "maskScore": 4,
    }
    get_sleep_records = AsyncMock()

    def report(*records: dict[str, Any]) -> None:
        """Set the Sleep Records myAir returns at the next refresh.

        Args:
            *records (dict[str, Any]): Raw Sleep Records in response order.
        """
        get_sleep_records.return_value = [MyAirSleepRecord.from_api(record) for record in records]

    report(latest, older)
    device = MyAirDevice.from_api(
        {"serialNumber": "SN123", "lastSleepDataReportTime": "2024-06-02T12:00:00+00:00"}
    )
    monkeypatch.setattr(RESTClient, "connect", AsyncMock())
    monkeypatch.setattr(RESTClient, "get_user_device_data", AsyncMock(return_value=device))
    monkeypatch.setattr(RESTClient, "get_sleep_records", get_sleep_records)
    monkeypatch.setattr(RESTClient, "get_nightly_therapy_timeline", AsyncMock(return_value=None))
    entry = myair_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    default_states = {
        "ahi": ("1.8", "events/h"),
        "maskPairCount": ("2", None),
        "startDate": ("2024-06-02", None),
        "leakPercentile": ("4.5", "L/min"),
        "sleepScore": ("95", None),
        "lastSleepDataReportTime": ("2024-06-02T12:00:00+00:00", None),
        "usage": ("2.0", "h"),
        "mostRecentSleepDate": ("2024-06-02", None),
    }
    assert _states(hass, entry) == default_states

    registry = er.async_get(hass)
    for item in er.async_entries_for_config_entry(registry, entry.entry_id):
        if item.disabled_by is er.RegistryEntryDisabler.INTEGRATION:
            registry.async_update_entity(item.entity_id, disabled_by=None)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _states(hass, entry) == default_states | {
        "apneaIndex": ("0.25", "events/h"),
        "hypopneaIndex": ("0.5", "events/h"),
        "usageScore": ("66", None),
        "leakScore": ("17", None),
        "ahiScore": ("3", None),
        "maskScore": ("4", None),
        "usageAverage7": ("0.43", "h"),
        "usageAverage30": ("0.1", "h"),
        "totalSecondsInApnea": (STATE_UNKNOWN, "s"),
        "nightlyTimeline": ("2024-06-02", None),
    }

    # A night without usage: zero is a value, invalid is unknown, and missing is unavailable.
    report(
        {
            "startDate": "2024-06-03",
            "totalUsage": 0,
            "ahi": 0,
            "maskPairCount": None,
            "apneaIndex": 0,
            "hypopneaIndex": True,
            "usageScore": 0,
            "ahiScore": None,
            "maskScore": True,
        },
        latest,
    )
    await entry.runtime_data.async_refresh()
    states = {key: state for key, (state, _) in _states(hass, entry).items()}
    assert states["startDate"] == "2024-06-03"
    assert states["mostRecentSleepDate"] == "2024-06-02"
    assert [states[key] for key in ("usage", "ahi", "apneaIndex", "usageScore")] == [
        "0.0",
        "0",
        "0",
        "0",
    ]
    assert {states[key] for key in ("maskPairCount", "hypopneaIndex", "ahiScore", "maskScore")} == {
        STATE_UNKNOWN
    }
    assert {states[key] for key in ("leakScore", "sleepScore")} == {STATE_UNAVAILABLE}

    report()
    await entry.runtime_data.async_refresh()
    states = {key: state for key, (state, _) in _states(hass, entry).items()}
    assert {states[key] for key in ("ahi", "usage", "startDate", "mostRecentSleepDate")} == {
        STATE_UNAVAILABLE
    }


@pytest.mark.parametrize(
    ("record", "available", "hours"),
    [({}, False, None), ({"totalUsage": 10}, True, 0.17), ({"totalUsage": -10}, True, 0.0)],
    ids=["missing", "rounded", "negative"],
)
def test_usage_hours(
    monkeypatch: pytest.MonkeyPatch, record: dict[str, int], available: bool, hours: float | None
) -> None:
    """Round usage to hours, clamp negative values, and report missing usage as unavailable.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch manager that skips the state write.
        record (dict[str, int]): Raw Sleep Record reported by myAir.
        available (bool): Expected availability.
        hours (float | None): Expected native value.
    """
    data = MyAirCoordinatorData(sleep_records=(MyAirSleepRecord.from_api(record),))
    coordinator = SimpleNamespace(data=data, config_entry=myair_entry())
    sensor = MyAirUsageSensor(cast("Any", coordinator))
    monkeypatch.setattr(sensor, "async_write_ha_state", lambda: None)

    sensor._handle_coordinator_update()

    assert (sensor.available, sensor.native_value) == (available, hours)
