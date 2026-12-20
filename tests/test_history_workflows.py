"""Home Assistant workflow tests for saved Sleep Record history and Recorder statistics."""

import asyncio
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from freezegun.api import FrozenDateTimeFactory
from homeassistant.components.recorder import Recorder, get_instance
from homeassistant.components.recorder.history import (
    get_last_state_changes,
    state_changes_during_period,
)
from homeassistant.components.recorder.models import StatisticMeanType
from homeassistant.components.recorder.statistics import (
    async_import_statistics,
    list_statistic_ids,
    statistics_during_period,
    validate_statistics,
)
from homeassistant.components.recorder.tasks import StatisticsTask
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util
import pytest
from sqlalchemy.exc import SQLAlchemyError

from custom_components.resmed_myair import (
    coordinator as coordinator_module,
    recorder as recorder_module,
)
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import (
    CONF_PASSWORD,
    CONF_REGION,
    CONF_USER_NAME,
    DOMAIN,
    REGION_NA,
)
from custom_components.resmed_myair.coordinator import sleep_history_store
from custom_components.resmed_myair.models import MyAirSleepRecord
from custom_components.resmed_myair.recorder import (
    async_get_sleep_history_from_recorder,
    async_import_sleep_record_statistics,
)
from tests.common import MockConfigEntry, async_wait_recording_done

_SERIAL = "SN123"
_USAGE_STAT = "resmed_myair:sn123_usage"
_AHI_STAT = "resmed_myair:sn123_ahi"
_SCORE_STAT = "resmed_myair:sn123_sleepscore"


@pytest.fixture
def configure_hass() -> None:
    """Keep the real Home Assistant config entries and services for this workflow."""


@pytest.fixture
def records() -> list[dict[str, Any]]:
    """Return the mutable Sleep Records myAir reports at each refresh.

    Returns:
        list[dict[str, Any]]: Sleep Records returned by the patched GraphQL query.
    """
    return [
        {"startDate": "2026-03-01", "totalUsage": 420, "ahi": 1.0, "sleepScore": 90},
        {"startDate": "2026-03-02", "totalUsage": 0, "ahi": 0.0, "sleepScore": 0},
        {"startDate": "2026-03-03", "totalUsage": 120, "ahi": 1.2, "sleepScore": 70},
    ]


@pytest.fixture
def myair(monkeypatch: pytest.MonkeyPatch, records: list[dict[str, Any]]) -> None:
    """Serve the given Sleep Records from a patched myAir GraphQL client.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch manager for the myAir responses.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """

    async def gql_query(*args: object, **kwargs: object) -> dict[str, Any]:
        """Return the canned myAir GraphQL response for any query.

        Args:
            *args (object): Positional arguments from the client call, ignored.
            **kwargs (object): Keyword arguments from the client call, ignored.

        Returns:
            dict[str, Any]: GraphQL payload with one device and the seeded Sleep Records.
        """
        return {
            "data": {
                "getPatientWrapper": {
                    "fgDevices": [{"serialNumber": _SERIAL, "localizedName": "Bedroom CPAP"}],
                    "masks": [],
                    "sleepRecords": {"items": [dict(record) for record in records]},
                }
            }
        }

    monkeypatch.setattr(RESTClient, "connect", AsyncMock())
    monkeypatch.setattr(RESTClient, "_gql_query", gql_query)


def _entry() -> MockConfigEntry:
    """Build a myAir config entry for the configured CPAP device.

    Returns:
        MockConfigEntry: Entry whose unique ID is the configured serial.
    """
    return MockConfigEntry(
        domain=DOMAIN,
        version=2,
        unique_id=_SERIAL,
        data={CONF_USER_NAME: "test@example.com", CONF_PASSWORD: "dummy", CONF_REGION: REGION_NA},
    )


def _enable_usage_averages(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Register the disabled-by-default usage averages as enabled before setup.

    Args:
        hass (HomeAssistant): Home Assistant instance with the entity registry.
        entry (MockConfigEntry): Entry that will own the averages.
    """
    for days in (7, 30):
        er.async_get(hass).async_get_or_create(
            "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageAverage{days}", config_entry=entry
        )


async def _force_poll(hass: HomeAssistant) -> None:
    """Refresh the entry through its public force-poll action and let its tasks finish.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _imported_statistics(
    hass: HomeAssistant, recorder: Recorder
) -> dict[str, dict[str, float | None]]:
    """Wait for the entry's statistics import and read the rows back from Recorder.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        recorder (Recorder): In-memory Recorder holding the imported statistics.

    Returns:
        dict[str, dict[str, float | None]]: For each statistic ID, the imported
            value keyed by local date.
    """
    await hass.async_block_till_done(wait_background_tasks=True)
    await async_wait_recording_done(hass)
    rows = await get_instance(hass).async_add_executor_job(
        statistics_during_period,
        hass,
        datetime.combine(date(2026, 2, 1), time.min, tzinfo=dt_util.DEFAULT_TIME_ZONE),
        None,
        {_USAGE_STAT, _AHI_STAT, _SCORE_STAT},
        "hour",
        None,
        {"mean"},
    )
    return {
        statistic_id: {
            dt_util.as_local(dt_util.utc_from_timestamp(row["start"])).date().isoformat(): (
                row["mean"]
            )
            for row in statistic_rows
        }
        for statistic_id, statistic_rows in rows.items()
    }


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_unchanged_refresh_skips_history_save_and_statistics_import(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, records: list[dict[str, Any]]
) -> None:
    """Save history and import statistics only when a refresh changes the Sleep Records.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager used to count saves and imports.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    saved: list[Any] = []
    imported: list[Any] = []
    original_save = Store.async_save

    async def counting_save(self: Store[Any], data: Any) -> None:
        """Record the data being saved, then save it normally.

        Args:
            self (Store[Any]): Store instance being saved.
            data (Any): Data passed to the store.
        """
        saved.append(data)
        await original_save(self, data)

    def counting_import(hass: HomeAssistant, serial: str, sleep_records: Any) -> None:
        """Record the Sleep Records handed to the statistics import.

        Args:
            hass (HomeAssistant): Home Assistant instance, unused.
            serial (str): CPAP Device serial number, unused.
            sleep_records (Any): Sleep Records the coordinator tried to import.
        """
        imported.append(sleep_records)

    monkeypatch.setattr(Store, "async_save", counting_save)
    monkeypatch.setattr(coordinator_module, "async_import_sleep_record_statistics", counting_import)
    entry = _entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert (len(saved), len(imported)) == (1, 1)

    await _force_poll(hass)
    await _force_poll(hass)
    assert (len(saved), len(imported)) == (1, 1)

    records[2]["totalUsage"] = 150
    await _force_poll(hass)
    assert (len(saved), len(imported)) == (2, 2)
    assert saved[-1][2]["totalUsage"] == 150


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_refresh_imports_statistics_with_ahi_sensor_disabled(
    recorder_mock: Recorder, hass: HomeAssistant
) -> None:
    """Import every nightly statistic for the entry, even when its sensor is disabled.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for imports and reads.
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    er.async_get(hass).async_get_or_create(
        "sensor",
        DOMAIN,
        f"{DOMAIN}_{_SERIAL}_ahi",
        config_entry=entry,
        disabled_by=er.RegistryEntryDisabler.USER,
    )
    assert await hass.config_entries.async_setup(entry.entry_id)

    assert await _imported_statistics(hass, recorder_mock) == {
        _USAGE_STAT: {"2026-03-01": 7.0, "2026-03-02": 0.0, "2026-03-03": 2.0},
        _AHI_STAT: {"2026-03-01": 1.0, "2026-03-02": 0.0, "2026-03-03": 1.2},
        _SCORE_STAT: {"2026-03-01": 90.0, "2026-03-02": 0.0, "2026-03-03": 70.0},
    }


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_usage_statistics_count_missing_nights_as_zero(
    recorder_mock: Recorder, hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Import each night's saved usage, or zero without it, across the 30-day window.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for imports and reads.
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    # Saved from earlier refreshes; myAir no longer returns these nights.
    await sleep_history_store(hass, entry).async_save(
        [
            {"startDate": "2026-01-10", "totalUsage": 480},
            {"startDate": "2026-03-02", "totalUsage": 300},
        ]
    )
    records[:] = [
        {"startDate": "2026-03-01", "totalUsage": 420, "ahi": 1.0},
        {"startDate": "2026-03-03", "ahi": 2.0},
        {"startDate": "2026-03-04", "totalUsage": 120, "ahi": 1.2},
    ]
    assert await hass.config_entries.async_setup(entry.entry_id)

    # The 30 days ending March 4 start on February 3. Older nights stay empty. March 2 is
    # not in myAir's records, but its saved usage is imported. Only usage is filled.
    statistics = await _imported_statistics(hass, recorder_mock)
    usage = statistics[_USAGE_STAT]
    assert {night: hours for night, hours in usage.items() if hours} == {
        "2026-03-01": 7.0,
        "2026-03-02": 5.0,
        "2026-03-04": 2.0,
    }
    assert (min(usage), len(usage)) == ("2026-02-03", 30)
    assert statistics[_AHI_STAT] == {"2026-03-01": 1.0, "2026-03-03": 2.0, "2026-03-04": 1.2}
    assert await async_get_sleep_history_from_recorder(hass, _SERIAL) == [
        {"startDate": "2026-03-01", "totalUsage": 420, "ahi": 1.0},
        {"startDate": "2026-03-02", "totalUsage": 300},
        {"startDate": "2026-03-03", "ahi": 2.0},
        {"startDate": "2026-03-04", "totalUsage": 120, "ahi": 1.2},
    ]

    records[1]["totalUsage"] = 360
    await _force_poll(hass)
    assert (await _imported_statistics(hass, recorder_mock))[_USAGE_STAT]["2026-03-03"] == 6.0


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_missing_nights_keep_recorder_usage_while_recovery_fails(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    records: list[dict[str, Any]],
) -> None:
    """Fill missing nights only after usage saved in Recorder has been recovered.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for imports and reads.
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the recovery query.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    async_import_sleep_record_statistics(
        hass, _SERIAL, [MyAirSleepRecord.from_api({"startDate": "2026-03-02", "totalUsage": 300})]
    )
    await async_wait_recording_done(hass)
    records[:] = [
        {"startDate": "2026-03-01", "totalUsage": 420},
        {"startDate": "2026-03-04", "totalUsage": 120},
    ]
    monkeypatch.setattr(
        coordinator_module,
        "async_get_sleep_history_from_recorder",
        AsyncMock(side_effect=[None, await async_get_sleep_history_from_recorder(hass, _SERIAL)]),
    )
    entry = _entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    expected = {"2026-03-01": 7.0, "2026-03-02": 5.0, "2026-03-04": 2.0}
    assert (await _imported_statistics(hass, recorder_mock))[_USAGE_STAT] == expected

    # Unchanged records: the first poll's import is already recorded, so recovery must
    # still trigger a new import that fills the window.
    await _force_poll(hass)
    assert (await _imported_statistics(hass, recorder_mock))[_USAGE_STAT] == expected | {
        "2026-03-03": 0.0,
    }


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_usage_averages_cover_calendar_days_of_saved_history(
    hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Average usage over calendar days ending at the newest saved Sleep Record.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    # Saved from an earlier refresh; myAir no longer returns this night.
    await sleep_history_store(hass, entry).async_save(
        [{"startDate": "2026-02-20", "totalUsage": 480}]
    )
    _enable_usage_averages(hass, entry)
    records[:] = [
        {"startDate": "2026-02-01", "totalUsage": 60},
        {"startDate": "2026-02-25", "totalUsage": 360},
        {"startDate": "2026-02-27", "totalUsage": 240},
        {"startDate": "2026-02-28", "ahi": 1.0},
        {"startDate": "2026-03-03", "totalUsage": 120},
    ]
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    registry = er.async_get(hass)
    averages = {}
    for days in (7, 30):
        entity_id = registry.async_get_entity_id(
            "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageAverage{days}"
        )
        assert entity_id is not None
        state = hass.states.get(entity_id)
        assert state is not None
        averages[days] = (state.state, state.attributes["icon"])

    # February 25 to March 3: 12 hours over 7 days. The 30 days from February 2
    # add February 20 only: 20 hours over 30 days. Missing nights and the
    # February 28 record without usage count as zero.
    assert averages == {7: ("1.71", "mdi:calendar-week"), 30: ("0.67", "mdi:calendar-month")}


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_failed_statistics_import_is_retried_at_next_refresh(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Import unchanged Sleep Records again after the previous import failed.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the statistics import.
        caplog (pytest.LogCaptureFixture): Captured log messages for the failure.
    """
    attempts: list[Any] = []

    def failing_once(hass: HomeAssistant, serial: str, sleep_records: Any) -> None:
        """Record the attempt and fail the first statistics import.

        Args:
            hass (HomeAssistant): Home Assistant instance, unused.
            serial (str): CPAP Device serial number, unused.
            sleep_records (Any): Sleep Records the coordinator tried to import.

        Raises:
            HomeAssistantError: On the first attempt, as rejected statistics would.
        """
        attempts.append(sleep_records)
        if len(attempts) == 1:
            raise HomeAssistantError("rejected")

    monkeypatch.setattr(coordinator_module, "async_import_sleep_record_statistics", failing_once)
    entry = _entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert "Could not import myAir history into Recorder: HomeAssistantError" in caplog.text

    await _force_poll(hass)
    await _force_poll(hass)

    assert len(attempts) == 2


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_usage_averages_are_unavailable_without_saved_history(
    hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Report no average before any Sleep Record has been saved.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    records.clear()
    entry = _entry()
    entry.add_to_hass(hass)
    _enable_usage_averages(hass, entry)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_id = er.async_get(hass).async_get_entity_id(
        "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageAverage7"
    )
    assert entity_id is not None
    state = hass.states.get(entity_id)
    assert state is not None and state.state == STATE_UNAVAILABLE


@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_cpap_usage_keeps_usage_minutes_history(
    recorder_mock: Recorder, hass: HomeAssistant
) -> None:
    """Carry CPAP Usage Minutes history to CPAP Usage, drop CPAP Usage Time, and disable averages.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding the old sensor's history.
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    registry = er.async_get(hass)
    old_entity_id = registry.async_get_or_create(
        "sensor",
        DOMAIN,
        f"{DOMAIN}_{_SERIAL}_totalUsage",
        config_entry=entry,
        suggested_object_id="bedroom_cpap_usage_minutes_backup_cpap_usage_minutes_2",
        unit_of_measurement="min",
    ).entity_id
    usage_time_entity_id = registry.async_get_or_create(
        "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageTime", config_entry=entry
    ).entity_id
    hass.states.async_set(
        old_entity_id, "420", {"device_class": "duration", "unit_of_measurement": "min"}
    )
    await hass.async_block_till_done()
    now = dt_util.utcnow()
    statistic_start = now.replace(minute=0, second=0, microsecond=0) - timedelta(days=200)
    async_import_statistics(
        hass,
        {
            "has_sum": False,
            "mean_type": StatisticMeanType.ARITHMETIC,
            "name": None,
            "source": "recorder",
            "statistic_id": old_entity_id,
            "unit_class": "duration",
            "unit_of_measurement": "min",
        },
        [{"start": statistic_start, "mean": 420.0, "min": 420.0, "max": 420.0}],
    )
    await async_wait_recording_done(hass)
    hass.states.async_remove(old_entity_id)

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await async_wait_recording_done(hass)

    assert (entry.version, entry.minor_version) == (2, 2)
    assert registry.async_get(usage_time_entity_id) is None
    for days in (7, 30):
        average_id = registry.async_get_entity_id(
            "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageAverage{days}"
        )
        assert average_id is not None
        average = registry.async_get(average_id)
        assert average is not None
        assert average.disabled_by == er.RegistryEntryDisabler.INTEGRATION
    entity_id = "sensor.bedroom_cpap_usage_minutes_backup_cpap_usage_2"
    state = hass.states.get(entity_id)
    assert state is not None
    assert (state.state, state.attributes["unit_of_measurement"]) == ("2.0", "h")
    history = await recorder_mock.async_add_executor_job(
        state_changes_during_period, hass, now - timedelta(days=1), None, entity_id
    )
    recorded = [row.state for row in history[entity_id]]
    assert (recorded[0], recorded[-1]) == ("420", "2.0")
    statistics = await recorder_mock.async_add_executor_job(
        statistics_during_period,
        hass,
        statistic_start,
        None,
        {old_entity_id, entity_id},
        "hour",
        None,
        {"mean"},
    )
    # Recorder converts the stored minutes to the sensor's current unit.
    assert {key: [row["mean"] for row in rows] for key, rows in statistics.items()} == {
        entity_id: [7.0]
    }


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_cpap_usage_keeps_usage_minutes_customizations(hass: HomeAssistant) -> None:
    """Keep the entity ID and unit a user chose for CPAP Usage Minutes.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    registry = er.async_get(hass)
    entity_id = registry.async_get_or_create(
        "sensor",
        DOMAIN,
        f"{DOMAIN}_{_SERIAL}_totalUsage",
        config_entry=entry,
        suggested_object_id="cpap_usage_minutes2",
        unit_of_measurement="s",
    ).entity_id
    registry.async_update_entity_options(entity_id, "sensor", {"unit_of_measurement": "s"})

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert registry.async_get_entity_id("sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usage") == entity_id
    state = hass.states.get(entity_id)
    assert state is not None
    assert float(state.state) == 7200
    assert state.attributes["unit_of_measurement"] == "s"


@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_recorder_omits_daily_usage_rows_from_cpap_usage_history(
    recorder_mock: Recorder, hass: HomeAssistant
) -> None:
    """Keep the daily usage rows on the live state but out of Recorder history.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding state history.
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await async_wait_recording_done(hass)

    entity_id = er.async_get(hass).async_get_entity_id(
        "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usage"
    )
    assert entity_id is not None
    live = hass.states.get(entity_id)
    assert live is not None
    assert len(live.attributes["daily_usage_hours"]) == 3
    assert "daily_usage_hours_retained_days" in live.attributes

    history = await get_instance(hass).async_add_executor_job(
        get_last_state_changes, hass, 1, entity_id
    )
    recorded = history[entity_id][-1].attributes
    assert "daily_usage_hours" not in recorded
    assert "daily_usage_hours_retained_days" not in recorded
    assert recorded["daily_usage_hours_available_days"] == 3
    assert recorded["historical_statistic_id"] == _USAGE_STAT


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_force_poll_finishing_after_reload_does_not_import(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, records: list[dict[str, Any]]
) -> None:
    """Skip the statistics import for a force poll that finishes after its entry reloads.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the import and myAir client.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    imported: list[float | None] = []

    def counting_import(hass: HomeAssistant, serial: str, sleep_records: Any) -> None:
        """Record the latest night's usage handed to the statistics import.

        Args:
            hass (HomeAssistant): Home Assistant instance, unused.
            serial (str): CPAP Device serial number, unused.
            sleep_records (Any): Sleep Records the coordinator tried to import.
        """
        imported.append(sleep_records[-1].total_usage_minutes)

    monkeypatch.setattr(coordinator_module, "async_import_sleep_record_statistics", counting_import)
    entry = _entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert imported == [120]

    old_client = entry.runtime_data.myair_client
    original_get_sleep_records = RESTClient.get_sleep_records
    held = asyncio.Event()
    release = asyncio.Event()

    async def held_get_sleep_records(self: RESTClient, *args: Any, **kwargs: Any) -> Any:
        """Hold the old client's myAir response until the test releases it.

        Args:
            self (RESTClient): Client serving the request.
            *args (Any): Positional arguments for the client method.
            **kwargs (Any): Keyword arguments for the client method.

        Returns:
            Any: Sleep Records read by the client before the hold.
        """
        data = await original_get_sleep_records(self, *args, **kwargs)
        if self is old_client:
            held.set()
            await release.wait()
        return data

    monkeypatch.setattr(RESTClient, "get_sleep_records", held_get_sleep_records)
    records[2]["totalUsage"] = 150
    poll = asyncio.create_task(
        hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    )
    await asyncio.wait_for(held.wait(), 5)

    records[2]["totalUsage"] = 180
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert imported == [120, 180]

    release.set()
    await asyncio.wait_for(poll, 5)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert imported == [120, 180]


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_unchanged_payload_imports_night_that_becomes_eligible_after_midnight(
    recorder_mock: Recorder, hass: HomeAssistant, freezer: FrozenDateTimeFactory
) -> None:
    """Import a night dated tomorrow once it is today, even when myAir sends the same payload.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding the imported statistics.
        hass (HomeAssistant): Home Assistant instance running the entry.
        freezer (FrozenDateTimeFactory): Clock controlling the local date.
    """
    freezer.move_to(datetime.combine(date(2026, 3, 2), time(12), tzinfo=dt_util.DEFAULT_TIME_ZONE))
    entry = _entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    assert (await _imported_statistics(hass, recorder_mock))[_USAGE_STAT] == {
        "2026-03-01": 7.0,
        "2026-03-02": 0.0,
    }

    freezer.move_to(
        datetime.combine(date(2026, 3, 3), time(0, 30), tzinfo=dt_util.DEFAULT_TIME_ZONE)
    )
    await _force_poll(hass)
    assert (await _imported_statistics(hass, recorder_mock))[_USAGE_STAT] == {
        "2026-03-01": 7.0,
        "2026-03-02": 0.0,
        "2026-03-03": 2.0,
    }


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_unitless_ahi_statistics_continue_with_events_per_hour(
    recorder_mock: Recorder, hass: HomeAssistant, freezer: FrozenDateTimeFactory
) -> None:
    """Keep extending AHI long-term statistics recorded before the sensor had a unit.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding the unitless statistics.
        hass (HomeAssistant): Home Assistant instance running the entry.
        freezer (FrozenDateTimeFactory): Clock controlling the statistics period.
    """
    freezer.move_to(datetime(2026, 3, 3, 18, 51, tzinfo=UTC))
    entry = _entry()
    entry.add_to_hass(hass)
    entity_id = (
        er.async_get(hass)
        .async_get_or_create("sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_ahi", config_entry=entry)
        .entity_id
    )
    async_import_statistics(
        hass,
        {
            "has_sum": False,
            "mean_type": StatisticMeanType.ARITHMETIC,
            "name": None,
            "source": "recorder",
            "statistic_id": entity_id,
            "unit_class": "unitless",
            "unit_of_measurement": None,
        },
        [{"start": datetime(2026, 3, 3, 17, tzinfo=UTC), "mean": 3.4, "min": 3.4, "max": 3.4}],
    )
    # A unitless reading from before the upgrade, in the same period as the first new one.
    hass.states.async_set(entity_id, "1.2", {"state_class": "measurement"})
    await hass.async_block_till_done()
    hass.states.async_remove(entity_id)
    await hass.async_block_till_done()

    freezer.move_to(datetime(2026, 3, 3, 18, 52, tzinfo=UTC))
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(entity_id)
    assert state is not None and state.state == "1.2"
    assert state.attributes["unit_of_measurement"] == "events/h"

    # Compile the period spanning the upgrade, then the last one of the hour.
    for minute in (50, 55):
        recorder_mock.queue_task(
            StatisticsTask(datetime(2026, 3, 3, 18, minute, tzinfo=UTC), False)
        )
    await recorder_mock.async_block_till_done()

    rows = await recorder_mock.async_add_executor_job(
        statistics_during_period,
        hass,
        datetime(2026, 3, 3, tzinfo=UTC),
        None,
        {entity_id},
        "hour",
        None,
        {"mean"},
    )
    assert [row["mean"] for row in rows[entity_id]] == pytest.approx([3.4, 1.2])
    (metadata,) = await recorder_mock.async_add_executor_job(list_statistic_ids, hass, {entity_id})
    assert metadata["statistics_unit_of_measurement"] == "events/h"
    issues = await recorder_mock.async_add_executor_job(validate_statistics, hass)
    assert entity_id not in issues


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.parametrize(
    ("stored_unit", "unit_class", "metadata_error", "expected_unit", "expected_minor_version"),
    [
        ("%", "unitless", None, "L/min", 2),
        ("m³/h", "volume_flow_rate", None, "m³/h", 2),
        ("%", "unitless", SQLAlchemyError("unavailable"), "%", 1),
        (
            "%",
            "unitless",
            RuntimeError("The database connection has not been established"),
            "%",
            1,
        ),
    ],
    ids=["percent", "user_unit", "database_error", "recorder_not_connected"],
)
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_upgrade_relabels_only_percent_mask_leak_statistics(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    stored_unit: str,
    unit_class: str,
    metadata_error: Exception | None,
    expected_unit: str,
    expected_minor_version: int,
) -> None:
    """Relabel mask leak statistics stored as a percentage and keep any other unit.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding the old statistics.
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the database failure.
        stored_unit (str): Unit of the statistics before the upgrade.
        unit_class (str): Recorder unit class matching the stored unit.
        metadata_error (Exception | None): Error raised when reading the stored
            units, or ``None`` when the read succeeds.
        expected_unit (str): Unit of the statistics after the upgrade.
        expected_minor_version (int): Entry minor version after setup; a failed read
            leaves it for the next load.
    """
    entry = _entry()
    entry.add_to_hass(hass)
    entity_id = (
        er.async_get(hass)
        .async_get_or_create(
            "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_leakPercentile", config_entry=entry
        )
        .entity_id
    )
    async_import_statistics(
        hass,
        {
            "has_sum": False,
            "mean_type": StatisticMeanType.ARITHMETIC,
            "name": None,
            "source": "recorder",
            "statistic_id": entity_id,
            "unit_class": unit_class,
            "unit_of_measurement": stored_unit,
        },
        [{"start": datetime(2026, 3, 1, 12, tzinfo=UTC), "mean": 4.0, "min": 4.0, "max": 4.0}],
    )
    await async_wait_recording_done(hass)
    if metadata_error is not None:
        monkeypatch.setattr(recorder_module, "get_metadata", MagicMock(side_effect=metadata_error))

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    await async_wait_recording_done(hass)

    assert entry.state is ConfigEntryState.LOADED
    assert entry.minor_version == expected_minor_version
    (metadata,) = await recorder_mock.async_add_executor_job(list_statistic_ids, hass, {entity_id})
    assert metadata["statistics_unit_of_measurement"] == expected_unit
