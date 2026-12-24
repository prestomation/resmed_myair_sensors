"""Home Assistant workflow tests for saved Sleep Record history and Recorder statistics."""

import asyncio
from datetime import UTC, date, datetime, time, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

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
from homeassistant.const import STATE_UNKNOWN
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
from custom_components.resmed_myair.client.myair_client import ParsingError
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import DOMAIN, MAX_HISTORY_DAYS, TIME_IN_APNEA_KEY
from custom_components.resmed_myair.coordinator import sleep_history_store
from custom_components.resmed_myair.models import MyAirNightlyTherapyTimeline, MyAirSleepRecord
from custom_components.resmed_myair.recorder import (
    async_get_sleep_history_from_recorder,
    async_import_sleep_record_statistics,
)
from tests.common import MockConfigEntry, async_wait_recording_done, myair_entry

_SERIAL = "SN123"
_USAGE_STAT = "resmed_myair:sn123_cpap_usage"
_AHI_STAT = "resmed_myair:sn123_cpap_ahi_events_per_hour"
_SCORE_STAT = "resmed_myair:sn123_cpap_total_myair_score"
_APNEA_INDEX_STAT = "resmed_myair:sn123_cpap_apnea_index"
_USAGE_SCORE_STAT = "resmed_myair:sn123_cpap_myair_usage_hours_score"
_TIME_IN_APNEA_STAT = "resmed_myair:sn123_cpap_time_in_apnea"
_OBSTRUCTIVE_STAT = "resmed_myair:sn123_cpap_obstructive_apneas"
_CENTRAL_STAT = "resmed_myair:sn123_cpap_central_apneas"
_HYPOPNEA_STAT = "resmed_myair:sn123_cpap_hypopneas"
_RERA_STAT = "resmed_myair:sn123_cpap_reras"
_TIMELINE_STATS = {
    _TIME_IN_APNEA_STAT,
    _OBSTRUCTIVE_STAT,
    _CENTRAL_STAT,
    _HYPOPNEA_STAT,
    _RERA_STAT,
}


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
    query = AsyncMock(
        side_effect=lambda *_: {
            "data": {
                "getPatientWrapper": {
                    "fgDevices": [{"serialNumber": _SERIAL, "localizedName": "Bedroom CPAP"}],
                    "masks": [],
                    "sleepRecords": {"items": [dict(record) for record in records]},
                }
            }
        }
    )
    monkeypatch.setattr(RESTClient, "connect", AsyncMock())
    monkeypatch.setattr(RESTClient, "_gql_query", query)


@pytest.fixture
def import_statistics(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Replace the statistics import so a test can count or fail it.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch manager for the import.

    Returns:
        MagicMock: Double called with Home Assistant, the serial, and Sleep Records.
    """
    double = MagicMock()
    monkeypatch.setattr(coordinator_module, "async_import_sleep_record_statistics", double)
    return double


@pytest.fixture
def timeline_query(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """Serve timelines for the requested nights from the patched myAir client.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch manager for the timeline response.

    Returns:
        AsyncMock: Timeline range request whose ``return_value`` a test can replace.
    """
    query = AsyncMock(return_value=(_timeline(41),))
    monkeypatch.setattr(RESTClient, "get_nightly_therapy_timelines", query)
    return query


@pytest.fixture
def import_timeline(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Replace the timeline statistics import so a test can count or fail it.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch manager for the import.

    Returns:
        MagicMock: Double called with Home Assistant, the serial, and timelines.
    """
    double = MagicMock()
    monkeypatch.setattr(coordinator_module, "async_import_timeline_statistics", double)
    return double


def _timeline(
    seconds: int,
    event_types: list[str] | None = None,
    night: date = date(2026, 3, 3),
) -> MyAirNightlyTherapyTimeline:
    """Build the timeline myAir returns for a night, the newest one by default.

    Args:
        seconds (int): Time in apnea.
        event_types (list[str] | None): Respiratory events, or ``None`` when myAir
            supplied no event lists.
        night (date): Date myAir assigned to the night.

    Returns:
        MyAirNightlyTherapyTimeline: Parsed timeline for the night.
    """
    raw: dict[str, Any] = {"totalSecondsInApnea": seconds}
    if event_types is not None:
        raw["respiratoryEvents"] = [
            {"eventType": event_type, "startDate": "2026-03-03T01:00:00Z"}
            for event_type in event_types
        ]
        raw["therapyStatusEvents"] = []
    return MyAirNightlyTherapyTimeline.from_api(night, raw)


def _enable_time_in_apnea(hass: HomeAssistant, entry: MockConfigEntry) -> str:
    """Register the opt-in CPAP Time in Apnea sensor as enabled before setup.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the entry.
        entry (MockConfigEntry): Entry that is not set up yet.

    Returns:
        str: Entity ID of the sensor.
    """
    unique_id = f"{DOMAIN}_{_SERIAL}_{TIME_IN_APNEA_KEY}"
    registry = er.async_get(hass)
    return registry.async_get_or_create("sensor", DOMAIN, unique_id, config_entry=entry).entity_id


def _entry(hass: HomeAssistant) -> MockConfigEntry:
    """Add a myAir entry for the configured CPAP device.

    Args:
        hass (HomeAssistant): Home Assistant instance that will own the entry.

    Returns:
        MockConfigEntry: Entry that is not set up yet.
    """
    entry = myair_entry(_SERIAL)
    entry.add_to_hass(hass)
    return entry


async def _setup(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Set up the entry and let its statistics import finish.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the entry.
        entry (MockConfigEntry): Entry to load.
    """
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)


def _import_sensor_statistic(
    hass: HomeAssistant,
    entity_id: str,
    start: datetime,
    value: float,
    unit_class: str,
    unit: str | None,
) -> None:
    """Store one hour of the long-term statistics Recorder compiled for a sensor.

    Args:
        hass (HomeAssistant): Home Assistant instance running Recorder.
        entity_id (str): Sensor that owns the statistic.
        start (datetime): Start of the hour.
        value (float): Mean, minimum, and maximum of the hour.
        unit_class (str): Recorder unit class matching the unit.
        unit (str | None): Unit of the stored value.
    """
    async_import_statistics(
        hass,
        {
            "has_sum": False,
            "mean_type": StatisticMeanType.ARITHMETIC,
            "name": None,
            "source": "recorder",
            "statistic_id": entity_id,
            "unit_class": unit_class,
            "unit_of_measurement": unit,
        },
        [{"start": start, "mean": value, "min": value, "max": value}],
    )


async def _force_poll(hass: HomeAssistant) -> None:
    """Refresh the entry through its public force-poll action and let its tasks finish.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _imported_statistics(hass: HomeAssistant) -> dict[str, dict[str, float | None]]:
    """Wait for the entry's statistics import and read the rows back from Recorder.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.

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
        {
            _USAGE_STAT,
            _AHI_STAT,
            _SCORE_STAT,
            _APNEA_INDEX_STAT,
            _USAGE_SCORE_STAT,
            *_TIMELINE_STATS,
        },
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
    hass: HomeAssistant,
    import_statistics: MagicMock,
    import_timeline: MagicMock,
    timeline_query: AsyncMock,
    records: list[dict[str, Any]],
) -> None:
    """Save history and import statistics only when a refresh changes their myAir data.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        import_statistics (MagicMock): Double for the statistics import.
        import_timeline (MagicMock): Double for the timeline statistics import.
        timeline_query (AsyncMock): Timeline returned at each refresh.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    entry = _entry(hass)
    _enable_time_in_apnea(hass, entry)
    with patch.object(
        Store, "async_save", autospec=True, side_effect=Store.async_save
    ) as save_history:
        await _setup(hass, entry)
        assert (save_history.call_count, import_statistics.call_count) == (1, 1)

        await _force_poll(hass)
        await _force_poll(hass)
        assert (save_history.call_count, import_statistics.call_count) == (1, 1)

        records[2]["totalUsage"] = 150
        await _force_poll(hass)
        assert (save_history.call_count, import_statistics.call_count) == (2, 2)
        import_timeline.assert_called_once()

        timeline_query.return_value = (_timeline(45),)
        await _force_poll(hass)
        assert (save_history.call_count, import_statistics.call_count) == (2, 2)
        assert import_timeline.call_count == 2
    _, saved = save_history.call_args.args
    assert saved[2]["totalUsage"] == 150


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_refresh_imports_statistics_with_ahi_sensor_disabled(
    hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Import every nightly statistic for the entry, even when its sensor is disabled.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records myAir returns.
    """
    records[0] |= {"apneaIndex": 0.4, "usageScore": 70}
    records[1] |= {"apneaIndex": 0.0, "usageScore": 0}
    records[2] |= {"apneaIndex": -1, "usageScore": None}
    entry = _entry(hass)
    er.async_get(hass).async_get_or_create(
        "sensor",
        DOMAIN,
        f"{DOMAIN}_{_SERIAL}_ahi",
        config_entry=entry,
        disabled_by=er.RegistryEntryDisabler.USER,
    )
    await _setup(hass, entry)

    assert await _imported_statistics(hass) == {
        _USAGE_STAT: {"2026-03-01": 7.0, "2026-03-02": 0.0, "2026-03-03": 2.0},
        _AHI_STAT: {"2026-03-01": 1.0, "2026-03-02": 0.0, "2026-03-03": 1.2},
        _SCORE_STAT: {"2026-03-01": 90.0, "2026-03-02": 0.0, "2026-03-03": 70.0},
        _APNEA_INDEX_STAT: {"2026-03-01": 0.4, "2026-03-02": 0.0},
        _USAGE_SCORE_STAT: {"2026-03-01": 70.0, "2026-03-02": 0.0},
    }


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_enabled_timeline_sensor_imports_apnea_time_and_event_counts(
    hass: HomeAssistant, timeline_query: AsyncMock
) -> None:
    """Import the latest night's timeline, keeping saved counts when events go missing.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        timeline_query (AsyncMock): Timeline returned at each refresh.
    """

    async def imported() -> dict[str, float | None]:
        """Read the night's value for each timeline statistic.

        Returns:
            dict[str, float | None]: Value saved for 2026-03-03 by statistic ID.
        """
        statistics = await _imported_statistics(hass)
        return {key: statistics[key]["2026-03-03"] for key in _TIMELINE_STATS}

    events = ["obstructiveApnea"] * 3 + ["centralApnea"] * 2 + ["hypopnea"] + ["rera"] * 4
    timeline_query.return_value = (_timeline(41, events),)
    entry = _entry(hass)
    entity_id = _enable_time_in_apnea(hass, entry)
    await _setup(hass, entry)

    counts = {_OBSTRUCTIVE_STAT: 3.0, _CENTRAL_STAT: 2.0, _HYPOPNEA_STAT: 1.0, _RERA_STAT: 4.0}
    assert await imported() == {_TIME_IN_APNEA_STAT: 41.0, **counts}
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.attributes["historical_statistic_id"] == _TIME_IN_APNEA_STAT

    timeline_query.return_value = (_timeline(45),)
    await _force_poll(hass)
    assert await imported() == {_TIME_IN_APNEA_STAT: 45.0, **counts}

    timeline_query.return_value = (_timeline(0, []),)
    await _force_poll(hass)
    assert await imported() == dict.fromkeys(_TIMELINE_STATS, 0.0)


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_timeline_statistics_cover_every_sleep_record_night(
    hass: HomeAssistant,
    freezer: FrozenDateTimeFactory,
    records: list[dict[str, Any]],
    timeline_query: AsyncMock,
) -> None:
    """Fill in earlier nights, then request only the last week until Sleep Records change.

    The first request for every night fails, so the latest night is requested alone
    and the full range is tried again at the next refresh.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        freezer (FrozenDateTimeFactory): Clock keeping every night in the past.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
        timeline_query (AsyncMock): Timeline range request.
    """
    freezer.move_to("2026-03-11T20:00:00Z")
    nights = [date(2026, 3, day) for day in range(1, 11)]
    records[:] = [{"startDate": night.isoformat(), "totalUsage": 420} for night in nights]
    # myAir has no timeline for 2026-03-02.
    seconds = {night: night.day for night in nights if night.day != 2}
    range_fails = True

    def respond(start: date, end: date) -> tuple[MyAirNightlyTherapyTimeline, ...]:
        """Serve the requested nights, or fail while ranges are unavailable.

        Args:
            start (date): First requested night.
            end (date): Last requested night.

        Returns:
            tuple[MyAirNightlyTherapyTimeline, ...]: Timelines myAir has in the range.

        Raises:
            ParsingError: A range was requested while ranges are unavailable.
        """
        if range_fails and start != end:
            raise ParsingError("Range rejected")
        return tuple(
            _timeline(value, night=night)
            for night, value in seconds.items()
            if start <= night <= end
        )

    def requested_nights() -> list[tuple[int, int]]:
        """List the ranges requested since the last check.

        Returns:
            list[tuple[int, int]]: First and last day of the month of each request.
        """
        ranges = [(call.args[0].day, call.args[1].day) for call in timeline_query.await_args_list]
        timeline_query.reset_mock()
        return ranges

    timeline_query.side_effect = respond
    entry = _entry(hass)
    entity_id = _enable_time_in_apnea(hass, entry)
    await _setup(hass, entry)
    assert requested_nights() == [(1, 10), (10, 10)]
    assert (await _imported_statistics(hass))[_TIME_IN_APNEA_STAT] == {"2026-03-10": 10.0}
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == "10"

    range_fails = False
    await _force_poll(hass)
    assert requested_nights() == [(1, 10)]
    expected = {night.isoformat(): float(value) for night, value in seconds.items()}
    assert (await _imported_statistics(hass))[_TIME_IN_APNEA_STAT] == expected

    # myAir revises a recent night.
    seconds[nights[4]] = 55
    await _force_poll(hass)
    assert requested_nights() == [(4, 10)]
    expected["2026-03-05"] = 55.0
    assert (await _imported_statistics(hass))[_TIME_IN_APNEA_STAT] == expected

    # A late upload changes a night more than a week old.
    records[1]["totalUsage"] = 300
    seconds[nights[1]] = 22
    await _force_poll(hass)
    assert requested_nights() == [(1, 10)]
    expected["2026-03-02"] = 22.0
    assert (await _imported_statistics(hass))[_TIME_IN_APNEA_STAT] == expected


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_usage_statistics_count_missing_nights_as_zero(
    hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Import each night's saved usage, or zero without it, across the 30-day window.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    entry = _entry(hass)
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
    await _setup(hass, entry)

    # The 30 days ending March 4 start on February 3. Older nights stay empty. March 2 is
    # not in myAir's records, but its saved usage is imported. Only usage is filled.
    statistics = await _imported_statistics(hass)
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
    assert (await _imported_statistics(hass))[_USAGE_STAT]["2026-03-03"] == 6.0


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_missing_nights_keep_recorder_usage_while_recovery_fails(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    records: list[dict[str, Any]],
) -> None:
    """Fill missing nights only after usage saved in Recorder has been recovered.

    Args:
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
    entry = _entry(hass)
    await _setup(hass, entry)
    expected = {"2026-03-01": 7.0, "2026-03-02": 5.0, "2026-03-04": 2.0}
    assert (await _imported_statistics(hass))[_USAGE_STAT] == expected

    # Unchanged records: the first poll's import is already recorded, so recovery must
    # still trigger a new import that fills the window.
    await _force_poll(hass)
    assert (await _imported_statistics(hass))[_USAGE_STAT] == expected | {
        "2026-03-03": 0.0,
    }


@pytest.mark.usefixtures("enable_custom_integrations", "myair")
async def test_usage_averages_cover_calendar_days_of_saved_history(
    hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Average usage over calendar days ending at the newest saved Sleep Record, if any.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    entry = _entry(hass)
    # Pre-register the disabled-by-default usage averages so setup keeps them enabled.
    registry = er.async_get(hass)
    for days in (7, 30):
        registry.async_get_or_create(
            "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageAverage{days}", config_entry=entry
        )
    records.clear()
    await _setup(hass, entry)
    average_id = registry.async_get_entity_id("sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_usageAverage7")
    assert average_id is not None
    unsaved = hass.states.get(average_id)
    assert unsaved is not None and unsaved.state == STATE_UNKNOWN

    # Saved by this refresh; myAir no longer returns the night at the next one.
    records.append({"startDate": "2026-02-20", "totalUsage": 480})
    await _force_poll(hass)
    records[:] = [
        {"startDate": "2026-02-01", "totalUsage": 60},
        {"startDate": "2026-02-25", "totalUsage": 360},
        {"startDate": "2026-02-27", "totalUsage": 240},
        {"startDate": "2026-02-28", "ahi": 1.0},
        {"startDate": "2026-03-03", "totalUsage": 120},
    ]
    await _force_poll(hass)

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


@pytest.mark.usefixtures("enable_custom_integrations", "myair", "import_statistics")
async def test_full_history_drops_the_oldest_night(
    hass: HomeAssistant, records: list[dict[str, Any]]
) -> None:
    """Replace the oldest saved night when a refresh adds one to a full history.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    nights = [
        {"startDate": (date(2025, 1, 1) + timedelta(days=day)).isoformat(), "totalUsage": day}
        for day in range(MAX_HISTORY_DAYS + 1)
    ]
    entry = _entry(hass)
    records[:] = nights[:-1]
    await _setup(hass, entry)
    records[:] = nights[-1:]
    await _force_poll(hass)

    assert entry.runtime_data.sleep_history == nights[1:]


@pytest.mark.usefixtures("enable_custom_integrations", "myair", "timeline_query")
async def test_failed_statistics_import_is_retried_at_next_refresh(
    hass: HomeAssistant,
    import_statistics: MagicMock,
    import_timeline: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Import unchanged myAir data again after the previous import failed.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        import_statistics (MagicMock): Double for the statistics import.
        import_timeline (MagicMock): Double for the timeline statistics import.
        caplog (pytest.LogCaptureFixture): Captured log messages for the failure.
    """
    import_statistics.side_effect = [HomeAssistantError("rejected"), None]
    import_timeline.side_effect = [HomeAssistantError("rejected"), None]
    entry = _entry(hass)
    entity_id = _enable_time_in_apnea(hass, entry)
    await _setup(hass, entry)
    assert "Could not import myAir history into Recorder: HomeAssistantError" in caplog.text
    assert "Could not import myAir timelines into Recorder: HomeAssistantError" in caplog.text
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == "41"

    await _force_poll(hass)
    await _force_poll(hass)

    assert (import_statistics.call_count, import_timeline.call_count) == (2, 2)


@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
async def test_cpap_usage_keeps_usage_minutes_history(
    recorder_mock: Recorder, hass: HomeAssistant
) -> None:
    """Carry CPAP Usage Minutes history to CPAP Usage, drop CPAP Usage Time, and disable averages.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding the old sensor's history.
        hass (HomeAssistant): Home Assistant instance running the entry.
    """
    entry = _entry(hass)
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
    _import_sensor_statistic(hass, old_entity_id, statistic_start, 420.0, "duration", "min")
    await async_wait_recording_done(hass)
    hass.states.async_remove(old_entity_id)

    await _setup(hass, entry)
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
    entry = _entry(hass)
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

    await _setup(hass, entry)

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
    entry = _entry(hass)
    await _setup(hass, entry)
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
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    import_statistics: MagicMock,
    import_timeline: MagicMock,
    timeline_query: AsyncMock,
    records: list[dict[str, Any]],
) -> None:
    """Skip both statistics imports for a force poll that finishes after its entry reloads.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the myAir client.
        import_statistics (MagicMock): Double for the statistics import.
        import_timeline (MagicMock): Double for the timeline statistics import.
        timeline_query (AsyncMock): Timeline returned at each refresh.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
    """
    entry = _entry(hass)
    _enable_time_in_apnea(hass, entry)
    await _setup(hass, entry)
    import_statistics.assert_called_once()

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
    assert (import_statistics.call_count, import_timeline.call_count) == (2, 2)

    # Changed, so only the shutdown check can stop the old coordinator's import.
    timeline_query.return_value = (_timeline(45),)
    release.set()
    await asyncio.wait_for(poll, 5)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert timeline_query.await_count == 3
    assert (import_statistics.call_count, import_timeline.call_count) == (2, 2)


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair")
@pytest.mark.parametrize(
    ("start_zone", "time_zone"),
    [
        pytest.param("America/New_York", "Pacific/Honolulu", id="new-york-to-honolulu"),
        pytest.param("America/New_York", "Pacific/Auckland", id="new-york-to-auckland"),
        pytest.param("Pacific/Pago_Pago", "Pacific/Pago_Pago", id="pago-pago-unchanged"),
        pytest.param("Pacific/Kiritimati", "Pacific/Kiritimati", id="kiritimati-unchanged"),
    ],
)
async def test_night_keeps_one_row_on_its_date_across_time_zones(
    hass: HomeAssistant,
    freezer: FrozenDateTimeFactory,
    records: list[dict[str, Any]],
    start_zone: str,
    time_zone: str,
) -> None:
    """Keep one row per night, on its myAir date, across Home Assistant time zone changes.

    Covers zones inside UTC-10 to UTC+13 and zones outside that range, where the
    saved time is adjusted so the night keeps its date.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        freezer (FrozenDateTimeFactory): Clock keeping the nights in the recovery window.
        records (list[dict[str, Any]]): Sleep Records returned at each refresh.
        start_zone (str): Time zone Home Assistant starts in.
        time_zone (str): Time zone Home Assistant changes to.
    """
    freezer.move_to("2026-03-05T12:00:00Z")
    await hass.config.async_set_time_zone(start_zone)
    await _setup(hass, _entry(hass))
    await _imported_statistics(hass)

    await hass.config.async_set_time_zone(time_zone)
    records[2]["ahi"] = 5.2
    await _force_poll(hass)
    await async_wait_recording_done(hass)

    history = await async_get_sleep_history_from_recorder(hass, _SERIAL)
    assert history is not None
    assert [(record["startDate"], record["ahi"]) for record in history] == [
        ("2026-03-01", 1.0),
        ("2026-03-02", 0.0),
        ("2026-03-03", 5.2),
    ]


# Recorder must create its database before the Home Assistant fixture starts.
@pytest.mark.usefixtures("recorder_mock", "enable_custom_integrations", "myair", "timeline_query")
async def test_unchanged_payload_imports_night_that_becomes_eligible_after_midnight(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory
) -> None:
    """Import a night dated tomorrow once it is today, even when myAir sends the same payload.

    Args:
        hass (HomeAssistant): Home Assistant instance running the entry.
        freezer (FrozenDateTimeFactory): Clock controlling the local date.
    """
    freezer.move_to(datetime.combine(date(2026, 3, 2), time(12), tzinfo=dt_util.DEFAULT_TIME_ZONE))
    entry = _entry(hass)
    _enable_time_in_apnea(hass, entry)
    await _setup(hass, entry)
    imported = await _imported_statistics(hass)
    assert imported[_USAGE_STAT] == {"2026-03-01": 7.0, "2026-03-02": 0.0}
    assert _TIME_IN_APNEA_STAT not in imported

    freezer.move_to(
        datetime.combine(date(2026, 3, 3), time(0, 30), tzinfo=dt_util.DEFAULT_TIME_ZONE)
    )
    await _force_poll(hass)
    imported = await _imported_statistics(hass)
    assert imported[_USAGE_STAT] == {"2026-03-01": 7.0, "2026-03-02": 0.0, "2026-03-03": 2.0}
    assert imported[_TIME_IN_APNEA_STAT] == {"2026-03-03": 41.0}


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
    entry = _entry(hass)
    entity_id = (
        er.async_get(hass)
        .async_get_or_create("sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_ahi", config_entry=entry)
        .entity_id
    )
    _import_sensor_statistic(
        hass, entity_id, datetime(2026, 3, 3, 17, tzinfo=UTC), 3.4, "unitless", None
    )
    # A unitless reading from before the upgrade, in the same period as the first new one.
    hass.states.async_set(entity_id, "1.2", {"state_class": "measurement"})
    await hass.async_block_till_done()
    hass.states.async_remove(entity_id)
    await hass.async_block_till_done()

    freezer.move_to(datetime(2026, 3, 3, 18, 52, tzinfo=UTC))
    await _setup(hass, entry)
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
    ("stored_unit", "unit_class", "metadata_error", "expected_unit"),
    [
        ("%", "unitless", None, "L/min"),
        ("m³/h", "volume_flow_rate", None, "m³/h"),
        ("%", "unitless", SQLAlchemyError("unavailable"), "L/min"),
        (
            "%",
            "unitless",
            RuntimeError("The database connection has not been established"),
            "L/min",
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
) -> None:
    """Relabel mask leak statistics stored as a percentage and keep any other unit.

    Args:
        recorder_mock (Recorder): In-memory Recorder holding the old statistics.
        hass (HomeAssistant): Home Assistant instance running the entry.
        monkeypatch (pytest.MonkeyPatch): Patch manager for the database failure.
        stored_unit (str): Unit of the statistics before the upgrade.
        unit_class (str): Recorder unit class matching the stored unit.
        metadata_error (Exception | None): Error raised when the first load reads the
            stored units, so the next load has to try again.
        expected_unit (str): Unit of the statistics after the upgrade.
    """
    entry = _entry(hass)
    entity_id = (
        er.async_get(hass)
        .async_get_or_create(
            "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_leakPercentile", config_entry=entry
        )
        .entity_id
    )
    _import_sensor_statistic(
        hass, entity_id, datetime(2026, 3, 1, 12, tzinfo=UTC), 4.0, unit_class, stored_unit
    )
    await async_wait_recording_done(hass)
    with monkeypatch.context() as context:
        if metadata_error is not None:
            context.setattr(recorder_module, "get_metadata", MagicMock(side_effect=metadata_error))
        await _setup(hass, entry)
    if metadata_error is not None:
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)
    await async_wait_recording_done(hass)

    (metadata,) = await recorder_mock.async_add_executor_job(list_statistic_ids, hass, {entity_id})
    assert metadata["statistics_unit_of_measurement"] == expected_unit
