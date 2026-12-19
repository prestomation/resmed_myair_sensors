"""Recorder platform tests for statistics unit migrations."""

import asyncio
from datetime import UTC, date, datetime, timedelta
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from zoneinfo import ZoneInfo

from homeassistant.components.recorder import Recorder, get_instance
from homeassistant.components.recorder.models import (
    StatisticData,
    StatisticMeanType,
    StatisticMetaData,
)
from homeassistant.components.recorder.statistics import (
    async_add_external_statistics,
    statistics_during_period,
)
from homeassistant.components.recorder.tasks import ImportStatisticsTask
from homeassistant.const import PERCENTAGE, UnitOfVolumeFlowRate
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util
from homeassistant.util.unit_conversion import VolumeFlowRateConverter
import pytest

from custom_components.resmed_myair import recorder
from custom_components.resmed_myair.const import MAX_DAILY_USAGE_ATTRIBUTE_DAYS
from custom_components.resmed_myair.models import MyAirSleepRecord

MANIFEST_PATH = Path(__file__).parents[1] / "custom_components/resmed_myair/manifest.json"


@pytest.fixture(autouse=True)
def configure_hass() -> None:
    """Let Recorder prepare its database before the Home Assistant fixture starts."""


def test_manifest_loads_after_recorder_when_available() -> None:
    """Recorder support is optional but ordered before myAir when available."""
    manifest = json.loads(MANIFEST_PATH.read_text())

    assert "recorder" in manifest["after_dependencies"]
    assert "recorder" not in manifest["dependencies"]


def test_async_custom_equivalent_units_maps_mask_leak_entities(
    monkeypatch: Any,
) -> None:
    """Mask leak statistics migrate from percent to liters per minute.

    Args:
        monkeypatch (Any): Pytest patch fixture used to provide the entity registry.
    """
    registry = SimpleNamespace(
        entities={
            "sensor.cpap_mask_leak": SimpleNamespace(
                entity_id="sensor.cpap_mask_leak",
                platform="resmed_myair",
                unique_id="resmed_myair_SN123_leakPercentile",
            ),
            "sensor.cpap_usage_minutes": SimpleNamespace(
                entity_id="sensor.cpap_usage_minutes",
                platform="resmed_myair",
                unique_id="resmed_myair_SN123_totalUsage",
            ),
            "sensor.other_mask_leak": SimpleNamespace(
                entity_id="sensor.other_mask_leak",
                platform="other",
                unique_id="other_SN123_leakPercentile",
            ),
        }
    )
    monkeypatch.setattr(recorder.er, "async_get", lambda hass: registry)

    assert recorder.async_custom_equivalent_units(SimpleNamespace()) == {
        "sensor.cpap_mask_leak": {
            PERCENTAGE: UnitOfVolumeFlowRate.LITERS_PER_MINUTE,
        },
    }


def test_async_migrate_mask_leak_statistics_metadata_updates_recorder(
    monkeypatch: Any,
) -> None:
    """Mask leak statistics metadata is relabeled to the new flow-rate unit.

    Args:
        monkeypatch (Any): Pytest patch fixture used to provide recorder and registry doubles.
    """
    registry = SimpleNamespace(
        entities={
            "sensor.cpap_mask_leak": SimpleNamespace(
                entity_id="sensor.cpap_mask_leak",
                platform="resmed_myair",
                unique_id="resmed_myair_SN123_leakPercentile",
            ),
            "sensor.cpap_usage_minutes": SimpleNamespace(
                entity_id="sensor.cpap_usage_minutes",
                platform="resmed_myair",
                unique_id="resmed_myair_SN123_totalUsage",
            ),
        }
    )
    recorder_instance = SimpleNamespace(async_update_statistics_metadata=MagicMock())
    monkeypatch.setattr(recorder.er, "async_get", lambda hass: registry)
    monkeypatch.setattr(recorder, "get_instance", lambda hass: recorder_instance)

    recorder.async_migrate_mask_leak_statistics_metadata(
        SimpleNamespace(data={recorder.DATA_INSTANCE: recorder_instance})
    )

    recorder_instance.async_update_statistics_metadata.assert_called_once_with(
        "sensor.cpap_mask_leak",
        new_unit_class=VolumeFlowRateConverter.UNIT_CLASS,
        new_unit_of_measurement=UnitOfVolumeFlowRate.LITERS_PER_MINUTE,
    )


def test_async_migrate_mask_leak_statistics_metadata_skips_without_recorder(
    monkeypatch: Any,
) -> None:
    """Mask leak metadata migration does not block setup when recorder is absent.

    Args:
        monkeypatch (Any): Pytest patch fixture used to provide a recorder lookup double.
    """
    recorder_instance = SimpleNamespace(async_update_statistics_metadata=MagicMock())
    monkeypatch.setattr(recorder, "get_instance", lambda hass: recorder_instance)

    recorder.async_migrate_mask_leak_statistics_metadata(SimpleNamespace(data={}))

    recorder_instance.async_update_statistics_metadata.assert_not_called()


def test_normalize_sleep_history_sorts_and_drops_invalid_records() -> None:
    """Sleep history normalization canonicalizes dates and excludes invalid records."""
    assert recorder.normalize_sleep_history(
        [
            {"startDate": "2099-01-01", "totalUsage": 60},
            {"startDate": "2026-03-10", "totalUsage": 120},
            {"startDate": "not-a-date", "totalUsage": 180},
            {"totalUsage": 240},
            {"startDate": "2026-3-2", "totalUsage": 60},
        ]
    ) == [
        {"startDate": "2026-03-02", "totalUsage": 60},
        {"startDate": "2026-03-10", "totalUsage": 120},
    ]


def test_build_daily_usage_hours_keeps_the_newest_days() -> None:
    """Daily usage chart attributes keep only the newest days."""
    first_day = date(2026, 1, 1)
    records = [
        {
            "startDate": (first_day + timedelta(days=offset)).isoformat(),
            "totalUsage": 360,
        }
        for offset in range(MAX_DAILY_USAGE_ATTRIBUTE_DAYS + 40)
    ]

    daily_usage_hours = recorder.build_daily_usage_hours(records)

    assert len(daily_usage_hours) == MAX_DAILY_USAGE_ATTRIBUTE_DAYS
    assert daily_usage_hours[0]["date"] == "2026-02-10"


def test_build_daily_usage_hours_validates_stored_usage() -> None:
    """Accept decimal strings and skip invalid stored usage values."""
    assert recorder.build_daily_usage_hours(
        [
            {"startDate": "2026-03-01", "totalUsage": "437.0", "leakPercentile": 5.5},
            {"startDate": "2026-03-02", "totalUsage": "abc"},
            {"startDate": "2026-03-03", "totalUsage": True},
        ]
    ) == [
        {
            "date": "2026-03-01",
            "hours": 7.28,
            "minutes": 437,
            "ahi": None,
            "mask_on_off": None,
            "mask_leak_l_min": 5.5,
            "myair_score": None,
        }
    ]


@pytest.mark.asyncio
async def test_async_import_historical_statistics_skips_without_recorder(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Skip historical imports when the optional Recorder integration is absent.

    Args:
        hass (HomeAssistant): Home Assistant instance without Recorder.
        monkeypatch (pytest.MonkeyPatch): Pytest patch fixture for the recorder lookup.
    """
    get_instance = MagicMock()
    monkeypatch.setattr(recorder, "get_instance", get_instance)

    await recorder.async_import_historical_statistics(
        hass,
        [MyAirSleepRecord.from_api({"startDate": "2026-03-01", "sleepScore": 90})],
        "resmed_myair:sn123_sleepscore",
        recorder.HistoricalStatisticDescription(
            name="CPAP Score",
            unit_of_measurement=None,
            value_fn=lambda record: record["sleepScore"],
        ),
    )

    get_instance.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("timezone", ["Asia/Tokyo", "Asia/Kolkata"])
async def test_async_import_historical_statistics_revises_existing_nights(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    timezone: str,
) -> None:
    """Keep usage and AHI correct for unsorted, revised, omitted, and late nights.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for reads and writes.
        hass (HomeAssistant): Home Assistant instance supplied to the importer.
        timezone (str): Home Assistant timezone for imported Sleep Record dates.
    """
    serial = "SN123"
    usage_stat = "resmed_myair:sn123_usage_sum"
    ahi_stat = "resmed_myair:sn123_ahi"
    usage_description = recorder.HISTORICAL_STATISTICS["usage"]
    ahi_description = recorder.HISTORICAL_STATISTICS["ahi"]

    async def import_window(records: list[dict[str, Any]]) -> None:
        """Import both metrics and wait until Recorder has committed them.

        Args:
            records (list[dict[str, Any]]): Sleep Records from the latest poll.
        """
        sleep_records = [MyAirSleepRecord.from_api(record) for record in records]
        await recorder.async_import_historical_statistics(
            hass, sleep_records, usage_stat, usage_description
        )
        await recorder.async_import_historical_statistics(
            hass, sleep_records, ahi_stat, ahi_description
        )
        await hass.async_add_executor_job(recorder_mock.block_till_done)
        await recorder_mock.async_block_till_done()

    correction = [
        {"startDate": "2026-03-02", "totalUsage": "360.0", "ahi": 2.5},
        {"startDate": "2026-03-03", "totalUsage": "abc"},
    ]
    dt_util.set_default_time_zone(ZoneInfo(timezone))
    try:
        await import_window(
            [
                {"startDate": "2026-03-02", "totalUsage": 0, "ahi": 0.0},
                {"startDate": "2026-03-03", "totalUsage": 120, "ahi": 1.2},
                {"startDate": "2026-03-05", "totalUsage": 60, "ahi": 1.1},
                {"startDate": "2026-03-01", "totalUsage": 420, "ahi": 1.0},
            ]
        )
        await import_window(correction)
        await import_window(correction)
        # myAir reports March 4 late, after March 5 is already stored.
        await import_window([{"startDate": "2026-03-04", "totalUsage": 180, "ahi": 1.5}])
        # A gap leaves no saved night in the window, so the total continues from the last one.
        await import_window([{"startDate": "2026-03-07", "totalUsage": 30, "ahi": 0.9}])
        recovered = await recorder.async_get_sleep_history_from_recorder(hass, serial)
    finally:
        dt_util.set_default_time_zone(UTC)

    assert recovered == [
        {"startDate": "2026-03-01", "totalUsage": 420, "ahi": 1.0},
        {"startDate": "2026-03-02", "totalUsage": 360, "ahi": 2.5},
        {"startDate": "2026-03-03", "totalUsage": 120, "ahi": 1.2},
        {"startDate": "2026-03-04", "totalUsage": 180, "ahi": 1.5},
        {"startDate": "2026-03-05", "totalUsage": 60, "ahi": 1.1},
        {"startDate": "2026-03-07", "totalUsage": 30, "ahi": 0.9},
    ]


@pytest.mark.asyncio
async def test_async_import_sleep_record_statistics_waits_for_running_import_baseline(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    enable_custom_integrations: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An import sees the usage sums of an earlier import that is still running on the Recorder.

    The earlier import is dequeued and held inside its run, so the Recorder queue is
    empty while it writes. ``async_block_till_done`` returns at once in that state.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for reads and writes.
        hass (HomeAssistant): Home Assistant instance supplied to the importer.
        enable_custom_integrations (None): Enables the custom integration loader.
        monkeypatch (pytest.MonkeyPatch): Pytest patch fixture that holds the earlier import.
    """
    serial = "SN1"
    usage_stat = recorder.historical_statistic_id(serial, "usage", "sum")

    gate = threading.Event()
    started = threading.Event()
    run_import = ImportStatisticsTask.run

    def run_first_import_held(self: ImportStatisticsTask, instance: Recorder) -> None:
        """Hold the first import on the Recorder thread until the test releases it.

        Args:
            self (ImportStatisticsTask): Queued import being run.
            instance (Recorder): Recorder instance executing the task.
        """
        if not started.is_set():
            started.set()
            gate.wait(10)
        run_import(self, instance)

    monkeypatch.setattr(ImportStatisticsTask, "run", run_first_import_held)
    # The earlier import: one hour on each of March 1 to 3, not written yet.
    async_add_external_statistics(
        hass,
        StatisticMetaData(
            mean_type=StatisticMeanType.NONE,
            has_sum=True,
            name="CPAP Usage",
            source="resmed_myair",
            statistic_id=usage_stat,
            unit_class="duration",
            unit_of_measurement="h",
        ),
        [
            StatisticData(
                start=datetime(2026, 3, day, tzinfo=dt_util.DEFAULT_TIME_ZONE), sum=float(day)
            )
            for day in (1, 2, 3)
        ],
    )
    try:
        # The earlier import is now held on the Recorder thread with nothing left in the queue.
        assert await hass.async_add_executor_job(started.wait, 10)
        later_import = hass.async_create_task(
            recorder.async_import_sleep_record_statistics(
                hass,
                serial,
                [
                    MyAirSleepRecord.from_api({"startDate": f"2026-03-0{day}", "totalUsage": 60})
                    for day in (2, 3, 4)
                ],
            )
        )
        # An import that does not wait for the running write reads a stale baseline and
        # finishes here; the fixed import is still waiting for the earlier write.
        await asyncio.wait({later_import}, timeout=0.2)
    finally:
        gate.set()
    await later_import
    await hass.async_add_executor_job(recorder_mock.block_till_done)
    await recorder_mock.async_block_till_done()

    rows = await get_instance(hass).async_add_executor_job(
        statistics_during_period,
        hass,
        dt_util.parse_datetime("2026-02-01T00:00:00+00:00"),
        None,
        {usage_stat},
        "day",
        None,
        {"sum"},
    )
    assert [row["sum"] for row in rows[usage_stat]] == [1.0, 2.0, 3.0, 4.0]
