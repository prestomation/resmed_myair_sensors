"""Recorder platform tests for statistics unit migrations."""

from datetime import UTC, date, timedelta
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from zoneinfo import ZoneInfo

from homeassistant.components.recorder import Recorder
from homeassistant.components.recorder.statistics import async_list_statistic_ids
from homeassistant.const import PERCENTAGE, UnitOfVolumeFlowRate
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util
from homeassistant.util.unit_conversion import VolumeFlowRateConverter
import pytest

from custom_components.resmed_myair import recorder
from custom_components.resmed_myair.const import MAX_DAILY_USAGE_ATTRIBUTE_DAYS
from custom_components.resmed_myair.models import MyAirSleepRecord
from tests.common import async_wait_recording_done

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

    recorder.async_import_historical_statistics(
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

    A usage import whose only usage is invalid creates no statistic.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for reads and writes.
        hass (HomeAssistant): Home Assistant instance supplied to the importer.
        timezone (str): Home Assistant timezone for imported Sleep Record dates.
    """
    serial = "SN123"
    usage_stat = "resmed_myair:sn123_usage"
    ahi_stat = "resmed_myair:sn123_ahi"
    usage_description = recorder.HISTORICAL_STATISTICS["usage"]
    ahi_description = recorder.HISTORICAL_STATISTICS["ahi"]

    async def import_window(records: list[dict[str, Any]]) -> None:
        """Import both metrics and wait until Recorder has committed them.

        Args:
            records (list[dict[str, Any]]): Sleep Records from the latest poll.
        """
        sleep_records = [MyAirSleepRecord.from_api(record) for record in records]
        recorder.async_import_historical_statistics(
            hass, sleep_records, usage_stat, usage_description
        )
        recorder.async_import_historical_statistics(hass, sleep_records, ahi_stat, ahi_description)
        await async_wait_recording_done(hass)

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
        await import_window([{"startDate": "2026-03-07", "totalUsage": 30, "ahi": 0.9}])
        # A window with only invalid usage must not create an empty statistic.
        recorder.async_import_historical_statistics(
            hass,
            [MyAirSleepRecord.from_api({"startDate": "2026-03-08", "totalUsage": "abc"})],
            "resmed_myair:sn123_invalid_usage",
            usage_description,
        )
        await async_wait_recording_done(hass)
        assert await async_list_statistic_ids(hass, {"resmed_myair:sn123_invalid_usage"}) == []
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
