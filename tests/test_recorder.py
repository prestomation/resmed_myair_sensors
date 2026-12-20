"""Recorder platform tests for statistics unit migrations."""

from datetime import UTC, date, timedelta
import json
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from homeassistant.components.recorder import Recorder
from homeassistant.components.recorder.statistics import async_list_statistic_ids
from homeassistant.const import PERCENTAGE, UnitOfVolumeFlowRate
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util
import pytest

from custom_components.resmed_myair import recorder
from custom_components.resmed_myair.const import DOMAIN, MAX_DAILY_USAGE_ATTRIBUTE_DAYS
from custom_components.resmed_myair.models import MyAirSleepRecord
from tests.common import async_wait_recording_done

MANIFEST_PATH = Path(__file__).parents[1] / "custom_components/resmed_myair/manifest.json"


def test_manifest_loads_after_recorder_when_available() -> None:
    """Recorder support is optional but ordered before myAir when available."""
    manifest = json.loads(MANIFEST_PATH.read_text())

    assert "recorder" in manifest["after_dependencies"]
    assert "recorder" not in manifest["dependencies"]


async def test_async_custom_equivalent_units_maps_mask_leak_entities(hass: HomeAssistant) -> None:
    """Treat percent and liters per minute as equal only for this integration's mask leak.

    Args:
        hass (HomeAssistant): Home Assistant instance with the entity registry.
    """
    registry = er.async_get(hass)
    mask_leak, *_ = [
        registry.async_get_or_create("sensor", platform, f"{platform}_SN123_{key}").entity_id
        for platform, key in (
            (DOMAIN, "leakPercentile"),
            (DOMAIN, "usage"),
            ("other", "leakPercentile"),
        )
    ]

    assert recorder.async_custom_equivalent_units(hass) == {
        mask_leak: {PERCENTAGE: UnitOfVolumeFlowRate.LITERS_PER_MINUTE}
    }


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


async def test_async_import_sleep_record_statistics_skips_without_recorder(
    hass: HomeAssistant,
) -> None:
    """Ignore an import when the optional Recorder integration is absent.

    Args:
        hass (HomeAssistant): Home Assistant instance without Recorder.
    """
    night = MyAirSleepRecord.from_api({"startDate": "2026-03-01", "sleepScore": 90})

    recorder.async_import_sleep_record_statistics(hass, "SN123", [night])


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
    usage_stat = "resmed_myair:sn123_cpap_usage"
    ahi_stat = "resmed_myair:sn123_cpap_ahi_events_per_hour"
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


async def test_statistics_are_named_like_their_sensors_and_recover(
    recorder_mock: Recorder, hass: HomeAssistant
) -> None:
    """Save statistics under sensor-style IDs and recover them as myAir fields.

    Args:
        recorder_mock (Recorder): In-memory Recorder used for reads and writes.
        hass (HomeAssistant): Home Assistant instance supplied to the importer.
    """
    night = {
        "startDate": dt_util.now().date().isoformat(),
        "leakPercentile": 5.5,
        "maskPairCount": 2,
        "sleepScore": 90,
    }
    recorder.async_import_sleep_record_statistics(hass, "SN123", [MyAirSleepRecord.from_api(night)])
    await async_wait_recording_done(hass)

    assert {
        statistic["statistic_id"]: statistic["name"]
        for statistic in await async_list_statistic_ids(hass)
    } == {
        "resmed_myair:sn123_cpap_mask_leak": "CPAP Mask Leak",
        "resmed_myair:sn123_cpap_mask_on_off": "CPAP Mask On/Off",
        "resmed_myair:sn123_cpap_total_myair_score": "CPAP Total myAir Score",
    }
    assert await recorder.async_get_sleep_history_from_recorder(hass, "SN123") == [night]
