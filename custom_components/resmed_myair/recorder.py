"""Recorder platform support for resmed_myair statistics."""

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from functools import partial
import logging
from typing import Any

from homeassistant.components.recorder import get_instance
from homeassistant.components.recorder.models import (
    StatisticData,
    StatisticMeanType,
    StatisticMetaData,
)
from homeassistant.components.recorder.statistics import (
    async_add_external_statistics,
    get_metadata,
    statistics_during_period,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import PERCENTAGE, UnitOfTime, UnitOfVolumeFlowRate
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.recorder import DATA_INSTANCE
from homeassistant.util import dt as dt_util, slugify
from homeassistant.util.unit_conversion import DurationConverter, VolumeFlowRateConverter
from sqlalchemy.exc import SQLAlchemyError

from .const import (
    DOMAIN,
    EVENTS_PER_HOUR,
    MAX_DAILY_USAGE_ATTRIBUTE_DAYS,
    MAX_HISTORY_DAYS,
    SCORE_COMPONENT_NAMES,
    SLEEP_RECORD_INDEX_FIELDS,
    SLEEP_RECORD_SENSOR_DESCRIPTIONS,
    TIME_IN_APNEA_KEY,
    USAGE_KEY,
)
from .models import MyAirNightlyTherapyTimeline, MyAirSleepRecord

_MASK_LEAK_UNIQUE_ID_SUFFIX = "_leakPercentile"
# Old unit, new unit, and new unit class for sensors whose unit label changed.
_STATISTICS_UNIT_CHANGES: Mapping[str, tuple[str | None, str, str | None]] = {
    _MASK_LEAK_UNIQUE_ID_SUFFIX: (
        PERCENTAGE,
        UnitOfVolumeFlowRate.LITERS_PER_MINUTE,
        VolumeFlowRateConverter.UNIT_CLASS,
    ),
    "_ahi": (None, EVENTS_PER_HOUR, None),
}
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class HistoricalStatisticDescription:
    """Description of an imported nightly statistic."""

    name: str
    unit_of_measurement: str | None
    value_fn: Callable[[Mapping[str, Any]], float | int | None]
    unit_class: str | None = None
    round_digits: int | None = None


def _record_number(field: str) -> Callable[[Mapping[str, Any]], float | int | None]:
    """Build a value reader for one numeric Sleep Record field.

    Args:
        field (str): Raw myAir Sleep Record field.

    Returns:
        Callable[[Mapping[str, Any]], float | int | None]: Reader returning the
            field as a Recorder-compatible number, or ``None`` when the sensor
            would reject the value.
    """
    return lambda record: _coerce_stat_number(MyAirSleepRecord.from_api(record).native_value(field))


def _usage_hours(record: Mapping[str, Any]) -> float | None:
    """Read normalized usage minutes from a Sleep Record as hours.

    Args:
        record (Mapping[str, Any]): Normalized Sleep Record.

    Returns:
        float | None: Usage hours, or ``None`` when the record has no valid usage.
    """
    usage_minutes = record.get("totalUsage")
    return None if usage_minutes is None else usage_minutes_to_hours(usage_minutes)


# Unit class and rounding for each nightly field imported as a statistic.
_STATISTIC_OPTIONS: Mapping[str, tuple[str | None, int | None]] = {
    "ahi": (None, 2),
    **dict.fromkeys(SLEEP_RECORD_INDEX_FIELDS, (None, 2)),
    "maskPairCount": (None, None),
    "leakPercentile": (VolumeFlowRateConverter.UNIT_CLASS, 1),
    "sleepScore": (None, None),
    **dict.fromkeys(SCORE_COMPONENT_NAMES, (None, None)),
}

# Nightly statistics imported for every entry, keyed by sensor key. Each name matches
# its sensor, and the statistic ID is built from it, so renaming one changes its ID.
HISTORICAL_STATISTICS: Mapping[str, HistoricalStatisticDescription] = {
    USAGE_KEY: HistoricalStatisticDescription(
        name="CPAP Usage",
        unit_of_measurement="h",
        value_fn=_usage_hours,
        unit_class=DurationConverter.UNIT_CLASS,
        round_digits=2,
    ),
    **{
        description.key: HistoricalStatisticDescription(
            name=name,
            unit_of_measurement=description.native_unit_of_measurement,
            value_fn=_record_number(description.key),
            unit_class=_STATISTIC_OPTIONS[description.key][0],
            round_digits=_STATISTIC_OPTIONS[description.key][1],
        )
        for name, description in SLEEP_RECORD_SENSOR_DESCRIPTIONS.items()
        if description.key in _STATISTIC_OPTIONS
    },
}

# myAir respiratory event types counted for each night, with their statistic names.
# No sensor reports these. Renaming one changes its statistic ID.
_EVENT_COUNT_NAMES: Mapping[str, str] = {
    "obstructiveApnea": "CPAP Obstructive Apneas",
    "centralApnea": "CPAP Central Apneas",
    "hypopnea": "CPAP Hypopneas",
    "rera": "CPAP RERAs",
}

# Nightly statistics that need a Nightly Therapy Timeline. They are kept apart from
# HISTORICAL_STATISTICS because saved Sleep Record history is recovered from those.
TIMELINE_STATISTICS: Mapping[str, HistoricalStatisticDescription] = {
    TIME_IN_APNEA_KEY: HistoricalStatisticDescription(
        name="CPAP Time in Apnea",
        unit_of_measurement=UnitOfTime.SECONDS,
        value_fn=_record_number(TIME_IN_APNEA_KEY),
        unit_class=DurationConverter.UNIT_CLASS,
    ),
    **{
        f"{event_type}Count": HistoricalStatisticDescription(
            name=name,
            unit_of_measurement=None,
            value_fn=_record_number(f"{event_type}Count"),
        )
        for event_type, name in _EVENT_COUNT_NAMES.items()
    },
}


def normalize_sleep_history(history: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Normalize dates and usage minutes, then sort history by date.

    Args:
        history (Sequence[Mapping[str, Any]]): Raw sleep history mappings from
            storage, recorder, or the API.

    Returns:
        list[dict[str, Any]]: Chronologically sorted sleep history records safe for
            charting and import.
    """
    today = dt_util.now().date()
    normalized: list[dict[str, Any]] = []
    for record in history:
        raw_start_date = record.get("startDate")
        if not isinstance(raw_start_date, str):
            continue
        start_date = dt_util.parse_date(raw_start_date)
        if start_date is None or start_date > today:
            continue
        entry = {**record, "startDate": start_date.isoformat()}
        if "totalUsage" in entry:
            usage_minutes = MyAirSleepRecord.from_api(entry).total_usage_minutes
            if usage_minutes is None:
                del entry["totalUsage"]
            else:
                entry["totalUsage"] = usage_minutes
        normalized.append(entry)
    normalized.sort(key=lambda record: record["startDate"])
    return normalized


def usage_window_records(sleep_history: Sequence[Mapping[str, Any]]) -> list[MyAirSleepRecord]:
    """Build a usage record for each night in the recent usage window.

    Each night gets its saved usage, or zero when none was saved, so the statistics
    match the usage averages, which count a missing night as zero. Only the 30 days
    ending on the newest saved night are covered, and never before the oldest saved
    night: after a longer outage, myAir no longer returns the older nights, so their
    usage is unknown.

    Args:
        sleep_history (Sequence[Mapping[str, Any]]): Saved history in date order.

    Returns:
        list[MyAirSleepRecord]: One ``startDate`` and ``totalUsage`` record per night
            in the window.
    """
    if not sleep_history:
        return []
    usage_by_night = {
        record["startDate"]: record["totalUsage"]
        for record in sleep_history
        if record.get("totalUsage") is not None
    }
    newest = date.fromisoformat(sleep_history[-1]["startDate"])
    nights = [(newest - timedelta(days=offset)).isoformat() for offset in range(30)]
    return [
        MyAirSleepRecord.from_api({"startDate": night, "totalUsage": usage_by_night.get(night, 0)})
        for night in nights
        if night >= sleep_history[0]["startDate"]
    ]


def historical_statistic_id(
    serial_number: str,
    name: str,
) -> str:
    """Build the recorder statistic ID for a sensor historical import.

    The part after the serial matches the default entity ID of a sensor with the same
    name, such as ``cpap_mask_leak``.

    Args:
        serial_number (str): Flow generator serial number used in entity unique IDs.
        name (str): Statistic name, which is also the sensor name if it has one.

    Returns:
        str: Fully-qualified recorder statistic ID.
    """
    return f"{DOMAIN}:{slugify(f'{serial_number}_{name}')}"


def usage_minutes_to_hours(usage_minutes: int) -> float:
    """Convert usage minutes to rounded hours.

    Args:
        usage_minutes (int): Validated usage minutes.

    Returns:
        float: Non-negative decimal hours rounded for recorder statistics.
    """
    return round(max(usage_minutes, 0) / 60, 2)


def build_daily_usage_hours(sleep_records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Build daily usage history for frontend charts.

    Args:
        sleep_records (Sequence[Mapping[str, Any]]): Raw sleep records containing
            usage and optional detail fields.

    Returns:
        list[dict[str, Any]]: Chronological daily chart rows.
    """
    history: list[dict[str, Any]] = []
    for record in normalize_sleep_history(sleep_records)[-MAX_DAILY_USAGE_ATTRIBUTE_DAYS:]:
        usage_minutes = record.get("totalUsage")
        if usage_minutes is None:
            continue
        history.append(
            {
                "date": record["startDate"],
                "hours": usage_minutes_to_hours(usage_minutes),
                "minutes": max(usage_minutes, 0),
                "ahi": _coerce_stat_number(record.get("ahi")),
                "mask_on_off": _coerce_stat_number(record.get("maskPairCount")),
                "mask_leak_l_min": _coerce_stat_number(record.get("leakPercentile")),
                "myair_score": _coerce_stat_number(record.get("sleepScore")),
            }
        )
    return history


@callback
def async_import_historical_statistics(
    hass: HomeAssistant,
    sleep_records: Sequence[MyAirSleepRecord],
    statistic_id: str,
    statistic_desc: HistoricalStatisticDescription,
) -> None:
    """Queue nightly historical data for Recorder, replacing any value saved for a night.

    Args:
        hass (HomeAssistant): Home Assistant instance with recorder access.
        sleep_records (Sequence[MyAirSleepRecord]): Typed myAir sleep records from
            the latest API response.
        statistic_id (str): Recorder statistic ID to import into.
        statistic_desc (HistoricalStatisticDescription): Statistic value extraction
            and metadata description.
    """
    if not sleep_records or DATA_INSTANCE not in hass.data:
        return

    values: dict[date, float] = {}
    for record in normalize_sleep_history([record.raw for record in sleep_records]):
        if (value := statistic_desc.value_fn(record)) is not None:
            values[date.fromisoformat(record["startDate"])] = _round_stat_value(
                value, statistic_desc.round_digits
            )

    if not values:
        return

    metadata = StatisticMetaData(
        has_sum=False,
        mean_type=StatisticMeanType.ARITHMETIC,
        name=statistic_desc.name,
        source=DOMAIN,
        statistic_id=statistic_id,
        unit_class=statistic_desc.unit_class,
        unit_of_measurement=statistic_desc.unit_of_measurement,
    )
    async_add_external_statistics(
        hass,
        metadata,
        # One row per night, so Home Assistant can average nights by week or month.
        [
            StatisticData(start=_night_timestamp(day), mean=value, min=value, max=value)
            for day, value in values.items()
        ],
    )


@callback
def async_import_sleep_record_statistics(
    hass: HomeAssistant,
    serial_number: str,
    sleep_records: Sequence[MyAirSleepRecord],
) -> None:
    """Queue every nightly statistic for one CPAP device.

    Args:
        hass (HomeAssistant): Home Assistant instance with Recorder access.
        serial_number (str): Configured CPAP Device serial used in statistic IDs.
        sleep_records (Sequence[MyAirSleepRecord]): Sleep Records from the latest
            refresh.
    """
    for statistic_desc in HISTORICAL_STATISTICS.values():
        async_import_historical_statistics(
            hass,
            sleep_records,
            historical_statistic_id(serial_number, statistic_desc.name),
            statistic_desc,
        )


@callback
def async_import_timeline_statistics(
    hass: HomeAssistant,
    serial_number: str,
    timelines: Sequence[MyAirNightlyTherapyTimeline],
) -> None:
    """Queue each night's time in apnea and event counts for Recorder.

    Event counts are left out for a night when myAir did not supply reliable event
    lists, so a count already saved for that night is kept.

    Args:
        hass (HomeAssistant): Home Assistant instance with Recorder access.
        serial_number (str): Configured CPAP Device serial used in statistic IDs.
        timelines (Sequence[MyAirNightlyTherapyTimeline]): Timelines from the latest
            refresh.
    """
    records: list[MyAirSleepRecord] = []
    for timeline in timelines:
        night: dict[str, Any] = {
            "startDate": timeline.assigned_date.isoformat(),
            TIME_IN_APNEA_KEY: timeline.total_seconds_in_apnea,
        }
        if timeline.events is not None:
            counts = Counter(event.event_type for event in timeline.events)
            night |= {f"{event_type}Count": counts[event_type] for event_type in _EVENT_COUNT_NAMES}
        records.append(MyAirSleepRecord.from_api(night))
    for statistic_desc in TIMELINE_STATISTICS.values():
        async_import_historical_statistics(
            hass,
            records,
            historical_statistic_id(serial_number, statistic_desc.name),
            statistic_desc,
        )


def _night_timestamp(day: date) -> datetime:
    """Return the Recorder timestamp for a myAir Sleep Record date.

    The time is fixed at 10:00 UTC, so importing a night again after the Home Assistant
    time zone changes replaces its row instead of adding another. 10:00 UTC falls on
    the same date in every zone from UTC-10 to UTC+13. Outside that range, the time is
    moved only as far as needed to stay within the night's local day, so the night
    keeps its date. A night can still get two rows when the time zone moves to or from
    such a zone, because no single instant falls on the same date everywhere.

    Args:
        day (date): Date assigned by myAir.

    Returns:
        datetime: 10:00 UTC on that date, adjusted to fall on ``day`` in the Home
            Assistant time zone when needed.
    """
    midnight = datetime.combine(day, time.min, tzinfo=dt_util.DEFAULT_TIME_ZONE)
    fixed = datetime.combine(day, time(10), tzinfo=dt_util.UTC)
    return min(max(fixed, midnight), midnight + timedelta(hours=23))


async def async_get_sleep_history_from_recorder(
    hass: HomeAssistant,
    serial_number: str,
) -> list[dict[str, Any]] | None:
    """Load sleep history recoverable from recorder statistics.

    Args:
        hass (HomeAssistant): Home Assistant instance with recorder access.
        serial_number (str): Flow generator serial number used in statistic IDs.

    Returns:
        list[dict[str, Any]] | None: Chronological sleep-history records
            reconstructed from recorder statistics; empty when Recorder is not
            loaded. ``None`` when the Recorder query failed, so the caller can try
            again.
    """
    if DATA_INSTANCE not in hass.data:
        return []

    statistic_ids = {
        sensor_key: historical_statistic_id(serial_number, statistic_desc.name)
        for sensor_key, statistic_desc in HISTORICAL_STATISTICS.items()
    }
    start_time = dt_util.now() - timedelta(days=MAX_HISTORY_DAYS)
    try:
        recorder_stats = await get_instance(hass).async_add_executor_job(
            statistics_during_period,
            hass,
            start_time,
            None,
            set(statistic_ids.values()),
            "day",
            None,
            {"mean"},
        )
    except (HomeAssistantError, SQLAlchemyError) as err:
        _LOGGER.warning("Could not recover myAir history from Recorder: %s", type(err).__name__)
        return None
    records_by_date: dict[str, dict[str, Any]] = {}

    for sensor_key, statistic_id in statistic_ids.items():
        for row in recorder_stats.get(statistic_id, []):
            value = row.get("mean")
            if row.get("start") is None or value is None:
                continue
            # Zero usage can stand for a missing night, so it is not restored.
            if sensor_key == USAGE_KEY and value == 0:
                continue
            start_date = _statistics_row_date(row["start"]).isoformat()
            record = records_by_date.setdefault(start_date, {"startDate": start_date})
            if sensor_key == USAGE_KEY:
                record["totalUsage"] = round(value * 60)
            else:
                record[sensor_key] = value

    return normalize_sleep_history(list(records_by_date.values()))


def _mask_leak_entity_ids(hass: HomeAssistant) -> list[str]:
    """Return registered myAir mask leak entity IDs.

    Args:
        hass (HomeAssistant): Home Assistant instance with the entity registry.

    Returns:
        list[str]: Entity IDs for the mask leak sensor whose previous unit
            metadata may need migration.
    """
    entity_registry = er.async_get(hass)

    return [
        entry.entity_id
        for entry in entity_registry.entities.values()
        if entry.platform == DOMAIN
        and entry.unique_id.startswith(f"{DOMAIN}_")
        and entry.unique_id.endswith(_MASK_LEAK_UNIQUE_ID_SUFFIX)
    ]


async def async_migrate_statistics_units(hass: HomeAssistant, config_entry: ConfigEntry) -> bool:
    """Relabel an entry's statistics that were recorded under a sensor's previous unit.

    Mask leak was recorded as a percentage and AHI without a unit. The stored values
    are already in the current units, so only the labels change. Recorder would
    otherwise stop extending the statistics because the units do not convert.
    Statistics in any other unit, such as one the user chose, are left alone.

    Args:
        hass (HomeAssistant): Home Assistant instance with recorder and entity
            registry state.
        config_entry (ConfigEntry): myAir entry whose statistics are relabeled.

    Returns:
        bool: ``True`` when the relabel is done or Recorder is not loaded. ``False``
            when the stored units could not be read, so the relabel is left for the
            next load.
    """
    if DATA_INSTANCE not in hass.data:
        return True

    changes = {
        sensor.entity_id: change
        for sensor in er.async_entries_for_config_entry(er.async_get(hass), config_entry.entry_id)
        for suffix, change in _STATISTICS_UNIT_CHANGES.items()
        if sensor.unique_id.endswith(suffix)
    }
    recorder = get_instance(hass)
    try:
        stored = await recorder.async_add_executor_job(
            partial(get_metadata, hass, statistic_ids=set(changes))
        )
    except (HomeAssistantError, RuntimeError, SQLAlchemyError) as err:
        _LOGGER.warning(
            "Could not update myAir statistics units, will try again the next time the "
            "integration loads: %s",
            type(err).__name__,
        )
        return False

    for entity_id, (_, metadata) in stored.items():
        old_unit, new_unit, new_unit_class = changes[entity_id]
        if metadata["unit_of_measurement"] == old_unit:
            recorder.async_update_statistics_metadata(
                entity_id, new_unit_class=new_unit_class, new_unit_of_measurement=new_unit
            )
    return True


@callback
def async_custom_equivalent_units(hass: HomeAssistant) -> dict[str, dict[str | None, str]]:
    """Return custom equivalent units for long-term statistics migrations.

    Args:
        hass (HomeAssistant): Home Assistant instance with the entity registry.

    Returns:
        dict[str, dict[str | None, str]]: Entity-specific mappings from the old
            mask-leak unit to the supported volume flow rate unit. The value
            conversion is 1:1.
    """
    # AHI is left out on purpose: calling no unit and events/h equivalent lets the
    # period that spans the upgrade restore the unitless label, which stops recording.
    return {
        entity_id: {PERCENTAGE: UnitOfVolumeFlowRate.LITERS_PER_MINUTE}
        for entity_id in _mask_leak_entity_ids(hass)
    }


def _round_stat_value(value: float, digits: int | None) -> float:
    """Normalize a value for recorder statistics.

    Args:
        value (float): Raw numeric statistic value.
        digits (int | None): Optional decimal places to round to.

    Returns:
        float: Value suitable for recorder statistics.
    """
    rounded = round(float(value), digits) if digits is not None else float(value)
    return float(rounded)


def _coerce_stat_number(value: Any) -> float | int | None:
    """Convert a record value to a recorder-compatible number.

    Args:
        value (Any): Raw myAir value.

    Returns:
        float | int | None: Numeric value accepted by recorder statistics, otherwise
            ``None``.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int | float):
        return value
    try:
        return float(value)
    except TypeError, ValueError:
        return None


def _statistics_row_date(value: Any) -> date:
    """Convert recorder statistics row start values to a local date.

    Args:
        value (Any): Recorder row ``start`` value as a datetime or timestamp.

    Returns:
        date: Local date represented by the recorder row.

    Raises:
        TypeError: If the row start value has an unexpected type.
    """
    if isinstance(value, datetime):
        return dt_util.as_local(value).date()
    if isinstance(value, int | float):
        return dt_util.as_local(datetime.fromtimestamp(value, tz=dt_util.UTC)).date()
    raise TypeError(f"Unsupported statistics row start value: {value!r}")
