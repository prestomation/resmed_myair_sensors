"""Recorder platform support for resmed_myair statistics."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
import logging
from typing import Any, cast

from homeassistant.components.recorder import get_instance
from homeassistant.components.recorder.models import (
    StatisticData,
    StatisticMeanType,
    StatisticMetaData,
)
from homeassistant.components.recorder.statistics import (
    async_add_external_statistics,
    async_update_statistics_metadata,
    get_last_statistics,
    statistics_during_period,
)
from homeassistant.const import PERCENTAGE, UnitOfVolumeFlowRate
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.recorder import DATA_INSTANCE
from homeassistant.util import dt as dt_util, slugify
from homeassistant.util.unit_conversion import DurationConverter, VolumeFlowRateConverter
from sqlalchemy.exc import SQLAlchemyError

from .const import (
    DOMAIN,
    MAX_DAILY_USAGE_ATTRIBUTE_DAYS,
    MAX_HISTORY_DAYS,
    SLEEP_RECORD_SENSOR_DESCRIPTIONS,
)
from .models import MyAirSleepRecord

_MASK_LEAK_UNIQUE_ID_SUFFIX = "_leakPercentile"
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class HistoricalStatisticDescription:
    """Description of an imported nightly statistic."""

    name: str
    unit_of_measurement: str | None
    value_fn: Callable[[Mapping[str, Any]], float | int | None]
    unit_class: str | None = None
    import_mode: str = "state"
    round_digits: int | None = None


USAGE_KEY = "usage"


def _record_number(field: str) -> Callable[[Mapping[str, Any]], float | int | None]:
    """Build a value reader for one numeric Sleep Record field.

    Args:
        field (str): Raw myAir Sleep Record field.

    Returns:
        Callable[[Mapping[str, Any]], float | int | None]: Reader returning the
            field as a Recorder-compatible number, or ``None``.
    """
    return lambda record: _coerce_stat_number(record.get(field))


def _usage_hours(record: Mapping[str, Any]) -> float | None:
    """Read normalized usage minutes from a Sleep Record as hours.

    Args:
        record (Mapping[str, Any]): Normalized Sleep Record.

    Returns:
        float | None: Usage hours, or ``None`` when the record has no valid usage.
    """
    usage_minutes = record.get("totalUsage")
    return None if usage_minutes is None else usage_minutes_to_hours(usage_minutes)


# Unit class and rounding for each nightly field imported as a state statistic.
_STATE_STATISTIC_OPTIONS: Mapping[str, tuple[str | None, int | None]] = {
    "ahi": (None, 2),
    "maskPairCount": (None, None),
    "leakPercentile": (VolumeFlowRateConverter.UNIT_CLASS, 1),
    "sleepScore": (None, None),
}

# Nightly statistics imported for every entry, keyed by the sensor key in their IDs.
HISTORICAL_STATISTICS: Mapping[str, HistoricalStatisticDescription] = {
    USAGE_KEY: HistoricalStatisticDescription(
        name="CPAP Usage",
        unit_of_measurement="h",
        value_fn=_usage_hours,
        unit_class=DurationConverter.UNIT_CLASS,
        import_mode="sum",
        round_digits=2,
    ),
    **{
        description.key: HistoricalStatisticDescription(
            name=name,
            unit_of_measurement=description.native_unit_of_measurement,
            value_fn=_record_number(description.key),
            unit_class=_STATE_STATISTIC_OPTIONS[description.key][0],
            round_digits=_STATE_STATISTIC_OPTIONS[description.key][1],
        )
        for name, description in SLEEP_RECORD_SENSOR_DESCRIPTIONS.items()
        if description.key in _STATE_STATISTIC_OPTIONS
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


def historical_statistic_id(
    serial_number: str,
    sensor_key: str,
    import_mode: str = "state",
) -> str:
    """Build the recorder statistic ID for a sensor historical import.

    Args:
        serial_number (str): Flow generator serial number used in entity unique IDs.
        sensor_key (str): Sensor key or synthetic sensor key.
        import_mode (str): Recorder import mode; non-state imports get a suffix.

    Returns:
        str: Fully-qualified recorder statistic ID.
    """
    suffix = f"{sensor_key}_{import_mode}" if import_mode != "state" else sensor_key
    return f"{DOMAIN}:{slugify(f'{serial_number}_{suffix}')}"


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


async def async_import_historical_statistics(
    hass: HomeAssistant,
    sleep_records: Sequence[MyAirSleepRecord],
    statistic_id: str,
    statistic_desc: HistoricalStatisticDescription,
) -> None:
    """Import nightly historical data into recorder statistics.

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

    is_cumulative = statistic_desc.import_mode == "sum"

    metadata = cast(
        "StatisticMetaData",
        {
            "has_mean": False,
            "has_sum": is_cumulative,
            "mean_type": StatisticMeanType.NONE,
            "name": statistic_desc.name,
            "source": DOMAIN,
            "statistic_id": statistic_id,
            "unit_class": statistic_desc.unit_class,
            "unit_of_measurement": statistic_desc.unit_of_measurement,
        },
    )

    if statistic_desc.unit_of_measurement is not None or statistic_desc.unit_class is not None:
        async_update_statistics_metadata(
            hass,
            statistic_id,
            new_unit_class=statistic_desc.unit_class,
            new_unit_of_measurement=statistic_desc.unit_of_measurement,
        )

    if not values:
        return

    if is_cumulative:
        statistics = await _async_build_usage_sums(
            hass, statistic_id, values, statistic_desc.round_digits
        )
    else:
        statistics = [
            StatisticData(start=_local_midnight(day), state=value) for day, value in values.items()
        ]
    async_add_external_statistics(hass, metadata, statistics)


async def async_import_sleep_record_statistics(
    hass: HomeAssistant,
    serial_number: str,
    sleep_records: Sequence[MyAirSleepRecord],
) -> None:
    """Import every nightly statistic for one CPAP device.

    Args:
        hass (HomeAssistant): Home Assistant instance with Recorder access.
        serial_number (str): Configured CPAP Device serial used in statistic IDs.
        sleep_records (Sequence[MyAirSleepRecord]): Sleep Records from the latest
            refresh.
    """
    for sensor_key, statistic_desc in HISTORICAL_STATISTICS.items():
        await async_import_historical_statistics(
            hass,
            sleep_records,
            historical_statistic_id(serial_number, sensor_key, statistic_desc.import_mode),
            statistic_desc,
        )


async def _async_build_usage_sums(
    hass: HomeAssistant, statistic_id: str, values: Mapping[date, float], digits: int | None
) -> list[StatisticData]:
    """Recalculate cumulative usage from the first night being imported.

    Args:
        hass (HomeAssistant): Home Assistant instance with Recorder access.
        statistic_id (str): Usage-hours statistic to update.
        values (Mapping[date, float]): Valid nightly usage in hours from myAir.
        digits (int | None): Decimal places to keep in the cumulative total.

    Returns:
        list[StatisticData]: Updated cumulative rows in chronological order.
    """
    recorder = get_instance(hass)
    # Reads run on the DB executor and do not wait for statistics writes still queued on
    # the Recorder thread; wait so the baseline includes any earlier import.
    await recorder.async_block_till_done()
    existing = await recorder.async_add_executor_job(
        statistics_during_period,
        hass,
        _local_midnight(min(values)),
        None,
        {statistic_id},
        "hour",
        None,
        {"sum", "change"},
    )
    changes: dict[date, float] = {}
    running_sum: float | None = None
    for row in existing.get(statistic_id, []):
        total, change = row.get("sum"), row.get("change")
        if total is None or change is None:
            continue
        if running_sum is None:
            # Recorder's first change is relative to the last row before the window.
            running_sum = total - change
        changes[_statistics_row_date(row["start"])] = change

    if running_sum is None:
        previous = await recorder.async_add_executor_job(
            get_last_statistics, hass, 1, statistic_id, True, {"sum"}
        )
        latest = previous.get(statistic_id, [])
        running_sum = (latest[0].get("sum") or 0.0) if latest else 0.0

    # Keep stored changes for dates myAir no longer returns or has no valid usage for.
    changes.update(values)
    statistics: list[StatisticData] = []
    for day, change in sorted(changes.items()):
        running_sum = _round_stat_value(running_sum + change, digits)
        statistics.append(StatisticData(start=_local_midnight(day), sum=running_sum))
    return statistics


def _local_midnight(day: date) -> datetime:
    """Return the Recorder timestamp for a myAir Sleep Record date.

    Args:
        day (date): Date assigned by myAir.

    Returns:
        datetime: Start of that date in the Home Assistant timezone.
    """
    return datetime.combine(day, time.min, tzinfo=dt_util.DEFAULT_TIME_ZONE)


async def async_get_sleep_history_from_recorder(
    hass: HomeAssistant,
    serial_number: str | None,
) -> list[dict[str, Any]] | None:
    """Load sleep history recoverable from recorder statistics.

    Args:
        hass (HomeAssistant): Home Assistant instance with recorder access.
        serial_number (str | None): Flow generator serial number used in statistic
            IDs.

    Returns:
        list[dict[str, Any]] | None: Chronological sleep-history records
            reconstructed from recorder statistics; empty when Recorder is not
            loaded. ``None`` when recovery could not run because the serial is not
            known yet or the Recorder query failed, so the caller can try again.
    """
    if not serial_number:
        return None
    if DATA_INSTANCE not in hass.data:
        return []

    statistic_id = _usage_hours_sum_statistic_id(serial_number)
    state_statistic_ids = {
        _recorder_state_statistic_id(serial_number, sensor_key)
        for sensor_key in _STATE_STATISTIC_OPTIONS
    }
    start_time = dt_util.now() - timedelta(days=MAX_HISTORY_DAYS)
    try:
        recorder_stats = await get_instance(hass).async_add_executor_job(
            statistics_during_period,
            hass,
            start_time,
            None,
            {statistic_id, *state_statistic_ids},
            "day",
            None,
            {"change", "state"},
        )
    except (HomeAssistantError, SQLAlchemyError) as err:
        _LOGGER.warning("Could not recover myAir history from Recorder: %s", type(err).__name__)
        return None
    records_by_date: dict[str, dict[str, Any]] = {}

    for row in recorder_stats.get(statistic_id, []):
        change = row.get("change")
        if row.get("start") is None or change is None:
            continue
        start_date = _statistics_row_date(row["start"]).isoformat()
        records_by_date.setdefault(start_date, {"startDate": start_date})["totalUsage"] = max(
            round(float(change) * 60), 0
        )

    for sensor_key in _STATE_STATISTIC_OPTIONS:
        state_statistic_id = _recorder_state_statistic_id(serial_number, sensor_key)
        for row in recorder_stats.get(state_statistic_id, []):
            state = row.get("state")
            if row.get("start") is None or state is None:
                continue
            start_date = _statistics_row_date(row["start"]).isoformat()
            records_by_date.setdefault(start_date, {"startDate": start_date})[sensor_key] = state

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


@callback
def async_migrate_mask_leak_statistics_metadata(hass: HomeAssistant) -> None:
    """Relabel legacy mask leak statistics metadata to the corrected unit.

    Args:
        hass (HomeAssistant): Home Assistant instance with recorder and entity
            registry state.
    """
    if DATA_INSTANCE not in hass.data:
        return

    recorder_instance = get_instance(hass)

    for entity_id in _mask_leak_entity_ids(hass):
        recorder_instance.async_update_statistics_metadata(
            entity_id,
            new_unit_class=VolumeFlowRateConverter.UNIT_CLASS,
            new_unit_of_measurement=UnitOfVolumeFlowRate.LITERS_PER_MINUTE,
        )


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


def _usage_hours_sum_statistic_id(serial_number: str) -> str:
    """Build the recorder statistic ID for usage hours.

    Args:
        serial_number (str): Flow generator serial number.

    Returns:
        str: Usage-hours cumulative statistic ID.
    """
    return historical_statistic_id(serial_number, USAGE_KEY, "sum")


def _recorder_state_statistic_id(serial_number: str, sensor_key: str) -> str:
    """Build the recorder statistic ID for a nightly state metric.

    Args:
        serial_number (str): Flow generator serial number.
        sensor_key (str): Sensor key used in the statistic ID.

    Returns:
        str: State statistic ID for the requested field.
    """
    return historical_statistic_id(serial_number, sensor_key)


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
