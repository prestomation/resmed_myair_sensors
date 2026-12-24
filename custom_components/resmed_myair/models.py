"""Typed domain models for ResMed myAir API payloads."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
import logging
from math import isfinite
from typing import Any, Self

from homeassistant.util.json import JsonObjectType

from .const import EQUIPMENT_KEY_PREFIX, SCORE_COMPONENT_NAMES, SLEEP_RECORD_INDEX_FIELDS

_LOGGER: logging.Logger = logging.getLogger(__name__)


def _to_usage_minutes(raw_usage: Any) -> int | None:
    """Normalize myAir ``totalUsage`` values into whole minutes.

    Args:
        raw_usage (Any): API value that may arrive as an int, decimal-like string, float,
            or malformed scalar.

    Returns:
        int | None: Whole usage minutes, or ``None`` when the payload cannot
            represent usage.
    """
    if isinstance(raw_usage, bool):
        return None
    if isinstance(raw_usage, int):
        return raw_usage
    if isinstance(raw_usage, float | Decimal | str):
        try:
            usage_decimal = Decimal(str(raw_usage))
            usage_minutes = int(usage_decimal)
        except (
            InvalidOperation,
            OverflowError,
            ValueError,
        ):
            return None
        if usage_decimal != Decimal(usage_minutes):
            _LOGGER.info("Truncated fractional totalUsage value to minutes: %r", raw_usage)
        return usage_minutes
    return None


def _to_optional_str(raw: Any) -> str | None:
    """Keep string API fields while discarding unexpected payload types.

    Args:
        raw (Any): Raw field value from a myAir payload.

    Returns:
        str | None: The string value, or ``None`` for missing and non-string
            values.
    """
    if not isinstance(raw, str):
        return None
    return raw


def _to_optional_date(raw: Any) -> date | None:
    """Parse ISO date fields while tolerating malformed myAir payloads.

    Args:
        raw (Any): Raw date field from a myAir payload.

    Returns:
        date | None: Parsed date, or ``None`` when the field is missing or invalid.
    """
    if not isinstance(raw, str):
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class MyAirDevice:
    """Typed view of the assigned flow-generator payload and its raw source."""

    raw: dict[str, Any]
    serial_number: str
    manufacturer: str | None
    model: str | None
    name: str | None

    @classmethod
    def from_api(cls, data: Mapping[str, Any] | None) -> Self:
        """Build device metadata from a raw GraphQL device mapping.

        Args:
            data (Mapping[str, Any] | None): Raw myAir device payload, or
                ``None`` when the API omitted it.

        Returns:
            Self: Typed device with normalized serial, manufacturer, model, and
                name fields.
        """
        raw = dict(data or {})
        serial_number = raw.get("serialNumber", "")
        if not isinstance(serial_number, str):
            serial_number = ""
        return cls(
            raw=raw,
            serial_number=serial_number,
            manufacturer=_to_optional_str(raw.get("fgDeviceManufacturerName")),
            model=_to_optional_str(raw.get("deviceType")),
            name=_to_optional_str(raw.get("localizedName")),
        )

    def native_value(self, key: str) -> Any | None:
        """Read a sensor value from the original device payload.

        Args:
            key (str): GraphQL field name used by the sensor description.

        Returns:
            Any | None: Raw payload value, or ``None`` when the key is absent.
        """
        return self.raw.get(key)


@dataclass(frozen=True, slots=True)
class MyAirSleepRecord:
    """Typed view of a nightly sleep record and its derived usage fields."""

    raw: dict[str, Any]
    start_date: date | None
    total_usage_minutes: int | None
    has_usage: bool

    @classmethod
    def from_api(cls, data: Mapping[str, Any] | None) -> Self:
        """Build a sleep record from a raw GraphQL record mapping.

        Args:
            data (Mapping[str, Any] | None): Raw myAir sleep-record payload, or
                ``None`` when unavailable.

        Returns:
            Self: Typed record with parsed date and normalized minutes.
        """
        raw = dict(data or {})
        total_usage_minutes = _to_usage_minutes(raw.get("totalUsage"))
        has_usage = total_usage_minutes is not None and total_usage_minutes > 0
        return cls(
            raw=raw,
            start_date=_to_optional_date(raw.get("startDate")),
            total_usage_minutes=total_usage_minutes,
            has_usage=has_usage,
        )

    def native_value(self, key: str) -> Any | None:
        """Read a sensor value, validating respiratory indexes and score components.

        Args:
            key (str): GraphQL field name used by the sensor description.

        Returns:
            Any | None: Reported value, or ``None`` when absent or invalid.
        """
        value = self.raw.get(key)
        if key in SLEEP_RECORD_INDEX_FIELDS and (
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or (isinstance(value, float) and not isfinite(value))
            or value < 0
        ):
            return None
        if key in SCORE_COMPONENT_NAMES and (not isinstance(value, int) or isinstance(value, bool)):
            return None
        return value


def _event_time(raw: object) -> datetime | None:
    """Parse a myAir event timestamp with an explicit timezone.

    Args:
        raw (object): Timestamp from a respiratory or therapy status event.

    Returns:
        datetime | None: The offset-aware timestamp, or None for missing or invalid values.
    """
    if not isinstance(raw, str):
        return None
    try:
        timestamp = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def _seconds(raw: object) -> int | None:
    """Validate an integer duration reported by myAir.

    Args:
        raw (object): Duration in seconds.

    Returns:
        int | None: Nonnegative integer seconds, or None for missing or invalid values.
    """
    return raw if type(raw) is int and raw >= 0 else None


def _summary_number(raw: object) -> float | None:
    """Validate a numeric value from the nightly summary.

    Args:
        raw (object): AHI or usage hours reported by myAir.

    Returns:
        float | None: A finite, nonnegative value, or None when unavailable.
    """
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        return None
    return float(raw) if raw >= 0 and isfinite(raw) else None


@dataclass(frozen=True, slots=True)
class MyAirTherapyEvent:
    """A respiratory event or therapy status transition at its original time."""

    event_type: str
    timestamp: datetime
    end_timestamp: datetime | None = None
    duration_seconds: int | None = None

    def as_dict(self) -> JsonObjectType:
        """Serialize the event for a Home Assistant action response.

        Returns:
            JsonObjectType: The event timestamps and details myAir supplied.
        """
        event: JsonObjectType = {
            "type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
        }
        if self.end_timestamp is not None:
            event["end_timestamp"] = self.end_timestamp.isoformat()
        if self.duration_seconds is not None:
            event["duration_seconds"] = self.duration_seconds
        return event


def _timeline_events(raw: Mapping[str, Any]) -> tuple[MyAirTherapyEvent, ...] | None:
    """Merge complete myAir event lists, sorting by occurrence time.

    Args:
        raw (Mapping[str, Any]): Nightly Therapy Timeline payload.

    Returns:
        tuple[MyAirTherapyEvent, ...] | None: Ordered events, or None when either
            list cannot be reliably interpreted.
    """
    respiratory = raw.get("respiratoryEvents")
    therapy_status = raw.get("therapyStatusEvents")
    if not isinstance(respiratory, list) or not isinstance(therapy_status, list):
        return None

    events: list[MyAirTherapyEvent] = []
    for item in respiratory:
        if not isinstance(item, Mapping) or not (
            event_type := _to_optional_str(item.get("eventType"))
        ):
            return None
        start = _event_time(item.get("startDate"))
        end = _event_time(item.get("endDate"))
        timestamp = start or end
        if timestamp is None:
            return None
        events.append(
            MyAirTherapyEvent(
                event_type, timestamp, end if start else None, _seconds(item.get("durationSeconds"))
            )
        )

    for item in therapy_status:
        if (
            not isinstance(item, Mapping)
            or not (event_type := _to_optional_str(item.get("eventType")))
            or (timestamp := _event_time(item.get("date"))) is None
        ):
            return None
        events.append(MyAirTherapyEvent(event_type, timestamp))

    return tuple(sorted(events, key=lambda event: event.timestamp))


@dataclass(frozen=True, slots=True)
class MyAirNightlyTherapyTimeline:
    """The myAir summary and events for a single assigned date."""

    assigned_date: date
    ahi: float | None
    total_seconds_in_apnea: int | None
    total_usage_hours: float | None
    events: tuple[MyAirTherapyEvent, ...] | None

    @classmethod
    def from_api(cls, assigned_date: date, raw: Mapping[str, Any]) -> Self:
        """Parse a matching Nightly Therapy Timeline payload.

        Args:
            assigned_date (date): myAir-assigned date of this timeline.
            raw (Mapping[str, Any]): Timeline data returned by myAir.

        Returns:
            Self: Normalized summary and events.
        """
        return cls(
            assigned_date=assigned_date,
            ahi=_summary_number(raw.get("ahi")),
            total_seconds_in_apnea=_seconds(raw.get("totalSecondsInApnea")),
            total_usage_hours=_summary_number(raw.get("totalUsageHours")),
            events=_timeline_events(raw),
        )

    def as_dict(self) -> JsonObjectType | None:
        """Serialize the timeline for an action response or sensor attributes.

        Returns:
            JsonObjectType | None: The summary and chronological events, or None when
                myAir did not supply reliable event lists.
        """
        if self.events is None:
            return None
        return {
            "date": self.assigned_date.isoformat(),
            "ahi": self.ahi,
            "total_seconds_in_apnea": self.total_seconds_in_apnea,
            "total_usage_hours": self.total_usage_hours,
            "events": [event.as_dict() for event in self.events],
        }


@dataclass(frozen=True, slots=True)
class MyAirEquipmentComponent:
    """Replacement schedule of one CPAP or mask component registered in myAir.

    Attributes:
        key (str): Sensor key built from myAir's component type, plus the mask code
            for a mask component. It contains no underscores and does not depend on
            display names or list order.
        name (str): Display name from myAir in title case, including the mask name for a
            mask component.
        remaining_days (int | None): Days left before myAir's replacement due date.
        due_date (date | None): Date myAir says the component is due for replacement.
        total_days (int | None): Length of the replacement schedule in days.
        component_type (str): myAir's component type, such as ``filter`` or ``cushion``.
        mask_code (str | None): Code of the mask that owns the component, or None for
            a CPAP device component.
        mask_manufacturer_name (str | None): Manufacturer myAir lists for that mask,
            which a mask update must name.
        min_days (int | None): Shortest replacement interval myAir offers for the
            component, when its schedule configuration lists one.
        max_days (int | None): Longest replacement interval myAir offers.
    """

    key: str
    name: str
    remaining_days: int | None
    due_date: date | None
    total_days: int | None
    component_type: str
    mask_code: str | None = None
    mask_manufacturer_name: str | None = None
    min_days: int | None = None
    max_days: int | None = None

    @property
    def can_update(self) -> bool:
        """Return whether myAir can record a change to this component.

        myAir requires the manufacturer of a mask to update the mask's components, so a
        mask component whose manufacturer myAir does not give cannot be updated. A CPAP
        device component never needs one.

        Returns:
            bool: ``True`` for a CPAP device component or a mask component with a
                manufacturer, ``False`` for a mask component without one.
        """
        return self.mask_code is None or self.mask_manufacturer_name is not None


def _whole_days(raw: object) -> int | None:
    """Validate a day count from a replacement schedule.

    Args:
        raw (object): Day count reported by myAir, which may be negative when overdue.

    Returns:
        int | None: The day count, or None for missing or invalid values.
    """
    return raw if type(raw) is int else None


def _interval_limits(
    schedule_config: object, component_type: str, mask: Mapping[str, Any] | None
) -> tuple[int | None, int | None]:
    """Find the replacement interval limits myAir offers for one component.

    A mask item that names a cushion type applies only to a mask with that type.

    Args:
        schedule_config (object): ``equipmentManagement.scheduleConfig`` from myAir,
            with ``componentType`` aliased as ``fgComponentType`` and
            ``maskComponentType``.
        component_type (str): myAir's component type.
        mask (Mapping[str, Any] | None): Mask that owns the component, or None for
            the CPAP device.

    Returns:
        tuple[int | None, int | None]: Minimum and maximum days, or None for each
            limit myAir does not supply.
    """
    item_type, type_field = (
        ("FgEquipmentReplacementScheduleConfigItem", "fgComponentType")
        if mask is None
        else ("MaskEquipmentReplacementScheduleConfigItem", "maskComponentType")
    )
    for item in schedule_config if isinstance(schedule_config, list) else []:
        if (
            not isinstance(item, Mapping)
            or item.get("__typename") != item_type
            or item.get(type_field) != component_type
        ):
            continue
        cushion_type = item.get("cushionType")
        if (
            mask is not None
            and cushion_type is not None
            and cushion_type != mask.get("cushionType")
        ):
            continue
        return _whole_days(item.get("minRecurrenceDays")), _whole_days(
            item.get("maxRecurrenceDays")
        )
    return None, None


def _equipment_components(
    raw_components: object, schedule_config: object, mask: Mapping[str, Any] | None = None
) -> list[MyAirEquipmentComponent]:
    """Parse the component list of the CPAP device or of one mask.

    Components without a type are skipped because they cannot be identified
    between refreshes.

    Args:
        raw_components (object): Component list from myAir.
        schedule_config (object): ``equipmentManagement.scheduleConfig`` from myAir.
        mask (Mapping[str, Any] | None): Mask that owns the components, or None for
            the CPAP device.

    Returns:
        list[MyAirEquipmentComponent]: Components in the order myAir listed them.
    """
    if not isinstance(raw_components, list):
        return []
    owner = "device" if mask is None else f"mask-{mask['maskCode']}"
    mask_name = _to_optional_str(mask.get("localizedName")) if mask is not None else None
    mask_code = _to_optional_str(mask.get("maskCode")) if mask is not None else None
    manufacturer = _to_optional_str(mask.get("maskManufacturerName")) if mask is not None else None
    components: list[MyAirEquipmentComponent] = []
    for raw in raw_components:
        if not isinstance(raw, Mapping) or not (
            component_type := _to_optional_str(raw.get("componentType"))
        ):
            continue
        name = _to_optional_str(raw.get("localizedName")) or component_type
        needs_mask_name = mask_name is not None and mask_name not in name
        # myAir returns names such as "Humidifier tub". Raise only the first letters, so
        # that acronyms and product names keep their capitals.
        name = " ".join(word[:1].upper() + word[1:] for word in name.split())
        if needs_mask_name:
            name = f"{mask_name} {name}"
        replacement = raw.get("replacementInfo")
        if not isinstance(replacement, Mapping):
            replacement = {}
        due_date = _to_optional_str(replacement.get("dueDate"))
        min_days, max_days = _interval_limits(schedule_config, component_type, mask)
        components.append(
            MyAirEquipmentComponent(
                # Sensor keys must not contain underscores; see _registered_serial.
                key=f"{EQUIPMENT_KEY_PREFIX}{owner}-{component_type}".replace("_", "-"),
                name=name,
                remaining_days=_whole_days(replacement.get("remainingDays")),
                # Keep the calendar date if myAir appends a time.
                due_date=_to_optional_date(due_date[:10] if due_date else None),
                total_days=_whole_days(replacement.get("totalDays")),
                component_type=component_type,
                mask_code=mask_code,
                mask_manufacturer_name=manufacturer,
                min_days=min_days,
                max_days=max_days,
            )
        )
    return components


def equipment_from_api(
    patient_wrapper: Mapping[str, Any], serial: str, schedule_config: object = None
) -> tuple[MyAirEquipmentComponent, ...]:
    """Collect replacement schedules for the CPAP device and the account's masks.

    Args:
        patient_wrapper (Mapping[str, Any]): Decoded ``getPatientWrapper`` payload.
        serial (str): Serial of the Configured CPAP Device.
        schedule_config (object): ``equipmentManagement.scheduleConfig`` from myAir,
            which supplies each component's interval limits.

    Returns:
        tuple[MyAirEquipmentComponent, ...]: One component per key. Empty when myAir
            lists equipment for a different CPAP device only.
    """
    devices = patient_wrapper.get("fgDevices")
    masks = patient_wrapper.get("masks")
    device = next(
        (
            raw
            for raw in (devices if isinstance(devices, list) else [])
            if isinstance(raw, Mapping) and raw.get("serialNumber") == serial
        ),
        None,
    )
    if device is None:
        return ()
    components = _equipment_components(device.get("components"), schedule_config)
    for mask in masks if isinstance(masks, list) else []:
        # A mask without a code cannot be told apart from another mask.
        if isinstance(mask, Mapping) and _to_optional_str(mask.get("maskCode")):
            components.extend(_equipment_components(mask.get("components"), schedule_config, mask))
    unique: dict[str, MyAirEquipmentComponent] = {}
    for component in components:
        unique.setdefault(component.key, component)
    return tuple(unique.values())


@dataclass(frozen=True, slots=True)
class MyAirCoordinatorData:
    """Immutable snapshot of the latest myAir data for the Configured CPAP Device.

    Attributes:
        device (MyAirDevice | None): Device payload, when myAir returned one.
        sleep_records (tuple[MyAirSleepRecord, ...]): Recent Sleep Records.
        nightly_timeline (MyAirNightlyTherapyTimeline | None): Timeline for the
            Current Data Date, when requested and returned.
        equipment (tuple[MyAirEquipmentComponent, ...]): Equipment replacement
            schedules, when requested and returned.
        serial (str | None): Serial of the Configured CPAP Device, or ``None``
            until the entry has one.
        withheld (bool): Whether myAir data was withheld because it cannot be
            attributed to the Configured CPAP Device. A withheld snapshot carries
            no device, Sleep Record, timeline, or equipment data.
    """

    device: MyAirDevice | None = None
    sleep_records: tuple[MyAirSleepRecord, ...] = ()
    nightly_timeline: MyAirNightlyTherapyTimeline | None = None
    equipment: tuple[MyAirEquipmentComponent, ...] = ()
    serial: str | None = None
    withheld: bool = False

    @property
    def latest_sleep_record(self) -> MyAirSleepRecord | None:
        """Select the newest sleep record by start date.

        Returns:
            MyAirSleepRecord | None: Most recent record, or ``None`` when the
                coordinator has no records.
        """
        return max(
            self.sleep_records,
            key=lambda record: record.start_date or date.min,
            default=None,
        )

    @property
    def most_recent_sleep_date(self) -> date | None:
        """Find the newest sleep date with non-zero CPAP usage.

        Returns:
            date | None: Date of the most recent usage-bearing record, or ``None``
                if none qualify.
        """
        return max(
            (
                record.start_date
                for record in self.sleep_records
                if record.start_date and record.has_usage
            ),
            default=None,
        )
