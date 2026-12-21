"""Home Assistant sensor entities for ResMed myAir account data."""

from abc import abstractmethod
from collections.abc import Mapping
from datetime import date, timedelta
import logging
from typing import Any, Final

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform, UnitOfTime
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity
from homeassistant.util import dt as dt_util

from .const import (
    DEVICE_SENSOR_DESCRIPTIONS,
    DOMAIN,
    EQUIPMENT_KEY_PREFIX,
    MAX_DAILY_USAGE_ATTRIBUTE_DAYS,
    NIGHTLY_TIMELINE_KEY,
    SLEEP_RECORD_INDEX_FIELDS,
    SLEEP_RECORD_SENSOR_DESCRIPTIONS,
    TIME_IN_APNEA_KEY,
    USAGE_KEY,
    VERSION,
)
from .coordinator import MyAirDataUpdateCoordinator, sensor_unique_id
from .models import MyAirCoordinatorData, MyAirDevice, MyAirSleepRecord
from .recorder import (
    HISTORICAL_STATISTICS,
    TIMELINE_STATISTICS,
    build_daily_usage_hours,
    historical_statistic_id,
    usage_minutes_to_hours,
)
from .redaction import redact_dict

_LOGGER: logging.Logger = logging.getLogger(__name__)
_SensorPayload = MyAirDevice | MyAirSleepRecord


def _coordinator_data(coordinator: MyAirDataUpdateCoordinator) -> MyAirCoordinatorData:
    """Normalize coordinator payloads before sensors read typed fields.

    Args:
        coordinator (MyAirDataUpdateCoordinator): Integration coordinator whose
            data may be unset during startup.

    Returns:
        MyAirCoordinatorData: Existing typed data, or an empty payload that keeps
            entity updates defensive.
    """
    if isinstance(coordinator.data, MyAirCoordinatorData):
        return coordinator.data
    return MyAirCoordinatorData()


def _parse_native_value(value: Any | None, description: SensorEntityDescription) -> Any | None:
    """Convert raw API strings for Home Assistant date and timestamp sensors.

    Args:
        value (Any | None): Raw value taken from a device or sleep-record payload.
        description (SensorEntityDescription): Entity description that declares any
            HA device class.

    Returns:
        Any | None: Parsed date/datetime values for matching device classes;
            otherwise the original value.
    """
    if isinstance(value, str) and description.device_class == SensorDeviceClass.DATE:
        return dt_util.parse_date(value)
    if isinstance(value, str) and description.device_class == SensorDeviceClass.TIMESTAMP:
        return dt_util.parse_datetime(value)
    return value


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Create all myAir sensor entities for a config entry.

    Args:
        hass (HomeAssistant): Home Assistant instance receiving the entities.
        config_entry (ConfigEntry): Loaded myAir config entry with coordinator
            runtime data.
        async_add_entities (AddEntitiesCallback): Home Assistant callback used to
            add entity instances.
    """
    _LOGGER.debug(
        "[sensor async_setup_entry] config_entry.data: %s", redact_dict(config_entry.data)
    )

    coordinator: MyAirDataUpdateCoordinator = config_entry.runtime_data

    sensors: list[MyAirBaseSensor] = []

    # Some sensors come from sleep data, which is a list with an entry for each of the last 30 days
    sensors.extend(
        MyAirSleepRecordSensor(key, desc, coordinator)
        for key, desc in SLEEP_RECORD_SENSOR_DESCRIPTIONS.items()
    )
    # Some sensors come from the device. Specifically, the last time the device reported new data
    sensors.extend(
        MyAirDeviceSensor(key, desc, coordinator)
        for key, desc in DEVICE_SENSOR_DESCRIPTIONS.items()
    )

    # We have some synthesized sensors, lets add those too
    sensors.extend(
        [
            MyAirUsageSensor(coordinator=coordinator),
            MyAirUsageAverageSensor(coordinator=coordinator, days=7),
            MyAirUsageAverageSensor(coordinator=coordinator, days=30),
            MyAirMostRecentSleepDate(coordinator=coordinator),
            MyAirTimeInApnea(coordinator),
            MyAirNightlyTimeline(coordinator),
        ]
    )

    async_add_entities(sensors, False)

    known_equipment: set[str] = set()

    @callback
    def add_equipment_sensors() -> None:
        """Create a sensor for each component myAir lists for the first time in this load."""
        new_components = [
            component
            for component in _coordinator_data(coordinator).equipment
            if component.key not in known_equipment
        ]
        if new_components:
            known_equipment.update(component.key for component in new_components)
            async_add_entities(
                [
                    MyAirEquipmentSensor(
                        component.key, f"CPAP {component.name} Replacement Days", coordinator
                    )
                    for component in new_components
                ]
            )

    add_equipment_sensors()

    # Like the other sensors, a registered equipment sensor exists even while myAir
    # does not list its component, such as after a failed request, and is then unknown.
    serial = _coordinator_data(coordinator).serial
    if serial is not None:
        prefix = sensor_unique_id(config_entry.entry_id, serial, EQUIPMENT_KEY_PREFIX)
        registered: dict[str, str] = {}
        for entry in er.async_entries_for_config_entry(er.async_get(hass), config_entry.entry_id):
            # Equipment keys contain no underscores, so the key follows the last one.
            key = entry.unique_id.rpartition("_")[2]
            if (
                entry.domain == Platform.SENSOR
                and entry.unique_id.startswith(prefix)
                and key not in known_equipment
            ):
                registered[key] = entry.original_name or key
        if registered:
            known_equipment.update(registered)
            async_add_entities(
                [MyAirEquipmentSensor(key, name, coordinator) for key, name in registered.items()]
            )
    config_entry.async_on_unload(coordinator.async_add_listener(add_equipment_sensors))


class MyAirBaseSensor(CoordinatorEntity[MyAirDataUpdateCoordinator], SensorEntity):
    """Base entity for sensors that share myAir device identity and availability."""

    def __init__(
        self,
        friendly_name: str,
        sensor_desc: SensorEntityDescription,
        coordinator: MyAirDataUpdateCoordinator,
    ) -> None:
        """Initialize the HA entity metadata shared by all myAir sensors.

        The Configured CPAP Device serial anchors the unique ID and device registry
        entry, while ``sensor_desc.key`` identifies the raw GraphQL field or
        synthesized value exposed by the concrete sensor.

        Args:
            friendly_name (str): Entity name shown in Home Assistant.
            sensor_desc (SensorEntityDescription): Home Assistant metadata and the
                myAir field key.
            coordinator (MyAirDataUpdateCoordinator): Data coordinator containing
                typed device and sleep snapshots.
        """
        super().__init__(coordinator)
        self.sensor_key: Final[str] = sensor_desc.key
        self.coordinator: MyAirDataUpdateCoordinator = coordinator
        self.entity_description: SensorEntityDescription = sensor_desc
        self._attr_name: str = friendly_name

        data = _coordinator_data(coordinator)
        serial = data.serial
        self._attr_unique_id: str = sensor_unique_id(
            coordinator.config_entry.entry_id, serial, self.sensor_key
        )
        if serial is None:
            # The coordinator moves this sensor to its serial-based unique ID later.
            return
        device = data.device
        if device is not None:
            self._attr_device_info = DeviceInfo(
                identifiers={(DOMAIN, serial)},
                suggested_area="Bedroom",
                sw_version=VERSION,
                manufacturer=device.manufacturer,
                model=device.model,
                name=device.name,
            )
        else:
            # Without a device payload, omit metadata so the device registry keeps its values.
            self._attr_device_info = DeviceInfo(
                identifiers={(DOMAIN, serial)},
                suggested_area="Bedroom",
                sw_version=VERSION,
            )

    @property
    def available(self) -> bool:
        """Return whether the latest refresh supplied data for the Configured CPAP Device.

        Data missing from a successful refresh leaves the sensor available with an
        unknown value.

        Returns:
            bool: ``False`` after a failed refresh or while the coordinator withholds
                data that it cannot attribute to the Configured CPAP Device.
        """
        return super().available and not _coordinator_data(self.coordinator).withheld

    async def async_added_to_hass(self) -> None:
        """Publish an initial state from already-fetched coordinator data."""
        await super().async_added_to_hass()
        self._handle_coordinator_update()

    @property
    def _historical_statistic_id(self) -> str | None:
        """Return the recorder statistic ID for this entity's imported history.

        Returns:
            str | None: Statistic ID for this sensor's imported nightly history, or
                ``None`` when it has none or the serial is not known yet.
        """
        serial = _coordinator_data(self.coordinator).serial
        statistic_desc = HISTORICAL_STATISTICS.get(self.sensor_key) or TIMELINE_STATISTICS.get(
            self.sensor_key
        )
        if statistic_desc is None or not serial:
            return None

        return historical_statistic_id(serial, statistic_desc.name)

    @property
    def extra_state_attributes(self) -> Mapping[str, Any] | None:
        """Preserve sensor attributes and expose the historical statistic ID when available.

        Returns:
            Mapping[str, Any] | None: Inherited attributes, plus ``historical_statistic_id``
                when this sensor has imported history.
        """
        attributes = super().extra_state_attributes
        statistic_id = self._historical_statistic_id
        if statistic_id is None:
            return attributes
        return {**(attributes or {}), "historical_statistic_id": statistic_id}

    @callback
    def async_registry_entry_updated(self) -> None:
        """Keep this sensor's unique ID in step with its registry entry.

        The coordinator can move a sensor built before the serial was known onto its
        serial-based unique ID while the sensor keeps running. Home Assistant may then
        remove and re-add this object, registering whatever unique ID it still holds.
        Copying the registry's unique ID keeps the re-added entity on the adopted ID.
        """
        if self.registry_entry is not None:
            self._attr_unique_id = self.registry_entry.unique_id
        super().async_registry_entry_updated()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Publish state only from data attributed to the Configured CPAP Device."""
        data = _coordinator_data(self.coordinator)
        if data.withheld:
            self._attr_native_value = None
        else:
            self._update_from_data(data)
        self.async_write_ha_state()

    @abstractmethod
    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Set this sensor's value from an attributed snapshot, or ``None`` when missing.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """


class MyAirTimeInApnea(MyAirBaseSensor):
    """Report the time myAir measured in apnea for the Current Data Date."""

    def __init__(self, coordinator: MyAirDataUpdateCoordinator) -> None:
        """Initialize the optional duration sensor.

        Args:
            coordinator (MyAirDataUpdateCoordinator): Coordinator supplying the sensor snapshot.
        """
        super().__init__(
            "CPAP Time in Apnea",
            SensorEntityDescription(
                key=TIME_IN_APNEA_KEY,
                device_class=SensorDeviceClass.DURATION,
                native_unit_of_measurement=UnitOfTime.SECONDS,
                state_class=SensorStateClass.MEASUREMENT,
                entity_registry_enabled_default=False,
            ),
            coordinator,
        )

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Set the current duration, with missing data represented as unknown.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        timeline = data.nightly_timeline
        self._attr_native_value = timeline.total_seconds_in_apnea if timeline else None


class MyAirNightlyTimeline(MyAirBaseSensor):
    """Report the Current Data Date with that night's timeline as attributes."""

    # The event list can be long and is refetched from myAir on demand.
    _unrecorded_attributes = frozenset({"events"})

    def __init__(self, coordinator: MyAirDataUpdateCoordinator) -> None:
        """Initialize the optional timeline sensor.

        Args:
            coordinator (MyAirDataUpdateCoordinator): Coordinator supplying the sensor snapshot.
        """
        super().__init__(
            "CPAP Nightly Timeline",
            SensorEntityDescription(
                key=NIGHTLY_TIMELINE_KEY,
                device_class=SensorDeviceClass.DATE,
                icon="mdi:chart-timeline-variant",
                entity_registry_enabled_default=False,
            ),
            coordinator,
        )

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Set the Current Data Date and that night's timeline, when received.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        latest = data.latest_sleep_record
        current_date = latest.start_date if latest else None
        timeline = data.nightly_timeline
        attributes = timeline.as_dict() if timeline is not None else None
        self._attr_native_value = current_date
        self._attr_extra_state_attributes = attributes or {}


class MyAirEquipmentSensor(MyAirBaseSensor):
    """Report the days left before one equipment component is due for replacement."""

    def __init__(self, key: str, name: str, coordinator: MyAirDataUpdateCoordinator) -> None:
        """Initialize the optional replacement countdown for a component.

        Args:
            key (str): Key of the equipment component.
            name (str): Entity name.
            coordinator (MyAirDataUpdateCoordinator): Coordinator supplying the sensor snapshot.
        """
        super().__init__(
            name,
            SensorEntityDescription(
                key=key,
                device_class=SensorDeviceClass.DURATION,
                native_unit_of_measurement=UnitOfTime.DAYS,
                icon="mdi:calendar-refresh",
                entity_registry_enabled_default=False,
            ),
            coordinator,
        )

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Set the countdown and its schedule, or unknown when myAir does not supply them.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        component = next((item for item in data.equipment if item.key == self.sensor_key), None)
        self._attr_native_value = component.remaining_days if component else None
        self._attr_extra_state_attributes = {
            "due_date": component.due_date.isoformat()
            if component and component.due_date
            else None,
            "total_days": component.total_days if component else None,
        }


class MyAirRawSensor(MyAirBaseSensor):
    """Base entity for sensors that read a raw API field from a model payload."""

    _missing_source_log: str = "Sensor data missing from coordinator data"
    _parse_error_source: str = "Sensor"

    @abstractmethod
    def _sensor_payload(self, data: MyAirCoordinatorData) -> _SensorPayload | None:
        """Return the model object that contains this sensor's raw API field.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.

        Returns:
            _SensorPayload | None: Device or sleep-record model for raw
                GraphQL-backed sensors, or ``None`` when the coordinator did not
                receive the required payload.
        """

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Read this sensor's key from its payload model.

        Subclasses select the source payload with ``_sensor_payload`` and configure
        source-specific log text; this class owns raw-key presence checks
        and date/timestamp conversion.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        payload: _SensorPayload | None = self._sensor_payload(data)
        if payload is None:
            _LOGGER.error(self._missing_source_log)
            value: Any | None = None
        elif self.sensor_key not in payload.raw:
            log_missing = (
                _LOGGER.debug if self.sensor_key in SLEEP_RECORD_INDEX_FIELDS else _LOGGER.error
            )
            log_missing("Unable to parse %s. %s", self._parse_error_source, self.sensor_key)
            value = None
        else:
            value = _parse_native_value(
                payload.native_value(self.sensor_key), self.entity_description
            )

        self._attr_native_value = value


class MyAirSleepRecordSensor(MyAirRawSensor):
    """Expose a configured GraphQL field from the newest nightly sleep record."""

    _missing_source_log = "Sleep record data missing from coordinator data"
    _parse_error_source = "Sleep Record"

    def _sensor_payload(self, data: MyAirCoordinatorData) -> _SensorPayload | None:
        """Select the latest dated sleep record from the coordinator snapshot.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.

        Returns:
            _SensorPayload | None: Most recent sleep record available for raw sleep
                metrics, or ``None`` before the API has returned any sleep history.
        """
        # The API always returns the previous month of data, so the client stores this
        # We assume this is ordered temporally and grab the last one: the latest one
        return data.latest_sleep_record


class MyAirDeviceSensor(MyAirRawSensor):
    """Expose a configured GraphQL field from the assigned CPAP device payload."""

    _missing_source_log = "Device data missing from coordinator data"
    _parse_error_source = "Device"

    def _sensor_payload(self, data: MyAirCoordinatorData) -> _SensorPayload | None:
        """Select the device metadata payload from the coordinator snapshot.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.

        Returns:
            _SensorPayload | None: Device payload used for raw device-backed
                sensors, or ``None`` before the API has returned the account's
                active flow generator.
        """
        return data.device


class MyAirUsageSensor(MyAirBaseSensor):
    """Expose the newest Sleep Record's CPAP usage in hours."""

    # The daily rows repeat saved history and imported statistics, and are about
    # 10 KB at 90 days, close to Recorder's 16 KB attribute limit.
    _unrecorded_attributes = frozenset({"daily_usage_hours", "daily_usage_hours_retained_days"})

    def __init__(
        self,
        coordinator: MyAirDataUpdateCoordinator,
    ) -> None:
        """Initialize the synthesized usage entity.

        Args:
            coordinator (MyAirDataUpdateCoordinator): Data coordinator that supplies
                sleep records.
        """
        desc = SensorEntityDescription(
            key=USAGE_KEY,
            device_class=SensorDeviceClass.DURATION,
            native_unit_of_measurement="h",
            state_class=SensorStateClass.MEASUREMENT,
        )

        super().__init__("CPAP Usage", desc, coordinator)

    @property
    def extra_state_attributes(self) -> Mapping[str, Any] | None:
        """Return extra state attributes for dashboard cards.

        Returns:
            Mapping[str, Any] | None: Inherited attributes plus the daily usage rows and
                the retained and available day counts.
        """
        attributes = dict(super().extra_state_attributes or {})
        chart_records = self.coordinator.sleep_history
        attributes["daily_usage_hours"] = build_daily_usage_hours(chart_records)
        attributes["daily_usage_hours_retained_days"] = MAX_DAILY_USAGE_ATTRIBUTE_DAYS
        attributes["daily_usage_hours_available_days"] = len(chart_records)
        return attributes

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Set the latest sleep record usage as decimal hours.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        latest_record = data.latest_sleep_record
        if latest_record is None:
            _LOGGER.error("Sleep record data missing from coordinator data")
            value: float | None = None
        else:
            value = (
                None
                if latest_record.total_usage_minutes is None
                else usage_minutes_to_hours(latest_record.total_usage_minutes)
            )
            if value is None:
                _LOGGER.error("Unable to parse Usage. totalUsage")

        self._attr_native_value = value


_USAGE_AVERAGE_ICONS: Final[Mapping[int, str]] = {
    7: "mdi:calendar-week",
    30: "mdi:calendar-month",
}


class MyAirUsageAverageSensor(MyAirBaseSensor):
    """Expose average nightly usage over the calendar days ending at the newest Sleep Record."""

    def __init__(
        self,
        coordinator: MyAirDataUpdateCoordinator,
        days: int,
    ) -> None:
        """Initialize a rolling usage average entity.

        Args:
            coordinator (MyAirDataUpdateCoordinator): Data coordinator that supplies
                sleep records.
            days (int): Number of calendar days, ending at the newest saved Sleep
                Record, included in the average.
        """
        desc = SensorEntityDescription(
            key=f"usageAverage{days}",
            device_class=SensorDeviceClass.DURATION,
            native_unit_of_measurement="h",
            state_class=SensorStateClass.MEASUREMENT,
            entity_registry_enabled_default=False,
            icon=_USAGE_AVERAGE_ICONS.get(days),
        )

        super().__init__(f"CPAP Usage {days} Day Average", desc, coordinator)
        self._days = days

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Average saved nightly usage over the configured calendar window.

        The window ends at the newest saved Sleep Record date. Days in the window
        without a Sleep Record or valid usage count as zero hours.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        history = self.coordinator.sleep_history
        if not history:
            self._attr_native_value = None
            return

        # Saved history is chronological and its dates are ISO strings.
        first_day = (
            date.fromisoformat(history[-1]["startDate"]) - timedelta(days=self._days - 1)
        ).isoformat()
        total_hours = sum(
            usage_minutes_to_hours(record["totalUsage"])
            for record in history
            if record["startDate"] >= first_day and record.get("totalUsage") is not None
        )
        self._attr_native_value = round(total_hours / self._days, 2)


class MyAirMostRecentSleepDate(MyAirBaseSensor):
    """Expose the newest sleep date whose record contains positive CPAP usage."""

    def __init__(
        self,
        coordinator: MyAirDataUpdateCoordinator,
    ) -> None:
        """Initialize the synthesized most-recent-sleep-date entity.

        The model filters out zero-usage records, so this date represents the
        latest night with actual CPAP use rather than the latest API row.

        Args:
            coordinator (MyAirDataUpdateCoordinator): Data coordinator that supplies
                sleep records.
        """
        desc = SensorEntityDescription(
            key="mostRecentSleepDate", device_class=SensorDeviceClass.DATE
        )

        super().__init__("Most Recent Sleep Date", desc, coordinator)

    def _update_from_data(self, data: MyAirCoordinatorData) -> None:
        """Set the model-derived latest date with non-zero CPAP usage.

        Args:
            data (MyAirCoordinatorData): Snapshot for the Configured CPAP Device.
        """
        value: date | None = data.most_recent_sleep_date
        self._attr_native_value = value
        if value is None:
            _LOGGER.error("Sleep record data missing from coordinator data")
