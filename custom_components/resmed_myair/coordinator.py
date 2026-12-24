"""Device coordinator for resmed_myair."""

from asyncio import CancelledError, Lock, timeout, wait
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import date, datetime, timedelta
import logging
from typing import Any

from aiohttp import ClientError
from aiohttp.http_exceptions import HttpProcessingError
from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    HomeAssistantError,
    ServiceValidationError,
)
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .client.myair_client import (
    AuthenticationError,
    IncompleteAccountError,
    MyAirClient,
    ParsingError,
    ServiceUnavailableError,
    StaleSessionError,
)
from .const import (
    DEFAULT_UPDATE_RATE_MIN,
    DOMAIN,
    EQUIPMENT_ENTITY_DOMAINS,
    EQUIPMENT_KEY_PREFIX,
    HISTORY_STORE_VERSION,
    MAX_HISTORY_DAYS,
    OUTAGE_RETRY_MARGIN_SEC,
    TIMELINE_SENSOR_KEYS,
)
from .models import (
    MyAirCoordinatorData,
    MyAirDevice,
    MyAirEquipmentComponent,
    MyAirNightlyTherapyTimeline,
    MyAirSleepRecord,
)
from .recorder import (
    async_get_sleep_history_from_recorder,
    async_import_sleep_record_statistics,
    async_import_timeline_statistics,
    normalize_sleep_history,
    usage_window_records,
)

_LOGGER: logging.Logger = logging.getLogger(__name__)
_TIMELINE_TIMEOUT_SECONDS = 20
# Nights requested at a refresh that returned the same Sleep Records as the last full
# import. A week picks up later timeline changes in a small response.
_TIMELINE_REFRESH_NIGHTS = 7
_EQUIPMENT_TIMEOUT_SECONDS = 20
# Replacement schedules are counted in days, so most refreshes reuse the last response.
_EQUIPMENT_INTERVAL = timedelta(hours=6)
_PROVISIONAL_MARKER = "entry-"
# Errors a timeline or equipment request can raise when myAir cannot be reached or used.
MYAIR_REQUEST_ERRORS = (
    AuthenticationError,
    ClientError,
    HttpProcessingError,
    IncompleteAccountError,
    ParsingError,
    ServiceUnavailableError,
    TimeoutError,
)


def sensor_unique_id(config_entry_id: str, serial: str | None, key: str) -> str:
    """Build a sensor's registry key from the Configured CPAP Device serial.

    Args:
        config_entry_id (str): Entry that owns the sensor.
        serial (str | None): Serial of the Configured CPAP Device, or ``None``
            while unknown.
        key (str): Sensor key.

    Returns:
        str: The serial-based unique ID, or a provisional one that the coordinator
            replaces once the serial is known.
    """
    marker = serial or f"{_PROVISIONAL_MARKER}{config_entry_id}"
    return f"{DOMAIN}_{marker}_{key}"


def _check_interval(component: MyAirEquipmentComponent, recurrence_days: int | None) -> None:
    """Reject an interval outside the limits myAir offers, which myAir itself accepts.

    Args:
        component (MyAirEquipmentComponent): Component whose interval would change.
        recurrence_days (int | None): Requested days between replacements, if any.

    Raises:
        ServiceValidationError: The interval is below the minimum or above the maximum.
    """
    if recurrence_days is None:
        return
    low = component.min_days or 1
    high = component.max_days
    if recurrence_days < low or (high is not None and recurrence_days > high):
        raise ServiceValidationError(
            translation_domain=DOMAIN,
            translation_key="equipment_interval_out_of_range",
            translation_placeholders={
                "days": str(recurrence_days),
                "minimum": str(low),
                "maximum": str(high) if high is not None else "-",
            },
        )


def device_mismatch_issue_id(config_entry_id: str) -> str:
    """Return the repair issue ID used when myAir reports a different CPAP device.

    Args:
        config_entry_id (str): Entry configured for the original device.

    Returns:
        str: Issue ID scoped to the entry.
    """
    return f"device_mismatch_{config_entry_id}"


def sleep_history_store(hass: HomeAssistant, entry: ConfigEntry) -> Store[list[dict[str, Any]]]:
    """Open the entry-scoped store used by both setup and removal.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the storage.
        entry (ConfigEntry): myAir entry that owns the sleep history.

    Returns:
        Store[list[dict[str, Any]]]: Store for the entry's sleep records.
    """
    return Store(hass, HISTORY_STORE_VERSION, f"{entry.domain}_{entry.entry_id}_sleep_history")


class MyAirDataUpdateCoordinator(DataUpdateCoordinator[MyAirCoordinatorData]):
    """Fetch and cache the typed myAir payload consumed by sensor entities."""

    config_entry: ConfigEntry
    myair_client: MyAirClient

    def __init__(
        self,
        hass: HomeAssistant,
        config_entry: ConfigEntry,
        myair_client: MyAirClient,
    ) -> None:
        """Configure periodic myAir polling for a config entry.

        Args:
            hass (HomeAssistant): Home Assistant instance running the coordinator.
            config_entry (ConfigEntry): myAir config entry associated with this
                coordinator.
            myair_client (MyAirClient): Client used to authenticate and fetch
                myAir data.
        """
        _LOGGER.info("Initializing DataUpdateCoordinator for ResMed myAir")
        self.myair_client = myair_client
        self._sleep_history_store = sleep_history_store(hass, config_entry)
        self._sleep_history: list[dict[str, Any]] = []
        self._history_recovered: bool = False
        # Sleep Records last handed to the statistics import, to skip unchanged refreshes.
        self._imported_sleep_records: list[dict[str, Any]] | None = None
        # Timelines last handed to the statistics import, to skip unchanged nights.
        self._imported_timelines: dict[date, MyAirNightlyTherapyTimeline] = {}
        # Sleep Records whose nights all had their timelines requested and imported.
        self._timeline_sleep_records: tuple[MyAirSleepRecord, ...] | None = None
        self._equipment: tuple[MyAirEquipmentComponent, ...] = ()
        self._equipment_fetched_at: datetime | None = None
        self._equipment_discovery_date: date | None = None
        self._equipment_discovery_failed: date | None = None
        self._equipment_forced: bool = False
        self._client_lock = Lock()
        self._serial: str | None = config_entry.unique_id
        self._adopted_serial: str | None = None
        self._device_mismatch: bool = (
            ir.async_get(hass).async_get_issue(
                DOMAIN, device_mismatch_issue_id(config_entry.entry_id)
            )
            is not None
        )
        super().__init__(
            hass=hass,
            config_entry=config_entry,
            logger=_LOGGER,
            name="myAir update",
            update_interval=timedelta(minutes=DEFAULT_UPDATE_RATE_MIN),
        )

    async def _async_setup(self) -> None:
        """Load persisted sleep history before the first cloud refresh."""
        stored_history = await self._sleep_history_store.async_load()
        if stored_history is None:
            self._sleep_history = []
            return
        self._sleep_history = normalize_sleep_history(stored_history)

    async def _async_update_data(self) -> MyAirCoordinatorData:
        """Refresh myAir data, reporting myAir outages as a failed update.

        Returns:
            MyAirCoordinatorData: Typed coordinator payload containing any data
                available from myAir.

        Raises:
            UpdateFailed: When myAir reports a temporary outage such as scheduled
                maintenance. If myAir gives the outage end, the next refresh waits
                until shortly after it.
        """
        try:
            async with self._client_lock:
                return await self._async_fetch_data()
        except ServiceUnavailableError as err:
            retry_after: float | None = None
            if err.outage_end is not None:
                remaining = (err.outage_end - dt_util.utcnow()).total_seconds()
                if remaining > 0:
                    retry_after = remaining + OUTAGE_RETRY_MARGIN_SEC
            raise UpdateFailed(str(err), retry_after=retry_after) from err

    async def _async_fetch_data(self) -> MyAirCoordinatorData:
        """Refresh auth, device metadata, and recent sleep records.

        Returns:
            MyAirCoordinatorData: Typed coordinator payload containing any data
                available from myAir.
        """
        _LOGGER.info("Updating from myAir")

        await self._async_connect()

        device: MyAirDevice | None = None
        sleep_records: tuple[MyAirSleepRecord, ...] = ()
        fresh_auth_used = False

        try:
            device = await self.myair_client.get_user_device_data()
        except StaleSessionError as err:
            _LOGGER.info(
                "Device payload missing after token validation. %s: %s",
                type(err).__name__,
                err,
            )
            _LOGGER.info("Retrying device data with fresh authentication")
            await self._async_connect(force=True)
            fresh_auth_used = True
            try:
                device = await self.myair_client.get_user_device_data()
            except ParsingError as retry_err:
                _LOGGER.debug(
                    "Device data unavailable after fresh authentication. %s: %s",
                    type(retry_err).__name__,
                    retry_err,
                )
        except ParsingError as err:
            _LOGGER.debug(
                "Device data unavailable in myAir update. %s: %s",
                type(err).__name__,
                err,
            )

        if not self._update_device_identity(device):
            return MyAirCoordinatorData(serial=self._serial, withheld=True)

        try:
            sleep_records = tuple(await self.myair_client.get_sleep_records())
        except StaleSessionError as err:
            _LOGGER.info(
                "Sleep record payload missing after token validation. %s: %s",
                type(err).__name__,
                err,
            )
            if not fresh_auth_used:
                _LOGGER.info("Retrying sleep record data with fresh authentication")
                await self._async_connect(force=True)
                try:
                    sleep_records = tuple(await self.myair_client.get_sleep_records())
                except ParsingError as retry_err:
                    _LOGGER.debug(
                        "Sleep record data unavailable after fresh authentication. %s: %s",
                        type(retry_err).__name__,
                        retry_err,
                    )
        except ParsingError as err:
            _LOGGER.debug(
                "Sleep record data unavailable in myAir update. %s: %s",
                type(err).__name__,
                err,
            )

        history = self._sleep_history
        if self._serial and not self._history_recovered:
            recovered = await async_get_sleep_history_from_recorder(self.hass, self._serial)
            # None means the Recorder query failed; try again at the next refresh.
            if recovered is not None:
                self._history_recovered = True
                # Recorder fills gaps without overwriting newer values already saved from myAir.
                history = _merge_sleep_history(recovered, history)
                # Records imported before recovery skipped the window, so import them again.
                self._imported_sleep_records = None
        history = _merge_sleep_history(history, [record.raw for record in sleep_records])
        if history != self._sleep_history:
            await self._sleep_history_store.async_save(history)
            self._sleep_history = history

        self._import_statistics(sleep_records)
        data = MyAirCoordinatorData(device=device, sleep_records=sleep_records, serial=self._serial)
        latest = data.latest_sleep_record
        if latest and latest.start_date and self._timeline_sensor_enabled():
            timeline = await self._async_update_timelines(sleep_records, latest.start_date)
            data = replace(data, nightly_timeline=timeline)
        if self._serial:
            data = replace(data, equipment=await self._async_get_equipment(self._serial))
        return data

    async def _async_update_timelines(
        self, sleep_records: tuple[MyAirSleepRecord, ...], latest: date
    ) -> MyAirNightlyTherapyTimeline | None:
        """Import recent timelines and return the one for the Current Data Date.

        Every Sleep Record night is requested until that import succeeds, and again when
        the Sleep Records change, such as after a late upload of several nights. Other
        refreshes request only the last week. If a range fails, the latest night is
        requested alone so the timeline sensors stay current.

        Args:
            sleep_records (tuple[MyAirSleepRecord, ...]): Sleep Records from this refresh.
            latest (date): Current Data Date.

        Returns:
            MyAirNightlyTherapyTimeline | None: Timeline for the latest night, if
                myAir returned one.
        """
        oldest = min(record.start_date for record in sleep_records if record.start_date)
        start = oldest
        if sleep_records == self._timeline_sleep_records:
            start = max(oldest, latest - timedelta(days=_TIMELINE_REFRESH_NIGHTS - 1))
        for first_night in dict.fromkeys((start, latest)):
            try:
                async with timeout(_TIMELINE_TIMEOUT_SECONDS):
                    timelines = await self.myair_client.get_nightly_therapy_timelines(
                        first_night, latest
                    )
            except MYAIR_REQUEST_ERRORS as err:
                _LOGGER.debug(
                    "Nightly Therapy Timeline lookup from %s failed: %s",
                    first_night,
                    type(err).__name__,
                )
                continue
            if self._import_timeline_statistics(timelines) and first_night == oldest:
                self._timeline_sleep_records = sleep_records
            return next((item for item in timelines if item.assigned_date == latest), None)
        return None

    async def async_force_poll(self) -> None:
        """Refresh now, requesting equipment data even if it was fetched recently."""
        self._equipment_forced = True
        await self.async_refresh()

    async def _async_get_equipment(self, serial: str) -> tuple[MyAirEquipmentComponent, ...]:
        """Return equipment data, requesting it only when an entity needs it.

        While any equipment sensor or button is enabled, the data is requested again
        after a few hours, on a new day, at the refresh after a failed request, after an
        update is sent, or by a force poll. While none is registered, it is requested
        once a day so that the entities can be created, and once more at the next
        refresh if that request fails.

        Args:
            serial (str): Serial of the Configured CPAP Device.

        Returns:
            tuple[MyAirEquipmentComponent, ...]: Components from the latest response.
                Empty after a failed request.

        Raises:
            CancelledError: The refresh was cancelled while it waited on myAir.
        """
        now = dt_util.utcnow()
        today = dt_util.as_local(now).date()
        fetched_at = self._equipment_fetched_at
        fetched_today = fetched_at is not None and dt_util.as_local(fetched_at).date() == today
        forced = self._equipment_forced
        self._equipment_forced = False

        prefix = sensor_unique_id(self.config_entry.entry_id, serial, EQUIPMENT_KEY_PREFIX)
        registered = [
            entry
            for entry in er.async_entries_for_config_entry(
                er.async_get(self.hass), self.config_entry.entry_id
            )
            if entry.domain in EQUIPMENT_ENTITY_DOMAINS and entry.unique_id.startswith(prefix)
        ]
        if registered:
            if all(entry.disabled for entry in registered):
                return self._equipment
            if (
                fetched_at is not None
                and fetched_today
                and now - fetched_at < _EQUIPMENT_INTERVAL
                and not forced
            ):
                return self._equipment
        elif self._equipment_discovery_date == today and not forced:
            return self._equipment

        try:
            async with timeout(_EQUIPMENT_TIMEOUT_SECONDS):
                self._equipment = await self.myair_client.get_equipment(serial)
        except CancelledError:
            # A refresh cancelled while it waits on myAir, such as a force poll whose
            # script was stopped, leaves its forced request to the next one.
            self._equipment_forced = self._equipment_forced or forced
            raise
        except MYAIR_REQUEST_ERRORS as err:
            _LOGGER.debug("Equipment lookup failed: %s", type(err).__name__)
            # Like other data a refresh cannot get, the sensors become unknown, and the
            # next refresh requests the equipment again.
            self._equipment = ()
            self._equipment_fetched_at = None
            if not registered:
                # The first failure of the day clears an earlier successful discovery, so
                # the next refresh retries it. After a second failure discovery waits for
                # the next day, so an account whose requests always fail is not asked at
                # every refresh.
                self._equipment_discovery_date = (
                    today if self._equipment_discovery_failed == today else None
                )
            self._equipment_discovery_failed = today
        else:
            self._equipment_fetched_at = now
            self._equipment_discovery_date = today
        return self._equipment

    async def async_update_equipment(
        self,
        key: str,
        *,
        replaced_date: date | None = None,
        recurrence_days: int | None = None,
    ) -> None:
        """Record a replacement or a new interval in myAir, then refresh the equipment.

        Once started, the update and refresh finish even if the calling action is
        cancelled, because a cancelled refresh would leave the buttons unusable until the
        next one. As a task of the entry, the update also delays a reload, which could
        otherwise read the equipment before myAir applies the update. Home Assistant
        waits at most 10 seconds for it.

        Args:
            key (str): Key of the equipment component.
            replaced_date (date | None): Date the component was replaced.
            recurrence_days (int | None): New number of days between replacements.
        """
        update = self.config_entry.async_create_task(
            self.hass, self._async_update_and_refresh(key, replaced_date, recurrence_days)
        )
        # After a cancelled call nobody receives a failure, which would be logged as lost.
        update.add_done_callback(lambda task: task.cancelled() or task.exception())
        # Unlike awaiting the task, wait() does not cancel it with the call. shield() would
        # log a failure after a cancelled call on some Python versions.
        await wait([update])
        await update

    async def _async_update_and_refresh(
        self, key: str, replaced_date: date | None, recurrence_days: int | None
    ) -> None:
        """Send an equipment update to myAir, then refresh the equipment.

        The equipment is refreshed even when the update fails, because myAir may
        have applied an update whose answer was lost.

        Args:
            key (str): Key of the equipment component.
            replaced_date (date | None): Date the component was replaced.
            recurrence_days (int | None): New number of days between replacements.

        Raises:
            HomeAssistantError: The update request failed or myAir did not confirm it.
            RuntimeError: A runtime error while the same entry is still loaded.
            ServiceValidationError: The component is unknown, the CPAP device is
                unverified, the entry was unloaded, myAir gives no manufacturer for
                the component's mask, or the interval is outside the limits myAir
                offers for the component.
        """
        request_error: Exception | None = None
        async with self._client_lock:
            self._require_loaded_entry("equipment_entry_unloaded")
            serial = self._serial
            if serial is None or self.data.withheld:
                raise ServiceValidationError(
                    translation_domain=DOMAIN, translation_key="equipment_device_unverified"
                )
            try:
                async with timeout(_EQUIPMENT_TIMEOUT_SECONDS):
                    await self.myair_client.connect()
                    self._require_loaded_entry("equipment_entry_unloaded")
                    try:
                        await self._async_send_equipment_update(
                            serial, key, replaced_date, recurrence_days
                        )
                    except StaleSessionError:
                        # myAir rejected the session, so the update was not applied.
                        _LOGGER.info("Retrying equipment update with fresh authentication")
                        self._require_loaded_entry("equipment_entry_unloaded")
                        await self.myair_client.connect(force=True)
                        self._require_loaded_entry("equipment_entry_unloaded")
                        await self._async_send_equipment_update(
                            serial, key, replaced_date, recurrence_days
                        )
            except MYAIR_REQUEST_ERRORS as err:
                _LOGGER.debug("Equipment update failed: %s", type(err).__name__)
                request_error = err
            except RuntimeError:
                self._require_loaded_entry("equipment_entry_unloaded")
                raise
        await self.async_force_poll()
        if request_error is not None:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="equipment_update_failed"
            ) from request_error

    async def _async_send_equipment_update(
        self,
        serial: str,
        key: str,
        replaced_date: date | None,
        recurrence_days: int | None,
    ) -> None:
        """Find the component, check it and the interval, and send the update to myAir.

        Args:
            serial (str): Serial of the Configured CPAP Device.
            key (str): Key of the equipment component.
            replaced_date (date | None): Date the component was replaced.
            recurrence_days (int | None): New number of days between replacements.

        Raises:
            ServiceValidationError: myAir gives no manufacturer for the component's
                mask, or the interval is outside the limits myAir offers.
        """
        component = await self._async_equipment_component(serial, key)
        # The lookup may have waited on myAir, so the entry can have unloaded since
        # the caller last checked.
        self._require_loaded_entry("equipment_entry_unloaded")
        if not component.can_update:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="equipment_missing_manufacturer"
            )
        _check_interval(component, recurrence_days)
        await self.myair_client.update_equipment(
            serial,
            component,
            replaced_date=replaced_date,
            recurrence_days=recurrence_days,
        )

    async def _async_equipment_component(self, serial: str, key: str) -> MyAirEquipmentComponent:
        """Return a component from the latest equipment data, requesting it if needed.

        Args:
            serial (str): Serial of the Configured CPAP Device.
            key (str): Key of the equipment component.

        Returns:
            MyAirEquipmentComponent: The component myAir lists under that key.

        Raises:
            ServiceValidationError: myAir does not list the component.
        """
        component = next((item for item in self._equipment if item.key == key), None)
        if component is None:
            self._equipment = await self.myair_client.get_equipment(serial)
            self._equipment_fetched_at = dt_util.utcnow()
            component = next((item for item in self._equipment if item.key == key), None)
        if component is None:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="equipment_unknown_component"
            )
        return component

    def _import_statistics(self, sleep_records: tuple[MyAirSleepRecord, ...]) -> None:
        """Queue this refresh's Sleep Records for Recorder statistics.

        The import runs once per entry, whichever sensors are enabled, and only
        when myAir returned Sleep Records that differ from the last import. A
        refresh that finishes after the coordinator shut down imports nothing.

        Args:
            sleep_records (tuple[MyAirSleepRecord, ...]): Sleep Records attributed
                to the Configured CPAP Device by this refresh.
        """
        # A force poll still in flight across an unload or reload must not import
        # for the old coordinator, which would overwrite the new coordinator's values.
        if self._shutdown_requested:
            return
        serial = self._serial
        # Compare the records the importer keeps; future-dated rows are dropped
        # and must not mark a payload as imported.
        eligible_records = normalize_sleep_history([record.raw for record in sleep_records])
        if not serial or not eligible_records or eligible_records == self._imported_sleep_records:
            return
        self._imported_sleep_records = eligible_records
        # Until recovery has run, a night missing here may still have usage in Recorder.
        if self._history_recovered:
            # Ahead of the myAir records, so their usage wins for any night that reports it.
            window = usage_window_records(self._sleep_history)
            sleep_records = (*window, *sleep_records)
        try:
            async_import_sleep_record_statistics(self.hass, serial, sleep_records)
        except HomeAssistantError as err:
            self._imported_sleep_records = None
            _LOGGER.warning("Could not import myAir history into Recorder: %s", type(err).__name__)

    def _import_timeline_statistics(self, timelines: Sequence[MyAirNightlyTherapyTimeline]) -> bool:
        """Queue this refresh's new and changed timelines for Recorder statistics.

        A refresh that finishes after the coordinator shut down imports nothing.

        Args:
            timelines (Sequence[MyAirNightlyTherapyTimeline]): Timelines attributed to
                the Configured CPAP Device by this refresh.

        Returns:
            bool: True when myAir returned timelines and none still needs importing.
        """
        if self._shutdown_requested or not self._serial or not timelines:
            return False
        # The importer drops a future-dated night, so it must not count as imported.
        today = dt_util.now().date()
        changed = [
            timeline
            for timeline in timelines
            if timeline.assigned_date <= today
            and timeline != self._imported_timelines.get(timeline.assigned_date)
        ]
        if not changed:
            return True
        try:
            async_import_timeline_statistics(self.hass, self._serial, changed)
        except HomeAssistantError as err:
            _LOGGER.warning(
                "Could not import myAir timelines into Recorder: %s", type(err).__name__
            )
            return False
        self._imported_timelines |= {timeline.assigned_date: timeline for timeline in changed}
        return True

    def _update_device_identity(self, device: MyAirDevice | None) -> bool:
        """Decide whether this refresh's myAir data belongs to the Configured CPAP Device.

        A device payload that names another serial withholds data until a later
        payload names the configured serial again. A refresh without a device
        payload keeps the previous decision from this load.

        Args:
            device (MyAirDevice | None): Device returned by this refresh, if any.

        Returns:
            bool: True when the refresh's data can be attributed to the Configured
                CPAP Device.
        """
        observed = device.serial_number if device is not None and device.serial_number else None
        if self._serial is None:
            self._serial = self._registered_serial(observed) or observed
            if self._serial is None:
                _LOGGER.debug("Withholding myAir data until the CPAP device serial is known")
                return False
        serial = self._serial
        if serial != self._adopted_serial:
            self._adopt_placeholder_entities(serial)
            self._adopted_serial = serial

        if observed is not None:
            mismatch = observed != serial
            if mismatch and not self._device_mismatch:
                _LOGGER.warning(
                    "myAir reports a different CPAP device than this entry is configured for. "
                    "Withholding its data until myAir reports the configured device"
                )
            self._device_mismatch = mismatch
            issue_id = device_mismatch_issue_id(self.config_entry.entry_id)
            if mismatch:
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    issue_id,
                    is_fixable=False,
                    is_persistent=True,
                    severity=ir.IssueSeverity.WARNING,
                    translation_key="device_mismatch",
                    translation_placeholders={
                        "title": self.config_entry.title,
                        "configured": serial,
                        "reported": observed,
                    },
                )
            else:
                ir.async_delete_issue(self.hass, DOMAIN, issue_id)
        return not self._device_mismatch

    def _registered_serial(self, observed: str | None) -> str | None:
        """Recover a legacy entry's serial from its registered sensors.

        Args:
            observed (str | None): Serial reported by myAir in this refresh, if any.

        Returns:
            str | None: The observed serial when it is registered for this entry;
                otherwise the lowest-sorting registered serial; ``None`` when no
                serial is registered.
        """
        prefix = f"{DOMAIN}_"
        registry = er.async_get(self.hass)
        serials: set[str] = set()
        for entry in er.async_entries_for_config_entry(registry, self.config_entry.entry_id):
            if entry.domain != "sensor" or entry.platform != DOMAIN:
                continue
            if not entry.unique_id.startswith(prefix):
                continue
            # Sensor keys contain no underscores, so the serial precedes the last one.
            serial, _, key = entry.unique_id[len(prefix) :].rpartition("_")
            if serial and key and not serial.startswith(_PROVISIONAL_MARKER):
                serials.add(serial)
        if observed in serials:
            return observed
        return min(serials, default=None)

    def _adopt_placeholder_entities(self, serial: str) -> None:
        """Move sensors registered before the serial was known onto serial-based unique IDs.

        Entity IDs and opt-ins are preserved. A placeholder is left alone when a
        sensor with the target unique ID is already registered.

        Args:
            serial (str): Serial of the Configured CPAP Device.
        """
        registry = er.async_get(self.hass)
        entry_id = self.config_entry.entry_id
        entries = er.async_entries_for_config_entry(registry, entry_id)
        # A provisional ID takes precedence over one registered with a blank serial.
        for placeholder in (sensor_unique_id(entry_id, None, ""), f"{DOMAIN}__"):
            for entry in entries:
                if entry.domain != "sensor" or entry.platform != DOMAIN:
                    continue
                if not entry.unique_id.startswith(placeholder):
                    continue
                key = entry.unique_id[len(placeholder) :]
                unique_id = sensor_unique_id(entry_id, serial, key)
                if registry.async_get_entity_id("sensor", DOMAIN, unique_id) is None:
                    registry.async_update_entity(entry.entity_id, new_unique_id=unique_id)

    def _timeline_sensor_enabled(self) -> bool:
        """Check the registered sensors before making an optional timeline request.

        Returns:
            bool: True when any of this entry's timeline sensors is enabled.
        """
        registry = er.async_get(self.hass)
        entry_id = self.config_entry.entry_id
        for key in TIMELINE_SENSOR_KEYS:
            unique_id = sensor_unique_id(entry_id, self._serial, key)
            entity_id = registry.async_get_entity_id("sensor", DOMAIN, unique_id)
            entry = registry.async_get(entity_id) if entity_id else None
            if entry is not None and entry.config_entry_id == entry_id and not entry.disabled:
                return True
        return False

    async def async_get_nightly_therapy_timeline(
        self, assigned_date: date
    ) -> MyAirNightlyTherapyTimeline | None:
        """Fetch a timeline on demand without changing the sensor snapshot.

        Args:
            assigned_date (date): Date assigned to the night by myAir.

        Returns:
            MyAirNightlyTherapyTimeline | None: The requested timeline if available.

        Raises:
            ClientError: An HTTP client failure while the same entry is still loaded.
            RuntimeError: A runtime error while the same entry is still loaded.
            ServiceValidationError: The latest refresh withheld myAir data because
                it could not be attributed to the Configured CPAP Device.
        """
        async with self._client_lock, timeout(_TIMELINE_TIMEOUT_SECONDS):
            self._require_loaded_timeline_entry()
            if self.data.withheld:
                raise ServiceValidationError(
                    translation_domain=DOMAIN, translation_key="timeline_device_unverified"
                )
            try:
                await self.myair_client.connect()
                self._require_loaded_timeline_entry()
                try:
                    timeline = await self.myair_client.get_nightly_therapy_timeline(assigned_date)
                except StaleSessionError:
                    self._require_loaded_timeline_entry()
                    await self.myair_client.connect(force=True)
                    self._require_loaded_timeline_entry()
                    timeline = await self.myair_client.get_nightly_therapy_timeline(assigned_date)
            except ClientError, RuntimeError:
                self._require_loaded_timeline_entry()
                raise
            self._require_loaded_timeline_entry()
            return timeline

    def _require_loaded_timeline_entry(self) -> None:
        """Reject a timeline action if its original coordinator has been unloaded."""
        self._require_loaded_entry("timeline_entry_unloaded")

    def _require_loaded_entry(self, translation_key: str) -> None:
        """Reject an action if its original coordinator has been unloaded.

        Args:
            translation_key (str): Error to raise.

        Raises:
            ServiceValidationError: The entry is no longer using this coordinator.
        """
        entry = self.config_entry
        if entry.state is not ConfigEntryState.LOADED or entry.runtime_data is not self:
            raise ServiceValidationError(translation_domain=DOMAIN, translation_key=translation_key)

    async def _async_connect(self, *, force: bool = False) -> None:
        """Authenticate for a coordinator refresh and map auth failures.

        Args:
            force (bool): Whether to bypass cached-token validation and authenticate
                again.

        Raises:
            ConfigEntryAuthFailed: When myAir authentication requires user repair.
        """
        try:
            if force:
                await self.myair_client.connect(force=True)
            else:
                await self.myair_client.connect()
        except AuthenticationError as err:
            _LOGGER.error(
                "Authentication Error while updating. %s: %s",
                type(err).__name__,
                err,
            )
            raise ConfigEntryAuthFailed(
                f"Authentication Error while updating. {type(err).__name__}: {err}"
            ) from err

    @property
    def sleep_history(self) -> list[dict[str, Any]]:
        """Return saved Sleep Record history when data belongs to the Configured CPAP Device.

        Returns:
            list[dict[str, Any]]: Chronological saved Sleep Records, or an empty list
                while the latest refresh is withheld for another CPAP device.
        """
        data = self.data
        if isinstance(data, MyAirCoordinatorData) and data.withheld:
            return []
        return self._sleep_history


def _merge_sleep_history(
    existing_history: list[dict[str, Any]],
    latest_records: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Merge new cloud or recorder records into persisted sleep history.

    Args:
        existing_history (list[dict[str, Any]]): Persisted history from prior
            coordinator updates.
        latest_records (Sequence[Mapping[str, Any]]): New cloud or recorder rows.

    Returns:
        list[dict[str, Any]]: Chronological merged history, capped to the supported
            retention window.
    """
    merged_by_date: dict[str, dict[str, Any]] = {
        record["startDate"]: dict(record)
        for record in normalize_sleep_history(existing_history)
        if record.get("startDate")
    }
    for record in normalize_sleep_history(latest_records):
        start_date = record.get("startDate")
        if not start_date:
            continue
        merged_by_date[start_date] = {**merged_by_date.get(start_date, {}), **dict(record)}

    sorted_dates = sorted(merged_by_date)
    if len(sorted_dates) > MAX_HISTORY_DAYS:
        sorted_dates = sorted_dates[-MAX_HISTORY_DAYS:]
    return [merged_by_date[start_date] for start_date in sorted_dates]
