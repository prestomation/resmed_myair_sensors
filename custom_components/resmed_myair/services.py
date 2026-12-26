"""Response actions for ResMed myAir."""

from datetime import date

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import ATTR_CONFIG_ENTRY_ID, ATTR_ENTITY_ID
from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
    callback,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv, entity_registry as er, service
from homeassistant.util import dt as dt_util
from homeassistant.util.dt import parse_date
import voluptuous as vol

from .const import DOMAIN, EQUIPMENT_ENTITY_DOMAINS, EQUIPMENT_KEY_PREFIX
from .coordinator import MYAIR_REQUEST_ERRORS, MyAirDataUpdateCoordinator, sensor_unique_id

_TIMELINE_ACTION = "get_nightly_timeline"
_REPLACEMENT_ACTION = "record_equipment_replacement"
_INTERVAL_ACTION = "set_replacement_interval"
# One entity, which Home Assistant passes as a list when it is given as a target.
_ONE_ENTITY = vol.All(cv.entity_ids, vol.Length(min=1, max=1))
# cv.date alone accepts a YAML date with a time, which cannot be compared with a date.
_REPLACEMENT_SCHEMA = vol.Schema(
    {vol.Required(ATTR_ENTITY_ID): _ONE_ENTITY, vol.Optional("date"): vol.All(cv.string, cv.date)}
)
_INTERVAL_SCHEMA = vol.Schema(
    {vol.Required(ATTR_ENTITY_ID): _ONE_ENTITY, vol.Required("days"): cv.positive_int}
)


def _equipment_target(
    hass: HomeAssistant, call: ServiceCall
) -> tuple[MyAirDataUpdateCoordinator, str]:
    """Find the coordinator and component key for an equipment action.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        call (ServiceCall): Action call naming an equipment sensor or button.

    Returns:
        tuple[MyAirDataUpdateCoordinator, str]: Coordinator of the entity's loaded
            entry and the component key.

    Raises:
        ServiceValidationError: The entity is not a myAir equipment entity of a
            loaded entry, or it belongs to a CPAP device the entry no longer tracks.
    """
    entry = er.async_get(hass).async_get(call.data[ATTR_ENTITY_ID][0])
    # Equipment keys contain no underscores, so the key follows the last one.
    key = entry.unique_id.rpartition("_")[2] if entry is not None else ""
    if (
        entry is None
        or entry.platform != DOMAIN
        or entry.domain not in EQUIPMENT_ENTITY_DOMAINS
        or not key.startswith(EQUIPMENT_KEY_PREFIX)
        or entry.config_entry_id is None
    ):
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="equipment_invalid_entity"
        )
    config_entry = hass.config_entries.async_get_entry(entry.config_entry_id)
    if config_entry is None or config_entry.state is not ConfigEntryState.LOADED:
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="equipment_entry_unloaded"
        )
    coordinator: MyAirDataUpdateCoordinator = config_entry.runtime_data
    serial = coordinator.data.serial
    if serial is not None and entry.unique_id != sensor_unique_id(
        config_entry.entry_id, serial, key
    ):
        # A leftover entity of a CPAP device the entry no longer tracks.
        raise ServiceValidationError(
            translation_domain=DOMAIN, translation_key="equipment_other_device"
        )
    return coordinator, key


@callback
def async_setup_services(hass: HomeAssistant) -> None:
    """Register the Nightly Therapy Timeline and equipment actions.

    Args:
        hass (HomeAssistant): Home Assistant instance.
    """

    async def get_nightly_timeline(call: ServiceCall) -> ServiceResponse:
        """Return the summary and ordered events for the requested night.

        Args:
            call (ServiceCall): Action call with the myAir config entry and assigned date.

        Returns:
            ServiceResponse: One Nightly Therapy Timeline.

        Raises:
            HomeAssistantError: myAir did not provide a usable timeline.
            ServiceValidationError: The account or date is missing or invalid.
        """
        entry_id = call.data.get(ATTR_CONFIG_ENTRY_ID)
        if not isinstance(entry_id, str) or not entry_id:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="timeline_missing_account"
            )
        raw_date = call.data.get("date")
        assigned_date = raw_date if type(raw_date) is date else None
        if isinstance(raw_date, str):
            assigned_date = parse_date(raw_date)
        if assigned_date is None:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="timeline_invalid_date"
            )
        entry = service.async_get_config_entry(hass, DOMAIN, entry_id)
        coordinator: MyAirDataUpdateCoordinator = entry.runtime_data
        try:
            timeline = await coordinator.async_get_nightly_therapy_timeline(assigned_date)
        except MYAIR_REQUEST_ERRORS:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="timeline_request_failed"
            ) from None
        response = timeline.as_dict() if timeline is not None else None
        if response is None:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="timeline_unavailable",
                translation_placeholders={"date": assigned_date.isoformat()},
            )
        return response

    async def record_equipment_replacement(call: ServiceCall) -> None:
        """Record in myAir that a component was replaced on a date, today by default.

        Args:
            call (ServiceCall): Action call with an equipment entity and optional date.

        Raises:
            ServiceValidationError: The date is in the future.
        """
        coordinator, key = _equipment_target(hass, call)
        today = dt_util.now().date()
        replaced_date: date = call.data.get("date", today)
        if replaced_date > today:
            # myAir accepts a future date and moves the due date by it.
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="equipment_future_date"
            )
        await coordinator.async_update_equipment(key, replaced_date=replaced_date)

    async def set_replacement_interval(call: ServiceCall) -> None:
        """Set the number of days between replacements of a component.

        Args:
            call (ServiceCall): Action call with an equipment entity and a day count.
        """
        coordinator, key = _equipment_target(hass, call)
        await coordinator.async_update_equipment(key, recurrence_days=call.data["days"])

    hass.services.async_register(
        DOMAIN,
        _REPLACEMENT_ACTION,
        record_equipment_replacement,
        schema=_REPLACEMENT_SCHEMA,
    )
    hass.services.async_register(
        DOMAIN,
        _INTERVAL_ACTION,
        set_replacement_interval,
        schema=_INTERVAL_SCHEMA,
    )

    service.async_register_admin_service(
        hass,
        DOMAIN,
        _TIMELINE_ACTION,
        get_nightly_timeline,
        # The action validates its input in the handler. Core supports a null schema.
        schema=None,  # type: ignore[arg-type]
        supports_response=SupportsResponse.ONLY,
    )
