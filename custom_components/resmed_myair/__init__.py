"""Home Assistant Custom Component for ResMed myAir devices.

It uses the myair_client which is standalone and can be used outside Home Assistant
myair_client is a reverse engineering and can break at anytime.
"""

from collections.abc import MutableMapping
import logging
import re
from typing import Any

from aiohttp import DummyCookieJar
from homeassistant.components.sensor import DOMAIN as SENSOR_DOMAIN
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform, UnitOfTime
from homeassistant.core import HomeAssistant, ServiceCall, callback
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_create_clientsession
from homeassistant.helpers.config_validation import config_entry_only_config_schema
from homeassistant.helpers.typing import ConfigType

from .client.myair_client import MyAirConfig
from .client.rest_client import RESTClient
from .const import (
    CONF_DEVICE_TOKEN,
    CONF_PASSWORD,
    CONF_REGION,
    CONF_USER_NAME,
    DOMAIN,
    PLATFORMS,
    REGION_NA,
    USAGE_KEY,
    VERSION,
)
from .coordinator import MyAirDataUpdateCoordinator, device_mismatch_issue_id, sleep_history_store
from .recorder import async_migrate_statistics_units
from .redaction import redact_dict
from .services import async_setup_services

_LOGGER: logging.Logger = logging.getLogger(__name__)
_SERVICE_NAME_SANITIZER = re.compile(r"[^a-z0-9_]+")
_USAGE_MINUTES_OBJECT_ID_ENDING = re.compile(r"cpap_usage_minutes(_\d+)?$")
CONFIG_SCHEMA = config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, _config: ConfigType) -> bool:
    """Register actions that Home Assistant can discover before entries load.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        _config (ConfigType): Home Assistant configuration.

    Returns:
        bool: True once the actions are registered.
    """
    async_setup_services(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, config_entry: ConfigEntry) -> bool:
    """Set up the myAir coordinator, platform entities, and force-poll action.

    Args:
        hass (HomeAssistant): Home Assistant instance loading the integration.
        config_entry (ConfigEntry): Stored myAir account configuration.

    Returns:
        bool: ``True`` after config entry setup completes and the force-poll
            action is registered.
    """
    _LOGGER.info("Starting ResMed myAir Integration Version: %s", VERSION)
    _LOGGER.debug("[init async_setup_entry] config_entry.data: %s", redact_dict(config_entry.data))

    client_config: MyAirConfig = MyAirConfig(
        username=config_entry.data[CONF_USER_NAME],
        password=config_entry.data[CONF_PASSWORD],
        region=config_entry.data[CONF_REGION],
        device_token=config_entry.data.get(CONF_DEVICE_TOKEN, None),
    )
    client: RESTClient = RESTClient(
        client_config,
        async_create_clientsession(hass=hass, cookie_jar=DummyCookieJar(), raise_for_status=True),
    )

    coordinator: MyAirDataUpdateCoordinator = MyAirDataUpdateCoordinator(
        hass=hass, config_entry=config_entry, myair_client=client
    )

    config_entry.runtime_data = coordinator

    await coordinator.async_config_entry_first_refresh()

    # The sensor platform creates the CPAP device with its area, so it must set up first.
    await hass.config_entries.async_forward_entry_setups(config_entry, [Platform.SENSOR])
    await hass.config_entries.async_forward_entry_setups(config_entry, [Platform.BUTTON])

    sanitized_username = _SERVICE_NAME_SANITIZER.sub("_", client_config.username.casefold()).strip(
        "_"
    )
    service_name = f"force_poll_{sanitized_username}"

    async def refresh(call: ServiceCall) -> None:
        """Refresh data for the coordinator created by this load.

        Args:
            call (ServiceCall): Force-poll action call, which takes no parameters.
        """
        await coordinator.async_force_poll()

    @callback
    def remove_force_poll_action() -> None:
        """Remove this load's action if it still owns the registered name."""
        registered = hass.services.async_services_for_domain(DOMAIN).get(service_name)
        if registered is not None and registered.job.target is refresh:
            hass.services.async_remove(DOMAIN, service_name)

    hass.services.async_register(DOMAIN, service_name, refresh)
    config_entry.async_on_unload(remove_force_poll_action)
    return True


async def async_migrate_entry(hass: HomeAssistant, config_entry: ConfigEntry) -> bool:
    """Upgrade stored config-entry data between integration schema versions.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the config entry
            registry.
        config_entry (ConfigEntry): Existing myAir entry being loaded.

    Returns:
        bool: ``True`` so the entry loads. A statistics relabel that could not be read
            keeps the entry at its previous minor version, so it is tried again on
            the next load.
    """
    _LOGGER.debug("Migrating from version %s.%s", config_entry.version, config_entry.minor_version)

    if config_entry.version == 1:
        new: MutableMapping[str, Any] = {**config_entry.data}
        # v1 only supported NA by its implicit nature, so lets set it here
        new[CONF_REGION] = REGION_NA

        hass.config_entries.async_update_entry(config_entry, data=new, version=2)

        _LOGGER.info("Migration to version 2 successful")

    if config_entry.version == 2 and config_entry.minor_version < 2:
        _async_migrate_usage_sensors(hass, config_entry)
        if await async_migrate_statistics_units(hass, config_entry):
            hass.config_entries.async_update_entry(config_entry, minor_version=2)

            _LOGGER.info("Migration to version 2.2 successful")

    return True


@callback
def _async_migrate_usage_sensors(hass: HomeAssistant, config_entry: ConfigEntry) -> None:
    """Turn CPAP Usage Minutes into CPAP Usage and remove CPAP Usage Time.

    Recorder moves recorded states and statistics when an entity ID changes, so
    CPAP Usage keeps the history of CPAP Usage Minutes. An entity ID ending in
    cpap_usage_minutes, optionally followed by _<number>, is renamed and keeps that
    number; any other ID is kept. A unit the user chose still applies; otherwise the
    sensor switches to hours.

    Args:
        hass (HomeAssistant): Home Assistant instance with the entity registry.
        config_entry (ConfigEntry): myAir entry whose sensors are migrated.
    """
    registry = er.async_get(hass)
    for sensor in er.async_entries_for_config_entry(registry, config_entry.entry_id):
        if sensor.unique_id.endswith("_usageTime"):
            registry.async_remove(sensor.entity_id)
        elif sensor.unique_id.endswith("_totalUsage"):
            entity_id = sensor.entity_id
            object_id = entity_id.removeprefix(f"{SENSOR_DOMAIN}.")
            if match := _USAGE_MINUTES_OBJECT_ID_ENDING.search(object_id):
                object_id = f"{object_id[: match.start()]}cpap_usage{match.group(1) or ''}"
                entity_id = registry.async_get_available_entity_id(SENSOR_DOMAIN, object_id)
            registry.async_update_entity(
                sensor.entity_id,
                new_entity_id=entity_id,
                new_unique_id=sensor.unique_id.removesuffix("totalUsage") + USAGE_KEY,
            )
            # Without this, Home Assistant keeps showing an existing sensor in its old unit.
            registry.async_update_entity_options(
                entity_id,
                f"{SENSOR_DOMAIN}.private",
                {"suggested_unit_of_measurement": UnitOfTime.HOURS},
            )


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload myAir platforms for a removed or reloaded config entry.

    Args:
        hass (HomeAssistant): Home Assistant instance unloading the integration.
        entry (ConfigEntry): myAir config entry being unloaded.

    Returns:
        bool: Whether Home Assistant unloaded all forwarded platforms
            successfully.
    """
    _LOGGER.info("Unloading: %s", redact_dict(entry.data))
    unload_ok: bool = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    return unload_ok


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Delete the entry's stored sleep history and device-mismatch repair issue.

    Args:
        hass (HomeAssistant): Home Assistant instance removing the entry.
        entry (ConfigEntry): myAir config entry being deleted.
    """
    ir.async_delete_issue(hass, DOMAIN, device_mismatch_issue_id(entry.entry_id))
    await sleep_history_store(hass, entry).async_remove()
