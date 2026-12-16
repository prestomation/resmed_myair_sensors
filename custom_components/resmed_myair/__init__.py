"""Home Assistant Custom Component for ResMed myAir devices.

It uses the myair_client which is standalone and can be used outside Home Assistant
myair_client is a reverse engineering and can break at anytime.
"""

from collections.abc import MutableMapping
import logging
import re
from typing import Any

from aiohttp import DummyCookieJar
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, ServiceCall, callback
from homeassistant.helpers import issue_registry as ir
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
    VERSION,
)
from .coordinator import MyAirDataUpdateCoordinator, device_mismatch_issue_id, sleep_history_store
from .recorder import async_migrate_mask_leak_statistics_metadata
from .redaction import redact_dict
from .services import async_setup_services

_LOGGER: logging.Logger = logging.getLogger(__name__)
_SERVICE_NAME_SANITIZER = re.compile(r"[^a-z0-9_]+")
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

    async_migrate_mask_leak_statistics_metadata(hass)

    await hass.config_entries.async_forward_entry_setups(config_entry, PLATFORMS)

    sanitized_username = _SERVICE_NAME_SANITIZER.sub("_", client_config.username.casefold()).strip(
        "_"
    )
    service_name = f"force_poll_{sanitized_username}"

    async def refresh(call: ServiceCall) -> None:
        """Refresh data for the coordinator created by this load.

        Args:
            call (ServiceCall): Force-poll action call, which takes no parameters.
        """
        await coordinator.async_refresh()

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
        bool: ``True`` after applying any needed migration.
    """
    _LOGGER.debug("Migrating from version %s", config_entry.version)

    if config_entry.version == 1:
        new: MutableMapping[str, Any] = {**config_entry.data}
        # v1 only supported NA by its implicit nature, so lets set it here
        new[CONF_REGION] = REGION_NA

        hass.config_entries.async_update_entry(config_entry, data=new, version=2)

        _LOGGER.info("Migration to version 2 successful")

    return True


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
