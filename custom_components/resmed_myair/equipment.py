"""Shared setup of the per-component equipment entities."""

from collections.abc import Callable

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import EQUIPMENT_KEY_PREFIX
from .coordinator import MyAirDataUpdateCoordinator, sensor_unique_id
from .models import MyAirCoordinatorData


@callback
def async_setup_equipment_entities(
    hass: HomeAssistant,
    config_entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
    platform: Platform,
    name_suffix: str,
    create_entity: Callable[[str, str, str], Entity],
) -> None:
    """Create one entity for each equipment component, now and as myAir lists new ones.

    A registered entity is created even while myAir does not list its component, such
    as after a failed request, so that it is not missing.

    Args:
        hass (HomeAssistant): Home Assistant instance receiving the entities.
        config_entry (ConfigEntry): Loaded myAir config entry with coordinator
            runtime data.
        async_add_entities (AddEntitiesCallback): Home Assistant callback used to
            add entity instances.
        platform (Platform): Platform the entities belong to.
        name_suffix (str): Text that follows the component name in the entity name.
        create_entity (Callable[[str, str, str], Entity]): Builds an entity from the
            component key, the entity name, and the CPAP device serial.
    """
    coordinator: MyAirDataUpdateCoordinator = config_entry.runtime_data
    known: set[str] = set()

    @callback
    def add_new(names: dict[str, str], serial: str) -> None:
        """Create the entities that do not exist yet in this load.

        Args:
            names (dict[str, str]): Entity name by component key.
            serial (str): Serial of the Configured CPAP Device.
        """
        new = {key: name for key, name in names.items() if key not in known}
        if new:
            known.update(new)
            async_add_entities([create_entity(key, name, serial) for key, name in new.items()])

    @callback
    def add_listed() -> None:
        """Create an entity for each component myAir lists for the first time in this load."""
        data = coordinator.data
        if isinstance(data, MyAirCoordinatorData) and data.serial is not None:
            add_new(
                {item.key: f"CPAP {item.name} {name_suffix}" for item in data.equipment},
                data.serial,
            )

    add_listed()
    data = coordinator.data
    if isinstance(data, MyAirCoordinatorData) and data.serial is not None:
        prefix = sensor_unique_id(config_entry.entry_id, data.serial, EQUIPMENT_KEY_PREFIX)
        registered: dict[str, str] = {}
        for entry in er.async_entries_for_config_entry(er.async_get(hass), config_entry.entry_id):
            if entry.domain == platform and entry.unique_id.startswith(prefix):
                # Equipment keys contain no underscores, so the key follows the last one.
                key = entry.unique_id.rpartition("_")[2]
                registered[key] = entry.original_name or key
        add_new(registered, data.serial)
    config_entry.async_on_unload(coordinator.async_add_listener(add_listed))
