"""Home Assistant buttons that record equipment replacements in myAir."""

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory, Platform
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity
from homeassistant.util import dt as dt_util

from .const import DOMAIN
from .coordinator import MyAirDataUpdateCoordinator, registered_equipment_names, sensor_unique_id
from .models import MyAirCoordinatorData


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Create a replacement button for each equipment component myAir lists.

    Args:
        hass (HomeAssistant): Home Assistant instance receiving the entities.
        config_entry (ConfigEntry): Loaded myAir config entry with coordinator
            runtime data.
        async_add_entities (AddEntitiesCallback): Home Assistant callback used to
            add entity instances.
    """
    coordinator: MyAirDataUpdateCoordinator = config_entry.runtime_data
    known_equipment: set[str] = set()

    @callback
    def add_equipment_buttons() -> None:
        """Create a button for each component myAir lists for the first time in this load."""
        data = coordinator.data
        if not isinstance(data, MyAirCoordinatorData) or data.serial is None:
            return
        new_components = [
            component for component in data.equipment if component.key not in known_equipment
        ]
        if new_components:
            known_equipment.update(component.key for component in new_components)
            async_add_entities(
                [
                    MyAirEquipmentReplacedButton(
                        component.key, f"CPAP {component.name} Replaced", data.serial, coordinator
                    )
                    for component in new_components
                ]
            )

    add_equipment_buttons()

    # A registered button exists even while myAir does not list its component, such as
    # after a failed request, and is then unavailable.
    data = coordinator.data
    if isinstance(data, MyAirCoordinatorData) and data.serial is not None:
        registered = {
            key: name
            for key, name in registered_equipment_names(
                hass, config_entry.entry_id, data.serial, Platform.BUTTON
            ).items()
            if key not in known_equipment
        }
        if registered:
            known_equipment.update(registered)
            async_add_entities(
                [
                    MyAirEquipmentReplacedButton(key, name, data.serial, coordinator)
                    for key, name in registered.items()
                ]
            )
    config_entry.async_on_unload(coordinator.async_add_listener(add_equipment_buttons))


class MyAirEquipmentReplacedButton(CoordinatorEntity[MyAirDataUpdateCoordinator], ButtonEntity):
    """Record in myAir that one equipment component was replaced today."""

    _attr_entity_category = EntityCategory.CONFIG
    _attr_entity_registry_enabled_default = False
    _attr_icon = "mdi:autorenew"

    def __init__(
        self, key: str, name: str, serial: str, coordinator: MyAirDataUpdateCoordinator
    ) -> None:
        """Initialize the button for a component.

        Args:
            key (str): Key of the equipment component.
            name (str): Entity name.
            serial (str): Serial of the Configured CPAP Device.
            coordinator (MyAirDataUpdateCoordinator): Coordinator that sends the update.
        """
        super().__init__(coordinator)
        self.component_key = key
        self._attr_name = name
        # The same unique ID as the component's sensor, in the button domain.
        self._attr_unique_id = sensor_unique_id(coordinator.config_entry.entry_id, serial, key)
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, serial)})

    @property
    def available(self) -> bool:
        """Return whether myAir listed the component in the latest data.

        Returns:
            bool: ``False`` after a failed refresh, while data is withheld, or while
                myAir does not list the component.
        """
        data = self.coordinator.data
        return (
            super().available
            and isinstance(data, MyAirCoordinatorData)
            and not data.withheld
            and any(item.key == self.component_key for item in data.equipment)
        )

    async def async_press(self) -> None:
        """Record the replacement as of today in Home Assistant's time zone."""
        await self.coordinator.async_update_equipment(
            self.component_key, replaced_date=dt_util.now().date()
        )
