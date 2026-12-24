"""Home Assistant buttons that record equipment replacements in myAir."""

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory, Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity
from homeassistant.util import dt as dt_util

from .const import DOMAIN
from .coordinator import MyAirDataUpdateCoordinator, sensor_unique_id
from .equipment import async_setup_equipment_entities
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
    async_setup_equipment_entities(
        hass,
        config_entry,
        async_add_entities,
        Platform.BUTTON,
        "Replaced",
        lambda key, name, serial: MyAirEquipmentReplacedButton(key, name, serial, coordinator),
    )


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
            bool: ``False`` after a failed refresh, while data is withheld, while
                myAir does not list the component, or while myAir gives no
                manufacturer for the component's mask.
        """
        data = self.coordinator.data
        return (
            super().available
            and isinstance(data, MyAirCoordinatorData)
            and not data.withheld
            and any(item.key == self.component_key and item.can_update for item in data.equipment)
        )

    async def async_press(self) -> None:
        """Record the replacement as of today in Home Assistant's time zone."""
        await self.coordinator.async_update_equipment(
            self.component_key, replaced_date=dt_util.now().date()
        )
