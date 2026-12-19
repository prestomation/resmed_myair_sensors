"""Package-initialization tests that protect config-entry migration behavior."""

from homeassistant.core import HomeAssistant
import pytest

from custom_components.resmed_myair import async_migrate_entry, async_remove_entry
from custom_components.resmed_myair.const import CONF_REGION, DOMAIN, REGION_NA
from custom_components.resmed_myair.coordinator import sleep_history_store
from tests.common import MockConfigEntry


@pytest.fixture
def configure_hass() -> None:
    """Keep the real config entries so migrations update them."""


async def test_version_1_entry_gets_the_north_america_region(hass: HomeAssistant) -> None:
    """Version 1 entries, which supported only North America, get that region.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the config entry.
    """
    entry = MockConfigEntry(domain=DOMAIN, data={"foo": "bar"}, version=1)
    entry.add_to_hass(hass)

    assert await async_migrate_entry(hass, entry) is True

    assert (entry.version, entry.minor_version) == (2, 2)
    assert entry.data == {"foo": "bar", CONF_REGION: REGION_NA}


@pytest.mark.asyncio
async def test_async_remove_entry_removes_only_its_sleep_history(hass: HomeAssistant) -> None:
    """Removing an entry deletes its saved Sleep Records and keeps other entries' records.

    Args:
        hass (HomeAssistant): Home Assistant instance with isolated config storage.
    """
    removed = MockConfigEntry(domain=DOMAIN)
    retained = MockConfigEntry(domain=DOMAIN)
    records = [{"startDate": "2026-03-01", "totalUsage": 360}]
    await sleep_history_store(hass, removed).async_save(records)
    await sleep_history_store(hass, retained).async_save(records)

    await async_remove_entry(hass, removed)

    assert await sleep_history_store(hass, removed).async_load() is None
    assert await sleep_history_store(hass, retained).async_load() == records
