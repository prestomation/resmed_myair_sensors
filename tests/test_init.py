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


@pytest.mark.parametrize(
    ("version", "minor_version", "expected_data"),
    [
        (1, 1, {"foo": "bar", CONF_REGION: REGION_NA}),
        (2, 1, {"foo": "bar"}),
        (2, 2, {"foo": "bar"}),
    ],
)
async def test_async_migrate_entry_versions(
    hass: HomeAssistant,
    version: int,
    minor_version: int,
    expected_data: dict[str, object],
) -> None:
    """Bring every stored version to 2.2, adding a region only to version 1 entries.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the config entry.
        version (int): Stored config-entry major version.
        minor_version (int): Stored config-entry minor version.
        expected_data (dict[str, object]): Entry data expected after migration.
    """
    entry = MockConfigEntry(
        domain=DOMAIN, data={"foo": "bar"}, version=version, minor_version=minor_version
    )
    entry.add_to_hass(hass)

    assert await async_migrate_entry(hass, entry) is True

    assert (entry.version, entry.minor_version) == (2, 2)
    assert entry.data == expected_data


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
