"""Package-initialization tests that protect config-entry migration behavior."""

from unittest.mock import MagicMock

from homeassistant.core import HomeAssistant
import pytest

from custom_components.resmed_myair import async_migrate_entry, async_remove_entry
from custom_components.resmed_myair.const import CONF_REGION, DOMAIN, REGION_NA
from custom_components.resmed_myair.coordinator import sleep_history_store
from tests.common import MockConfigEntry


@pytest.mark.parametrize(
    ("version", "expected_update"),
    [
        (1, {"foo": "bar", CONF_REGION: REGION_NA}),
        (2, None),
    ],
)
@pytest.mark.asyncio
async def test_async_migrate_entry_versions(
    hass: MagicMock,
    version: int,
    expected_update: dict[str, object] | None,
) -> None:
    """Config-entry migration only updates entries that need a default region.

    Args:
        hass (MagicMock): Home Assistant instance whose entry registry is being migrated.
        version (int): Config-entry schema version under test.
        expected_update (dict[str, object] | None): Expected replacement data, if migration applies.
    """
    entry = MockConfigEntry(
        domain="resmed_myair", title="ResMed-CPAP", data={"foo": "bar"}, version=version
    )
    hass.config_entries.async_update_entry = MagicMock()

    result = await async_migrate_entry(hass, entry)

    assert result is True
    if expected_update is None:
        hass.config_entries.async_update_entry.assert_not_called()
    else:
        hass.config_entries.async_update_entry.assert_called_once_with(
            entry,
            data=expected_update,
            version=2,
        )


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
