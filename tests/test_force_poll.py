"""Exercise the force-poll action through Home Assistant's config-entry lifecycle."""

from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

from homeassistant.components import sensor as ha_sensor
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ServiceNotFound
import pytest

from custom_components.resmed_myair.client.myair_client import ServiceUnavailableError
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import CONF_USER_NAME, DOMAIN
from custom_components.resmed_myair.models import MyAirDevice, MyAirSleepRecord
from tests.common import MockConfigEntry, myair_entry

pytestmark = pytest.mark.usefixtures("enable_custom_integrations")


@pytest.fixture
def myair_requests() -> Iterator[AsyncMock]:
    """Simulate myAir responses while tracking which client fetches sleep records.

    Yields:
        AsyncMock: Spy on the sleep-record requests made by each client.
    """

    def get_device(client: RESTClient) -> MyAirDevice:
        """Return a distinct CPAP device for the second myAir Account.

        Args:
            client (RESTClient): Client requesting the device for its account.

        Returns:
            MyAirDevice: Simulated device metadata.
        """
        second_account = client._config.username in {"other@example.com", "upper_user@example.com"}
        return MyAirDevice.from_api({"serialNumber": "SN456" if second_account else "SN123"})

    with (
        patch.object(RESTClient, "connect", autospec=True, return_value="token"),
        patch.object(
            RESTClient,
            "get_user_device_data",
            autospec=True,
            side_effect=get_device,
        ),
        patch.object(
            RESTClient,
            "get_sleep_records",
            autospec=True,
            return_value=[MyAirSleepRecord.from_api({"startDate": "2024-06-01", "totalUsage": 60})],
        ) as fetch,
    ):
        yield fetch.mock


async def _load(
    hass: HomeAssistant, username: str, requests: AsyncMock
) -> tuple[MockConfigEntry, Any]:
    """Load an entry through Home Assistant.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the entry.
        username (str): myAir Account username to store in the entry.
        requests (AsyncMock): Spy recording each client's sleep-record requests.

    Returns:
        tuple[MockConfigEntry, Any]: The entry, and the request its client made.
    """
    entry = myair_entry(unique_id=None, username=username)
    entry.add_to_hass(hass)
    requests.reset_mock()
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    (request,) = requests.await_args_list
    return entry, request


async def _reload(hass: HomeAssistant, entry: MockConfigEntry, requests: AsyncMock) -> Any:
    """Reload an entry, which replaces its client.

    Args:
        hass (HomeAssistant): Home Assistant instance that owns the entry.
        entry (MockConfigEntry): Loaded entry.
        requests (AsyncMock): Spy recording each client's sleep-record requests.

    Returns:
        Any: The request made by the entry's new client.
    """
    requests.reset_mock()
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    (request,) = requests.await_args_list
    return request


async def _poll(hass: HomeAssistant, username_slug: str, requests: AsyncMock) -> list[Any]:
    """Call an account's force-poll action.

    Args:
        hass (HomeAssistant): Home Assistant instance running the action.
        username_slug (str): Username part of the action name.
        requests (AsyncMock): Spy recording each client's sleep-record requests.

    Returns:
        list[Any]: Requests the action caused, which identify the polled client.
    """
    requests.reset_mock()
    await hass.services.async_call(DOMAIN, f"force_poll_{username_slug}", blocking=True)
    return requests.await_args_list


@pytest.mark.parametrize(
    ("username", "slug"),
    [
        ("upper+user@example.com", "upper_user_example_com"),
        ("test+alerts@example.com", "test_alerts_example_com"),
    ],
    ids=["same-action", "new-action"],
)
async def test_force_poll_follows_a_changed_username(
    hass: HomeAssistant, myair_requests: AsyncMock, username: str, slug: str
) -> None:
    """Switch the action to the current name and client when the username changes.

    Args:
        hass (HomeAssistant): Home Assistant instance managing the entry and action.
        myair_requests (AsyncMock): Spy recording each client's sleep-record requests.
        username (str): Username stored when the entry is reloaded.
        slug (str): Username part of the action expected after the reload.
    """
    original_slug = "upper_user_example_com"
    entry, request = await _load(hass, "Upper.User@example.com", myair_requests)
    assert await _poll(hass, original_slug, myair_requests) == [request]

    hass.config_entries.async_update_entry(entry, data={**entry.data, CONF_USER_NAME: username})
    reload_request = await _reload(hass, entry, myair_requests)

    assert reload_request != request
    assert await _poll(hass, slug, myair_requests) == [reload_request]
    if slug != original_slug:
        with pytest.raises(ServiceNotFound):
            await _poll(hass, original_slug, myair_requests)


async def test_force_poll_actions_for_two_entries_are_independent(
    hass: HomeAssistant, myair_requests: AsyncMock
) -> None:
    """Reloading and unloading one entry leave the other entry's action usable.

    Args:
        hass (HomeAssistant): Home Assistant instance managing both entries and actions.
        myair_requests (AsyncMock): Spy recording each client's sleep-record requests.
    """
    first, first_request = await _load(hass, "test@example.com", myair_requests)
    _, second_request = await _load(hass, "other@example.com", myair_requests)
    assert await _poll(hass, "test_example_com", myair_requests) == [first_request]
    assert await _poll(hass, "other_example_com", myair_requests) == [second_request]

    reload_request = await _reload(hass, first, myair_requests)
    assert reload_request != first_request
    assert await _poll(hass, "test_example_com", myair_requests) == [reload_request]
    assert await _poll(hass, "other_example_com", myair_requests) == [second_request]

    assert await hass.config_entries.async_unload(first.entry_id)
    with pytest.raises(ServiceNotFound):
        await _poll(hass, "test_example_com", myair_requests)
    assert await _poll(hass, "other_example_com", myair_requests) == [second_request]


async def test_unloading_previous_entry_keeps_replacement_force_poll_action(
    hass: HomeAssistant, myair_requests: AsyncMock
) -> None:
    """Unloading an entry preserves a later registration under the same name.

    Args:
        hass (HomeAssistant): Home Assistant instance managing both entries and the action.
        myair_requests (AsyncMock): Spy recording each client's sleep-record requests.
    """
    first, _ = await _load(hass, "upper.user@example.com", myair_requests)
    _, second_request = await _load(hass, "upper_user@example.com", myair_requests)

    assert await hass.config_entries.async_unload(first.entry_id)

    assert await _poll(hass, "upper_user_example_com", myair_requests) == [second_request]


async def test_force_poll_is_unavailable_after_failed_setup(
    hass: HomeAssistant, myair_requests: AsyncMock
) -> None:
    """A failed initial refresh leaves the action unavailable.

    Args:
        hass (HomeAssistant): Home Assistant instance managing the entry and action.
        myair_requests (AsyncMock): Simulated sleep-record endpoint.
    """
    entry = myair_entry()
    entry.add_to_hass(hass)
    myair_requests.side_effect = ServiceUnavailableError("myAir is down for maintenance")
    assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.SETUP_RETRY

    with pytest.raises(ServiceNotFound):
        await _poll(hass, "test_example_com", myair_requests)
    # Cancel the scheduled setup retry.
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_force_poll_remains_usable_after_failed_unload(
    hass: HomeAssistant, myair_requests: AsyncMock
) -> None:
    """A failed sensor unload keeps the entry's existing action usable.

    Args:
        hass (HomeAssistant): Home Assistant instance managing the entry and action.
        myair_requests (AsyncMock): Spy recording each client's sleep-record requests.
    """
    entry, request = await _load(hass, "test@example.com", myair_requests)

    with patch.object(ha_sensor, "async_unload_entry", side_effect=RuntimeError("Unload failed")):
        assert not await hass.config_entries.async_unload(entry.entry_id)
    assert entry.state is ConfigEntryState.FAILED_UNLOAD

    assert await _poll(hass, "test_example_com", myair_requests) == [request]
    # The failed unload leaves the coordinator running, so cancel its refresh timer.
    await entry.runtime_data.async_shutdown()
