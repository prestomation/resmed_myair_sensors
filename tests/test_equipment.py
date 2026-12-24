"""Test the equipment replacement sensors through Home Assistant."""

from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

from aiohttp import ClientError
from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import RELOAD_AFTER_UPDATE_DELAY
from homeassistant.const import STATE_UNKNOWN
from homeassistant.core import HomeAssistant, State
from homeassistant.helpers import area_registry as ar, device_registry as dr, entity_registry as er
from homeassistant.setup import async_setup_component
import pytest

from custom_components.resmed_myair.client.graphql import MyAirGraphQLClient
from custom_components.resmed_myair.client.myair_client import ServiceUnavailableError
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import DOMAIN
from custom_components.resmed_myair.models import MyAirDevice, MyAirSleepRecord
from tests.common import MockConfigEntry, async_fire_time_changed, myair_entry

_SERIAL = "SN123"
_FILTER = "equipment-device-AIR-FILTER"
_CUSHION = "equipment-mask-M1-CUSHION"
_OTHER_CUSHION = "equipment-mask-M2-CUSHION"

pytestmark = pytest.mark.usefixtures("enable_custom_integrations")


def _component(component_type: str | None, name: str | None, days: int | None) -> dict[str, Any]:
    """Build a component as myAir lists it.

    Args:
        component_type (str | None): myAir's component type.
        name (str | None): Display name.
        days (int | None): Days remaining, or None to leave out the replacement schedule.

    Returns:
        dict[str, Any]: Raw component.
    """
    replacement = None
    if days is not None:
        replacement = {"dueDate": "2026-02-01", "totalDays": 90, "remainingDays": days}
    return {"componentType": component_type, "localizedName": name, "replacementInfo": replacement}


def _mask(code: str | None, name: str, *components: dict[str, Any]) -> dict[str, Any]:
    """Build a mask as myAir lists it.

    Args:
        code (str | None): myAir mask code, or None when myAir gives none.
        name (str): Display name.
        *components (dict[str, Any]): Raw components of the mask.

    Returns:
        dict[str, Any]: Raw mask.
    """
    return {"maskCode": code, "localizedName": name, "components": list(components)}


def _payload(
    device_components: list[dict[str, Any]] | None,
    *masks: dict[str, Any],
    serial: str = _SERIAL,
) -> dict[str, Any]:
    """Wrap equipment in the GraphQL response shape.

    Args:
        device_components (list[dict[str, Any]] | None): Raw CPAP device components.
        *masks (dict[str, Any]): Raw masks.
        serial (str): Serial of the CPAP device in the response.

    Returns:
        dict[str, Any]: GraphQL response.
    """
    device = {"serialNumber": serial, "components": device_components}
    return {"data": {"getPatientWrapper": {"fgDevices": [device], "masks": list(masks)}}}


def _standard(days: int = 12) -> dict[str, Any]:
    """Build a response with one CPAP component and one mask component.

    Args:
        days (int): Days remaining for the CPAP component.

    Returns:
        dict[str, Any]: GraphQL response.
    """
    return _payload(
        [_component("AIR_FILTER", "Air filter", days)],
        _mask("M1", "AirFit F20 for Her", _component("CUSHION", "QuietAir cushion", 3)),
    )


@pytest.fixture
def equipment_query(freezer: FrozenDateTimeFactory) -> Iterator[AsyncMock]:
    """Provide a simulated myAir API behind real entry setup.

    Args:
        freezer (FrozenDateTimeFactory): Clock, started early in the local day.

    Yields:
        AsyncMock: The mock for the equipment GraphQL operation.
    """
    freezer.move_to("2026-01-20 10:00:00+00:00")
    with (
        patch.object(RESTClient, "connect", return_value="SUCCESS"),
        patch.object(
            RESTClient,
            "get_user_device_data",
            return_value=MyAirDevice.from_api({"serialNumber": _SERIAL}),
        ),
        patch.object(
            RESTClient,
            "get_sleep_records",
            return_value=[MyAirSleepRecord.from_api({"startDate": "2026-01-19", "ahi": 0.6})],
        ),
        patch.object(MyAirGraphQLClient, "query", return_value=_standard()) as query,
    ):
        yield query


async def _load(hass: HomeAssistant) -> MockConfigEntry:
    """Set up an entry through the real config entry manager.

    Args:
        hass (HomeAssistant): Home Assistant instance.

    Returns:
        MockConfigEntry: The loaded entry.
    """
    entry = myair_entry(_SERIAL)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


def _registered(hass: HomeAssistant, key: str, domain: str = "sensor") -> er.RegistryEntry | None:
    """Find an equipment entity in the entity registry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        key (str): Component key.
        domain (str): Entity domain, such as ``sensor`` or ``button``.

    Returns:
        er.RegistryEntry | None: The registered entity, if any.
    """
    registry = er.async_get(hass)
    entity_id = registry.async_get_entity_id(domain, DOMAIN, f"{DOMAIN}_{_SERIAL}_{key}")
    return registry.async_get(entity_id) if entity_id else None


async def _enable(hass: HomeAssistant, freezer: FrozenDateTimeFactory, *keys: str) -> None:
    """Enable equipment sensors and wait for Home Assistant to reload the entry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        freezer (FrozenDateTimeFactory): Clock.
        *keys (str): Keys of the sensors to enable.
    """
    for key in keys:
        registered = _registered(hass, key)
        assert registered is not None
        er.async_get(hass).async_update_entity(registered.entity_id, disabled_by=None)
    await hass.async_block_till_done()
    freezer.tick(timedelta(seconds=RELOAD_AFTER_UPDATE_DELAY + 1))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


async def _refresh(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    """Run a normal scheduled refresh.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        entry (MockConfigEntry): Loaded entry.
    """
    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()


def _state(hass: HomeAssistant, key: str) -> State:
    """Read the state of an enabled sensor.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        key (str): Sensor key.

    Returns:
        State: Current state.
    """
    registered = _registered(hass, key)
    assert registered is not None
    state = hass.states.get(registered.entity_id)
    assert state is not None
    return state


async def test_sensors_start_disabled_and_stop_requests_until_one_is_enabled(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Discover the components once, then request them again only for an enabled sensor.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass)
    for key in (_FILTER, _CUSHION):
        registered = _registered(hass, key)
        assert registered is not None
        assert registered.disabled_by is er.RegistryEntryDisabler.INTEGRATION
    equipment_query.assert_awaited_once()
    freezer.tick(timedelta(days=2))
    await _refresh(hass, entry)
    assert await hass.config_entries.async_reload(entry.entry_id)
    equipment_query.assert_awaited_once()

    await _enable(hass, freezer, _FILTER, _CUSHION)

    state = _state(hass, _FILTER)
    assert state.name == "CPAP Air Filter Replacement Days"
    assert state.state == "12"
    assert state.attributes["unit_of_measurement"] == "d"
    assert state.attributes["due_date"] == "2026-02-01"
    assert state.attributes["total_days"] == 90
    assert _state(hass, _CUSHION).name == (
        "CPAP AirFit F20 for Her QuietAir Cushion Replacement Days"
    )


async def test_enabled_sensor_reuses_the_response_within_the_day(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Request equipment again after six hours, on a new day, or by a force poll.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await hass.config.async_set_time_zone("UTC")
    entry = await _load(hass)
    await _enable(hass, freezer, _FILTER)
    equipment_query.reset_mock()
    equipment_query.return_value = _standard(90)

    freezer.move_to("2026-01-20 15:59:00+00:00")
    await _refresh(hass, entry)
    equipment_query.assert_not_awaited()
    assert _state(hass, _FILTER).state == "12"

    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    assert equipment_query.await_count == 1
    assert _state(hass, _FILTER).state == "90"

    # The force poll's request is used once: the next refresh reuses its response.
    freezer.move_to("2026-01-20 16:29:00+00:00")
    await _refresh(hass, entry)
    assert equipment_query.await_count == 1

    freezer.move_to("2026-01-20 22:00:00+00:00")
    await _refresh(hass, entry)
    assert equipment_query.await_count == 2

    freezer.move_to("2026-01-21 00:01:00+00:00")
    await _refresh(hass, entry)
    assert equipment_query.await_count == 3


@pytest.mark.parametrize(
    "failure",
    [
        {"side_effect": ClientError("offline")},
        {"side_effect": ServiceUnavailableError("maintenance")},
        {"return_value": {"data": {"getPatientWrapper": None}}},
    ],
    ids=["network", "outage", "malformed"],
)
async def test_failed_request_makes_equipment_unknown_like_other_sensors(
    hass: HomeAssistant,
    equipment_query: AsyncMock,
    freezer: FrozenDateTimeFactory,
    failure: dict[str, Any],
) -> None:
    """Show unknown after a failed request, as other sensors do, and retry at the next refresh.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
        failure (dict[str, Any]): How the equipment request fails.
    """
    await hass.config.async_set_time_zone("UTC")
    entry = await _load(hass)
    await _enable(hass, freezer, _FILTER)
    equipment_query.reset_mock()
    equipment_query.configure_mock(**failure)

    # The last successful request was at 10:00, so this failure is inside the six-hour window.
    freezer.move_to("2026-01-20 10:30:00+00:00")
    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    assert equipment_query.await_count == 1
    assert _state(hass, _FILTER).state == STATE_UNKNOWN
    assert _state(hass, _FILTER).attributes["due_date"] is None
    assert _state(hass, "ahi").state == "0.6"

    freezer.move_to("2026-01-20 10:35:00+00:00")
    equipment_query.configure_mock(side_effect=None, return_value=_standard(11))
    await _refresh(hass, entry)
    assert equipment_query.await_count == 2
    assert _state(hass, _FILTER).state == "11"

    # A failure while loading also gives unknown, not a missing entity.
    equipment_query.configure_mock(**failure)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    state = _state(hass, _FILTER)
    assert state.state == STATE_UNKNOWN
    assert state.name == "CPAP Air Filter Replacement Days"
    equipment_query.configure_mock(side_effect=None, return_value=_standard(10))
    await _refresh(hass, entry)
    assert _state(hass, _FILTER).state == "10"


async def test_failed_discovery_is_retried_at_the_next_refresh(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Request the equipment again at the next refresh when discovery fails.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    equipment_query.configure_mock(side_effect=ClientError("offline"))
    entry = await _load(hass)
    assert _registered(hass, _FILTER) is None

    equipment_query.configure_mock(side_effect=None, return_value=_standard())
    freezer.tick(timedelta(minutes=30))
    await _refresh(hass, entry)
    assert equipment_query.await_count == 2
    assert _registered(hass, _FILTER) is not None

    # Once discovery succeeds, it is not repeated the same day.
    freezer.tick(timedelta(minutes=30))
    await _refresh(hass, entry)
    assert equipment_query.await_count == 2


async def test_failed_discovery_is_retried_once_a_day(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Stop asking for the day after discovery fails twice unless forced, then try again the next day.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await hass.config.async_set_time_zone("UTC")
    equipment_query.configure_mock(side_effect=ClientError("offline"))
    entry = await _load(hass)
    for _ in range(3):
        freezer.tick(timedelta(minutes=30))
        await _refresh(hass, entry)
    assert equipment_query.await_count == 2

    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    assert equipment_query.await_count == 3

    freezer.move_to("2026-01-21 00:01:00+00:00")
    await _refresh(hass, entry)
    assert equipment_query.await_count == 4


async def test_changed_equipment_updates_the_matching_sensors(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Follow components by type and mask code as the lists change.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await _load(hass)
    await _enable(hass, freezer, _FILTER, _CUSHION)
    force_poll = (DOMAIN, "force_poll_test_example_com")

    # A second mask listed first gets its own sensor, and the renamed first mask keeps its own.
    equipment_query.return_value = _payload(
        [_component("AIR_FILTER", None, None), _component(None, "Unknown", 1)],
        _mask("M2", "AirFit N30", _component("CUSHION", "Cushion", 20)),
        _mask("M1", "AirFit F20 For Her", _component("CUSHION", "Cushion", -2)),
    )
    await hass.services.async_call(*force_poll, blocking=True)
    await hass.async_block_till_done()
    assert _state(hass, _CUSHION).state == "-2"
    state = _state(hass, _FILTER)
    assert (state.state, state.attributes["due_date"]) == (STATE_UNKNOWN, None)
    added = _registered(hass, _OTHER_CUSHION)
    assert added is not None and added.disabled
    added_button = _registered(hass, _OTHER_CUSHION, "button")
    assert added_button is not None
    assert added_button.disabled_by is er.RegistryEntryDisabler.INTEGRATION

    for emptied in (
        _payload([]),
        _payload(None),
        _payload([_component("AIR_FILTER", "Air Filter", 5)], serial="SN999"),
    ):
        equipment_query.return_value = emptied
        await hass.services.async_call(*force_poll, blocking=True)
        assert _state(hass, _FILTER).state == STATE_UNKNOWN
        assert _state(hass, _CUSHION).state == STATE_UNKNOWN

    equipment_query.return_value = _standard(30)
    await hass.services.async_call(*force_poll, blocking=True)
    assert _state(hass, _FILTER).state == "30"


async def test_account_without_equipment_is_checked_once_a_day(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Look for equipment daily until myAir lists some.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    equipment_query.return_value = _payload([])
    entry = await _load(hass)
    equipment_query.return_value = _standard()
    await _refresh(hass, entry)
    equipment_query.assert_awaited_once()
    assert _registered(hass, _FILTER) is None

    freezer.tick(timedelta(days=1))
    await _refresh(hass, entry)
    assert _registered(hass, _FILTER) is not None


@pytest.mark.parametrize(
    ("device_list", "lookups"),
    [({}, 2), ([], 1)],
    ids=["malformed", "empty"],
)
async def test_malformed_device_list_is_retried_unlike_an_empty_one(
    hass: HomeAssistant,
    equipment_query: AsyncMock,
    freezer: FrozenDateTimeFactory,
    device_list: Any,
    lookups: int,
) -> None:
    """Retry discovery at the next refresh when myAir sends a device list that is not a list.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
        device_list (Any): ``fgDevices`` value myAir returns.
        lookups (int): Equipment requests made once the next refresh has run.
    """
    await hass.config.async_set_time_zone("UTC")
    equipment_query.return_value = {
        "data": {"getPatientWrapper": {"fgDevices": device_list, "masks": []}}
    }
    entry = await _load(hass)

    freezer.tick(timedelta(minutes=30))
    await _refresh(hass, entry)
    assert equipment_query.await_count == lookups
    assert _registered(hass, _FILTER) is None


@pytest.mark.parametrize("code", [None, ""], ids=["null", "empty"])
async def test_mask_without_a_code_adds_no_equipment(
    hass: HomeAssistant,
    equipment_query: AsyncMock,
    freezer: FrozenDateTimeFactory,
    code: str | None,
) -> None:
    """Skip a mask whose code myAir leaves empty, while the CPAP device's components remain.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
        code (str | None): Mask code myAir returns.
    """
    equipment_query.return_value = _payload(
        [_component("AIR_FILTER", "Air Filter", 12)],
        _mask(code, "AirFit F20", _component("CUSHION", "Cushion", 3)),
    )
    entry = await _load(hass)

    equipment = {
        item.unique_id
        for item in er.async_entries_for_config_entry(er.async_get(hass), entry.entry_id)
        if "equipment" in item.unique_id
    }
    assert equipment == {f"{DOMAIN}_{_SERIAL}_{_FILTER}"}


async def test_failed_force_poll_does_not_skip_the_next_discovery(
    hass: HomeAssistant, equipment_query: AsyncMock, freezer: FrozenDateTimeFactory
) -> None:
    """Discover equipment again at the next refresh after a failed force poll on a day with no equipment.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
        freezer (FrozenDateTimeFactory): Clock.
    """
    equipment_query.return_value = _payload([])
    entry = await _load(hass)
    assert equipment_query.await_count == 1

    equipment_query.configure_mock(side_effect=ClientError("offline"))
    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    assert equipment_query.await_count == 2

    equipment_query.configure_mock(side_effect=None, return_value=_standard())
    freezer.tick(timedelta(minutes=30))
    await _refresh(hass, entry)
    assert equipment_query.await_count == 3
    assert _registered(hass, _FILTER) is not None


async def test_device_gets_its_area_when_the_button_domain_is_already_loaded(
    hass: HomeAssistant, equipment_query: AsyncMock
) -> None:
    """Create the CPAP device with its suggested area when the button domain is already loaded.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        equipment_query (AsyncMock): myAir equipment query double.
    """
    assert await async_setup_component(hass, "button", {})
    await _load(hass)

    registered = _registered(hass, _FILTER)
    assert registered is not None and registered.device_id is not None
    device = dr.async_get(hass).async_get(registered.device_id)
    assert device is not None and device.area_id is not None
    area = ar.async_get(hass).async_get_area(device.area_id)
    assert area is not None
    assert area.name == "Bedroom"
