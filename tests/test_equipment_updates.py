"""Test recording equipment replacements and intervals through Home Assistant."""

from asyncio import CancelledError, Event, Task, sleep
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import date, timedelta
from gc import collect
from typing import Any
from unittest.mock import patch

from aiohttp import ClientError
from aiohttp.http_exceptions import HttpProcessingError
from freezegun.api import FrozenDateTimeFactory
from homeassistant.config_entries import RELOAD_AFTER_UPDATE_DELAY
from homeassistant.const import STATE_UNAVAILABLE, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import entity_registry as er
import pytest

from custom_components.resmed_myair.client.graphql import MyAirGraphQLClient
from custom_components.resmed_myair.client.myair_client import StaleSessionError
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import DOMAIN
from custom_components.resmed_myair.models import MyAirDevice, MyAirSleepRecord
from tests.common import MockConfigEntry, async_fire_time_changed, myair_entry

_SERIAL = "SN123"
_TODAY = date(2026, 1, 20)
_FILTER = "equipment-device-filter"
_TUBE = "equipment-device-tube"
_CUSHION = "equipment-mask-M1-cushion"

pytestmark = pytest.mark.usefixtures("enable_custom_integrations")


@dataclass
class _Component:
    """Replacement schedule the simulated myAir keeps for one component."""

    replaced: date
    total: int


@dataclass
class _FakeMyAir:
    """Simulated myAir GraphQL API that applies equipment updates.

    Attributes:
        device (dict[str, _Component]): CPAP device components by type.
        cushion (_Component): The mask's cushion.
        listed (bool): Whether myAir lists the equipment.
        failures (list[Exception | dict[str, Any]]): Errors to raise, or responses to
            return, for the next update requests.
        lookup_failures (list[Exception]): Errors to raise for the next equipment
            requests.
        updates (list[tuple[str, dict[str, Any]]]): Update requests received.
    """

    device: dict[str, _Component] = field(
        default_factory=lambda: {
            "filter": _Component(date(2026, 1, 10), 15),
            "tube": _Component(date(2025, 12, 1), 90),
        }
    )
    cushion: _Component = field(default_factory=lambda: _Component(date(2026, 1, 10), 30))
    listed: bool = True
    failures: list[Exception | dict[str, Any]] = field(default_factory=list)
    lookup_failures: list[Exception] = field(default_factory=list)
    updates: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    @staticmethod
    def _raise(failure: Exception) -> None:
        """Raise a queued myAir failure.

        Args:
            failure (Exception): Failure to raise.

        Raises:
            HttpProcessingError: myAir answered with an error.
            StaleSessionError: myAir refused the session as unauthorized.
        """
        if isinstance(failure, StaleSessionError):
            raise StaleSessionError(str(failure))
        assert isinstance(failure, HttpProcessingError)
        raise HttpProcessingError(code=failure.code, message=failure.message)

    @staticmethod
    def _component(component_type: str, name: str, item: _Component) -> dict[str, Any]:
        """Describe a component as myAir lists it.

        Args:
            component_type (str): myAir's component type.
            name (str): Display name.
            item (_Component): Replacement schedule.

        Returns:
            dict[str, Any]: Raw component.
        """
        due = item.replaced + timedelta(days=item.total)
        return {
            "componentType": component_type,
            "localizedName": name,
            "replacementInfo": {
                "dueDate": due.isoformat(),
                "totalDays": item.total,
                "remainingDays": (due - _TODAY).days,
            },
        }

    def _equipment(self) -> dict[str, Any]:
        """Build the GetEquipment response.

        Returns:
            dict[str, Any]: GraphQL response.
        """
        devices = [
            {
                "serialNumber": _SERIAL,
                "components": [
                    self._component(kind, kind.title(), item) for kind, item in self.device.items()
                ],
            }
        ]
        mask = {
            "maskManufacturerName": "Maker",
            "maskCode": "M1",
            "localizedName": "Mask One",
            "cushionType": "fullFace",
            "components": [self._component("cushion", "Cushion", self.cushion)],
        }
        config = [
            {
                "__typename": "FgEquipmentReplacementScheduleConfigItem",
                "fgComponentType": "filter",
                "minRecurrenceDays": 15,
                "maxRecurrenceDays": 365,
            },
            {
                "__typename": "MaskEquipmentReplacementScheduleConfigItem",
                "maskComponentType": "cushion",
                "cushionType": "nasal",
                "minRecurrenceDays": 15,
                "maxRecurrenceDays": 365,
            },
            {
                "__typename": "MaskEquipmentReplacementScheduleConfigItem",
                "maskComponentType": "cushion",
                "cushionType": "fullFace",
                "minRecurrenceDays": 30,
                "maxRecurrenceDays": 365,
            },
        ]
        return {
            "data": {
                "getPatientWrapper": {
                    "fgDevices": devices if self.listed else [],
                    "masks": [mask] if self.listed else [],
                },
                "getFeatureMetadata": {"equipmentManagement": {"scheduleConfig": config}},
            }
        }

    async def query(
        self,
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Answer a GraphQL operation like myAir.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response.

        """
        if operation_name == "GetEquipment":
            if self.lookup_failures:
                self._raise(self.lookup_failures.pop(0))
            return self._equipment()
        assert variables is not None
        self.updates.append((operation_name, dict(variables["input"])))
        if self.failures:
            failure = self.failures.pop(0)
            if isinstance(failure, dict):
                return failure
            self._raise(failure)
        update_input = variables["input"]
        if operation_name == "UpdateFgComponents":
            assert update_input["serialNumber"] == _SERIAL
            targets = self.device
            field_name = "updateFlowGenerator"
        else:
            assert operation_name == "UpdateMaskComponents"
            assert (update_input["maskManufacturerName"], update_input["maskCode"]) == (
                "Maker",
                "M1",
            )
            targets = {"cushion": self.cushion}
            field_name = "updateMask"
        for update in update_input["componentUpdates"]:
            item = targets[update["componentType"]]
            if "replacedDate" in update:
                item.replaced = date.fromisoformat(update["replacedDate"])
            if "recurrenceDays" in update:
                item.total = update["recurrenceDays"]
        return {"data": {field_name: [{"serialNumber": _SERIAL, "maskCode": "M1"}]}}


@pytest.fixture
def myair(freezer: FrozenDateTimeFactory) -> Iterator[_FakeMyAir]:
    """Provide a simulated myAir API behind real entry setup.

    Args:
        freezer (FrozenDateTimeFactory): Clock, set to the morning of the test date.

    Yields:
        _FakeMyAir: The simulated API.
    """
    freezer.move_to("2026-01-20 10:00:00+00:00")
    fake = _FakeMyAir()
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
        patch.object(MyAirGraphQLClient, "query", side_effect=fake.query),
    ):
        yield fake


def _entity_id(hass: HomeAssistant, domain: str, key: str) -> str:
    """Find an equipment entity in the entity registry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        domain (str): Entity domain.
        key (str): Component key.

    Returns:
        str: Entity ID.
    """
    entity_id = er.async_get(hass).async_get_entity_id(domain, DOMAIN, f"{DOMAIN}_{_SERIAL}_{key}")
    assert entity_id is not None
    return entity_id


async def _load(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, *enabled: tuple[str, str]
) -> MockConfigEntry:
    """Load an entry in UTC and enable equipment entities.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        freezer (FrozenDateTimeFactory): Clock.
        *enabled (tuple[str, str]): Domain and component key of each entity to enable.

    Returns:
        MockConfigEntry: The loaded entry.
    """
    await hass.config.async_set_time_zone("UTC")
    entry = myair_entry(_SERIAL)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    registry = er.async_get(hass)
    for domain, key in enabled:
        registry.async_update_entity(_entity_id(hass, domain, key), disabled_by=None)
    await hass.async_block_till_done()
    freezer.tick(timedelta(seconds=RELOAD_AFTER_UPDATE_DELAY + 1))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    return entry


def _sensor(hass: HomeAssistant, key: str) -> tuple[str, Any]:
    """Read an equipment sensor's days remaining and interval.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        key (str): Component key.

    Returns:
        tuple[str, Any]: State and ``total_days`` attribute.
    """
    state = hass.states.get(_entity_id(hass, "sensor", key))
    assert state is not None
    return state.state, state.attributes["total_days"]


async def _start_unload(
    hass: HomeAssistant, entry: MockConfigEntry, *, reload: bool = False
) -> Task[bool]:
    """Start unloading an entry, which waits for the entry's running equipment update.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        entry (MockConfigEntry): Loaded entry.
        reload (bool): Whether to set the entry up again afterwards.

    Returns:
        Task[bool]: The unload or reload, which has begun.
    """
    began = Event()
    entry.async_on_state_change(began.set)
    manager = hass.config_entries
    unload = hass.async_create_task(
        manager.async_reload(entry.entry_id) if reload else manager.async_unload(entry.entry_id)
    )
    await began.wait()
    return unload


async def _call(hass: HomeAssistant, action: str, key: str, **data: Any) -> None:
    """Call an equipment action on a component's sensor.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        action (str): Action name.
        key (str): Component key.
        **data (Any): Other action fields.
    """
    await hass.services.async_call(
        DOMAIN,
        action,
        {"entity_id": _entity_id(hass, "sensor", key), **data},
        blocking=True,
    )


@pytest.mark.parametrize(
    ("key", "operation", "owner"),
    [
        (_FILTER, "UpdateFgComponents", {"serialNumber": _SERIAL}),
        (_CUSHION, "UpdateMaskComponents", {"maskManufacturerName": "Maker", "maskCode": "M1"}),
    ],
)
async def test_button_records_a_replacement_today(
    hass: HomeAssistant,
    myair: _FakeMyAir,
    freezer: FrozenDateTimeFactory,
    key: str,
    operation: str,
    owner: dict[str, str],
) -> None:
    """Record today's replacement with the component's own mutation and show the new count.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        key (str): Component key.
        operation (str): Mutation myAir expects for the component.
        owner (dict[str, str]): Fields that identify the device or mask.
    """
    await _load(hass, freezer, ("button", key), ("sensor", key))
    before, total = _sensor(hass, key)

    await hass.services.async_call(
        "button", "press", {"entity_id": _entity_id(hass, "button", key)}, blocking=True
    )

    component_type = key.rpartition("-")[2]
    assert myair.updates == [
        (
            operation,
            owner
            | {
                "componentUpdates": [
                    {"componentType": component_type, "replacedDate": "2026-01-20"}
                ]
            },
        )
    ]
    assert before != str(total)
    assert _sensor(hass, key) == (str(total), total)


async def test_buttons_start_disabled_and_keep_equipment_current_on_their_own(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Create disabled Configuration buttons, and keep an enabled one usable after a reload.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await _load(hass, freezer)
    registry = er.async_get(hass)
    for key in (_FILTER, _TUBE, _CUSHION):
        registered = registry.async_get(_entity_id(hass, "button", key))
        assert registered is not None
        assert registered.disabled_by is er.RegistryEntryDisabler.INTEGRATION
        assert registered.entity_category is EntityCategory.CONFIG
    registry.async_update_entity(_entity_id(hass, "button", _FILTER), disabled_by=None)
    await hass.async_block_till_done()
    freezer.tick(timedelta(days=1, seconds=RELOAD_AFTER_UPDATE_DELAY + 1))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()

    state = hass.states.get(_entity_id(hass, "button", _FILTER))
    assert state is not None
    assert state.name == "CPAP Filter Replaced"
    assert state.state != STATE_UNAVAILABLE

    myair.listed = False
    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    await hass.async_block_till_done()
    state = hass.states.get(_entity_id(hass, "button", _FILTER))
    assert state is not None
    assert state.state == STATE_UNAVAILABLE


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({}, "2026-01-20"),
        ({"date": "2026-01-15"}, "2026-01-15"),
        ({"date": date(2026, 1, 1)}, "2026-01-01"),
    ],
)
async def test_replacement_action_records_today_or_an_earlier_date(
    hass: HomeAssistant,
    myair: _FakeMyAir,
    freezer: FrozenDateTimeFactory,
    data: dict[str, Any],
    expected: str,
) -> None:
    """Record a replacement on the given date, today by default.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        data (dict[str, Any]): Date field of the action.
        expected (str): Date sent to myAir.
    """
    await _load(hass, freezer, ("sensor", _FILTER))
    await _call(hass, "record_equipment_replacement", _FILTER, **data)

    assert myair.updates == [
        (
            "UpdateFgComponents",
            {
                "serialNumber": _SERIAL,
                "componentUpdates": [{"componentType": "filter", "replacedDate": expected}],
            },
        )
    ]
    due = date.fromisoformat(expected) + timedelta(days=15)
    assert _sensor(hass, _FILTER) == (str((due - _TODAY).days), 15)


@pytest.mark.parametrize(
    ("action", "key", "data", "translation_key"),
    [
        ("record_equipment_replacement", _FILTER, {"date": "2026-01-21"}, "equipment_future_date"),
        ("record_equipment_replacement", _FILTER, {"date": "15/01/2026"}, "equipment_invalid_date"),
        ("record_equipment_replacement", _FILTER, {"date": None}, "equipment_invalid_date"),
        ("record_equipment_replacement", _FILTER, {"day": "2026-01-15"}, "equipment_invalid_date"),
        ("set_replacement_interval", _FILTER, {"days": 14}, "equipment_interval_out_of_range"),
        ("set_replacement_interval", _FILTER, {"days": 366}, "equipment_interval_out_of_range"),
        ("set_replacement_interval", _CUSHION, {"days": 29}, "equipment_interval_out_of_range"),
        ("set_replacement_interval", _FILTER, {"days": 0}, "equipment_invalid_days"),
        ("set_replacement_interval", _FILTER, {"days": 20.5}, "equipment_invalid_days"),
        ("set_replacement_interval", _FILTER, {"days": "²"}, "equipment_invalid_days"),
        ("set_replacement_interval", _FILTER, {}, "equipment_invalid_days"),
    ],
)
async def test_invalid_requests_are_rejected_before_myair(
    hass: HomeAssistant,
    myair: _FakeMyAir,
    freezer: FrozenDateTimeFactory,
    action: str,
    key: str,
    data: dict[str, Any],
    translation_key: str,
) -> None:
    """Reject dates and intervals that myAir would accept but should not get.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        action (str): Action name.
        key (str): Component key.
        data (dict[str, Any]): Action fields.
        translation_key (str): Expected error.
    """
    await _load(hass, freezer)
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, action, key, **data)
    assert err.value.translation_key == translation_key
    assert myair.updates == []


@pytest.mark.parametrize(
    ("key", "days", "operation"),
    [
        (_FILTER, 16, "UpdateFgComponents"),
        (_FILTER, 365, "UpdateFgComponents"),
        (_CUSHION, 30, "UpdateMaskComponents"),
    ],
)
async def test_interval_action_sets_the_days_between_replacements(
    hass: HomeAssistant,
    myair: _FakeMyAir,
    freezer: FrozenDateTimeFactory,
    key: str,
    days: int,
    operation: str,
) -> None:
    """Send an interval within the component's limits and show the new schedule.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        key (str): Component key.
        days (int): New interval.
        operation (str): Mutation myAir expects for the component.
    """
    await _load(hass, freezer, ("sensor", key))
    await _call(hass, "set_replacement_interval", key, days=days)

    assert [(name, update["componentUpdates"]) for name, update in myair.updates] == [
        (operation, [{"componentType": key.rpartition("-")[2], "recurrenceDays": days}])
    ]
    assert _sensor(hass, key)[1] == days


@pytest.mark.parametrize(
    "failure",
    [
        HttpProcessingError(code=200, message="Variable 'replacedDate' has an invalid value."),
        {"data": None},
        {"data": {"updateFlowGenerator": []}},
        {"data": {"updateFlowGenerator": [None]}},
    ],
    ids=["error", "no-data", "unconfirmed", "null-row"],
)
async def test_rejected_update_raises_and_keeps_the_schedule(
    hass: HomeAssistant,
    myair: _FakeMyAir,
    freezer: FrozenDateTimeFactory,
    failure: Exception | dict[str, Any],
) -> None:
    """Report an update myAir rejects or does not confirm, and leave the sensor as it was.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        failure (Exception | dict[str, Any]): myAir's answer to the update.
    """
    await _load(hass, freezer, ("sensor", _FILTER), ("button", _FILTER))
    before = _sensor(hass, _FILTER)
    myair.failures.append(failure)

    with pytest.raises(HomeAssistantError) as err:
        await hass.services.async_call(
            "button", "press", {"entity_id": _entity_id(hass, "button", _FILTER)}, blocking=True
        )
    assert err.value.translation_key == "equipment_update_failed"
    assert _sensor(hass, _FILTER) == before


async def test_update_is_sent_again_after_myair_rejects_the_session(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Sign in again and repeat an update that myAir rejected as unauthorized.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await _load(hass, freezer, ("sensor", _FILTER))
    myair.failures.append(StaleSessionError("unauthorized"))
    with patch.object(RESTClient, "connect", return_value="SUCCESS") as connect:
        await _call(hass, "set_replacement_interval", _FILTER, days=20)

    assert len(myair.updates) == 2
    assert any(call.kwargs.get("force") for call in connect.await_args_list)
    assert _sensor(hass, _FILTER)[1] == 20


async def test_actions_reject_entities_that_are_not_equipment(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Refuse a myAir sensor that is not equipment, an unknown entity, and an unloaded entry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    registry = er.async_get(hass)
    other = next(
        item.entity_id
        for item in er.async_entries_for_config_entry(registry, entry.entry_id)
        if item.domain == "sensor" and "equipment" not in item.unique_id
    )
    for entity_id in (other, "sensor.missing"):
        with pytest.raises(ServiceValidationError) as err:
            await hass.services.async_call(
                DOMAIN,
                "set_replacement_interval",
                {"entity_id": entity_id, "days": 20},
                blocking=True,
            )
        assert err.value.translation_key == "equipment_invalid_entity"

    filter_sensor = _entity_id(hass, "sensor", _FILTER)
    assert await hass.config_entries.async_unload(entry.entry_id)
    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            DOMAIN,
            "set_replacement_interval",
            {"entity_id": filter_sensor, "days": 20},
            blocking=True,
        )
    assert err.value.translation_key == "equipment_entry_unloaded"
    assert myair.updates == []


@pytest.mark.parametrize("days", ["20", 20.0])
async def test_interval_action_accepts_whole_numbers_in_any_form(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory, days: str | float
) -> None:
    """Accept a whole number given as text or a float, with the entity given as a list.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        days (str | float): Day count as a script or the UI may send it.
    """
    await _load(hass, freezer)
    await hass.services.async_call(
        DOMAIN,
        "set_replacement_interval",
        {"entity_id": [_entity_id(hass, "button", _FILTER)], "days": days},
        blocking=True,
    )
    assert myair.updates[0][1]["componentUpdates"] == [
        {"componentType": "filter", "recurrenceDays": 20}
    ]


async def test_action_requests_equipment_that_is_not_loaded(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Request the equipment for an action while no equipment entity keeps it loaded.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()

    await _call(hass, "set_replacement_interval", _FILTER, days=20)
    assert myair.device["filter"].total == 20

    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    myair.listed = False
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "set_replacement_interval", _FILTER, days=21)
    assert err.value.translation_key == "equipment_unknown_component"
    assert len(myair.updates) == 1


async def test_update_is_refused_while_the_cpap_device_is_unverified(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Send nothing while myAir reports a different CPAP device than the entry's.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    with patch.object(
        RESTClient,
        "get_user_device_data",
        return_value=MyAirDevice.from_api({"serialNumber": "OTHER"}),
    ):
        await entry.runtime_data.async_refresh()

    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "record_equipment_replacement", _FILTER)
    assert err.value.translation_key == "equipment_device_unverified"
    assert myair.updates == []


async def test_registered_button_stays_after_a_failed_lookup_at_setup(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Keep an enabled button as an unavailable entity when setup cannot get the equipment.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer, ("button", _FILTER))
    myair.lookup_failures.append(HttpProcessingError(code=500, message="Unavailable"))
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()

    state = hass.states.get(_entity_id(hass, "button", _FILTER))
    assert state is not None
    assert state.state == STATE_UNAVAILABLE
    assert "restored" not in state.attributes
    assert state.name == "CPAP Filter Replaced"

    await hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
    state = hass.states.get(_entity_id(hass, "button", _FILTER))
    assert state is not None
    assert state.state != STATE_UNAVAILABLE


async def test_equipment_lookup_is_retried_after_myair_rejects_the_session(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Retry the equipment lookup after myAir rejects the session, with no cached equipment.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    # After a reload with every equipment entity disabled, nothing is loaded.
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    myair.lookup_failures.append(StaleSessionError("unauthorized"))

    with patch.object(RESTClient, "connect", return_value="SUCCESS") as connect:
        await _call(hass, "set_replacement_interval", _FILTER, days=20)

    assert any(call.kwargs.get("force") for call in connect.await_args_list)
    assert len(myair.updates) == 1
    assert myair.device["filter"].total == 20


async def test_update_is_not_sent_when_the_entry_unloads_during_the_equipment_lookup(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Refuse an update whose equipment lookup finishes after the entry started to unload.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    # With every equipment entity disabled, the action has to look up the equipment.
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.runtime_data.data.equipment == ()
    looking_up, finish_lookup = Event(), Event()

    async def pause_lookup(
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Hold the equipment lookup until the entry has started to unload.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response.
        """
        if operation_name == "GetEquipment":
            looking_up.set()
            await finish_lookup.wait()
        return await myair.query(operation_name, query, initial, variables=variables)

    with patch.object(MyAirGraphQLClient, "query", side_effect=pause_lookup):
        action = hass.async_create_task(_call(hass, "set_replacement_interval", _FILTER, days=20))
        await looking_up.wait()
        unload = await _start_unload(hass, entry)
        finish_lookup.set()
        with pytest.raises(ServiceValidationError) as err:
            await action
        assert await unload

    assert err.value.translation_key == "equipment_entry_unloaded"
    assert myair.updates == []


async def test_update_is_not_sent_once_the_entry_starts_unloading(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Refuse an update whose sign-in finishes after the entry started to unload.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    signing_in, finish_sign_in = Event(), Event()

    async def pause_sign_in(*_args: object, **_kwargs: object) -> str:
        """Hold the action's sign-in until the entry has started to unload.

        Args:
            *_args (object): Positional arguments of the sign-in.
            **_kwargs (object): Keyword arguments of the sign-in.

        Returns:
            str: Successful sign-in result.
        """
        signing_in.set()
        await finish_sign_in.wait()
        return "SUCCESS"

    with patch.object(RESTClient, "connect", side_effect=pause_sign_in):
        action = hass.async_create_task(_call(hass, "record_equipment_replacement", _FILTER))
        await signing_in.wait()
        unload = await _start_unload(hass, entry)
        finish_sign_in.set()
        with pytest.raises(ServiceValidationError) as err:
            await action
        assert await unload

    assert err.value.translation_key == "equipment_entry_unloaded"
    assert myair.updates == []


async def test_update_is_not_resent_with_a_forced_sign_in_once_the_entry_unloads(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Refuse a stale-session reply that arrives after the entry started to unload.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    updating, finish_update = Event(), Event()
    myair.failures.append(StaleSessionError("unauthorized"))

    async def pause_update(
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Hold myAir's reply to the update until the entry has started to unload.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response.
        """
        if operation_name == "UpdateFgComponents":
            updating.set()
            await finish_update.wait()
        return await myair.query(operation_name, query, initial, variables=variables)

    with (
        patch.object(MyAirGraphQLClient, "query", side_effect=pause_update),
        patch.object(RESTClient, "connect", return_value="SUCCESS") as connect,
    ):
        action = hass.async_create_task(_call(hass, "set_replacement_interval", _FILTER, days=20))
        await updating.wait()
        unload = await _start_unload(hass, entry)
        finish_update.set()
        with pytest.raises(ServiceValidationError) as err:
            await action
        assert await unload

    assert err.value.translation_key == "equipment_entry_unloaded"
    assert len(myair.updates) == 1
    assert not any(call.kwargs.get("force") for call in connect.await_args_list)


@pytest.mark.parametrize(
    "held_operation",
    ["UpdateFgComponents", "GetEquipment"],
    ids=["during-update", "during-follow-up-refresh"],
)
async def test_cancelled_update_still_finishes_and_keeps_the_button_working(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory, held_operation: str
) -> None:
    """Finish an update whose call was cancelled, so that the next press still works.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        held_operation (str): myAir request that is waiting when the call is cancelled.
    """
    await _load(hass, freezer, ("sensor", _FILTER), ("button", _FILTER))
    applied, reply = Event(), Event()

    async def hold_reply(
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Answer in the simulated myAir, holding the reply to the held operation.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response.
        """
        response = await myair.query(operation_name, query, initial, variables=variables)
        if operation_name == held_operation:
            applied.set()
            await reply.wait()
        return response

    with patch.object(MyAirGraphQLClient, "query", side_effect=hold_reply):
        action = hass.async_create_task(_call(hass, "set_replacement_interval", _FILTER, days=20))
        await applied.wait()
        # Home Assistant cancels the call, such as when a script stops, before the reply.
        action.cancel()
        with pytest.raises(CancelledError):
            await action
        reply.set()
        await hass.async_block_till_done()

    assert _sensor(hass, _FILTER) == ("10", 20)
    # Home Assistant skips a press without an error while the button is unavailable.
    await hass.services.async_call(
        "button", "press", {"entity_id": _entity_id(hass, "button", _FILTER)}, blocking=True
    )
    assert myair.device["filter"].replaced == _TODAY


async def test_cancelled_update_that_fails_logs_no_lost_error(
    hass: HomeAssistant,
    myair: _FakeMyAir,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Keep an ordinary myAir failure out of the error log after the call was cancelled.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
        caplog (pytest.LogCaptureFixture): Captured log.
    """
    await _load(hass, freezer, ("sensor", _FILTER))
    sent, reply = Event(), Event()

    async def fail_update(
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fail the update once the test allows a reply.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response to any other request.

        Raises:
            ClientError: The request was the update.
        """
        if operation_name == "UpdateFgComponents":
            sent.set()
            await reply.wait()
            raise ClientError("offline")
        return await myair.query(operation_name, query, initial, variables=variables)

    with patch.object(MyAirGraphQLClient, "query", side_effect=fail_update):
        action = hass.async_create_task(_call(hass, "set_replacement_interval", _FILTER, days=20))
        await sent.wait()
        action.cancel()
        with pytest.raises(CancelledError):
            await action
        reply.set()
        await hass.async_block_till_done()
    # The lost-error report is made when the failed task is discarded.
    collect()

    errors = [record.exc_info[1] for record in caplog.records if record.exc_info]
    assert not [error for error in errors if isinstance(error, HomeAssistantError)]


async def test_cancelled_force_poll_requests_equipment_at_the_next_refresh(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Request equipment at the next ordinary refresh after a force poll was cancelled.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer, ("sensor", _FILTER))
    myair.device["filter"].total = 20
    looking_up = Event()

    async def never_answer(*_args: object, **_kwargs: object) -> None:
        """Wait until the request is cancelled.

        Args:
            *_args (object): Positional arguments of the query.
            **_kwargs (object): Keyword arguments of the query.
        """
        looking_up.set()
        await Event().wait()

    with patch.object(MyAirGraphQLClient, "query", side_effect=never_answer):
        poll = hass.async_create_task(
            hass.services.async_call(DOMAIN, "force_poll_test_example_com", blocking=True)
        )
        await looking_up.wait()
        poll.cancel()
        with pytest.raises(CancelledError):
            await poll

    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()
    assert _sensor(hass, _FILTER) == ("10", 20)


async def test_reload_waits_for_an_update_and_shows_its_result(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Show an update that myAir applies while the entry reloads.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer, ("sensor", _FILTER))
    sent, apply = Event(), Event()

    async def hold_update(
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Hold the update before the simulated myAir applies it.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response.
        """
        if operation_name == "UpdateFgComponents":
            sent.set()
            await apply.wait()
        return await myair.query(operation_name, query, initial, variables=variables)

    with patch.object(MyAirGraphQLClient, "query", side_effect=hold_update):
        action = hass.async_create_task(_call(hass, "set_replacement_interval", _FILTER, days=20))
        await sent.wait()
        reload = await _start_unload(hass, entry, reload=True)
        # Without the wait, the reload would finish here and read the old schedule.
        for _ in range(50):
            await sleep(0)
        apply.set()
        await action
        assert await reload
        await hass.async_block_till_done()

    assert _sensor(hass, _FILTER) == ("10", 20)


async def test_force_poll_during_a_refresh_still_requests_equipment(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Request equipment for a force poll that arrives while a refresh waits on myAir.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer, ("sensor", _FILTER))
    coordinator = entry.runtime_data
    # The equipment is old enough that the next ordinary refresh requests it.
    freezer.tick(timedelta(hours=7))
    sent, release = Event(), Event()
    lookups: list[str] = []

    async def hold_first_lookup(
        operation_name: str,
        query: str,
        initial: bool = False,
        *,
        variables: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Answer in the simulated myAir, holding the first equipment reply.

        Args:
            operation_name (str): GraphQL operation name.
            query (str): GraphQL document.
            initial (bool): Whether the request is part of setup.
            variables (Mapping[str, Any] | None): GraphQL variables.

        Returns:
            dict[str, Any]: GraphQL response.
        """
        response = await myair.query(operation_name, query, initial, variables=variables)
        if operation_name == "GetEquipment":
            lookups.append(operation_name)
            if len(lookups) == 1:
                sent.set()
                await release.wait()
        return response

    with patch.object(MyAirGraphQLClient, "query", side_effect=hold_first_lookup):
        scheduled = hass.async_create_task(coordinator.async_refresh())
        await sent.wait()
        # The schedule changes in myAir after the held answer was built.
        myair.device["filter"].total = 20
        forced = hass.async_create_task(coordinator.async_force_poll())
        # Let the force poll start while the first refresh still waits on myAir.
        for _ in range(5):
            await sleep(0)
        release.set()
        await scheduled
        await forced
        await hass.async_block_till_done()

    assert len(lookups) == 2
    assert _sensor(hass, _FILTER)[1] == 20


async def test_failed_update_still_refreshes_the_sensor(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Show myAir's schedule after an update whose answer was lost but which was applied.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await _load(hass, freezer, ("sensor", _FILTER))
    # myAir applies the interval, but the answer to the update is an error.
    myair.device["filter"].total = 20
    myair.failures.append(HttpProcessingError(code=504, message="Gateway Timeout"))

    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "set_replacement_interval", _FILTER, days=20)

    assert err.value.translation_key == "equipment_update_failed"
    assert _sensor(hass, _FILTER)[1] == 20


async def test_actions_refuse_an_entity_of_another_cpap_device(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Refuse a leftover equipment entity of a CPAP device the entry no longer tracks.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer)
    leftover = er.async_get(hass).async_get_or_create(
        "sensor", DOMAIN, f"{DOMAIN}_OLD999_{_FILTER}", config_entry=entry
    )

    with pytest.raises(ServiceValidationError) as err:
        await hass.services.async_call(
            DOMAIN,
            "record_equipment_replacement",
            {"entity_id": leftover.entity_id},
            blocking=True,
        )

    assert err.value.translation_key == "equipment_other_device"
    assert myair.updates == []


async def test_button_is_unavailable_after_a_failed_refresh(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Make the Replaced button unavailable after a failed refresh, as its sensor is.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    entry = await _load(hass, freezer, ("button", _FILTER))
    button = _entity_id(hass, "button", _FILTER)
    loaded = hass.states.get(button)
    assert loaded is not None
    assert loaded.state != STATE_UNAVAILABLE

    with patch.object(RESTClient, "get_sleep_records", side_effect=ClientError("offline")):
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()

    failed = hass.states.get(button)
    assert failed is not None
    assert failed.state == STATE_UNAVAILABLE


async def test_replacement_without_a_date_uses_the_home_assistant_time_zone(
    hass: HomeAssistant, myair: _FakeMyAir, freezer: FrozenDateTimeFactory
) -> None:
    """Date a button press and an action without a date by the local day, not UTC.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        myair (_FakeMyAir): Simulated myAir API.
        freezer (FrozenDateTimeFactory): Clock.
    """
    await _load(hass, freezer, ("button", _FILTER), ("sensor", _FILTER))
    await hass.config.async_set_time_zone("America/Los_Angeles")
    # It is still January 20 in Los Angeles at this UTC time.
    freezer.move_to("2026-01-21 03:00:00+00:00")

    await hass.services.async_call(
        "button", "press", {"entity_id": _entity_id(hass, "button", _FILTER)}, blocking=True
    )
    await _call(hass, "record_equipment_replacement", _FILTER)

    assert [update["componentUpdates"][0]["replacedDate"] for _, update in myair.updates] == [
        "2026-01-20",
        "2026-01-20",
    ]
