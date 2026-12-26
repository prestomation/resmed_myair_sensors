"""Test the timeline action and timeline sensors through Home Assistant."""

from asyncio import Event, timeout
from collections.abc import Iterator
from datetime import date
from unittest.mock import AsyncMock, call, patch

from aiohttp import ClientError
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_USER
from homeassistant.const import ATTR_CONFIG_ENTRY_ID, STATE_UNKNOWN
from homeassistant.core import Context, HomeAssistant, ServiceResponse
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError, Unauthorized
from homeassistant.helpers import entity_registry as er
import pytest

from custom_components.resmed_myair.client.graphql import MyAirGraphQLClient
from custom_components.resmed_myair.client.myair_client import (
    ServiceUnavailableError,
    StaleSessionError,
)
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import DOMAIN, NIGHTLY_TIMELINE_KEY, TIME_IN_APNEA_KEY
from custom_components.resmed_myair.models import (
    MyAirDevice,
    MyAirNightlyTherapyTimeline,
    MyAirSleepRecord,
)
from tests.common import MockConfigEntry, myair_entry

_ACTION = "get_nightly_timeline"
_SERIAL = "SN123"
_DATE = "2026-01-08"

pytestmark = pytest.mark.usefixtures("enable_custom_integrations")


@pytest.fixture
def config_entry() -> MockConfigEntry:
    """Create an entry that can be loaded through the real config entry manager.

    Returns:
        MockConfigEntry: The configured myAir entry.
    """
    return myair_entry(_SERIAL)


@pytest.fixture
def sleep_records() -> list[MyAirSleepRecord]:
    """Return mutable records to simulate changes in the Current Data Date.

    Returns:
        list[MyAirSleepRecord]: The daily records made available to the integration.
    """
    return [MyAirSleepRecord.from_api({"startDate": _DATE, "ahi": 0.6, "totalUsage": 420})]


@pytest.fixture
def timeline_query(sleep_records: list[MyAirSleepRecord]) -> Iterator[AsyncMock]:
    """Provide a simulated myAir API behind real entry setup and action handling.

    Args:
        sleep_records (list[MyAirSleepRecord]): Records returned by future refreshes.

    Yields:
        AsyncMock: The mock for the timeline GraphQL operation.
    """
    with (
        patch.object(RESTClient, "connect", return_value="SUCCESS"),
        patch.object(
            RESTClient,
            "get_user_device_data",
            return_value=MyAirDevice.from_api({"serialNumber": _SERIAL}),
        ),
        patch.object(RESTClient, "get_sleep_records", return_value=sleep_records),
        patch.object(RESTClient, "get_equipment", return_value=()),
        patch.object(MyAirGraphQLClient, "query") as query,
    ):
        yield query


def _payload(records: list[dict[str, object]] | None) -> dict[str, object]:
    """Wrap dated records in the GraphQL response shape.

    Args:
        records (list[dict[str, object]] | None): Records returned for the requested date.

    Returns:
        dict[str, object]: A GraphQL response containing those records.
    """
    return {"data": {"getPatientWrapper": {"dailyTherapyData": records}}}


def _night(**fields: object) -> dict[str, object]:
    """Build the record for the test night, without events unless given.

    Args:
        **fields (object): Fields to add or replace.

    Returns:
        dict[str, object]: Dated myAir record.
    """
    return {"date": _DATE, "respiratoryEvents": [], "therapyStatusEvents": [], **fields}


async def _load(hass: HomeAssistant, config_entry: MockConfigEntry) -> str:
    """Set up the integration and find its Time in Apnea registry entry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): The myAir config entry used by the test.

    Returns:
        str: The Time in Apnea entity ID.
    """
    config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()
    entity_id = er.async_get(hass).async_get_entity_id(
        "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_{TIME_IN_APNEA_KEY}"
    )
    assert entity_id is not None
    return entity_id


async def _get_timeline(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    assigned_date: str | None = _DATE,
    context: Context | None = None,
) -> ServiceResponse:
    """Call the response action for one night.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry targeted by the action.
        assigned_date (str | None): Requested night.
        context (Context | None): Caller of the action, or ``None`` for Home Assistant itself.

    Returns:
        ServiceResponse: The Home Assistant service response.
    """
    return await hass.services.async_call(
        DOMAIN,
        _ACTION,
        {ATTR_CONFIG_ENTRY_ID: config_entry.entry_id, "date": assigned_date},
        blocking=True,
        return_response=True,
        context=context,
    )


async def test_action_returns_ordered_events_while_sensor_is_disabled(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
    sleep_records: list[MyAirSleepRecord],
) -> None:
    """Fetch a requested night with offsets, durations, and point events.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry targeted by the action.
        timeline_query (AsyncMock): myAir timeline query double.
        sleep_records (list[MyAirSleepRecord]): Daily records returned during refresh.
    """
    sleep_records.append(MyAirSleepRecord.from_api({"startDate": "2026-01-09"}))
    timeline_query.return_value = _payload(
        [
            {
                "date": _DATE,
                "ahi": 0.6,
                "totalSecondsInApnea": 12,
                "totalUsageHours": 7,
                "respiratoryEvents": [
                    {"eventType": "hypopnea", "endDate": "2026-01-09T05:30:00Z"},
                    {
                        "eventType": "obstructiveApnea",
                        "startDate": "2026-01-09T01:00:00-05:00",
                        "endDate": "2026-01-09T01:00:12-05:00",
                        "durationSeconds": 12,
                    },
                ],
                "therapyStatusEvents": [
                    {"eventType": "maskOn", "date": "2026-01-08T23:00:00-05:00"},
                    {"eventType": "powerOff", "date": "2026-01-09T08:30:00Z"},
                ],
            }
        ]
    )
    entity_id = await _load(hass, config_entry)
    assert hass.states.get(entity_id) is None
    timeline_query.assert_not_awaited()

    assert await _get_timeline(hass, config_entry) == {
        "date": _DATE,
        "ahi": 0.6,
        "total_seconds_in_apnea": 12,
        "total_usage_hours": 7.0,
        "events": [
            {"type": "maskOn", "timestamp": "2026-01-08T23:00:00-05:00"},
            {"type": "hypopnea", "timestamp": "2026-01-09T05:30:00+00:00"},
            {
                "type": "obstructiveApnea",
                "timestamp": "2026-01-09T01:00:00-05:00",
                "end_timestamp": "2026-01-09T01:00:12-05:00",
                "duration_seconds": 12,
            },
            {"type": "powerOff", "timestamp": "2026-01-09T08:30:00+00:00"},
        ],
    }
    assert timeline_query.await_args.kwargs["variables"] == {"startDate": _DATE, "endDate": _DATE}
    assert hass.states.get(entity_id) is None


async def test_action_distinguishes_empty_missing_and_failed_timelines(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
) -> None:
    """Return genuine empty timelines and reject unavailable data.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry targeted by the action.
        timeline_query (AsyncMock): myAir timeline query double.
    """
    await _load(hass, config_entry)
    timeline_query.return_value = _payload([_night(totalSecondsInApnea=0)])
    response = await _get_timeline(hass, config_entry)
    assert response is not None
    assert response["events"] == []
    assert response["total_seconds_in_apnea"] == 0
    for missing in (
        None,
        [],
        [_night(date="2026-01-07")],
        [_night(respiratoryEvents=None)],
        [_night(respiratoryEvents=[None])],
        [_night(respiratoryEvents=[{"eventType": "apnea", "startDate": "not-a-date"}])],
        [_night(therapyStatusEvents=[None])],
        [_night(therapyStatusEvents=[{"eventType": "maskOn", "date": "not-a-date"}])],
    ):
        timeline_query.return_value = _payload(missing)
        with pytest.raises(HomeAssistantError) as err:
            await _get_timeline(hass, config_entry)
        assert err.value.translation_key == "timeline_unavailable"

    for error in (
        ServiceUnavailableError("Timeline outage"),
        ClientError("Temporary network failure"),
    ):
        timeline_query.side_effect = error
        with pytest.raises(HomeAssistantError) as err:
            await _get_timeline(hass, config_entry)
        assert err.value.translation_key == "timeline_request_failed"

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    with pytest.raises(ServiceValidationError):
        await _get_timeline(hass, config_entry)


async def test_action_validates_account_and_date_before_request(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
) -> None:
    """Reject malformed request fields without contacting myAir.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry used to register the action.
        timeline_query (AsyncMock): myAir timeline query double.
    """
    await _load(hass, config_entry)
    with pytest.raises(ServiceValidationError) as missing_account:
        await hass.services.async_call(
            DOMAIN, _ACTION, {"date": _DATE}, blocking=True, return_response=True
        )
    assert missing_account.value.translation_key == "timeline_missing_account"
    for invalid_date in ("not-a-date", "", None):
        with pytest.raises(ServiceValidationError) as invalid:
            await _get_timeline(hass, config_entry, invalid_date)
        assert invalid.value.translation_key == "timeline_invalid_date"
    timeline_query.assert_not_awaited()


async def test_timeline_action_reauthenticates_stale_session_and_retries(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
) -> None:
    """Reconnect once after stale-session response and return the retry result.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry targeted by the action.
        timeline_query (AsyncMock): myAir timeline query double.
    """
    await _load(hass, config_entry)
    timeline_query.side_effect = [
        StaleSessionError("expired"),
        _payload([_night()]),
    ]
    with patch.object(RESTClient, "connect", new_callable=AsyncMock) as connect:
        response = await _get_timeline(hass, config_entry)
    assert response is not None and response["date"] == _DATE
    assert connect.await_args_list == [call(), call(force=True)]
    assert timeline_query.await_count == 2


async def test_time_in_apnea_stays_aligned_with_daily_sensors(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
    sleep_records: list[MyAirSleepRecord],
) -> None:
    """Recheck late values and keep daily sensors usable after a timeline failure.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry owning the sensor.
        timeline_query (AsyncMock): myAir timeline query double.
        sleep_records (list[MyAirSleepRecord]): Daily records returned during refresh.
    """
    entity_id = await _load(hass, config_entry)
    er.async_get(hass).async_update_entity(entity_id, disabled_by=None)
    timeline_query.return_value = _payload([{"date": _DATE, "totalSecondsInApnea": 12}])
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    state = hass.states.get(entity_id)
    assert state is not None
    assert float(state.state) == 12
    assert state.attributes["unit_of_measurement"] == "s"

    timeline_query.return_value = _payload([{"date": _DATE, "totalSecondsInApnea": 17}])
    await config_entry.runtime_data.async_refresh()
    assert float(hass.states.get(entity_id).state) == 17
    assert timeline_query.await_args.kwargs["variables"]["startDate"] == _DATE

    sleep_records.append(
        MyAirSleepRecord.from_api({"startDate": "2026-01-09", "ahi": 0, "totalUsage": 0})
    )
    timeline_query.return_value = _payload(None)
    await config_entry.runtime_data.async_refresh()
    assert hass.states.get(entity_id).state == STATE_UNKNOWN
    assert timeline_query.await_args.kwargs["variables"]["endDate"] == "2026-01-09"

    timeline_query.return_value = _payload([{"date": "2026-01-09", "totalSecondsInApnea": 0}])
    await config_entry.runtime_data.async_refresh()
    assert float(hass.states.get(entity_id).state) == 0

    timeline_query.side_effect = ServiceUnavailableError("Timeline outage")
    await config_entry.runtime_data.async_refresh()
    assert hass.states.get(entity_id).state == STATE_UNKNOWN
    registry = er.async_get(hass)
    date_id = registry.async_get_entity_id("sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_startDate")
    ahi_id = registry.async_get_entity_id("sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_ahi")
    assert hass.states.get(date_id).state == "2026-01-09"
    assert float(hass.states.get(ahi_id).state) == 0


@pytest.mark.parametrize("unload", [False, True], ids=["refresh-finishes", "entry-unloads"])
async def test_queued_timeline_action_starts_timeout_after_refresh(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
    sleep_records: list[MyAirSleepRecord],
    unload: bool,
) -> None:
    """Start the action deadline after waiting and reject an unloaded entry.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry targeted by the action.
        timeline_query (AsyncMock): myAir timeline query double.
        sleep_records (list[MyAirSleepRecord]): Daily records after the refresh resumes.
        unload (bool): Whether to unload before releasing the refresh.
    """
    await _load(hass, config_entry)
    coordinator = config_entry.runtime_data
    timeline_query.return_value = _payload([_night()])
    refreshing, resume_refresh, action_started = Event(), Event(), Event()
    get_timeline = coordinator.async_get_nightly_therapy_timeline

    async def pause_refresh() -> list[MyAirSleepRecord]:
        """Hold the client until the test releases the daily refresh.

        Returns:
            list[MyAirSleepRecord]: Records available after the refresh resumes.
        """
        refreshing.set()
        await resume_refresh.wait()
        return sleep_records

    async def observe_action(assigned_date: date) -> MyAirNightlyTherapyTimeline | None:
        """Signal that the action reached the coordinator.

        Args:
            assigned_date (date): Date requested by the action.

        Returns:
            MyAirNightlyTherapyTimeline | None: Timeline for the test night.
        """
        action_started.set()
        return await get_timeline(assigned_date)

    with (
        patch.object(RESTClient, "get_sleep_records", side_effect=pause_refresh),
        patch.object(coordinator, "async_get_nightly_therapy_timeline", side_effect=observe_action),
        patch("custom_components.resmed_myair.coordinator.timeout", wraps=timeout) as deadlines,
    ):
        refresh_task = hass.async_create_task(coordinator.async_refresh())
        await refreshing.wait()
        action_task = hass.async_create_task(_get_timeline(hass, config_entry))
        await action_started.wait()
        try:
            deadlines.assert_not_called()
            if unload:
                assert await hass.config_entries.async_unload(config_entry.entry_id)
        finally:
            resume_refresh.set()
            await refresh_task
        if unload:
            with pytest.raises(ServiceValidationError) as err:
                await action_task
            assert err.value.translation_key == "timeline_entry_unloaded"
            timeline_query.assert_not_awaited()
        else:
            response = await action_task
            assert response is not None and response["date"] == _DATE
            deadlines.assert_called_once()


async def test_in_flight_timeline_action_reports_unload(
    hass: HomeAssistant, config_entry: MockConfigEntry, timeline_query: AsyncMock
) -> None:
    """Translate a closed session from an in-flight action into an unload error.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Account unloaded during the request.
        timeline_query (AsyncMock): myAir timeline query double.
    """
    await _load(hass, config_entry)
    requesting, finish_request = Event(), Event()

    async def interrupt_request(*_args: object, **_kwargs: object) -> None:
        """Simulate a session closed by Home Assistant while myAir is responding.

        Args:
            *_args (object): Positional arguments from the timeline request.
            **_kwargs (object): Keyword arguments from the timeline request.

        Raises:
            RuntimeError: The session was closed.
        """
        requesting.set()
        await finish_request.wait()
        raise RuntimeError("Session is closed")

    timeline_query.side_effect = interrupt_request
    action_task = hass.async_create_task(_get_timeline(hass, config_entry))
    await requesting.wait()
    try:
        assert await hass.config_entries.async_unload(config_entry.entry_id)
    finally:
        finish_request.set()

    with pytest.raises(ServiceValidationError) as err:
        await action_task
    assert err.value.translation_key == "timeline_entry_unloaded"


async def test_timeline_action_requires_admin_user(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
) -> None:
    """Reject non-admin requests and allow an administrator's valid request.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry targeted by the action.
        timeline_query (AsyncMock): myAir timeline query double.
    """
    await _load(hass, config_entry)
    timeline_query.return_value = _payload([_night()])
    admin_user = await hass.auth.async_create_user("Timeline Admin", group_ids=[GROUP_ID_ADMIN])
    read_only_user = await hass.auth.async_create_user("Timeline Reader", group_ids=[GROUP_ID_USER])

    with pytest.raises(Unauthorized):
        await _get_timeline(hass, config_entry, context=Context(user_id=read_only_user.id))
    timeline_query.assert_not_awaited()

    response = await _get_timeline(hass, config_entry, context=Context(user_id=admin_user.id))
    assert response is not None and response["date"] == _DATE


async def test_nightly_timeline_sensor_exposes_current_date_timeline(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    timeline_query: AsyncMock,
    sleep_records: list[MyAirSleepRecord],
) -> None:
    """Show the Current Data Date with the action's timeline output as attributes.

    Args:
        hass (HomeAssistant): Home Assistant instance.
        config_entry (MockConfigEntry): Entry owning the sensor.
        timeline_query (AsyncMock): myAir timeline query double.
        sleep_records (list[MyAirSleepRecord]): Daily records returned during refresh.
    """
    await _load(hass, config_entry)
    registry = er.async_get(hass)
    entity_id = registry.async_get_entity_id(
        "sensor", DOMAIN, f"{DOMAIN}_{_SERIAL}_{NIGHTLY_TIMELINE_KEY}"
    )
    assert entity_id is not None
    assert hass.states.get(entity_id) is None
    timeline_query.assert_not_awaited()

    mask_on = {"eventType": "maskOn", "date": "2026-01-08T23:00:00-05:00"}
    timeline_query.return_value = _payload([_night(ahi=0.6, therapyStatusEvents=[mask_on])])
    # Enabling only the timeline sensor is enough to request the timeline.
    registry.async_update_entity(entity_id, disabled_by=None)
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    timeline_query.assert_awaited_once()
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == _DATE
    assert "events" in state.state_info["unrecorded_attributes"]
    action_response = await _get_timeline(hass, config_entry)
    assert action_response is not None
    assert {key: state.attributes[key] for key in action_response} == action_response
    assert len(action_response["events"]) == 1

    sleep_records.append(MyAirSleepRecord.from_api({"startDate": "2026-01-09", "totalUsage": 0}))
    timeline_query.return_value = _payload(None)
    await config_entry.runtime_data.async_refresh()
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == "2026-01-09"
    assert "events" not in state.attributes
    assert timeline_query.await_args.kwargs["variables"]["endDate"] == "2026-01-09"
