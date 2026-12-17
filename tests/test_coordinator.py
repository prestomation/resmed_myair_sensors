"""Coordinator tests that protect refresh, auth, and parse fallbacks."""

from collections.abc import Callable
from datetime import timedelta
import logging
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, call

from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.recorder import DATA_INSTANCE
from homeassistant.helpers.update_coordinator import UpdateFailed
from homeassistant.util import dt as dt_util
import pytest
from sqlalchemy.exc import SQLAlchemyError

from custom_components.resmed_myair.client.myair_client import (
    AuthenticationError,
    ParsingError,
    ServiceUnavailableError,
    StaleSessionError,
)
from custom_components.resmed_myair.const import OUTAGE_RETRY_MARGIN_SEC
from custom_components.resmed_myair.coordinator import (
    MyAirDataUpdateCoordinator,
    _merge_sleep_history,
)
from custom_components.resmed_myair.models import (
    MyAirCoordinatorData,
    MyAirDevice,
    MyAirSleepRecord,
)


@pytest.fixture(autouse=True)
def skip_statistics_import(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep Recorder imports out of these unit tests; workflow tests cover them.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture for the import scheduler.
    """
    monkeypatch.setattr(
        MyAirDataUpdateCoordinator, "_schedule_statistics_import", lambda self, records: None
    )


@pytest.mark.asyncio
async def test_async_update_data_success(hass: MagicMock, myair_client: MagicMock) -> None:
    """Successful refreshes return both device data and sleep records.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double returning valid device and sleep data.
    """
    myair_client.get_user_device_data.return_value = MyAirDevice.from_api(
        {
            "serialNumber": "1234",
            "fgDeviceManufacturerName": "ResMed",
            "deviceType": "AirSense",
            "localizedName": "Bedroom",
        }
    )
    myair_client.get_sleep_records.return_value = [
        MyAirSleepRecord.from_api({"totalUsage": 60, "startDate": "2024-07-01"})
    ]
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    data = await coordinator._async_update_data()
    assert isinstance(data, MyAirCoordinatorData)
    assert data.device is not None
    assert data.device.serial_number == "1234"
    assert data.sleep_records == (
        MyAirSleepRecord.from_api({"totalUsage": 60, "startDate": "2024-07-01"}),
    )
    myair_client.connect.assert_awaited_once()
    myair_client.get_user_device_data.assert_awaited_once()
    myair_client.get_sleep_records.assert_awaited_once()


def test_merge_sleep_history_preserves_existing_fields_for_partial_records() -> None:
    """Partial recorder rows should not erase details already saved for a day."""
    existing = [
        {
            "startDate": "2026-03-31",
            "totalUsage": 420,
            "ahi": 1.2,
            "maskPairCount": 1,
            "leakPercentile": 7,
            "sleepScore": 91,
        }
    ]
    latest = [{"startDate": "2026-03-31", "totalUsage": 421}]

    merged = _merge_sleep_history(existing, latest)

    assert merged == [
        {
            "startDate": "2026-03-31",
            "totalUsage": 421,
            "ahi": 1.2,
            "maskPairCount": 1,
            "leakPercentile": 7,
            "sleepScore": 91,
        }
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("device_available", [True, False])
async def test_async_update_data_recovers_sleep_details_from_recorder(
    hass: MagicMock,
    myair_client: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
    device_available: bool,
) -> None:
    """Coordinator should recover historical details from existing recorder statistics.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double returning device and sleep data.
        monkeypatch (pytest.MonkeyPatch): Pytest patch fixture used for the recorder.
        device_available (bool): Whether the device metadata request returns a payload.
    """
    serial = "23172442329"
    if device_available:
        myair_client.get_user_device_data.return_value = MyAirDevice.from_api(
            {"serialNumber": serial}
        )
    else:
        myair_client.get_user_device_data.side_effect = ParsingError("Device unavailable")
    myair_client.get_sleep_records.return_value = []
    hass.data[DATA_INSTANCE] = object()
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id=serial), myair_client)
    coordinator._sleep_history_store.async_save = AsyncMock()  # type: ignore[method-assign]

    class DummyRecorder:
        async def async_add_executor_job(
            self, func: Callable[..., Any], *args: object
        ) -> dict[str, list[dict[str, object]]]:
            return {
                "resmed_myair:23172442329_usagehours_sum": [
                    {
                        "start": dt_util.parse_datetime("2026-02-27T08:00:00+00:00"),
                        "change": 7.33,
                    }
                ],
                "resmed_myair:23172442329_ahi": [
                    {
                        "start": dt_util.parse_datetime("2026-02-27T08:00:00+00:00"),
                        "state": 1.2,
                    }
                ],
                "resmed_myair:23172442329_maskpaircount": [
                    {
                        "start": dt_util.parse_datetime("2026-02-27T08:00:00+00:00"),
                        "state": 2.0,
                    }
                ],
                "resmed_myair:23172442329_leakpercentile": [
                    {
                        "start": dt_util.parse_datetime("2026-02-27T08:00:00+00:00"),
                        "state": 5.5,
                    }
                ],
                "resmed_myair:23172442329_sleepscore": [
                    {
                        "start": dt_util.parse_datetime("2026-02-27T08:00:00+00:00"),
                        "state": 88.0,
                    }
                ],
            }

    executor = AsyncMock(side_effect=DummyRecorder().async_add_executor_job)
    monkeypatch.setattr(
        "custom_components.resmed_myair.recorder.get_instance",
        lambda hass: SimpleNamespace(async_add_executor_job=executor),
    )

    coordinator.data = await coordinator._async_update_data()

    assert coordinator.data.serial == serial
    assert coordinator.sleep_history == [
        {
            "startDate": "2026-02-27",
            "totalUsage": 440,
            "ahi": 1.2,
            "maskPairCount": 2.0,
            "leakPercentile": 5.5,
            "sleepScore": 88.0,
        }
    ]
    myair_client.get_sleep_records.return_value = [
        MyAirSleepRecord.from_api({"startDate": "2026-02-27", "totalUsage": "360.0", "ahi": 2.5})
    ]
    coordinator.data = await coordinator._async_update_data()
    myair_client.get_sleep_records.return_value = []
    coordinator.data = await coordinator._async_update_data()

    assert coordinator.sleep_history[0]["totalUsage"] == 360
    assert coordinator.sleep_history[0]["ahi"] == 2.5
    executor.assert_awaited_once()


@pytest.mark.asyncio
async def test_recorder_recovery_error_is_retried_at_next_refresh(
    hass: MagicMock, myair_client: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed history query keeps cloud data and runs again at the next refresh.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double returning a valid Sleep Record.
        caplog (pytest.LogCaptureFixture): Captured log messages for recovery.
    """
    serial = "SN123"
    myair_client.get_user_device_data.return_value = MyAirDevice.from_api({"serialNumber": serial})
    myair_client.get_sleep_records.return_value = [
        MyAirSleepRecord.from_api({"startDate": "2026-03-01", "totalUsage": 360})
    ]
    recovered_row = {
        "start": dt_util.parse_datetime("2026-02-27T08:00:00+00:00"),
        "change": 7.0,
    }
    executor = AsyncMock(
        side_effect=[
            SQLAlchemyError("Recorder unavailable"),
            {"resmed_myair:sn123_usagehours_sum": [recovered_row]},
        ]
    )
    hass.data[DATA_INSTANCE] = SimpleNamespace(async_add_executor_job=executor)
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id=serial), myair_client)
    coordinator._sleep_history_store.async_save = AsyncMock()  # type: ignore[method-assign]

    coordinator.data = await coordinator._async_update_data()

    assert coordinator.data.sleep_records[0].total_usage_minutes == 360
    assert coordinator.sleep_history == [{"startDate": "2026-03-01", "totalUsage": 360}]
    assert "Could not recover myAir history from Recorder: SQLAlchemyError" in caplog.text

    coordinator.data = await coordinator._async_update_data()
    coordinator.data = await coordinator._async_update_data()

    assert coordinator.sleep_history == [
        {"startDate": "2026-02-27", "totalUsage": 420},
        {"startDate": "2026-03-01", "totalUsage": 360},
    ]
    assert executor.await_count == 2


@pytest.mark.asyncio
async def test_async_update_data_auth_error(hass: MagicMock, myair_client: MagicMock) -> None:
    """Authentication failures surface as config-entry auth errors.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double configured to reject authentication.
    """
    myair_client.connect.side_effect = AuthenticationError("bad creds")
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    # Only assert that the correct exception type is raised. The exact
    # formatting of the exception message is an implementation detail and
    # should not make the test fragile.
    with pytest.raises(ConfigEntryAuthFailed):
        await coordinator._async_update_data()
    myair_client.connect.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_update_data_reauthenticates_after_missing_device(
    hass: MagicMock, myair_client: MagicMock
) -> None:
    """A missing device payload forces fresh authentication and one retry.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double simulating a stale data-API token.
    """
    expected_device = MyAirDevice.from_api(
        {"serialNumber": "1234", "fgDeviceManufacturerName": "ResMed"}
    )
    expected_records = [MyAirSleepRecord.from_api({"totalUsage": 60, "startDate": "2024-07-01"})]
    myair_client.get_user_device_data.side_effect = [
        StaleSessionError("device payload missing"),
        expected_device,
    ]
    myair_client.get_sleep_records.return_value = expected_records

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    data = await coordinator._async_update_data()

    assert data.device is expected_device
    assert data.sleep_records == tuple(expected_records)
    assert myair_client.connect.await_args_list == [call(), call(force=True)]
    assert myair_client.get_user_device_data.await_count == 2
    myair_client.get_sleep_records.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_update_data_reauthenticates_after_stale_sleep_response(
    hass: MagicMock, myair_client: MagicMock
) -> None:
    """A stale sleep response uses the one forced login allowed per refresh.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double simulating a stale sleep query.
    """
    expected_device = MyAirDevice.from_api(
        {"serialNumber": "1234", "fgDeviceManufacturerName": "ResMed"}
    )
    expected_records = [MyAirSleepRecord.from_api({"totalUsage": 60})]
    myair_client.get_user_device_data.return_value = expected_device
    myair_client.get_sleep_records.side_effect = [
        StaleSessionError("sleep payload missing"),
        expected_records,
    ]

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    data = await coordinator._async_update_data()

    assert data.device is expected_device
    assert data.sleep_records == tuple(expected_records)
    assert myair_client.connect.await_args_list == [call(), call(force=True)]
    myair_client.get_user_device_data.assert_awaited_once()
    assert myair_client.get_sleep_records.await_count == 2


@pytest.mark.asyncio
async def test_async_update_data_limits_stale_recovery_to_one_login(
    hass: MagicMock, myair_client: MagicMock
) -> None:
    """One refresh never performs more than one forced authentication.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double returning repeated stale responses.
    """
    myair_client.get_user_device_data.side_effect = [
        StaleSessionError("device payload missing"),
        ParsingError("device still unavailable"),
    ]
    myair_client.get_sleep_records.side_effect = StaleSessionError("sleep payload missing")

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    data = await coordinator._async_update_data()

    assert data.device is None
    assert data.sleep_records == ()
    assert myair_client.connect.await_args_list == [call(), call(force=True)]
    assert myair_client.get_user_device_data.await_count == 2
    myair_client.get_sleep_records.assert_awaited_once()


@pytest.mark.asyncio
async def test_async_update_data_degrades_when_stale_sleep_retry_fails(
    hass: MagicMock, myair_client: MagicMock
) -> None:
    """A malformed sleep retry degrades without another authentication attempt.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double whose retried sleep query fails.
    """
    expected_device = MyAirDevice.from_api({"serialNumber": "1234"})
    myair_client.get_user_device_data.return_value = expected_device
    myair_client.get_sleep_records.side_effect = [
        StaleSessionError("sleep payload missing"),
        ParsingError("sleep still unavailable"),
    ]

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    data = await coordinator._async_update_data()

    assert data.device is expected_device
    assert data.sleep_records == ()
    assert myair_client.connect.await_args_list == [call(), call(force=True)]
    myair_client.get_user_device_data.assert_awaited_once()
    assert myair_client.get_sleep_records.await_count == 2


@pytest.mark.parametrize("failing_fetch", ["device", "sleep_records"])
@pytest.mark.asyncio
async def test_async_update_data_parsing_error_variants(
    hass: MagicMock,
    myair_client: MagicMock,
    failing_fetch: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Parsing failures degrade only the failing payload branch.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double whose selected fetch will fail parsing.
        failing_fetch (str): Payload branch to fail, either ``device`` or ``sleep_records``.
        caplog (pytest.LogCaptureFixture): Captured log fixture used to verify diagnostics.
    """
    expected_device = MyAirDevice.from_api(
        {"serialNumber": "1234", "fgDeviceManufacturerName": "ResMed"}
    )
    expected_records = (MyAirSleepRecord.from_api({"totalUsage": 60, "startDate": "2024-07-01"}),)
    myair_client.get_user_device_data.return_value = expected_device
    myair_client.get_sleep_records.return_value = list(expected_records)

    if failing_fetch == "device":
        myair_client.get_user_device_data.side_effect = ParsingError("device parse fail")
    else:
        myair_client.get_sleep_records.side_effect = ParsingError("sleep parse fail")

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    with caplog.at_level(logging.DEBUG):
        data = await coordinator._async_update_data()

    if failing_fetch == "device":
        assert data.device is None
        assert data.sleep_records == expected_records
        assert (
            "Device data unavailable in myAir update. ParsingError: device parse fail"
            in caplog.text
        )
        myair_client.connect.assert_awaited_once()
        myair_client.get_user_device_data.assert_awaited_once()
    else:
        assert data.device is expected_device
        assert data.sleep_records == ()
        assert (
            "Sleep record data unavailable in myAir update. ParsingError: sleep parse fail"
            in caplog.text
        )
        myair_client.connect.assert_awaited_once()
        myair_client.get_user_device_data.assert_awaited_once()

    myair_client.get_sleep_records.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failing_call",
    ["connect", "device", "sleep_records", "device_retry"],
)
async def test_async_update_data_service_unavailable_raises_update_failed(
    hass: MagicMock, myair_client: MagicMock, failing_call: str
) -> None:
    """A myAir outage at any point of the refresh fails the update cleanly.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double reporting a myAir outage.
        failing_call (str): Client call that reports the outage.
    """
    outage = ServiceUnavailableError(
        "gql_query step: myAir is offline for scheduled maintenance until 2026-11-05 19:48 UTC"
    )
    if failing_call == "connect":
        myair_client.connect.side_effect = outage
    elif failing_call == "device":
        myair_client.get_user_device_data.side_effect = outage
    elif failing_call == "sleep_records":
        myair_client.get_user_device_data.return_value = MyAirDevice.from_api(
            {"serialNumber": "1234"}
        )
        myair_client.get_sleep_records.side_effect = outage
    else:
        myair_client.get_user_device_data.side_effect = [
            StaleSessionError("device payload missing"),
            outage,
        ]

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    with pytest.raises(
        UpdateFailed, match="scheduled maintenance until 2026-11-05 19:48 UTC"
    ) as exc_info:
        await coordinator._async_update_data()
    assert exc_info.value.retry_after is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("hours_until_end", "expected_retry_after"),
    [(2, 2 * 3600 + OUTAGE_RETRY_MARGIN_SEC), (-1, None)],
    ids=["window_ahead", "window_passed"],
)
async def test_async_update_data_service_unavailable_retries_after_window(
    hass: MagicMock,
    myair_client: MagicMock,
    hours_until_end: int,
    expected_retry_after: float | None,
) -> None:
    """An outage with a known end schedules the next refresh just after it.

    Args:
        hass (MagicMock): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double reporting a myAir outage.
        hours_until_end (int): Hours from now until the reported outage ends.
        expected_retry_after (float | None): Delay expected on ``UpdateFailed``.
    """
    outage_end = dt_util.utcnow() + timedelta(hours=hours_until_end)
    myair_client.get_user_device_data.side_effect = ServiceUnavailableError(
        "gql_query step: myAir is offline for scheduled maintenance", outage_end
    )

    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)
    with pytest.raises(UpdateFailed) as exc_info:
        await coordinator._async_update_data()

    if expected_retry_after is None:
        assert exc_info.value.retry_after is None
    else:
        assert exc_info.value.retry_after == pytest.approx(expected_retry_after, abs=5)
