"""Coordinator tests that protect refresh, auth, and parse fallbacks."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

from homeassistant.core import HomeAssistant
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
from custom_components.resmed_myair.client.rest_client import RESTClient
from custom_components.resmed_myair.const import OUTAGE_RETRY_MARGIN_SEC
from custom_components.resmed_myair.coordinator import (
    MyAirDataUpdateCoordinator,
    _merge_sleep_history,
)
from custom_components.resmed_myair.models import MyAirDevice, MyAirSleepRecord

_DEVICE = MyAirDevice.from_api({"serialNumber": "1234"})
_RECORDS = [MyAirSleepRecord.from_api({"totalUsage": 60, "startDate": "2024-07-01"})]
_STALE = StaleSessionError("payload missing")
_UNREADABLE = ParsingError("unreadable payload")
_OUTAGE = ServiceUnavailableError("gql_query step: myAir is offline until 19:48 UTC")


@pytest.fixture
def myair_client() -> MagicMock:
    """Return a myAir client double.

    Returns:
        MagicMock: Client whose async methods can be scripted per test.
    """
    return MagicMock(spec=RESTClient)


@pytest.fixture(autouse=True)
def skip_statistics_import(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep Recorder imports out of these unit tests; workflow tests cover them.

    Args:
        monkeypatch (pytest.MonkeyPatch): Patch fixture for the import scheduler.
    """
    monkeypatch.setattr(
        MyAirDataUpdateCoordinator, "_import_statistics", lambda self, records: None
    )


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


async def test_recorder_recovery_error_is_retried_at_next_refresh(
    hass: HomeAssistant, myair_client: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """A failed history query keeps cloud data and runs again at the next refresh.

    Args:
        hass (HomeAssistant): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double returning a valid Sleep Record.
        caplog (pytest.LogCaptureFixture): Captured log messages for recovery.
    """
    serial = "SN123"
    myair_client.get_user_device_data.return_value = MyAirDevice.from_api({"serialNumber": serial})
    myair_client.get_sleep_records.return_value = [
        MyAirSleepRecord.from_api({"startDate": "2026-03-01", "totalUsage": 360})
    ]
    # myAir also returns March 1, and its value must win over the recovered one.
    recovered_rows = [
        {"start": dt_util.parse_datetime(f"{day}T08:00:00+00:00"), "mean": 7.0}
        for day in ("2026-02-27", "2026-03-01")
    ]
    executor = AsyncMock(
        side_effect=[
            SQLAlchemyError("Recorder unavailable"),
            {"resmed_myair:sn123_cpap_usage": recovered_rows},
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


async def test_rejected_login_requests_reauthentication(
    hass: HomeAssistant, myair_client: MagicMock
) -> None:
    """Ask the user to sign in again when myAir rejects the stored login.

    Args:
        hass (HomeAssistant): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double configured to reject authentication.
    """
    myair_client.connect.side_effect = AuthenticationError("bad creds")
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)

    with pytest.raises(ConfigEntryAuthFailed):
        await coordinator._async_update_data()


@pytest.mark.parametrize(
    ("device_replies", "record_replies", "has_device", "has_records", "logins"),
    [
        ([_UNREADABLE], [_RECORDS], False, True, [call()]),
        ([_DEVICE], [_UNREADABLE], True, False, [call()]),
        ([_STALE, _DEVICE], [_RECORDS], True, True, [call(), call(force=True)]),
        ([_DEVICE], [_STALE, _RECORDS], True, True, [call(), call(force=True)]),
        ([_DEVICE], [_STALE, _UNREADABLE], True, False, [call(), call(force=True)]),
        ([_STALE, _UNREADABLE], [_STALE], False, False, [call(), call(force=True)]),
    ],
    ids=[
        "unreadable-device",
        "unreadable-records",
        "stale-device-recovers",
        "stale-records-recover",
        "stale-records-stay-unreadable",
        "one-forced-login-per-refresh",
    ],
)
async def test_refresh_keeps_usable_data_after_payload_failures(
    hass: HomeAssistant,
    myair_client: MagicMock,
    device_replies: list[MyAirDevice | Exception],
    record_replies: list[list[MyAirSleepRecord] | Exception],
    has_device: bool,
    has_records: bool,
    logins: list[object],
) -> None:
    """Keep whichever payload is usable and retry a stale session once.

    Args:
        hass (HomeAssistant): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double replying with the given payloads.
        device_replies (list[MyAirDevice | Exception]): Device replies in request order.
        record_replies (list[list[MyAirSleepRecord] | Exception]): Sleep Record replies in
            request order.
        has_device (bool): Whether the refresh ends with device data.
        has_records (bool): Whether the refresh ends with Sleep Records.
        logins (list[object]): Expected login calls.
    """
    myair_client.get_user_device_data.side_effect = device_replies
    myair_client.get_sleep_records.side_effect = record_replies
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)

    data = await coordinator._async_update_data()

    assert data.device is (_DEVICE if has_device else None)
    assert data.sleep_records == (tuple(_RECORDS) if has_records else ())
    assert myair_client.connect.await_args_list == logins


@pytest.mark.parametrize(
    ("method", "replies"),
    [
        ("connect", [_OUTAGE]),
        ("get_user_device_data", [_OUTAGE]),
        ("get_user_device_data", [_STALE, _OUTAGE]),
        ("get_sleep_records", [_OUTAGE]),
    ],
    ids=["login", "device", "device-retry", "records"],
)
async def test_outage_fails_the_refresh(
    hass: HomeAssistant, myair_client: MagicMock, method: str, replies: list[Exception]
) -> None:
    """Report a myAir outage at any request as a failed update with its message.

    Args:
        hass (HomeAssistant): Home Assistant instance supplied to the coordinator.
        myair_client (MagicMock): Client double reporting a myAir outage.
        method (str): Client method that reports the outage.
        replies (list[Exception]): Failures raised by that method in request order.
    """
    myair_client.get_user_device_data.return_value = _DEVICE
    getattr(myair_client, method).side_effect = replies
    coordinator = MyAirDataUpdateCoordinator(hass, MagicMock(unique_id="1234"), myair_client)

    with pytest.raises(UpdateFailed, match="offline until 19:48 UTC") as err:
        await coordinator._async_update_data()

    assert err.value.retry_after is None


@pytest.mark.parametrize(
    ("hours_until_end", "expected_retry_after"),
    [(2, 2 * 3600 + OUTAGE_RETRY_MARGIN_SEC), (-1, None)],
    ids=["window_ahead", "window_passed"],
)
async def test_async_update_data_service_unavailable_retries_after_window(
    hass: HomeAssistant,
    myair_client: MagicMock,
    hours_until_end: int,
    expected_retry_after: float | None,
) -> None:
    """An outage with a known end schedules the next refresh just after it.

    Args:
        hass (HomeAssistant): Home Assistant instance supplied to the coordinator.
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
