"""Model-level tests covering typed ResMed myAir payload behavior."""

from collections.abc import Callable
from datetime import date
from decimal import Decimal
import logging

import pytest

from custom_components.resmed_myair.models import (
    MyAirCoordinatorData,
    MyAirDevice,
    MyAirSleepRecord,
)


def test_device_preserves_raw_values_and_device_info_fields() -> None:
    """Device parsing preserves raw fields used for entity identity and labels."""
    device = MyAirDevice.from_api(
        {
            "serialNumber": "123",
            "localizedName": "AirSense",
            "deviceType": "CPAP",
            "fgDeviceManufacturerName": "ResMed",
            "lastSleepDataReportTime": "2024-07-18T12:00:00+00:00",
            "maskCode": "M1",
        }
    )

    assert device.serial_number == "123"
    assert device.manufacturer == "ResMed"
    assert device.model == "CPAP"
    assert device.name == "AirSense"
    assert device.native_value("maskCode") == "M1"
    assert device.native_value("missing") is None


def test_sleep_record_parses_usage_and_start_date() -> None:
    """Sleep records expose typed convenience values for usage and dates."""
    record = MyAirSleepRecord.from_api(
        {
            "startDate": "2024-07-18",
            "totalUsage": 125,
            "ahi": 1.2,
        }
    )

    assert record.start_date == date(2024, 7, 18)
    assert record.total_usage_minutes == 125
    assert record.friendly_usage_time == "2:05"
    assert record.native_value("ahi") == 1.2


def test_negative_usage_is_clamped_for_friendly_display() -> None:
    """Negative usage values are clamped to zero for display helpers."""
    record = MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": -5})

    assert record.total_usage_minutes == -5
    assert record.friendly_usage_time == "0:00"


@pytest.mark.parametrize("raw_usage", ["not-a-number", "NaN", "Infinity", True])
def test_invalid_usage_values_are_ignored(raw_usage: str | bool) -> None:
    """Malformed usage values are ignored instead of becoming sleep duration.

    Args:
        raw_usage (str | bool): Malformed payload value whose handling is under test.
    """
    record = MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": raw_usage})

    assert record.total_usage_minutes is None
    assert record.friendly_usage_time is None
    assert record.has_usage is False


def test_coordinator_data_exposes_latest_and_most_recent_used_date() -> None:
    """Coordinator data derives the latest record and most recent used date."""
    data = MyAirCoordinatorData(
        device=MyAirDevice.from_api({"serialNumber": "123"}),
        sleep_records=(
            MyAirSleepRecord.from_api({"startDate": "2024-07-17", "totalUsage": 0}),
            MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": 30}),
        ),
    )

    assert data.latest_sleep_record is not None
    assert data.latest_sleep_record.start_date == date(2024, 7, 18)
    assert data.most_recent_sleep_date == date(2024, 7, 18)


@pytest.mark.parametrize(
    ("factory", "raw_payload", "expected_values"),
    [
        pytest.param(
            MyAirDevice.from_api,
            {},
            {
                "raw": {},
                "serial_number": "",
                "manufacturer": None,
                "model": None,
                "name": None,
            },
            id="device-empty",
        ),
        pytest.param(
            MyAirDevice.from_api,
            None,
            {
                "raw": {},
                "serial_number": "",
                "manufacturer": None,
                "model": None,
                "name": None,
            },
            id="device-none",
        ),
        pytest.param(
            MyAirSleepRecord.from_api,
            {},
            {
                "raw": {},
                "start_date": None,
                "total_usage_minutes": None,
                "friendly_usage_time": None,
                "has_usage": False,
            },
            id="sleep-record-empty",
        ),
        pytest.param(
            MyAirSleepRecord.from_api,
            None,
            {
                "raw": {},
                "start_date": None,
                "total_usage_minutes": None,
                "friendly_usage_time": None,
                "has_usage": False,
            },
            id="sleep-record-none",
        ),
    ],
)
def test_models_with_missing_payloads_use_safe_defaults(
    factory: Callable[[dict[str, object] | None], object],
    raw_payload: dict[str, object] | None,
    expected_values: dict[str, object],
) -> None:
    """Empty model payloads collapse to safe empty or `None` values.

    Args:
        factory (Callable[[dict[str, object] | None], object]): Model factory
            used for the payload shape in this case.
        raw_payload (dict[str, object] | None): Empty or missing payload passed
            to the model factory.
        expected_values (dict[str, object]): Safe field values expected from the
            constructed model.
    """
    model = factory(raw_payload)

    for attribute, expected_value in expected_values.items():
        assert getattr(model, attribute) == expected_value


def test_device_ignores_non_string_serial_number() -> None:
    """Non-string serial numbers are ignored instead of coerced to text."""
    device = MyAirDevice.from_api({"serialNumber": None})

    assert device.serial_number == ""


def test_device_fields_with_non_string_optional_values_are_none() -> None:
    """Non-string optional device fields normalize to `None`."""
    device = MyAirDevice.from_api(
        {
            "fgDeviceManufacturerName": 123,
            "deviceType": True,
            "localizedName": {"name": "AirSense"},
        }
    )

    assert device.manufacturer is None
    assert device.model is None
    assert device.name is None


@pytest.mark.parametrize("raw_start_date", [123, "not-a-date"])
def test_sleep_record_with_unparsable_start_date_has_none_start_date(
    raw_start_date: int | str,
) -> None:
    """Unparsable `startDate` values leave the parsed date unset.

    Args:
        raw_start_date (int | str): Date payload value selected to exercise
            parsing failure while preserving usage data.
    """
    record = MyAirSleepRecord.from_api({"startDate": raw_start_date, "totalUsage": 30})

    assert record.start_date is None
    assert record.total_usage_minutes == 30
    assert record.friendly_usage_time == "0:30"
    assert record.has_usage is True


def test_most_recent_sleep_date_skips_zero_usage_records() -> None:
    """Zero-usage sleep records do not affect the most recent date."""
    data = MyAirCoordinatorData(
        device=None,
        sleep_records=(
            MyAirSleepRecord.from_api({"startDate": "2024-07-17", "totalUsage": 0}),
            MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": 0}),
        ),
    )

    assert data.latest_sleep_record is not None
    assert data.latest_sleep_record.start_date == date(2024, 7, 18)
    assert data.most_recent_sleep_date is None


def test_sleep_record_with_non_int_usage_is_none() -> None:
    """Non-integer usage values are ignored instead of coerced."""
    record = MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": True})

    assert record.total_usage_minutes is None
    assert record.friendly_usage_time is None
    assert record.has_usage is False


@pytest.mark.parametrize(
    ("raw_usage", "logs_truncation"),
    [
        (125.9, True),
        (Decimal("125.9"), True),
        ("125.9", True),
        (125.0, False),
        (Decimal("125.0"), False),
        ("125.0", False),
    ],
)
def test_sleep_record_coerces_numeric_usage_values(
    raw_usage: float | Decimal | str,
    logs_truncation: bool,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Numeric usage values are coerced and only fractional values log truncation.

    Args:
        raw_usage (float | Decimal | str): Numeric representation passed to the
            usage parser.
        logs_truncation (bool): Whether this representation is expected to emit
            the fractional-minute truncation log.
        caplog (pytest.LogCaptureFixture): Captured log fixture used to inspect
            truncation diagnostics.
    """
    with caplog.at_level(logging.INFO):
        record = MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": raw_usage})

    assert record.total_usage_minutes == 125
    assert record.friendly_usage_time == "2:05"
    assert record.has_usage is True
    assert ("Truncated fractional totalUsage value to minutes" in caplog.text) is logs_truncation


def test_coordinator_data_selects_latest_record_by_start_date() -> None:
    """Latest sleep data is selected by date rather than list order."""
    data = MyAirCoordinatorData(
        sleep_records=(
            MyAirSleepRecord.from_api({"startDate": "2024-07-20", "totalUsage": 0}),
            MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": 30}),
            MyAirSleepRecord.from_api({"startDate": "2024-07-19", "totalUsage": 60}),
        ),
    )

    assert data.latest_sleep_record is not None
    assert data.latest_sleep_record.start_date == date(2024, 7, 20)
    assert data.most_recent_sleep_date == date(2024, 7, 19)


def test_coordinator_data_defaults_to_empty() -> None:
    """Coordinator data still constructs when payload members are omitted."""
    data = MyAirCoordinatorData()

    assert data.device is None
    assert data.sleep_records == ()
    assert data.latest_sleep_record is None
    assert data.most_recent_sleep_date is None
