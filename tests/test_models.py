"""Model tests covering how myAir payloads are normalized."""

from datetime import date

import pytest

from custom_components.resmed_myair.models import (
    MyAirCoordinatorData,
    MyAirDevice,
    MyAirSleepRecord,
)


@pytest.mark.parametrize(
    "payload",
    [
        None,
        {
            "serialNumber": None,
            "fgDeviceManufacturerName": 123,
            "deviceType": True,
            "localizedName": {"name": "AirSense"},
        },
    ],
    ids=["missing", "wrong-types"],
)
def test_device_ignores_unusable_fields(payload: dict[str, object] | None) -> None:
    """Treat device fields without text as missing instead of converting them.

    Args:
        payload (dict[str, object] | None): Raw device payload without usable fields.
    """
    device = MyAirDevice.from_api(payload)

    assert device.serial_number == ""
    assert (device.manufacturer, device.model, device.name) == (None, None, None)


@pytest.mark.parametrize(
    ("raw_usage", "minutes"),
    [
        (125, 125),
        (125.9, 125),
        ("125.9", 125),
        (0, 0),
        ("not-a-number", None),
        ("NaN", None),
        ("Infinity", None),
        (True, None),
        (None, None),
    ],
)
def test_sleep_record_usage_minutes(raw_usage: object, minutes: int | None) -> None:
    """Read numeric usage as whole minutes and ignore malformed values.

    Args:
        raw_usage (object): ``totalUsage`` value from myAir.
        minutes (int | None): Expected whole minutes, if usable.
    """
    record = MyAirSleepRecord.from_api({"startDate": "2024-07-18", "totalUsage": raw_usage})

    assert record.start_date == date(2024, 7, 18)
    assert record.total_usage_minutes == minutes
    assert record.has_usage is bool(minutes)


@pytest.mark.parametrize("raw_start_date", [123, "not-a-date"])
def test_sleep_record_ignores_unreadable_start_date(raw_start_date: int | str) -> None:
    """Keep a record's usage when its date cannot be read.

    Args:
        raw_start_date (int | str): Unreadable ``startDate`` value.
    """
    record = MyAirSleepRecord.from_api({"startDate": raw_start_date, "totalUsage": 30})

    assert (record.start_date, record.total_usage_minutes) == (None, 30)


@pytest.mark.parametrize(
    ("usage_by_date", "latest", "most_recent_used"),
    [
        (
            {"2999-07-20": 0, "2999-07-18": 30, "2999-07-19": 60},
            date(2999, 7, 20),
            date(2999, 7, 19),
        ),
        ({"2024-07-18": 0}, date(2024, 7, 18), None),
    ],
    ids=["unordered-future-nights", "no-used-night"],
)
def test_coordinator_data_selects_records_by_date(
    usage_by_date: dict[str, int], latest: date, most_recent_used: date | None
) -> None:
    """Select the latest record and latest used night by date, not by response order.

    Args:
        usage_by_date (dict[str, int]): Usage minutes keyed by night, in response order.
        latest (date): Expected date of the latest record.
        most_recent_used (date | None): Expected latest night with usage.
    """
    data = MyAirCoordinatorData(
        sleep_records=tuple(
            MyAirSleepRecord.from_api({"startDate": night, "totalUsage": minutes})
            for night, minutes in usage_by_date.items()
        )
    )

    assert data.latest_sleep_record is not None
    assert data.latest_sleep_record.start_date == latest
    assert data.most_recent_sleep_date == most_recent_used
