"""Client contracts and exceptions shared by myAir transport implementations."""

from abc import ABC, abstractmethod
from datetime import date, datetime
from typing import NamedTuple

from custom_components.resmed_myair.models import (
    MyAirDevice,
    MyAirEquipmentComponent,
    MyAirNightlyTherapyTimeline,
    MyAirSleepRecord,
)


class AuthenticationError(Exception):
    """Authentication failure that should surface as setup or reauth repair."""


class IncompleteAccountError(Exception):
    """myAir account state prevents API access until the user completes setup."""


class ParsingError(Exception):
    """Remote payload shape does not match the fields this integration requires."""


class StaleSessionError(ParsingError):
    """Remote response indicates the data API no longer accepts the session."""


class ServiceUnavailableError(Exception):
    """myAir reports a temporary outage, such as scheduled maintenance."""

    def __init__(self, message: str, outage_end: datetime | None = None) -> None:
        """Store the outage description and the reported end of the outage.

        Args:
            message (str): Human-readable description of the outage.
            outage_end (datetime | None): End of the outage window in UTC, when
                myAir includes one in the error.
        """
        super().__init__(message)
        self.outage_end = outage_end


class MyAirConfig(NamedTuple):
    """Credentials and regional context needed to authenticate with myAir."""

    username: str
    password: str
    region: str
    device_token: str | None = None


class MyAirClient(ABC):
    """Abstract async contract consumed by the Home Assistant coordinator."""

    @abstractmethod
    async def connect(self, initial: bool | None = False, *, force: bool = False) -> str:
        """Authenticate or validate cached credentials before data fetches.

        Args:
            initial (bool | None): Whether authentication is part of initial setup.
            force (bool): Whether to bypass cached-token validation and authenticate
                again.

        Returns:
            str: Provider-specific auth status string.
        """

    @abstractmethod
    async def get_user_device_data(self, initial: bool = False) -> MyAirDevice:
        """Fetch the account's assigned flow-generator device.

        Args:
            initial (bool): Whether the fetch is part of initial setup rather than
                polling.

        Returns:
            MyAirDevice: Typed device metadata used for entity identity and device
                info.
        """

    @abstractmethod
    async def get_sleep_records(self, initial: bool = False) -> list[MyAirSleepRecord]:
        """Fetch recent nightly therapy records for sensor state.

        Args:
            initial (bool): Whether the fetch is part of initial setup rather than
                polling.

        Returns:
            list[MyAirSleepRecord]: Typed sleep records ordered as returned by the
                transport implementation.
        """

    @abstractmethod
    async def get_nightly_therapy_timelines(
        self, start_date: date, end_date: date
    ) -> tuple[MyAirNightlyTherapyTimeline, ...]:
        """Fetch the timelines for a range of myAir-assigned dates.

        Args:
            start_date (date): First assigned date to include.
            end_date (date): Last assigned date to include.

        Returns:
            tuple[MyAirNightlyTherapyTimeline, ...]: Timelines myAir has for those dates.
        """

    async def get_nightly_therapy_timeline(
        self, assigned_date: date
    ) -> MyAirNightlyTherapyTimeline | None:
        """Fetch one timeline by its myAir-assigned date.

        Args:
            assigned_date (date): Date assigned to the night by myAir.

        Returns:
            MyAirNightlyTherapyTimeline | None: The matching timeline, if present.
        """
        timelines = await self.get_nightly_therapy_timelines(assigned_date, assigned_date)
        return next(iter(timelines), None)

    @abstractmethod
    async def get_equipment(self, serial: str) -> tuple[MyAirEquipmentComponent, ...]:
        """Fetch replacement schedules for the CPAP device and the account's masks.

        Args:
            serial (str): Serial of the CPAP device the equipment must belong to.

        Returns:
            tuple[MyAirEquipmentComponent, ...]: Components myAir lists for the equipment.
        """

    @abstractmethod
    async def update_equipment(
        self,
        serial: str,
        component: MyAirEquipmentComponent,
        *,
        replaced_date: date | None = None,
        recurrence_days: int | None = None,
    ) -> None:
        """Record a replacement date or a replacement interval for one component.

        Args:
            serial (str): Serial of the CPAP device that owns a device component.
            component (MyAirEquipmentComponent): Component to update.
            replaced_date (date | None): Date the component was replaced.
            recurrence_days (int | None): New number of days between replacements.
        """
