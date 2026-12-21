"""REST Client for ResMed myAir Client."""

from collections.abc import Mapping, MutableMapping
import datetime as dt
import logging
from typing import Any

from aiohttp import ClientSession

from custom_components.resmed_myair.const import SLEEP_RECORD_INDEX_FIELDS
from custom_components.resmed_myair.models import (
    MyAirDevice,
    MyAirEquipmentComponent,
    MyAirNightlyTherapyTimeline,
    MyAirSleepRecord,
    equipment_from_api,
)
from custom_components.resmed_myair.redaction import redact_dict

from .auth import MyAirAuthSession
from .graphql import MyAirGraphQLClient, UndefinedSleepRecordIndexError
from .myair_client import MyAirClient, MyAirConfig, ParsingError, StaleSessionError

_LOGGER: logging.Logger = logging.getLogger(__name__)

_NIGHTLY_THERAPY_QUERY = """query GetDailyTherapyData($startDate: AWSDate!, $endDate: AWSDate!) {
    getPatientWrapper {
        dailyTherapyData(startDate: $startDate, endDate: $endDate) {
            date
            ahi
            totalUsageHours
            totalSecondsInApnea
            respiratoryEvents { startDate endDate durationSeconds eventType }
            therapyStatusEvents { date eventType }
        }
    }
}"""


# The schedule items alias componentType because myAir rejects the two fields under
# one name: they have different enum types.
_EQUIPMENT_QUERY = """query GetEquipment {
    getPatientWrapper {
        fgDevices {
            serialNumber
            components {
                componentType
                localizedName
                replacementInfo { dueDate totalDays remainingDays }
            }
        }
        masks {
            maskManufacturerName
            maskCode
            localizedName
            cushionType
            components {
                componentType
                localizedName
                replacementInfo { dueDate totalDays remainingDays }
            }
        }
    }
    getFeatureMetadata {
        equipmentManagement {
            scheduleConfig {
                __typename
                ... on FgEquipmentReplacementScheduleConfigItem {
                    fgComponentType: componentType minRecurrenceDays maxRecurrenceDays
                }
                ... on MaskEquipmentReplacementScheduleConfigItem {
                    maskComponentType: componentType
                    cushionType
                    minRecurrenceDays
                    maxRecurrenceDays
                }
            }
        }
    }
}"""

# The responses list every component of the updated device or mask. Only the update
# itself matters: the coordinator requests the equipment again afterwards.
_UPDATE_DEVICE_EQUIPMENT_MUTATION = """
mutation UpdateFgComponents($input: UpdateFlowGeneratorInput!) {
    updateFlowGenerator(input: $input) { serialNumber }
}"""

_UPDATE_MASK_EQUIPMENT_MUTATION = """mutation UpdateMaskComponents($input: UpdateMaskInput!) {
    updateMask(input: $input) { maskCode }
}"""


def _required_mapping(value: Any, message: str) -> Mapping[str, Any]:
    """Validate that a decoded GraphQL payload member is a mapping.

    Args:
        value (Any): Payload member to validate.
        message (str): Parsing error message to raise when validation fails.

    Returns:
        Mapping[str, Any]: The validated payload member.

    Raises:
        ParsingError: When the payload member is not a mapping.
    """
    if not isinstance(value, Mapping):
        raise ParsingError(message)
    return value


def _required_session_mapping(value: Any, message: str) -> Mapping[str, Any]:
    """Validate a required mapping and mark an absent member as a stale session.

    Args:
        value (Any): Required response member to validate.
        message (str): Parsing error message raised for an invalid member.

    Returns:
        Mapping[str, Any]: The validated response member.

    Raises:
        StaleSessionError: When the required response member is absent.
        ParsingError: When the response member is present but malformed.
    """
    if value is None:
        raise StaleSessionError(message)
    if not isinstance(value, Mapping):
        raise ParsingError(message)
    return value


def _required_session_list(value: Any, message: str) -> list[Any]:
    """Validate a required list and mark an absent member as a stale session.

    Args:
        value (Any): Required response member to validate.
        message (str): Parsing error message raised for an invalid member.

    Returns:
        list[Any]: The validated response member.

    Raises:
        StaleSessionError: When the required response member is absent.
        ParsingError: When the response member is present but malformed.
    """
    if value is None:
        raise StaleSessionError(message)
    if not isinstance(value, list):
        raise ParsingError(message)
    return value


def _optional_mask_code(patient_wrapper: Mapping[str, Any]) -> str | None:
    """Extract a mask code from optional myAir mask metadata.

    Args:
        patient_wrapper (Mapping[str, Any]): Decoded ``getPatientWrapper`` GraphQL payload.

    Returns:
        str | None: First non-empty mask code, or ``None`` when metadata is absent
            or malformed.
    """
    masks = patient_wrapper.get("masks")
    if not isinstance(masks, list) or not masks:
        _LOGGER.warning("Error getting User Mask Data. Missing or invalid masks payload")
        return None

    found_malformed_mask = False
    for mask in masks:
        if not isinstance(mask, Mapping):
            found_malformed_mask = True
            continue
        if "maskCode" not in mask:
            found_malformed_mask = True
            continue

        mask_code = mask.get("maskCode")
        if isinstance(mask_code, str):
            if mask_code:
                return mask_code
            continue

        found_malformed_mask = True

    if found_malformed_mask:
        _LOGGER.warning("Error getting User Mask Data. No valid maskCode found")
    return None


class RESTClient(MyAirClient):
    """Coordinate myAir authentication and AppSync GraphQL data access."""

    def __init__(self, config: MyAirConfig, session: ClientSession) -> None:
        """Create auth and GraphQL helpers around a shared aiohttp session.

        Args:
            config (MyAirConfig): User credentials, region, and remembered-device token.
            session (ClientSession): Home Assistant-managed aiohttp session.
        """
        _LOGGER.debug("[RESTClient init] config: %s", redact_dict(config._asdict()))
        self._config: MyAirConfig = config
        self._session: ClientSession = session
        self._sleep_record_indexes_supported: bool = True
        self._auth = MyAirAuthSession(config, session)
        self._graphql = MyAirGraphQLClient(
            session=self._session,
            auth=self._auth,
            region_config=self._auth.region_config,
        )

    @property
    def device_token(self) -> str | None:
        """Expose the remembered-device token that should be saved in config entries.

        Returns:
            str | None: DT cookie value from the auth client, or ``None`` when no
                remembered device is known.
        """
        return self._auth.device_token

    async def connect(self, initial: bool | None = False, *, force: bool = False) -> str:
        """Authenticate with myAir or reuse an active OAuth token.

        Args:
            initial (bool | None): Whether the call is part of config setup, where MFA can be
                triggered and surfaced to the user.
            force (bool): Whether to bypass cached-token validation and authenticate
                again.

        Returns:
            str: Okta authentication status.
        """
        return await self._auth.connect(initial=initial, force=force)

    async def verify_mfa_and_get_access_token(self, verification_code: str) -> str:
        """Complete an MFA challenge and cache OAuth tokens.

        Args:
            verification_code (str): Email MFA code supplied by the user.

        Returns:
            str: Okta authentication status after MFA verification.
        """
        return await self._auth.verify_mfa_and_get_access_token(verification_code)

    async def is_email_verified(self) -> bool:
        """Return whether Okta userinfo reports a verified email address.

        Returns:
            bool: ``True`` when the account email is verified.
        """
        return await self._auth.is_email_verified()

    async def _gql_query(
        self, operation_name: str, query: str, initial: bool | None = False
    ) -> dict[str, Any]:
        """Execute a myAir AppSync operation with the current auth state.

        Args:
            operation_name (str): GraphQL operation name sent to AppSync.
            query (str): GraphQL document to execute.
            initial (bool | None): Whether the query is part of config setup.

        Returns:
            dict[str, Any]: Decoded GraphQL response payload.
        """
        return await self._graphql.query(operation_name, query, initial=bool(initial))

    async def get_sleep_records(self, initial: bool = False) -> list[MyAirSleepRecord]:
        """Fetch and normalize the recent nightly sleep records.

        Args:
            initial (bool): Whether this fetch is part of config setup.

        Returns:
            list[MyAirSleepRecord]: Typed records returned by myAir for the last 30 days.

        Raises:
            ParsingError: When the GraphQL response omits or malforms sleep record data.
        """
        today_date: dt.date = dt.datetime.now(dt.UTC).astimezone().date()
        today: str = today_date.isoformat()
        one_month_ago: str = (today_date - dt.timedelta(days=30)).isoformat()

        query: str = """query GetPatientSleepRecords {
            getPatientWrapper {
                patient {
                    firstName
                }
                sleepRecords(startMonth: \"ONE_MONTH_AGO\", endMonth: \"DATE\")
                {
                    items {
                        startDate
                        totalUsage
                        sleepScore
                        usageScore
                        ahiScore
                        maskScore
                        leakScore
                        ahi
                        INDEX_FIELDS
                        maskPairCount
                        leakPercentile
                        sleepRecordPatientId
                        __typename
                    }
                    __typename
                }
            __typename
            }
        }
        """.replace("ONE_MONTH_AGO", one_month_ago).replace("DATE", today)

        _LOGGER.info("Getting Sleep Records")
        records_dict: dict[str, Any] | None = None
        if self._sleep_record_indexes_supported:
            try:
                records_dict = await self._gql_query(
                    "GetPatientSleepRecords",
                    query.replace("INDEX_FIELDS", " ".join(SLEEP_RECORD_INDEX_FIELDS)),
                    initial,
                )
            except UndefinedSleepRecordIndexError:
                # Keep existing nightly data available. A new client checks support again.
                self._sleep_record_indexes_supported = False
                _LOGGER.debug(
                    "myAir rejected the indexes; retrying the original Sleep Record query"
                )
        if records_dict is None:
            records_dict = await self._gql_query(
                "GetPatientSleepRecords", query.replace("INDEX_FIELDS", ""), initial
            )
        _LOGGER.debug("[get_sleep_records] records_dict: %s", redact_dict(records_dict))
        data = _required_session_mapping(
            records_dict.get("data"), "Error getting Patient Sleep Records"
        )
        patient_wrapper = _required_session_mapping(
            data.get("getPatientWrapper"), "Error getting Patient Sleep Records"
        )
        sleep_records = _required_session_mapping(
            patient_wrapper.get("sleepRecords"), "Error getting Patient Sleep Records"
        )
        records = _required_session_list(
            sleep_records.get("items"),
            "Error getting Patient Sleep Records. Returned records is not a list",
        )
        _LOGGER.debug("[get_sleep_records] records: %s", redact_dict(records))
        typed_records: list[MyAirSleepRecord] = []
        for record in records:
            if not isinstance(record, Mapping):
                _LOGGER.error(
                    "Error getting Patient Sleep Records. Returned record item is not a mapping"
                )
                raise ParsingError(
                    "Error getting Patient Sleep Records. Returned record item is not a mapping"
                )
            typed_records.append(MyAirSleepRecord.from_api(record))
        return typed_records

    async def get_nightly_therapy_timelines(
        self, start_date: dt.date, end_date: dt.date
    ) -> tuple[MyAirNightlyTherapyTimeline, ...]:
        """Fetch the timelines for a range of myAir-assigned dates in one request.

        Args:
            start_date (dt.date): First assigned date to include.
            end_date (dt.date): Last assigned date to include.

        Returns:
            tuple[MyAirNightlyTherapyTimeline, ...]: Timelines myAir has for those dates.

        Raises:
            ParsingError: The timeline response could not be interpreted.
        """
        result = await self._graphql.query(
            "GetDailyTherapyData",
            _NIGHTLY_THERAPY_QUERY,
            variables={"startDate": start_date.isoformat(), "endDate": end_date.isoformat()},
        )
        data = _required_mapping(result.get("data"), "Invalid nightly timeline response")
        wrapper = _required_mapping(data.get("getPatientWrapper"), "Invalid timeline patient")
        timelines = wrapper.get("dailyTherapyData")
        if timelines is None and "dailyTherapyData" in wrapper:
            return ()
        if not isinstance(timelines, list):
            raise ParsingError("Invalid or missing nightly timeline list")

        requested = {
            night.isoformat(): night
            for night in (
                start_date + dt.timedelta(days=offset)
                for offset in range((end_date - start_date).days + 1)
            )
        }
        records = [_required_mapping(raw, "Invalid nightly timeline record") for raw in timelines]
        return tuple(
            MyAirNightlyTherapyTimeline.from_api(requested[iso_date], record)
            for record in records
            if isinstance(iso_date := record.get("date"), str) and iso_date in requested
        )

    async def get_equipment(self, serial: str) -> tuple[MyAirEquipmentComponent, ...]:
        """Fetch replacement schedules for the CPAP device and the account's masks.

        Args:
            serial (str): Serial of the CPAP device the equipment must belong to.

        Returns:
            tuple[MyAirEquipmentComponent, ...]: Components myAir lists for the equipment.

        Raises:
            ParsingError: The equipment response could not be interpreted, including a
                device list that is neither a list nor null.
        """
        result = await self._graphql.query("GetEquipment", _EQUIPMENT_QUERY)
        data = _required_mapping(result.get("data"), "Invalid equipment response")
        wrapper = _required_mapping(data.get("getPatientWrapper"), "Invalid equipment patient")
        devices = wrapper.get("fgDevices")
        if devices is not None and not isinstance(devices, list):
            # Treated as a failed lookup, so discovery is retried instead of recording an empty one.
            raise ParsingError("Invalid equipment device list")
        metadata = data.get("getFeatureMetadata")
        management = metadata.get("equipmentManagement") if isinstance(metadata, Mapping) else None
        schedule_config = (
            management.get("scheduleConfig") if isinstance(management, Mapping) else None
        )
        return equipment_from_api(wrapper, serial, schedule_config)

    async def update_equipment(
        self,
        serial: str,
        component: MyAirEquipmentComponent,
        *,
        replaced_date: dt.date | None = None,
        recurrence_days: int | None = None,
    ) -> None:
        """Record a replacement date or a replacement interval for one component.

        Args:
            serial (str): Serial of the CPAP device that owns a device component.
            component (MyAirEquipmentComponent): Component to update.
            replaced_date (dt.date | None): Date the component was replaced.
            recurrence_days (int | None): New number of days between replacements.

        Raises:
            ParsingError: myAir did not confirm the update.
        """
        update: dict[str, Any] = {"componentType": component.component_type}
        if replaced_date is not None:
            update["replacedDate"] = replaced_date.isoformat()
        if recurrence_days is not None:
            update["recurrenceDays"] = recurrence_days
        if component.mask_code is None:
            operation, document, field = (
                "UpdateFgComponents",
                _UPDATE_DEVICE_EQUIPMENT_MUTATION,
                "updateFlowGenerator",
            )
            update_input: dict[str, Any] = {"serialNumber": serial, "componentUpdates": [update]}
        else:
            operation, document, field = (
                "UpdateMaskComponents",
                _UPDATE_MASK_EQUIPMENT_MUTATION,
                "updateMask",
            )
            update_input = {
                "maskManufacturerName": component.mask_manufacturer_name,
                "maskCode": component.mask_code,
                "componentUpdates": [update],
            }
        result = await self._graphql.query(operation, document, variables={"input": update_input})
        data = _required_mapping(result.get("data"), "Invalid equipment update response")
        confirmed = data.get(field)
        # A null entry or an empty list is not a confirmation.
        if not isinstance(confirmed, list) or not any(
            isinstance(row, Mapping) for row in confirmed
        ):
            raise ParsingError("myAir did not confirm the equipment update")

    async def get_user_device_data(self, initial: bool = False) -> MyAirDevice:
        """Fetch and normalize the account's assigned flow-generator device.

        Args:
            initial (bool): Whether this fetch is part of config setup.

        Returns:
            MyAirDevice: Device data enriched with the first mask code when available.

        Raises:
            ParsingError: When the GraphQL response omits or malforms device data.
        """
        query: str = """
        query getPatientWrapper {
            getPatientWrapper {
                masks {
                    maskCode
                }
                fgDevices {
                    serialNumber
                    localizedName
                    deviceSeries
                    deviceFamily
                    lastSleepDataReportTime
                    fgDeviceManufacturerName
                    fgDevicePatientId
                }
            }
        }
        """

        _LOGGER.info("Getting User Device Data")
        records_dict: MutableMapping[str, Any] = await self._gql_query(
            "getPatientWrapper", query, initial
        )
        _LOGGER.debug("[get_user_device_data] records_dict: %s", redact_dict(records_dict))
        data = _required_session_mapping(records_dict.get("data"), "Error getting User Device Data")
        patient_wrapper = _required_session_mapping(
            data.get("getPatientWrapper"), "Error getting User Device Data"
        )
        devices = _required_session_list(
            patient_wrapper.get("fgDevices"), "Error getting User Device Data"
        )
        if not devices:
            raise ParsingError("Error getting User Device Data")
        device = dict(
            _required_mapping(
                devices[0], "Error getting User Device Data. Returned data is not a dict"
            )
        )
        if mask_code := _optional_mask_code(patient_wrapper):
            device["maskCode"] = mask_code
        _LOGGER.debug("[get_user_device_data] device: %s", redact_dict(device))
        return MyAirDevice.from_api(device)
