"""Home Assistant entity, config-entry, and redaction constants for myAir."""

from collections.abc import Mapping

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import Platform, UnitOfVolumeFlowRate

VERSION = "0.5.0"  # x-release-please-version

DOMAIN = "resmed_myair"
PLATFORMS: list[Platform] = [Platform.BUTTON, Platform.SENSOR]
DEFAULT_UPDATE_RATE_MIN = 30
# Wait this long past the end of a reported myAir outage before polling again.
OUTAGE_RETRY_MARGIN_SEC = 60
HISTORY_STORE_VERSION = 1
MAX_HISTORY_DAYS = 400
MAX_DAILY_USAGE_ATTRIBUTE_DAYS = 90
USAGE_KEY = "usage"
TIME_IN_APNEA_KEY = "totalSecondsInApnea"
NIGHTLY_TIMELINE_KEY = "nightlyTimeline"
# Every equipment sensor key starts with this, followed by the component it reports.
EQUIPMENT_KEY_PREFIX = "equipment-"
# Domains of the per-component equipment entities, which share their unique IDs.
EQUIPMENT_ENTITY_DOMAINS = (Platform.BUTTON, Platform.SENSOR)
# Opt-in sensors that need a Nightly Therapy Timeline request at each refresh.
TIMELINE_SENSOR_KEYS = (TIME_IN_APNEA_KEY, NIGHTLY_TIMELINE_KEY)

AUTHN_SUCCESS = "SUCCESS"
AUTH_NEEDS_MFA = "MFA_REQUIRED"

# Config keys
CONF_USER_NAME = "Username"
CONF_PASSWORD = "Password"  # noqa: S105
CONF_REGION = "Region"
CONF_DEVICE_TOKEN = "device_token"  # noqa: S105
CONF_VERIFICATION_CODE = "verification_code"

REGION_NA = "NA"
REGION_EU = "EU"

KEYS_TO_REDACT: list[str] = [
    "access_token",
    "Authorization",
    "dailyTherapyData",
    "email",
    "family_name",
    "fgDevicePatientId",
    "firstName",
    "given_name",
    "id_token",
    "lastName",
    "login",
    "name",
    "password",
    "Password",
    "preferred_username",
    "serialNumber",
    "sleepRecordPatientId",
    "sub",
    "token",
    "username",
    "Username",
]

EVENTS_PER_HOUR = "events/h"

SLEEP_RECORD_INDEX_FIELDS = ("apneaIndex", "hypopneaIndex")

SCORE_COMPONENT_NAMES: Mapping[str, str] = {
    "usageScore": "CPAP myAir Usage Hours Score",
    "leakScore": "CPAP myAir Mask Seal Score",
    "ahiScore": "CPAP myAir Events per Hour Score",
    "maskScore": "CPAP myAir Mask On/Off Score",
}

# Our sensor class will prepend the serial number to the key
# These sensors pass data directly from my air
SLEEP_RECORD_SENSOR_DESCRIPTIONS: Mapping[str, SensorEntityDescription] = {
    "CPAP AHI Events Per Hour": SensorEntityDescription(
        key="ahi",
        native_unit_of_measurement=EVENTS_PER_HOUR,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "CPAP Apnea Index": SensorEntityDescription(
        key="apneaIndex",
        native_unit_of_measurement=EVENTS_PER_HOUR,
        state_class=SensorStateClass.MEASUREMENT,
        entity_registry_enabled_default=False,
    ),
    "CPAP Hypopnea Index": SensorEntityDescription(
        key="hypopneaIndex",
        native_unit_of_measurement=EVENTS_PER_HOUR,
        state_class=SensorStateClass.MEASUREMENT,
        entity_registry_enabled_default=False,
    ),
    "CPAP Mask On/Off": SensorEntityDescription(
        key="maskPairCount",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "CPAP Current Data Date": SensorEntityDescription(
        key="startDate", device_class=SensorDeviceClass.DATE
    ),
    # Key remains leakPercentile even though units changed from % to L/min
    # to not lose sensor history
    "CPAP Mask Leak": SensorEntityDescription(
        key="leakPercentile",
        state_class=SensorStateClass.MEASUREMENT,
        device_class=SensorDeviceClass.VOLUME_FLOW_RATE,
        native_unit_of_measurement=UnitOfVolumeFlowRate.LITERS_PER_MINUTE,
        # Keep myAir's unit where Home Assistant would default to gal/min.
        suggested_unit_of_measurement=UnitOfVolumeFlowRate.LITERS_PER_MINUTE,
        suggested_display_precision=1,
        icon="mdi:face-mask",
    ),
    "CPAP Total myAir Score": SensorEntityDescription(
        key="sleepScore", state_class=SensorStateClass.MEASUREMENT
    ),
    **{
        name: SensorEntityDescription(
            key=key,
            state_class=SensorStateClass.MEASUREMENT,
            entity_registry_enabled_default=False,
        )
        for key, name in SCORE_COMPONENT_NAMES.items()
    },
}

DEVICE_SENSOR_DESCRIPTIONS: Mapping[str, SensorEntityDescription] = {
    "CPAP Sleep Data Last Collected": SensorEntityDescription(
        key="lastSleepDataReportTime", device_class=SensorDeviceClass.TIMESTAMP
    )
}
