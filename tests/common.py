"""Home Assistant test helpers shared across the test suite.

``pytest-homeassistant`` covers Home Assistant 2026.11 and later. Older supported
versions are only covered by its predecessor,
``pytest-homeassistant-custom-component``. Import plugin helpers from here so the
same tests run against either package.
"""

try:
    from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed
    from pytest_homeassistant.components.recorder.common import async_wait_recording_done
except ModuleNotFoundError:
    from pytest_homeassistant_custom_component.common import (
        MockConfigEntry,
        async_fire_time_changed,
    )
    from pytest_homeassistant_custom_component.components.recorder.common import (
        async_wait_recording_done,
    )

from custom_components.resmed_myair.const import (
    CONF_PASSWORD,
    CONF_REGION,
    CONF_USER_NAME,
    DOMAIN,
    REGION_NA,
)

__all__ = [
    "MockConfigEntry",
    "async_fire_time_changed",
    "async_wait_recording_done",
    "myair_entry",
]


def myair_entry(
    unique_id: str | None = "SN123", username: str = "test@example.com"
) -> MockConfigEntry:
    """Build a North American myAir entry saved before the usage-sensor migration.

    Args:
        unique_id (str | None): Configured CPAP Device serial, or ``None`` for a legacy entry.
        username (str): myAir account username.

    Returns:
        MockConfigEntry: Entry that is not yet added to Home Assistant.
    """
    return MockConfigEntry(
        domain=DOMAIN,
        data={CONF_USER_NAME: username, CONF_PASSWORD: "password", CONF_REGION: REGION_NA},
        unique_id=unique_id,
        version=2,
    )
