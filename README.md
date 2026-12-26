# resmed_myair
[![Integration Usage][integration-usage-shield]][integration-usage]

[![GitHub Downloads][downloads-shield]][releases]
[![GitHub Latest Downloads][downloads-latest-shield]][releases]
[![GitHub Release][releases-shield]][releases]
[![GitHub Release Date][release-date-shield]][releases]
[![GitHub Activity][commits-shield]][commits]
[![Coverage][coverage-shield]][coverage]
[![License][license-shield]](LICENSE)
[![hacs][hacsbadge]][hacs]
![Project Maintenance][maintenance-shield]

## Features

This integration creates sensors from your myAir CPAP data like AHI Events/hr, Usage, 7-day and 30-day Usage averages, Mask On/Off count, and Mask Leak in L/min. There is also a Last Sleep Data Recorded sensor to tell you the last date that myAir has recorded. This can be used to, say, notify you of your scores when they are updated in myAir in the morning.

By the nature of CPAP data, sensors will only update once per day (assuming your CPAP is used every day). For this reason, the integration only polls every 30 minutes. A service exists for each config that will force update if you want to automate the sync after you wake up.

You can also graph each night's usage, AHI, apnea and hypopnea indexes, mask on/off count, mask leak, and myAir scores. See [Nightly graphs](#nightly-graphs).

## Installation via HACS

* Ensure that [HACS](https://hacs.xyz/) is installed

* <a href="https://my.home-assistant.io/redirect/hacs_repository/?owner=prestomation&repository=resmed_myair_sensors" target="_blank" rel="noreferrer noopener"><img src="https://my.home-assistant.io/badges/hacs_repository.svg" alt="Open your Home Assistant instance to download the ResMed integration." /></a>

  * Find the ResMed integration in the HACS integration list and Download it

* Restart Home Assistant

* <a href="https://my.home-assistant.io/redirect/config_flow_start/?domain=resmed_myair" target="_blank" rel="noreferrer noopener"><img src="https://my.home-assistant.io/badges/config_flow_start.svg" alt="Open your Home Assistant instance to setup the ResMed integration." /></a>

  * Add the ResMed integration using the standard integration UI in Home Assistant

## Choosing your myAir region

When you add the integration, pick the myAir Region for the country your myAir account was created in:

| myAir Region to choose | Where your myAir account was created |
| --- | --- |
| Americas and Asia-Pacific | Argentina, Australia, Brazil, Canada, Chile, Colombia, Hong Kong, India, Indonesia, Japan, Malaysia, Mexico, New Zealand, the Philippines, Singapore, South Korea, Taiwan, Thailand, the United States, and Vietnam |
| Europe (Email MFA) | Austria, Belgium, Cyprus, Czech Republic, Denmark, Estonia, Finland, France, Germany, Greece, Iceland, Ireland, Italy, Luxembourg, Malta, Netherlands, Norway, Poland, Portugal, South Africa, Spain, Sweden, Switzerland, and the United Kingdom |

If the integration doesn't work with your country's myAir account, please [open an issue](https://github.com/prestomation/resmed_myair_sensors/issues) and say which country your account is from.

## Sensors

1. CPAP AHI Events Per Hour
1. CPAP Apnea Index and CPAP Hypopnea Index
    * Each sensor shows events per hour from the same Sleep Record as AHI. Both are disabled by default. Enable either sensor from the CPAP device page in Home Assistant.
1. CPAP Usage
    * Usage from the latest Sleep Record, in hours by default. As a duration sensor, it can be shown in another time unit from its entity settings.
1. CPAP Usage 7 Day Average
1. CPAP Usage 30 Day Average
    * Each average covers the 7 or 30 calendar days ending on the newest Sleep Record date, using the history the integration has saved. Days without a Sleep Record, and Sleep Records without usage, count as zero hours. Both averages are disabled by default. Enable either sensor from the CPAP device page in Home Assistant.
1. CPAP Mask On/Off Count
1. CPAP Current Data Date
    * The date assigned by myAir to the latest sleep record, including a record with zero usage.
1. CPAP Mask Leak
1. CPAP Total myAir Score
1. CPAP Time in Apnea
    * The duration in seconds myAir reports for the Current Data Date. This sensor is disabled by default. Enabling it adds a nightly timeline request on each refresh.
1. CPAP Nightly Timeline
    * The Current Data Date, with that night's timeline as attributes: `date`, `ahi`, `total_seconds_in_apnea`, `total_usage_hours`, and `events`, in the same format as the `get_nightly_timeline` action. This sensor is disabled by default. Enabling it adds a nightly timeline request on each refresh, shared with CPAP Time in Apnea. The attributes are empty when myAir has no usable timeline for that date. The recorder does not store `events`. Unlike the administrator-only action, these attributes, including `events`, are visible to anyone who can view the entity.
1. CPAP myAir Usage Hours Score (up to 70 points)
1. CPAP myAir Mask Seal Score (up to 20 points)
1. CPAP myAir Events per Hour Score (up to 5 points)
1. CPAP myAir Mask On/Off Score (up to 5 points)
1. CPAP Equipment Replacement Days
    * One sensor for each CPAP device and mask component that myAir lists, such as a cushion or filter. Each is named after the component in myAir, with the mask name for mask components. The value is the number of days left before the component is due for replacement in myAir, with `due_date` and `total_days` as attributes. All of these sensors are disabled by default. See [Equipment replacement](#equipment-replacement).
1. CPAP Sleep Data Last Collected
    * The CPAP device’s last sleep data report time, as shown in myAir.
1. Most Recent Sleep Date
    * The latest sleep record date with positive CPAP usage. It can precede Current Data Date when a newer record has zero or unavailable usage.

The four score component sensors are disabled by default. You can enable them individually from the CPAP device page in Home Assistant. Like the total score, they report values for the Current Data Date.

## Buttons

1. CPAP Equipment Replaced
    * One button for each component that has a CPAP Equipment Replacement Days sensor, named like "CPAP Filter Replaced". Pressing it records in myAir that the component was replaced today. These buttons are in the Configuration section of the CPAP device page, and all of them are disabled by default. See [Equipment replacement](#equipment-replacement).

## Services

While a ResMed myAir config entry is loaded, `resmed_myair.force_poll_{username}` requests an immediate update from myAir, including equipment data if an equipment replacement sensor or button is enabled or none exist yet. The action takes no parameters. When an entry successfully unloads, Home Assistant removes the action if the entry still owns its registration. If the myAir Account username changes, reload registers the action under the name derived from the new username.

If two usernames produce the same action name, the action refreshes the entry that registered it most recently. If that entry unloads, reload the remaining entry to restore the action.

`resmed_myair.get_nightly_timeline` takes `config_entry_id` and a myAir-assigned `date` in `YYYY-MM-DD` format. Administrators and system-run automations can use it independently of the Time in Apnea and Nightly Timeline sensors. The action fetches the night on demand and returns `date`, `ahi`, `total_seconds_in_apnea`, `total_usage_hours`, and a chronological `events` list. In an automation, use `response_variable` to access the result.

Each event contains a myAir `type` and a timezone-aware `timestamp`. It can also contain `end_timestamp` and `duration_seconds` when myAir supplies them. Times retain their source offsets across midnight. A night that myAir returns with no events has an empty list. If myAir has no timeline for the date, the action reports it as unavailable. Historical availability depends on myAir.

`resmed_myair.record_equipment_replacement` takes `entity_id`, a component's equipment replacement sensor or button, and an optional `date`. It records in myAir that the component was replaced on that date, or today if no date is given. A future date is refused.

`resmed_myair.set_replacement_interval` takes `entity_id`, a component's equipment replacement sensor or button, and `days`, a whole number. It sets how many days myAir counts between replacements of the component. The number must be within the range myAir offers for the component. On the tested account, the minimum is 15 to 180 days depending on the component, and the maximum is 365.

Both equipment actions update the component's sensor straight afterwards when the sensor is enabled. They also work while its sensor and button are disabled. They refuse an entity left over from a CPAP device that the entry no longer tracks.

## Nightly graphs

The integration saves each night's usage, AHI, apnea and hypopnea indexes (when myAir supplies them), mask on/off count, mask leak, and total and component myAir scores to Home Assistant's long-term statistics, under the date myAir assigned to it. You can graph a value even if its sensor is disabled. If myAir later revises a recent night, the graph updates too.

To graph them:

1. Add a `statistics-graph` card to a dashboard.
1. When you add a statistic, search for `myAir` and pick an entry with **ResMed myAir CPAP Sensors** under its name, such as **CPAP Usage**. An entry that shows your CPAP device or its area under its name is the sensor's own history, which is not matched to the night.
1. Set **Period** to **Day** to show each night.
1. Under **Show stat types**, keep **Mean**. Each night is a single value, so **Min** and **Max** draw the same line when **Period** is **Day**.

<img src="docs/images/nightly-graph.png" alt="Statistics graph card settings with Period set to Day and the CPAP Usage statistic selected, next to a line graph of nightly usage hours" width="600">

If you set **Period** to **Week** or **Month** instead, **Mean** is the nightly average, and **Min** and **Max** show the lowest and highest nights.

* Nightly statistics start with about the last month of myAir data when you first install or upgrade to a version that has them. Older history stays in the sensor's own statistics.
* To also save each night's time in apnea and its number of obstructive apneas, central apneas, hypopneas, and RERAs, enable either the CPAP Time in Apnea or CPAP Nightly Timeline sensor. After you enable the sensor, these five are filled in for about the last month too. Later myAir changes to these nights update too, but a change to a night more than a week old can wait until myAir records another night. A RERA (respiratory effort-related arousal) is a stretch of harder breathing that briefly disturbs sleep but is not an apnea or hypopnea, so it does not count toward AHI.
* Usage counts a night without a Sleep Record as zero hours, like the usage averages. The other metrics skip it.
* Nights before your first saved night stay empty in the graph, but the usage averages count them as zero.
* If Home Assistant is offline for more than about a month, the older nights it missed stay empty.

For custom dashboard cards, the CPAP Usage sensor has a `daily_usage_hours` attribute with up to 90 days of nightly details. Mask leak is in each row's `mask_leak_l_min` field, in L/min.

## Equipment replacement

If myAir tracks replacement dates for your equipment, the integration adds a disabled sensor and a disabled button for each component. Enable the ones you want from the CPAP device page in Home Assistant. If no sensors appear, myAir did not return equipment for your account. This has been checked on one North American account only.

* While none of these sensors or buttons exist, the integration checks for equipment once a day, and when the integration loads. While at least one is enabled, it updates them about every six hours and at the start of each day. Use `force_poll` to update them right away. If they all exist but are disabled, the integration doesn't request equipment data.
* When myAir lists a new component, such as one from a new mask, a new disabled sensor and button are added at the next equipment update. A sensor whose component is no longer listed, or whose myAir data has no remaining days for it, becomes unknown. Its button becomes unavailable when the component is no longer listed, and also while the entry's data is withheld or its last refresh failed.
* If only the equipment request fails, the sensors become unknown and the buttons unavailable, as other sensors do when myAir doesn't return their data. The next update tries again.
* To record a replacement, press the component's button, which uses today's date, or use `record_equipment_replacement` to give an earlier date. To change how often a component is due, use `set_replacement_interval`. See [Services](#services). The changes appear in the myAir app as well. If the request fails or myAir doesn't confirm it, Home Assistant shows an error and refreshes the sensor from myAir, because myAir can apply a change whose reply was lost. If that refresh fails too, the sensor follows the usual unknown and unavailable rules. A change refused before it is sent, such as an interval outside the allowed range, leaves the sensor as it was.

## Replacing your CPAP device

Each ResMed myAir entry is tied to the serial number of the CPAP device it was set up with. If myAir starts reporting a different device for the account, the entry's sensors become unavailable rather than showing the other device's data, `get_nightly_timeline` refuses the entry, and Home Assistant shows a repair issue. To track the new device, add the ResMed integration again with the same myAir account, then delete the old entry. If myAir reports the original device again, its sensors resume.

## Known Issues

This integration was reversed engineered from the myAir website. There are no guarantees that this will continue to work, as this is up to the whims of ResMed. Please DO NOT rely on this for any health-related matters.

## Manual live smoke test

Developers can run a local smoke test against the live myAir API without Home Assistant:

```bash
./scripts/live_smoke_test
```

The script prompts for credentials when they are not provided. For repeatable local runs, create a `live_smoke_test.env` file using `live_smoke_test.env.example`.

By default, the script writes device and Sleep Record metrics to `live_smoke_test_output.json`. Use the Home Assistant integration to inspect Time in Apnea and the Nightly Timeline. Add `--raw` to include raw myAir payload values for local inspection. The [myAir API reference](docs/myair-api.md) documents observed endpoints and links to the curated GraphQL schema.

## Contributions are welcome!

If you want to contribute to this please read the [Contribution guidelines](CONTRIBUTING.md)

If you want to support the development of this component, please don't donate to me but instead donate to the Home Assistant development team.


[integration-usage-shield]: https://img.shields.io/badge/dynamic/json?color=41BDF5&logo=home-assistant&label=integration%20usage&suffix=%20installs&cacheSeconds=15600&url=https%3A%2F%2Fanalytics.home-assistant.io%2Fcustom_integrations.json&query=%24.resmed_myair.total&style=for-the-badge
[integration-usage]: https://analytics.home-assistant.io/custom_integrations.json
[commits-shield]: https://img.shields.io/github/last-commit/prestomation/resmed_myair_sensors?style=for-the-badge
[commits]: https://github.com/prestomation/resmed_myair_sensors/commits/main
[hacs]: https://github.com/custom-components/hacs
[hacsbadge]: https://img.shields.io/badge/HACS-Default-blue.svg?style=for-the-badge
[license-shield]: https://img.shields.io/github/license/prestomation/resmed_myair_sensors.svg?style=for-the-badge
[maintenance-shield]: https://img.shields.io/badge/Maintainers-%40prestomation%20%40Snuffy2-blue.svg?style=for-the-badge
[downloads-shield]: https://img.shields.io/github/downloads/prestomation/resmed_myair_sensors/total.svg?style=for-the-badge
[downloads-latest-shield]: https://img.shields.io/github/downloads-pre/prestomation/resmed_myair_sensors/latest/total?style=for-the-badge
[releases-shield]: https://img.shields.io/github/release/prestomation/resmed_myair_sensors.svg?style=for-the-badge
[release-date-shield]: https://img.shields.io/github/release-date/prestomation/resmed_myair_sensors?style=for-the-badge
[releases]: https://github.com/prestomation/resmed_myair_sensors/releases
[coverage]: https://htmlpreview.github.io/?https://github.com/prestomation/resmed_myair_sensors/blob/python-coverage-comment-action-data/htmlcov/index.html
[coverage-shield]: https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/prestomation/resmed_myair_sensors/python-coverage-comment-action-data/endpoint.json&style=for-the-badge
