# Observed myAir API

This maintainer reference records a live integration smoke test, two Firefox captures, and GraphQL operations from myAir for Android 5.6.0.0.740. Live verification on November 25, 2026 used one signed-in account. Use the [curated GraphQL schema](../scripts/graphql_schema.json) for the integration's current query documents and known field types.

## Regional URLs

| Observed in | URL |
| --- | --- |
| Integration configuration for Americas and Asia-Pacific | `https://graphql.myair-prd.dht.live/graphql` |
| Integration configuration for Europe | `https://graphql.hyperdrive.resmed.eu/graphql` |
| Signed-in Firefox web client and observed iOS connection | `https://graphql.prd.hyperdrive.myair.resmed.com/graphql` |

The Firefox host returned HTTP 200 for all five captured operations. An authenticated comparison also ran `GetDailyTherapyData` and `GetTrends` on both the configured `NA` host and the Firefox host with identical variables. Both hosts returned HTTP 200, no GraphQL errors, and identical `data` for each operation. The comparison covered one US account. Europe was outside that test.

### Identity and assets

| Route | OAuth redirect URL configured in the integration | OpenID issuer configured in the integration |
| --- | --- | --- |
| Americas and Asia-Pacific (`NA`) | `https://myair.resmed.com` | `https://resmed-ext-1.okta.com/oauth2/aus4ccsxvnidQgLmA297` |
| Europe (`EU`) | `https://myair.resmed.eu` | `https://id.resmed.eu/oauth2/aus2uznux2sYKTsEg417` |

Public OpenID discovery returned HTTP 200 for both configured issuers and for these additional issuer URLs on the Android app's production identity host. Authentication through the alternate host was outside the test.

- [`NA` route discovery](https://resmed-ext-1.okta.com/oauth2/aus4ccsxvnidQgLmA297/.well-known/openid-configuration)
- [Europe discovery](https://id.resmed.eu/oauth2/aus2uznux2sYKTsEg417/.well-known/openid-configuration)
- [Alternate `NA` issuer discovery](https://id.resmed.com/oauth2/aus4ccsxvnidQgLmA297/.well-known/openid-configuration)
- [Alternate host's organization-level issuer discovery](https://id.resmed.com/.well-known/openid-configuration)

The configured and alternate custom issuers advertised `/v1/authorize`, `/v1/token`, `/v1/userinfo`, `/v1/introspect`, and `/v1/keys` below the issuer URL. The organization-level issuer advertised the corresponding paths under `/oauth2/v1/`.

| Additional Android configuration | Public check |
| --- | --- |
| `https://id-ps.resmed.eu/`, labeled `EU_PROD_SUPPORT` | [Organization-level discovery](https://id-ps.resmed.eu/.well-known/openid-configuration) returned HTTP 200. The discovery path for the integration's EU custom issuer ID returned HTTP 404 on this host. |
| `https://assets.prd.hyperdrive.myair.resmed.com`, labeled `PRODUCTION` | An unauthenticated request to `/v2/masks/mask_assets.json` returned HTTP 400. |
| `https://assets.hyperdrive.resmed.eu`, labeled `EU_PRODUCTION` | An unauthenticated request to `/v2/masks/mask_assets.json` returned HTTP 400. |

The [region configuration](../custom_components/resmed_myair/client/regions.py) defines the issuer, redirect URL, product label, OAuth client ID, GraphQL API key, and MFA factor fallback. The [authentication client](../custom_components/resmed_myair/client/auth.py) posts to `/api/v1/authn` at the identity host. For an email-factor challenge, it uses the verification link from the auth response when present, with `/api/v1/authn/factors/{factor_id}/verify?rememberDevice=true` as the configured fallback. It exchanges the session token for an authorization code using PKCE. The [GraphQL client](../custom_components/resmed_myair/client/graphql.py) posts `operationName`, `query`, and `variables` with the OAuth bearer token, the regional API key and product label, and `rmdcountry` from the ID token's `myAirCountryId` claim. The configured region selects the endpoints independently of the country claim.

### Additional markets

The integration's [setup form](../custom_components/resmed_myair/config_flow.py) offers two regions: Americas and Asia-Pacific, and Europe with email MFA. ResMed's [5.5 release notes](https://document.resmed.com/documents/products/data-management/myair/release-note/108376_myair-by-resmed-5.5_release-notes_glo_eng.pdf) distinguish availability of the web and mobile clients.

The separate [myAir Asia app](https://play.google.com/store/apps/details?id=com.resmed.myair.apac) (`com.resmed.myair.apac`) serves Hong Kong, India, Indonesia, Japan, Malaysia, the Philippines, Singapore, South Korea, Taiwan, Thailand, and Vietnam. It uses the `NA` route's servers, as described in [myAir Asia](#myair-asia).

The global `com.resmed.myair` app's country list covers Argentina, Australia, Brazil, Canada, Chile, Colombia, Mexico, New Zealand, and the United States, and no Asian market. Both apps load that list from the same `https://assets.prd.hyperdrive.myair.resmed.com/v2/metadata.json`. The global app also names `com.resmed.myair.canada` and `com.resmed.myair.latam` packages, but Google Play returned HTTP 404 for both on December 20, 2026.

| Markets | Setup option | Evidence |
| --- | --- | --- |
| United States | Americas and Asia-Pacific (`NA`) | The live smoke test and authenticated comparisons in this reference used one US account. |
| Canada | Americas and Asia-Pacific (`NA`) | No user report found. In the global app, Canada stayed in that app. A placeholder registration reached `https://rest.prd.hyperdrive.myair.resmed.com/V2/Patient/PatientRegistration` (HTTP 200), and a placeholder sign-in sent `https://id.resmed.com/api/v1/authn` (HTTP 401). |
| Australia | Americas and Asia-Pacific (`NA`) | User reports only. [Issue #62](https://github.com/prestomation/resmed_myair_sensors/issues/62) (2024) reported an Australian account working through the US sign-in. [Issue #12](https://github.com/prestomation/resmed_myair_sensors/issues/12) (2022), an Australian sign-in failure, was closed as completed. |
| Hong Kong, India, Indonesia, Japan, Malaysia, Philippines, Singapore, South Korea, Taiwan, Thailand, Vietnam | Americas and Asia-Pacific (`NA`) | A Singapore account signed in through the myAir Asia app and the integration's smoke test. Placeholder sign-ins for India and Taiwan reached the same identity host. See [myAir Asia](#myair-asia). |
| Argentina, Brazil, Chile, Colombia, Mexico, New Zealand | Americas and Asia-Pacific (`NA`) | No user report found. They appear in the global app's country list with the US and Australia, and the global app's only non-European production identity environment is the `NA` route's. |
| Austria, Belgium, Cyprus, Czech Republic, Denmark, Estonia, Finland, France, Germany, Greece, Iceland, Ireland, Italy, Luxembourg, Malta, Netherlands, Norway, Poland, Portugal, South Africa, Spain, Sweden, Switzerland, United Kingdom | Europe (`EU`) | User reports from EU accounts, without the country stated. [Issue #170](https://github.com/prestomation/resmed_myair_sensors/issues/170) (2026) described an EU account receiving data. [Issue #25](https://github.com/prestomation/resmed_myair_sensors/issues/25), an EU sign-in failure, was closed as completed. ResMed's [5.5 release notes](https://document.resmed.com/documents/products/data-management/myair/release-note/108376_myair-by-resmed-5.5_release-notes_glo_eng.pdf) list these countries in its Europe group. |

### myAir Asia

The checks below ran on December 20, 2026. They used the Android package `com.resmed.myair.apac` 5.7.0.0.744-apac and one account registered through it for Singapore, with no machine assigned. Google Play offered the package only to a Google account created from a Singapore network location. Its signing certificate matches the global `com.resmed.myair` package.

| Item | Evidence |
| --- | --- |
| Package contents | The 58 GraphQL documents in the APAC package match those in the global package 5.7.0.0.744, ignoring whitespace. Both packages carry the same Okta environment table and asset hosts. The `PRODUCTION` environment is `https://id.resmed.com/` with the `NA` route's authorization server and client IDs. The APAC package uses a separate Firebase project, `myair-asia-prod`. |
| Requests made by the app | Firebase Performance logged each request URL and status code from the app during registration, sign-in, and browsing. The app fetched `https://assets.prd.hyperdrive.myair.resmed.com/v2/metadata.json` (HTTP 200) and registered through `https://rest.prd.hyperdrive.myair.resmed.com/V2/Patient/PatientRegistration` (HTTP 200). Sign-in used `https://id.resmed.com/api/v1/authn` (HTTP 200), then `/oauth2/aus4ccsxvnidQgLmA297/v1/authorize` (HTTP 302) and `/v1/token` (HTTP 200). No MFA factor verification request appeared between them. Six GraphQL requests went to `https://graphql.prd.hyperdrive.myair.resmed.com/graphql` and returned HTTP 200. The log records no operation names or response bodies. |
| Country selection | The app's country list loaded flags for Hong Kong, India, Indonesia, Japan, Malaysia, the Philippines, Singapore, South Korea, Taiwan, Thailand, and Vietnam. After India or Taiwan was selected, the app fetched only the same `metadata.json`. Registration with placeholder details for each country reached `V2/Patient/PatientRegistration` on the same REST host (HTTP 200), followed by the activation-email screen. Sign-in with placeholder credentials for each country sent `https://id.resmed.com/api/v1/authn` and received HTTP 401. |
| Integration smoke test | The smoke test ran with the APAC account on the integration's `NA` route. It authenticated without an MFA challenge and exchanged the session for tokens. The first GraphQL query returned `badRequest: equipmentNotAssigned`, which the client raises as `IncompleteAccountError`. That error reports the account's missing machine, not an authentication failure. |
| Other APAC identity hosts | `id-apac.resmed.com` is an Okta custom domain for a separate `resmed-ext-apac` organization, and `id-ps-apac.resmed.com` is an Okta preview domain for `resmed-stg-apac`. Both served [organization-level discovery](https://id-apac.resmed.com/.well-known/openid-configuration). Neither appears in the APAC package's configuration or in the app's logged requests. |

The Singapore account authenticated through the same identity host, authorization server, client ID, and GraphQL host as the US account. India and Taiwan used the same configuration, registration, and identity hosts. The other eight markets in the app's list were not selected. The app ships one production configuration, so they are expected to use the same hosts, and accounts from all eleven markets to work with the `NA` route. Sleep Record and device fields for an APAC account with a machine remain unverified, as does MFA after a correct password outside Singapore.

## Nightly sleep records and scores

The integration and the web client's `GetPatientSleepRecords` both select `getPatientWrapper.sleepRecords.items`. Every captured web response used the same item fields as the smoke test. The fields include the assigned date (`startDate`), usage (`totalUsage`), nightly AHI (`ahi`), mask on/off count (`maskPairCount`), mask leak (`leakPercentile`), total score (`sleepScore`), and the four component scores.

| Score component | API field | Maximum points |
| --- | --- | ---: |
| Therapy usage | `usageScore` | 70 |
| Mask seal | `leakScore` | 20 |
| Events per hour | `ahiScore` | 5 |
| Mask on/off | `maskScore` | 5 |

All four component fields were non-null in all 55 records from the live smoke test. The integration already fetched them when [issue #131](https://github.com/prestomation/resmed_myair_sensors/issues/131) was investigated. The point limits come from [ResMed's score breakdown](https://document.resmed.com/en-us/documents/articles/1018645-myAir.pdf).

The smoke test's `--raw` option includes the device and sleep-record fields returned for the client's fixed queries. The nightly `startDate` and device-level `lastSleepDataReportTime` describe the record date and report time, respectively. The Firefox sleep-record queries contain no individual respiratory events, event types, per-event timestamps, or oxygen readings.

An authenticated test added `apneaIndex` and `hypopneaIndex` to the existing `GetPatientSleepRecords` selection at `getPatientWrapper.sleepRecords.items`, using its inline date arguments. Both fields returned values with HTTP 200 and no GraphQL errors. The [sensor descriptions](../custom_components/resmed_myair/const.py) and [models](../custom_components/resmed_myair/models.py) record the integration's current field mappings. For example, it reads `totalUsage` as minutes and exposes `leakPercentile` as L/min. The [mask leak decision](adr/0003-preserve-mask-leak-statistics-when-correcting-units.md) explains why the existing key is retained.

## Additional GraphQL fields observed in Firefox

| Operation | Fields and response context |
| --- | --- |
| `GetFeatureMetadata` | `getFeatureMetadata.dataExperience.timelineEnabled`, `equipmentManagement.enabled`, and `deviceControl.enabled` were true in this capture. `equipmentManagement.scheduleConfig` included cushion type and material and minimum, maximum, and recommended recurrence days. These are feature settings and schedule configuration. |
| `GetPatientSleepRecords` | The web client used two query variants under this operation name. A variant also returned `getPatientWrapper.patient.timezoneId`, mask and device metadata, and an empty `notifications` array. The time zone is useful context if a later operation returns local timestamps. |
| `GetPatientDevice` | `getPatientWrapper.fgDevices[].imagePath` was populated. `patient.journeys` was populated, and `notifications` was empty. |
| `getPatientWrapper` | `getPatientWrapper.masks[]` included `localizedName`, `maskManufacturerName`, `maskType`, and `imagePath` in addition to the already-used `maskCode`. The response also included device imagery, patient settings, dashboard cards, coaching history, consent records, and sleep-library content. |
| `GetPatientAnalytics` | Returned analytics, demographic, and provider-sharing setting fields under `getPatientWrapper.patient`. |

The second capture repeated the same GraphQL operations and response fields. The inventory above reflects returned JSON paths. It establishes field presence for the captured account, without establishing GraphQL nullability or availability across regions or device models.

## Nightly Therapy Timeline

The Android APK contains the `GetDailyTherapyData` operation. A live request using the integration's existing authentication and configured GraphQL host returned HTTP 200 without GraphQL errors. Passing the same calendar date for both variables returned one day's data for the tested night.

Both dates are inclusive. On December 20, 2026, ranges of 7, 49, and 90 nights on one account each returned every night in a single response, in date order, with the same data for the latest night as a single-date request. The 49-night response was about 80 KB and the 90-night response about 141 KB.

A range returns one entry for every calendar date in it, including dates without therapy. On December 23, 2026, a 92-day range returned 92 entries and a 90-day range from early 2025 without any therapy returned 90. An entry without therapy has its `date`, with `ahi`, `totalUsageHours`, `totalSecondsInApnea`, `respiratoryEvents`, and `therapyStatusEvents` all null. A used night without events has empty lists instead. [Issue #262](https://github.com/prestomation/resmed_myair_sensors/issues/262) reports the same for unused nights within a 91-night range on another US account.

```graphql
query GetDailyTherapyData($startDate: AWSDate!, $endDate: AWSDate!) {
  getPatientWrapper {
    dailyTherapyData(startDate: $startDate, endDate: $endDate) {
      date
      ahi
      totalUsageHours
      totalSecondsInApnea
      respiratoryEvents {
        startDate
        endDate
        durationSeconds
        eventType
      }
      therapyStatusEvents {
        date
        eventType
      }
    }
  }
}
```

- `respiratoryEvents` returned per-event start and end timestamps, duration in seconds, and event type. Observed types are `centralApnea`, `hypopnea`, `obstructiveApnea`, and `rera` (respiratory effort-related arousal). Issue #262 also reports a generic `apnea` type alongside the specific types on some nights. It did not appear in 90 nights checked on the reference account.
- `therapyStatusEvents` returned timestamped `maskOn`, `maskOff`, `therapyStart`, `therapyStop`, and `powerOff` events.
- Both sets used ISO 8601 datetimes with a timezone designator. These are the event types and timestamps requested in [issue #211](https://github.com/prestomation/resmed_myair_sensors/issues/211). Oxygen readings are outside this operation's selection.

## Additional Android GraphQL operations

These operations also returned HTTP 200 without GraphQL errors using the integration's existing authentication.

| Operation | Fields verified in the live response |
| --- | --- |
| `GetTrends($startMonth: AWSDate!, $endMonth: AWSDate!)` | `getPatientWrapper.sleepRecords.items` included populated `apneaIndex` and `hypopneaIndex`. The query also selected `min`, `max`, and `median` for `leak`, `inspiratoryPressure`, `respiratoryRate`, `tidalVolume`, and `minuteVentilation`. Those five objects were null in the returned records. |
| `GetSleepSummary($date: AWSDate!)` | `getPatientWrapper.sleepSummary.totalUsageHours` was populated. `totalTimeAsleepMinutes`, `totalTimeInBedMinutes`, and `sleepSessions` depend on the account and night. See [sleep stages and time in bed](#sleep-stages-and-time-in-bed), and [sleep summary dates](#sleep-summary-dates) for the date offset. The query selects session start and end, time asleep, duration, and samples with start, end, and sleep stage. It also selects the patient's health-sharing settings. |
| `GetEquipment` | `resupplyInfo` returned `dueDate` and `totalDays`. The CPAP and mask component lists returned replacement information with `dueDate`, `totalDays`, and `remainingDays`. The query also selects mask cushion type and material, device and mask image URLs, and equipment schedule configuration. |

The integration requests a subset of `GetEquipment` for its equipment replacement sensors: the device serial number, mask code and name, and each component's `componentType`, `localizedName`, and `replacementInfo`. The live response had one device with three components and one mask with three components. The values of `componentType` and the format of `dueDate` were not recorded.

### Recording a replacement and changing the interval

The Android app 5.7.0.0.744 (from Google Play, inspected December 20, 2026) has one mutation per kind of equipment. Each records a replacement date, a new number of days between replacements, or both, for each component listed. The documents below drop the app's field aliases.

```graphql
mutation UpdateFgComponents($input: UpdateFlowGeneratorInput!) {
  updateFlowGenerator(input: $input) {
    serialNumber
    components { componentType replacementInfo { dueDate totalDays remainingDays } }
  }
}

mutation UpdateMaskComponents($input: UpdateMaskInput!) {
  updateMask(input: $input) {
    manufacturer
    maskManufacturerName
    maskCode
    components { componentType replacementInfo { dueDate totalDays remainingDays } }
  }
}
```

| Input type | Fields |
| --- | --- |
| `UpdateFlowGeneratorInput` | `serialNumber`, `componentUpdates: [UpdateFgComponentInput]` |
| `UpdateMaskInput` | `maskManufacturerName`, `maskCode`, `componentUpdates: [UpdateMaskComponentInput]` |
| `UpdateFgComponentInput` | `componentType: FgComponentType` (`humidifierTub`, `filter`, `tube`), optional `replacedDate`, optional `recurrenceDays` |
| `UpdateMaskComponentInput` | `componentType: MaskComponentType` (`cushion`, `frame`, `headgear`), optional `replacedDate`, optional `recurrenceDays` |

- `replacedDate` is a `YYYY-MM-DD` date: the app formats a `LocalDate` with `ISO_LOCAL_DATE`.
- `recurrenceDays` is an integer. The app sends a replacement and an interval change as separate calls, each with only the field it changes.
- The allowed interval for each component type comes from `getFeatureMetadata.equipmentManagement.scheduleConfig` (`minRecurrenceDays`, `maxRecurrenceDays`, `recommendedRecurrenceDays`) in `GetEquipment`. The app shows equipment management only when `equipmentManagement.enabled` is true.
- Both mutations were tested on one North American account on December 20, 2026, with the owner's approval. Each returns a list: `updateMask` the updated mask and `updateFlowGenerator` the updated device, with every component of it, not only the one changed.
  - Setting `replacedDate` to an earlier date moved `dueDate` to that date plus `totalDays`. The other components were unchanged.
  - Raising `recurrenceDays` by one moved `dueDate` a day later and set `totalDays` to the new value. Setting it back restored both.
  - `GetEquipment` returned the same values as the mutation response straight afterwards.
- On that account, `scheduleConfig` gave every component a maximum of 365 days and a minimum equal to its recommended interval. The minimum and recommended interval for a cushion depend on its `cushionType`.
- A mask update needs `maskManufacturerName`, which the integration's `GetEquipment` subset does not select yet.
- The myAir web client has none of these mutations. Its mutations are `updatePatient`, `clearNotifications`, `addFlowGeneratorV2`, `removeFgDevice`, `addMask`, `removeMask`, and `submitMaskAnswers`.

### Sleep summary dates

`GetSleepSummary(date: X)` returns the night that `GetPatientSleepRecords` labels `X - 1`. On December 23, 2026, `totalUsageHours` for each of ten consecutive dates matched `totalUsage / 60` from the Sleep Record one day earlier, and none matched the Sleep Record with the same date. Issue #262 reports the same offset. `GetDailyTherapyData` uses the Sleep Record date: its usage matched the same-date Sleep Record on all 52 nights compared.

### Sleep stages and time in bed

ResMed's [2.24 release notes](https://document.resmed.com/documents/products/data-management/myair/release-note/108341_myair-by-resmed_%202.24_release-notes_glo_eng.pdf) say users can share sleep stage data from Apple Health (iOS) or Health Connect (Android) with myAir. `GetSleepSummary` selects `patient.healthSharingEnabled` alongside the sleep fields.

| Account | `healthSharingEnabled` | Sleep fields |
| --- | --- | --- |
| Reference US account, 120 dates requested on December 23, 2026 | `true` | `sleepSessions` was null for every date. For 91 dates, `totalTimeInBedMinutes` was above zero and `totalTimeAsleepMinutes` was 0. Both were null for the other 29. |
| US account in issue #262 | Not reported | `sleepSessions` was populated, with `asleepLight`, `asleepDeep`, `asleepRem`, and `awake` samples. |

`healthSharingEnabled: true` therefore does not mean that sleep stages are available. The likely explanation is that these fields come from the phone's health data, not the CPAP machine, and stay empty when that data has no sleep stages. This has not been confirmed. A `totalTimeAsleepMinutes` of 0 alongside time in bed appears to mean that no sleep data was supplied, not that the user did not sleep.

### Query documents

The following documents reproduce the selections in the Android APK, with whitespace added for readability. Date variables use `YYYY-MM-DD`. The `GetTrends` arguments are named `startMonth` and `endMonth`; their exact range semantics were outside the test.

```graphql
query GetTrends($startMonth: AWSDate!, $endMonth: AWSDate!) {
  getPatientWrapper {
    sleepRecords(startMonth: $startMonth, endMonth: $endMonth) {
      items {
        startDate
        sleepRecordPatientId
        totalUsage
        sleepScore
        usageScore
        ahiScore
        maskScore
        leakScore
        ahi
        apneaIndex
        hypopneaIndex
        maskPairCount
        leak { min max median }
        inspiratoryPressure { min max median }
        respiratoryRate { min max median }
        tidalVolume { min max median }
        minuteVentilation { min max median }
        leakPercentile
      }
    }
  }
}

query GetSleepSummary($date: AWSDate!) {
  getPatientWrapper {
    patient {
      healthSharingEnabled
      healthSharingLastPromptedVersion
    }
    sleepSummary(date: $date) {
      totalTimeAsleepMinutes
      totalTimeInBedMinutes
      totalUsageHours
      sleepSessions {
        startTime
        endTime
        timeAsleepSeconds
        durationSeconds
        sleepSamples { startTime endTime stage }
      }
    }
  }
}

query GetEquipment {
  getPatientWrapper {
    resupplyInfo {
      dueDate
      totalDays
      hmeInfo { name phoneNumber email websiteUrl imageUrl }
    }
    fgDevices {
      serialNumber
      deviceSeries
      deviceFamily
      localizedName
      lastSleepDataReportTime
      imageUrl
      deviceSubtype
      fgComponents: components {
        componentType
        imageUrl
        localizedName
        fgComponentReplacementInfo: replacementInfo { dueDate totalDays remainingDays }
      }
    }
    masks {
      manufacturer
      maskManufacturerName
      maskCode
      localizedName
      imageUrl
      cushionType
      cushionMaterial
      maskComponents: components {
        componentType
        imageUrl
        localizedName
        maskComponentReplacementInfo: replacementInfo { dueDate totalDays remainingDays }
      }
    }
    notifications { id action title description positiveButtonTitle negativeButtonTitle url imageUrl }
  }
  getFeatureMetadata {
    dawn { enabled myTherapyNavigatorEnabled url }
    streaks { enabled }
    deviceControl { enabled version }
    equipmentManagement {
      enabled
      marketType
      estimatedDates { estimatedDate isLastOrderDateEstimated isLastReplacementDateEstimated }
      scheduleConfig {
        __typename
        ... on ResupplyScheduleConfigItem { recommendedRecurrenceDays minRecurrenceDays maxRecurrenceDays }
        ... on FgEquipmentReplacementScheduleConfigItem {
          fgComponentType: componentType
          recommendedRecurrenceDays
          minRecurrenceDays
          maxRecurrenceDays
        }
        ... on MaskEquipmentReplacementScheduleConfigItem {
          maskComponentType: componentType
          cushionType
          cushionMaterial
          recommendedRecurrenceDays
          minRecurrenceDays
          maxRecurrenceDays
        }
      }
    }
    sleepTest { enabled }
  }
}
```

## REST endpoints and static assets

| Method and URL | Observed response |
| --- | --- |
| `GET https://rest.prd.hyperdrive.myair.resmed.com/V1/Patient/SummaryReport` | JSON with `result.success` and base64-encoded PDF data in `entity.content`. No URL query parameters appeared in the capture. |
| `POST https://rest.prd.hyperdrive.myair.resmed.com/V1/Patient/RegisterApplication` | HTTP 200 with `result.success` and an empty `entity` object. |
| `POST https://rest.prd.hyperdrive.myair.resmed.com/V2/Patient/PatientMessagingApi` | The captured request included `timeZone`. Responses had `result.success` and an empty `entity` object. |
| `GET https://static.myair-prd.dht.live/v2/masks/mask_assets.json` | Catalog grouped by manufacturer, mask family, and model, with mask codes, names, types, and asset paths. |

The second capture added `SummaryReport`. The decoded PDF contains 30-, 90-, and 365-day summaries, including days used, days with at least four hours of use, average usage, AHI, and mask leak. The response supplies a downloadable report. Its JSON wrapper contains the file and status rather than individual metric fields.

The integration's OAuth access token can read `SummaryReport`, but the request also needs ResMed's REST API key in `x-api-key`. That key differs from the AppSync key in the integration's region configuration. The web client reads both from the public `https://static.myair-prd.dht.live/v2/metadata.json?platform=Web&locale=en&product=myAir` response, as `instanceInfo.restApiKey` and `instanceInfo.appSyncApiKey`. That URL needs its query parameters but no credentials. These `SummaryReport` results are from December 23, 2026:

| Credentials sent | Response |
| --- | --- |
| No token, or an invalid token | HTTP 401 `Unauthorized` |
| Access token without an API key | HTTP 403 `Forbidden` |
| Access token with the AppSync key | HTTP 403 `Forbidden` |
| Access token with the REST key, without the client's `rmd*` headers | HTTP 400 |
| Access token with the REST key and the `rmd*` headers the [GraphQL client](../custom_components/resmed_myair/client/graphql.py) sends | HTTP 200 with the PDF |

No web session cookie was sent in any of these requests. The test covered one US account.

The same public metadata describes the report's availability by country and region. These values were read on December 23, 2026, with the `product` parameter and `RMD*` headers set for each product (`myAir`, `myAir APAC`, and `myAir EU`):

- `countries[].allowDownloadSummaryReport` was true for every listed country. That includes the countries whose `supportedClientPlatforms` are only iOS and Android: Hong Kong, India, Luxembourg, Malaysia, the Philippines, Singapore, and South Korea. App-only countries appeared only when the request's platform was `Android`, not `Web`.
- Requests for the `Web`, `Android`, and `iOS` platforms returned the same `restUrl` and `restApiKey`.
- The metadata host determines the region. `https://static.myair-prd.dht.live` and `https://assets.prd.hyperdrive.myair.resmed.com` returned `https://rest.prd.hyperdrive.myair.resmed.com` for all three products. `https://assets.hyperdrive.resmed.eu` returned `https://rest.hyperdrive.resmed.eu` with a different REST key.
- `GET https://rest.hyperdrive.resmed.eu/V1/Patient/SummaryReport` without a token returned HTTP 401.

These settings suggest that the report is not limited to countries with web access. Downloading it with an account from an app-only country or from Europe remains untested.

The captures also included Okta sign-in and an AWS Lambda URL that returned `dev` and `prod` URLs. Neither response supplied therapy records.

## Discovery limits

- The Nightly Therapy Timeline was visible in the iOS app and did not appear in the web interface for the account tested, even though the web response reported `timelineEnabled: true`. Firefox recorded no timeline request. The iOS connection closed during the proxy's TLS handshake, before an HTTP request was captured. The query above came from the Android APK and was verified independently against the live API. ResMed lists the feature in the [5.5 release notes](https://document.resmed.com/documents/products/data-management/myair/release-note/108376_myair-by-resmed-5.5_release-notes_glo_eng.pdf) alongside myAir web 3.48.
- The Android operations were verified for one account and region. Issue #262 adds observations from a second US account. The detailed trend objects were null on both accounts, so when they are populated is unknown.
- The [schema notes](../scripts/graphql_schema.json) record that `__typename` works and standard GraphQL schema introspection fields return `FieldUndefined`. Selected directly on `getPatientWrapper`, `coachingHistory` (type `PaginatedCoachingHistory`) and `sleepLibrary` (type `SleepLibrary`) exist, while `journeys`, `dashboardCards`, `consentRecords`, `equipment`, `timeline`, `streaks`, and `dawn` return `FieldUndefined`. Additional client requests can reveal more fields and operations. When recording those, retain operation names, URL paths, and response shapes, with credentials, identifiers, and personal therapy values omitted.
