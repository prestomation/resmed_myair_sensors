# Repository Coverage

[Full report](https://htmlpreview.github.io/?https://github.com/prestomation/resmed_myair_sensors/blob/python-coverage-comment-action-data/htmlcov/index.html)

| Name                                                     |    Stmts |     Miss |   Branch |   BrPart |   Cover |   Missing |
|--------------------------------------------------------- | -------: | -------: | -------: | -------: | ------: | --------: |
| custom\_components/resmed\_myair/\_\_init\_\_.py         |       83 |        0 |       16 |        1 |     99% | 146-\>153 |
| custom\_components/resmed\_myair/button.py               |       31 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/\_\_init\_\_.py  |        0 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/auth.py          |      365 |       24 |      102 |        4 |     94% |192, 220, 229, 239, 248, 266, 298-300, 309, 318, 327, 336, 345, 354, 363, 372, 381, 390, 399, 418, 451, 514, 860 |
| custom\_components/resmed\_myair/client/graphql.py       |       92 |        1 |       28 |        1 |     98% |88, 154-\>exit |
| custom\_components/resmed\_myair/client/myair\_client.py |       30 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/regions.py       |       30 |        0 |        4 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/rest\_client.py  |      152 |        0 |       48 |        1 |     99% | 186-\>188 |
| custom\_components/resmed\_myair/config\_flow.py         |      268 |       10 |       66 |        5 |     96% |185, 193-\>exit, 531-532, 558-560, 644-645, 740-741 |
| custom\_components/resmed\_myair/const.py                |       32 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/coordinator.py          |      351 |        2 |      106 |        3 |     99% |321-\>323, 667, 834 |
| custom\_components/resmed\_myair/equipment.py            |       36 |        0 |       10 |        0 |    100% |           |
| custom\_components/resmed\_myair/models.py               |      208 |        0 |       64 |        0 |    100% |           |
| custom\_components/resmed\_myair/recorder.py             |      171 |        8 |       60 |        5 |     94% |207, 457, 588, 591-594, 613 |
| custom\_components/resmed\_myair/redaction.py            |       17 |        0 |       10 |        0 |    100% |           |
| custom\_components/resmed\_myair/sensor.py               |      185 |        1 |       30 |        2 |     99% |63, 254-\>256 |
| custom\_components/resmed\_myair/services.py             |       65 |        0 |       16 |        0 |    100% |           |
| **TOTAL**                                                | **2116** |   **46** |  **560** |   **22** | **97%** |           |


## Setup coverage badge

Below are examples of the badges you can use in your main branch `README` file.

### Direct image

[![Coverage badge](https://raw.githubusercontent.com/prestomation/resmed_myair_sensors/python-coverage-comment-action-data/badge.svg)](https://htmlpreview.github.io/?https://github.com/prestomation/resmed_myair_sensors/blob/python-coverage-comment-action-data/htmlcov/index.html)

This is the one to use if your repository is private or if you don't want to customize anything.

### [Shields.io](https://shields.io) Json Endpoint

[![Coverage badge](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/prestomation/resmed_myair_sensors/python-coverage-comment-action-data/endpoint.json)](https://htmlpreview.github.io/?https://github.com/prestomation/resmed_myair_sensors/blob/python-coverage-comment-action-data/htmlcov/index.html)

Using this one will allow you to [customize](https://shields.io/endpoint) the look of your badge.
It won't work with private repositories. It won't be refreshed more than once per five minutes.

### [Shields.io](https://shields.io) Dynamic Badge

[![Coverage badge](https://img.shields.io/badge/dynamic/json?color=brightgreen&label=coverage&query=%24.message&url=https%3A%2F%2Fraw.githubusercontent.com%2Fprestomation%2Fresmed_myair_sensors%2Fpython-coverage-comment-action-data%2Fendpoint.json)](https://htmlpreview.github.io/?https://github.com/prestomation/resmed_myair_sensors/blob/python-coverage-comment-action-data/htmlcov/index.html)

This one will always be the same color. It won't work for private repos. I'm not even sure why we included it.

## What is that?

This branch is part of the
[python-coverage-comment-action](https://github.com/marketplace/actions/python-coverage-comment)
GitHub Action. All the files in this branch are automatically generated and may be
overwritten at any moment.