# Repository Coverage

[Full report](https://htmlpreview.github.io/?https://github.com/prestomation/resmed_myair_sensors/blob/python-coverage-comment-action-data/htmlcov/index.html)

| Name                                                     |    Stmts |     Miss |   Branch |   BrPart |   Cover |   Missing |
|--------------------------------------------------------- | -------: | -------: | -------: | -------: | ------: | --------: |
| custom\_components/resmed\_myair/\_\_init\_\_.py         |       61 |        0 |        4 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/\_\_init\_\_.py  |        0 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/auth.py          |      363 |        0 |      100 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/graphql.py       |       92 |        0 |       28 |        2 |     98% |142-\>151, 154-\>exit |
| custom\_components/resmed\_myair/client/myair\_client.py |       23 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/regions.py       |       30 |        0 |        4 |        0 |    100% |           |
| custom\_components/resmed\_myair/client/rest\_client.py  |      128 |        0 |       44 |        0 |    100% |           |
| custom\_components/resmed\_myair/config\_flow.py         |      259 |        0 |       68 |        0 |    100% |           |
| custom\_components/resmed\_myair/const.py                |       29 |        0 |        0 |        0 |    100% |           |
| custom\_components/resmed\_myair/coordinator.py          |      222 |        3 |       68 |        3 |     98% |338, 495, 500 |
| custom\_components/resmed\_myair/models.py               |      152 |        0 |       42 |        0 |    100% |           |
| custom\_components/resmed\_myair/recorder.py             |      175 |       10 |       72 |        7 |     93% |281, 331, 360, 371, 465, 468-471, 515 |
| custom\_components/resmed\_myair/redaction.py            |       17 |        0 |       10 |        0 |    100% |           |
| custom\_components/resmed\_myair/sensor.py               |      227 |        0 |       42 |        1 |     99% | 260-\>262 |
| custom\_components/resmed\_myair/services.py             |       32 |        0 |        8 |        0 |    100% |           |
| **TOTAL**                                                | **1810** |   **13** |  **490** |   **13** | **99%** |           |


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