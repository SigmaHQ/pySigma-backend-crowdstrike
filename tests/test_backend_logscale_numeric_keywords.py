"""Numeric keywords are matched as regex literals and must be escaped."""

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.crowdstrike import LogScaleBackend


@pytest.fixture
def logscale_backend():
    return LogScaleBackend()


@pytest.mark.parametrize(
    "value,expected",
    [
        pytest.param("1.5", "/1\\.5/i", id="float"),
        pytest.param("123", "/123/i", id="int"),
        pytest.param("-4", "/-4/i", id="negative"),
    ],
)
def test_crowdstrikelogscale_numeric_keyword(
    logscale_backend: LogScaleBackend, value: str, expected: str
):
    assert logscale_backend.convert(SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
                keywords:
                    - {value}
                condition: keywords
            """)) == [expected]
