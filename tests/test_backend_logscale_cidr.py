"""CIDR values are quoted subnet strings; lists become one cidr() call with an array."""

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.crowdstrike import LogScaleBackend
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError


@pytest.fixture
def logscale_backend():
    return LogScaleBackend()


def convert(backend: LogScaleBackend, detection: str):
    return backend.convert(SigmaCollection.from_yaml(f"""
            title: Test
            status: test
            logsource:
                category: test_category
                product: test_product
            detection:
{detection}
            """))


@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
                sel:
                    fieldA|cidr: fe80::/10
                condition: sel
            """,
            '| cidr(fieldA, subnet="fe80::/10")',
            id="ipv6_quoted",
        ),
        pytest.param(
            """
                sel:
                    fieldA|cidr:
                        - 10.0.0.0/8
                        - fe80::/10
                condition: sel
            """,
            '| cidr(fieldA, subnet=["10.0.0.0/8", "fe80::/10"])',
            id="list",
        ),
        pytest.param(
            """
                sel:
                    fieldB: x
                filter:
                    fieldA|cidr:
                        - 10.0.0.0/8
                        - 192.168.0.0/16
                condition: sel and not filter
            """,
            'fieldB=/^x$/i| !cidr(fieldA, subnet=["10.0.0.0/8", "192.168.0.0/16"])',
            id="list_negated",
        ),
        pytest.param(
            """
                sel:
                    'field a|cidr':
                        - 10.0.0.0/8
                        - 192.168.0.0/16
                condition: sel
            """,
            '| cidr("field a", subnet=["10.0.0.0/8", "192.168.0.0/16"])',
            id="list_quoted_field",
        ),
    ],
)
def test_crowdstrikelogscale_cidr(
    logscale_backend: LogScaleBackend, detection: str, expected: str
):
    assert convert(logscale_backend, detection) == [expected]


@pytest.mark.parametrize(
    "detection",
    [
        pytest.param(
            """
                sel1:
                    fieldA|cidr:
                        - 10.0.0.0/8
                        - 192.168.0.0/16
                sel2:
                    fieldB: x
                condition: sel1 or sel2
            """,
            id="list_in_or",
        ),
        pytest.param(
            """
                sel1:
                    fieldA|cidr: 10.0.0.0/8
                sel2:
                    fieldB|cidr: 10.0.0.0/8
                condition: sel1 or sel2
            """,
            id="different_fields",
        ),
    ],
)
def test_crowdstrikelogscale_cidr_or_rejected(
    logscale_backend: LogScaleBackend, detection: str
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError):
        convert(logscale_backend, detection)


def test_crowdstrikelogscale_cidr_list_zone_id_rejected(
    logscale_backend: LogScaleBackend,
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="zone ID"):
        convert(
            logscale_backend,
            """
                sel:
                    fieldA|cidr:
                        - 10.0.0.0/8
                        - fe80::%eth0/64
                condition: sel
            """,
        )
