"""Sigma regular expression flags map onto LogScale regex literal flags."""

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.crowdstrike import LogScaleBackend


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
    "modifiers,expected",
    [
        pytest.param("re|s", "fieldA=/a.b/d", id="dotall"),
        pytest.param("re|i", "fieldA=/a.b/i", id="ignorecase"),
        pytest.param("re|m", "fieldA=/a.b/m", id="multiline"),
        pytest.param("re|i|m|s", "fieldA=/a.b/imd", id="all_flags"),
    ],
)
def test_crowdstrikelogscale_regex_flags(
    logscale_backend: LogScaleBackend, modifiers: str, expected: str
):
    assert (
        convert(
            logscale_backend,
            f"""
                sel:
                    fieldA|{modifiers}: 'a.b'
                condition: sel
            """,
        )
        == [expected]
    )
