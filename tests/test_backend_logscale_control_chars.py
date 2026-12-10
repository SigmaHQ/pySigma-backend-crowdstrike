"""Control characters are written as escape sequences inside /.../ regex literals."""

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
    "item,expected",
    [
        pytest.param(
            'fieldA: "a\\nb\\rc\\td"', "fieldA=/^a\\nb\\rc\\td$/i", id="exact"
        ),
        pytest.param('fieldA|contains: "a\\nb"', "fieldA=/a\\nb/i", id="contains"),
        pytest.param(
            'fieldA|startswith: "a\\x01"', "fieldA=/^a\\x01/i", id="other_control_char"
        ),
        pytest.param(
            'fieldA|endswith: "a\\x7f"', "fieldA=/a\\x7f$/i", id="delete_char"
        ),
        pytest.param('fieldA|re: "a\\nb"', "fieldA=/a\\nb/", id="re_raw_newline"),
        pytest.param(
            'fieldA|re: "a\\\\\\nb"', "fieldA=/a\\nb/", id="re_escaped_raw_newline"
        ),
        pytest.param(
            'fieldA|re: "a\\\\nb"', "fieldA=/a\\nb/", id="re_escape_unchanged"
        ),
        pytest.param(
            'fieldA|cased|contains: "a\\tb"', "fieldA=/a\\tb/", id="cased_contains"
        ),
    ],
)
def test_crowdstrikelogscale_control_chars(
    logscale_backend: LogScaleBackend, item: str, expected: str
):
    assert (
        convert(
            logscale_backend,
            f"""
                sel:
                    {item}
                condition: sel
            """,
        )
        == [expected]
    )


def test_crowdstrikelogscale_control_chars_keyword(logscale_backend: LogScaleBackend):
    assert (
        convert(
            logscale_backend,
            """
                keywords:
                    - "a\\nb"
                condition: keywords
            """,
        )
        == ["/a\\nb/i"]
    )
