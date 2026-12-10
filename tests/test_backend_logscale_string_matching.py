"""String values: case-sensitive wildcards and values that match anything."""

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
    "field,value,expected",
    [
        pytest.param("fieldA|cased", "abc", "fieldA=/^abc$/", id="exact"),
        pytest.param("fieldA|cased", "a*b?c", "fieldA=/^a.*b.c$/", id="wildcards"),
        pytest.param("fieldA|cased", "a.b*", "fieldA=/^a\\.b/", id="startswith"),
        pytest.param("fieldA|cased", "*a?b", "fieldA=/a.b$/", id="endswith"),
        pytest.param("fieldA|cased|contains", "a*b", "fieldA=/a.*b/", id="contains"),
        pytest.param(
            "fieldA|cased|startswith", "a?b", "fieldA=/^a.b/", id="startswith_single"
        ),
        pytest.param(
            "fieldA|cased", "a\\*b", "fieldA=/^a\\*b$/", id="escaped_wildcard"
        ),
    ],
)
def test_crowdstrikelogscale_cased_wildcards(
    logscale_backend: LogScaleBackend, field: str, value: str, expected: str
):
    assert (
        convert(
            logscale_backend,
            f"""
                sel:
                    '{field}': '{value}'
                condition: sel
            """,
        )
        == [expected]
    )


@pytest.mark.parametrize(
    "field,value,expected",
    [
        pytest.param("fieldA", "*", "fieldA=*", id="wildcard"),
        pytest.param("fieldA", "**", "fieldA=*", id="double_wildcard"),
        pytest.param("fieldA|contains", "", "fieldA=*", id="contains_empty"),
        pytest.param("fieldA|startswith", "", "fieldA=*", id="startswith_empty"),
        pytest.param("fieldA|endswith", "", "fieldA=*", id="endswith_empty"),
        pytest.param("fieldA|cased", "*", "fieldA=*", id="cased_wildcard"),
        pytest.param(
            "fieldA|cased|contains", "", "fieldA=*", id="cased_contains_empty"
        ),
        pytest.param("fieldA|re", "", "fieldA=*", id="re_empty"),
        pytest.param("field a", "*", '"field a"=*', id="quoted_field"),
        pytest.param("fieldA", "", "fieldA=/^$/i", id="empty_value_unchanged"),
    ],
)
def test_crowdstrikelogscale_any_value(
    logscale_backend: LogScaleBackend, field: str, value: str, expected: str
):
    assert (
        convert(
            logscale_backend,
            f"""
                sel:
                    '{field}': '{value}'
                condition: sel
            """,
        )
        == [expected]
    )


def test_crowdstrikelogscale_any_value_keyword(logscale_backend: LogScaleBackend):
    """An empty keyword must not start a // comment that swallows the rest of the query."""
    assert (
        convert(
            logscale_backend,
            """
                keywords:
                    - ''
                sel:
                    fieldB: x
                condition: keywords and sel
            """,
        )
        == ["* fieldB=/^x$/i"]
    )


def test_crowdstrikelogscale_any_value_negated(logscale_backend: LogScaleBackend):
    assert (
        convert(
            logscale_backend,
            """
                sel:
                    fieldB: x
                filter:
                    fieldA|contains: ''
                condition: sel and not filter
            """,
        )
        == ["fieldB=/^x$/i not fieldA=*"]
    )
