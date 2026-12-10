"""Field names that are LogScale keywords are quoted, so they are not parsed as operators."""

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


@pytest.mark.parametrize("field", ["and", "or", "not", "like", "OR", "Not"])
def test_crowdstrikelogscale_reserved_field_name_quoted(
    logscale_backend: LogScaleBackend, field: str
):
    assert (
        convert(
            logscale_backend,
            f"""
                sel:
                    '{field}': a
                condition: sel
            """,
        )
        == [f'"{field}"=/^a$/i']
    )


def test_crowdstrikelogscale_reserved_field_name_cidr(
    logscale_backend: LogScaleBackend,
):
    assert convert(
        logscale_backend,
        """
                sel:
                    'not|cidr': 10.0.0.0/8
                condition: sel
            """,
    )[0].startswith('| cidr("not", ')


@pytest.mark.parametrize("field", ["android", "order", "nothing", "likely", "or.x"])
def test_crowdstrikelogscale_keyword_prefix_field_name_unquoted(
    logscale_backend: LogScaleBackend, field: str
):
    assert (
        convert(
            logscale_backend,
            f"""
                sel:
                    '{field}': a
                condition: sel
            """,
        )
        == [f"{field}=/^a$/i"]
    )
