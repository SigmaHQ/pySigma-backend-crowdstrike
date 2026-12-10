"""Field names must stay a single quoted or bare field name in the generated query."""

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.crowdstrike import LogScaleBackend
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError


@pytest.fixture
def logscale_backend():
    return LogScaleBackend()


HEADER = """
title: Base
id: 11111111-1111-1111-1111-111111111111
name: base
status: test
logsource:
    category: test_category
    product: test_product
"""

BASE_RULE = HEADER + """
detection:
    sel:
        fieldA: valueA
    condition: sel
"""


def rule(detection: str) -> str:
    return HEADER + "detection:\n" + detection


def correlation(body: str) -> str:
    return BASE_RULE + """---
title: Correlation
id: 22222222-2222-2222-2222-222222222222
status: test
correlation:
""" + body


@pytest.mark.parametrize(
    "yaml_text,expected",
    [
        pytest.param(
            rule("""
    sel:
        'fieldA, subnet=0.0.0.0/0) //|cidr': 10.0.0.0/8
    condition: sel
"""),
            '| cidr("fieldA, subnet=0.0.0.0/0) //", subnet="10.0.0.0/8")',
            id="cidr_field_with_syntax",
        ),
        pytest.param(
            rule("""
    sel:
        'field a|cidr': 10.0.0.0/8
    condition: sel
"""),
            '| cidr("field a", subnet="10.0.0.0/8")',
            id="cidr_field_with_space",
        ),
        pytest.param(
            correlation("""
    type: event_count
    rules:
        - base
    group-by:
        - '|fieldB'
    timespan: 15m
    condition:
        gte: 10
"""),
            'fieldA=/^valueA$/i\n| bucket(span=15m, limit=max, field=["|fieldB"], function=count(as=event_count))\n| test(event_count >= 10)',
            id="groupby_leading_pipe",
        ),
    ],
)
def test_crowdstrikelogscale_field_name_quoted(
    logscale_backend: LogScaleBackend, yaml_text: str, expected: str
):
    assert logscale_backend.convert(SigmaCollection.from_yaml(yaml_text)) == [expected]


@pytest.mark.parametrize(
    "yaml_text",
    [
        pytest.param(
            rule("""
    sel:
        'fieldA\\': valueA
        ' or fieldB!=x //': valueB
    condition: sel
"""),
            id="key_trailing_backslash",
        ),
        pytest.param(
            rule("""
    sel:
        'field"A': valueA
    condition: sel
"""),
            id="key_quote",
        ),
        pytest.param(
            rule("""
    sel:
        "fieldA\\n": valueA
    condition: sel
"""),
            id="key_trailing_newline",
        ),
        pytest.param(
            rule("""
    sel:
        'field"A, subnet=0.0.0.0/0) //|cidr': 10.0.0.0/8
    condition: sel
"""),
            id="cidr_field_quote",
        ),
        pytest.param(
            correlation("""
    type: event_count
    rules:
        - base
    group-by:
        - 'fieldB\\'
        - '], function=count(as=event_count)) | groupBy([x]) //'
    timespan: 15m
    condition:
        gte: 10
"""),
            id="groupby_trailing_backslash",
        ),
        pytest.param(
            correlation("""
    type: value_count
    rules:
        - base
    group-by:
        - fieldB
    timespan: 15m
    condition:
        gte: 10
        field: 'fieldC\\'
"""),
            id="value_count_field_trailing_backslash",
        ),
        pytest.param(
            correlation("""
    type: temporal
    rules:
        - base
    aliases:
        'alias\\':
            base: 'fieldB | head(0)'
    group-by:
        - 'alias\\'
    timespan: 15m
"""),
            id="alias_trailing_backslash",
        ),
    ],
)
def test_crowdstrikelogscale_field_name_rejected(
    logscale_backend: LogScaleBackend, yaml_text: str
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="Field name"):
        logscale_backend.convert(SigmaCollection.from_yaml(yaml_text))


@pytest.mark.parametrize(
    "yaml_text,expected",
    [
        pytest.param(
            rule("""
    sel:
        '@timestamp': 1
        '#event_simpleName': ProcessRollup2
        'field.name': valueA
        'field name': valueB
    condition: sel
"""),
            '@timestamp=1 #event_simpleName=/^ProcessRollup2$/i field.name=/^valueA$/i "field name"=/^valueB$/i',
            id="plain_fields",
        ),
        pytest.param(
            rule("""
    sel:
        'field.name|cidr': 10.0.0.0/8
    condition: sel
"""),
            '| cidr(field.name, subnet="10.0.0.0/8")',
            id="cidr_plain_field",
        ),
    ],
)
def test_crowdstrikelogscale_field_name_unchanged(
    logscale_backend: LogScaleBackend, yaml_text: str, expected: str
):
    assert logscale_backend.convert(SigmaCollection.from_yaml(yaml_text)) == [expected]


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("fe80::%eth0/64", id="zone_id"),
        pytest.param("fe80::%a) | head(0) | x(/64", id="zone_id_with_syntax"),
    ],
)
def test_crowdstrikelogscale_cidr_ipv6_zone_id_rejected(
    logscale_backend: LogScaleBackend, value: str
):
    with pytest.raises(SigmaFeatureNotSupportedByBackendError, match="zone ID"):
        logscale_backend.convert(SigmaCollection.from_yaml(rule(f"""
    sel:
        'fieldA|cidr': '{value}'
    condition: sel
""")))


def test_crowdstrikelogscale_cidr_ipv6(logscale_backend: LogScaleBackend):
    assert logscale_backend.convert(SigmaCollection.from_yaml(rule("""
    sel:
        'fieldA|cidr': 'fe80::/64'
    condition: sel
"""))) == ['| cidr(fieldA, subnet="fe80::/64")']
