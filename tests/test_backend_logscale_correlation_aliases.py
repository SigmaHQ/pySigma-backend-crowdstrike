"""Correlation aliases read their source fields by value, also for quoted field names."""

import pytest
from sigma.collection import SigmaCollection
from sigma.backends.crowdstrike import LogScaleBackend


@pytest.fixture
def logscale_backend():
    return LogScaleBackend()


RULES = """
title: Base rule 1
name: base_rule_1
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value1
    condition: selection
---
title: Base rule 2
name: base_rule_2
status: test
logsource:
    category: test
detection:
    selection:
        fieldA: value2
    condition: selection
---
title: Temporal correlation with aliases
status: test
correlation:
    type: temporal
    rules:
        - base_rule_1
        - base_rule_2
    aliases:
        user:
            base_rule_1: '{field1}'
            base_rule_2: '{field2}'
    group-by:
        - user
    timespan: 15m
"""


@pytest.mark.parametrize(
    "field1,field2,expected1,expected2",
    [
        pytest.param(
            "user name",
            "user-name",
            'getField("user name")',
            'getField("user-name")',
            id="special_chars",
        ),
        pytest.param(
            "@user.name",
            "#user",
            "@user.name",
            "#user",
            id="plain_fields_unchanged",
        ),
    ],
)
def test_crowdstrikelogscale_correlation_alias_source_fields(
    logscale_backend: LogScaleBackend,
    field1: str,
    field2: str,
    expected1: str,
    expected2: str,
):
    assert logscale_backend.convert(
        SigmaCollection.from_yaml(RULES.format(field1=field1, field2=field2))
    ) == [
        "case {\n"
        f'fieldA=/^value1$/i | event_type := "base_rule_1" | user := {expected1};\n'
        f'fieldA=/^value2$/i | event_type := "base_rule_2" | user := {expected2}\n'
        "}\n"
        "| bucket(span=15m, limit=max, field=[user], function=count(field=event_type, distinct=true, as=event_type_count))\n"
        "| test(event_type_count >= 2)"
    ]
