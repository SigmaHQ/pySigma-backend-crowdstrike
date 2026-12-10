"""Values placed inside LogScale /.../ regex literals must not end the literal early."""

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
    "detection,expected",
    [
        pytest.param(
            """
                sel:
                    fieldA|re: 'a/b'
                condition: sel
            """,
            "fieldA=/a\\/b/",
            id="re_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re: 'x/ | head(0) | z=/y'
                condition: sel
            """,
            "fieldA=/x\\/ | head(0) | z=\\/y/",
            id="re_slash_pipe",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re|i: 'a/b'
                condition: sel
            """,
            "fieldA=/a\\/b/i",
            id="re_slash_flag",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re: 'a\\\\/b'
                condition: sel
            """,
            "fieldA=/a\\\\\\/b/",
            id="re_escaped_backslash_then_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re: '[/]x'
                condition: sel
            """,
            "fieldA=/[\\/]x/",
            id="re_slash_in_class",
        ),
        pytest.param(
            """
                sel:
                    '|re': 'x/ | head(0) | /z'
                condition: sel
            """,
            "/x\\/ | head(0) | \\/z/",
            id="keyword_re_slash",
        ),
        pytest.param(
            """
                keywords:
                    - 'x/ | head(0) | /z'
                condition: keywords
            """,
            "/x\\/ \\| head\\(0\\) \\| \\/z/i",
            id="keyword_str_slash",
        ),
        pytest.param(
            """
                keywords:
                    - mimikatz
                condition: keywords
            """,
            "/mimikatz/i",
            id="keyword_str_plain",
        ),
        pytest.param(
            """
                keywords:
                    - 'mimi*katz?'
                condition: keywords
            """,
            "/mimi.*katz./i",
            id="keyword_str_wildcards",
        ),
        pytest.param(
            """
                keywords:
                    - 'C:\\Windows\\'
                condition: keywords
            """,
            "/C:\\\\Windows\\\\/i",
            id="keyword_str_trailing_backslash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|cased|contains: 'x/ | head(0) | z=/y'
                condition: sel
            """,
            "fieldA=/x\\/ \\| head\\(0\\) \\| z=\\/y/",
            id="cased_contains_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|cased|startswith: 'x/ | head(0) | z=/y'
                condition: sel
            """,
            "fieldA=/^x\\/ \\| head\\(0\\) \\| z=\\/y/",
            id="cased_startswith_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|cased|endswith: 'x/ | head(0) | z=/y'
                condition: sel
            """,
            "fieldA=/x\\/ \\| head\\(0\\) \\| z=\\/y$/",
            id="cased_endswith_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|cased|contains: 'a.b(c)'
                condition: sel
            """,
            "fieldA=/a\\.b\\(c\\)/",
            id="cased_contains_metacharacters",
        ),
    ],
)
def test_crowdstrikelogscale_regex_literal_escaping(
    logscale_backend: LogScaleBackend, detection: str, expected: str
):
    assert convert(logscale_backend, detection) == [expected]


@pytest.mark.parametrize(
    "detection,expected",
    [
        pytest.param(
            """
                sel:
                    fieldA|re: 'a\\/b'
                condition: sel
            """,
            "fieldA=/a\\/b/",
            id="re_already_escaped_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|re: 'a"b'
                condition: sel
            """,
            'fieldA=/a\\"b/',
            id="re_quote",
        ),
        pytest.param(
            """
                sel:
                    fieldA: 'a/b'
                condition: sel
            """,
            "fieldA=/^a\\/b$/i",
            id="str_slash",
        ),
        pytest.param(
            """
                sel:
                    fieldA|cased: 'abc'
                condition: sel
            """,
            "fieldA=/^abc$/",
            id="cased_exact",
        ),
    ],
)
def test_crowdstrikelogscale_regex_literal_unchanged(
    logscale_backend: LogScaleBackend, detection: str, expected: str
):
    assert convert(logscale_backend, detection) == [expected]


def test_crowdstrikelogscale_keywords_escaped(logscale_backend: LogScaleBackend):
    assert (
        convert(
            logscale_backend,
            """
                keywords:
                    - /etc/passwd
                    - value A*$^.|?()[]+{}
                    - valueB\\*
                condition: keywords
        """,
        )
        == [
            "/\\/etc\\/passwd/i or "
            "/value A.*\\$\\^\\.\\|.\\(\\)\\[\\]\\+\\{\\}/i or "
            "/valueB\\*/i"
        ]
    )
