from sigma.conversion.state import ConversionState
from sigma.conversion.base import TextQueryBackend
from sigma.conditions import (
    ConditionItem,
    ConditionAND,
    ConditionOR,
    ConditionNOT,
    ConditionFieldEqualsValueExpression,
    ConditionValueExpression,
)
from sigma.conversion.deferred import (
    DeferredQueryExpression,
    DeferredTextQueryExpression,
)
from sigma.types import (
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SpecialChars,
    SigmaString,
)
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.correlations import (
    CorrelationConditionAND,
    CorrelationConditionOR,
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaCorrelationTypeLiteral,
    SigmaCorrelationCondition,
    SigmaCorrelationFieldAliases,
    SigmaRuleReference,
)
import sigma
import re
from ipaddress import IPv6Network
from typing import ClassVar, Dict, Tuple, Pattern, Optional, Union


class LogScaleDeferredEqualsOperator(DeferredTextQueryExpression):
    template = "{field}{op}/{value}/i"
    operators = {
        True: "!=",
        False: "=",
    }


class LogScaleDeferredTestOperator(DeferredQueryExpression):
    template = "test({field1}=={field2})"


class LogScaleDeferredInOperator(DeferredTextQueryExpression):
    template = "{op}in({field}, ignoreCase=true, values=[{value}])"
    operators = {
        True: "!",
        False: "",
    }


class LogScaleDeferredCIDRExpression(DeferredTextQueryExpression):
    template = "{op}cidr({field}, subnet={value})"
    operators = {
        True: "!",
        False: "",
    }


class LogScaleDeferredRegularExpression(DeferredTextQueryExpression):
    template = "{op}regex(field={field},{value})"
    operators = {True: "!", False: ""}


class LogScaleBackend(TextQueryBackend):
    """CrowdStrike LogScale backend."""

    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # The backend generates grouping if required
    name: ClassVar[str] = "CrowdStrike LogScale backend"
    formats: Dict[str, str] = {
        "default": "CrowdStrike LogScale queries",
    }
    requires_pipeline: bool = True

    # Operator precedence: tuple of Condition{AND,OR,NOT} in order of precedence.
    # In LogScale filter expressions OR binds tighter than AND (explicit or implicit),
    # unlike most other languages: "a b or c d" means "a AND (b OR c) AND d".
    # https://library.humio.com/crowdstrike-query-language/syntax-operators.html
    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (
        ConditionNOT,
        ConditionOR,
        ConditionAND,
    )
    group_expression: ClassVar[str] = "({expr})"

    # Generated query tokens
    token_separator: str = " "
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = " "
    not_token: ClassVar[str] = "not"
    eq_token: ClassVar[str] = "="

    # String output
    ## Fields
    ### Quoting
    field_quote: ClassVar[str] = '"'
    # Some logscale fields start with # or @. Field names that are LogScale
    # keywords (and, or, not, like; case-insensitive) are quoted as well, since
    # unquoted they are parsed as operators.
    field_quote_pattern: ClassVar[Pattern] = re.compile(r"^[@#]?[\w.]+\Z")
    field_quote_pattern_negation: ClassVar[bool] = True
    field_quote_keywords: ClassVar[frozenset[str]] = frozenset({"and", "or", "not", "like"})
    field_quote_keywords_ignore_case: ClassVar[bool] = True

    ### Escaping
    # fields in LogScale are defined directly by CrowdStrike so this is probably unnecessary but let's do it anyway
    field_escape: ClassVar[str] = "\\"
    field_escape_quote: ClassVar[bool] = True
    # Field names containing these characters are rejected: they cannot be
    # represented reliably inside a quoted LogScale field name.
    field_unsupported_chars_pattern: ClassVar[Pattern] = re.compile(
        r'["\\\x00-\x1f\x7f]'
    )

    ## Values
    ## This is unused by the backend because {field}={value} is case sensitive in logscale. All values are treated as regular expressions
    ## https://library.humio.com/data-analysis/writing-queries-operations.html#writing-queries-operations-strings-case-insensitive
    str_quote: ClassVar[str] = (
        '"'  # string quoting character (added as escaping character)
    )
    str_quote_pattern_negation = False
    escape_char: ClassVar[str] = (
        "\\"  # Escaping character for special characrers inside string
    )
    wildcard_multi: ClassVar[str] = ".*"  # Character used as multi-character wildcard
    wildcard_single: ClassVar[str] = "."  # Character used as single-character wildcard
    add_escaped: ClassVar[str] = (
        "\\"  # Characters quoted in addition to wildcards and string quote
    )
    filter_chars: ClassVar[str] = ""  # Characters filtered
    bool_values: ClassVar[Dict[bool, str]] = (
        {  # Values to which boolean values are mapped.
            True: "true",
            False: "false",
        }
    )

    ## Special Regex Values for LogScale
    str_quote_re: ClassVar[str] = ""
    escape_char_re: ClassVar[str] = "\\"
    wildcard_multi_re: ClassVar[str] = ".*"
    wildcard_single_re: ClassVar[str] = "."
    add_escaped_re: ClassVar[str] = "*$^.|?()[]+/{}"
    filter_chars_re: ClassVar[str] = ""
    bool_values_re: ClassVar[Dict[bool, str]] = {
        True: "true",
        False: "false",
    }

    # Regular expressions
    # Regular expression query as format string with placeholders {field}, {regex}, {flag_x} where x
    # is one of the flags shortcuts supported by Sigma (currently i, m and s) and refers to the
    # token stored in the class variable re_flags.
    re_expression: ClassVar[str] = "{field}=/{regex}/{flag_i}{flag_m}{flag_s}"
    re_exact_match: ClassVar[str] = "{field}=/^{regex}$/{flag_i}{flag_m}{flag_s}"
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[Tuple[str]] = '"'
    re_escape_escape_char: bool = False
    re_flag_prefix: bool = False
    re_flags: Dict[SigmaRegularExpressionFlag, str] = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        # LogScale spells DOTALL "d"; "s" is not a LogScale regex flag.
        # https://library.humio.com/crowdstrike-query-language/functions-regex.html
        SigmaRegularExpressionFlag.DOTALL: "d",
    }

    # Case-sensitive matches use regex literals without the case insensitivity flag,
    # converted like the case-insensitive matches (see
    # convert_condition_field_eq_val_str_case_sensitive). {regex} is the value
    # converted to a regular expression, so wildcards in any position work and the
    # value is escaped for the /.../ literal. A quoted string would need LogScale
    # glob escaping and has no single-character wildcard.
    case_sensitive_match_expression: ClassVar[str] = "{field}=/^{regex}$/"
    case_sensitive_startswith_expression: ClassVar[str] = "{field}=/^{regex}/"
    case_sensitive_endswith_expression: ClassVar[str] = "{field}=/{regex}$/"
    case_sensitive_contains_expression: ClassVar[str] = "{field}=/{regex}/"

    # also handled as regex. Look at the convert_condition_field_eq_val_str method
    startswith_expression: ClassVar[str] = "{field}=/^{regex}/{flag_i}{flag_m}{flag_s}"
    endswith_expression: ClassVar[str] = "{field}=/{regex}$/{flag_i}{flag_m}{flag_s}"
    contains_expression: ClassVar[str] = "{field}=/{regex}/{flag_i}{flag_m}{flag_s}"

    # https://library.humio.com/crowdstrike-query-language/functions-cidr.html
    # Convert method is overloaded below. subnet= takes a quoted string or an
    # array of quoted strings; a list of CIDR values on one field is converted
    # into a single cidr() call with an array (see convert_condition_or).
    cidr_expression: ClassVar[Optional[str]] = '"{value}"'
    cidr_list_expression: ClassVar[str] = "[{list}]"

    # A value that matches anything (only "*" wildcards, contains/startswith/endswith
    # with an empty string, or an empty regex) would produce an empty regex literal
    # "//", which LogScale reads as the start of a comment. Such values are matched
    # with the field presence filter instead, and unbound with "*" (all events).
    # https://library.humio.com/kb/kb-empty-fields.html
    field_any_value_expression: ClassVar[str] = "{field}=*"
    unbound_any_value_expression: ClassVar[str] = "*"

    # Numeric comparison operators
    compare_op_expression: ClassVar[str] = (
        "{field}{operator}{value}"  # Compare operation query as format string with placeholders {field}, {operator} and {value}
    )
    # https://library.humio.com/data-analysis/syntax-operators.html
    compare_operators: ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    # Null/None expressions
    # https://library.humio.com/kb/kb-empty-fields.html
    field_null_expression: ClassVar[str] = (
        "{field}!=*"  # Expression for field has null value as format string with {field} placeholder for field name
    )

    # Field existence condition expressions.
    # I dont think humio can do the below
    # field_exists_expression : ClassVar[str] = "exists({field})"             # Expression for field existence as format string with {field} placeholder for field name
    # field_not_exists_expression : ClassVar[str] = "notexists({field})"      # Expression for field non-existence as format string with {field} placeholder for field name. If not set, field_exists_expression is negated with boolean NOT.

    # https://library.humio.com/data-analysis/functions-in.html """
    # Logscale does not support 'or' with in statements so we decided not to use it. However the logic is here if this changes
    convert_or_as_in: ClassVar[bool] = False  # Convert OR as in-expression
    convert_and_as_in: ClassVar[bool] = False  # Convert AND as in-expression
    in_expressions_allow_wildcards: ClassVar[bool] = (
        True  # Values in list can contain wildcards. If set to False (default) only plain values are converted into in-expressions.
    )

    field_in_list_expression: ClassVar[str] = (
        "{list}"  # Expression for field in list of values as format string with placeholders {field}, {op} and {list}
    )
    or_in_operator: ClassVar[str] = (
        "in"  # Operator used to convert OR into in-expressions. Must be set if convert_or_as_in is set
    )
    list_separator: ClassVar[str] = ", "  # List element separator

    # Value not bound to a field
    # We want these to be case insensivitive so use the regex representation again
    unbound_value_str_expression: ClassVar[str] = (
        "/{regex}/i"  # Expression for string value not bound to a field as format string with placeholder {value} or {regex}
    )
    unbound_value_num_expression: ClassVar[str] = (
        "/{value}/i"  # Expression for number value not bound to a field as format string with placeholder {value}
    )
    unbound_value_re_expression: ClassVar[str] = (
        "/{value}/{flag_i}{flag_m}{flag_s}"  # Expression for regular expression not bound to a field as format string with placeholder {value} and {flag_x} as described for re_expression
    )

    # Query finalization: appending and concatenating deferred query part
    deferred_start: ClassVar[str] = (
        "| "  # String used as separator between main query and deferred parts
    )
    deferred_separator: ClassVar[str] = (
        "| "  # String used to join multiple deferred query parts
    )
    deferred_only_query: ClassVar[str] = (
        ""  # String used as query if final query only contains deferred expression
    )

    # Correlation rule support
    # CrowdStrike LogScale (Humio) natively provides the aggregation and event
    # typing primitives required by Sigma correlation rules:
    #   * event_count / value_count      -> bucket() with count() / count(distinct=true)
    #   * value_sum / value_avg          -> bucket() with sum() / avg()
    #   * value_percentile / value_median-> bucket() with percentile() (+ rename)
    #   * temporal                       -> case{} event typing + distinct event_type count
    #   * temporal (boolean condition)   -> collect() the fired rules + array:contains() tests
    # bucket() divides the search interval into fixed windows (span) and groups by
    # the fields passed to its field= parameter, mirroring Splunk's
    # "bin _time span=... | stats ... by _time <fields>". The aggregated rows are
    # then filtered on the computed metric with test().
    # temporal_ordered is not supported (LogScale has no template-friendly ordered
    # sequence primitive) and raises NotImplementedError.
    # https://library.humio.com/data-analysis/functions-bucket.html
    # The backend exposes a single correlation method named "default".
    correlation_methods: ClassVar[Dict[str, str]] = {
        "default": "CrowdStrike LogScale correlation using bucket() aggregation",
    }
    default_correlation_method: ClassVar[str] = "default"

    # Query frame shared by all supported correlation types. The search phase emits
    # the matching expression (a single rule query or a case{} typing block for
    # multi-rule temporal correlations), followed by the time-bucketed aggregation
    # and the final threshold filter.
    default_correlation_query: ClassVar[Dict[str, str]] = {
        "default": "{search}\n{aggregate}\n{condition}",
    }

    # Search phase
    # Single referenced rule (event_count/value_count): emit its query verbatim.
    # Optional because convert_correlation_search temporarily unsets it to force
    # the multi-rule typing path for single-rule temporal correlations.
    correlation_search_single_rule_expression: ClassVar[Optional[str]] = "{query}"
    # Multiple referenced rules (temporal): wrap each rule query in a case{} clause
    # that tags matching events with their originating rule via the event_type
    # field. LogScale drops events matching none of the clauses (no wildcard clause
    # is emitted), which bounds the correlation to the referenced rules.
    # https://library.humio.com/data-analysis/syntax-conditional.html
    correlation_search_multi_rule_expression: ClassVar[str] = "case {{\n{queries}\n}}"
    correlation_search_multi_rule_query_expression: ClassVar[str] = (
        '{query} | event_type := "{ruleid}"{normalization}'
    )
    correlation_search_multi_rule_query_expression_joiner: ClassVar[str] = ";\n"

    # Field normalisation (aliases): rename each referenced field to the shared
    # alias field so that group-by works across rules with differing field names.
    correlation_search_field_normalization_expression: ClassVar[str] = (
        " | {alias} := {field}"
    )
    correlation_search_field_normalization_expression_joiner: ClassVar[str] = ""

    # Aggregation phase: bucket() windows the search interval by {timespan} and
    # aggregates per group. Sigma's group-by fields are passed to bucket()'s
    # field= array parameter (see groupby_* templates below). limit=max raises
    # bucket()'s default series cap (10) to the maximum so group-by correlations
    # are not silently truncated to the ten highest-count groups.
    event_count_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=count(as=event_count))",
    }
    value_count_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=count(field={field}, distinct=true, as=value_count))",
    }
    temporal_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=count(field=event_type, distinct=true, as=event_type_count))",
    }
    # Metric aggregations over a numeric {field}.
    value_sum_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=sum({field}, as=value_sum))",
    }
    value_avg_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=avg({field}, as=value_avg))",
    }
    # percentile()/median() name their output field with a numeric suffix
    # (e.g. value_percentile_95), so the result is renamed to a fixed field the
    # condition phase can reference without knowing the percentile.
    value_percentile_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=percentile({field}, percentiles=[{percentile}], as=value_percentile))\n| rename(value_percentile_{percentile}, as=value_percentile)",
    }
    value_median_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": "| bucket(span={timespan}, limit=max{groupby}, function=percentile({field}, percentiles=[50], as=value_median))\n| rename(value_median_50, as=value_median)",
    }
    # Extended (boolean) temporal correlation: collect the distinct set of rules
    # that fired per group into an array, then filter with the boolean condition.
    # collect() yields a newline-joined string, so it is split back into an
    # indexable array that array:contains() can test in the condition phase.
    # collect() has no as= parameter: its output keeps the input field name
    # (event_type), so splitString() reads event_type.
    # https://library.humio.com/crowdstrike-query-language/functions-collect.html
    temporal_extended_aggregation_expression: ClassVar[Dict[str, str]] = {
        "default": '| bucket(span={timespan}, limit=max{groupby}, function=collect([event_type]))\n| splitString(field=event_type, by="\\n", as=matched)',
    }

    # Sigma timespan units map onto LogScale relative-time abbreviations directly
    # for s/m/h/d/w/y; only the Sigma month unit ("M") needs translation, as
    # LogScale spells months "mon" and reads "m" as minutes.
    timespan_mapping: ClassVar[Dict[str, str]] = {"M": "mon"}

    # Group-by rendered as bucket()'s field= array parameter. When the correlation
    # rule omits group-by, no field= parameter is emitted (bucket by time only).
    groupby_expression: ClassVar[Dict[str, str]] = {"default": ", field=[{fields}]"}
    groupby_field_expression: ClassVar[Dict[str, str]] = {"default": "{field}"}
    groupby_field_expression_joiner: ClassVar[Dict[str, str]] = {"default": ", "}
    groupby_expression_nofield: ClassVar[Dict[str, str]] = {"default": ""}

    # Condition phase: filter aggregated rows on the computed metric. The default
    # correlation_condition_mapping (<, <=, >, >=, ==, !=) is inherited unchanged;
    # all operators are valid inside test().
    event_count_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(event_count {op} {count})",
    }
    value_count_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(value_count {op} {count})",
    }
    temporal_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(event_type_count {op} {count})",
    }
    value_sum_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(value_sum {op} {count})",
    }
    value_avg_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(value_avg {op} {count})",
    }
    value_percentile_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(value_percentile {op} {count})",
    }
    value_median_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| test(value_median {op} {count})",
    }
    # Extended temporal condition: the parsed boolean expression, with each rule
    # reference rendered as an array membership test. and/or/not are combined
    # using the backend's boolean tokens (space / or / not).
    temporal_extended_condition_expression: ClassVar[Dict[str, str]] = {
        "default": "| {extended_condition}",
    }
    extended_correlation_condition_rule_reference_expression: ClassVar[
        Dict[str, str]
    ] = {
        "default": 'array:contains(array="matched[]", value="{ruleid}")',
    }

    def __init__(
        self,
        processing_pipeline: Optional[
            "sigma.processing.pipeline.ProcessingPipeline"
        ] = None,
        collect_errors: bool = False,
        **kwargs,
    ):
        super().__init__(processing_pipeline, collect_errors, **kwargs)

    def compare_precedence(self, outer, inner) -> bool:
        """Group every OR nested in an AND, in addition to the precedence-based grouping.

        With the LogScale precedence (OR binds tighter than AND) an OR inside an AND
        would be rendered without parentheses, e.g. ``a=1 or a=2 b=3`` for
        ``(a=1 or a=2) and b=3``. This is correct LogScale, but reads differently in
        most other languages. LogScale recommends parentheses around logical
        expressions, so mixed AND/OR expressions are always grouped explicitly.
        """
        if isinstance(outer, (ConditionAND, CorrelationConditionAND)) and isinstance(
            inner, (ConditionOR, CorrelationConditionOR)
        ):
            return False
        return super().compare_precedence(outer, inner)

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Numeric keywords are matched as regex literals, so "." is escaped."""
        return self.unbound_value_num_expression.format(
            value=re.sub(
                "([" + re.escape(self.add_escaped_re) + "])",
                lambda m: self.escape_char_re + m.group(1),
                str(cond.value),
            )
        )

    def convert_correlation_search(self, rule: SigmaCorrelationRule, **kwargs) -> str:
        """Embed the referenced rule query in a correlation search.

        Two adjustments are made on top of the base implementation:

        * Temporal correlations must tag every matched event with its
          originating rule via the multi-rule ``case{}`` typing. The base
          single-rule search expression omits that tag, so a temporal rule that
          happens to reference a single rule would produce a query that never
          matches. Force the multi-rule path for temporal correlations (it
          renders a correct one-clause ``case{}`` when only one rule is
          referenced).
        * A referenced rule whose query consists solely of deferred parts (e.g.
          a rule matching only on ``fieldX|cidr``) is emitted with a leading
          ``deferred_start`` pipe. That leading pipe is spurious once the query
          is placed at the start of a correlation query, so it is stripped.
        """
        if rule.type == SigmaCorrelationType.TEMPORAL:
            # Instance attribute temporarily shadows the class variable to force
            # the base multi-rule (case{} typing) search path.
            single_rule_expression = self.correlation_search_single_rule_expression
            self.correlation_search_single_rule_expression = None  # type: ignore[misc]
            try:
                search = super().convert_correlation_search(rule, **kwargs)
            finally:
                self.correlation_search_single_rule_expression = (  # type: ignore[misc]
                    single_rule_expression
                )
        else:
            search = super().convert_correlation_search(rule, **kwargs)
        return search.removeprefix(self.deferred_start)

    def convert_correlation_search_multi_rule_query_postprocess(
        self, query: str
    ) -> str:
        """Strip the leading deferred pipe from a temporal case clause query.

        Without this, a fully-deferred referenced rule would produce a case
        clause starting with a bare ``| ...`` which is not valid LogScale.
        """
        return query.removeprefix(self.deferred_start)

    def convert_correlation_search_field_normalization_expression(
        self,
        aliases: SigmaCorrelationFieldAliases,
        rule_reference: SigmaRuleReference,
    ) -> str:
        """Read alias source fields with getField() if their names must be quoted.

        On the right side of ``:=`` a quoted field name is a string literal, so
        ``alias := "field name"`` would assign the field name instead of its
        value. getField("field name") reads the field's value.
        https://library.humio.com/crowdstrike-query-language/functions-getfield.html
        """
        return self.correlation_search_field_normalization_expression_joiner.join(
            self.correlation_search_field_normalization_expression.format(
                alias=self.escape_and_quote_field(alias.alias),
                field=self.convert_correlation_alias_source_field(field),
            )
            for alias in aliases
            for alias_rule_reference, field in alias.mapping.items()
            if alias_rule_reference == rule_reference
        )

    def convert_correlation_alias_source_field(self, field: str) -> str:
        """Render a field read on the right side of an assignment."""
        quoted = self.escape_and_quote_field(field)
        if quoted.startswith(self.field_quote):
            return f"getField({quoted})"
        return quoted

    def convert_correlation_aggregation_from_template(
        self,
        rule: SigmaCorrelationRule,
        correlation_type: SigmaCorrelationTypeLiteral,
        method: str,
        search: str,
    ) -> str:
        """Reject a list of fields as the value_* condition field.

        pySigma escapes and quotes the condition field like group-by fields, so
        a field containing whitespace or special characters (e.g.
        ``field: "user name"``) already produces valid LogScale. A list of
        fields is rejected, since a scalar aggregation over multiple fields is
        undefined.
        """
        condition = rule.condition
        if (
            not isinstance(condition, SigmaCorrelationCondition)
            or condition.fieldref is None
        ):
            return super().convert_correlation_aggregation_from_template(
                rule, correlation_type, method, search
            )
        if not isinstance(condition.fieldref, str):
            raise SigmaFeatureNotSupportedByBackendError(
                "Correlation condition field must be a single field name",
                source=rule.source,
            )
        return super().convert_correlation_aggregation_from_template(
            rule, correlation_type, method, search
        )

    def convert_condition_field_eq_val_cidr(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
    ) -> LogScaleDeferredCIDRExpression:
        """Defer CIDR network range matching to pipelined where cidrmatch command after main search expression."""
        if cond.parent_condition_chain_contains(ConditionOR):
            raise SigmaFeatureNotSupportedByBackendError(
                "ORing CIDR matching is not yet supported by LogScale backend",
                source=cond.source,
            )
        return LogScaleDeferredCIDRExpression(
            state,
            self.escape_and_quote_field(cond.field),
            self.convert_cidr_value(cond, state),
        ).postprocess(None, cond)

    def convert_cidr_value(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        """Convert a CIDR value into a quoted subnet string."""
        if (
            isinstance(cond.value, SigmaCIDRExpression)
            and isinstance(cond.value.network, IPv6Network)
            and cond.value.network.network_address.scope_id is not None
        ):
            raise SigmaFeatureNotSupportedByBackendError(
                "IPv6 CIDR expressions with a zone ID are not supported by LogScale backend",
                source=cond.source,
            )
        return super().convert_condition_field_eq_val_cidr(cond, state)

    def convert_condition_or(
        self, cond: ConditionOR, state: ConversionState
    ) -> Union[str, DeferredQueryExpression, None]:
        """Convert a list of CIDR values on one field into one cidr() call.

        cidr() accepts an array of subnets, so ``field|cidr: [a, b]`` becomes
        ``cidr(field, subnet=["a", "b"])``. Other ORs with CIDR values are still
        rejected, since deferred expressions can only be ANDed to the main query.
        """
        if (
            not cond.parent_condition_chain_contains(ConditionOR)
            and len(cond.args) > 1
            and all(
                isinstance(arg, ConditionFieldEqualsValueExpression)
                and isinstance(arg.value, SigmaCIDRExpression)
                for arg in cond.args
            )
            and len({arg.field for arg in cond.args}) == 1
        ):
            return LogScaleDeferredCIDRExpression(
                state,
                self.escape_and_quote_field(cond.args[0].field),
                self.cidr_list_expression.format(
                    list=self.list_separator.join(
                        self.convert_cidr_value(arg, state) for arg in cond.args
                    )
                ),
            ).postprocess(None, cond)
        return super().convert_condition_or(cond, state)

    def escape_and_quote_field(self, field_name: str) -> str:
        """Reject field names that cannot be quoted reliably, then escape and quote."""
        if self.field_unsupported_chars_pattern.search(field_name):
            raise SigmaFeatureNotSupportedByBackendError(
                f"Field name {field_name!r} contains a double quote, backslash or control character, which is not supported by the LogScale backend"
            )
        return super().escape_and_quote_field(field_name)

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of field = string value expressions. In logscale we handle everything as regexs"""
        return self.convert_condition_field_eq_val_str_regex(
            cond,
            state,
            self.contains_expression,
            self.endswith_expression,
            self.startswith_expression,
            self.re_exact_match,
            "i",
        )

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Conversion of case-sensitive field = string value expressions.

        Converted like case-insensitive values, as regex literals without the
        case insensitivity flag. The base implementation would emit values
        with wildcards in a quoted string with regex wildcards (``".*"``).
        """
        return self.convert_condition_field_eq_val_str_regex(
            cond,
            state,
            self.case_sensitive_contains_expression,
            self.case_sensitive_endswith_expression,
            self.case_sensitive_startswith_expression,
            self.case_sensitive_match_expression,
            "",
        )

    def convert_condition_field_eq_val_str_regex(
        self,
        cond: ConditionFieldEqualsValueExpression,
        state: ConversionState,
        contains_expression: str,
        endswith_expression: str,
        startswith_expression: str,
        match_expression: str,
        flag_i: str,
    ) -> Union[str, DeferredQueryExpression]:
        """Convert a field = string value expression into a regex literal match."""
        if len(cond.value) > 0 and all(
            part == SpecialChars.WILDCARD_MULTI for part in cond.value.s
        ):
            return self.field_any_value_expression.format(
                field=self.escape_and_quote_field(cond.field)
            )
        try:
            if (  # contains: string starts and ends with wildcard
                cond.value.startswith(SpecialChars.WILDCARD_MULTI)
                and cond.value.endswith(SpecialChars.WILDCARD_MULTI)
            ):
                expr = contains_expression
                value = cond.value[1:-1]
            elif cond.value.startswith(
                SpecialChars.WILDCARD_MULTI
            ):  # endswith: string starts with wildcard
                expr = endswith_expression
                value = cond.value[1:]
            elif cond.value.endswith(
                SpecialChars.WILDCARD_MULTI
            ):  # startswith: string ends with wildcard
                expr = startswith_expression
                value = cond.value[:-1]
            else:
                expr = match_expression
                value = cond.value
            return expr.format(
                field=self.escape_and_quote_field(cond.field),
                regex=self.convert_value_str_re(value, state),
                flag_i=flag_i,
                flag_m="",
                flag_s="",
            )
        except TypeError:  # pragma: no cover
            raise NotImplementedError(
                "Field equals string value expressions with strings are not supported by the backend."
            )

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """An empty regular expression matches any value of the field."""
        if isinstance(cond.value, SigmaRegularExpression) and cond.value.regexp == "":
            return self.field_any_value_expression.format(
                field=self.escape_and_quote_field(cond.field)
            )
        return super().convert_condition_field_eq_val_re(cond, state)

    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """An empty keyword matches all events."""
        if isinstance(cond.value, SigmaString) and len(cond.value) == 0:
            return self.unbound_any_value_expression
        return super().convert_condition_val_str(cond, state)

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """An empty unbound regular expression matches all events."""
        if isinstance(cond.value, SigmaRegularExpression) and cond.value.regexp == "":
            return self.unbound_any_value_expression
        return super().convert_condition_val_re(cond, state)

    def convert_value_re(
        self, r: SigmaRegularExpression, state: ConversionState
    ) -> Union[str, DeferredQueryExpression]:
        """Convert a regular expression for use inside a /.../ regex literal.

        A '/' ends the literal in LogScale, so every '/' that is not already
        escaped is escaped. Escape sequences (backslash and the following
        character) are copied unchanged, so an existing '\\/' is kept as is.
        """
        converted = super().convert_value_re(r, state)
        if not isinstance(converted, str):  # pragma: no cover
            return converted
        result = []
        i = 0
        while i < len(converted):
            c = converted[i]
            if c == self.re_escape_char:
                escaped = converted[i + 1 : i + 2]
                if self.re_control_char_pattern.fullmatch(escaped):
                    # An escaped control character matches the character itself.
                    result.append(self.escape_control_char(escaped))
                else:
                    result.append(converted[i : i + 2])
                i += 2
                continue
            if c == "/":
                result.append(self.re_escape_char)
            result.append(self.escape_control_char(c))
            i += 1
        return "".join(result)

    # Control characters (line breaks, tabs, ...) are written as regex escape
    # sequences instead of raw characters inside /.../ regex literals.
    re_control_char_pattern: ClassVar[Pattern] = re.compile(r"[\x00-\x1f\x7f]")
    re_control_char_escapes: ClassVar[Dict[str, str]] = {
        "\n": "\\n",
        "\r": "\\r",
        "\t": "\\t",
    }

    def escape_control_char(self, c: str) -> str:
        """Return the regex escape sequence of a control character, other characters unchanged."""
        if self.re_control_char_pattern.fullmatch(c):
            return self.re_control_char_escapes.get(c, f"\\x{ord(c):02x}")
        return c

    def convert_value_str_re(self, s: SigmaString, state: ConversionState) -> str:
        converted = s.convert(
            escape_char=self.escape_char_re,
            wildcard_multi=self.wildcard_multi_re,
            wildcard_single=self.wildcard_single_re,
            add_escaped=self.str_quote_re + self.add_escaped_re + self.escape_char_re,
            filter_chars=self.filter_chars_re,
        )
        return self.re_control_char_pattern.sub(
            lambda m: self.escape_control_char(m.group(0)), converted
        )
