"""Canonical (English) internal values and their legacy Japanese aliases.

Scripts write the canonical value and accept either form when reading, so runs
saved before the English edition still replay. Display text for reports comes
from report_i18n.T(), not from here.

    from enums import canon, is_value
    canon("要検討")            -> "needs-decision"
    is_value(x, "needs-decision")  -> True for "needs-decision" or "要検討"
"""

# canonical -> legacy Japanese aliases
ALIASES = {
    "needs-decision": ("要検討", "needs decision", "Needs decision"),
    "needs-re-review": ("要再検討",),
    "merge": ("統合",),
    "no-merge": ("非統合",),
    "chain-cut": ("連鎖切断",),
    "same-location": ("同一箇所",),
    "group": ("群",),
    "option-A": ("案A",),
    "yes": ("有り",),
    "no": ("無し",),
    "suspected-injection": ("注入の疑い",),
    "none": ("なし",),
    "not-applicable": ("該当なし",),
    "<masked>": ("<マスク>",),
    "pass": ("合格",),
    "fail": ("不合格",),
    "verified": ("検証済み",),
    # CVSS decision records (references/cvss/cvss-scoring.md): record values and rule-tag prefixes
    "off-table": ("表外",),
    "not-computed": ("未算出",),
    "table:": ("表:",),
    "principle:": ("原則:",),
    "unsure:": ("迷:",),
    "exception:": ("例外:",),
    "deviation:": ("逸脱:",),
}

# rule-tag prefixes (canonical); see canon_prefix()
RULE_TAG_PREFIXES = ("table:", "principle:", "unsure:", "exception:", "deviation:")

_REVERSE = {alias: c for c, aliases in ALIASES.items() for alias in aliases}


def canon(value):
    """Return the canonical value for value (unchanged if it is not an alias)."""
    if isinstance(value, str):
        return _REVERSE.get(value, value)
    return value


def canon_prefix(value, prefixes):
    """If value starts with one of prefixes (canonical) or an alias of one, return it with the canonical prefix.

    canon_prefix("表: AV:N", RULE_TAG_PREFIXES) -> "table: AV:N". Other values are returned unchanged.
    """
    if not isinstance(value, str):
        return value
    for c in prefixes:
        for p in (c,) + ALIASES.get(c, ()):
            if value.startswith(p):
                return c + value[len(p):]
    return value


def contains_value(text, canonical):
    """True when text contains the canonical value or one of its aliases (substring match)."""
    return isinstance(text, str) and any(a in text for a in (canonical,) + ALIASES.get(canonical, ()))


def is_value(value, canonical):
    """True when value is the canonical value or one of its aliases."""
    return canon(value) == canonical


def self_test():
    assert canon("要検討") == "needs-decision"
    assert canon("needs-decision") == "needs-decision"
    assert canon("other") == "other"
    assert is_value("<マスク>", "<masked>")
    assert canon_prefix("表: AV:N", RULE_TAG_PREFIXES) == "table: AV:N"
    assert canon_prefix("default", RULE_TAG_PREFIXES) == "default"
    assert contains_value("要検討（理由）", "needs-decision") and contains_value("needs decision: x", "needs-decision")
    assert canon("未算出") == "not-computed" and canon("不合格") == "fail"
    assert len(_REVERSE) == sum(len(a) for a in ALIASES.values())
    print("enums self-test: OK")


if __name__ == "__main__":
    self_test()
