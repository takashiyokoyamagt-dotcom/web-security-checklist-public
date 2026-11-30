#!/usr/bin/env python3
"""Render report sections 5 (finding details) and 6 (CVSS rationale) from findings.jsonl.

Usage: python3 render_findings_s56.py FINDINGS.jsonl --target TARGET_DIR --mask-file FILE [--out FILE] [--lang ja|en]
       python3 render_findings_s56.py --self-test

P1 provisional (measure 1). The script makes no judgment: every sentence comes
from a field of the record, and the only computed text is fixed wording (block
titles, the link to section 6, the cross-reference sentence built from `xref`),
taken from report_i18n.T() in the report language (--lang; default: report_lang in
run-config.json next to FINDINGS, else en).
Code excerpts are read from TARGET_DIR with `body.code_ranges`. Secret values
are collected from TARGET_DIR with the rules of check_secret_leak.py, and literal
strings in --mask-file (one per line) are added; all are replaced with the mask
token (ja `<マスク>`, en `<masked>`; the other language's token becomes this one too).
Canonical machine values written by agents are shown in the report language (report_i18n.display_value etc.):
the proposed-fix audit verdict (`verified` / `needs-re-review` / `needs-decision`), a leading `needs-decision` of
the recommended fix, `pass`/`fail` in the audit evidence, the audit method names quoted in the instructions, and in
ja `needs-decision` / `needs-re-review` anywhere in the text (en output keeps the canonical values).
A record that lacks a required field stops the run with an error (no silent
fallback). `body.annot`/`residual`/`code_ranges` are arrays of strings and `body.alts` an
array of rows; a string there is split by line instead of one bullet per character, with
a WARN on stderr (as_lists; check_handoff.py --check makes it NG).
In en reports the references row leaves out IPA citations (IPA is in ja reports only).
Stdlib only, Python 3.9+. Schema: references/core/handoff-files.md 5.
"""
import argparse
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_secret_leak  # noqa: E402
from make_packets import Masker  # noqa: E402
from report_i18n import (T, add_lang_arg, category_name, display_evidence, display_method,  # noqa: E402
                         display_value, localize_text, report_lang)

# ja values kept for callers that read them; use the lang-aware functions below
MASK = T("mask", "ja")
COMPAT = ("①", "②", "③", "②③", "①③")  # ①③ is the union of 5b supplement 3
COMPAT_LABEL = {c: T("compat." + c, "ja") for c in COMPAT}
CONFLICT_YES = T("conflict.yes", "ja")
CONFLICT_NO = T("conflict.no", "ja")
LANG = {".js": "js", ".ts": "ts", ".sql": "sql", ".tf": "hcl", ".yml": "yaml", ".yaml": "yaml",
        ".conf": "ini", ".json": "json", ".py": "python", ".ejs": "html", ".html": "html"}
V3_KEYS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
V4_KEYS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
V3 = [(k, T("metric." + k, "ja")) for k in V3_KEYS]
V4 = [(k, T("metric." + k, "ja")) for k in V4_KEYS]
REQUIRED = ("n", "severity", "short_summary", "files", "categories", "verdict", "cvss_v3", "cvss_v4",
            "references", "compat", "design", "body", "fix", "audit", "cvss_reasons")
BODY_REQUIRED = ("summary", "plain", "tech", "code_ranges", "annot", "scenario", "fix_expl",
                 "residual", "intent", "behavior")


LIST_KEYS = ("code_ranges", "annot", "residual")  # arrays of strings (check_handoff.py SCHEMA writer)
BULLET = re.compile(r"^\s*(?:[-*]\s+|・\s*)")


def metric_labels(version, lang):
    """[(key, label)] for CVSS v3.1 (version 3) or v4.0 (version 4) in lang."""
    return [(k, T("metric." + k, lang)) for k in (V3_KEYS if version == 3 else V4_KEYS)]


def compat_label(classes, lang):
    if classes not in COMPAT:
        raise KeyError(classes)
    return T("compat." + classes, lang)


def conflict_text(conflict, lang):
    return T("conflict.yes" if conflict else "conflict.no", lang)


def joined(head, note, lang):
    """head + sentence separator + note (note omitted when empty)."""
    return head + (T("sentence_join", lang) + note if note else "")


def references(rec, lang):
    """The references row; en reports leave out IPA citations."""
    refs = rec["references"]
    return [r for r in refs if not r.startswith("IPA ")] if lang == "en" else refs


def categories_text(rec, lang):
    return T("list_sep", lang).join(category_name(c, lang) for c in rec["categories"])


class LangMasker(Masker):
    """make_packets.Masker with the mask token of the report language."""

    def __init__(self, target, mask_file, lang):
        super().__init__(target, mask_file)
        self.lang = lang
        self.token = T("mask", lang)

    def __call__(self, x):
        """Mask secret values, then report_i18n.localize_text (the other language's mask token, ja display words)."""
        if isinstance(x, str):
            for v in self.vals:
                x = x.replace(v, self.token)
            return localize_text(x, self.lang)
        if isinstance(x, list):
            return [self(v) for v in x]
        if isinstance(x, dict):
            return {k: self(v) for k, v in x.items()}
        return x


def as_lists(d, label):
    """Fix WRITER array keys (LIST_KEYS, alts) that did not arrive as arrays; return what was fixed (for WARN).
    Iterating over a string gives one bullet per character, so a string is split by line (leading `- `, `* `,
    `・` and empty lines removed). Non-string items become strings; a non-array alts row becomes a one-cell row.
    None becomes an empty array. Types: handoff-files.md section 4"""
    out = []
    for k in LIST_KEYS:
        v = d.get(k, [])
        if isinstance(v, str):
            d[k] = [s for s in (BULLET.sub("", x).strip() for x in v.splitlines()) if s]
            out.append("%s: %s is a string, split into %d item(s) by line" % (label, k, len(d[k])))
        elif v is None:
            d[k] = []
            out.append("%s: %s is null, used []" % (label, k))
        elif not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            d[k] = [x if isinstance(x, str) else json.dumps(x, ensure_ascii=False) for x in (v if isinstance(v, list) else [v])]
            out.append("%s: %s has non-string item(s), converted to strings" % (label, k))
    alts = d.get("alts")
    if alts and (not isinstance(alts, list) or not all(isinstance(r, list) for r in alts)):
        d["alts"] = [r if isinstance(r, list) else [str(r)] for r in (alts if isinstance(alts, list) else [alts])]
        out.append("%s: alts is not an array of rows, non-array row(s) made one cell" % label)
    return [x + " (handoff-files.md 4: array)" for x in out]


class RecordError(Exception):
    pass


def load_sources(path):
    """sources.json. The old tag name `CWE_Top25` (saved runs) is read as `CWE`."""
    with open(path, encoding="utf-8") as f:
        srcs = json.load(f)
    return {k: [dict(s, type="CWE") if s.get("type") == "CWE_Top25" else s for s in v] for k, v in srcs.items()}


def with_top10(recs, srcs, table):
    """Copy of srcs with the OWASP_TOP10 tags derived from each finding's CWEs (report_i18n.top10_tags)
    added after any IPA tags. Existing OWASP_TOP10 tags are kept; no tag is added twice."""
    from report_i18n import top10_tags
    out = {k: list(v) for k, v in srcs.items()}
    for r in recs:
        key = "5.%d" % r["n"]
        if key not in out:
            continue
        have = [s for s in out[key] if s.get("type") == "OWASP_TOP10"]
        new = [t for t in top10_tags(r.get("cwe") or [], table) if t not in have]
        if new:
            i = max([j + 1 for j, s in enumerate(out[key]) if s.get("type") == "IPA"] or [0])
            out[key][i:i] = new
    return out


def with_derived(recs, srcs, top10, api=None, nist=None):
    """with_top10 plus the other tags assigned by script from the CWEs: OWASP_API (after the OWASP_TOP10 tags; only
    when report_i18n.api_exposed(recs)) and NIST_800_63B (before the first CWE/ISM/SCA tag; Authentication and
    Session Management findings only). api / nist: the tables (None: the files in references/sources/).
    Existing tags are kept; no tag is added twice."""
    import report_i18n as I
    api = I.load_api() if api is None else api
    nist = I.load_nist() if nist is None else nist
    out = with_top10(recs, srcs, top10)
    exposed = I.api_exposed(recs)
    for r in recs:
        key = "5.%d" % r["n"]
        if key not in out:
            continue
        cur = out[key]
        new = [t for t in I.api_tags(r.get("cwe") or [], api, exposed) if t not in cur]
        if new:
            i = max([j + 1 for j, s in enumerate(cur) if s.get("type") in ("IPA", "OWASP_TOP10", "OWASP_API")] or [0])
            cur[i:i] = new
        new = [t for t in I.nist_tags(r, nist) if t not in cur]
        if new:
            i = min([j for j, s in enumerate(cur) if s.get("type") in ("CWE", "ISM", "SCA")] or [len(cur)])
            cur[i:i] = new
    return out


def slug(heading):
    """GitHub-style anchor. Same rule as p1_report_roundtrip.slug."""
    text = heading.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def heading(rec, section=5):
    return "%d.%d [%s] %s" % (section, rec["n"], rec["severity"], rec["short_summary"])


def check(rec):
    missing = [k for k in REQUIRED if k not in rec]
    missing += ["body." + k for k in BODY_REQUIRED if k not in rec.get("body", {})]
    if missing:
        raise RecordError("5.%s: missing %s" % (rec.get("n", "?"), ", ".join(missing)))


def fmt_files(files):
    return ", ".join("`%s:%s`" % (f["file"], f["lines"]) if f.get("lines") else "`%s`" % f["file"] for f in files)


def fmt_cvss(c, lang="ja"):
    return T("cvss_cell", lang, score=c["score"], sev=c["severity"], vec=c["vector"])


def meta_rows(rec, lang="ja"):
    """[(label, value)] of the finding table of section 5."""
    design = rec["design"]
    compat = rec["compat"]
    rows = [
        (T("meta.file", lang), fmt_files(rec["files"])),
        (T("meta.category", lang), T("meta.cat_cwe", lang, cats=categories_text(rec, lang),
                                     cwe=", ".join(rec.get("cwe", [])) or rec.get("cwe_note", ""))),
        (T("meta.verdict", lang), rec["verdict"]),
        ("CVSS v3.1", fmt_cvss(rec["cvss_v3"], lang)),
        ("CVSS v4.0", fmt_cvss(rec["cvss_v4"], lang)),
        (T("meta.refs", lang), " / ".join(references(rec, lang))),
        (T("meta.compat", lang), joined(compat_label(compat["classes"], lang), compat.get("note"), lang)),
        (T("meta.design", lang), joined(conflict_text(design["conflict"], lang), design.get("refs_note"), lang)),
    ]
    if rec.get("exploit_status"):
        rows.append((T("meta.exploit", lang), rec["exploit_status"]))
    return rows


def meta_table(rec, lang="ja"):
    return [T("item_head", lang), "| --- | --- |"] + ["| %s | %s |" % r for r in meta_rows(rec, lang)]


def read_range(target, spec):
    path, _, lines = spec.rpartition(":")
    parts = lines.split("-")
    start, end = int(parts[0]), int(parts[-1])
    full = os.path.join(target, path)
    with open(full, encoding="utf-8") as f:
        text = f.read().split("\n")
    if end > len(text):
        raise RecordError("code range past end of file: %s" % spec)
    head = "// %s:%d-%d" % (path, start, end) if start != end else "// %s:%d" % (path, start)
    return [head] + text[start - 1:end]


def code_block(rec, target):
    ranges = rec["body"]["code_ranges"]
    lang = LANG.get(os.path.splitext(ranges[0].rpartition(":")[0])[1], "text") if ranges else "text"
    lines = []
    for spec in ranges:
        lines += read_range(target, spec)
    return ["```" + lang] + lines + ["```"]


def fix_text(fix, lang="ja"):
    """The recommended fix as one string: the diff (or `needs-decision` and the reason, whose leading value is shown
    in lang) and the note."""
    return display_value(fix["diff"], lang) + ("\n" + fix["note"] if fix.get("note") else "")


def audit_cells(audit, lang="ja"):
    """(method, verdict, evidence) of the proposed-fix audit review: the method names quoted in the instructions, the
    canonical verdict (verified / needs-re-review / needs-decision) and the `pass`/`fail` of the evidence are shown
    in lang."""
    return (display_method(audit["method"], lang), display_value(audit["verdict"], lang),
            display_evidence(audit["evidence"], lang))


def xref_text(rec, by_n, lang="ja"):
    x = rec.get("xref") or {}
    out = ""
    sep = T("list_sep", lang)
    name = lambda n: T("xref.name", lang, n=n, t=by_n[n]["short_summary"])  # noqa: E731
    if x.get("chain"):
        out += T("xref.chain", lang, names=sep.join(name(n) for n in sorted(x["chain"])))
    if x.get("same"):
        out += T("xref.same", lang, names=sep.join(name(n) for n in sorted(x["same"])), s=rec["body"]["summary"])
    return out


def render_s5(rec, by_n, target, lang="ja"):
    b = rec["body"]
    n = rec["n"]
    out = ["### " + heading(rec), ""] + meta_table(rec, lang) + [""]
    out.append(T("s5.to6", lang, n=n, a=slug(heading(rec, 6))))
    out.append("")
    out += [T("s5.summary", lang), "", b["summary"], ""]
    out += [T("s5.plain", lang), "", b["plain"], ""]
    out += [T("s5.tech", lang), "", b["tech"], ""]
    out += [T("s5.code", lang), ""] + code_block(rec, target) + [""]
    out += [T("s5.annot", lang), ""] + ["- " + a for a in b["annot"]] + [""]
    out += [T("s5.scenario", lang), "", b["scenario"], ""]
    fix = rec["fix"]
    diff = display_value(fix["diff"], lang).rstrip("\n").split("\n") + ([fix["note"]] if fix.get("note") else [])
    out += [T("s5.fix", lang), "", "```diff"] + diff + ["```", ""]
    out += [T("s5.fix_expl", lang), "", b["fix_expl"] + xref_text(rec, by_n, lang), ""]
    if b["residual"]:
        out += [T("s5.residual", lang), ""] + ["- " + r for r in b["residual"]] + [""]
    out += [T("s5.intent_h", lang), "",
            T("s5.intent", lang) + b["intent"], T("s5.behavior", lang) + b["behavior"], ""]
    if b.get("alts"):
        out += [T("s5.alts_h", lang), "", T("s5.alts_head", lang), "| --- | --- | --- | --- | --- | --- |"]
        out += ["| " + " | ".join(a) + " |" for a in b["alts"]]
        out += ["", b.get("alts_note", ""), ""]
    am, av, ae = audit_cells(rec["audit"], lang)
    out += [T("s5.audit_h", lang), "", T("item_head", lang), "| --- | --- |",
            T("s5.audit_method", lang, v=am), T("s5.audit_verdict", lang, v=av),
            T("s5.audit_evidence", lang, v=ae), ""]
    return out


def metric(vector, key):
    m = re.search(r"/%s:([A-Z]+)" % key, vector)
    if not m:
        raise RecordError("metric %s not in %s" % (key, vector))
    return m.group(1)


def render_s6(rec, lang="ja"):
    r = rec["cvss_reasons"]
    v3, v4 = rec["cvss_v3"], rec["cvss_v4"]
    out = ["### " + heading(rec, 6), "", T("s6.back", lang, n=rec["n"], a=slug(heading(rec))), ""]
    out += ["**CVSS v3.1**", "", T("s6.metric_head", lang), "| --- | --- | --- |"]
    out += ["| %s | %s | %s |" % (label, metric(v3["vector"], k), r["r3"][k]) for k, label in metric_labels(3, lang)]
    out += ["", T("s6.vector", lang, v=v3["vector"]), T("s6.base", lang, s=v3["score"], sev=v3["severity"]), ""]
    out += ["**CVSS v4.0**", "", T("s6.metric_head", lang), "| --- | --- | --- |"]
    out += ["| %s | %s | %s |" % (label, metric(v4["vector"], k), r["r4"][k]) for k, label in metric_labels(4, lang)]
    out += ["", T("s6.vector", lang, v=v4["vector"]), T("s6.score", lang, s=v4["score"], sev=v4["severity"]), ""]
    return out


def render(records, target, masks, lang="ja"):
    by_n = {r["n"]: r for r in records}
    for r in records:
        check(r)
        for w in as_lists(r["body"], "5.%s" % r["n"]):
            print("WARN: " + w, file=sys.stderr)
    s5, s6 = [], []
    for r in sorted(records, key=lambda x: x["n"]):
        s5 += render_s5(r, by_n, target, lang)
        s6 += render_s6(r, lang)
    text = "\n".join(s5) + "\n" + "\n".join(s6)
    for m in masks:
        text = text.replace(m, T("mask", lang))
    return localize_text(text, lang)


def self_test():
    import contextlib
    import io
    from report_i18n import japanese_lines
    rec = {"n": 1, "severity": "High", "short_summary": "SQLi", "files": [{"file": "a.js", "lines": "1-2"}],
           "categories": ["入力値検証", "Database"], "cwe": ["CWE-89"], "verdict": "CONFIRMED",
           "references": ["IPA 1章 SQLインジェクション", "OWASP ASVS v5.0 V1", "CWE-89"],
           "cvss_v3": {"score": 7.5, "severity": "High", "vector": "CVSS:3.1/" + "/".join(k + ":N" for k in V3_KEYS)},
           "cvss_v4": {"score": 8.7, "severity": "High", "vector": "CVSS:4.0/" + "/".join(k + ":N" for k in V4_KEYS)},
           "cvss_reasons": {"r3": {k: "r" for k in V3_KEYS}, "r4": {k: "r" for k in V4_KEYS}},
           "body": {"summary": "s", "plain": "p", "tech": "t", "code_ranges": ["a.js:1-2"], "annot": ["a"],
                    "scenario": "sc", "fix_expl": "f", "residual": ["rr"], "intent": "i", "behavior": "b",
                    "alts": [["A", "c", "m", "d", "g", "high"]], "alts_note": "n"},
           "compat": {"classes": "②③", "note": "cn"}, "design": {"conflict": True, "refs_note": "dn"},
           "audit": {"method": "m", "verdict": "v", "evidence": "e"}, "fix": {"diff": "-a\n+b", "note": "N"},
           "xref": {"chain": [2], "same": [2]}}
    rec2 = dict(rec, n=2, short_summary="dep", xref={}, exploit_status="x")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as f:
            f.write("q = 'SELECT ' + KEY1\nrun(q)\n")
        ja = render([json.loads(json.dumps(rec)), json.loads(json.dumps(rec2))], d, ["KEY1"], "ja")
        en = render([json.loads(json.dumps(rec)), json.loads(json.dumps(rec2))], d, ["KEY1"], "en")
        assert "| カテゴリ | 入力値検証、Database (CWE-89) |" in ja, ja  # ja keeps the recorded names
        assert "| 互換性の区分 | ②③（APIまたはデータ形式が変わる、運用の変更が要る）。cn |" in ja
        assert "| 設計方針との整合 | 衝突あり（設計方針に従えない。代替案は下記）。dn |" in ja
        assert "| 根拠 | IPA 1章 SQLインジェクション / OWASP ASVS v5.0 V1 / CWE-89 |" in ja
        assert "<マスク>" in ja and "KEY1" not in ja and "| AV（攻撃元区分） | N | r |" in ja
        assert " 同じ攻撃連鎖の別箇所を断つ指摘は 5.2（dep） である。" in ja and "[5.1の指摘に戻る](#51-high-sqli)" in ja
        assert "| Category | Input Validation, Database (CWE-89) |" in en, en
        assert "| References | OWASP ASVS v5.0 V1 / CWE-89 |" in en and "IPA" not in en
        assert "| Compatibility class | ②③ (the API or data format changes; an operational change is required). cn |" in en
        assert "| Consistency with design intent | Conflict (the design policy cannot be followed; alternatives below). dn |" in en
        assert "| Exploitation status (EPSS/KEV) | x |" in en and "<masked>" in en and "| AV (Attack Vector) | N | r |" in en
        assert "[see the risk analysis in 6.1](#61-high-sqli)" in en and "[Back to finding 5.1](#51-high-sqli)" in en
        assert " The findings that cut the same attack chain at another point are 5.2 (dep)." in en
        assert not japanese_lines(en), japanese_lines(en)[:3]
        assert ja.count("\n") == en.count("\n")
        # canonical machine values written by agents are shown in the report language (en unchanged)
        rd = dict(json.loads(json.dumps(rec)), xref={}, fix={"diff": "needs-decision: 仕様が不明 <masked>", "note": ""},
                  audit={"method": "m", "verdict": "needs-decision", "evidence": "修正案が needs-decision で、構文: pass"})
        rv = dict(json.loads(json.dumps(rec)), n=2, xref={}, audit={"method": "m", "verdict": "verified", "evidence": "e"})
        jd = render([rd, rv], d, [], "ja")
        assert "```diff\n要検討: 仕様が不明 <マスク>\n```" in jd and "| 判定 | 要検討 |" in jd and "| 判定 | 検証済み |" in jd, jd
        assert "| 検証根拠 | 修正案が要検討で、構文: 合格 |" in jd and "needs-decision" not in jd and "<masked>" not in jd
        ed = render([json.loads(json.dumps(rd)), json.loads(json.dumps(rv))], d, [], "en")
        assert "```diff\nneeds-decision: 仕様が不明 <masked>\n```" in ed and "| Verdict | needs-decision |" in ed
        assert "| Verdict | verified |" in ed and "| Verification evidence | 修正案が needs-decision で、構文: pass |" in ed
        assert audit_cells({"method": "m", "verdict": "needs-re-review", "evidence": "x"}, "ja") == ("m", "要再検討", "x")
        assert audit_cells({"method": "Enhanced verification by Blue Team", "verdict": "verified", "evidence": "x"},
                           "ja")[:2] == ("Blue Teamによる強化検証", "検証済み")
        assert fix_text({"diff": "needs-decision: r", "note": "N"}, "ja") == "要検討: r\nN"
        with open(os.path.join(d, "m.txt"), "w", encoding="utf-8") as f:
            f.write("KEY1\n")
        assert LangMasker(d, os.path.join(d, "m.txt"), "en")(["a KEY1"]) == ["a <masked>"]
        assert Masker(d, os.path.join(d, "m.txt"))("KEY1") == LangMasker(d, os.path.join(d, "m.txt"), "ja")("KEY1")
        src = with_top10([rec], {"5.1": [{"type": "IPA", "citation": "x"}, {"type": "CWE", "citation": "CWE-89"}]},
                         [("A05", "Injection", {89})])
        assert [s["type"] for s in src["5.1"]] == ["IPA", "OWASP_TOP10", "CWE"] and src["5.1"][1]["citation"] == "A05:2025 Injection"
        assert with_top10([rec], src, [("A05", "Injection", {89})]) == src
        api, nist = [("API1", "Broken Object Level Authorization", {639})], [("5.2", "Reauthentication", {613})]
        ra = dict(rec, cwe=["CWE-639", "CWE-613"], categories=["Session Management"])
        rb = dict(rec, n=2, cwe=["CWE-639"], categories=["Business Logic & API"])
        base = {"5.1": [{"type": "OWASP_TOP10", "citation": "A01"}, {"type": "CWE", "citation": "CWE-639"}], "5.2": []}
        dv = with_derived([ra, rb], base, [], api, nist)
        assert [s["type"] for s in dv["5.1"]] == ["OWASP_TOP10", "OWASP_API", "NIST_800_63B", "CWE"], dv
        assert dv["5.2"] == [{"type": "OWASP_API", "citation": "API1:2023 Broken Object Level Authorization"}], dv
        assert with_derived([ra, rb], dv, [], api, nist) == dv and base["5.2"] == []
        dn = with_derived([ra], base, [], api, nist)  # no Business Logic & API finding: no OWASP_API
        assert [s["type"] for s in dn["5.1"]] == ["OWASP_TOP10", "NIST_800_63B", "CWE"], dn
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                render([dict(rec, body={})], d, [], "en")
                raise AssertionError("missing body accepted")
            except RecordError:
                pass
    print("self-test OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("findings", nargs="?")
    ap.add_argument("--target")
    ap.add_argument("--mask-file",
                    help="secret values outside config files, one per line (the --extra-file of "
                         "check_secret_leak.py; may be empty). Required because the automatic "
                         "collection reads config files only")
    ap.add_argument("--out")
    add_lang_arg(ap)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not (a.findings and a.target and a.mask_file):
        ap.error("FINDINGS, --target and --mask-file are required")
    lang = report_lang(os.path.dirname(os.path.abspath(a.findings)), a.lang)
    with open(a.findings, encoding="utf-8") as f:
        records = [json.loads(l) for l in f if l.strip()]
    cands, _, _ = check_secret_leak.collect(a.target, 8)
    masks = set(cands)
    with open(a.mask_file, encoding="utf-8") as f:
        masks |= {l.rstrip("\n") for l in f if l.strip()}
    masks = sorted(masks, key=len, reverse=True)
    try:
        text = render(records, a.target, masks, lang)
    except (RecordError, KeyError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
