#!/usr/bin/env python3
"""Tests for check_read_gates.py (synthetic JSONL only). Run: python -m unittest test_check_read_gates"""
import contextlib, io, json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_read_gates as crg  # noqa: E402

MANIFEST = os.path.join(HERE, "..", "manifest.json")
ROOT = "C:\\skills\\web-security-checklist\\"
PH = "<report_lang>"


def A(*blocks):
    return json.dumps({"type": "assistant", "message": {"content": list(blocks)}}, ensure_ascii=False)


_N = [0]


def concrete(rel, lang="en"):
    """Path actually read for a manifest entry: lang = en / ja / legacy (pre-English-edition ja location)."""
    if PH not in rel:
        return rel
    if lang == "legacy":
        return rel.replace(PH + "/", "") if rel.startswith("assets/templates/" + PH + "/") else rel.replace(PH, "ja")
    return rel.replace(PH, lang)


def read(rel, win=False, offset=None, limit=None, res=None, root=None):
    """res: None = add a normal result automatically / "error" / "none" (no tool_result)"""
    base = root or (ROOT if win else "/skills/web-security-checklist/")
    p = base + (rel.replace("/", "\\") if win else rel)
    inp = {"file_path": p}
    if offset is not None:
        inp["offset"] = offset
    if limit is not None:
        inp["limit"] = limit
    _N[0] += 1
    b = {"type": "tool_use", "name": "Read", "id": "tu%d" % _N[0], "input": inp}
    if res:
        b["_res"] = res
    return b


def finish(lines):
    """Add, right after each Read, a user line (tool_result) for its tool_use_id."""
    out = []
    for ln in lines:
        out.append(ln)
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(d, dict) or d.get("type") != "assistant" or not isinstance(d.get("message"), dict):
            continue
        c = d["message"].get("content")
        if not isinstance(c, list):
            continue
        for b in c:
            if isinstance(b, dict) and b.get("type") == "tool_use" and b.get("name") == "Read" and b.get("_res") != "none":
                err = b.get("_res") == "error"
                out.append(json.dumps({"type": "user", "message": {"content": [
                    {"type": "tool_result", "tool_use_id": b["id"], "is_error": err,
                     "content": "denied" if err else "ok"}]}}))
    return out


def text(s):
    return {"type": "text", "text": s}


def agent(desc="Launch Red Team"):
    return {"type": "tool_use", "name": "Agent", "input": {"description": desc, "prompt": desc}}


def write(p):
    return {"type": "tool_use", "name": "Write", "input": {"file_path": p, "content": "x"}}


def mfiles(mode, key="required"):
    with open(MANIFEST, encoding="utf-8") as f:
        m = json.load(f)
    return [x for s in m["modes"][str(mode)]["steps"] for x in s.get(key, [])]


G2_EN = "G2: no design document (searched: repository root, 0 candidates)"
G2_JA = "G2: 設計書なし（探索: 直下、候補0件）"


def mode3_lines(skip_read=None, token_before=False, drop_token=None, read_after_agent=None, win=False, extra=None,
                lang="en", g2=G2_EN):
    L = []
    reads = [concrete(f, lang) for f in mfiles(3) if f != skip_read and f != read_after_agent]
    # read the G6/G7 files too, up front (before any Agent)
    for f in reads:
        L.append(A(read(f, win)))
    toks = {"G1-7c41d9", "G2-0092ba", "G3A-9e018b", "G3B-d3e31e", "G3C-28026a", "G3D-da4ea5", "G3E-ddea44", "G3F-4b7e2c", "G5-12e8fa", "G5B-749fb5", "G6-a54483", "G7-c0eee4"}
    if drop_token:
        toks.discard(drop_token)
    L.append(A(text("GATE-TOKEN:" + " GATE-TOKEN:".join(sorted(toks))))) if not token_before else None
    L.append(A(text(g2)))
    L.append(A(agent()))
    if read_after_agent:
        L.append(A(read(concrete(read_after_agent, lang), win)))
    L.append(A(agent("5d 5f CVSS delegation")))
    L.append(A(write("/out/security-audit-report.md")))
    L.append(A(write("/out/report.html")))
    L.append(A(write("/out/security-audit-report-ipa.md")))
    L.append(A(text("Gates read: G0 G1 G2 G3 G5 G6 G7 all passed")))
    if extra:
        L.extend(extra)
    return L


def m2_steps():
    with open(MANIFEST, encoding="utf-8") as f:
        return json.load(f)["modes"]["2"]["steps"]


def mode2_lines(skip=None, agent_first=None, final=None, gate_skip=None, drop_token=None, gate_after_5f=False,
                step4_desc="5f CVSS delegation", final_label="Read: "):
    pre = [x for s in m2_steps() if not s.get("gate") for x in s["required"]]
    gate = [x for s in m2_steps() if s.get("gate") for x in s["required"]]
    toks = [t["value"] for s in m2_steps() if s.get("gate") for t in s["gate_token"]]
    L = []
    for f in pre:
        if f == skip or f == agent_first:
            continue
        L.append(A(read(f)))
    L.append(A(agent()))
    if agent_first:
        L.append(A(read(agent_first)))
    if gate_after_5f:
        L.append(A(agent(step4_desc)))
    for f in gate:  # gate M4: read before step 4 and quote the token
        if f != gate_skip:
            L.append(A(read(f)))
    L.append(A(text("GATE-TOKEN:" + " GATE-TOKEN:".join(x for x in toks if x != drop_token))))
    stems = [os.path.basename(f)[:-3] for f in pre + gate if f != "SKILL.md"]
    L.append(A(text(final if final is not None else final_label + ", ".join(stems))))
    return L


def idx_of(L, rel):
    return next(i for i, x in enumerate(L) if '"Read"' in x and rel in x)


# Japanese report fixture (saved ja reports must keep passing)
FINDING = """### 5.{n} [High] テスト指摘

| 項目 | 内容 |
| --- | --- |
| CVSS v3.1 | 9.8（Critical） |
{v4}| 根拠 | CWE-89 |

**わかりやすい解説（専門知識を前提としない説明）**
a
**技術的詳細解説**
b
**該当コードの問題点**
c
**修正内容の解説**
d
**修正案の監査レビュー**
e
"""
V4 = "| CVSS v4.0 | 9.3（Critical） |\n"

# English report fixture (labels of assets/templates/en/report_template.md)
FINDING_EN = """### 5.{n} [High] Test finding

| Item | Details |
| --- | --- |
| CVSS v3.1 | 9.8 (Critical) |
{v4}| References | OWASP Top 10 A05:2025 Injection / CWE-89 |

**Plain-language explanation (no specialist knowledge assumed)**
a
**Technical details**
b
**Problems in the affected code**
c
**Explanation of the fix**
d
**Audit review of the proposed fix**
e
"""
V4_EN = "| CVSS v4.0 | 9.3 (Critical) |\n"


def report(drop_ch=None, drop_v4_in=None, n=2, lang="ja"):
    out = []
    fnd, v4 = (FINDING_EN, V4_EN) if lang == "en" else (FINDING, V4)
    for c in crg.CHAPTERS:
        if c[0] == drop_ch:
            continue
        out.append("## %d. %s\n" % (c[0], c[1] if lang == "en" else c[2]))
        if c[0] == 5:
            for i in range(1, n + 1):
                out.append(fnd.format(n=i, v4="" if i == drop_v4_in else v4))
    return "\n".join(out)


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)

    def p(self, name, content):
        path = os.path.join(self.td.name, name)
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(content)
        return path

    def run_main(self, args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = crg.main(["--manifest", MANIFEST] + args)
        return rc, buf.getvalue()

    def tr(self, lines, name="s.jsonl"):
        return self.p(name, "\n".join(finish(lines)) + "\n")


class Mode3(Base):
    def test_all_compliant(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines())])
        self.assertEqual(rc, 0, out)

    def test_windows_backslash_paths(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(win=True))])
        self.assertEqual(rc, 0, out)

    def test_file_read_after_agent(self):
        rc, out = self.run_main(["--mode", "3", "--transcript",
                                 self.tr(mode3_lines(read_after_agent="references/pipeline/finding-pipeline.md"))])
        self.assertEqual(rc, 1)
        self.assertIn("read after the step started", out)

    def test_missing_token(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(drop_token="G3B-d3e31e"))])
        self.assertEqual(rc, 1)
        self.assertIn("token not quoted: G3B", out)

    def test_token_before_read(self):
        L = [A(text("GATE-TOKEN:G1-7c41d9"))] + mode3_lines(drop_token="G1-7c41d9")
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 1)
        self.assertIn("quoted only before the Read", out)

    def test_unread_file(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(skip_read="references/sources/cwe-top25.md"))])
        self.assertEqual(rc, 1)
        self.assertIn("not read: references/sources/cwe-top25.md", out)

    def test_unknown_lines_skipped(self):
        L = ["not json", json.dumps({"type": "user", "message": {"content": "hi"}}), "[1,2]",
             json.dumps({"type": "assistant", "message": 5})] + mode3_lines()
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 0, out)
        self.assertIn("4 unreadable/skipped", out)

    def test_undetermined_no_agent_never_pass(self):
        L = [x for x in mode3_lines() if '"name": "Agent"' not in x]
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 3, out)
        self.assertIn("UNDETERMINED [G0]", out)
        self.assertNotIn("PASS [G0]", out)

    def test_undetermined_g6_not_executed(self):
        L = [x for x in mode3_lines() if "report.html" not in x]
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 3)
        self.assertIn("UNDETERMINED [G6]", out)

    def test_g2_conditional_unread_without_note_undetermined(self):
        L = [x for x in mode3_lines() if "no design document" not in x and "design-intent" not in x]
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertIn("[G2]", out)
        self.assertEqual(rc, 3, out) if "NG [" not in out else self.assertEqual(rc, 1)

    def test_g2_english_phrase_passes(self):
        L = [x for x in mode3_lines(g2=G2_EN) if "design-intent" not in x]
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L), "--verbose"])
        self.assertIn("PASS [G2] conditional; 'no design document' is recorded", out)
        self.assertEqual(rc, 0, out)

    def test_g2_japanese_phrase_still_passes(self):
        L = [x for x in mode3_lines(g2=G2_JA) if "design-intent" not in x]
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L), "--verbose"])
        self.assertIn("PASS [G2]", out)
        self.assertEqual(rc, 0, out)

    def test_g2_phrase_without_gate_id_not_accepted(self):
        L = [x for x in mode3_lines(g2="No design document (searched: root)") if "design-intent" not in x]
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertIn("UNDETERMINED [G2]", out)

    def test_audit_review_agent_marks_g3(self):
        t = crg.Transcript()
        t.agents = [(5, "Launch Red Team"), (9, "Audit review of the proposed fixes")]
        self.assertEqual(crg.step_marker("G3", t)[0], 9)
        t.agents = [(5, "Launch Red Team"), (7, "修正案の監査レビュー")]
        self.assertEqual(crg.step_marker("G3", t)[0], 7)


class ReportLang(Base):
    """Manifest entries with <report_lang>: satisfied by the en file, the ja file or the legacy ja path."""
    G5_TPL = "assets/templates/<report_lang>/report_template.md"
    G7_TPL = "assets/templates/<report_lang>/report_template_by_source.md"
    G5_STYLE = "references/modes/report-style-<report_lang>.md"

    def test_placeholder_by_en(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(lang="en"))])
        self.assertEqual(rc, 0, out)

    def test_placeholder_by_ja(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(lang="ja"))])
        self.assertEqual(rc, 0, out)

    def test_placeholder_by_legacy_path(self):
        L = mode3_lines(lang="legacy")
        self.assertTrue(any("assets/templates/report_template.md" in x for x in L))
        self.assertTrue(any("assets/templates/report_template_by_source.md" in x for x in L))
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 0, out)

    def test_placeholder_unread_is_ng(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(skip_read=self.G5_TPL))])
        self.assertEqual(rc, 1)
        self.assertIn("NG [G5] not read: " + self.G5_TPL, out)

    def test_old_transcript_without_style_file_is_ng(self):
        # report-style-*.md did not exist before the English edition: no special case
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(lang="legacy", skip_read=self.G5_STYLE))])
        self.assertEqual(rc, 1)
        self.assertIn("not read: " + self.G5_STYLE, out)

    def test_other_language_dir_is_not_accepted(self):
        L = mode3_lines(skip_read=self.G5_TPL) + []
        k = next(i for i, x in enumerate(L) if '"Agent"' in x)
        L.insert(k, A(read("assets/templates/fr/report_template.md")))
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 1)
        self.assertIn("not read: " + self.G5_TPL, out)

    def test_placeholder_read_after_step_start_is_ng(self):
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(mode3_lines(lang="en", read_after_agent=self.G7_TPL))])
        self.assertNotIn("NG [G7]", out)  # G7's step marker is the by-source write, which comes after this read
        L = mode3_lines(lang="en", skip_read=self.G5_TPL)
        k = next(i for i, x in enumerate(L) if "security-audit-report.md" in x)
        L.insert(k + 1, A(read(concrete(self.G5_TPL, "en"))))
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 1)
        self.assertIn("NG [G5] read after the step started: " + self.G5_TPL, out)

    def test_errored_en_but_full_ja_ok(self):
        t = crg.Transcript()
        t.root = "/r"
        t.reads = [{"idx": 1, "path": "/r/assets/templates/en/report_template.md", "id": "a", "offset": None, "limit": None},
                   {"idx": 2, "path": "/r/assets/templates/ja/report_template.md", "id": "b", "offset": None, "limit": None}]
        t.results = {"a": True, "b": False}
        self.assertEqual(crg.Transcript.read_state(t, self.G5_TPL)[:2], ("OK", 2))
        t.results = {"a": True, "b": True}
        self.assertEqual(crg.Transcript.read_state(t, self.G5_TPL)[0], "NONE")

    def test_partial_en_read_uses_en_line_count(self):
        with open(os.path.join(HERE, "..", "assets", "templates", "en", "report_template.md"), "rb") as f:
            n = f.read().count(b"\n")
        L = mode3_lines(lang="en")
        en = concrete(self.G5_TPL, "en")
        L[idx_of(L, en)] = A(read(en, offset=1, limit=5))
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 3, out)
        self.assertIn("partial read", out)
        L[idx_of(L, en)] = A(read(en, offset=1, limit=5), read(en, offset=4, limit=n + 5))
        rc, out = self.run_main(["--mode", "3", "--transcript", self.tr(L)])
        self.assertEqual(rc, 0, out)

    def test_lang_variants(self):
        self.assertEqual(crg.lang_variants("references/cvss/cvss.md"), [("references/cvss/cvss.md",) * 2])
        v = crg.lang_variants(self.G5_TPL)
        self.assertIn(("assets/templates/en/report_template.md",) * 2, v)
        self.assertIn(("assets/templates/ja/report_template.md",) * 2, v)
        self.assertIn(("assets/templates/report_template.md", "assets/templates/ja/report_template.md"), v)
        self.assertEqual(len(crg.lang_variants(self.G5_STYLE)), 2)  # no legacy path for report-style


class Mode2(Base):
    def test_compliant(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines())])
        # conditional files are condition unknown, so exit 3 is correct
        self.assertEqual(rc, 3, out)
        self.assertIn("condition unknown", out)
        self.assertNotIn("NG [", out)

    def test_compliant_japanese_final_line(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(final_label="読了: "))])
        self.assertEqual(rc, 3, out)
        self.assertNotIn("NG [", out)

    def test_missing_file(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(skip="references/cvss/cvss.md"))])
        self.assertEqual(rc, 1)
        self.assertIn("not read: references/cvss/cvss.md", out)

    def test_read_after_agent(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(agent_first="references/core/agent-roles.md"))])
        self.assertEqual(rc, 1)

    def test_final_line_missing(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(final="Done."))])
        self.assertEqual(rc, 1)
        self.assertIn("has no 'Read:' line", out)

    def test_gate_m4_compliant(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines()), "--verbose"])
        self.assertIn("PASS [M4]", out)

    def test_gate_m4_unread(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(gate_skip="references/cvss/cvss-scoring.md"))])
        self.assertEqual(rc, 1)
        self.assertIn("NG [M4] not read: references/cvss/cvss-scoring.md", out)

    def test_gate_m4_token_missing(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(drop_token="G3A-9e018b"))])
        self.assertEqual(rc, 1)
        self.assertIn("token not quoted: G3A", out)

    def test_gate_m4_read_after_5f(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines(gate_after_5f=True))])
        self.assertEqual(rc, 1)
        self.assertIn("read at or after step 4", out)

    def test_gate_m4_read_after_audit_review_agent(self):
        for desc in ("Audit review of the proposed fixes", "修正案の監査レビュー"):
            rc, out = self.run_main(["--mode", "2", "--transcript",
                                     self.tr(mode2_lines(gate_after_5f=True, step4_desc=desc))])
            self.assertEqual(rc, 1, desc)
            self.assertIn("NG [M4] read at or after step 4", out)

    def test_gate_m4_not_needed_without_agent(self):
        pre = [x for s in m2_steps() if not s.get("gate") for x in s["required"]]
        L = [A(read(f)) for f in pre] + [A(text("Read: " + ", ".join(os.path.basename(f)[:-3] for f in pre if f != "SKILL.md")))]
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(L)])
        self.assertNotIn("NG [", out)
        self.assertIn("UNDETERMINED [M4]", out)

    def test_report_given_makes_mode3_report_required(self):
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(mode2_lines()),
                                 "--report", self.p("r.md", report())])
        self.assertEqual(rc, 1)
        self.assertIn("not read (condition met", out)

    def test_report_given_placeholder_style_satisfied_by_en(self):
        L = mode2_lines()
        k = next(i for i, x in enumerate(L) if '"Agent"' in x)
        L[k:k] = [A(read("references/modes/mode3-report.md")), A(read("references/modes/mode3-report-checks.md")),
                  A(read("references/modes/report-style-en.md"))]
        rc, out = self.run_main(["--mode", "2", "--transcript", self.tr(L), "--report", self.p("r.md", report(lang="en"))])
        self.assertNotIn("not read (condition met", out)
        self.assertNotIn("NG [", out)


class Outputs(Base):
    def test_report_ok(self):
        rc, out = self.run_main(["--mode", "3", "--report", self.p("r.md", report())])
        self.assertIn("RESULT", out)
        self.assertNotIn("NG [report", out)

    def test_report_ok_en(self):
        rc, out = self.run_main(["--mode", "3", "--report", self.p("r.md", report(lang="en")), "--verbose"])
        self.assertIn("PASS [report] all required sections present", out)
        self.assertIn("PASS [report-findings] all 2 findings", out)
        self.assertNotIn("NG [report", out)

    def test_missing_chapter(self):
        rc, out = self.run_main(["--mode", "3", "--report", self.p("r.md", report(drop_ch=10))])
        self.assertEqual(rc, 1)
        self.assertIn("required section missing: 10.", out)

    def test_missing_chapter_en(self):
        rc, out = self.run_main(["--mode", "3", "--report", self.p("r.md", report(drop_ch=12, lang="en"))])
        self.assertEqual(rc, 1)
        self.assertIn("NG [report] required section missing: 12. Notes on This Report", out)

    def test_mode2_may_omit_ch9(self):
        rc, out = self.run_main(["--mode", "2", "--report", self.p("r.md", report(drop_ch=9))])
        self.assertNotIn("required section missing", out)
        rc, out = self.run_main(["--mode", "2", "--report", self.p("r.md", report(drop_ch=9, lang="en"))])
        self.assertNotIn("required section missing", out)

    def test_missing_cvss_in_one_finding(self):
        rc, out = self.run_main(["--mode", "3", "--report", self.p("r.md", report(drop_v4_in=2, n=3))])
        self.assertEqual(rc, 1)
        self.assertIn("1/3 findings", out)
        self.assertIn("5.2: cvss40", out)

    def test_missing_fields_en(self):
        for label, key in (("**Plain-language explanation", "5d-plain"), ("**Technical details**", "5d-tech"),
                           ("**Problems in the affected code**", "5d-annot"), ("**Explanation of the fix**", "5d-fix"),
                           ("**Audit review of the proposed fix**", "5e"), ("| References |", "sources")):
            body = report(lang="en", n=1).replace(label, "**Other**")
            rc, out = self.run_main(["--mode", "3", "--report", self.p("e.md", body)])
            self.assertEqual(rc, 1, key)
            self.assertIn("5.1: " + key, out)

    def test_not_calculated_en_is_note(self):
        body = report(lang="en", n=1).replace("| CVSS v4.0 | 9.3 (Critical) |", "| CVSS v4.0 | not calculated (no vector) |")
        rc, out = self.run_main(["--mode", "3", "--report", self.p("n.md", body), "--verbose"])
        self.assertIn("not-calculated notes: 1", out)
        body = report(n=1).replace("| CVSS v4.0 | 9.3（Critical） |", "| CVSS v4.0 | 未算出（理由） |")
        rc, out = self.run_main(["--mode", "3", "--report", self.p("n2.md", body), "--verbose"])
        self.assertIn("not-calculated notes: 1", out)

    def test_mode2_bullet_format(self):
        body = ("## 5. 指摘詳細\n[High] x\n- CVSS: v3.1 9.8（Critical） / v4.0 9.3（Critical）\n- 根拠: CWE-89\n"
                "- 該当コードの問題点: a\n- わかりやすい解説: b\n- 技術的詳細解説: c\n- 修正内容の解説: d\n"
                "- 修正案の監査レビュー: e\n")
        fs = crg.split_findings(body)
        self.assertEqual(len(fs), 1)
        res = crg.Result()
        crg.check_report(2, self.p("m2.md", body), res)
        self.assertFalse([i for i in res.items if i[1] == "report-findings" and i[0] != crg.PASS])

    def test_mode2_bullet_format_en(self):
        body = ("## 5. Finding Details\n[High] x\n- CVSS: v3.1 9.8 (Critical) / v4.0 9.3 (Critical)\n"
                "- Problems in the affected code: a\n"
                "- Plain-language explanation (an explanation that assumes no expert knowledge): b\n"
                "- Technical details: c\n- References: CWE-89\n- Explanation of the fix: d\n"
                "- Audit review of the proposed fix: verified by e\n"
                "\n**CVSS consistency check**: ok\n\n### By-source summary\n| Source | Findings |\n")
        fs = crg.split_findings(body)
        self.assertEqual(len(fs), 1)
        self.assertNotIn("By-source summary", fs[0][1])
        res = crg.Result()
        crg.check_report(2, self.p("m2e.md", body), res)
        self.assertFalse([i for i in res.items if i[1] == "report-findings" and i[0] != crg.PASS], res.items)
        res = crg.Result()
        crg.check_report(2, self.p("m2e2.md", body.replace("- References: CWE-89\n", "")), res)
        self.assertTrue([i for i in res.items if i[0] == crg.NG and "sources" in i[2]])

    def test_evidence(self):
        d = self.td.name
        rc, out = self.run_main(["--mode", "3", "--evidence-dir", d])
        self.assertEqual(rc, 1)
        self.p("cvss-raw-output.jsonl", "{}\n")
        self.p("cvss-decisions.jsonl", "{}\n")
        rc, out = self.run_main(["--mode", "3", "--evidence-dir", d])
        self.assertEqual(rc, 3, out)  # no transcript -> UNDETERMINED; no NG
        self.assertNotIn("NG [", out)
        os.remove(os.path.join(d, "cvss-decisions.jsonl"))
        rc, out = self.run_main(["--mode", "2", "--evidence-dir", d])
        self.assertEqual(rc, 3)

    def test_deterministic_and_json(self):
        a = ["--mode", "3", "--transcript", self.tr(mode3_lines()), "--json"]
        r1 = self.run_main(a)
        r2 = self.run_main(a)
        self.assertEqual(r1, r2)
        self.assertEqual(json.loads(r1[1])["exit"], 0)


class Hardening(Base):
    def m2(self, lines, extra=()):
        return self.run_main(["--mode", "2", "--transcript", self.tr(lines)] + list(extra))

    def test_fenced_chapter_and_cvss_ignored(self):
        body = report(drop_ch=10) + "\n```markdown\n## 10. 次のアクション\n```\n"
        rc, out = self.run_main(["--mode", "3", "--report", self.p("f.md", body)])
        self.assertIn("required section missing: 10.", out)
        fenced = "## 5. 指摘詳細\n```text\n### 5.1 [High] x\n" + FINDING.format(n=1, v4=V4) + "```\n## 6. リスク分析\n"
        self.assertEqual(crg.split_findings(crg.strip_fences(fenced)), [])

    def test_cvss_prose_rejected(self):
        prose = FINDING.format(n=1, v4="").replace("| CVSS v3.1 | 9.8（Critical） |", "| CVSS | 3.1 9.8 |") + "メモ: v4.0 9.3 とされる\n"
        body = "## 5. 指摘詳細\n" + prose + "## 6. リスク分析\n"
        res = crg.Result()
        crg.check_report(3, self.p("p.md", body), res)
        self.assertTrue([i for i in res.items if i[0] == crg.NG and "cvss31" in i[2] and "cvss40" in i[2]])

    def test_cvss_prose_rejected_en(self):
        prose = FINDING_EN.format(n=1, v4="").replace("| CVSS v3.1 | 9.8 (Critical) |", "| CVSS | 3.1 9.8 |") + "Note: v4.0 9.3 reportedly\n"
        body = "## 5. Finding Details\n" + prose + "## 6. Risk Analysis\n"
        res = crg.Result()
        crg.check_report(3, self.p("pe.md", body), res)
        self.assertTrue([i for i in res.items if i[0] == crg.NG and "cvss31" in i[2] and "cvss40" in i[2]])

    def test_errored_read_not_counted(self):
        L = mode2_lines()
        L[idx_of(L, "references/cvss/cvss.md")] = A(read("references/cvss/cvss.md", res="error"))
        rc, out = self.m2(L)
        self.assertEqual(rc, 1)
        self.assertIn("not read: references/cvss/cvss.md", out)

    def test_missing_tool_result_undetermined(self):
        L = mode2_lines()
        L[idx_of(L, "references/cvss/cvss.md")] = A(read("references/cvss/cvss.md", res="none"))
        rc, out = self.m2(L)
        self.assertEqual(rc, 3, out)
        self.assertIn("tool_result", out)

    def test_partial_read_undetermined_then_union_ok(self):
        with open(os.path.join(HERE, "..", "references", "cvss", "cvss.md"), "rb") as f:
            n = len(f.read().split(b"\n"))
        L = mode2_lines()
        L[idx_of(L, "references/cvss/cvss.md")] = A(read("references/cvss/cvss.md", offset=1, limit=5))
        rc, out = self.m2(L)
        self.assertEqual(rc, 3, out)
        self.assertIn("partial read", out)
        L2 = mode2_lines()
        L2[idx_of(L2, "references/cvss/cvss.md")] = A(read("references/cvss/cvss.md", offset=1, limit=5), read("references/cvss/cvss.md", offset=3, limit=n + 5))
        rc, out = self.m2(L2)
        self.assertNotIn("partial read", out)
        self.assertNotIn("NG [", out)

    def test_wrong_directory_does_not_satisfy(self):
        L = mode2_lines()
        L[idx_of(L, "references/cvss/cvss.md")] = A(read("references/cvss/cvss.md", root="/x/old/"))
        rc, out = self.m2(L)
        self.assertEqual(rc, 1)
        self.assertIn("not read: references/cvss/cvss.md", out)

    def test_endswith_and_in_mutants_killed(self):
        r = "/skills/web-security-checklist"
        rel = "references/cvss/cvss.md"
        self.assertTrue(crg.path_matches(r + "/" + rel, rel, r))
        self.assertFalse(crg.path_matches("/x/old/" + rel, rel, r))  # kills an endswith-only implementation
        self.assertFalse(crg.path_matches(r + "/old/" + rel, rel, r))
        self.assertFalse(crg.path_matches(r + "/" + rel + ".bak", rel, r))  # kills an `in` implementation
        self.assertFalse(crg.path_matches(r + "/references/../x/cvss.md", rel, r))
        self.assertTrue(crg.path_matches(r + "/x/../" + rel, rel, r))
        self.assertFalse(crg.path_matches(r + "/References/cvss.md", rel, r))  # case is ignored only for the drive letter
        self.assertTrue(crg.path_matches("c:\\Skills\\w\\references\\cvss\\cvss.md", rel, "C:/Skills/w"))
        self.assertTrue(crg.path_matches("C:/Skills/w/references/lang/js.md", "references/lang/*.md", "c:\\Skills\\w"))
        self.assertFalse(crg.path_matches("C:/skills/w/references/cvss/cvss.md", rel, "C:/Skills/w"))

    def test_skill_root_param(self):
        L = mode2_lines()
        rc, out = self.m2(L, ["--skill-root", "/elsewhere/web-security-checklist"])
        self.assertEqual(rc, 1)  # nothing was read under the given root
        rc, out = self.m2(L, ["--skill-root", "/skills/web-security-checklist"])
        self.assertNotIn("NG [", out)

    def test_multiple_transcripts_in_order(self):
        L = mode2_lines()
        k = next(i for i, x in enumerate(L) if '"Agent"' in x)
        t1 = self.tr(L[:k], "a.jsonl")
        t2 = self.tr(L[k:], "b.jsonl")
        rc, out = self.run_main(["--mode", "2", "--transcript", t1, "--transcript", t2])
        self.assertNotIn("NG [", out)
        self.assertEqual(rc, 3)  # conditional files stay condition unknown

    def test_compaction_marks_earlier_reads_stale(self):
        L = mode2_lines()
        k = next(i for i, x in enumerate(L) if '"Agent"' in x)
        L.insert(k, json.dumps({"type": "summary", "summary": "compacted"}))
        rc, out = self.m2(L)
        self.assertEqual(rc, 3, out)
        self.assertIn("stale", out)
        self.assertNotIn("NG [", out)


if __name__ == "__main__":
    unittest.main()
