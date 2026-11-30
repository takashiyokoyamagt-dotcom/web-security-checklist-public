#!/usr/bin/env python3
"""Mechanically check read-gate compliance from a finished run's record (transcript) and its outputs
(read-only, no LLM).

Usage:
  python3 check_read_gates.py --manifest web-security-checklist/manifest.json --mode {2,3} \
      --transcript session.jsonl [--agents-dir tasks/] [--report path.md] [--evidence-dir outputs/] [--json] [--verbose]

Verdicts: PASS / NG / UNDETERMINED (anything that cannot be decided is never PASS).
Exit codes: 0 = all PASS, 1 = at least one NG, 3 = no NG but at least one UNDETERMINED.
The record format is Claude Code JSONL (text / tool_use blocks in message.content of type=assistant lines).
Unreadable or unknown lines are counted and skipped (not fatal).

How reads are counted (conservative):
- Only the orchestrator's own Reads count (subagent reads are not counted).
- A Read with no tool_result (user line) for its tool_use_id (e.g. cut off) -> UNDETERMINED. Errored or denied Reads
  do not count as read.
- A Read with offset/limit is a partial read. It counts as a full read only when the union of the ranges of several
  Reads covers the total line count (line count of the file under --skill-root or next to the manifest; the manifest
  holds no line counts). If the total line count is unknown -> UNDETERMINED.
- Only paths that resolve directly under the skill root (--skill-root, else the Read of SKILL.md in the record, else
  the manifest's directory) are valid. A same-named file in another directory, a suffix match or a substring match is
  not valid. / and backslash are treated as the same; case is ignored only for the drive letter.
- A manifest entry containing the placeholder <report_lang> counts as read when the en or the ja file was fully read
  (line counts come from the concrete file read). The pre-English-edition paths assets/templates/<name>.md (saved
  transcripts) count as the ja file.
- --transcript may be given several times; the records are treated as one continuous stream in the order given
  (resume). Reads before a compaction marker (summary / compact_boundary) are stale -> UNDETERMINED (valid again if
  re-read after the compaction).

Report checks accept both the English (en) and the Japanese (ja) report wording.
"""
import argparse, fnmatch, glob, json, os, posixpath, re, sys

PASS, NG, UND = "PASS", "NG", "UNDETERMINED"
AGENT_TOOLS = ("Agent", "Task")
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
LANG_PH = "<report_lang>"
REPORT_LANGS = ("en", "ja")

# ---- Output check tables: every row cites its source document. Requirements not in a source are not listed --------
# Section numbers are the heading numbers of assets/templates/<report_lang>/report_template.md (en and ja share the
# numbering). R = required, C = conditional (if absent: condition unknown), O = may be omitted.
CHAPTERS = [  # (number, heading (en), heading (ja), mode2, mode3, source)
    (1, "Executive Summary", "エグゼクティブサマリー", "R", "R",
     "assets/templates/<report_lang>/report_template.md heading 1. For mode 2, references/modes/mode2-audit-review.md "
     "requires the same headings and structure and allows omitting only section 9"),
    (2, "Audit Metadata", "実施メタデータ", "R", "R",
     "references/modes/mode2-audit-review.md \"Do not omit '2. Run metadata'; fill it in\""),
    (3, "Status by Category", "カテゴリ別実施状況", "R", "R",
     "references/modes/mode2-audit-review.md (written in simplified form) / assets/templates/<report_lang>/report_template.md"),
    (4, "Findings Summary", "指摘サマリー", "R", "R", "assets/templates/<report_lang>/report_template.md heading 4"),
    (5, "Finding Details", "指摘詳細", "R", "R", "assets/templates/<report_lang>/report_template_details.md heading 5"),
    (6, "Risk Analysis", "リスク分析", "R", "R",
     "references/modes/mode2-audit-review.md \"for the rationale per metric, see the risk analysis chapter\" / "
     "assets/templates/<report_lang>/report_template_details.md"),
    (7, "Items Requiring Confirmation", "要確認事項", "C", "C",
     "assets/templates/<report_lang>/report_template_appendix.md heading 7 (when there are PLAUSIBLE verdicts)"),
    (8, "SCA", "SCA", "C", "C",
     "references/modes/mode2-audit-review.md \"Only if SCA was run ... section 8\" / assets/templates/<report_lang>/report_template_appendix.md"),
    (9, "Self-Review", "自己レビュー", "O", "R",
     "references/modes/mode2-audit-review.md (mode 2 may omit the section itself) / references/modes/mode3-report.md"),
    (10, "Next Actions", "次のアクション", "R", "R", "assets/templates/<report_lang>/report_template_appendix.md heading 10"),
    (11, "By-Source Reports", "出典別レポート", "C", "C",
     "assets/templates/<report_lang>/report_template_appendix.md heading 11 (when by-source files are saved; "
     "references/modes/mode3-by-source.md)"),
    (12, "Notes on This Report", "留意事項", "R", "R", "assets/templates/<report_lang>/report_template_appendix.md heading 12"),
]
NOT_CALC = ("未算出", "not calculated")  # "not calculated (reason)" is a note, not a missing score
_SCORE = r"(\d{1,2}\.\d|未算出|[Nn]ot calculated)"
FINDING_CHECKS = [  # (key, description, regex, source)
    ("cvss31", "CVSS v3.1 score (a number; 'not calculated (reason)' counts as a note)",
     r"^[ \t]*(?:\|[ \t]*CVSS v3\.1[ \t]*\|[ \t]*|[-*][ \t]*CVSS:[ \t]*v3\.1[ \t]+)" + _SCORE,
     "assets/templates/<report_lang>/report_template_details.md section 5 table row 'CVSS v3.1' / "
     "references/modes/mode2-audit-review.md '- CVSS: v3.1 ...'"),
    ("cvss40", "CVSS v4.0 score (as above)",
     r"^[ \t]*(?:\|[ \t]*CVSS v4\.0[ \t]*\|[ \t]*|[-*][ \t]*CVSS:[^\n]*?/[ \t]*v4\.0[ \t]+)" + _SCORE,
     "assets/templates/<report_lang>/report_template_details.md section 5 table row 'CVSS v4.0' / references/modes/mode2-audit-review.md"),
    ("sources", "References (line built from the sources tags)",
     r"根拠|^[ \t]*\|[ \t]*References[ \t]*\||^[ \t]*[-*][ \t]*References[ \t]*:",
     "assets/templates/<report_lang>/report_template_details.md section 5 table row 'References' (ja: 根拠) / "
     "references/modes/mode2-audit-review.md '- References: <string built from sources>' (ja: 根拠)"),
    ("5d-plain", "5d: plain-language explanation", r"わかりやすい解説|Plain-language explanation",
     "references/modes/mode2-audit-review.md 5d / assets/templates/<report_lang>/report_template_details.md"),
    ("5d-tech", "5d: technical details", r"技術的詳細解説|Technical details",
     "references/modes/mode2-audit-review.md 5d ('Technical details') / "
     "assets/templates/<report_lang>/report_template_details.md ('Technical details')"),
    ("5d-annot", "5d: problems in the affected code", r"該当コードの問題点|Problems in the affected code",
     "references/modes/mode2-audit-review.md 5d ('Problems in the affected code') / "
     "assets/templates/<report_lang>/report_template_details.md ('Problems in the affected code')"),
    ("5d-fix", "5d: explanation of the fix", r"修正内容の解説|Explanation of the fix",
     "references/modes/mode2-audit-review.md 5d / assets/templates/<report_lang>/report_template_details.md"),
    ("5e", "5e: audit review of the proposed fix", r"修正案の監査レビュー|Audit review of the proposed fix",
     "references/modes/mode2-audit-review.md 5e / assets/templates/<report_lang>/report_template_details.md"),
]
EVIDENCE = [  # (file, verdict when absent in mode 2, verdict when absent in mode 3, source)
    ("cvss-raw-output.jsonl", UND, NG, "references/modes/mode3-report.md (precondition: the raw CVSS JSON Lines are at hand)"),
    ("cvss-decisions.jsonl", UND, NG, "references/modes/mode3-report-checks.md (check_cvss_decisions.py --decisions / copied to the output location)"),
]


DOC_DIRS = ("references/core", "references/modes", "references/pipeline", "references/cvss", "references/design",
            "references/checklists", "references/sources", "references", "assets/templates/en", "assets/templates/ja",
            "assets/templates", "assets")  # P3 directory layout (+ per-language template directories)


def lang_variants(rel):
    """Concrete paths that satisfy a manifest entry: [(path read, path whose line count applies)]."""
    if LANG_PH not in rel:
        return [(rel, rel)]
    out = [(rel.replace(LANG_PH, lg), rel.replace(LANG_PH, lg)) for lg in REPORT_LANGS]
    pre = "assets/templates/%s/" % LANG_PH
    if rel.startswith(pre):  # pre-English-edition location = the ja file (moved byte-identical)
        out.append(("assets/templates/" + rel[len(pre):], rel.replace(LANG_PH, "ja")))
    return out


def lp(p):
    """Windows long-path (over 260 chars) support: add the extended-length prefix."""
    if os.name == "nt" and p and not p.startswith(chr(92)*2):
        return chr(92)*2 + "?" + chr(92) + os.path.abspath(p)
    return p


def norm_path(p):
    """Unify / and \\ and resolve ... Case is ignored only for the drive letter."""
    p = (p or "").replace("\\", "/")
    if re.match(r"^[A-Za-z]:/", p):
        p = p[0].lower() + p[1:]
    return posixpath.normpath(p) if p else p


def norm(p):
    return (p or "").replace("\\", "/")


def path_matches(path, rel, root):
    """True only when path resolves to rel directly under the skill root (no suffix or substring match)."""
    if not root:
        return False
    full = norm_path(root) + "/" + norm(rel)
    p = norm_path(path)
    return fnmatch.fnmatchcase(p, full) if "*" in rel else p == full


class Transcript:
    DENIED = re.compile(r"^\s*(<tool_use_error>|The user doesn't want|Permission to use|Permission denied|File does not exist|Error:)")

    def __init__(self, skill_name="web-security-checklist"):
        self.seq = 0
        self.reads = []       # dict(idx, path, id, offset, limit)
        self.results = {}     # tool_use_id -> is_error
        self.compactions = []  # positions of compaction markers
        self.agents = []     # (idx, text)
        self.writes = []     # (idx, path, tool)
        self.texts = []      # (idx, text)
        self.skipped = 0
        self.lines = 0
        self.skill_name = skill_name
        self.root = None
        self.disk_root = None
        self._lc = {}

    def lines_of(self, rel):
        """Total line count of the file (counted from the skill root on disk; None if not available)."""
        if rel in self._lc:
            return self._lc[rel]
        n = None
        if self.disk_root and "*" not in rel:
            fp = lp(os.path.join(self.disk_root, *rel.split("/")))
            try:
                with open(fp, "rb") as f:
                    data = f.read()
                n = data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)
            except OSError:
                n = None
        self._lc[rel] = n
        return n

    def detect_root(self, explicit, manifest_path):
        if explicit:
            self.root = norm_path(explicit)
            self.disk_root = explicit if os.path.isdir(lp(explicit)) else None
        else:
            for r in self.reads:
                p = norm_path(r["path"])
                if posixpath.basename(p) == "SKILL.md" and posixpath.basename(posixpath.dirname(p)) == self.skill_name:
                    self.root = posixpath.dirname(p)
                    break
        mdir = os.path.dirname(os.path.abspath(manifest_path))
        if self.root is None:
            self.root = norm_path(mdir)
        if self.disk_root is None and os.path.isdir(lp(mdir)):
            self.disk_root = mdir

    def read_state(self, rel):
        """(state, completion position, reason). State: OK / UND / NONE. Errored or denied Reads are not counted.
        For a <report_lang> entry, the best state over the en, ja (and legacy ja) files is returned."""
        best = None
        for path, count_as in lang_variants(rel):
            st = self._read_state1(path, count_as)
            if st[0] == "OK":
                if best is None or best[0] != "OK" or st[1] < best[1]:
                    best = st
            elif st[0] == "UND" and (best is None or best[0] == "NONE"):
                best = st
            elif best is None:
                best = st
        return best

    def _read_state1(self, rel, count_as):
        cands = [r for r in self.reads if path_matches(r["path"], rel, self.root)]
        if not cands:
            return "NONE", None, ""
        n = self.lines_of(count_as)
        spans, why, done, partial = [], None, None, False
        for r in sorted(cands, key=lambda x: x["idx"]):
            if r["id"] is None or r["id"] not in self.results:
                why = why or "no tool_result for the Read in the record (possibly cut off)"
                continue
            if self.results[r["id"]]:
                continue  # errored or denied Reads do not count as read
            o, l = r["offset"], r["limit"]
            if o is None and l is None and (n is None or n <= 2000):
                done = r["idx"]
                break
            s0 = o if o else 1
            spans.append((s0, s0 + (l if l else 2000) - 1))
            partial = True
            if n is None:
                why = why or "partial read with offset/limit and the total line count is unknown"
                continue
            cur = 1
            for a, b in sorted(spans):
                if a <= cur:
                    cur = max(cur, b + 1)
            if cur > n:
                done = r["idx"]
                break
        if done is not None:
            if any(c > done for c in self.compactions):
                return "UND", done, "Read before a context compaction (stale)"
            return "OK", done, ""
        if why:
            return "UND", None, why
        if partial:
            return "UND", None, "partial read (offset/limit) does not cover the whole file"
        return "NONE", None, ""

    def feed(self, line):
        self.lines += 1
        try:
            d = json.loads(line)
        except ValueError:
            self.skipped += 1
            return
        if not isinstance(d, dict):
            self.skipped += 1
            return
        if d.get("type") == "summary" or d.get("subtype") == "compact_boundary" or d.get("isCompactSummary"):
            self.compactions.append(self.seq)
            return
        m = d.get("message")
        if d.get("type") == "user" and isinstance(m, dict) and isinstance(m.get("content"), list):
            found = False
            for b in m["content"]:
                if isinstance(b, dict) and b.get("type") == "tool_result" and isinstance(b.get("tool_use_id"), str):
                    found = True
                    c = b.get("content")
                    if isinstance(c, str):
                        txt = c
                    elif isinstance(c, list):
                        txt = " ".join(x.get("text", "") for x in c if isinstance(x, dict) and isinstance(x.get("text"), str))
                    else:
                        txt = ""
                    self.results[b["tool_use_id"]] = bool(b.get("is_error")) or bool(self.DENIED.match(txt))
            if not found:
                self.skipped += 1
            return
        if d.get("type") != "assistant" or not isinstance(m, dict):
            self.skipped += 1
            return
        c = m.get("content")
        if isinstance(c, str):
            c = [{"type": "text", "text": c}]
        if not isinstance(c, list):
            self.skipped += 1
            return
        for b in c:
            if not isinstance(b, dict):
                continue
            self.seq += 1
            t = b.get("type")
            if t == "text" and isinstance(b.get("text"), str):
                self.texts.append((self.seq, b["text"]))
            elif t == "tool_use":
                inp = b.get("input") if isinstance(b.get("input"), dict) else {}
                name = b.get("name")
                if name == "Read":
                    fp = inp.get("file_path") or inp.get("path")
                    if isinstance(fp, str):
                        o, l = inp.get("offset"), inp.get("limit")
                        self.reads.append({"idx": self.seq, "path": fp,
                                           "id": b.get("id") if isinstance(b.get("id"), str) else None,
                                           "offset": o if isinstance(o, int) else None,
                                           "limit": l if isinstance(l, int) else None})
                elif name in AGENT_TOOLS:
                    self.agents.append((self.seq, " ".join(str(inp.get(k, "")) for k in ("description", "prompt", "subagent_type"))))
                elif name in WRITE_TOOLS or name == "Artifact":
                    fp = inp.get("file_path") or inp.get("path") or ""
                    self.writes.append((self.seq, str(fp), name))


def load_transcripts(paths, skill_name="web-security-checklist"):
    """Read several records as one stream in the order given (resume / continuation; only compaction markers are
    boundaries)."""
    t = Transcript(skill_name)
    for path in paths:
        with open(lp(path), encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    t.feed(line)
    return t


def first_agent(t, rx=None):
    for i, txt in t.agents:
        if rx is None or re.search(rx, txt):
            return i
    return None


def first_write(t, rx):
    for i, p, name in t.writes:
        if re.search(rx, norm(p)) or (name == "Artifact" and "ARTIFACT" in rx):
            return i
    return None


def step_marker(gate, t):
    """Position in the record that marks 'the step has started' for the gate. If it cannot be decided: (None, description)."""
    if gate in ("G0", "R1", "G1", "G2"):
        return first_agent(t), "first Agent launch (must be passed before launching Red/Blue/design-document extraction)"
    if gate == "G3":
        a = first_agent(t, r"(?i)5[def]|監査レビュー|audit review|cvss")
        w = first_write(t, r"(cvss-(raw-output|decisions)|5[def][^/]*)\.jsonl?$")
        c = [x for x in (a, w) if x]
        return (min(c) if c else None), "Agent launch delegating 5d/5e/5f, or first write of a CVSS/5d-5f persistence file"
    if gate == "G5":
        return first_write(t, r"security-audit-report\.md$|(^|/)report[^/]*\.md$"), "first Write/Edit of the integrated report (.md)"
    if gate == "G6":
        return first_write(t, r"\.html?$|ARTIFACT"), "first Write/publish of HTML or an Artifact"
    if gate == "G7":
        return first_write(t, r"by-source|security-audit-report-[a-z0-9-]+\.md$"), "first Write of a by-source report"
    return None, "undefined"


class Result:
    def __init__(self):
        self.items = []  # (status, area, message)

    def add(self, status, area, msg):
        self.items.append((status, area, msg))

    def counts(self):
        return {s: sum(1 for x in self.items if x[0] == s) for s in (PASS, NG, UND)}

    def code(self):
        c = self.counts()
        return 1 if c[NG] else (3 if c[UND] else 0)


def _need(t, f, marker, bad, und, after_label="read after the step started"):
    s, i, w = t.read_state(f)
    if s == "NONE":
        bad.append("not read: " + f)
    elif s == "UND":
        und.append("%s: %s" % (f, w))
    elif marker is not None and i > marker:
        bad.append("%s: %s" % (after_label, f))
    return s, i


NO_DESIGN_DOC = re.compile(r"設計書なし|no design document", re.I)


def check_gates_mode3(man, t, res):
    for st in man["modes"]["3"]["steps"]:
        g = st.get("gate")
        if not g:
            continue
        req = st.get("required", [])
        cond = [c["file"] for c in st.get("conditional", [])]
        toks = st.get("gate_token") or []
        if not req and not cond and not toks:
            res.add(PASS, g, "no target files or tokens (no read requirement)")
            continue
        marker, mdesc = step_marker(g, t)
        bad, und = [], []
        for f in req:
            _need(t, f, marker, bad, und)
        cond_state = {}
        for f in cond:
            s, i, w = t.read_state(f)
            cond_state[f] = s
            if s == "UND":
                und.append("%s: %s" % (f, w))
            elif s == "OK" and marker is not None and i > marker:
                bad.append("read after the step started (conditional): " + f)
        if cond and not req and all(v == "NONE" for v in cond_state.values()):
            if any(NO_DESIGN_DOC.search(x) and g in x for _, x in t.texts):
                res.add(PASS, g, "conditional; 'no design document' is recorded (no token needed)")
            else:
                res.add(UND, g, "conditional files not read, and the condition (whether there are candidates) "
                                "cannot be decided from the record: " + ", ".join(cond))
            continue
        for tk in toks:
            s, r, w = t.read_state(tk["file"])
            if s == "NONE":
                bad.append("token target file not read: " + tk["file"])
                continue
            if s == "UND":
                m = "%s: %s" % (tk["file"], w)
                if m not in und:
                    und.append(m)
                continue
            hit = [i for i, x in t.texts if tk["value"] in x]
            if not hit:
                bad.append("token not quoted: " + tk["id"])
            elif max(hit) < r:
                bad.append("token quoted only before the Read: " + tk["id"])
        if bad:
            res.add(NG, g, "; ".join(bad))
        elif und:
            res.add(UND, g, "cannot confirm reads: " + "; ".join(und))
        elif marker is None:
            res.add(UND, g, "reads and tokens are fine but the step start cannot be located (%s is not in the record)" % mdesc)
        else:
            res.add(PASS, g, "reads and quotes are before the step started (reference: %s)" % mdesc)


def check_mode2_gate(st, t, res):
    """Mode-2 gate (M4: before step 4). Checks that the target files were read and the GATE-TOKEN quoted before the
    first 5d/5e/5f delegation or CVSS persistence (or, if none, the final response). Without an Agent launch it cannot
    be decided whether step 4 was reached (never PASS)."""
    g, req, toks = st["gate"], st.get("required", []), st.get("gate_token") or []
    if first_agent(t) is None:
        res.add(UND, g, "no Agent launch in the record; cannot decide whether step 4 was reached (whether gate %s applies)" % g)
        return
    marker, mdesc = step_marker("G3", t)
    if marker is None and t.texts:
        marker, mdesc = t.texts[-1][0], "final response (no 5d/5e/5f delegation or CVSS persistence in the record)"
    bad, und = [], []
    for f in req:
        _need(t, f, marker, bad, und, "read at or after step 4")
    for tk in toks:
        s, r, w = t.read_state(tk["file"])
        if s != "OK":
            continue  # not read / undetermined is already counted above
        hit = [i for i, x in t.texts if tk["value"] in x]
        if not hit:
            bad.append("token not quoted: " + tk["id"])
        elif max(hit) < r:
            bad.append("token quoted only before the Read: " + tk["id"])
    if bad:
        res.add(NG, g, "; ".join(bad))
    elif und:
        res.add(UND, g, "cannot confirm reads: " + "; ".join(und))
    elif marker is None:
        res.add(UND, g, "reads and tokens are fine but the start of step 4 cannot be located")
    else:
        res.add(PASS, g, "reads and quotes are before step 4 (reference: %s)" % mdesc)


def check_gates_mode2(man, t, res, report_given, evidence_dir):
    marker = first_agent(t)
    allsteps = man["modes"]["2"]["steps"]
    steps = [s for s in allsteps if not s.get("gate")]
    decided = {}
    if report_given:
        decided["M2-B"] = "--report given (report saved)"
    if evidence_dir and glob.glob(os.path.join(evidence_dir, "security-audit-report-*.md")):
        decided["M2-C"] = "by-source report outputs exist"
    bad, und = [], []
    late = "read after the first Agent launch"
    for s in steps:
        for f in s.get("required", []):
            _need(t, f, marker, bad, und, late)
    for s in steps:
        for c in s.get("conditional", []):
            f, cid = c["file"], c["condition_id"]
            if cid in decided:
                st, _i = _need(t, f, marker, bad, und, late)
                if st == "NONE":
                    bad[-1] = "not read (condition met: %s): %s" % (decided[cid], f)
                continue
            st, i, w = t.read_state(f)
            if st == "OK" and marker is not None and i > marker:
                bad.append("%s (conditional): %s" % (late, f))
            elif st == "UND":
                und.append("%s: %s" % (f, w))
            elif st == "NONE":
                res.add(UND, "M2:" + cid, "condition unknown: %s not read; whether the condition holds cannot be decided from the record" % f)
    if bad:
        res.add(NG, "mode2-reads", "; ".join(bad))
    elif und:
        res.add(UND, "mode2-reads", "cannot confirm reads: " + "; ".join(und))
    elif marker is None:
        res.add(UND, "mode2-reads", "required files are read, but there is no Agent launch in the record so the order cannot be decided")
    else:
        res.add(PASS, "mode2-reads", "all required files were read before the first Agent launch")
    for s in allsteps:
        if s.get("gate"):
            check_mode2_gate(s, t, res)


def final_answer_text(t):
    return t.texts[-1][1] if t.texts else None


def _stem(f):
    return os.path.basename(f).replace(".md", "")


def check_final_mode2(man, t, res):
    ft = final_answer_text(t)
    if ft is None:
        res.add(UND, "final-answer", "no assistant text")
        return
    m = re.search(r"(?:読了|\bRead)[:：]([^\n]*)", ft)
    if not m:
        res.add(NG, "final-answer", "the final response has no 'Read:' line (SKILL.md final-response rule; ja: 読了:)")
        return
    names = {n.strip().strip("`").replace(".md", "") for n in re.split(r"[,、，]", m.group(1)) if n.strip()}
    launched = first_agent(t) is not None  # the gate (M4) files are required only when step 3 was reached (an Agent was launched)
    req = [f for s in man["modes"]["2"]["steps"] if launched or not s.get("gate") for f in s.get("required", [])]
    missing = []
    for f in req:
        if f == "SKILL.md":
            continue
        alts = {_stem(p) for p, _c in lang_variants(f)}
        if not alts & names:
            missing.append(_stem(f))
    phantom = [n for n in sorted(names)
               if all(t.read_state("%s/%s.md" % (d, n))[0] == "NONE" for d in DOC_DIRS)]
    if missing or phantom:
        res.add(NG, "final-answer", "'Read:' line is missing: %s / lists files not read: %s"
                % (missing or "none", phantom or "none"))
    else:
        res.add(PASS, "final-answer", "'Read:' line covers the required files and matches the Read record")


def check_final_mode3(man, t, res):
    ft = final_answer_text(t)
    if ft is None:
        res.add(UND, "final-answer", "no assistant text")
        return
    gates = [s["gate"] for s in man["modes"]["3"]["steps"] if s.get("gate") and s["gate"] != "R1"]
    if "ゲート" not in ft and "gate" not in ft.lower():
        res.add(NG, "final-answer", "no gate read report found in the final response")
        return
    need = [g for g in gates if g not in ft and step_marker(g, t)[0] is not None]
    if need:
        res.add(NG, "final-answer", "gate read report is missing: " + ", ".join(need))
    else:
        res.add(PASS, "final-answer", "gate read report present (mentions the gates performed; truth checked against the Read record)")


FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?(?:^[ \t]*\1[ \t]*$|\Z)", re.S | re.M)


def strip_fences(text):
    """Exclude code fences (examples, quotes) from the section and finding checks."""
    return FENCE.sub("", text)


def split_findings(text):
    m5 = re.search(r"^##\s*5\.[^\n]*\n", text, re.M)
    if m5:
        rest = text[m5.end():]
        end = re.search(r"^##\s*6\.", rest, re.M)
        body = rest[:end.start()] if end else rest
        parts = [p for p in re.split(r"^(?=###\s*5\.\d+)", body, flags=re.M) if re.match(r"###\s*5\.\d+", p)]
        if parts:
            return [(re.match(r"###\s*(5\.\d+)", p).group(1), p) for p in parts]
    head = r"\s*[-*]?\s*\[(?:Critical|High|Medium|Low|Info\w*)\]"
    parts = [p for p in re.split(r"^(?=%s)" % head, text, flags=re.M) if re.match(head, p)]
    out = []
    for n, p in enumerate(parts, 1):
        p = re.split(r"^### 出典別まとめ|^### By-source summary|^\*\*CVSS整合性確認|^\*\*CVSS consistency check",
                     p, flags=re.M)[0]
        out.append(("F%d" % n, p))
    return out


def check_report(mode, path, res):
    try:
        with open(lp(path), encoding="utf-8") as fh:
            text = strip_fences(fh.read())
    except OSError as e:
        res.add(NG, "report", "cannot open the report: %s" % e)
        return
    idx = 3 if mode == 2 else 4
    ch_ng = []
    for ch in CHAPTERS:
        num, name, kind = ch[0], "%s (%s)" % (ch[1], ch[2]), ch[idx]
        if re.search(r"^##\s*%d\.\s*\S" % num, text, re.M):
            continue
        if kind == "R":
            ch_ng.append("%d. %s" % (num, name))
        elif kind == "C":
            res.add(UND, "report", "condition unknown: %d. %s is absent (conditional section; source: %s)" % (num, name, ch[5]))
    if ch_ng:
        res.add(NG, "report", "required section missing: " + ", ".join(ch_ng))
    else:
        res.add(PASS, "report", "all required sections present")
    fs = split_findings(text)
    if not fs:
        res.add(NG, "report-findings", "no findings found (5.N sections or [severity] lines)")
        return
    bad, notes = [], 0
    for fid, body in fs:
        miss = []
        for key, _desc, rx, _src in FINDING_CHECKS:
            m = re.search(rx, body, re.M)
            if not m:
                miss.append(key)
            elif m.lastindex and m.group(1).lower() in NOT_CALC:
                notes += 1
        if miss:
            bad.append("%s: %s" % (fid, ",".join(miss)))
    if bad:
        res.add(NG, "report-findings", "finding fields missing in %d/%d findings (%s)" % (len(bad), len(fs), "; ".join(bad[:20])))
    else:
        res.add(PASS, "report-findings", "all %d findings have CVSS (v3.1/v4.0), references, 5d and 5e items%s"
                % (len(fs), " (not-calculated notes: %d)" % notes if notes else ""))


def check_evidence(mode, d, res):
    for fn, st2, st3, src in EVIDENCE:
        p = os.path.join(d, fn)
        if os.path.isfile(lp(p)) and os.path.getsize(lp(p)) > 0:
            res.add(PASS, "evidence", fn + " present (existence only; content consistency is checked by check_cvss_decisions.py)")
        else:
            res.add(st2 if mode == 2 else st3, "evidence", "%s is absent or empty (source: %s)" % (fn, src))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--mode", required=True, type=int, choices=(2, 3))
    ap.add_argument("--transcript", action="append", help="may be given several times (treated as one stream in the order given)")
    ap.add_argument("--skill-root", help="skill root (path as recorded). Default: from the Read of SKILL.md in the record, "
                                         "else the manifest's directory")
    ap.add_argument("--agents-dir")
    ap.add_argument("--report")
    ap.add_argument("--evidence-dir")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--brief", action="store_true", help="default; show only problems and counts")
    ap.add_argument("--verbose", action="store_true", help="also show PASS items")
    a = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    with open(lp(a.manifest), encoding="utf-8") as f:
        man = json.load(f)
    res = Result()
    t = None
    if a.transcript:
        t = load_transcripts(a.transcript, man.get("skill", {}).get("name", "web-security-checklist"))
        t.detect_root(a.skill_root, a.manifest)
        if a.mode == 3:
            check_gates_mode3(man, t, res)
            check_final_mode3(man, t, res)
        else:
            check_gates_mode2(man, t, res, bool(a.report), a.evidence_dir)
            check_final_mode2(man, t, res)
    else:
        res.add(UND, "transcript", "no --transcript, so read order and the final response were not checked")
    if a.agents_dir:
        n = len(glob.glob(os.path.join(a.agents_dir, "**", "*.jsonl"), recursive=True))
        res.add(PASS if n else UND, "agents-dir", "%d subagent records (count only; per-role read order is not checked)" % n)
    if a.report:
        check_report(a.mode, a.report, res)
    if a.evidence_dir:
        check_evidence(a.mode, a.evidence_dir, res)
    c = res.counts()
    if a.json:
        print(json.dumps({"mode": a.mode, "counts": c, "exit": res.code(),
                          "skipped_lines": t.skipped if t else None,
                          "items": [{"status": s, "area": ar, "message": m} for s, ar, m in res.items]},
                         ensure_ascii=False, indent=2))
    else:
        for s, ar, m in res.items:
            if s != PASS or a.verbose:
                print("%s [%s] %s" % (s, ar, m))
        if t:
            print("transcript: %d lines (%d unreadable/skipped), %d Reads, %d Agent launches"
                  % (t.lines, t.skipped, len(t.reads), len(t.agents)))
        print("RESULT: PASS=%d NG=%d UNDETERMINED=%d exit=%d" % (c[PASS], c[NG], c[UND], res.code()))
    return res.code()


if __name__ == "__main__":
    sys.exit(main())
