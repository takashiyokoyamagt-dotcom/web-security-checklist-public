#!/usr/bin/env python3
"""Integrity check of the skill documents (SKILL.md, references/**/*.md, assets/**/*.md,
adapters/**/*.md). Standard library only.
Successor of the reproducible checks of the lost out-of-repo verify_phase2.py (as of HEAD 1a4d17d).
[1] Files: lower and upper size bounds (SIZE_RANGE; files not in the table use DEFAULT_SIZE_RANGE,
    and references/assets files not in the table are a WARN), an even number of code fences (```),
    BOM and CRLF are a WARN.
[2] G0 read budget (SKILL.md + the 5 required files must total at most G0_BUDGET).
[3] split:add/split:end: count, nesting, own line, spelling variants; line cap of the add blocks
    (total per file, marker lines included; ADD_LINE_CAPS); body text duplicated into an add block.
[4] SKILL.md frontmatter (---, name, description, closing ---).
[5] Gates: in SKILL.md the G0 list, the mode 2 required list and the gate list (compared with
    GATE_FILES); in mode3-full-audit.md the gate markers' set, order, mode3-only, files (compared
    with GATE_FILES) and key sentences; GATE-TOKEN lines' position, format, uniqueness, leaks and
    total (WARN); the key sentence at the top of each gate file. For conditional gates
    (CONDITIONAL_GATES; G2) also check the marker's `conditional`, "conditional" in SKILL.md, the
    final-response report line, the instruction to record "G2: no design document", and the mode 2
    conditional required file (d).
    Entries may contain `<report_lang>`; existence checks expand it to every REPORT_LANGS value and
    require all of the files to exist.
[6] References: paths starting with references/, assets/, scripts/, docs/ or adapters/ must exist
    (NG if missing; `<report_lang>` is expanded as in [5]); bare file names such as `name.md` must
    be found (WARN if not).
[7] Source versions: structure of references/sources/VERSIONS.json (checked by loading
    validate_versions from scripts/check_sources.py; not maintained twice), the confirmation date
    must match the "confirmed on" date in the body of the base file (confirmed_basis=human), the
    adopted-version string (adopted_text) must be in the body of the base references file, the CWE
    Top 25 ranking (adopted_detail.ranking) must match the order of the table in
    references/sources/cwe-top25.md, the referenced Cheat Sheet names (adopted_detail.referenced)
    must match the table in references/sources/owasp-cheatsheets.md, and the affects files must exist.
Each NG/WARN line starts with a [code] unique to the check (the self-test matches on the code).
Not reproduced: comparison with the pre-split body (range coverage; body = concatenated ranges +
EDIT). The EDIT list was lost and later revisions changed the body (docs/HISTORY.md section 39).
Replacing body text or deleting part of it is not detected (the lower size bound and the fence
parity catch only large losses of content).
After a change that exceeds an upper bound, confirm the measured size, update the table and record
it in HISTORY.
Exit code 0 = OK (also when there are only WARNs) / 1 = NG. --self-test runs on a temporary copy of
the current documents and confirms that the normal case is OK and that every break case is detected
with its expected code. Runs on Python 3.9+.
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata

ADD, END = "<!--split:add-->", "<!--split:end-->"
# Size (lower, upper) bounds in bytes. The lower bound only catches a large loss of content.
# Ranges re-measured for the English edition on 2026-11-27 (user approved): upper = measured +~10% rounded up to 100 B, lower = about half. Earlier per-file history: docs/HISTORY.md and git history of this file.
SIZE_RANGE = {
    "SKILL.md": (7700, 17100),  # 15501
    "references/core/agent-roles.md": (9200, 20400),  # 18478
    "references/core/handoff-files.md": (3500, 7800),  # 7082
    "references/modes/category-map.md": (1000, 2400),  # 2153
    "references/core/common-principles.md": (3100, 7000),  # 6353
    "references/cvss/cvss-scoring.md": (16700, 36900),  # 33525
    "references/cvss/cvss.md": (1400, 3200),  # 2878
    "references/sources/cwe-top25.md": (3100, 6900),  # 6237
    "references/sources/owasp-top10-2025.md": (2000, 4500),  # 4034
    "references/sources/owasp-api-top10-2023.md": (1500, 3500),  # 3124
    "references/sources/nist-sp800-63b-4.md": (3500, 7900),  # 7172
    "references/checklists/database/_index.md": (1400, 3200),  # 2862
    "references/checklists/database/sqli.md": (1200, 2700),  # 2411
    "references/checklists/database/access.md": (1000, 2400),  # 2172
    "references/checklists/database/data-protection.md": (1400, 3100),  # 2804
    "references/checklists/database/network-tls.md": (1400, 3200),  # 2904
    "references/checklists/database/logging.md": (1000, 2400),  # 2162
    "references/checklists/database/ops-requests.md": (1500, 3400),  # 3027
    "references/checklists/dependency-sca.md": (5000, 11100),  # 10072
    "references/design/design-intent.md": (2600, 5800),  # 5259
    "references/design/design-fields.md": (3100, 7100),  # 6380
    "references/design/design-audit.md": (5500, 12200),  # 11002
    "references/design/design-integrated.md": (4900, 11000),  # 9939
    "references/pipeline/finding-arbiter.md": (17000, 37500),  # 34087
    "references/pipeline/finding-final.md": (10100, 22300),  # 20227
    "references/pipeline/finding-pipeline.md": (6900, 15400),  # 13976
    "references/pipeline/fix-audit-strictness.md": (2800, 6300),  # 5670
    "references/sources/ipa-secure-website.md": (2400, 5400),  # 4836
    "references/modes/mode2-audit-review.md": (4500, 10100),  # 9164
    "references/modes/mode3-by-source.md": (4300, 9700),  # 8793
    "references/modes/mode3-full-audit.md": (8600, 19000),  # 17223
    "references/modes/mode3-html.md": (6600, 14800),  # 13381
    "references/modes/mode3-report.md": (10000, 22100),  # 20027
    "references/modes/report-style-ja.md": (1700, 3800),  # 3452
    "references/modes/report-style-en.md": (2600, 5900),  # 5314
    "references/sources/owasp-cheatsheets.md": (700, 1700),  # 1518
    "references/checklists/principles.md": (7000, 15600),  # 14122
    "references/sources/source-versions.md": (5600, 12400),  # 11236
    "assets/templates/ja/report_template.md": (19200, 42500),  # 38598
    "assets/templates/en/report_template.md": (19300, 42600),  # 38638
    "assets/templates/ja/report_template_by_source.md": (6700, 14900),  # 13481
    "assets/templates/en/report_template_by_source.md": (6300, 14000),  # 12720
    "adapters/README.md": (700, 1800),  # 1597
    "adapters/claude-code/README.md": (200, 700),  # 558
    "adapters/copilot/README.md": (1700, 4000),  # 3595
    "adapters/copilot/github-com/instructions.md": (2000, 4500),  # 4087
    "adapters/copilot/vscode/SKILL-copilot.md": (2800, 6200),  # 5608
    "adapters/gh-aw/README.md": (2000, 4500),  # 4044
    "adapters/gh-aw/workflows/wsc-full-audit.md": (2000, 4500),  # 4085
    "adapters/gh-aw/workflows/wsc-pr-review.md": (2000, 4500),  # 4054
}
DEFAULT_SIZE_RANGE = (0, 20000)  # files not in the table (the old verify's "others 20,000 B")
UNLISTED_OK = "references/lang/"  # no WARN when missing from the table (the default range is enough)
# G0 (read at mode 3 start): SKILL.md + the 5 required files. Upper bound as in the old verify
G0_FILES = (
    "SKILL.md",
    "references/modes/mode3-full-audit.md",
    "references/pipeline/finding-pipeline.md",
    "references/pipeline/fix-audit-strictness.md",
    "references/cvss/cvss.md",
    "references/core/common-principles.md",
)
# 66,000 -> 67,800: pointers for S1 gate G2 (SKILL.md, mode3-full-audit.md, finding-pipeline.md;
# the total before the change was 65,601 and G2 added about 1,870 B). The rule bodies live outside
# G0 in references/design/design-intent.md and design-fields.md. Measured 67,472 + about 330 B margin.
# Shortening existing sentences to fit was rejected because it drops rules or reasons (R0 findings).
G0_BUDGET = 61592  # measured G0 total (English edition, API Top 10, 800-63B-4: 2026-11-27; fixes-3: 2026-11-30)
MODE2_FILES = (
    "references/modes/mode2-audit-review.md",
    "references/pipeline/finding-pipeline.md",
    "references/pipeline/fix-audit-strictness.md",
    "references/cvss/cvss.md",
    "references/core/common-principles.md",
    "references/core/agent-roles.md",
)
# Mode 2 gate M4 (before step 4; moved out of the required files in P6). Compared with the
# "Deferred load (gate M4" line of SKILL.md
MODE2_GATE_FILES = (
    "references/pipeline/finding-arbiter.md",
    "references/pipeline/finding-final.md",  # P6 part 2: 5d-5f split off from finding-arbiter.md
    "references/cvss/cvss-scoring.md",
)
MODE2_GATE_KEY = "Deferred load (gate M4"
# Gates and their files (in marker order; R1 has no files). Compared with both SKILL.md and the
# gate markers. `<report_lang>` is the report-language placeholder (see REPORT_LANGS)
GATE_FILES = {
    "R1": (),
    "G1": ("references/core/agent-roles.md", "references/core/handoff-files.md"),
    "G2": ("references/design/design-intent.md",),  # conditional (CONDITIONAL_GATES)
    "G3": (
        "references/pipeline/finding-arbiter.md",
        "references/pipeline/finding-final.md",
        "references/cvss/cvss-scoring.md",
        "references/checklists/principles.md",
        "references/sources/ipa-secure-website.md",
        "references/sources/cwe-top25.md",
        "references/sources/owasp-cheatsheets.md",
        "references/checklists/dependency-sca.md",
    ),
    "G5": (
        "references/modes/mode3-report.md",
        "assets/templates/<report_lang>/report_template.md",
        "references/modes/report-style-<report_lang>.md",
    ),
    "G6": ("references/modes/mode3-html.md",),
    "G7": ("references/modes/mode3-by-source.md", "assets/templates/<report_lang>/report_template_by_source.md"),
}
GATE_ORDER = tuple(GATE_FILES)
LANG_PH = "<report_lang>"  # placeholder in gate/required/reference paths
REPORT_LANGS = ("en", "ja")  # every expansion of LANG_PH must exist
# Conditional gates: read only when the condition holds (a design document was found). Otherwise
# they may stay unread and "G2: no design document" is recorded. The marker carries `conditional`
CONDITIONAL_GATES = ("G2",)
NONE_PHRASE = (
    "G2: no design document (searched:"  # recorded as "G2: no design document (searched: <search>, 0 candidates)"
)
FILE_GATES = GATE_ORDER[1:]  # gates that have a file list in SKILL.md
GATE_DOC = "references/modes/mode3-full-audit.md"
# Line caps of the add blocks (total per file, marker lines included; counted as in the old
# verify's CAP). Measured on 2026-10-09 + 4 lines. Files not in the table have no add blocks (0)
ADD_LINE_CAPS = {
    "SKILL.md": 73,  # 69
    "references/core/agent-roles.md": 9,  # 5
    "references/design/design-intent.md": 9,  # 5
    "references/core/common-principles.md": 8,  # 4 (P6: term table made one line; measured + 4)
    "references/cvss/cvss-scoring.md": 24,  # 20 (P6: term table made one line; measured + 4)
    "references/cvss/cvss.md": 9,  # 5 (P6; measured + 4)
    "references/pipeline/finding-arbiter.md": 44,  # 40 (P6 part 2: add blocks moved to finding-final.md; measured + 4)
    "references/pipeline/finding-pipeline.md": 10,  # 6 (P6 part 2: term table made one line; measured + 4)
    "references/pipeline/fix-audit-strictness.md": 9,  # 5 (P6; measured + 4)
    "references/checklists/dependency-sca.md": 8,  # 4 (finding-precision; measured + 4)
    "references/modes/mode2-audit-review.md": 13,  # 9 (P6; measured + 4)
    "references/modes/mode3-by-source.md": 10,  # 6 (P6; measured + 4)
    "references/modes/mode3-full-audit.md": 35,  # 31 (P6 part 2: term table made one line; measured + 4)
    "references/pipeline/finding-final.md": 36,  # 32 (new in P6 part 2; measured + 4)
    "references/modes/mode3-html.md": 11,  # 7 (P6; measured + 4)
    "references/modes/mode3-report.md": 24,  # 20 (P6: term table made one line; measured + 4; finding-precision measured 25 kept within cap)
}
DEFAULT_ADD_LINE_CAP = 0
DUP_MIN = 20  # an add-block line of at least this many characters identical to a body line is a duplicate
# Files with a GATE-TOKEN line and their gate (G3: finding-arbiter has G3A, finding-final G3F, cvss-scoring G3B)
TOKEN_FILES = {
    "references/core/agent-roles.md": "G1",
    "references/design/design-intent.md": "G2",
    "references/pipeline/finding-arbiter.md": "G3",
    "references/pipeline/finding-final.md": "G3",
    "references/cvss/cvss-scoring.md": "G3",
    "references/modes/mode3-report.md": "G5",
    "references/modes/mode3-html.md": "G6",
    "references/modes/mode3-by-source.md": "G7",
}
GATE_TOKEN_LINES = 14  # number of lines containing GATE-TOKEN under references/ (sum of grep -rc)
SKILL_NAME = "web-security-checklist"
TOKEN_RE = re.compile(r"GATE-TOKEN:(G\d)([A-Z]?)-([0-9a-f]{6})")
GATE_RE = re.compile(r"<!--gate:(\S+)((?: \S+)*?)-->")
# a path segment may be the report-language placeholder
PATH_RE = re.compile(
    r"(?<![\w./-])((?:references|assets|scripts|docs|adapters)/(?:[\w.-]|<report_lang>)+"
    r"(?:/(?:[\w.-]|<report_lang>)+)*\.(?:md|py|sh|txt|json))(?!\w)",
    re.ASCII,
)
BARE_RE = re.compile(r"`([\w.-]+\.(?:md|py|sh))`", re.ASCII)
BARE_DIRS = ("", "references", "references/lang", "references/core", "references/modes", "references/pipeline",
             "references/cvss", "references/design", "references/checklists", "references/checklists/database",
             "references/sources",
             "assets", "assets/templates", "assets/templates/en", "assets/templates/ja", "scripts", "docs")
BARE_SKIP = "references/lang/"  # documents with code examples of the target app (settings.py etc.)
# Artifacts created at run time (need not exist in the skill; NOTES.md is BUILDER's notes: S1-4)
RUNTIME_RE = re.compile(r"security-audit-report[\w-]*\.md|5b-pair-table\.md|NOTES\.md")
# Codes reported as WARN (all others are NG)
WARN_CODES = ("size-unlisted", "size-gone", "bom", "crlf", "tok-total", "ref-bare")
# Gate list line of SKILL.md: "- G1 (before step 1): ..." (the parenthesis may nest one level)
GATE_LINE_RE = re.compile(r"- (G\d) \(((?:[^()]|\([^()]*\))*)\): (.+)$")


def expand_lang(rel: str) -> list[str]:
    """Concrete paths of rel: one per REPORT_LANGS value when it contains LANG_PH, else [rel]"""
    if LANG_PH not in rel:
        return [rel]
    return [rel.replace(LANG_PH, lg) for lg in REPORT_LANGS]


def targets(root: str) -> list[str]:
    """Relative paths of the checked files (docs/ and evals/ are not checked)"""
    out = ["SKILL.md"] if os.path.isfile(os.path.join(root, "SKILL.md")) else []
    for pat in (("references", "**", "*.md"), ("assets", "**", "*.md"), ("adapters", "**", "*.md")):
        for f in sorted(glob.glob(os.path.join(root, *pat), recursive=True)):
            out.append(os.path.relpath(f, root).replace(os.sep, "/"))
    return out


def load(root: str, ng: list[str], warn: list[str]):
    """Return (sizes, lines). BOM and CRLF are a WARN; the checks use the lines without them"""
    sizes: dict[str, int] = {}
    texts: dict[str, list[str]] = {}
    for rel in targets(root):
        try:
            with open(os.path.join(root, rel), "rb") as f:
                raw = f.read()
        except OSError as e:
            ng.append(f"[read] cannot read {rel} ({e})")
            continue
        sizes[rel] = len(raw)
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            ng.append(f"[utf8] {rel} is not valid UTF-8")
            continue
        if s.startswith("﻿"):
            warn.append(f"[bom] {rel} starts with a BOM")
            s = s[1:]
        if "\r\n" in s:
            warn.append(f"[crlf] {rel} has CRLF line endings")
            s = s.replace("\r\n", "\n")
        texts[rel] = s.split("\n")
    return sizes, texts


def marker_key(ln: str) -> str:
    """For comparing spelling variants: NFKC, lowercase, no whitespace"""
    return re.sub(r"\s", "", unicodedata.normalize("NFKC", ln)).casefold()


def blocks(lines: list[str]) -> tuple[list[tuple[int, int]], list[str]]:
    """Add blocks [(start line, end line)] (1-based, marker lines included) and structure errors"""
    out: list[tuple[int, int]] = []
    err: list[str] = []
    start = None
    for i, ln in enumerate(lines, 1):
        s = ln.strip()
        if s == ADD:
            if start is not None:
                err.append(f"[marker-nest] L{i}: nested split:add (L{start} not closed)")
            start = i
        elif s == END:
            if start is None:
                err.append(f"[marker-orphan] L{i}: split:end without a matching split:add")
            else:
                out.append((start, i))
                start = None
        elif marker_key(ln) in (ADD, END):
            err.append(f"[marker-variant] L{i}: spelling variant of a split: marker ({s[:30]})")
        elif "<!--split:" in marker_key(ln):
            err.append(
                f"[marker-inline] L{i}: split: marker not on its own line, or unknown"
            )
    if start is not None:
        err.append(f"[marker-unclosed] L{start}: split:add is not closed")
    n_add = sum(1 for ln in lines if ln.strip() == ADD)
    n_end = sum(1 for ln in lines if ln.strip() == END)
    if n_add != n_end:
        err.append(
            f"[marker-count] split:add and split:end counts differ ({n_add}/{n_end})"
        )
    return out, err


def inside(bl: list[tuple[int, int]], i: int) -> tuple[int, int] | None:
    for s, e in bl:
        if s <= i <= e:
            return (s, e)
    return None


def norm(s: str) -> str:
    return " ".join(s.split())


def file_check(sizes, texts, root, ng, warn, info):
    for rel, n in sizes.items():
        lo, hi = SIZE_RANGE.get(rel, DEFAULT_SIZE_RANGE)
        mark = "  <- out of range" if not lo <= n <= hi else ""
        info.append(f"  {rel}: {n:,} / {lo:,}-{hi:,} (margin {hi - n:,}){mark}")
        if n > hi:
            ng.append(f"[size-max] {rel} is {n:,} B (exceeds the upper bound {hi:,} B by {n - hi:,} B)")
        if n < lo:
            ng.append(f"[size-min] {rel} is {n:,} B (below the lower bound {lo:,} B; content lost?)")
        if rel not in SIZE_RANGE and not rel.startswith(UNLISTED_OK):
            warn.append(f"[size-unlisted] {rel} is not in the size table (table not updated)")
    for rel in SIZE_RANGE:
        if rel not in sizes:
            warn.append(f"[size-gone] {rel} in the size table does not exist (table not updated, or file lost)")
    for rel, lines in texts.items():
        k = sum(1 for ln in lines if ln.lstrip().startswith("```"))
        if k % 2:
            ng.append(f"[fence] {rel} has {k} code fence (```) lines (odd)")


def g0_check(sizes, texts, root, ng, warn, info):
    tot = 0
    for rel in G0_FILES:
        if rel not in sizes:
            ng.append(f"[g0-missing] {rel} does not exist (cannot compute the budget)")
        tot += sizes.get(rel, 0)
    info.append(f"  total {tot:,} / limit {G0_BUDGET:,} (margin {G0_BUDGET - tot:,})")
    parts = [f"{os.path.basename(r)} {sizes.get(r, 0):,}" for r in G0_FILES]
    info.append("  breakdown: " + ", ".join(parts))
    m2 = sum(sizes.get(r, 0) for r in MODE2_FILES)
    m4 = sum(sizes.get(r, 0) for r in MODE2_GATE_FILES)
    info.append(f"  for reference: mode 2 required {len(MODE2_FILES)} files {m2:,}, gate M4 {m4:,} (no limit)")
    if tot > G0_BUDGET:
        ng.append(f"[g0-budget] read budget exceeded {tot:,} B > {G0_BUDGET:,} B")


def marker_check(sizes, texts, root, ng, warn, info):
    body: dict[str, tuple[str, int]] = {}
    adds: list[tuple[str, int, str]] = []
    for rel, lines in texts.items():
        bl, err = blocks(lines)
        for m in err:
            ng.append(m.replace("] ", f"] {rel} ", 1))
        tot = sum(e - s + 1 for s, e in bl)
        cap = ADD_LINE_CAPS.get(rel, DEFAULT_ADD_LINE_CAP)
        if bl or rel in ADD_LINE_CAPS:
            info.append(f"  {rel}: blocks {len(bl)} lines {tot} / cap {cap}")
        if tot > cap:
            ng.append(f"[add-cap] {rel} add blocks have {tot} lines, over the cap {cap}")
        for i, ln in enumerate(lines, 1):
            s = norm(ln)
            if s in (ADD, END) or not s:
                continue
            if inside(bl, i):
                adds.append((rel, i, s))
            else:
                body.setdefault(s, (rel, i))
    for rel, i, s in adds:
        if len(s) >= DUP_MIN and s in body:
            r2, i2 = body[s]
            ng.append(
                f"[add-dup] {rel} L{i}: add-block line is identical to the body ({r2} L{i2})"
            )


def front_check(sizes, texts, root, ng, warn, info):
    """SKILL.md frontmatter: leading ---, name, non-empty description, closing ---"""
    lines = texts.get("SKILL.md")
    if lines is None:
        return
    if not lines or lines[0].strip() != "---":
        ng.append("[fm-open] line 1 of SKILL.md is not ---")
        return
    keys: dict[str, list[str]] = {}
    cur = None
    for i, ln in enumerate(lines[1:], 2):
        if ln.strip() == "---":
            break
        m = re.match(r"([A-Za-z_][\w-]*):(.*)$", ln)
        if m:
            cur = m.group(1)
            keys[cur] = [m.group(2).strip()]
        elif ln.startswith((" ", "\t")) and cur:
            keys[cur].append(ln.strip())
        elif ln.strip():
            ng.append(f"[fm-close] SKILL.md has no closing --- (L{i} is not YAML)")
            return
    else:
        ng.append("[fm-close] SKILL.md has no closing ---")
        return
    name = keys.get("name", [""])[0].strip("'\"")
    info.append(f"  name: {name}, description: {len(keys.get('description', []))} lines")
    if name != SKILL_NAME:
        ng.append(f"[fm-name] SKILL.md name is {name!r} (expected {SKILL_NAME})")
    desc = [
        x for x in keys.get("description", []) if x not in ("", ">", ">-", "|", "|-")
    ]
    if not desc:
        ng.append("[fm-desc] SKILL.md description is empty or missing")


def path_list(lines: list[str], key: str) -> tuple[int | None, list[str]] | None:
    """N of "the following N files" on the line containing key, and the following "1. `path`" items"""
    for i, ln in enumerate(lines):
        if key in ln:
            m = re.search(r"the following (\d+) files", ln)
            items = []
            for x in lines[i + 1 :]:
                m2 = re.match(r"\d+\. `([^`]+)`", x)
                if not m2:
                    break
                items.append(m2.group(1))
            return (int(m.group(1)) if m else None), items
    return None


def skill_lists(skill, root, ng, info):
    """Check SKILL.md's G0 list, mode 2 required list, gate list and split structure; return {gate: files}"""
    for key, label, want in (
        ("Required files (G0", "G0", G0_FILES[1:]),
        ("Required files (mode 2", "mode 2", MODE2_FILES),
    ):
        got = path_list(skill, key)
        if got is None:
            ng.append(f"[list-none] SKILL.md has no {label} required list ({key})")
            continue
        n, items = got
        info.append(f"  SKILL.md {label} required: {len(items)} files (heading count {n})")
        if n != len(items):
            ng.append(
                f"[list-count] {label} required says \"the following {n} files\" but the list has {len(items)}"
            )
        if sorted(items) != sorted(want):
            miss = [x for x in want if x not in items]
            extra = [x for x in items if x not in want]
            ng.append(f"[list-content] {label} required list differs (missing {miss}, extra {extra})")
        elif tuple(items) != tuple(want):
            ng.append(f"[list-order] {label} required list is in the wrong order ({items})")
    gates: dict[str, list[str]] = {}
    order = []
    for ln in skill:
        m = GATE_LINE_RE.match(ln)
        if m:
            order.append(m.group(1))
            if (m.group(1) in CONDITIONAL_GATES) != ("conditional" in m.group(2)):
                ng.append(
                    f"[gate-cond] SKILL.md {m.group(1)}: \"conditional\" in the parenthesis is wrong"
                )
            if m.group(1) in gates:
                ng.append(f"[gate-dup] SKILL.md gate list has {m.group(1)} twice")
            files = re.findall(r"`((?:references|assets)/[^`]+)`", m.group(3))
            gates[m.group(1)] = files
    if tuple(order) != FILE_GATES:
        ng.append(f"[gate-order] SKILL.md gate list is {order} (expected {FILE_GATES})")
    for g, files in gates.items():
        info.append(f"  SKILL.md {g}: {len(files)} files")
        if tuple(files) != GATE_FILES.get(g):
            ng.append(f"[gate-files] SKILL.md {g} list differs from GATE_FILES ({files})")
    rep_line = next((x for x in skill if "one line per gate" in x), "")
    if NONE_PHRASE not in rep_line:
        ng.append(
            f"[gate-cond-report] SKILL.md final-response report line lacks \"{NONE_PHRASE}\""
        )
    if not any(
        re.match(r"\(d\) ", x) and "references/design/design-intent.md" in x for x in skill
    ):
        ng.append(
            "[m2-cond] SKILL.md mode 2 conditional required file (d) lacks design-intent.md"
        )
    for ln in skill:
        m = re.match(r"- (\d+) files \((.+)\)\s*$", ln)
        if m:
            k = len([x for x in m.group(2).split(",") if x.strip()])
            if int(m.group(1)) != k:
                ng.append(
                    f"[split-count] split structure says \"{m.group(1)} files\" but lists {k}"
                )
    m4 = [x for x in skill if x.startswith("**" + MODE2_GATE_KEY)]
    if len(m4) != 1:
        ng.append(f"[m2-gate] SKILL.md has {len(m4)} lines for mode 2 gate M4 ({MODE2_GATE_KEY})")
    else:
        got = tuple(re.findall(r"`((?:references|assets)/[^`]+)`", m4[0]))
        if got != MODE2_GATE_FILES:
            ng.append(f"[m2-gate] SKILL.md gate M4 list differs from MODE2_GATE_FILES ({list(got)})")
        elif "GATE-TOKEN:" not in m4[0]:
            ng.append("[m2-gate] SKILL.md gate M4 line does not say to quote the GATE-TOKEN: lines")
    for rel in sorted({x for fs in gates.values() for x in fs} | set(MODE2_FILES) | set(MODE2_GATE_FILES)):
        for p in expand_lang(rel):
            if not os.path.isfile(os.path.join(root, p)):
                ng.append(f"[gate-exist] SKILL.md required/gate file {p} does not exist (entry {rel})")
    return gates


def marker_gates(doc, ng, info):
    """Gate markers of mode3-full-audit.md (set, order, mode3-only, files, key sentence)"""
    bl, _ = blocks(doc)
    found: list[tuple[str, int, list[str], list[str]]] = []
    for i, ln in enumerate(doc, 1):
        for m in GATE_RE.finditer(ln):
            attrs = m.group(2).split()
            files = []
            for a in attrs:
                if a.startswith("files="):
                    files = [x for x in a[len("files=") :].split(",") if x]
            found.append((m.group(1), i, attrs, files))
    names = [g for g, _, _, _ in found]
    info.append(f"  {GATE_DOC} gate markers: {' '.join(names)}")
    if sorted(set(names)) != sorted(GATE_ORDER) or len(names) != len(set(names)):
        miss = [g for g in GATE_ORDER if g not in names]
        dup = sorted({g for g in names if names.count(g) > 1})
        extra = [g for g in names if g not in GATE_ORDER]
        ng.append(
            f"[gm-set] gate markers differ (missing {miss}, duplicate {dup}, extra {extra})"
        )
    elif tuple(names) != GATE_ORDER:
        ng.append(f"[gm-order] gate marker order is {names} (expected {GATE_ORDER})")
    for g, i, attrs, files in found:
        if "mode3-only" not in attrs:
            ng.append(f"[gm-mode3] L{i}: {g} marker lacks mode3-only")
        if (g in CONDITIONAL_GATES) != ("conditional" in attrs):
            ng.append(f"[gm-cond] L{i}: {g} marker has the wrong presence of conditional")
        b = inside(bl, i)
        if not b:
            ng.append(f"[gm-outside] L{i}: {g} marker is outside an add block")
        key = "[R1" if g == "R1" else f"[Gate {g}"
        if not b or not any(key in x for x in doc[b[0] - 1 : b[1]]):
            ng.append(
                f"[gm-key] key sentence of {g} ({key}...) is not in the marker's add block"
            )
        if g in CONDITIONAL_GATES and b:
            if not any(NONE_PHRASE in x for x in doc[b[0] - 1 : b[1]]):
                ng.append(
                    f"[gm-cond-none] {g} add block lacks the instruction to record \"{NONE_PHRASE}\""
                )
        if g in GATE_FILES and tuple(files) != GATE_FILES[g]:
            ng.append(f"[gm-files] {g} marker files differ from GATE_FILES ({files})")


def token_check(texts, gates, ng, warn, info):
    """GATE-TOKEN lines: one per target file, in the first add block, unique, no leak, key sentence"""
    toks: dict[str, list[tuple[int, str]]] = {}
    for rel, lines in texts.items():
        for i, ln in enumerate(lines, 1):
            if ln.strip().startswith("GATE-TOKEN:"):
                toks.setdefault(rel, []).append((i, ln.strip()))
    seen_label: dict[str, str] = {}
    seen_hex: dict[str, str] = {}
    for rel in sorted(set(toks) | set(TOKEN_FILES)):
        got = toks.get(rel, [])
        if rel not in TOKEN_FILES:
            ng.append(f"[tok-unexpected] unexpected GATE-TOKEN line {rel} L{got[0][0]}")
            continue
        g = TOKEN_FILES[rel]
        if rel not in texts:
            ng.append(f"[tok-nofile] {rel} does not exist (cannot check the {g} GATE-TOKEN line)")
            continue
        if not got:
            ng.append(f"[tok-missing] {rel} has no GATE-TOKEN line")
        elif len(got) > 1:
            ng.append(f"[tok-multi] {rel} has {len(got)} GATE-TOKEN lines (expected 1)")
        lines = texts[rel]
        bl, _ = blocks(lines)
        head = bl[0] if bl and bl[0][0] == 1 else None
        for i, s in got:
            m = TOKEN_RE.fullmatch(s)
            if not m:
                ng.append(f"[tok-format] {rel} L{i}: invalid format ({s[:40]})")
                continue
            label, hx = m.group(1) + m.group(2), m.group(3)
            if m.group(1) != g:
                ng.append(f"[tok-gate] {rel}: token {label} does not match gate {g}")
            if g in gates and rel not in gates[g]:
                ng.append(f"[tok-unlisted] {rel} is not in the SKILL.md {g} list")
            if not head or not head[0] <= i <= head[1]:
                ng.append(
                    f"[tok-pos] {rel} L{i}: GATE-TOKEN line is not in the first add block"
                )
            if label in seen_label:
                ng.append(f"[tok-dup-name] {label} appears in both {seen_label[label]} and {rel}")
            if hx in seen_hex:
                ng.append(f"[tok-dup-value] value {hx} appears in both {seen_hex[hx]} and {rel}")
            seen_label[label], seen_hex[hx] = rel, rel
            for r2, l2 in texts.items():  # the value must not appear in gate text or other files
                for j, x in enumerate(l2, 1):
                    if hx in x and not (r2 == rel and j == i):
                        ng.append(f"[tok-leak] value {hx} of {rel} leaks into {r2} L{j}")
        # "This file is the file to `Read` at gate G1 (mode 3; ...)"
        key = re.compile(rf"This file is the file to `Read` at gate {g}(?![\w-])")
        top = lines[: head[1]] if head else []
        if not any(key.search(x) for x in top):
            ng.append(f"[tok-key] {rel}: the first add block lacks the {g} key sentence")
        info.append(f"  {rel}: {', '.join(s for _, s in got) or '(none)'}")
    for g in FILE_GATES:
        if g in gates and not any(TOKEN_FILES.get(r) == g for r in gates[g]):
            ng.append(
                f"[tok-gate-none] SKILL.md {g} list has no file with a token"
            )
    n = sum(
        1
        for rel, lines in texts.items()
        if rel.startswith("references/")
        for ln in lines
        if "GATE-TOKEN" in ln
    )
    info.append(f"  lines containing GATE-TOKEN under references/: {n} (expected {GATE_TOKEN_LINES})")
    if n != GATE_TOKEN_LINES:
        warn.append(
            f"[tok-total] references/ has {n} GATE-TOKEN lines (expected {GATE_TOKEN_LINES})"
        )


def gate_check(sizes, texts, root, ng, warn, info):
    skill = texts.get("SKILL.md")
    if skill is None:
        ng.append("[gate-noskill] cannot read SKILL.md")
        return
    gates = skill_lists(skill, root, ng, info)
    if GATE_DOC in texts:
        marker_gates(texts[GATE_DOC], ng, info)
    else:
        ng.append(f"[gm-nodoc] {GATE_DOC} does not exist")
    token_check(texts, gates, ng, warn, info)


def ref_check(sizes, texts, root, ng, warn, info):
    paths: dict[str, list[str]] = {}
    bare: dict[str, list[str]] = {}
    for rel, lines in texts.items():
        for i, ln in enumerate(lines, 1):
            for p in PATH_RE.findall(ln):
                paths.setdefault(p, []).append(f"{rel} L{i}")
            for b in [] if rel.startswith(BARE_SKIP) else BARE_RE.findall(ln):
                bare.setdefault(b, []).append(f"{rel} L{i}")
    for p, at in sorted(paths.items()):
        for q in expand_lang(p):
            if not os.path.isfile(os.path.join(root, q)):
                ng.append(
                    f"[ref-missing] {q} does not exist ({p}; {at[0]} and {len(at) - 1} more)"
                )
    for b, at in sorted(bare.items()):
        if RUNTIME_RE.fullmatch(b):
            continue
        if not any(os.path.isfile(os.path.join(root, d, b)) for d in BARE_DIRS):
            warn.append(f"[ref-bare] `{b}` is not found in the skill ({at[0]})")
    n = sum(len(v) for v in paths.values())
    info.append(f"  path references {len(paths)} distinct ({n} places), bare file names {len(bare)} distinct")


VERSIONS_REL = "references/sources/VERSIONS.json"
CWE_ROW_RE = re.compile(r"^\| CWE-(\d+) \|")
# "confirmed on: 2026-09-02" (English docs); 確認日 = the Japanese form, accepted if a base file is Japanese
CONFIRMED_RE = re.compile(r"(?:確認日|[Cc]onfirmed on)[:：]?\s*(\d{4}-\d\d-\d\d)")
# header cell of the owasp-cheatsheets.md table (カテゴリ = "Category" in the Japanese edition)
SHEET_HEADERS = ("Category", "カテゴリ")


def md_section(lines: list[str], head: str) -> list[str]:
    """Body lines of the section whose heading (##) starts with head (up to the next heading)"""
    out: list[str] = []
    on = False
    for ln in lines:
        if ln.startswith("## "):
            on = ln.startswith(head)
            continue
        if on:
            out.append(ln)
    return out


def load_check_sources(root: str):
    """Load scripts/check_sources.py (so that VERSIONS.json validation is not maintained twice;
    no .pyc is written)"""
    path = os.path.join(root, "scripts", "check_sources.py")
    old, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec = importlib.util.spec_from_file_location("check_sources_loaded", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = old


def versions_check(sizes, texts, root, ng, warn, info):
    path = os.path.join(root, VERSIONS_REL)
    if not os.path.isfile(path):
        ng.append(f"[ver-missing] {VERSIONS_REL} does not exist")
        return
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:  # UnicodeDecodeError is a ValueError too
        ng.append(f"[ver-json] cannot read {VERSIONS_REL} or it is not JSON ({e})")
        return
    try:
        mod = load_check_sources(root)
    except Exception as e:  # file missing, syntax error, etc.
        ng.append(
            f"[ver-import] cannot load scripts/check_sources.py ({type(e).__name__} {e})"
        )
        return
    probs = mod.validate_versions(doc)
    for x in probs:  # structure checks live only in validate_versions of check_sources.py
        code = (
            "ver-schema"
            if x.startswith(("top level", "schema", "sources"))
            else "ver-field"
        )
        ng.append(f"[{code}] VERSIONS.json: {x}")
    if probs:
        return
    src = doc["sources"]
    for key, s in src.items():
        for a in s["affects"]:
            if not os.path.isfile(os.path.join(root, a["file"])):
                ng.append(
                    f"[ver-file] {key}.affects file does not exist ({a['file']})"
                )
        text, base = s.get("adopted_text"), s.get("adopted_in")
        if text is not None:
            body = "\n".join(texts.get(base, [])) if isinstance(base, str) else ""
            if not (text and text in body):
                ng.append(
                    f"[ver-text] {key}: adopted-version string {text!r} is not in the body of {base}"
                    " (mismatch with the version stated in references, or wrong adopted_in)"
                )
        if s["confirmed_basis"] == "human":
            body = "\n".join(texts.get(base, [])) if isinstance(base, str) else ""
            dates = CONFIRMED_RE.findall(body)
            if not dates or max(dates) != s["confirmed_on"]:
                ng.append(
                    f"[ver-date] {key}: confirmed_on {s['confirmed_on']} differs from the"
                    f" \"confirmed on\" date in {base} ({', '.join(dates) or 'none'})"
                )
        det = s.get("adopted_detail") or {}
        if key == "cwe_top25":
            rows = md_section(texts.get("references/sources/cwe-top25.md", []), "## Top 25")
            table = [f"CWE-{m.group(1)}" for m in map(CWE_ROW_RE.match, rows) if m]
            if det.get("ranking") != table:
                ng.append(
                    f"[ver-rank] {key}: adopted_detail.ranking differs from the order of the Top 25"
                    f" table in references/sources/cwe-top25.md (table {len(table)} entries,"
                    f" record {len(det.get('ranking') or [])} entries)"
                )
        if key == "owasp_cheatsheets":
            names: list[str] = []
            for ln in texts.get("references/sources/owasp-cheatsheets.md", []):
                cells = [c.strip() for c in ln.strip().strip("|").split("|")]
                if ln.startswith("|") and len(cells) == 2 and "---" not in cells[1]:
                    if cells[0] not in SHEET_HEADERS:
                        names += [x.strip() for x in cells[1].split(",")]
            refs = [r["name"] for r in det.get("referenced", [])]
            if set(names) != set(refs):
                diff = sorted(set(names) ^ set(refs))
                ng.append(
                    f"[ver-sheets] {key}: adopted_detail.referenced differs from the sheet names in the"
                    f" table of references/owasp-cheatsheets.md (difference: {', '.join(diff)[:120]})"
                )
    info.append(f"  sources {len(src)}: {', '.join(src)}")


STEPS = (
    ("[1] Files (size range, fences)", file_check),
    ("[2] G0 read budget", g0_check),
    ("[3] Markers and add blocks", marker_check),
    ("[4] SKILL.md frontmatter", front_check),
    ("[5] Gates", gate_check),
    ("[6] References exist", ref_check),
    ("[7] Source versions (VERSIONS.json)", versions_check),
)


def check(root: str) -> tuple[list[str], list[str], list[str]]:
    """Return (NG, WARN, display lines per step)"""
    ng: list[str] = []
    warn: list[str] = []
    info: list[str] = [f"root: {root}"]
    if not os.path.isfile(os.path.join(root, "SKILL.md")):
        ng.append(f"[no-skill] {root} has no SKILL.md (check --root)")
        return ng, warn, info
    sizes, texts = load(root, ng, warn)
    for title, fn in STEPS:
        n0, k = len(ng), len(info)
        info.append(title)
        try:
            fn(sizes, texts, root, ng, warn, info)
        except Exception as e:  # no traceback on unexpected shapes
            ng.append(f"[internal] {title}: {type(e).__name__} {e}")
        bad = len(ng) - n0
        info[k] = f"{title}: {'OK' if not bad else f'NG ({bad})'}"
    return ng, warn, info


def run(root: str) -> bool:
    ng, warn, info = check(root)
    for x in info:
        print(x)
    for m in warn:
        print("WARN:", m)
    for m in ng:
        print("NG:", m)
    print("RESULT:", f"NG ({len(ng)})" if ng else "OK")
    return not ng


def selftest(src: str) -> bool:
    """The self-test body is in scripts/selftests/st_check_docs_integrity.py (split off to reduce what this file loads)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "selftests"))
    import st_check_docs_integrity

    return st_check_docs_integrity._st_entry(globals(), src)


if __name__ == "__main__":
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=here, help="skill directory (default: the one containing this script)")
    ap.add_argument("--self-test", action="store_true",
                    help="run the break cases on a temporary copy of the documents")
    a = ap.parse_args()
    if a.self_test:
        sys.exit(0 if selftest(a.root) else 1)
    sys.exit(0 if run(a.root) else 1)
