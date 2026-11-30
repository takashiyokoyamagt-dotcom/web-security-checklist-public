"""Body of the self-test (--self-test) of check_docs_integrity.py. Split off from the main script (to reduce what it loads; P6).
Not run on its own; `python3 scripts/check_docs_integrity.py --self-test` calls it.
The names (functions, constants) of the main module are copied into this module's namespace, then the code runs unchanged."""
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

_MAIN_FILE = None  # path of the main script (set by _st_entry)
_MAIN_GLOBALS = None  # globals() of the main script; checks that change a main constant temporarily rewrite it here


def selftest(src: str) -> bool:
    """On a temporary copy of the current documents: the normal case is OK and every break case is
    detected with its expected code. A case whose substitution matched nothing (a document change broke
    the precondition) is recorded as a failure and the run continues"""

    def fresh(td: str, name: str) -> str:
        d = os.path.join(td, name)
        os.makedirs(d)
        shutil.copy2(os.path.join(src, "SKILL.md"), d)
        for sub in ("references", "assets", "scripts", "docs", "adapters"):
            if os.path.isdir(os.path.join(src, sub)):
                shutil.copytree(os.path.join(src, sub), os.path.join(d, sub))
        return d

    def text(d, rel):
        with open(os.path.join(d, rel), encoding="utf-8") as f:
            return f.read()

    def put(d, rel, s):
        with open(os.path.join(d, rel), "w", encoding="utf-8", newline="") as f:
            f.write(s)

    def rsub(rel, pat, repl):  # replace one match of a regex (no match = broken precondition)
        def f(d):
            s, n = re.subn(pat, repl, text(d, rel), count=1, flags=re.MULTILINE)
            assert n == 1, f"broken precondition: {rel} has no {pat[:40]!r}"
            put(d, rel, s)

        return f

    def sub(rel, old, new):
        return rsub(rel, re.escape(old), new.replace("\\", "\\\\"))

    def append(rel, s):
        def f(d):
            put(d, rel, text(d, rel) + s)

        return f

    def create(rel, s):
        def f(d):
            put(d, rel, s)

        return f

    def mkdir(rel):  # a directory with a document name (unreadable)
        def f(d):
            os.makedirs(os.path.join(d, rel))

        return f

    def remove(rel):
        def f(d):
            os.remove(os.path.join(d, rel))

        return f

    def raw(rel, fn):  # rewrite the bytes
        def f(d):
            p = os.path.join(d, rel)
            with open(p, "rb") as fh:
                b = fh.read()
            with open(p, "wb") as fh:
                fh.write(fn(b))

        return f

    def jedit(rel, fn):  # read a JSON file and rewrite it with fn(dict)
        def f(d):
            doc = json.loads(text(d, rel))
            fn(doc)
            put(d, rel, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")

        return f

    def both(*fs):
        def f(d):
            for x in fs:
                x(d)

        return f

    def g0_over(d):  # spread additions over the G0 files within their upper bounds until the budget is exceeded by 1 B
        sizes, _ = load(d, [], [])
        need = G0_BUDGET - sum(sizes[r] for r in G0_FILES) + 1
        for r in sorted(G0_FILES, key=lambda r: sizes[r] - SIZE_RANGE[r][1]):
            k = min(need, SIZE_RANGE[r][1] - sizes[r])
            if k > 0:
                append(r, "x" * k)(d)
                need -= k
        assert need <= 0, "broken precondition: cannot exceed the G0 budget within the upper bounds"

    def size_over(d):
        rel = "references/checklists/principles.md"
        n = len(text(d, rel).encode("utf-8"))
        append(rel, "x" * (SIZE_RANGE[rel][1] - n + 1))(d)

    def shrink(d):  # most of the content is gone (truncate to half the lower bound)
        rel = "references/checklists/principles.md"
        b = text(d, rel).encode("utf-8")[: SIZE_RANGE[rel][0] // 2]
        put(d, rel, b.decode("utf-8", "ignore"))

    def dup_body(d):  # copy a body line into the first add block
        rel = "references/pipeline/fix-audit-strictness.md"
        lines = text(d, rel).split("\n")
        k = lines.index(END)
        x = next(ln for ln in lines[k + 1 :] if len(norm(ln)) >= DUP_MIN)
        put(d, rel, "\n".join(lines[:1] + [x] + lines[1:]))

    def move_token(d):  # move the agent-roles token line to the end of the body
        rel = "references/core/agent-roles.md"
        t = TOKEN_RE.search(text(d, rel))
        assert t, "broken precondition: agent-roles has no token"
        put(d, rel, text(d, rel).replace(t.group(0) + "\n", "", 1) + t.group(0) + "\n")

    def same_hex(d):  # give cvss-scoring the same token value as finding-arbiter
        a = TOKEN_RE.search(text(d, "references/pipeline/finding-arbiter.md"))
        assert a, "broken precondition: finding-arbiter has no token"
        rsub("references/cvss/cvss-scoring.md", r"(GATE-TOKEN:G3B-)\w+", r"\g<1>" + a[3])(d)

    def leak(d):  # write the mode3-report token value into SKILL.md
        t = TOKEN_RE.search(text(d, "references/modes/mode3-report.md"))
        assert t, "broken precondition: mode3-report has no token"
        append("SKILL.md", f"\nFor reference: {t[3]}\n")(d)

    def swap(rel, pa, pb):  # swap the lines matching pa and pb
        def f(d):
            ls = text(d, rel).split("\n")
            ia = next(i for i, x in enumerate(ls) if re.search(pa, x))
            ib = next(i for i, x in enumerate(ls) if re.search(pb, x))
            ls[ia], ls[ib] = ls[ib], ls[ia]
            put(d, rel, "\n".join(ls))

        return f

    def move_out(d):  # move the G6 gate marker outside the add block (to the end)
        ls = text(d, GATE_DOC).split("\n")
        i = next(i for i, x in enumerate(ls) if x.startswith("<!--gate:G6 "))
        put(d, GATE_DOC, "\n".join(ls[:i] + ls[i + 1 :] + [ls[i]]))

    def blank_desc(d):  # empty the description value (and its indented continuation lines)
        rsub("SKILL.md", r"^description:.*\n(?:[ \t].*\n)*", "description: >-\n")(d)

    pr, sk, fa = "references/checklists/principles.md", "SKILL.md", "references/pipeline/finding-arbiter.md"
    cv, m2, ar = "references/cvss/cvss.md", "references/modes/mode2-audit-review.md", GATE_DOC
    html, rep = "references/modes/mode3-html.md", "references/modes/mode3-report.md"
    cs = "references/cvss/cvss-scoring.md"
    di = "references/design/design-intent.md"
    df = "references/design/design-fields.md"
    da = "references/design/design-audit.md"
    dg = "references/design/design-integrated.md"
    vj = "references/sources/VERSIONS.json"
    g3_line = r"^(- G3 \([^\n]*?), `references/checklists/principles\.md`"
    tok = r"^GATE-TOKEN:.*"
    none_skill = '. For G2 with no design document: "G2: no design document (searched: …)"'
    # (name, break, expected code). WARN_CODES are detected as WARN (all but size-gone also require no NG)
    cases = [
        ("size over the upper bound", size_over, "size-max"),
        ("size under the lower bound (most content gone)", shrink, "size-min"),
        ("file not in the table", create("references/new-doc.md", "x\n"), "size-unlisted"),
        ("table file missing", remove("references/modes/category-map.md"), "size-gone"),
        ("odd number of code fences", append(pr, "```\n"), "fence"),
        ("BOM", raw(pr, lambda b: b"\xef\xbb\xbf" + b), "bom"),
        ("CRLF", raw(pr, lambda b: b.replace(b"\n", b"\r\n")), "crlf"),
        ("not UTF-8", raw(pr, lambda b: b + b"\xff\xfe\n"), "utf8"),
        ("G0 budget exceeded (each file within its bound)", g0_over, "g0-budget"),
        ("G0 file missing", remove(cv), "g0-missing"),
        ("split:end missing", sub(fa, END + "\n", ""), "marker-count"),
        ("nested split:add", sub(cv, "\n", f"\n{ADD}\nx\n{END}\n"), "marker-nest"),
        ("split:end without a match", append(pr, END + "\n"), "marker-orphan"),
        ("split:add not closed", append(pr, ADD + "\n"), "marker-unclosed"),
        (
            "marker not on its own line",
            sub(m2, "\n" + END, "\nText." + END),
            "marker-inline",
        ),
        ("spelling variant (spaces)", sub(cv, END, "<!-- split:end -->"), "marker-variant"),
        (
            "spelling variant (uppercase, full-width)",
            sub(cv, END, "<！--Split:End-->"),
            "marker-variant",
        ),
        (
            "add block over the line cap",
            sub(cv, ADD + "\n", ADD + "\nx" * 6 + "\n"),
            "add-cap",
        ),
        ("body copied into an add block", dup_body, "add-dup"),
        ("frontmatter does not start with ---", rsub(sk, r"\A", "\n"), "fm-open"),
        ("frontmatter closing --- missing", rsub(sk, r"^---\n(?=\n# )", ""), "fm-close"),
        ("frontmatter name differs", rsub(sk, r"^name: .*$", "name: other"), "fm-name"),
        ("frontmatter description empty", blank_desc, "fm-desc"),
        (
            "G0 required list heading missing",
            sub(sk, "Required files (G0", "Required (G0"),
            "list-none",
        ),
        (
            "G0 required file missing (count)",
            rsub(sk, r"^4\. `references/cvss/cvss\.md`.*\n", ""),
            "list-count",
        ),
        (
            "G0 required content differs (same count)",
            sub(sk, "4. `" + cv, "4. `" + fa),
            "list-content",
        ),
        (
            "mode 2 required file missing",
            rsub(sk, r"^6\. `references/core/agent-roles.*\n", ""),
            "list-count",
        ),
        (
            "mode 2 required list only in the wrong order",
            swap(sk, r"^1\. `references/modes/mode2-", r"^2\. `"),
            "list-order",
        ),
        ("gate list duplicate", rsub(sk, r"^(- G6 \(.*\n)", r"\1\1"), "gate-dup"),
        ("gate list order", swap(sk, r"^- G5 \(", r"^- G6 \("), "gate-order"),
        (
            "remove cwe-top25 from SKILL.md G3",
            sub(sk, ", `references/sources/cwe-top25.md`", ""),
            "gate-files",
        ),
        (
            "remove principles from G3 in both SKILL.md and the gate marker",
            both(rsub(sk, g3_line, r"\1"), sub(ar, ",references/checklists/principles.md", "")),
            "gate-files",
        ),
        (
            "split structure count mismatch",
            sub(sk, "- 13 files (", "- 14 files ("),
            "split-count",
        ),
        ("gate file missing", remove("references/modes/mode3-by-source.md"), "gate-exist"),
        (
            "gate file missing for one report language (en template)",
            remove("assets/templates/en/report_template.md"),
            "gate-exist",
        ),
        (
            "gate file missing for one report language (ja report style)",
            remove("references/modes/report-style-ja.md"),
            "gate-exist",
        ),
        (
            "<report_lang> path reference with a missing file",
            append(pr, "\nSee `assets/templates/<report_lang>/no-such-template.md`.\n"),
            "ref-missing",
        ),
        ("mode3-full-audit.md missing", remove(ar), "gm-nodoc"),
        ("gate marker missing (G5)", rsub(ar, r"^<!--gate:G5 .*\n", ""), "gm-set"),
        ("R1 marker missing", rsub(ar, r"^<!--gate:R1 .*\n", ""), "gm-set"),
        (
            "gate marker order",
            swap(ar, r"^<!--gate:G6 ", r"^<!--gate:G7 "),
            "gm-order",
        ),
        (
            "mode3-only missing",
            sub(ar, "<!--gate:G3 mode3-only ", "<!--gate:G3 "),
            "gm-mode3",
        ),
        ("gate marker outside an add block", move_out, "gm-outside"),
        ("gate marker key sentence missing", sub(ar, "[Gate G3 (", "[G3 ("), "gm-key"),
        ("R1 key sentence missing", sub(ar, "[R1 (", "[Rule 1 ("), "gm-key"),
        (
            "only the gate marker files differ",
            sub(ar, ",references/checklists/principles.md", ""),
            "gm-files",
        ),
        (
            "files= on the R1 marker",
            sub(ar, "R1 mode3-only-->", "R1 mode3-only files=x.md-->"),
            "gm-files",
        ),
        ("G2 marker missing", rsub(ar, r"^<!--gate:G2 .*\n", ""), "gm-set"),
        (
            "G2 marker lacks conditional",
            sub(ar, "mode3-only conditional files=", "mode3-only files="),
            "gm-cond",
        ),
        (
            "G3 marker has conditional",
            sub(ar, "<!--gate:G3 mode3-only ", "<!--gate:G3 mode3-only conditional "),
            "gm-cond",
        ),
        (
            "G2 'no design document' record instruction missing (gate marker side)",
            sub(ar, '"G2: no design document (searched:', '"no design document (searched:'),
            "gm-cond-none",
        ),
        (
            "G2 record instruction reworded (gate marker side, English phrase changed)",
            sub(ar, '"G2: no design document (searched:', '"G2: no design doc (searched:'),
            "gm-cond-none",
        ),
        (
            "only the G2 files differ (gate marker)",
            sub(
                ar,
                "conditional files=references/design/design-intent.md",
                "conditional files=x.md",
            ),
            "gm-files",
        ),
        (
            "remove G2 from the SKILL.md gate list",
            rsub(sk, r"^- G2 \(.*\n", ""),
            "gate-order",
        ),
        (
            "SKILL.md G2 lacks 'conditional'",
            sub(sk, "- G2 (before the Red launch in step 1; conditional)", "- G2 (before the Red launch in step 1)"),
            "gate-cond",
        ),
        (
            "SKILL.md G3 has 'conditional'",
            sub(sk, "- G3 (before step 3)", "- G3 (before step 3; conditional)"),
            "gate-cond",
        ),
        (
            "SKILL.md final-response report line lacks the G2 handling",
            sub(sk, none_skill, ""),
            "gate-cond-report",
        ),
        (
            "SKILL.md final-response report line has a reworded G2 phrase",
            sub(sk, '"G2: no design document (searched: …)"', '"G2: no design doc (searched: …)"'),
            "gate-cond-report",
        ),
        (
            "SKILL.md G2 file differs",
            sub(
                sk,
                "`references/design/design-intent.md` if there is at least one design document candidate",
                "`references/cvss/cvss.md` if there is at least one design document candidate",
            ),
            "gate-files",
        ),
        (
            "mode 2 gate M4 line missing",
            sub(sk, "**Deferred load (gate M4", "**Deferred (gate M4"),
            "m2-gate",
        ),
        (
            "remove cvss-scoring from mode 2 gate M4",
            sub(sk, "and `references/cvss/cvss-scoring.md` (5f criteria", "and (5f criteria"),
            "m2-gate",
        ),
        (
            "mode 2 conditional required file (d) missing",
            sub(sk, "(d) Search once", "(e) Search once"),
            "m2-cond",
        ),
        ("G2 file missing", remove(di), "gate-exist"),
        (
            "design-fields.md missing (for Red/Blue; not a gate file)",
            remove(df),
            "ref-missing",
        ),
        (
            "design-audit.md missing (for the 5e dedicated audit; not a gate file)",
            remove(da),
            "ref-missing",
        ),
        (
            "design-integrated.md missing (for the integrated fix; not a gate file)",
            remove(dg),
            "ref-missing",
        ),
        ("G2 GATE-TOKEN line missing", rsub(di, tok + "\n", ""), "tok-missing"),
        (
            "G2 token does not match the gate",
            rsub(di, "^GATE-TOKEN:G2-", "GATE-TOKEN:G3C-"),
            "tok-gate",
        ),
        (
            "G2 file key sentence missing",
            sub(di, "This file is the file to `Read` at gate G2", "This file is the file to `Read` at G2"),
            "tok-key",
        ),
        (
            "unexpected GATE-TOKEN line",
            append(pr, "GATE-TOKEN:G3C-abcdef\n"),
            "tok-unexpected",
        ),
        ("token file missing", remove(html), "tok-nofile"),
        ("GATE-TOKEN line missing", rsub(rep, tok + "\n", ""), "tok-missing"),
        (
            "GATE-TOKEN line duplicated (same file)",
            rsub(html, f"({tok}\n)", r"\1\1"),
            "tok-multi",
        ),
        ("GATE-TOKEN line invalid format", rsub(html, tok, "GATE-TOKEN:G6-XYZ"), "tok-format"),
        (
            "token does not match the gate",
            rsub(html, "^GATE-TOKEN:G6-", "GATE-TOKEN:G7-"),
            "tok-gate",
        ),
        ("token file not in the list", sub(sk, f"`{fa}`, ", ""), "tok-unlisted"),
        ("GATE-TOKEN line outside the first add block", move_token, "tok-pos"),
        ("token name duplicated (G3B -> G3A)", sub(cs, "G3B-", "G3A-"), "tok-dup-name"),
        ("token value duplicated (other file)", same_hex, "tok-dup-value"),
        ("token value leaked", leak, "tok-leak"),
        (
            "gate file key sentence missing",
            rsub(html, r"`Read` at gate G6(?![\w-])", "`Read` at G6"),
            "tok-key",
        ),
        (
            "gate file key sentence names another gate",
            sub(cs, "`Read` at gate G3 (", "`Read` at gate G5 ("),
            "tok-key",
        ),
        (
            "G1 list has no token file",
            rsub(sk, r"^(- G1 \([^)]*\): )`[^`]*`", r"\1"),
            "tok-gate-none",
        ),
        ("GATE-TOKEN line total mismatch", append(pr, "About GATE-TOKEN\n"), "tok-total"),
        ("reference target gone", remove("references/modes/category-map.md"), "ref-missing"),
        (
            "bare file name not found",
            append(pr, "\n`no-such-file.md`\n"),
            "ref-bare",
        ),
        ("SKILL.md missing", remove(sk), "no-skill"),
        ("SKILL.md not UTF-8", raw(sk, lambda b: b"\xff" + b), "gate-noskill"),
        ("unreadable document (directory)", mkdir("references/dir.md"), "read"),
        ("frontmatter ends without closing", create(sk, "---\nname: x\n"), "fm-close"),
        ("VERSIONS.json missing", remove(vj), "ver-missing"),
        ("VERSIONS.json not JSON", create(vj, "{broken"), "ver-json"),
        (
            "VERSIONS top level not an object",
            create(vj, "[]\n"),
            "ver-schema",
        ),
        (
            "VERSIONS schema differs",
            jedit(vj, lambda d: d.update(schema=2)),
            "ver-schema",
        ),
        (
            "VERSIONS sources empty",
            jedit(vj, lambda d: d.update(sources={})),
            "ver-schema",
        ),
        (
            "VERSIONS stale_after_months invalid",
            jedit(vj, lambda d: d.update(stale_after_months=0)),
            "ver-field",
        ),
        (
            "VERSIONS confirmation date format invalid",
            jedit(vj, lambda d: d["sources"]["asvs"].update(confirmed_on="2026-9-2")),
            "ver-field",
        ),
        (
            "VERSIONS adopted empty",
            jedit(vj, lambda d: d["sources"]["ipa"].update(adopted="")),
            "ver-field",
        ),
        (
            "VERSIONS affects file does not exist",
            jedit(
                vj,
                lambda d: d["sources"]["asvs"]["affects"][0].update(
                    file="references/x.md"
                ),
            ),
            "ver-file",
        ),
        (
            "adopted-version string not in the references body (references version changed)",
            lambda d: put(d, pr, text(d, pr).replace("v5.0.0", "v5.1.0")),
            "ver-text",
        ),
        (
            "VERSIONS confirmation date does not exist",
            jedit(vj, lambda d: d["sources"]["ipa"].update(confirmed_on="2026-02-30")),
            "ver-field",
        ),
        (
            "VERSIONS confirmed_basis invalid",
            jedit(vj, lambda d: d["sources"]["ipa"].update(confirmed_basis="user")),
            "ver-field",
        ),
        (
            "VERSIONS adopted_in wrong (points to another file)",
            jedit(
                vj,
                lambda d: d["sources"]["ipa"].update(adopted_in="references/cvss/cvss.md"),
            ),
            "ver-text",
        ),
        (
            "VERSIONS adopted_in file does not exist",
            jedit(
                vj, lambda d: d["sources"]["ipa"].update(adopted_in="references/x.md")
            ),
            "ver-text",
        ),
        (
            "VERSIONS referenced file not in sheets",
            jedit(
                vj,
                lambda d: d["sources"]["owasp_cheatsheets"]["adopted_detail"][
                    "referenced"
                ][0].update(file="No_Such_Cheat_Sheet"),
            ),
            "ver-field",
        ),
        (
            "confirmation date differs from the references body (CWE)",
            sub("references/sources/cwe-top25.md", "confirmed on 2026-10-10", "confirmed on 2026-10-11"),
            "ver-date",
        ),
        (
            "confirmation date differs from the references body (ASVS)",
            sub(pr, "confirmed on: 2026-09-02", "confirmed on: 2026-09-03"),
            "ver-date",
        ),
        (
            "check_sources.py missing (cannot load the validation)",
            remove("scripts/check_sources.py"),
            "ver-import",
        ),
        (
            "adopted-version string not in the references body (CWE year changed)",
            sub(
                "references/sources/cwe-top25.md", "CWE Top 25 2025 edition", "CWE Top 25 2026 edition"
            ),
            "ver-text",
        ),
        (
            "CWE ranking differs from the references table (rows swapped)",
            swap("references/sources/cwe-top25.md", r"^\| CWE-79 \|", r"^\| CWE-89 \|"),
            "ver-rank",
        ),
        (
            "Cheat Sheet names differ from the references table (removed from VERSIONS)",
            jedit(
                vj,
                lambda d: d["sources"]["owasp_cheatsheets"]["adopted_detail"][
                    "referenced"
                ].pop(0),
            ),
            "ver-sheets",
        ),
        (
            "Cheat Sheet names differ from the references table (added to references)",
            sub(
                "references/sources/owasp-cheatsheets.md",
                "File Upload |",
                "File Upload, New Sheet |",
            ),
            "ver-sheets",
        ),
    ]
    fails = 0
    with tempfile.TemporaryDirectory() as td:
        ng, warn, _ = check(fresh(td, "ok"))
        if ng or warn:
            fails += 1
            print("[failed] normal case is not OK:", (ng + warn)[:3])
        else:
            print("[OK] normal case (no NG, no WARN)")
        for i, (name, mutate, code) in enumerate(cases):
            kind = "warn" if code in WARN_CODES else "ng"
            clean = kind == "warn" and code != "size-gone"
            d = fresh(td, f"c{i}")
            try:  # a substitution that matched nothing etc. is recorded as a failure; the rest continues
                mutate(d)
            except (AssertionError, OSError, StopIteration, ValueError) as e:
                fails += 1
                print(f"[broken precondition] {name}: {type(e).__name__} {e}")
                continue
            ng, warn, _ = check(d)
            hit = [
                m for m in (ng if kind == "ng" else warn) if m.startswith(f"[{code}]")
            ]
            if not hit:
                fails += 1
                print(
                    f"[NOT DETECTED!] {name} (expected: {kind} [{code}]) NG={ng[:2]} WARN={warn[:2]}"
                )
            elif clean and ng:
                fails += 1
                print(f"[failed] {name}: expected only a WARN but there is also an NG {ng[:2]}")
            else:
                print(f"[{'NG' if kind == 'ng' else 'WARN'} detected] {name} -> {hit[0]}")
            if code == "g0-budget" and any(m.startswith("[size-max]") for m in ng):
                fails += 1
                print(
                    f"[failed] {name}: size-max is reported too (G0 not detected on its own)"
                )
    if fails:
        print(f"self-test NG ({fails} failures)")
        return False
    print(f"self-test OK (normal case + all {len(cases)} break cases detected with the expected code)")
    return True


def _st_entry(main_globals, *args, **kwargs):
    """Copy the main module's names (globals()) and run selftest; return its result."""
    global _MAIN_FILE, _MAIN_GLOBALS
    g = globals()
    for k, v in main_globals.items():
        if not (k.startswith("__") and k.endswith("__")) and k not in g:
            g[k] = v
    _MAIN_FILE = main_globals["__file__"]
    _MAIN_GLOBALS = main_globals
    return selftest(*args, **kwargs)
