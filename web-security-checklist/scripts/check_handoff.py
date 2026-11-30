#!/usr/bin/env python3
"""Check a subagent's written result file and that the audit target did not change.

Usage:
  python3 check_handoff.py --snapshot TARGET --save SNAPSHOT.json
  python3 check_handoff.py --check --target TARGET --snapshot SNAPSHOT.json --out FILE --role red|blue|judge|writer
                           [--mask-file FILE] [--legacy]
  python3 check_handoff.py --schema red|blue|judge|writer
  python3 check_handoff.py --self-test

--snapshot records the sha256 of every file under TARGET (.git and node_modules
are skipped). --check compares TARGET with that record (added, removed or changed
files are NG), then reads FILE as JSON Lines: every non-empty line must be a JSON
object with the role's required keys, and the keys in TYPES must have their type (WRITER
`annot`/`residual`/`code_ranges` arrays of strings, `alts` rows of 6 strings, JUDGE `r3`/`r4`
objects: a string there is NG, since the renderers loop over it); a RED file_line range starting past the end of the
target file is NG. RED's `checklist_ids` must be a non-empty array of IDs that exist in the checklist documents of the
row's categories (the NN of `red-NN.jsonl` = the principles.md section number, and the categories named in `category`):
the table IDs of their files (CATEGORY_DOCS, e.g. DB-NET-08) or `P<section>.<item>` (the n-th `- [ ]` item of that
principles.md section). An unknown ID is NG; a missing `checklist_ids` is NG unless `--legacy` (RED files of runs saved
before 2026-11-30). A trailing `suspected-injection:`/`deviations:` line (or the legacy
`注入の疑い:`) in the file is NG (those lines belong in the return value). Then FILE is masked in place: the secret
values of the target's configuration files and of `--mask-file` (one value per line) become `<masked>`
(check_secret_leak.mask_file). Exit 0 and
`RESULT: OK`, or exit 1 and `RESULT: NG` with the reasons. references/core/handoff-files.md.
--schema prints the keys of one output line for ROLE (required ones are the ones --check
checks; the others are read by later scripts), for the orchestrator's delegation prompt.
Stdlib only, Python 3.9+.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_secret_leak as csl  # noqa: E402

SKIP_DIRS = {".git", "node_modules"}
DESIGN = [(k, 0, "when design-fields.md was passed") for k in
          ("intent", "design_refs", "behavior_change", "compat_class", "design_conflict", "alternatives")]
WRITER_NOTE = {"code_ranges": '["file:start-end",...] (an array of strings; at most 3 ranges, each within 15 lines)',
               "annot": '["line 3: ...","line 5: ..."] (an array of strings; 1 element = 1 bullet line; do not join them '
                        'into one string)',
               "residual": "same form as annot ([] if none)", "compat": "① / ② / ③ / ②③ / ①③",
               "design_conflict": "yes / no (the legacy 有り / 無し are read too)",
               "alts": "[[option name,content,advantages,disadvantages,possibility of regression,recommendation],...] "
                       "(an array of arrays of 6 strings)"}
# keys of one line (name, required?, description). --check checks the required ones; later scripts read the optional
# ones. --schema prints them
SCHEMA = {
    "red": [("id", 0, "working ID (e.g. R03-01), referenced by BLUE's `n`. If absent: R<NN>-<sequence> in line order"),
            ("checklist_ids", 1, '["DB-NET-08","P5.3"] the checklist items the finding is based on: table IDs of the '
             "category's checklist files, or P<section>.<item> = the n-th item of that principles.md section"),
            ("file_line", 1, "file/line of the skeleton: `routes/a.js:7-17` (several separated by `,`)"),
            ("category", 1, "category name from principles.md + CWE number"), ("severity", 1, "Critical/High/Medium/Low"),
            ("summary", 1, ""), ("vulnerable_code", 1, ""), ("root_cause", 1, ""), ("failure_scenario", 1, ""),
            ("fix_suggestion", 1, "a unified diff, or `needs-decision` and the reason"), ("needs_repro", 0, "")] + DESIGN,
    "blue": [("n", 1, "the `id` of the corresponding RED finding (or RED's line number)"),
             ("verdict", 1, "first word CONFIRMED/PLAUSIBLE/REFUTED"), ("evidence", 1, ""),
             ("vulnerable_code_check", 0, ""),
             ("fix_suggestion_check", 1, "pass/fail for 1, 2 and 3, and the final diff with headers and @@"),
             ("corrected_file_line", 0, "correction of RED's file_line"), ("needs_repro", 0, "")] + DESIGN,
    "writer": [(k, k not in ("compat_note", "review", "alts", "alts_note"), WRITER_NOTE.get(k, "")) for k in
               ("id", "short_summary", "summary", "plain", "tech", "code_ranges", "annot", "scenario",
                "fix_expl", "residual", "intent", "behavior", "compat", "compat_note", "design_conflict",
                "design_refs", "review", "alts", "alts_note", "audit_method", "audit_verdict", "audit_evidence")],
    "judge_memo": [("tmp", 1, ""), ("v3", 1, ""), ("v4", 1, ""), ("m3", 1, ""), ("st", 1, "\"memo\""),
                   ("(others)", 0, "keys of the memo line in cvss-scoring.md \"Decision record\" (cat, cwe, type, v4map, "
                    "dev, borderline, by:\"sub\", rev, prem, etc.)")],
    "judge_reasons": [("tmp", 1, "same as the memo line; no st or rev"),
                      ("r3", 1, "{metric name: rationale (the text of section 6)}; the 8 metrics AV, AC, PR, UI, S, C, I, A"),
                      ("r4", 1, "same form; the 11 metrics AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA")],
}
REQUIRED = {r: tuple(k for k, req, _ in rows if req) for r, rows in SCHEMA.items()}
# types (checked by --check). render_findings_s56.py and render_html.py iterate over arrays, so a string would become
# one bullet per character
TYPES = {"red": {"checklist_ids": "strs"}, "writer": {"code_ranges": "strs", "annot": "strs", "residual": "strs", "alts": "rows"},
         "judge_reasons": {"r3": "obj", "r4": "obj"}}
TYPE_OK = {"strs": lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v),
           "rows": lambda v: isinstance(v, list) and all(
               isinstance(r, list) and len(r) == 6 and all(isinstance(x, str) for x in r) for r in v),
           "obj": lambda v: isinstance(v, dict)}
TYPE_NAME = {"strs": "an array of strings", "rows": "an array of rows of 6 strings", "obj": "an object"}


def type_problems(i, o, part):
    return ["line %d: %s must be %s, not %s (--schema)" % (i, k, TYPE_NAME[t], json.dumps(o[k], ensure_ascii=False)[:40])
            for k, t in TYPES.get(part, {}).items() if k in o and not TYPE_OK[t](o[k])]


REFS = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "checklists"))
# checklist files with item IDs per principles.md category (besides the category's principles.md section)
CATEGORY_DOCS = {"Database": ("database/*.md",), "Input Validation": ("database/sqli.md",),
                 "Dependency / SCA": ("dependency-sca.md",)}
TABLE_ID = re.compile(r"^\|\s*([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*-\d+)\s*\|", re.M)


def checklist_index(refs=REFS):
    """{section number: (category name, set of valid checklist IDs)} from principles.md and CATEGORY_DOCS"""
    with open(os.path.join(refs, "principles.md"), encoding="utf-8") as f:
        text = f.read()
    out = {}
    for m in re.finditer(r"^## (\d+)\. (.+?)[ \t]*$((?:\n(?!## ).*)*)", text, re.M):
        n, name = int(m.group(1)), m.group(2)
        ids = {"P%d.%d" % (n, k) for k in range(1, len(re.findall(r"^- \[ \] ", m.group(3), re.M)) + 1)}
        for pat in CATEGORY_DOCS.get(name, ()):
            for p in sorted(glob.glob(os.path.join(refs, pat))):
                with open(p, encoding="utf-8") as f:
                    ids |= set(TABLE_ID.findall(f.read()))
        out[n] = (name, ids)
    return out


def checklist_problems(i, o, nn, index):
    """NG lines for RED's checklist_ids of one row (o) of red-NN.jsonl (nn may be None)"""
    v = o.get("checklist_ids")
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        return []  # missing (REQUIRED) or wrong type (TYPES) is reported elsewhere
    if not v:
        return ["line %d: checklist_ids is empty (cite the checklist items the finding is based on)" % i]
    cat = str(o.get("category") or "")
    secs = {n for n, (name, _) in index.items() if n == nn or name in cat}
    ok = set().union(*(index[n][1] for n in secs)) if secs else set().union(*(x[1] for x in index.values()))
    where = ", ".join("%d %s" % (n, index[n][0]) for n in sorted(secs)) or "any"
    return ["line %d: checklist_ids %s not in the checklist documents of category %s" % (i, x, where)
            for x in v if x.strip() not in ok]


def schema(role):
    parts = ("judge_memo", "judge_reasons") if role == "judge" else (role,)
    lines = []
    for part in parts:
        if role == "judge":
            lines.append("%s line (one per finding; same tmp set as the other kind):" % part[6:])
        lines += ["%s\t%s\t%s" % (k, "required" if req else "optional", note) for k, req, note in SCHEMA[part]]
    return "\n".join(lines)


SPAN = re.compile(r"([^\s,:;、（）()]+?)\s*:\s*(\d+(?:\s*-\s*\d+)?(?:\s*,\s*\d+(?:\s*-\s*\d+)?)*)")  # check_5b_clique.spans


def digest(target):
    out = {}
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(root, name)
            h = hashlib.sha256()
            try:
                with open(path, "rb") as f:
                    for chunk in iter(lambda: f.read(65536), b""):
                        h.update(chunk)
            except OSError:
                continue
            out[os.path.relpath(path, target).replace(os.sep, "/")] = h.hexdigest()
    return out


def check_target(target, snapshot):
    with open(snapshot, encoding="utf-8") as f:
        before = json.load(f)["files"]
    now = digest(target)
    problems = []
    for p in sorted(set(before) | set(now)):
        if p not in now:
            problems.append("target file removed: %s" % p)
        elif p not in before:
            problems.append("target file added: %s" % p)
        elif before[p] != now[p]:
            problems.append("target file changed: %s" % p)
    return problems


# return-value lines that must not be in the file (canonical, legacy Japanese)
RETURN_LINES = ("suspected-injection", "注入の疑い", "deviations")


def check_out(path, role, target=None, legacy=False):
    if not os.path.isfile(path):
        return ["output file missing: %s" % path], 0
    problems, rows = [], []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            s = line.strip()
            if not s:
                continue
            if s.startswith(RETURN_LINES):
                problems.append("line %d: return-value line in the file (%s)" % (i, s[:20]))
                continue
            try:
                obj = json.loads(s)
            except ValueError as e:
                problems.append("line %d: not JSON (%s)" % (i, e))
                continue
            if not isinstance(obj, dict):
                problems.append("line %d: not a JSON object" % i)
                continue
            rows.append((i, obj))
    if role == "judge":
        memo = [(i, o) for i, o in rows if o.get("st") == "memo"]
        reasons = [(i, o) for i, o in rows if "r3" in o]
        for i, o in memo:
            problems += ["line %d: missing %s" % (i, k) for k in REQUIRED["judge_memo"] if k not in o]
        for i, o in reasons:
            problems += ["line %d: missing %s" % (i, k) for k in REQUIRED["judge_reasons"] if k not in o]
            problems += type_problems(i, o, "judge_reasons")
        if {o.get("tmp") for _, o in memo} != {o.get("tmp") for _, o in reasons}:
            problems.append("memo and reasons lines cover different tmp ids")
        other = len(rows) - len(memo) - len(reasons)
        if other:
            problems.append("%d line(s) are neither memo nor reasons" % other)
    else:
        skip = ("checklist_ids",) if legacy and role == "red" else ()
        for i, o in rows:
            problems += ["line %d: missing %s" % (i, k) for k in REQUIRED[role] if k not in o and k not in skip]
            problems += type_problems(i, o, role)
    if role == "red":
        m = re.match(r"red-(\d+)", os.path.basename(path))
        index = checklist_index()
        for i, o in rows:
            problems += checklist_problems(i, o, int(m.group(1)) if m else None, index)
    if role == "red" and target:
        for i, o in rows:
            problems += ["line %d: file_line %s" % (i, p) for p in beyond_eof(target, o.get("file_line"))]
    return problems, len(rows)


def beyond_eof(target, file_line):
    """Parts of file_line whose range starts beyond the number of lines of the target file (an end overrunning is
    allowed). Reading several files concatenated with `cat -n` makes the numbering continuous.
    Separators (`,`, `;`, ` / `) are read in the same way as 5b's `check_5b_clique.spans`"""
    out, counts = [], {}
    for cur, spec in SPAN.findall(str(file_line or "")):
        if cur not in counts:
            try:
                with open(os.path.join(target, cur), "rb") as f:
                    counts[cur] = f.read().count(b"\n") + 1
            except OSError:
                counts[cur] = None
        n = counts[cur]
        for part in re.split(r"\s*,\s*", spec):
            if n is not None and int(part.split("-")[0]) > n:
                out.append("%s:%s beyond end of file (%d lines; read one file per `cat -n`)" % (cur, part, n))
    return out


def run(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot")
    ap.add_argument("--save")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--target")
    ap.add_argument("--out")
    ap.add_argument("--role", choices=("red", "blue", "judge", "writer"))
    ap.add_argument("--schema", choices=("red", "blue", "judge", "writer"))
    ap.add_argument("--mask-file", help="additional secret values, one per line (as check_secret_leak.py --extra-file)")
    ap.add_argument("--legacy", action="store_true", help="accept RED rows without checklist_ids (runs saved before "
                                                          "2026-11-30)")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.schema:
        print(schema(a.schema))
        return 0
    if a.check:
        if not (a.target and a.snapshot and a.out and a.role):
            ap.error("--check needs --target, --snapshot, --out and --role")
        problems = check_target(a.target, a.snapshot)
        out_problems, n = check_out(a.out, a.role, a.target, a.legacy)
        problems += out_problems
        if os.path.isfile(a.out):
            masked = csl.mask_file(a.out, csl.mask_values(a.target, a.mask_file))
            if masked:
                print("masked: secret values in %d line(s) of %s" % (masked, os.path.basename(a.out)))
        for p in problems:
            print("NG: " + p)
        print("RESULT: %s (%s, %d line(s))" % ("NG" if problems else "OK", os.path.basename(a.out), n))
        return 1 if problems else 0
    if a.snapshot and a.save:
        files = digest(a.snapshot)
        with open(a.save, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"target": os.path.abspath(a.snapshot), "files": files}, f, ensure_ascii=False)
        print("RESULT: OK (snapshot of %d file(s))" % len(files))
        return 0
    ap.error("use --snapshot TARGET --save FILE, or --check ...")
    return 2


def self_test():
    tmp = tempfile.mkdtemp(prefix="check_handoff_")
    try:
        target = os.path.join(tmp, "target")
        os.makedirs(os.path.join(target, "src"))
        with open(os.path.join(target, "src", "a.js"), "w", encoding="utf-8") as f:
            f.write("x\n")
        with open(os.path.join(target, "config.js"), "w", encoding="utf-8") as f:
            f.write("module.exports = { sessionSecret: 'Qz7mR2vK9p0x41' };\n")
        snap = os.path.join(tmp, "snap.json")
        assert run(["--snapshot", target, "--save", snap]) == 0
        red = os.path.join(tmp, "red-01.jsonl")
        row = dict({k: "v" for k in REQUIRED["red"]}, checklist_ids=["P1.1", "DB-SQLI-02"])
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        base = ["--check", "--target", target, "--snapshot", snap, "--out", red, "--role", "red"]
        assert run(base) == 0
        # checklist_ids: IDs of the category's documents (red-01 = Input Validation: principles 1 and sqli.md, plus the
        # categories named in `category`); unknown, empty, string or missing is NG; --legacy accepts missing only
        for ids, cat, want in ((["DB-NET-08"], "v", 1), (["DB-NET-08"], "Database, Input Validation CWE-89", 0),
                               (["P1.10"], "v", 0), (["P1.11"], "v", 1), (["P5.1"], "v", 1), ([], "v", 1),
                               ("P1.1", "v", 1), (None, "v", 1)):
            r = dict(row, category=cat, checklist_ids=ids) if ids is not None else {
                k: v for k, v in dict(row, category=cat).items() if k != "checklist_ids"}
            with open(red, "w", encoding="utf-8") as f:
                f.write(json.dumps(r) + "\n")
            assert run(base) == want, (ids, cat)
            assert run(base + ["--legacy"]) == (0 if ids is None else want), (ids, cat)
        idx = checklist_index()
        assert len(idx) == 11 and idx[5][0] == "Database" and "DB-NET-08" in idx[5][1] and "P11.1" in idx[11][1], idx
        # secret values are masked in place: target config values and --mask-file lines
        mask = os.path.join(tmp, "mask.txt")
        with open(mask, "w", encoding="utf-8") as f:
            f.write("keyboard cat\n")
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(dict(row, vulnerable_code="secret: 'keyboard cat', k: \"Qz7mR2vK9p0x41\"")) + "\n")
        assert run(base + ["--mask-file", mask]) == 0
        with open(red, encoding="utf-8") as f:
            got = f.read()
        assert json.loads(got)["vulnerable_code"] == "secret: '<masked>', k: \"<masked>\"", got
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(dict(row, file_line="src/a.js:1,src/a.js:9-12")) + "\n")
        assert run(base) == 1  # a.js has 1 line (continuous numbering of cat -n over concatenated files)
        for fl in ("src/a.js:9-12; src/a.js:1", "src/a.js:1 / src/a.js:1,9"):  # the r12 form and `;` / ` / ` separators
            with open(red, "w", encoding="utf-8") as f:
                f.write(json.dumps(dict(row, file_line=fl)) + "\n")
            assert run(base) == 1, fl
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(dict(row, file_line="src/a.js:1, (.gitignore 無し)")) + "\n")
        assert run(base) == 0
        with open(red, "a", encoding="utf-8") as f:
            f.write("注入の疑い: なし\n")
        assert run(base) == 1  # legacy Japanese return line
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\nsuspected-injection: none\n")
        assert run(base) == 1
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps({"file_line": "x"}) + "\n")
        assert run(base) == 1
        with open(red, "w", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        with open(os.path.join(target, "src", "b.js"), "w", encoding="utf-8") as f:
            f.write("y\n")
        assert run(base) == 1
        os.remove(os.path.join(target, "src", "b.js"))
        with open(os.path.join(target, "src", "a.js"), "w", encoding="utf-8") as f:
            f.write("changed\n")
        assert run(base) == 1
        with open(os.path.join(target, "src", "a.js"), "w", encoding="utf-8") as f:
            f.write("x\n")
        judge = os.path.join(tmp, "judge-1.jsonl")
        memo = {"tmp": "R1.1", "v3": "a", "v4": "b", "m3": {}, "st": "memo"}
        with open(judge, "w", encoding="utf-8") as f:
            f.write(json.dumps(memo) + "\n" + json.dumps({"tmp": "R1.1", "r3": {}, "r4": {}}) + "\n")
        jbase = ["--check", "--target", target, "--snapshot", snap, "--out", judge, "--role", "judge"]
        assert run(jbase) == 0
        with open(judge, "w", encoding="utf-8") as f:
            f.write(json.dumps(memo) + "\n")
        assert run(jbase) == 1
        with open(judge, "w", encoding="utf-8") as f:  # r3 of the reasons line is a string
            f.write(json.dumps(memo) + "\n" + json.dumps({"tmp": "R1.1", "r3": "AV:N", "r4": {}}) + "\n")
        assert check_out(judge, "judge")[0] == ['line 2: r3 must be an object, not "AV:N" (--schema)']
        # WRITER: annot/residual returned as strings (r14, r15, DB run 3) are NG; arrays are OK
        writer = os.path.join(tmp, "writer-1.jsonl")
        wrow = dict({k: "v" for k in REQUIRED["writer"]}, code_ranges=["src/a.js:1"], annot=["line 1: a"], residual=[],
                    alts=[["option-A", "b", "c", "d", "e", "f"]])
        for bad, want in (({}, 0), ({"annot": "- line 1: a\n- line 2: b"}, 1), ({"residual": "remaining attack."}, 1),
                          ({"code_ranges": "src/a.js:1"}, 1), ({"alts": [["option-A", "b"]]}, 1), ({"annot": [["x"]]}, 1)):
            with open(writer, "w", encoding="utf-8") as f:
                f.write(json.dumps(dict(wrow, **bad), ensure_ascii=False) + "\n")
            probs = check_out(writer, "writer")[0]
            assert len(probs) == want and all("must be" in x for x in probs), (bad, probs)
        assert run(base[:-4] + ["--out", os.path.join(tmp, "none.jsonl"), "--role", "red"]) == 1
        # --schema: required keys equal --check's; writer equals the list in handoff-files.md section 4 (ja or en)
        assert REQUIRED["blue"] == ("n", "verdict", "evidence", "fix_suggestion_check"), REQUIRED
        sj = schema("judge")
        assert "r3\trequired" in sj and "reasons line" in sj and "st\trequired" in sj, sj
        hf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "core", "handoff-files.md")
        if os.path.isfile(hf):
            sec4 = open(hf, encoding="utf-8").read().split("## 4.")[1].split("## 5.")[0]
            keys = [k for k in re.findall(r"`([a-z_0-9]+)`（", sec4 + "`x`（") if k != "x"]
            keys += re.findall(r"・`([a-z_0-9]+)`", sec4)
            if not keys:  # English edition: "the following keys ...: `id` (...), `short_summary`, ..."
                keys = re.findall(r"(?:: |, )`([a-z_0-9]+)`", sec4.split("following keys", 1)[-1])
            want = [k for k, _, _ in SCHEMA["writer"]]
            assert sorted(set(keys)) == sorted(want), (sorted(set(keys) ^ set(want)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("self-test: OK")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
