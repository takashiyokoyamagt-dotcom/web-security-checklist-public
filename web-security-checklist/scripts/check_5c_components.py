#!/usr/bin/env python3
"""Mechanical 5c decision. Finds pairs of nearby hunks and connected components from the proposed-fix
diffs and decides whether to use 5c supplement 3.

Usage:
  python3 check_5c_components.py --members members.json --target TARGET_DIR DIFFS.jsonl [DIFFS.jsonl ...]
         [--strip-hyphen] [--json OUT.json]
  python3 check_5c_components.py --integrated integrated.diff --work WORK [--target TARGET_DIR]
  python3 check_5c_components.py --self-test

Input:
- members.json: the member temp IDs of each item after 5b (groups and single items). E.g.
  {"F1": ["I3", "U1"], "F2": ["R0104"]} (same as `members.json` in finding-arbiter.md 5b supplement 2).
- DIFFS.jsonl: one finding = one JSON line. The temp ID is one of `tmp_id` / `tmp` / `n` / `id`; the diff
  is the first present of `diff`, `fix_suggestion_check.diff`, the diff inside a string
  `fix_suggestion_check` (from the first `--- ` or `@@` line on), `fix_suggestion` (string); the location
  hint is `corrected_file_line` / `file_line`. BLUE output (`out/blue-NN.jsonl`) or `findings-log.jsonl`
  can be passed as is. Lines that are not valid JSON are ignored. If a temp ID is on several lines, the
  later line wins. --strip-hyphen removes hyphens from temp IDs before matching against members.
- --target: the audit target directory. Used to locate diff fragments without `@@` (the form allowed in
  finding-pipeline.md step 3) in the target files, the same way as `locate_snippet.py`.

Decision (finding-arbiter.md 5c, 5c supplement 3):
- Location: for a hunk with `@@`, the hunk range is the minimum to maximum of the changed lines (old line
  numbers of removed lines; for additions without removals, the old lines before and after the insertion
  point). A new file (`/dev/null`) is line 0. For a fragment without `@@`, the old side (context lines and
  `-` lines) is searched in the file of the file header (`--- a/...`) or the first file of the location
  hint; if the old side is found contiguously, the changed lines' positions are used, if scattered, the
  whole found range. If not found, or there is no old side (all lines `+`), the location hint's line range
  is used (shown under `unlocated`). File names are compared without `a/`, `b/`, `./`.
- Pair: ranges of different items in the same file that overlap or are at most 3 lines apart
  (difference 4 or less).
- Connected component: items linked by pairs. An item without a diff is a component of 1.
- DECISION: `synth` if the largest connected component holds more than half of all items (5c supplement 3:
  delegate each group to SYNTH), otherwise `sequential` (sequential merge per 5c(a)-(c); items without
  pairs are presented individually). No judgement involved. The Arbiter follows this output and, for
  `synth`, writes it in report section 9 as the prescribed procedure.

--integrated (5c supplement 2; finding-arbiter.md): every change block (a run of `-`/`+` lines) of BUILDER's integrated
diff must be tied to a finding: its old-side lines are within NEAR lines of a changed range of a finding's diff (the
`diff` of the members in WORK/findings-log.jsonl, the `group.diff` files under WORK/synth/) or of a member's
`file_line`, in the same file. Untied blocks are NG (rc1): BUILDER lists such changes as suggestions in NOTES.md
instead of applying them.
BLUE's final diff must have `@@` (finding-pipeline.md step 3). Temp IDs whose diff has no `@@` are listed as
WARN (the decision continues with the method above).
Output: pair list, connected components, the `DECISION:` line. rc0 = decision made, rc2 = input error.
Diffs of temp IDs not in members are shown as WARN and not included in the decision. WARN also when no
diff matches any temp ID of members.
Stdlib only, Python 3.9+.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import locate_snippet  # noqa: E402

NEAR = 3
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
FILE_LINE = re.compile(r"([\w./\\-]+\.[A-Za-z0-9]+):(\d+)(?:\s*-\s*(\d+))?")


def clean_path(p):
    p = p.strip().split("\t")[0]
    for pre in ("a/", "b/"):
        if p.startswith(pre):
            p = p[len(pre):]
    while p.startswith("./"):
        p = p[2:]
    return p.replace("\\", "/")


def strip_fence(diff):
    """Keep the inside of the first ``` fence when the diff is fenced (notes after it are dropped)."""
    lines = diff.split("\n")
    opens = [i for i, l in enumerate(lines) if l.strip().startswith("```")]
    if opens:
        start = opens[0] + 1
        end = next((i for i in opens[1:]), len(lines))
        return lines[start:end]
    return lines


def parse_hint(file_line):
    """'routes/a.js:8-18 , db.js:24' -> [('routes/a.js', 8, 18), ('db.js', 24, 24)]"""
    out = []
    for m in FILE_LINE.finditer(file_line or ""):
        lo = int(m.group(2))
        out.append((clean_path(m.group(1)), lo, int(m.group(3) or lo)))
    return out


def split_files(lines):
    """Split diff lines into [(path or None, [lines])] by '--- ' headers."""
    parts, path, cur = [], None, []
    for line in lines:
        if line.startswith("--- "):
            if cur:
                parts.append((path, cur))
            path, cur = line[4:], []
            continue
        if line.startswith("+++ "):
            if path is None or clean_path(path) == "/dev/null":
                path = line[4:]
            continue
        cur.append(line)
    if cur:
        parts.append((path, cur))
    return [(clean_path(p) if p else None, ls) for p, ls in parts]


def header_ranges(path, lines):
    out, cur, old_ln, prev = [], None, 0, ""

    def touch(a, b):
        cur[1] = a if cur[1] is None else min(cur[1], a)
        cur[2] = b if cur[2] is None else max(cur[2], b)

    for line in lines:
        m = HUNK.match(line)
        if m:
            if cur and cur[1] is not None:
                out.append(tuple(cur))
            cur, old_ln, prev = [path or "?", None, None], int(m.group(1)), ""
            continue
        if cur is None:
            continue
        if line.startswith("-"):
            touch(old_ln, old_ln)
            old_ln += 1
        elif line.startswith("+"):
            if not prev.startswith(("-", "+")):  # pure insertion: between the previous and next old line
                touch(max(old_ln - 1, 0), old_ln)
        elif line.startswith("\\"):
            continue
        else:
            old_ln += 1
        prev = line
    if cur and cur[1] is not None:
        out.append(tuple(cur))
    return out


def change_blocks(lines):
    """Old-side line ranges [(lo, hi)] of the change blocks of one file's diff lines (pure insertions: the old lines
    before and after the insertion point)."""
    out, cur, old_ln = [], None, 0
    for line in lines:
        m = HUNK.match(line)
        if m or not line.startswith(("-", "+")):
            if cur:
                out.append(tuple(cur))
            cur = None
            if m:
                old_ln = int(m.group(1))
            elif line.startswith(" ") or line == "":
                old_ln += 1
        elif line.startswith("-"):
            cur = [old_ln, old_ln] if cur is None else [cur[0], old_ln]
            old_ln += 1
        elif cur is None:
            cur = [max(old_ln - 1, 0), old_ln]
    if cur:
        out.append(tuple(cur))
    return out


def untied_changes(work, diff, target=None):
    """Change blocks of the integrated diff not tied to any finding (see --integrated): ["file:lo-hi", ...]"""
    with open(os.path.join(work, "members.json"), encoding="utf-8") as f:
        ids = {str(t) for ts in json.load(f).values() for t in ts}
    tied = []
    with open(os.path.join(work, "findings-log.jsonl"), encoding="utf-8") as f:
        for row in (json.loads(s) for s in f if s.strip()):
            if str(row.get("tmp_id")) in ids:
                tied += diff_ranges(row.get("diff") or "", row.get("file_line") or "", target)[0]
                tied += parse_hint(row.get("file_line") or "")
    for root, _, files in os.walk(os.path.join(work, "synth")):
        if "group.diff" in files:
            with open(os.path.join(root, "group.diff"), encoding="utf-8") as f:
                tied += diff_ranges(f.read(), "", target)[0]
    out = []
    for path, lines in split_files(strip_fence(diff.replace("\r\n", "\n"))):
        for lo, hi in change_blocks(lines):
            if not any(f == path and a - NEAR <= hi and lo <= b + NEAR for f, a, b in tied):
                out.append("%s:%d-%d" % (path, lo, hi))
    return out


def _norm(s):
    """Strip spaces and a trailing // comment (fragments often drop comments)."""
    s = s.strip()
    i = s.find(" //")
    return (s[:i] if i >= 0 else s).rstrip() if not s.startswith("//") else s


def anchor_lines(flines, old, hint):
    """Fallback when the old side is not contiguous in the file (omitted comment lines etc.).
    Map each old-side line to a file line in order: the first to the match nearest the hint,
    each next one to the first match within 10 lines after the previous. Returns {old_index: line}
    when at least half of the non-blank old lines are mapped, else None."""
    fn = [_norm(s) for s in flines]
    idx = {}
    for i, s in enumerate(fn, 1):
        if s:
            idx.setdefault(s, []).append(i)
    pos, prev = {}, None
    keys = [(k, _norm(s)) for k, s in enumerate(old) if _norm(s)]
    for k, s in keys:
        cands = idx.get(s, [])
        if prev is None:
            if cands:
                prev = min(cands, key=lambda x: (abs(x - hint) if hint else 0, x))
                pos[k] = prev
        else:
            nxt = [x for x in cands if prev < x <= prev + 10]
            if nxt:
                prev = nxt[0]
                pos[k] = prev
    return pos if keys and len(pos) * 2 >= len(keys) else None


def marked_span(pos, marks):
    """File line span of the changed old lines, from an old_index->line map."""
    known = sorted(pos)
    if not marks or not known:
        return min(pos.values()), max(pos.values())

    def at(k):  # nearest mapped old line
        j = min(known, key=lambda x: (abs(x - k), x))
        return pos[j] + (k - j) if abs(k - j) <= 1 else pos[j]
    pts = [at(k) for m in marks for k in (max(m[0], 0), max(m[1], 0)) if k <= max(known) + 1]
    pts = pts or list(pos.values())
    return min(pts), max(pts)


def fragment_range(path, lines, hints, target):
    """Range of a fragment without @@: locate its old side in the target file."""
    hint = next((h for h in hints if h[0] == path), None) if path else None
    if path is None and hints:
        path, hint = hints[0][0], hints[0]
    old, marks, prev = [], [], ""
    for line in lines:
        if not line.strip() and not line.startswith(" "):
            continue
        if line.startswith("-"):
            marks.append((len(old), len(old)))
            old.append(line[1:])
        elif line.startswith("+"):
            if not prev.startswith(("-", "+")):
                marks.append((len(old) - 1, len(old)))
        else:
            old.append(line[1:] if line.startswith(" ") else line)
        prev = line
    if path and target and any(s.strip() for s in old):
        try:
            flines = locate_snippet.read_target(target, path)
        except (OSError, SystemExit, ValueError):
            flines = None
        if flines is not None:
            res = locate_snippet.locate(flines, "\n".join(old), hint[1] if hint else None)
            if res.get("matched"):
                a, b = res["start_line"], res["end_line"]
                if len(res["chunks"]) == 1 and b - a + 1 == len(old) and marks:
                    lo = min(max(m[0], 0) for m in marks)
                    hi = max(min(m[1], len(old) - 1) for m in marks)
                    return (path, a + lo, a + hi), True
                return (path, a, b), True
            pos = anchor_lines(flines, old, hint[1] if hint else None)
            if pos:
                return (path,) + marked_span(pos, marks), True
    if hint:
        return hint, False
    return None, False


def diff_ranges(diff, file_line, target):
    """Return ([(file, lo, hi)], unlocated_count)."""
    hints = parse_hint(file_line)
    out, unlocated = [], 0
    for path, lines in split_files(strip_fence(diff)):
        if any(HUNK.match(l) for l in lines):
            out += header_ranges(path, lines)
            continue
        if not any(l.startswith(("-", "+")) for l in lines):
            continue
        rng, ok = fragment_range(path, lines, hints, target)
        if rng:
            out.append(rng)
        if not ok:
            unlocated += 1
    return out, unlocated


def row_id(row):
    for k in ("tmp_id", "tmp", "n", "id"):
        v = row.get(k)
        if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v):
            return str(v)
    return None


def embedded_diff(text):
    """BLUE's `fix_suggestion_check` may be a string where the diff follows the verdict text.
    Returns everything from the first `--- ` or `@@ ` line on."""
    lines = text.split("\n")
    for i, l in enumerate(lines):
        s = l.lstrip()
        if s.startswith("--- ") or HUNK.match(s):
            if i and lines[i - 1].strip().startswith("```"):
                i -= 1
            return "\n".join(lines[i:])
    return ""


def row_diff(row):
    if isinstance(row.get("diff"), str):
        return row["diff"]
    fsc = row.get("fix_suggestion_check")
    if isinstance(fsc, dict) and isinstance(fsc.get("diff"), str):
        return fsc["diff"]
    if isinstance(fsc, str) and embedded_diff(fsc):
        return embedded_diff(fsc)
    if isinstance(row.get("fix_suggestion"), str):
        return row["fix_suggestion"]
    return ""


def row_hint(row):
    for k in ("corrected_file_line", "file_line"):
        if isinstance(row.get(k), str) and row[k]:
            return row[k]
    return ""


def analyze(members, entries, target=None):
    """members: {unit: [tmp...]}, entries: {tmp: (diff, file_line)}."""
    unit_of = {t: u for u, ts in members.items() for t in ts}
    units = sorted(members)
    ranges = {u: [] for u in units}
    warns, unlocated, no_header = [], [], []
    for tmp, (diff, fl) in sorted(entries.items()):
        u = unit_of.get(tmp)
        if u is None:
            warns.append("diff of %s: not in members (ignored)" % tmp)
            continue
        if not any(HUNK.match(l) for l in diff.split("\n")):
            no_header.append(tmp)
        rs, miss = diff_ranges(diff, fl, target)
        ranges[u] += rs
        if miss:
            unlocated.append(tmp)
    if not any(t in entries for t in unit_of):
        warns.append("no diff matched any member (check --strip-hyphen and the ID key)")
    no_diff = [u for u in units if not ranges[u]]
    pairs = []
    for i, a in enumerate(units):
        for b in units[i + 1:]:
            where = sorted({fa for fa, la, ha in ranges[a] for fb, lb, hb in ranges[b]
                            if fa == fb and la <= hb + NEAR + 1 and lb <= ha + NEAR + 1})
            if where:
                pairs.append([a, b, where])
    parent = {u: u for u in units}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b, _ in pairs:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
    comps = {}
    for u in units:
        comps.setdefault(find(u), []).append(u)
    comps = sorted(comps.values(), key=lambda c: (-len(c), c))
    largest = len(comps[0]) if comps else 0
    decision = "synth" if units and largest * 2 > len(units) else "sequential"
    return {"units": len(units), "pairs": pairs, "components": comps, "largest": largest,
            "no_diff": no_diff, "unlocated": unlocated, "no_header": no_header, "decision": decision, "warnings": warns}


def load_entries(paths, strip_hyphen):
    out = {}
    for p in paths:
        with open(p, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                tid, d = row_id(row), row_diff(row)
                if not tid or not d:
                    continue
                if strip_hyphen:
                    tid = tid.replace("-", "")
                out[tid] = (d, row_hint(row))
    return out


def render(res):
    L = ["5c pairs (near hunks, <=%d lines): %d" % (NEAR, len(res["pairs"]))]
    L += ["  %s-%s %s" % (a, b, ",".join(w)) for a, b, w in res["pairs"]]
    L.append("components: %d (largest %d of %d units)" % (len(res["components"]), res["largest"], res["units"]))
    L += ["  [%d] %s" % (len(c), "+".join(c)) for c in res["components"] if len(c) > 1]
    if res["no_diff"]:
        L.append("units without diff: " + ",".join(res["no_diff"]))
    if res["no_header"]:
        L.append("WARN: diffs without @@ (BLUE must add them, finding-pipeline.md): " + ",".join(res["no_header"]))
    if res["unlocated"]:
        L.append("unlocated fragments (file_line used): " + ",".join(res["unlocated"]))
    L += ["WARN: " + w for w in res["warnings"]]
    L.append("DECISION: %s" % res["decision"])
    return "\n".join(L)


def self_test():
    import tempfile
    d1 = "--- a/x.js\n+++ b/x.js\n@@ -10,3 +10,3 @@\n a\n-b\n+B\n c\n"
    d2 = "--- a/x.js\n+++ b/x.js\n@@ -14,2 +14,3 @@\n d\n+e\n f\n"
    d3 = "--- a/x.js\n+++ b/x.js\n@@ -40,1 +40,1 @@\n-z\n+Z\n"
    d4 = "--- /dev/null\n+++ b/new.js\n@@ -0,0 +1,2 @@\n+n1\n+n2\n"
    fsc = "①構文的妥当性: 合格。確定版:\n" + d1
    assert row_diff({"fix_suggestion_check": fsc, "fix_suggestion": "x"}) == d1
    assert row_diff({"fix_suggestion_check": "合格（diffなし）", "fix_suggestion": "x"}) == "x"
    assert diff_ranges(d1, "", None) == ([("x.js", 11, 11)], 0)
    assert diff_ranges(d2, "", None) == ([("x.js", 14, 15)], 0)
    assert diff_ranges(d4, "", None) == ([("new.js", 0, 0)], 0)
    m = {"F1": ["A"], "F2": ["B"], "F3": ["C"], "F4": ["D", "E"]}
    r = analyze(m, {"A": (d1, ""), "B": (d2, ""), "C": (d3, ""), "D": (d4, ""), "X": (d3, "")})
    assert r["pairs"] == [["F1", "F2", ["x.js"]]], r["pairs"]  # 11 vs 14: 2 lines between
    assert r["decision"] == "sequential" and r["largest"] == 2
    assert r["warnings"] == ["diff of X: not in members (ignored)"]
    d5 = "--- a/x.js\n+++ b/x.js\n@@ -16,1 +16,1 @@\n-q\n+Q\n"
    d6 = "--- a/x.js\n+++ b/x.js\n@@ -20,1 +20,1 @@\n-w\n+W\n"
    r = analyze(m, {"A": (d1, ""), "B": (d2, ""), "C": (d5, ""), "D": (d6, "")})
    assert r["largest"] == 4 and r["decision"] == "synth", r
    d7 = "--- a/x.js\n+++ b/x.js\n@@ -21,1 +21,1 @@\n-w\n+W\n"
    r = analyze({"F1": ["A"], "F2": ["B"]}, {"A": (d1, ""), "B": (d7, "")})  # 11 vs 21: far
    assert r["pairs"] == [] and r["decision"] == "sequential"
    d8 = d1.replace("a/x.js", "a/./y.js").replace("b/x.js", "b/y.js")
    assert analyze({"F1": ["A"], "F2": ["B"]}, {"A": (d1, ""), "B": (d8, "")})["pairs"] == []
    with tempfile.TemporaryDirectory() as td:
        os.makedirs(os.path.join(td, "r"))
        with open(os.path.join(td, "r", "s.js"), "w", encoding="utf-8") as f:
            f.write("\n".join("line%d" % i for i in range(1, 31)) + "\n")
        frag = "```diff\n line9\n-line10\n+LINE10\n line11\n```\n(注記)"
        assert diff_ranges(frag, "r/s.js:8-12", td) == ([("r/s.js", 10, 10)], 0)
        ins = " line20\n+new\n line21"
        assert diff_ranges(ins, "r/s.js:20", td) == ([("r/s.js", 20, 21)], 0)
        miss = "-nothere\n+x"
        assert diff_ranges(miss, "r/s.js:3-4", td) == ([("r/s.js", 3, 4)], 1)
        allplus = "+a\n+b"
        assert diff_ranges(allplus, "r/s.js:25", td) == ([("r/s.js", 25, 25)], 1)
        r = analyze({"F1": ["A"], "F2": ["B"]}, {"A": (frag, "r/s.js:8-12"), "B": (miss, "r/s.js:3-4")}, td)
        assert r["pairs"] == [] and r["unlocated"] == ["B"], r  # 10 vs 3-4: 5 lines between
        assert r["no_header"] == ["A", "B"], r
        # --integrated: change blocks of the integrated diff must lie near a finding's diff or file_line
        w = os.path.join(td, "w")
        os.makedirs(os.path.join(w, "synth", "F2"))
        with open(os.path.join(w, "members.json"), "w", encoding="utf-8") as f:
            json.dump({"F1": ["A"], "F2": ["B", "C"]}, f)
        with open(os.path.join(w, "findings-log.jsonl"), "w", encoding="utf-8") as f:
            for r in ({"tmp_id": "A", "file_line": "x.js:10-12", "diff": d1}, {"tmp_id": "B", "file_line": "d.txt:30"},
                      {"tmp_id": "Z", "file_line": "z.js:1", "diff": d3.replace("x.js", "z.js")}):
                f.write(json.dumps(r) + "\n")
        with open(os.path.join(w, "synth", "F2", "group.diff"), "w", encoding="utf-8") as f:
            f.write(d4)
        integ = ("diff --git a/x.js b/x.js\nindex 1..2 100644\n--- a/x.js\n+++ b/x.js\n@@ -1,16 +1,16 @@\n-h\n+H\n"
                 + "".join(" c%d\n" % i for i in range(2, 9)) + "-i\n+I\n c10\n-b\n+B\n c12\n c13\n c14\n-o\n+O\n c16\n"
                 + d4 + "--- a/d.txt\n+++ b/d.txt\n@@ -28,3 +28,4 @@\n a\n b\n+c\n d\n"
                 + d3.replace("x.js", "z.js"))
        assert change_blocks(dict(split_files(integ.split("\n")))["x.js"]) == [(1, 1), (9, 9), (11, 11), (15, 15)]
        assert untied_changes(w, integ) == ["x.js:1-1", "z.js:40-40"], untied_changes(w, integ)  # 9, 15: within 3
        assert main(["--integrated", os.path.join(w, "members.json"), "--work", w]) == 0  # no diff blocks
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("diffs", nargs="*")
    ap.add_argument("--members")
    ap.add_argument("--target", help="audited directory, used to locate diff fragments without @@")
    ap.add_argument("--strip-hyphen", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--integrated", help="BUILDER's integrated diff: check that every change block is tied to a finding")
    ap.add_argument("--work", help="with --integrated: the work directory (members.json, findings-log.jsonl, synth/)")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.integrated:
        if not a.work:
            print("error: --integrated needs --work", file=sys.stderr)
            return 2
        with open(a.integrated, encoding="utf-8") as f:
            bad = untied_changes(a.work, f.read(), a.target)
        for b in bad:
            print("NG: change not tied to a finding (list it in NOTES.md as a suggestion, not applied): " + b)
        print("RESULT: %s" % ("NG (%d)" % len(bad) if bad else "OK"))
        return 1 if bad else 0
    if not a.members or not a.diffs:
        print("error: --members and at least one DIFFS.jsonl are required", file=sys.stderr)
        return 2
    try:
        with open(a.members, encoding="utf-8") as f:
            members = json.load(f)
        entries = load_entries(a.diffs, a.strip_hyphen)
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    if not isinstance(members, dict) or not all(isinstance(v, list) for v in members.values()):
        print("error: members.json must map each unit to a list of temporary IDs", file=sys.stderr)
        return 2
    members = {u: [str(t) for t in ts] for u, ts in members.items()}
    res = analyze(members, entries, a.target)
    print(render(res))
    if a.json:
        with open(a.json, "w", encoding="utf-8", newline="\n") as f:
            json.dump(res, f, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
