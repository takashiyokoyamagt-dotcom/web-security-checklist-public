#!/usr/bin/env python3
"""Run the first half of mode 3 step 3 (handoff check, aggregation, mechanical 5b and 5c decisions) in one call.

Usage:
  python3 aggregate_findings.py --work WORK --target TARGET [--mask-file FILE] [--legacy] [--force]
  python3 aggregate_findings.py --rows ROWS.jsonl --work WORK --target TARGET [--force]
  python3 aggregate_findings.py --self-test

--rows (when there are no handoff files `out/red-NN.jsonl` etc.; mode 2 etc.; finding-arbiter.md 5b supplement 2): skip
steps 1 and 2 and run only steps 3 and 4 on ROWS (JSON Lines or a JSON array; all RED/BLUE findings, one finding per
row). Keys of each row: `tmp_id` (letters, digits and `.`), `file_line`, `cwe` (an array of integers or `CWE-89`, or a
string containing `CWE-89`), `summary` (RED's summary), `verdict` (BLUE's verdict; first word CONFIRMED/PLAUSIBLE/
REFUTED), `diff` (optional; BLUE's final diff, else RED's proposed fix). Missing keys, wrong formats and duplicate
`tmp_id` are NG: nothing is written, rc1. `findings-log.jsonl` is not written (left untouched).

WORK is the output directory (the same as `findings-log.jsonl`; it must contain `out/red-NN.jsonl`, `out/blue-NN.jsonl`
and `target-snapshot.json`; references/core/handoff-files.md). Steps, in order:
1. Check: the target is unchanged since `target-snapshot.json`; the format and required keys of every `red-NN` and
   `blue-NN` (same as `check_handoff.py --check`); RED and BLUE come in pairs; BLUE's `n` corresponds to a RED id (or
   RED's row number). If there is even one NG, nothing is written, rc1. `--legacy` as in check_handoff.py (RED rows
   without `checklist_ids`). Then the `red-NN`/`blue-NN` files are masked in place (secret values of the target's
   configuration files and of `--mask-file` become `<masked>`, as in `check_handoff.py --check`), so every later output
   is masked too.
2. `findings-log.jsonl`: one row per RED finding. `tmp_id` (RED's `id` without hyphens; if there is no `id`,
   `R<NN><2-digit sequence>`), `red_id`, `cat`, `file_line`, `category`, `cwe` (the CWE numbers in `category`),
   `severity`, `summary`, `verdict` (first word of BLUE's `verdict`), `diff` (the final diff inside BLUE's
   `fix_suggestion_check`; else RED's `fix_suggestion`), `diff_source` (`blue`/`red`).
3. 5b (finding-arbiter.md 5b, 5b supplement, 5b supplement 2, 5b supplements 5-8): for CONFIRMED and PLAUSIBLE findings,
   decide every pair that has a shared CWE or a CWE of the same family (`FAMILIES`) (a share of broad CWEs only, and the
   same family, qualify when the lines overlap by at least half of the longer range, or by at least half of the shorter
   range with close summaries [5b supplement 6]. Even with no CWE relation, a pair qualifies when at least half of the
   longer range overlaps and the summaries are very close [5b supplement 7]), and make groups only of sets in which every
   pair qualifies (the same derivation as `check_5b_clique.py`). Write `5b-pair-table.md` (pair table and group table;
   the decision column holds the canonical values `merge`/`no-merge`/`chain-cut`/`attach`) and `members.json` (group or single
   item -> temporary IDs; keys `F1`..., groups first, in ascending order of member IDs), and cross-check with
   `check_5b_clique.py`.
4. 5c: compute the connected components of nearby hunks with `check_5c_components.py` and save them to
   `5c-components.txt`.
Finally print only the counts and the `DECISION:` line. If an output file already exists, rc2 unless `--force`.
No judgement involved: the Arbiter does not change whether to merge or which path to take. Stdlib only, Python 3.9+.
"""
import argparse
import glob
import io
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_5b_clique as c5b  # noqa: E402
import check_5c_components as c5c  # noqa: E402
import check_handoff as ho  # noqa: E402
import check_secret_leak as csl  # noqa: E402
from enums import canon  # noqa: E402

BROAD = {20, 200, 284, 285, 287, 306, 693, 862, 863}  # finding-arbiter.md 5b supplement (306 is a separate defect per endpoint)
# finding-arbiter.md 5b supplement 5: families of different numbers that Red tends to give the same defect. Even with no
# shared CWE, a pair in the same family qualifies when the lines overlap (the overlap of the 5b supplement). Keep the
# families small (so as not to merge different defects)
FAMILIES = {
    "exposure": {200, 201, 209, 210, 211, 213, 312, 359, 497, 538, 540},
    "authorization": {269, 284, 285, 306, 639, 862, 863},
    "cookie attributes": {614, 1004, 1275},
    "hard-coded secrets": {259, 321, 547, 798},
    "input/exceptions": {20, 248, 476, 754, 755},
}
FAMILY_OF = {c: k for k, v in FAMILIES.items() for c in v}
# 5b supplement 6: the lower bound of summary closeness when merging duplicates that describe the same defect with
# different line ranges, by an overlap of at least half of the shorter range (0 false merges on the saved data of
# r5-r10 with this value; 1 false merge at 0.20)
SIM_MIN = 0.25
# 5b supplement 7: the lower bound of summary closeness when merging, by line overlap (at least half of the longer
# range), a pair with neither a shared CWE nor a same-family CWE (the same defect given CWEs of different lineages)
# (0 false merges on the saved data of r5-r11 at 0.4 and 0.5; false merges at 0.3)
SIM_ANY = 0.5
# 5b supplement 8: non-broad CWEs that are a separate defect at each location (injection, resource limits, privilege
# assignment). A share of only these does not qualify without a common file (in r13, RED findings that put CWE-770 on
# every endpoint became one group and dropped out of their real groups such as GET /users; in the DB evaluation set,
# 17 SQLi findings in different files became one group. Adding 89 and 943: on the saved data the sample app goes from
# 479 to 486 items, and the DB set's detection rate of required items after merging goes from 84% to 92% with no more
# duplicates. Extending it to all CWEs splits the same defect such as XSS (view and route), and adding 1327 and 250
# doubles the DB duplicates. dev/p4/db-gate-20261116.md). Even in a common file, the pair does not qualify unless the
# lines overlap or are adjacent (separates different injection points in the same file; for the DB set, wrong merges
# 14 -> 10 pairs and detection +1; for the sample app the search SQLi splits into /search and /search/sorted.
# dev/p4/sqli-same-file-20261122.md). 94 and 330 were added after DVNA run 4 merged code injection in different
# libraries and weak randomness of a reset token and a session key into one group each; the sample app and DB sets are
# unchanged. dev/p9/red-model-5b-20261130.md. 640 was added after DVNA run 5 merged a reset link with no expiry
# (forgotPw) with the md5 reset token, which left the CWE-330 finding on the same token as a separate item; no other
# archived run changes. dev/p9/remaining-20261201.md)
LOCAL = {89, 94, 269, 330, 400, 640, 770, 943}
ADOPT = ("CONFIRMED", "PLAUSIBLE")
OUTPUTS = ("findings-log.jsonl", "5b-pair-table.md", "members.json", "5c-components.txt")


def cwes(category):
    return sorted({int(x) for x in re.findall(r"CWE-(\d+)", str(category or ""))})


def verdict_word(v):
    m = re.match(r"\s*([A-Za-z]+)", str(v or ""))
    return m.group(1).upper() if m else ""


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(s) for s in (l.strip() for l in f) if s]


def check(work, target, legacy=False):
    """Step 1. Return the list of problems and the list of category numbers"""
    problems = ho.check_target(target, os.path.join(work, "target-snapshot.json"))
    out = os.path.join(work, "out")
    reds = {re.match(r"red-(\d+)", os.path.basename(p)).group(1): p
            for p in glob.glob(os.path.join(out, "red-*.jsonl")) if re.match(r"red-\d+\.jsonl$", os.path.basename(p))}
    blues = {re.match(r"blue-(\d+)", os.path.basename(p)).group(1): p
             for p in glob.glob(os.path.join(out, "blue-*.jsonl")) if re.match(r"blue-\d+\.jsonl$", os.path.basename(p))}
    if not reds:
        problems.append("no out/red-NN.jsonl")
    for nn in sorted(set(reds) | set(blues)):
        if nn not in reds:
            problems.append("blue-%s.jsonl has no red-%s.jsonl" % (nn, nn))
        if nn not in blues:
            problems.append("red-%s.jsonl has no blue-%s.jsonl" % (nn, nn))
    for nn, p in sorted(reds.items()):
        problems += ["red-%s: %s" % (nn, x) for x in ho.check_out(p, "red", legacy=legacy)[0]]
    for nn, p in sorted(blues.items()):
        problems += ["blue-%s: %s" % (nn, x) for x in ho.check_out(p, "blue")[0]]
    return problems, sorted(set(reds) & set(blues))


def unfence(d):
    """Return only the content of the leading ``` fence (drop notes after it closes). Unchanged if there is no fence"""
    lines = d.strip("\n").split("\n")
    if lines[0].startswith("```"):
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "```"), None)
        if end:
            return "\n".join(lines[1:end]) + "\n"
    return d


def build_log(work, cats):
    rows, problems = [], []
    for nn in cats:
        red = load_jsonl(os.path.join(work, "out", "red-%s.jsonl" % nn))
        blue = load_jsonl(os.path.join(work, "out", "blue-%s.jsonl" % nn))
        rid = [str(r.get("id") or "R%s-%02d" % (nn, k)) for k, r in enumerate(red, 1)]
        bmap = {}
        for b in blue:
            key = str(b.get("n"))
            if key not in rid and key.isdigit() and 1 <= int(key) <= len(rid):
                key = rid[int(key) - 1]  # n written as RED's row number (1-based)
            if key in bmap:
                problems.append("blue-%s: duplicate n %s" % (nn, key))
            bmap[key] = b
        for key in sorted(set(bmap) - set(rid)):
            problems.append("blue-%s: n %s is not a RED id" % (nn, key))
        for r, i in zip(red, rid):
            b = bmap.get(i)
            if b is None:
                problems.append("red-%s: %s has no BLUE verdict" % (nn, i))
                continue
            fsc = b.get("fix_suggestion_check")
            d = c5c.row_diff({"fix_suggestion_check": fsc}) if fsc else ""
            src = "blue" if d else "red"
            if not d:
                d = r.get("fix_suggestion") if isinstance(r.get("fix_suggestion"), str) else ""
            d = unfence(d)
            rows.append({"tmp_id": re.sub(r"[^0-9A-Za-z.]", "", i), "red_id": i, "cat": nn,
                         "file_line": r.get("file_line"), "category": r.get("category"),
                         "cwe": cwes(r.get("category")), "severity": r.get("severity"),
                         "summary": r.get("summary"), "verdict": verdict_word(b.get("verdict")),
                         "diff": d, "diff_source": src})
    ids = [r["tmp_id"] for r in rows]
    problems += ["duplicate tmp_id %s" % t for t in sorted({t for t in ids if ids.count(t) > 1})]
    return rows, problems


ROW_KEYS = ("tmp_id", "file_line", "cwe", "summary", "verdict")


def load_rows(path):
    """Turn the --rows input (JSON Lines or a JSON array) into rows for steps 3 and 4. (rows, list of problems)"""
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        return [], ["cannot read %s: %s" % (path, e)]
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, list):
        try:
            data = [json.loads(s) for s in (x.strip() for x in text.split("\n")) if s]
        except ValueError as e:
            return [], ["%s is neither a JSON array nor JSON Lines: %s" % (path, e)]
    rows, problems = [], []
    for i, r in enumerate(data, 1):
        miss = [k for k in ROW_KEYS if not isinstance(r, dict) or k not in r]
        if miss:
            problems.append("row %d: missing %s" % (i, ",".join(miss)))
            continue
        t, c, d = str(r["tmp_id"]), r["cwe"], r.get("diff") or ""
        if not re.fullmatch(r"[0-9A-Za-z.]+", t):
            problems.append("row %d: tmp_id %r must be letters, digits and '.' only (5b supplement 2)" % (i, t))
        cw = cwes(" ".join("CWE-%s" % x if str(x).isdigit() else str(x) for x in c)) if isinstance(c, list) else cwes(c)
        if not cw:
            problems.append("row %d (%s): no CWE number in cwe %r" % (i, t, c))
        v = verdict_word(r["verdict"])
        if v not in ADOPT + ("REFUTED",):
            problems.append("row %d (%s): verdict %r is not CONFIRMED/PLAUSIBLE/REFUTED" % (i, t, r["verdict"]))
        if not isinstance(d, str):
            problems.append("row %d (%s): diff must be a string" % (i, t))
            d = ""
        rows.append({"tmp_id": t, "file_line": str(r["file_line"]), "cwe": cw, "summary": str(r["summary"]),
                     "verdict": v, "diff": unfence(d) if d.strip() else ""})
    ids = [r["tmp_id"] for r in rows]
    problems += ["duplicate tmp_id %s" % t for t in sorted({t for t in ids if ids.count(t) > 1})]
    if not data:
        problems.append("%s has no rows" % path)
    return rows, problems


def overlaps_short(x, y):
    """Overlap of 5b supplement 6: the lines shared in the same file name are at least half of the shorter range"""
    for f in sorted(set(x) & set(y)):
        sh = x[f] & y[f]
        if sh and 2 * len(sh) >= min(len(x[f]), len(y[f])):
            return f, sh
    return None


_SEP = re.compile(r"[\s、。・，,.:;()（）「」『』/\[\]{}=<>'\"`!?！？-]+")


def summary_grams(s):
    """Set of words of a summary: alphanumeric words of 2+ characters; for other text, the character bigrams of each
    fragment split at separators. Notes such as "（要検証…）" (needs verification) are removed"""
    s = re.sub(r"\(要検証[^)]*\)|（要検証[^）]*）", "", str(s or "")).lower()
    out = set(re.findall(r"[a-z0-9_]{2,}", s))
    for w in _SEP.sub(" ", re.sub(r"[a-z0-9_]+", " ", s)).split():
        out |= {w[i:i + 2] for i in range(len(w) - 1)}
    return out


def summary_sim(a, b):
    """Summary closeness: shared words / words of the smaller set (0-1)"""
    x, y = summary_grams(a), summary_grams(b)
    return len(x & y) / max(1, min(len(x), len(y)))


def _loose(a, b):
    """5b supplement 6: an overlap short of half of the longer range still qualifies when at least half of the shorter
    range overlaps and the summaries are close. A note or None"""
    ov = overlaps_short(c5b.spans(a["file_line"]), c5b.spans(b["file_line"]))
    if not ov:
        return None
    s = summary_sim(a.get("summary"), b.get("summary"))
    if s < SIM_MIN:
        return None
    return "line overlap %s:%s (at least half of the shorter range; summary closeness %.2f)" % (ov[0], c5b.compact(ov[1]), s)


def _unrelated(a, b):
    """5b supplement 7: a pair with no CWE relation qualifies with a line overlap and summary closeness >= SIM_ANY.
    (CWEs, True, note) or None"""
    ov = c5b.overlaps(c5b.spans(a["file_line"]), c5b.spans(b["file_line"]))
    s = summary_sim(a.get("summary"), b.get("summary")) if ov else 0
    if s < SIM_ANY:
        return None
    return (set(a["cwe"]) | set(b["cwe"]), True,
            "no CWE relation; line overlap %s:%s (summary closeness %.2f)" % (ov[0], c5b.compact(ov[1]), s))


def near(x, y):
    """5b supplement 8: in the same file name, the lines overlap by 1+ line or are adjacent (34 and 35)"""
    return any(x[f] & {n + d for n in y[f] for d in (-1, 0, 1)} for f in set(x) & set(y))


def pair_judgement(a, b):
    """(shared CWEs, qualifies?, note). None if there is neither a shared CWE nor a same-family CWE"""
    sh = set(a["cwe"]) & set(b["cwe"])
    if not sh:
        fam = {FAMILY_OF[c] for c in a["cwe"] if c in FAMILY_OF} & {FAMILY_OF[c] for c in b["cwe"] if c in FAMILY_OF}
        if not fam:
            return _unrelated(a, b)
        cw = {c for c in set(a["cwe"]) | set(b["cwe"]) if FAMILY_OF.get(c) in fam}
        head = "same-family CWE (%s); " % ", ".join(sorted(fam))
    elif sh - BROAD:
        if not (sh - BROAD - LOCAL) and not near(c5b.spans(a["file_line"]), c5b.spans(b["file_line"])):
            return sh, False, "non-broad CWE shared; no line overlap or adjacency in a common file (5b supplement 8)"
        return sh, True, "non-broad CWE shared"
    else:
        cw, head = sh, "broad CWEs only; "
    ov = c5b.overlaps(c5b.spans(a["file_line"]), c5b.spans(b["file_line"]))
    if ov:
        return cw, True, head + "line overlap %s:%s" % (ov[0], c5b.compact(ov[1]))
    loose = _loose(a, b)
    if loose:
        return cw, True, head + loose
    return cw, False, head + "insufficient line overlap"


def build_5b(rows):
    ad = [r for r in rows if r["verdict"] in ADOPT]
    by = {r["tmp_id"]: r for r in ad}
    pairs = {}
    for x, y in itertools.combinations(sorted(by), 2):
        j = pair_judgement(by[x], by[y])
        if j:
            pairs[(x, y)] = j
    ok = lambda x, y: bool(pairs.get(tuple(sorted((x, y))), (0, False))[1])  # noqa: E731
    groups = sorted((sorted(g) for g in c5b.derive(by, ok)), key=lambda g: g)
    core = {t: i for i, g in enumerate(groups) for t in g}
    # 5b supplement 9: a single left by the clique rule joins the group of the member it qualifies with at the highest
    # summary closeness, when that closeness is >= ATTACH_MIN (ties: the lower member ID). One pass; no chaining.
    attach = {}
    for s in sorted(set(by) - set(core)):
        best = None
        for t in sorted(core):
            if not ok(s, t):
                continue
            sim = summary_sim(by[s].get("summary"), by[t].get("summary"))
            if sim >= c5b.ATTACH_MIN and (best is None or sim > best[0]):
                best = (sim, t)
        if best:
            attach[s] = best
            groups[core[best[1]]] = sorted(groups[core[best[1]]] + [s])
    members, gid = {}, {}
    grouped = set()
    for g in groups:
        k = "F%d" % (len(members) + 1)
        members[k] = g
        grouped |= set(g)
        for t in g:
            gid[t] = k
    for t in sorted(set(by) - grouped):
        k = "F%d" % (len(members) + 1)
        members[k] = [t]
        gid[t] = k
    lines = ["| Pair | Shared CWE | Decision | Note |", "| --- | --- | --- | --- |"]
    cnt = {"merge": 0, "no-merge": 0, "chain-cut": 0, "attach": 0}
    for (x, y), (sh, good, note) in sorted(pairs.items()):
        j = "no-merge" if not good else ("merge" if gid[x] == gid[y] else "chain-cut")
        if j == "merge" and (x in attach or y in attach):
            s, t = (x, y) if x in attach else (y, x)
            if attach[s][1] == t:
                j = "attach"
                note += "; 5b supplement 9: attached to %s (summary closeness %.2f)" % (gid[t], attach[s][0])
            else:
                j = "chain-cut"  # another member of the group the single joined; not a merge of its own
        cnt[j] += 1
        lines.append("| %s-%s | %s | %s | %s |" % (x, y, ",".join("CWE-%d" % c for c in sorted(sh)), j, note))
    lines += ["", "| Group | Members |", "| --- | --- |"]
    lines += ["| %s | %s |" % (k, "+".join(v)) for k, v in members.items() if len(v) > 1]
    return members, "\n".join(lines) + "\n", cnt, len(ad)


def run(work, target, force=False, rows_path=None, mask_file=None, legacy=False):
    outputs = OUTPUTS[1:] if rows_path else OUTPUTS  # --rows does not write findings-log.jsonl
    if not force:
        exist = [p for p in outputs if os.path.exists(os.path.join(work, p))]
        if exist:
            print("error: already exists (use --force): " + ", ".join(exist))
            return 2
    if rows_path:
        rows, problems = load_rows(rows_path)
        cats = []
    else:
        problems, cats = check(work, target, legacy)
        vals = csl.mask_values(target, mask_file)
        n = sum(csl.mask_file(p, vals) for p in sorted(glob.glob(os.path.join(work, "out", "*.jsonl")))
                if re.match(r"(red|blue)-\d+\.jsonl$", os.path.basename(p)))
        if n:
            print("masked: secret values in %d line(s) of out/red-NN, blue-NN" % n)
        rows = []
        if not problems:
            rows, problems = build_log(work, cats)
    if problems:
        for p in problems:
            print("NG: " + p)
        print("RESULT: NG (nothing written)")
        return 1
    members, table, cnt, nad = build_5b(rows)

    def write(name, text):
        with open(os.path.join(work, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    if not rows_path:
        write("findings-log.jsonl", "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    write("5b-pair-table.md", table)
    write("members.json", json.dumps(members, ensure_ascii=False, indent=1) + "\n")
    chk = subprocess.run([sys.executable, os.path.join(HERE, "check_5b_clique.py"),
                          os.path.join(work, "5b-pair-table.md")],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
                         env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    entries = {r["tmp_id"]: (r["diff"], r["file_line"] or "") for r in rows if r["verdict"] in ADOPT and r["diff"]}
    res = c5c.analyze(members, entries, target)
    write("5c-components.txt", c5c.render(res) + "\n")
    v = {k: sum(1 for r in rows if r["verdict"] == k) for k in ("CONFIRMED", "PLAUSIBLE", "REFUTED")}
    other = len(rows) - sum(v.values())
    counts = "%d row(s) (CONFIRMED %d / PLAUSIBLE %d / REFUTED %d%s)" % (
        len(rows), v["CONFIRMED"], v["PLAUSIBLE"], v["REFUTED"], " / other %d" % other if other else "")
    if rows_path:
        print("rows: %s; adopted without diff: %d" % (counts, sum(1 for r in rows if r["verdict"] in ADOPT and not r["diff"])))
    else:
        nsrc = sum(1 for r in rows if r["verdict"] in ADOPT and r["diff_source"] == "red")
        print("handoff: OK (red/blue %d pair(s), target unchanged)" % len(cats))
        print("findings-log.jsonl: %s; adopted without BLUE diff: %d" % (counts, nsrc))
    print("5b: %d pair(s) (merge %d / no-merge %d / chain-cut %d / attach %d); %d group(s) + %d single(s) = %d item(s)"
          % (sum(cnt.values()), cnt["merge"], cnt["no-merge"], cnt["chain-cut"], cnt["attach"],
             sum(1 for m in members.values() if len(m) > 1), sum(1 for m in members.values() if len(m) == 1),
             len(members)))
    last = (chk.stdout.strip().splitlines() or ["(no output)"])[-1]
    print("check_5b_clique: rc%d %s" % (chk.returncode, last))
    print("5c: largest component %d of %d item(s); pairs %d" % (res["largest"], res["units"], len(res["pairs"])))
    for w in (["diffs without @@: " + ",".join(res["no_header"])] if res["no_header"] else []) + res["warnings"]:
        print("WARN: " + w)
    print("DECISION: %s" % res["decision"])
    return 0 if chk.returncode == 0 else 1


def self_test():
    with tempfile.TemporaryDirectory() as d:
        tgt, work = os.path.join(d, "app"), os.path.join(d, "work")
        os.makedirs(os.path.join(tgt, "routes"))
        os.makedirs(os.path.join(work, "out"))
        src = "\n".join("l%d" % i for i in range(1, 41)) + "\n"
        with open(os.path.join(tgt, "routes", "a.js"), "w", encoding="utf-8") as f:
            f.write(src)
        with open(os.path.join(work, "target-snapshot.json"), "w", encoding="utf-8") as f:
            json.dump({"files": ho.digest(tgt)}, f)

        def red(i, fl, cat):
            return {"id": i, "checklist_ids": ["P%d.1" % int(i[1:3])], "file_line": fl, "category": cat,
                    "severity": "High", "summary": "s",
                    "vulnerable_code": "c", "root_cause": "r", "failure_scenario": "f", "fix_suggestion": "x"}

        def blue(n, v, line):
            diff = "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -%d,1 +%d,1 @@\n-l%d\n+L%d\n" % (line, line, line, line)
            return {"n": n, "verdict": v, "evidence": "e", "fix_suggestion_check": "①合格。確定版:\n" + diff}

        def put(name, rows):
            with open(os.path.join(work, "out", name), "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))

        mask = os.path.join(d, "mask.txt")
        with open(mask, "w", encoding="utf-8") as f:
            f.write("Kq7-secret-Vx2\n")
        put("red-01.jsonl", [dict(red("R01-01", "routes/a.js:10-12", "入力 CWE-89"), summary="key Kq7-secret-Vx2"),
                             red("R01-02", "routes/a.js:30", "認可 CWE-862"),
                             red("R01-03", "routes/a.js:5", "x CWE-79")])
        put("blue-01.jsonl", [blue("R01-01", "CONFIRMED", 11), blue("R01-02", "PLAUSIBLE (to be confirmed)", 30),
                              blue("R01-03", "REFUTED", 5)])
        put("red-02.jsonl", [red("R02-01", "routes/a.js:10-11", "DB CWE-89"),
                             red("R02-02", "routes/a.js:20-21", "認可 CWE-862"),
                             red("R02-03", "routes/a.js:30", "IDOR CWE-639"),
                             red("R02-04", "routes/a.js:5", "CSRF CWE-352")])
        put("blue-02.jsonl", [blue(1, "CONFIRMED", 12), blue("R02-02", "CONFIRMED", 20),
                              blue("R02-03", "CONFIRMED", 30), blue("R02-04", "CONFIRMED", 5)])  # n may be the row number
        with open(os.path.join(work, "out", "blue-02.jsonl"), encoding="utf-8") as f:
            fenced = f.read().replace("確定版:\\n---", "確定版:\\n```diff\\n---", 1).replace("+L12\\n", "+L12\\n```\\n（注記）", 1)
        assert fenced.count("```") == 2, fenced
        with open(os.path.join(work, "out", "blue-02.jsonl"), "w", encoding="utf-8") as f:
            f.write(fenced)
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            rc = run(work, tgt, mask_file=mask)
            rc2 = run(work, tgt)
        finally:
            sys.stdout = old
        out = buf.getvalue()
        assert rc == 0, out
        for name in ("findings-log.jsonl", os.path.join("out", "red-01.jsonl")):
            with open(os.path.join(work, name), encoding="utf-8") as f:
                txt = f.read()
            assert "Kq7-secret" not in txt and "key <masked>" in txt, (name, txt)
        assert ho.check_out(os.path.join(work, "out", "red-01.jsonl"), "red") == ([], 3)
        legacy = os.path.join(d, "legacy", "red-01.jsonl")
        os.makedirs(os.path.dirname(legacy))
        with open(legacy, "w", encoding="utf-8") as f:
            f.write(json.dumps({k: v for k, v in red("R01-01", "a:1", "x").items() if k != "checklist_ids"}) + "\n")
        assert ho.check_out(legacy, "red")[0] == ["line 1: missing checklist_ids"]
        assert ho.check_out(legacy, "red", legacy=True)[0] == []
        assert rc2 == 2, out
        rows = load_jsonl(os.path.join(work, "findings-log.jsonl"))
        assert [r["tmp_id"] for r in rows] == ["R0101", "R0102", "R0103", "R0201", "R0202", "R0203", "R0204"], rows
        assert rows[1]["verdict"] == "PLAUSIBLE" and rows[0]["diff_source"] == "blue", rows
        assert rows[3]["diff"].startswith("--- a/") and rows[3]["diff"].endswith("+L12\n"), rows[3]  # fence and note removed
        mem = json.load(open(os.path.join(work, "members.json"), encoding="utf-8"))
        assert mem == {"F1": ["R0101", "R0201"], "F2": ["R0102", "R0203"], "F3": ["R0202"], "F4": ["R0204"]}, mem
        table = open(os.path.join(work, "5b-pair-table.md"), encoding="utf-8").read()
        assert "| R0101-R0201 | CWE-89 | merge |" in table, table
        assert "| R0102-R0202 | CWE-862 | no-merge |" in table, table
        assert "| R0102-R0203 | CWE-639,CWE-862 | merge | same-family CWE (authorization)" in table, table  # 5b supp. 5
        assert "R0204" not in table, table  # outside the families (CWE-352): no merge even on the same line
        assert canon("連鎖切断") == "chain-cut" and canon("統合") == "merge"  # legacy values still read
        P = lambda c, fl: {"cwe": c, "file_line": fl}  # noqa: E731
        assert pair_judgement(P([306], "u.js:37-45"), P([306], "up.js:16-18"))[1] is False  # 306 is broad: different locations are not merged
        assert pair_judgement(P([306], "u.js:37-45"), P([862], "u.js:37-45"))[1] is True  # authorization family
        assert pair_judgement(P([200], "u.js:39-45"), P([213], "u.js:39-45"))[1] is True  # exposure family
        # 5b supplement 8: a share of only resource limits / privilege assignment does not qualify without a common file
        assert pair_judgement(P([306, 770], "u.js:39-45"), P([307, 770], "auth.js:30-49"))[1] is False
        assert pair_judgement(P([770], "up.js:14"), P([306, 770], "up.js:10-18"))[1] is True
        assert pair_judgement(P([79], "v.ejs:8"), P([79], "c.js:6-34"))[1] is True  # outside LOCAL: merged even across files
        assert pair_judgement(P([269, 915], "auth.js:14-18"), P([269, 862], "u.js:48-58"))[1] is False
        assert pair_judgement(P([89], "inv.js:14-16"), P([89], "cust.js:26-30"))[1] is False  # SQLi in different files
        # different locations in the same file (status 14-16 vs sort 21, export 39-44 vs second-order SQLi 46-53) do not
        # qualify; overlap or adjacency does
        assert pair_judgement(P([89], "inv.js:14-16"), P([89], "inv.js:21"))[1] is False
        assert pair_judgement(P([89], "inv.js:39-44"), P([89], "inv.js:46-53"))[1] is False
        assert pair_judgement(P([89], "inv.js:21"), P([89], "inv.js:21-22"))[1] is True
        assert pair_judgement(P([943], "c.js:49-54"), P([943], "c.js:55"))[1] is True  # adjacent
        assert pair_judgement(P([330], "auth.js:40-44"), P([330], "server.js:20"))[1] is False  # weak randomness in different files
        assert pair_judgement(P([640], "auth.js:41-53"), P([640], "auth.js:19-39"))[1] is False  # reset token vs. link expiry
        assert pair_judgement(P([640], "auth.js:41-53"), P([640], "auth.js:45-50"))[1] is True  # same reset-token lines
        # 5b supplement 9 (DVNA run 6): the clique rule groups R0201+R0213+R1108 (CWE-640) and leaves R0601 (CWE-330,
        # the same md5 reset token) single; it qualifies only with R0201, at summary closeness 0.61, and is attached
        R = lambda t, c, fl, s: {"tmp_id": t, "verdict": "CONFIRMED", "cwe": c, "file_line": fl, "summary": s}  # noqa: E731
        rows6 = [
            R("R0201", [640], "core/authHandler.js:41-92",
              "パスワードリセットトークンが md5(login) という公開情報から決定的に計算できるため、任意ユーザーのパスワードを認証なしで再設定できる。"),
            R("R0213", [640], "core/authHandler.js:69-92",
              "パスワードリセット完了時に本人への通知も既存セッションの無効化も行わないため、不正リセットが気付かれず、攻撃者が維持するセッションも残る（要検証）。"),
            R("R1108", [640], "core/authHandler.js:19-92",
              "パスワードリセットのワークフローが forgotpw の要求状態を一切保持せず、token=md5(login) の決定的な値を照合するだけのため、任意ユーザーのパスワードを手順を飛ばして直接リセットできる（ワークフローバイパス）。"),
            R("R0601", [330], "core/authHandler.js:41-92",
              "パスワードリセットトークンが md5(ログイン名) という決定的な値であり、ログイン名を知る攻撃者は誰でも任意ユーザーのパスワードを再設定できる（有効期限・使い捨て性もない）。"),
        ]
        m6, t6, c6, _ = build_5b(rows6)
        assert list(m6.values()) == [["R0201", "R0213", "R0601", "R1108"]] and c6["attach"] == 1, (m6, c6)
        assert "| R0201-R0601 | CWE-330,CWE-640 | attach |" in t6 and "summary closeness 0.61)" in t6, t6
        # below ATTACH_MIN the single stays single (the pair remains chain-cut)
        rows6[3] = R("R0601", [330], "core/authHandler.js:41-92",
                     "パスワードリセットトークンが md5(ログイン名) であり、有効期限・使い捨て性もなく、総当たりの回数制限もない。")
        m6b, t6b, c6b, _ = build_5b(rows6)
        assert c6b["attach"] == 0 and ["R0601"] in m6b.values(), (m6b, c6b)
        assert pair_judgement(P([94], "calc.js:10"), P([94], "deser.js:5"))[1] is False  # code injection in different files
        assert pair_judgement(P([89], "s.js:8-18,db.js:24-26"), P([89], "db.js:25"))[1] is True  # common function
        assert pair_judgement(P([89], "c.js:13-15,32-37"), P([89], "c.js:26-30"))[1] is False  # the gap between ranges does not overlap
        assert pair_judgement(P([770], "c.js:6-17"), P([770], "c.js:22-33"))[1] is False
        assert pair_judgement(P([89], "inv.js:全体"), P([89], "inv.js:21"))[1] is False  # non-numeric lines
        # 5b supplement 6: an overlap of at least half of the shorter range qualifies only with close summaries
        Q = lambda c, fl, s: {"cwe": c, "file_line": fl, "summary": s}  # noqa: E731
        s1 = "GET /search が未認証かつ件数上限なしで、q 未指定時に全ユーザーの id・email を返す。"
        s2 = "GET /search が未認証・件数無制限で、q未指定（空文字）なら全ユーザーのメールアドレスを返す。"
        s3 = "POST /loginがdb.getのerrを無視し、DB障害を「未登録」と誤応答してログにも残さない。"
        j = pair_judgement(Q([200], "s.js:8-11", s1), Q([200], "s.js:8-18", s2))
        assert j[1] is True and "at least half of the shorter range" in j[2], j
        assert pair_judgement(Q([200], "s.js:8-11", s1), Q([200], "s.js:8-18", s3))[1] is False  # summaries far apart
        assert pair_judgement(Q([200], "s.js:8-9", s1), Q([200], "s.js:9-18", s2))[1] is True  # 1 of the shorter 2 lines
        assert pair_judgement(Q([200], "s.js:8-11", s1), Q([200], "s.js:11-18", s2))[1] is False  # 1 of 4 lines is not enough
        assert pair_judgement(Q([614], "a.js:43-47", s1), Q([1004], "a.js:46", s2))[1] is True  # also applies to the same family
        assert pair_judgement(Q([352], "a.js:43-47", s1), Q([942], "a.js:46", s2)) is None  # outside the families: not considered
        # 5b supplement 7: a pair with no CWE relation qualifies with an overlap of at least half of the longer range and
        # summary closeness >= SIM_ANY
        s4 = "パスワードを平文のままusersテーブルに保存している。"
        s5 = "パスワードを平文のままDBに保存している。"
        j = pair_judgement(Q([521], "a.js:14-27", s4), Q([256], "a.js:14-24", s5))
        assert j[1] is True and "no CWE relation" in j[2], j
        assert pair_judgement(Q([521], "a.js:14-27", s4), Q([256], "a.js:14-24", s3)) is None  # summaries far apart
        assert pair_judgement(Q([521], "a.js:14-27", s4), Q([256], "a.js:24-30", s5)) is None  # insufficient overlap
        assert summary_sim("（要検証: x）", "") == 0 and summary_sim(s1, s1) == 1.0
        assert "check_5b_clique: rc0" in out and "DECISION: sequential" in out, out
        # --rows (mode 2 etc.): the same findings passed one per row give the same 5b/5c results; findings-log.jsonl is not
        # written
        w2 = os.path.join(d, "w2")
        os.makedirs(w2)
        rp = os.path.join(w2, "rows.jsonl")
        conv = [{"tmp_id": r["tmp_id"], "file_line": r["file_line"],
                 "cwe": r["cwe"] if k % 2 else ["CWE-%d" % c for c in r["cwe"]],  # integers or "CWE-n" both work
                 "summary": r["summary"], "verdict": r["verdict"] + " (rationale)", "diff": r["diff"]}
                for k, r in enumerate(rows)]
        with open(rp, "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in conv))
        buf = io.StringIO()
        sys.stdout = buf
        try:
            rc = run(w2, tgt, rows_path=rp)
            rc2 = run(w2, tgt, rows_path=rp)
        finally:
            sys.stdout = old
        out2 = buf.getvalue()
        assert rc == 0 and rc2 == 2 and "rows: 7 row(s)" in out2 and "DECISION: sequential" in out2, out2
        assert json.load(open(os.path.join(w2, "members.json"), encoding="utf-8")) == mem
        assert open(os.path.join(w2, "5b-pair-table.md"), encoding="utf-8").read() == table
        assert sorted(os.listdir(w2)) == ["5b-pair-table.md", "5c-components.txt", "members.json", "rows.jsonl"]
        with open(rp, "w", encoding="utf-8") as f:  # JSON arrays are read too; missing keys, wrong formats and duplicates are NG and nothing is written
            json.dump([dict(conv[0], tmp_id="R01-01"), {"tmp_id": "X1"}, dict(conv[1], cwe="none"),
                       dict(conv[2], verdict="to be confirmed"), conv[3], conv[3]], f, ensure_ascii=False)
        buf = io.StringIO()
        sys.stdout = buf
        try:
            rc = run(w2, tgt, force=True, rows_path=rp)
        finally:
            sys.stdout = old
        out2 = buf.getvalue()
        for x in ("tmp_id 'R01-01'", "row 2: missing file_line", "no CWE number", "is not CONFIRMED", "duplicate tmp_id R0201"):
            assert x in out2, (x, out2)
        assert rc == 1 and json.load(open(os.path.join(w2, "members.json"), encoding="utf-8")) == mem, out2
        # a changed target and a missing BLUE file are NG and nothing is written
        with open(os.path.join(tgt, "routes", "a.js"), "a", encoding="utf-8") as f:
            f.write("x\n")
        os.remove(os.path.join(work, "out", "blue-02.jsonl"))
        buf = io.StringIO()
        sys.stdout = buf
        try:
            rc = run(work, tgt, force=True)
        finally:
            sys.stdout = old
        out = buf.getvalue()
        assert rc == 1 and "target file changed" in out and "red-02.jsonl has no blue-02.jsonl" in out, out
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work")
    ap.add_argument("--target")
    ap.add_argument("--rows", help="mode 2 etc.: findings as JSON Lines/array (5b and 5c only)")
    ap.add_argument("--mask-file", help="additional secret values, one per line (as check_secret_leak.py --extra-file)")
    ap.add_argument("--legacy", action="store_true", help="accept RED rows without checklist_ids (saved runs)")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.work and a.target):
        ap.error("--work and --target are required")
    return run(a.work, a.target, a.force, a.rows, a.mask_file, a.legacy)


if __name__ == "__main__":
    sys.exit(main())
