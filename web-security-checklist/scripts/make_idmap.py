#!/usr/bin/env python3
"""Generate the temporary-ID mapping table (TSV) and the JSON for --fill-ids mechanically from the 5c composition result
(standard library only). Prevents a recurrence of the case where final numbers assigned by hand drifted and the
chain-cut partners in the Writer's input were wrong (docs/HISTORY.md section 43).
Single items (findings not in a group) are included in the input as members with a single entry.

Input:
  --members members.json  {"<work ID>": ["<5b temporary ID>", ...]}  member temporary IDs of each final item (the 5c
                          composition result). A value may also be a dict {"members": [...], ...} (the intermediate
                          composition file can be passed as is)
  --final   final.json    {"<work ID>": "5.N"}                       final numbers
Output:
  --out-tsv  idmap.tsv    temp_id<TAB>final_number<TAB>work_id (with a header; in numeric order of the final number,
                          then temporary ID order). Read by check_5b_clique.py (2nd argument) and
                          check_cvss_decisions.py --mapping
  --out-json idmap.json   {"<member temporary IDs joined with + in ascending order>": "5.N"}.
                          Read by check_cvss_decisions.py --fill-ids --idmap.
                          Write the tmp of cvss-decisions.jsonl in the same joined form (ascending)
  --strip-hyphen          output temporary IDs with hyphen-like characters removed (check_5b_clique.py cannot handle
                          IDs with hyphens; e.g. R01-01 -> R0101. The original spelling in members is not changed)
Checks (on NG nothing is written, exit code 1):
  duplicate temporary IDs (within an item or across items, including collisions after removing hyphens) / work IDs that
  differ between members and final / the same final number on several work IDs / final number format (5.N, N a
  sequence from 1 without gaps) / ID characters (letters, digits and . only; remove hyphens with --strip-hyphen or fix
  the IDs) / empty items / spaces or tabs in work IDs. Empty input (0 final items) / duplicate keys in the JSON (both
  --members and --final).
  Temporary IDs that differ only in case (a1 and A1) are a WARN (not NG; a suspected inconsistency in ID spelling).
Output files: existing files are overwritten. A missing or unwritable output directory is NG (nothing is left behind).
  Both the TSV and the JSON are written to temporary files (<output>.tmp) first and then moved into place.
Exit code 0=OK 1=NG (including invalid input). --self-test runs the self-test. Runs on Python 3.9+."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import sys
import tempfile

ID_RE = re.compile(r"[A-Za-z0-9.]+")
FINAL_RE = re.compile(r"5\.([1-9][0-9]*)")
HYPHENS = "-‐‑–—－ー―"
HEADER = "temp_id\tfinal_number\twork_id"


def _members_of(work, v, errs):
    if isinstance(v, dict) and "members" in v:
        v = v["members"]
    if not isinstance(v, list) or not v:
        errs.append(f"{work}: members is empty or not an array of temporary IDs")
        return None
    if not all(isinstance(x, str) and x.strip() for x in v):
        errs.append(f"{work}: members has a temporary ID that is not a string or is empty")
        return None
    return list(v)


def build(members, final, strip_hyphen=False, warns=None):
    """Returns (errs, tsv_text, json_dict). If errs is not empty, the last two are None.
    If a list is passed as warns, cautions that are not NG (IDs differing only in case) are appended to it"""
    errs: list[str] = []
    if not isinstance(members, dict) or not isinstance(final, dict):
        return ["members and final must be JSON objects"], None, None
    if not members and not final:
        return ["empty input (0 final items); members and final need items"], None, None
    mem: dict[str, list[str]] = {}
    for w, v in members.items():
        if not isinstance(w, str) or not w.strip() or re.search(r"\s", w):
            errs.append(f"work ID {w!r}: empty, or contains a space, tab or newline")
            continue
        m = _members_of(w, v, errs)
        if m is not None:
            mem[w] = m
    for k in sorted(set(members) - set(final), key=str):
        errs.append(f"{k}: in members but not in final (no final number)")
    for k in sorted(set(final) - set(members), key=str):
        errs.append(f"{k}: in final but not in members (no member temporary IDs)")
    nums: dict[str, str] = {}
    for w, n in final.items():
        if not isinstance(n, str) or not FINAL_RE.fullmatch(n):
            errs.append(f"{w}: final number {n!r} is not of the form 5.N (N an integer >= 1)")
            continue
        nums[w] = n
    byn: dict[str, list[str]] = {}
    for w, n in nums.items():
        byn.setdefault(n, []).append(w)
    for n, ws in sorted(byn.items(), key=lambda x: int(x[0][2:])):
        if len(ws) > 1:
            errs.append(f"final number {n} is on several work IDs: {sorted(ws)}")
    if byn:
        got = sorted(int(n[2:]) for n in byn)
        miss = sorted(set(range(1, max(got) + 1)) - set(got))
        if miss:
            errs.append(
                "final numbers are not a sequence from 1 (missing: "
                + ", ".join(f"5.{x}" for x in miss)
                + ")"
            )
    seen: dict[str, str] = {}  # output temporary ID -> work ID
    out: dict[str, list[str]] = {}
    hyph: list[str] = []
    for w, ids in mem.items():
        outs = []
        for t in ids:
            o = t
            if strip_hyphen:
                o = "".join(c for c in t if c not in HYPHENS)
            if not ID_RE.fullmatch(o):
                if any(c in HYPHENS for c in o):
                    hyph.append(t)
                else:
                    errs.append(f"{w}: temporary ID {t!r} is not letters, digits and . only")
                continue
            if o in seen:
                where = "within the same item" if seen[o] == w else f"duplicate of {seen[o]}"
                note = f" (original spelling {t!r})" if o != t else ""
                errs.append(f"temporary ID {o}{note} is duplicated: {w} ({where})")
                continue
            seen[o] = w
            outs.append(o)
        out[w] = outs
    if hyph:
        errs.append(
            f"{len(hyph)} temporary ID(s) with hyphens (e.g. {', '.join(hyph[:3])}). "
            "Hint: check_5b_clique.py cannot handle temporary IDs with hyphens. "
            "Remove them with --strip-hyphen (write the 5b pair table and group table with the stripped IDs too) "
            "or change the IDs to letters and digits"
        )
    if errs:
        return errs, None, None
    if warns is not None:
        low: dict[str, list[str]] = {}
        for t in seen:
            low.setdefault(t.lower(), []).append(t)
        for k, v in sorted(low.items()):
            if len(v) > 1:
                warns.append(
                    f"temporary IDs differing only in case {sorted(v)} (check for inconsistent spelling)"
                )
    rows = []
    jdict = {}
    for w, ids in out.items():
        n = nums[w]
        for t in ids:
            rows.append((int(n[2:]), t, n, w))
        jdict["+".join(sorted(ids))] = n
    rows.sort()
    tsv = HEADER + "\n" + "".join(f"{t}\t{n}\t{w}\n" for _, t, n, w in rows)
    jd = dict(sorted(jdict.items(), key=lambda kv: (int(kv[1][2:]), kv[0])))
    return [], tsv, jd


def _pairs(pairs):
    keys = [k for k, _ in pairs]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    if dup:
        raise ValueError(f"duplicate key in the JSON: {dup}")
    return dict(pairs)


def _load(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f, object_pairs_hook=_pairs)


def run(members_p, final_p, tsv_p, json_p, strip_hyphen=False):
    try:
        members, final = _load(members_p), _load(final_p)
    except (OSError, ValueError) as e:
        print("NG: cannot read input:", e)
        return 1
    warns: list[str] = []
    errs, tsv, jd = build(members, final, strip_hyphen, warns)
    for w in warns:
        print("WARN:", w)
    if errs:
        for e in errs:
            print("NG:", e)
        print(f"RESULT: NG ({len(errs)}; no output file written)")
        return 1
    outs = [
        (p, text)
        for p, text in (
            (tsv_p, tsv),
            (json_p, json.dumps(jd, ensure_ascii=False, indent=1) + "\n"),
        )
        if p
    ]
    made: list[str] = []
    try:
        for (
            p,
            text,
        ) in outs:  # write everything to temporary files first (outputs stay unchanged on failure)
            made.append(p + ".tmp")
            with open(made[-1], "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        for (p, _), tmp in zip(outs, made):
            os.replace(tmp, p)
    except OSError as e:
        for tmp in made:
            with contextlib.suppress(OSError):
                os.remove(tmp)
        print("NG: cannot write output:", e)
        print("RESULT: NG (check the output location; temporary files removed)")
        return 1
    n_t = len(tsv.splitlines()) - 1
    print(f"RESULT: OK ({len(jd)} final item(s), {n_t} temporary ID(s))")
    return 0


def selftest():
    def good():
        return (
            {"F1": ["I3", "U1"], "F2": ["U3"], "S1": ["R10"]},
            {"F1": "5.2", "F2": "5.1", "S1": "5.3"},
        )

    errs, tsv, jd = build(*good())
    assert not errs, errs
    assert tsv == (
        "temp_id\tfinal_number\twork_id\n"
        "U3\t5.1\tF2\nI3\t5.2\tF1\nU1\t5.2\tF1\nR10\t5.3\tS1\n"
    ), repr(tsv)
    assert list(jd.items()) == [("U3", "5.1"), ("I3+U1", "5.2"), ("R10", "5.3")], jd
    # 5.10 comes after 5.9 (numeric order); joined keys in ascending string order
    m = {f"W{i}": [f"X{i:02d}"] for i in range(1, 11)}
    m["W3"] = ["B2", "A9", "A10"]
    f = {f"W{i}": f"5.{i}" for i in range(1, 11)}
    errs, tsv, jd = build(m, f)
    assert not errs and [r.split("\t")[1] for r in tsv.splitlines()[1:]][-1] == "5.10"
    assert jd["A10+A9+B2"] == "5.3", jd
    # members values may be dicts (intermediate composition file)
    errs, _, jd = build({"F1": {"members": ["A1", "B1"], "x": 1}}, {"F1": "5.1"})
    assert not errs and jd == {"A1+B1": "5.1"}
    # hyphen removal
    errs, tsv, jd = build({"F1": ["R01-01", "SCA-01"]}, {"F1": "5.1"}, True)
    assert not errs and jd == {"R0101+SCA01": "5.1"}, (errs, jd)

    def ng(name, m, f, want, strip=False):
        errs, tsv, jd = build(m, f, strip)
        assert errs and tsv is None and jd is None, f"[not detected!] {name}"
        assert any(want in e for e in errs), f"[message mismatch] {name}: {errs}"
        print(f"[NG detected] {name}")

    m, f = good()
    ng("temporary ID duplicated across items", {**m, "F2": ["U3", "I3"]}, f, "duplicate")
    ng("temporary ID duplicated within an item", {**m, "F2": ["U3", "U3"]}, f, "within the same item")
    ng("collision after hyphen removal", {"F1": ["R01-01", "R0101"]}, {"F1": "5.1"}, "duplicate", True)
    ng("work ID not in final", {**m, "F9": ["Z1"]}, f, "not in final")
    ng("work ID not in members", m, {**f, "F9": "5.4"}, "not in members")
    ng("duplicate final number", m, {**f, "S1": "5.1"}, "several work IDs")
    ng("gap in final numbers", m, {**f, "S1": "5.5"}, "not a sequence")
    ng("does not start at 5.1", {"F1": ["A1"]}, {"F1": "5.2"}, "missing: 5.1")
    ng("final number format (5.0)", m, {**f, "S1": "5.0"}, "not of the form 5.N")
    ng("final number format (number)", m, {**f, "S1": 3}, "not of the form 5.N")
    ng("final number format (leading space)", m, {**f, "S1": " 5.3"}, "not of the form 5.N")
    ng("ID with hyphen (no removal)", {"F1": ["R01-01"]}, {"F1": "5.1"}, "hyphen")
    ng("hyphen hint", {"F1": ["R01-01"]}, {"F1": "5.1"}, "--strip-hyphen")
    ng("characters (space)", {"F1": ["A B"]}, {"F1": "5.1"}, "not letters, digits and . only")
    ng("characters (_)", {"F1": ["A_B"]}, {"F1": "5.1"}, "not letters, digits and . only")
    ng("empty members", {"F1": []}, {"F1": "5.1"}, "empty")
    ng("empty temporary ID", {"F1": ["A1", " "]}, {"F1": "5.1"}, "is empty")
    ng("tab in work ID", {"F\t1": ["A1"]}, {"F\t1": "5.1"}, "space, tab")
    ng("not a JSON object", [], {}, "JSON objects")
    ng("empty input", {}, {}, "empty input")
    w: list[str] = []
    errs, _, _ = build(
        {"F1": ["a1"], "F2": ["A1"]}, {"F1": "5.1", "F2": "5.2"}, False, w
    )
    assert not errs and w and "only in case" in w[0], (errs, w)
    w = []
    build({"F1": ["a1"], "F2": ["B1"]}, {"F1": "5.1", "F2": "5.2"}, False, w)
    assert not w, w
    print("[WARN detected] IDs differing only in case (not NG)")
    # file I/O (files are written / not written on NG)
    with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
        p = lambda n: os.path.join(d, n)
        m, f = good()
        json.dump(m, open(p("m.json"), "w"))
        json.dump(f, open(p("f.json"), "w"))
        assert run(p("m.json"), p("f.json"), p("o.tsv"), p("o.json")) == 0
        assert open(p("o.tsv"), encoding="utf-8").read() == tsv_of(m, f)
        assert json.load(open(p("o.json"))) == {
            "U3": "5.1",
            "I3+U1": "5.2",
            "R10": "5.3",
        }
        json.dump({**f, "S1": "5.1"}, open(p("f2.json"), "w"))
        assert run(p("m.json"), p("f2.json"), p("n.tsv"), p("n.json")) == 1
        assert not os.path.exists(p("n.tsv")) and not os.path.exists(p("n.json"))
        open(p("bad.json"), "w").write("{bad")
        assert run(p("bad.json"), p("f.json"), p("x.tsv"), None) == 1
        assert run(p("none.json"), p("f.json"), p("x.tsv"), None) == 1
        # duplicate JSON keys (both --members and --final)
        open(p("dm.json"), "w").write(
            '{"F1": ["A"], "F1": ["B"], "F2": ["C"], "S1": ["D"]}'
        )
        open(p("df.json"), "w").write('{"F1": "5.1", "F1": "5.2"}')
        for mm, ff in (("dm.json", "f.json"), ("m.json", "df.json")):
            assert run(p(mm), p(ff), p("dup.tsv"), None) == 1
        assert not os.path.exists(p("dup.tsv"))
        # empty input
        open(p("e.json"), "w").write("{}")
        assert run(p("e.json"), p("e.json"), p("e.tsv"), None) == 1
        assert not os.path.exists(p("e.tsv"))
        # missing output directory: NG, not a traceback; neither file is left behind
        nodir = os.path.join(d, "nodir")
        assert (
            run(p("m.json"), p("f.json"), p("ok2.tsv"), os.path.join(nodir, "x.json"))
            == 1
        )
        assert not os.path.exists(p("ok2.tsv")) and not os.path.exists(p("ok2.tsv.tmp"))
        # existing files are overwritten (by design)
        open(p("o.tsv"), "w").write("old")
        assert run(p("m.json"), p("f.json"), p("o.tsv"), None) == 0
        assert open(p("o.tsv"), encoding="utf-8").read() == tsv_of(m, f)
    print("self-test OK (normal cases + all NG cases detected)")


def tsv_of(m, f):
    return build(m, f)[1]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--members")
    ap.add_argument("--final")
    ap.add_argument("--out-tsv")
    ap.add_argument("--out-json")
    ap.add_argument("--strip-hyphen", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        selftest()
        sys.exit(0)
    if not (a.members and a.final and (a.out_tsv or a.out_json)):
        ap.error("--members and --final, and --out-tsv or --out-json, are required")
    sys.exit(run(a.members, a.final, a.out_tsv, a.out_json, a.strip_hyphen))
