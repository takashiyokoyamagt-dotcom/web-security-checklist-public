#!/usr/bin/env python3
"""Steps (3) and (4) of 5f-2 (cvss-scoring.md "Judgement record"): compute CVSS in one batch from the valid memo rows and append the final rows.

Usage:
  python3 cvss_finalize.py --work WORK raw     # (3) compute the main vector and alternatives with calculate_cvss.py into cvss-raw-output.jsonl
  python3 cvss_finalize.py --work WORK final [--lang ja|en]  # (4) append final rows with sbs, band, attn, grp, v4diff to cvss-decisions.jsonl
  python3 cvss_finalize.py --work WORK number [--force]  # final numbering final.json (the --final of make_idmap.py)
  python3 cvss_finalize.py --self-test

WORK holds `cvss-decisions.jsonl`. Targets: each `tmp` whose valid row (highest rev) is a memo row (`st:"memo"`).
raw: compute the main vector (v3 and v4) once and, for each metric in `borderline`, the alternative once (v3.1 with
that one metric of the main vector replaced by the `alt` in the fifth element of `m3`), and append them with
`check_cvss_decisions.py --append-raw` (sequentially; do not call it in parallel). If an alternative's `score` in the
memo row ("6.5/Medium") differs from the calculated value, print `WARN: alt mismatch` (rc0; fix the memo row with
`rev+1` and run again). A `tmp` that already has a main row is skipped. A `v4` of `not-computed` (canonical value; the
legacy `未算出` is accepted, enums.py) is not computed.
final: from the last main row and the alternative rows of each `tmp`, decide the following and append the final rows
with `check_cvss_decisions.py --append`.
- `band`: `base_severity` of v3.1 (environmental metrics are not handled). None -> Low. If v3.1 failed to compute, NG and
  no final row.
- `sbs`: true if any alternative changes the v3.1 band.
- `v4diff`: only when the v3.1 band and the v4.0 `severity` (None -> Low) differ and both were computed. `cause` is
  `spec` when `v4map` is `std`, else `judgment`. `why` names the v4.0 metrics with non-default values (AT:P, UI:P/A,
  SC/SI/SA other than N) and the bands. Whether `spec` is valid (explainable by the difference between the versions'
  criteria) involves judgment, so the Arbiter reads `why` and corrects it with `rev+1` if it is wrong.
- `attn`: high if sbs or v4diff.cause=judgment, low if `borderline` is not empty, else none (with `attn_why`).
- `grp`: `<type>|<CWE numbers ascending>` (the same name for the same CWE and the same type; e.g. `off-table|CWE-20,CWE-770`;
  `off-table` [outside the baseline table] is the default type; the type is canonicalized, so a legacy `表外`
  gives `off-table` too).
- `rev` is the existing maximum + 1, `st:"final"`, `by:"arbiter"`, `calc:"std"`, `id`/`raw` null (filled in later by
  `--fill-ids`).
The notes `v4diff.why` and `attn_why` are written in the report language (`--lang`, else report_lang in
WORK/run-config.json, else en).
number: sort the items of `members.json` by the final row's `band` (Critical -> Low), then findings that are not
unused before unused ones (final row `unused`; finding-final.md 5f "Ordering (unused findings)"), the v3.1 base score
descending and the order of `members.json`, number them from `5.1` and write `final.json` (`{"F1":"5.2"}`). NG if an item has no
final row or main row. An existing file gives rc2 unless `--force`.
Output is only the counts and the WARN/NG lines. Stdlib only, Python 3.9+ (computing needs the dependencies of
calculate_cvss.py).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import report_i18n as I  # noqa: E402
from report_i18n import T  # noqa: E402
from enums import canon  # noqa: E402

UNCALC = "not-computed"  # canonical "not calculated" value of the record (legacy 未算出 via enums.canon)
OFF_TABLE = "off-table"  # canonical default `type` (outside the baseline table; legacy 表外)
V4_NONDEFAULT = (("AT", "N"), ("UI", "N"), ("SC", "N"), ("SI", "N"), ("SA", "N"))


def env():
    return dict(os.environ, PYTHONIOENCODING="utf-8")


def load(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(s) for s in (l.strip() for l in f) if s]


def effective(rows):
    out = {}
    for o in rows:
        t = o.get("tmp")
        if t is not None and (t not in out or o.get("rev", 0) >= out[t].get("rev", 0)):
            out[t] = o
    return out


def max_rev(rows):
    out = {}
    for o in rows:
        out[o["tmp"]] = max(out.get(o["tmp"], 0), o.get("rev", 0))
    return out


def band(sev):
    s = str(sev or "")
    return "Low" if s.lower() in ("none", "") else s[:1].upper() + s[1:].lower()


def calc(v3, v4=None):
    a = [sys.executable, os.path.join(HERE, "calculate_cvss.py"), "--v3-vector", v3]
    if v4:
        a += ["--v4-vector", v4]
    p = subprocess.run(a, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", errors="replace", env=env())
    return p.returncode, p.stdout, p.stderr


def append_raw(work, out, tmp, of=None):
    a = [sys.executable, os.path.join(HERE, "check_cvss_decisions.py"), "--append-raw",
         os.path.join(work, "cvss-raw-output.jsonl"), "--id", tmp]
    if of:
        a += ["--kind", "alt", "--of", of]
    p = subprocess.run(a, input=out, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8",
                       errors="replace", env=env())
    return p.returncode, p.stdout


def swap(v3, metric, val):
    return re.sub(r"(/%s:)[A-Z]" % re.escape(metric), lambda m: m.group(1) + val, v3)


def do_raw(work):
    dec = load(os.path.join(work, "cvss-decisions.jsonl"))
    have = {r["id"] for r in load(os.path.join(work, "cvss-raw-output.jsonl")) if r.get("kind") != "alt"}
    todo = [o for t, o in sorted(effective(dec).items()) if o.get("st") == "memo" and t not in have]
    ng, warn, n_main, n_alt = [], [], 0, 0
    for o in todo:
        tmp = o["tmp"]
        rc, out, err = calc(o["v3"], o.get("v4") if o.get("v4") and canon(o.get("v4")) != UNCALC else None)
        if rc != 0 or not out.strip().startswith("{"):
            ng.append("%s: calculate_cvss.py rc%d %s" % (tmp, rc, (err or out).strip()[:200]))
            continue
        rc, msg = append_raw(work, out, tmp)
        if rc:
            ng.append("%s: --append-raw %s" % (tmp, msg.strip()[:200]))
            continue
        n_main += 1
        for m in o.get("borderline") or []:
            spec = (o.get("m3") or {}).get(m)
            alt = spec[4] if isinstance(spec, list) and len(spec) > 4 and isinstance(spec[4], dict) else None
            if not alt or not alt.get("alt"):
                ng.append("%s: borderline %s has no alt in m3" % (tmp, m))
                continue
            rc, aout, err = calc(swap(o["v3"], m, alt["alt"]))
            if rc != 0:
                ng.append("%s/%s: calculate_cvss.py rc%d %s" % (tmp, m, rc, (err or aout).strip()[:200]))
                continue
            rc, msg = append_raw(work, aout, tmp, m)
            if rc:
                ng.append("%s/%s: --append-raw %s" % (tmp, m, msg.strip()[:200]))
                continue
            n_alt += 1
            j = json.loads(aout).get("v3", {})
            got = "%s/%s" % (j.get("base_score"), band(j.get("base_severity")))
            ok = {got, "%s/%s" % (j.get("base_score"), j.get("base_severity"))}
            if str(alt.get("score", "")).replace(" ", "") not in ok:
                warn.append("alt mismatch %s %s: memo %s, calculated %s" % (tmp, m, alt.get("score"), got))
    for w in warn:
        print("WARN: " + w)
    for x in ng:
        print("NG: " + x)
    print("raw: %d main + %d alt appended (%d tmp already had a main row)" % (n_main, n_alt, len(have)))
    return 1 if ng else 0


def v4_nondefault(v4):
    out = []
    for m, d in V4_NONDEFAULT:
        mm = re.search(r"/%s:([A-Z])" % m, v4 or "")
        if mm and mm.group(1) != d:
            out.append("%s:%s" % (m, mm.group(1)))
    return out


def final_row(o, mains, alts, rev, lang="ja"):
    raw = mains[-1]["raw"]
    v3, v4 = raw.get("v3") or {}, raw.get("v4") or {}
    if "error" in v3 or "base_severity" not in v3:
        return None, "v3.1 not calculated (%s)" % v3.get("error", "no v3")
    b3 = band(v3["base_severity"])
    sbs = any(band((a["raw"].get("v3") or {}).get("base_severity")) != b3 for a in alts
              if "base_severity" in (a["raw"].get("v3") or {}))
    f = {k: v for k, v in o.items() if k not in ("seq", "ts", "rev_why")}
    cwes = sorted({str(c) for c in o.get("cwe") or []}, key=lambda c: int(re.sub(r"\D", "", c) or 0))
    f.update(rev=rev, st="final", by="arbiter", id=None, raw=None, calc="std", band=b3, sbs=sbs,
             grp="%s|%s" % (canon(o.get("type")) or OFF_TABLE, ",".join(cwes)))
    f.pop("v4diff", None)
    if "error" not in v4 and "severity" in v4:
        b4 = band(v4["severity"])
        if b4 != b3:
            cause = "spec" if o.get("v4map") == "std" else "judgment"
            names = v4_nondefault(o.get("v4"))
            f["v4diff"] = {"cause": cause, "why": T("cf.why", lang, names=T("cf.names_sep", lang).join(names) if names
                                                     else T("cf.why_formula", lang), b3=b3, b4=b4)}
    if sbs or f.get("v4diff", {}).get("cause") == "judgment":
        f["attn"], f["attn_why"] = "high", T("cf.attn_sbs", lang) if sbs else T("cf.attn_v4", lang)
    elif o.get("borderline"):
        f["attn"], f["attn_why"] = "low", T("cf.attn_border", lang, m=",".join(o["borderline"]))
    else:
        f["attn"] = "none"
        f.pop("attn_why", None)
    return f, None


def do_final(work, lang=None):
    lang = I.report_lang(work, lang)
    path = os.path.join(work, "cvss-decisions.jsonl")
    dec = load(path)
    raws = {}
    for r in load(os.path.join(work, "cvss-raw-output.jsonl")):
        raws.setdefault(r["id"], []).append(r)
    revs = max_rev(dec)
    rows, ng = [], []
    for tmp, o in sorted(effective(dec).items()):
        if o.get("st") != "memo":
            continue
        rs = raws.get(tmp, [])
        mains = [r for r in rs if r.get("kind") != "alt"]
        if not mains:
            ng.append("%s: no main row in cvss-raw-output.jsonl (run raw first)" % tmp)
            continue
        alts = [r for r in rs if r.get("kind") == "alt"]
        missing = set(o.get("borderline") or []) - {a.get("of") for a in alts}
        if missing:
            ng.append("%s: no alt row for %s" % (tmp, ",".join(sorted(missing))))
            continue
        f, err = final_row(o, mains, alts, revs[tmp] + 1, lang)
        if err:
            ng.append("%s: %s" % (tmp, err))
            continue
        rows.append(f)
    if rows:
        p = subprocess.run([sys.executable, os.path.join(HERE, "check_cvss_decisions.py"), "--append", path],
                           input="".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", env=env())
        if p.returncode:
            ng.append("--append rc%d: %s" % (p.returncode, p.stdout.strip()[-400:]))
            rows = []
    for x in ng:
        print("NG: " + x)
    cnt = {}
    for r in rows:
        cnt[r["band"]] = cnt.get(r["band"], 0) + 1
    print("final: %d row(s) appended %s; attn high %d, sbs %d, v4diff %d" % (
        len(rows), json.dumps(cnt, ensure_ascii=False), sum(r["attn"] == "high" for r in rows),
        sum(bool(r["sbs"]) for r in rows), sum("v4diff" in r for r in rows)))
    return 1 if ng else 0


BAND_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def numbering(members, dec, raws):
    eff = effective(dec)
    keys, ng = {}, []
    for i, (u, ms) in enumerate(members.items()):
        tmp = "+".join(sorted(ms))
        o = eff.get(tmp)
        mains = [r for r in raws.get(tmp, []) if r.get("kind") != "alt"]
        if not o or o.get("st") != "final" or not mains:
            ng.append("%s (%s): no final row or main raw row" % (u, tmp))
            continue
        keys[u] = (BAND_ORDER.get(o.get("band"), 9), 1 if o.get("unused") else 0,  # unused last in their band
                   -float(mains[-1]["raw"].get("v3", {}).get("base_score") or 0), i)
    order = sorted(keys, key=keys.get)
    return {u: "5.%d" % k for k, u in enumerate(order, 1)}, ng


def do_number(work, force=False):
    out = os.path.join(work, "final.json")
    if os.path.exists(out) and not force:
        print("error: %s already exists (use --force)" % out)
        return 2
    with open(os.path.join(work, "members.json"), encoding="utf-8") as f:
        members = json.load(f)
    raws = {}
    for r in load(os.path.join(work, "cvss-raw-output.jsonl")):
        raws.setdefault(r["id"], []).append(r)
    fin, ng = numbering(members, load(os.path.join(work, "cvss-decisions.jsonl")), raws)
    for x in ng:
        print("NG: " + x)
    if ng:
        return 1
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(fin, f, ensure_ascii=False, indent=1)
        f.write("\n")
    print("number: %d item(s) -> final.json" % len(fin))
    return 0


def self_test():
    o = {"tmp": "A1", "cat": "x", "cwe": ["CWE-89"], "type": "表外", "v3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
         "v4": "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "v4map": "std",
         "m3": {"AC": ["L", "a.js:1", "f", "迷:x", {"alt": "H", "score": "5.9/Medium", "why": "w"}]},
         "dev": [], "borderline": ["AC"], "by": "sub", "rev": 1, "st": "memo", "seq": 3, "ts": "t"}
    mains = [{"raw": {"v3": {"base_score": 7.5, "base_severity": "High"}, "v4": {"score": 6.3, "severity": "Medium"}}}]
    alts = [{"kind": "alt", "of": "AC", "raw": {"v3": {"base_score": 5.9, "base_severity": "Medium"}}}]
    f, err = final_row(o, mains, alts, 2)
    assert err is None and f["band"] == "High" and f["sbs"] is True and f["attn"] == "high", f
    assert f["grp"] == "off-table|CWE-89" and f["rev"] == 2 and f["st"] == "final" and "seq" not in f, f
    assert f["v4diff"] == {"cause": "spec", "why": "AT:P（v3.1:High→v4.0:Medium）"}, f
    o2 = dict(o, borderline=[], v4map="AT:Pを逸脱", type="防御不足")
    f, _ = final_row(o2, mains, [], 2)
    assert f["sbs"] is False and f["attn"] == "high" and f["v4diff"]["cause"] == "judgment" and f["grp"] == "防御不足|CWE-89", f
    f, _ = final_row(dict(o, type="off-table"), mains, alts, 2)
    assert f["grp"] == "off-table|CWE-89", f  # canonical and legacy type give the same group
    assert canon("未算出") == UNCALC and canon(UNCALC) == UNCALC
    mains0 = [{"raw": {"v3": {"base_score": 0.0, "base_severity": "None"}, "v4": {"error": "x"}}}]
    f, _ = final_row(dict(o, borderline=[]), mains0, [], 2)
    assert f["band"] == "Low" and "v4diff" not in f and f["attn"] == "none", f
    f, _ = final_row(o, mains, alts, 2, "ja")
    assert f["attn_why"] == "別案でv3.1の帯が変わる", f
    f, _ = final_row(o, mains, alts, 2, "en")
    assert f["attn_why"] == "an alternative changes the v3.1 band" and f["v4diff"]["why"] == "AT:P (v3.1:High→v4.0:Medium)", f
    f, _ = final_row(dict(o2, v4="CVSS:4.0/AV:N/AT:N/UI:N/SC:N/SI:N/SA:N"), mains, [], 2, "en")
    assert f["v4diff"]["why"] == "difference in the VC/VI/VA formula (v3.1:High→v4.0:Medium)", f
    f, _ = final_row(dict(o, borderline=["AC"]), mains, [dict(alts[0], raw={"v3": {"base_severity": "High"}})], 2, "en")
    assert f["attn"] == "low" and f["attn_why"] == "metrics marked uncertain/exception/deviation (AC)", f
    f, err = final_row(o, [{"raw": {"v3": {"error": "bad"}}}], [], 2)
    assert f is None and "not calculated" in err
    assert swap("CVSS:3.1/AV:N/AC:L/PR:N", "AC", "H") == "CVSS:3.1/AV:N/AC:H/PR:N"
    assert v4_nondefault("CVSS:4.0/AV:N/AT:N/UI:P/SC:L/SI:N/SA:N") == ["UI:P", "SC:L"]
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "cvss-decisions.jsonl"), "w", encoding="utf-8") as fp:
            fp.write(json.dumps(dict(o, rev=1)) + "\n" + json.dumps(dict(o, rev=2, rev_why="x")) + "\n")
        eff = effective(load(os.path.join(d, "cvss-decisions.jsonl")))
        assert eff["A1"]["rev"] == 2 and max_rev(load(os.path.join(d, "cvss-decisions.jsonl")))["A1"] == 2
        import io
        old, sys.stdout = sys.stdout, io.StringIO()
        try:
            rc = do_final(d, "ja")
            out = sys.stdout.getvalue()
        finally:
            sys.stdout = old
        assert rc == 1 and "no main row" in out, out
    mem = {"F1": ["A1"], "F2": ["B1", "B2"], "F3": ["C1"]}
    dec2 = [{"tmp": "A1", "st": "final", "band": "Medium", "rev": 2}, {"tmp": "B1+B2", "st": "final", "band": "High", "rev": 2},
            {"tmp": "C1", "st": "final", "band": "Medium", "rev": 2}]
    rw = {"A1": [{"raw": {"v3": {"base_score": 5.3}}}], "B1+B2": [{"raw": {"v3": {"base_score": 7.5}}}],
          "C1": [{"raw": {"v3": {"base_score": 6.5}}}]}
    fin, ng = numbering(mem, dec2, rw)
    assert not ng and fin == {"F2": "5.1", "F3": "5.2", "F1": "5.3"}, fin
    fin, ng = numbering(mem, dec2[:2], rw)
    assert ng and "F3" in ng[0], ng
    # an unused finding goes after the in-use findings of its band even with a higher score (DVNA run 3 ja: 5.67/5.68)
    dec3 = [dict(dec2[0]), dict(dec2[1]), dict(dec2[2], unused=True)]
    fin, ng = numbering(mem, dec3, rw)
    assert not ng and fin == {"F2": "5.1", "F1": "5.2", "F3": "5.3"}, fin
    fin, ng = numbering(mem, [dict(dec2[0]), dict(dec2[1], unused=True), dict(dec2[2])], rw)
    assert not ng and fin == {"F2": "5.1", "F3": "5.2", "F1": "5.3"}, fin  # the band does not change for unused findings
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", nargs="?", choices=("raw", "final", "number"))
    ap.add_argument("--work")
    ap.add_argument("--force", action="store_true")
    I.add_lang_arg(ap)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.work and a.step):
        ap.error("--work and raw|final|number are required")
    if a.step == "number":
        return do_number(a.work, a.force)
    return do_raw(a.work) if a.step == "raw" else do_final(a.work, a.lang)


if __name__ == "__main__":
    sys.exit(main())
