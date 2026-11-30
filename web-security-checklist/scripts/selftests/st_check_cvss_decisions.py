"""Body of the self-test (--self-test) of check_cvss_decisions.py. Split out of the main file (to reduce what is read; P6).
Not run on its own; `python3 scripts/check_cvss_decisions.py --self-test` calls it.
Copies the names (functions, constants) of the main module into this module's namespace, then runs the original code as is."""
from __future__ import annotations

import argparse
import contextlib
import copy
import datetime
import difflib
import io
import itertools
import json
import os
import re
import sys
import tempfile
import unicodedata

_MAIN_FILE = None  # path of the main file (set by _st_entry)
_MAIN_GLOBALS = None  # globals() of the main file; checks that temporarily change a main constant rewrite this


def selftest(verbose=False):
    import random
    import subprocess

    V = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

    def alt_vec(m, x):
        return "/".join(
            ["CVSS:3.1"] + [f"{k}:{x if k == m else v}" for k, v in vec(V).items()]
        )

    def mk(tmp, borderline=False):
        m = {k: [v, "a.js:1", "事実", "default"] for k, v in vec(V).items()}
        r = {
            "tmp": tmp,
            "id": "5." + tmp[1:],
            "cat": "x",
            "cwe": ["CWE-89"],
            "type": "SQLi",
            "grp": "g",
            "v3": V,
            "v4": V4,
            "band": "High",
            "m3": m,
            "v4map": "std",
            "dev": [],
            "borderline": [],
            "sbs": False,
            "attn": "none",
            "calc": "std",
            "raw": int(tmp[1:]),
            "by": "arbiter",
            "rev": 1,
            "st": "final",
        }
        if borderline:  # I is borderline; alternative I:H (9.1/Critical) already calculated
            m["I"][3] = "迷:複文可否が未確認"
            m["I"].append({"alt": "H", "score": "7.5/High", "why": "複文可なら"})
            r["borderline"] = ["I"]
            r["attn"] = "low"
            r["attn_why"] = "複文可否"
        return r

    def rw(t, r):
        return {
            "id": t,
            "raw": {
                "v3": {"vector": r["v3"], "base_score": 7.5, "base_severity": "High"},
                "v4": {"vector": r["v4"], "score": 8.7, "severity": "High"},
            },
        }

    ERR = {
        "vector": V4.replace("/SA:N", ""),
        "error": 'Invalid CVSS v4.0 vector: Missing mandatory metrics "SA"',
    }  # shape of a calculation-error output of the real calculate_cvss.py (vector and error)

    def envify(d, r):  # apply environmental metrics (CR:H): main and alternative both get environmental scores
        for x in d:
            x[1]["v3"] += "/CR:H"
            x[1]["band"] = "Critical"
        for x in r:
            v = x[1]["raw"]["v3"]
            v["vector"] += "/CR:H"
            v["environmental_score"] = 9.3
            v["environmental_severity"] = "Critical"

    def altraw(t, m="I", vv=None, sc_=(7.5, "High")):
        return {
            "id": t,
            "kind": "alt",
            "of": m,
            "raw": {
                "v3": {
                    "vector": vv or alt_vec(m, "H"),
                    "base_score": sc_[0],
                    "base_severity": sc_[1],
                },
                "v4": {},
            },
        }

    a, b, c = mk("F1"), mk("F2"), mk("F3", True)
    D = [(1, a), (2, b), (3, c)]
    R = [(1, rw("F1", a)), (2, rw("F2", b)), (3, rw("F3", c)), (4, altraw("F3"))]

    def go(d, r, **k):
        if not k.pop(
            "nomemo", False
        ):  # working-memo rows right after the decision (placed after the final rows; with the same rev the effective row is the final row)
            d = d + [
                (100 + i, {**x, "st": "memo"})
                for i, (_, x) in enumerate(d)
                if x.get("st") == "final"
            ]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ok = check(d, r, final=True, adopted=k.pop("adopted", 3), **k)
        return ok, buf.getvalue()

    ok, out = go(D, R)
    assert ok, out

    def okcase(name, f, **k):  # variant of the normal case: fails unless OK
        d2, r2 = copy.deepcopy(D), copy.deepcopy(R)
        f(d2, r2)
        ok, out = go(d2, r2, **k)
        assert ok, f"{name}: {out}"
        print(f"[OK confirmed] {name}")

    okcase(
        "v4 calculation error (real output shape) + v4=未算出",
        lambda d, r: (
            r[0][1]["raw"].update(v4=copy.deepcopy(ERR)),
            d[0][1].update(v4=UNCALC),
        ),
    )

    def _env_ok(d, r):
        envify(d, r)
        d[2][1]["m3"]["I"][4]["score"] = "9.3/Critical"

    okcase("environmental metrics + correct alt", _env_ok)
    okcase(
        "evidence a.js:9,10 and a Windows path",
        lambda d, r: (
            d[0][1]["m3"]["C"].__setitem__(1, "a.js:9,10"),
            d[0][1]["m3"]["AV"].__setitem__(1, "C:\\src\\a.js:9"),
        ),
    )
    okcase(
        "F5 load balancer in attn_why is not a temporary ID",
        lambda d, r: d[2][1].update(attn_why="F5ロードバランサ配下か未確認"),
    )

    def _zero(d, r):  # v3.1=0.0 (C/I/A all N): raw class None, band Low (rule)
        Z = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
        d[1][1]["v3"] = Z
        d[1][1]["m3"]["C"][0] = "N"
        d[1][1]["band"] = "Low"
        r[1][1]["raw"]["v3"] = {"vector": Z, "base_score": 0.0, "base_severity": "None"}
        r[1][1]["raw"]["v4"].update(score=0.0, severity="None")

    okcase("v3.1=0.0 (raw class None) has band=Low", _zero)

    def _vd(
        cause, attn="none", v4sev="Medium", **kw
    ):  # F1: mismatch v3.1=High / v4.0=v4sev
        def f(d, r):
            r[0][1]["raw"]["v4"]["severity"] = v4sev
            if cause:
                d[0][1]["v4diff"] = {"cause": cause, "why": "ATの扱い"}
            if attn != "none":
                d[0][1].update(attn=attn, attn_why="要吟味")
            d[0][1].update(kw)

        return f

    okcase("bands differ, v4diff=spec (v4map=std)", _vd("spec"))
    okcase("bands differ, v4diff=judgment + attn=high", _vd("judgment", "high"))
    okcase(
        "even if environmental metrics change the band, v4diff compares base values (not needed when base values agree)",
        lambda d, r: (envify(d, r), d[2][1]["m3"]["I"][4].update(score="9.3/Critical")),
    )
    okcase(
        "v4 None (0.0) counts as Low and agrees (no v4diff needed)",
        lambda d, r: (_zero(d, r), r[1][1]["raw"]["v4"].update(severity="None")),
    )

    def _reraw(
        d, r
    ):  # re-append F1's main row at the end of raw (re-run after overwriting); the final row's raw is the last row
        r.append((5, copy.deepcopy(r[0][1])))
        d[0][1]["raw"] = 5

    okcase("main raw row appended again (the last row is effective)", _reraw)
    case_reraw = (
        "main raw row appended again but the final row's raw is the old row",
        lambda d, r: r.append((5, copy.deepcopy(r[0][1]))),
    )
    UW = "grep:SECRET→定義1件・参照0件"
    okcase(
        "unused finding at the end of the same band",
        lambda d, r: d[2][1].update(unused=True, unused_why=UW),
    )

    def _chg(d, r):  # the Arbiter overwrote the previous rev's vector (rev0=sub, final row=Arbiter)
        prev = {**d[0][1], "st": "memo", "rev": 0, "by": "sub", "v3": V + "/CR:H"}
        d.append((0, prev))

    okcase("overwrite without rechk (re-checking the old format is WARN only)", _chg)
    okcase(
        "overwrite with all rechk items",
        lambda d, r: (_chg(d, r), d[0][1].update(rechk=list(RECHK))),
    )
    # canonical record values (enums.py) and the legacy Japanese ones are both accepted
    def _canon_tags(d, r):
        d[2][1]["m3"]["I"][3] = "unsure: multiple statements not confirmed"
        d[0][1]["m3"]["C"][3] = "table: SQLi"
        d[1][1]["m3"]["AV"][3] = "principle: AV"

    okcase("canonical rule tags (table:/principle:/unsure:)", _canon_tags)
    okcase(
        "legacy v4=未算出 with a calculation error",
        lambda d, r: (r[0][1]["raw"].update(v4=copy.deepcopy(ERR)), d[0][1].update(v4="未算出")),
    )
    okcase("legacy type 表外 and canonical off-table", lambda d, r: (d[0][1].update(type="表外"), d[1][1].update(type="off-table")))
    assert canon_row({"m3": {"I": ["L", "a.js:1", "x", "逸脱: y"]}, "v3": "未算出", "type": "表外"}) == {
        "m3": {"I": ["L", "a.js:1", "x", "deviation: y"]}, "v3": "not-computed", "type": "off-table"}
    print("[normal cases]")
    print(out.rstrip())
    cases = []

    def case(name, f, **k):
        cases.append((name, f, k))

    def _env_bad(d, r):
        envify(d, r)
        r[3][1]["raw"]["v3"]["vector"] = alt_vec("AV", "L") + "/CR:H"

    case("environmental metrics + unrelated alt", _env_bad)
    case("bands differ but no v4diff", _vd(None))
    case(
        "invalid v4diff cause",
        lambda d, r: (_vd("spec")(d, r), d[0][1]["v4diff"].update(cause="other")),
    )
    case(
        "empty v4diff why",
        lambda d, r: (_vd("spec")(d, r), d[0][1]["v4diff"].update(why=" ")),
    )
    case(
        "v4diff why without a v4 metric name",
        lambda d, r: (_vd("spec")(d, r), d[0][1]["v4diff"].update(why="版の違い")),
    )
    case(
        "v4diff why is not a string",
        lambda d, r: (_vd("spec")(d, r), d[0][1]["v4diff"].update(why=5)),
    )
    case(
        "v4diff cause capitalized/with spaces",
        lambda d, r: (_vd("spec")(d, r), d[0][1]["v4diff"].update(cause="Spec")),
    )
    case(
        "v4diff is a list",
        lambda d, r: (_vd("spec")(d, r), d[0][1].update(v4diff=["spec"])),
    )
    case("v3.1=High / v4.0=None (counts as Low) without v4diff", _vd(None, v4sev="None"))
    case(
        "v4diff left on a row whose v4 is not calculated",
        lambda d, r: (
            r[0][1]["raw"].update(v4=copy.deepcopy(ERR)),
            d[0][1].update(v4=UNCALC, v4diff={"cause": "spec", "why": "AT"}),
        ),
    )
    case(
        "v4diff is not a dict",
        lambda d, r: (_vd("spec")(d, r), d[0][1].update(v4diff="spec")),
    )
    case("judgment with attn other than high", _vd("judgment", "low"))
    case("spec with non-std v4map", _vd("spec", v4map="AT:Pに変更"))
    case(
        "bands agree but v4diff present",
        lambda d, r: d[1][1].update(v4diff={"cause": "spec", "why": "x"}),
    )
    case(
        "0.0 with band=None (the rule says Low)",
        lambda d, r: (_zero(d, r), d[1][1].update(band="None")),
    )
    case("0.0 with band=Medium", lambda d, r: (_zero(d, r), d[1][1].update(band="Medium")))
    case(
        "raw is Low but band=Medium",
        lambda d, r: (
            r[1][1]["raw"]["v3"].update(base_severity="Low"),
            d[1][1].update(band="Medium"),
        ),
    )
    case(
        "v4 error (real output shape) but v4 is not 未算出",
        lambda d, r: r[0][1]["raw"].update(v4=copy.deepcopy(ERR)),
    )
    case(
        "v3 error (real output shape) but v3 is not 未算出",
        lambda d, r: r[0][1]["raw"].update(v3={"vector": V, "error": "x"}),
    )
    case("raw line number mismatch", lambda d, r: d[0][1].update(raw=999))
    case("too few rows", lambda d, r: d.pop())
    case("required key missing", lambda d, r: d[0][1].pop("attn"))
    case("not final (band=null)", lambda d, r: d[0][1].update(band=None))
    case("effective row is memo", lambda d, r: d[0][1].update(st="memo"))
    case(
        "raw mismatch (v3)",
        lambda d, r: r[0][1]["raw"]["v3"].update(vector=alt_vec("AV", "L")),
    )
    case("m3 and v3 mismatch", lambda d, r: d[0][1]["m3"]["C"].__setitem__(0, "L"))
    case("invalid evidence format", lambda d, r: d[0][1]["m3"]["C"].__setitem__(1, "だいたい"))
    case("invalid rule tag", lambda d, r: d[0][1]["m3"]["C"].__setitem__(3, "なんとなく"))
    case(
        "borderline is an array of arrays",
        lambda d, r: d[2][1].update(borderline=[["I", d[2][1]["m3"]["I"][4]]]),
    )
    case("dev is an array of arrays", lambda d, r: d[2][1].update(dev=[["I"]]))
    case(
        "unknown metric name in borderline",
        lambda d, r: d[2][1].update(borderline=["I", "ZZ"]),
    )
    case("duplicate id", lambda d, r: d[1][1].update(id="5.1"))
    case("duplicate same tmp same rev", lambda d, r: d.append((9, copy.deepcopy(d[0][1]))))
    case("rev is a string", lambda d, r: d[0][1].update(rev="2"))
    case("raw row without raw key", lambda d, r: r[0][1].pop("raw"))
    case(
        "v4 calculation-error row but v4 is not 未算出",
        lambda d, r: r[0][1]["raw"].update(v4={"error": "x"}),
    )
    case("borderline without alt", lambda d, r: d[2][1]["m3"]["I"].pop())
    case("迷 tag not in borderline", lambda d, r: d[2][1].update(borderline=[]))
    case(
        "sbs=true but no alt / band unchanged",
        lambda d, r: d[1][1].update(sbs=True, attn="high", attn_why="x"),
    )
    case(
        "sbs=false but the alternative changes the band",
        lambda d, r: (
            r[3][1]["raw"]["v3"].update(base_severity="Critical")
            or d[2][1]["m3"]["I"][4].update(score="7.5/Critical")
        ),
    )
    case(
        "alt is an unrelated vector",
        lambda d, r: r[3][1]["raw"]["v3"].update(vector=alt_vec("AV", "L")),
    )
    case(
        "wrong alt score",
        lambda d, r: d[2][1]["m3"]["I"][4].update(score="9.9/High"),
    )
    case("no raw row for alt", lambda d, r: r.pop())
    case("temporary ID in free text", lambda d, r: d[2][1].update(attn_why="F1と同じ"))
    case("memo rev>1 without rev_why", lambda d, r: d[0][1].update(st="memo", rev=2))
    case("no working-memo row", lambda d, r: None, nomemo=True)
    case("invalid tmp format", lambda d, r: d[0][1].update(tmp="F 1"))
    case(
        "tmp does not match the temporary IDs in the mapping table",
        lambda d, r: None,
        mapping={"5.1": {"F1", "F9"}, "5.2": {"F2"}, "5.3": {"F3"}},
    )
    case(
        "finding in use after an unused finding (same band)",
        lambda d, r: d[0][1].update(unused=True, unused_why=UW),
    )
    case("unused=true without unused_why", lambda d, r: d[2][1].update(unused=True))
    case(
        "unused_why without 0件",
        lambda d, r: d[2][1].update(unused=True, unused_why="grep:SECRET→定義のみ"),
    )
    case(
        "unused is not a boolean", lambda d, r: d[2][1].update(unused="yes", unused_why=UW)
    )
    case("unused_why only", lambda d, r: d[2][1].update(unused_why=UW))
    case(
        "overwrite with only some rechk items",
        lambda d, r: (_chg(d, r), d[0][1].update(rechk=["reason", "body"])),
    )
    case(
        "overwrite with rechk not an array",
        lambda d, r: (_chg(d, r), d[0][1].update(rechk="reason")),
    )
    case("old-format record checked with --strict", lambda d, r: None, strict=True)
    PN = {k: ["no", "a.js:1", ""] for k in PREM}  # preconditions check: all "no"

    # change prem of finding i from all "no" by kv only (item -> [value, evidence, explanation])
    def _prem(i=0, **kv):
        def f(d, r):
            d[i][1]["prem"] = {**copy.deepcopy(PN), **kv}

        return f

    case("prem is not a dict", lambda d, r: d[0][1].update(prem="no"))
    case(
        "prem item f missing",
        lambda d, r: d[0][1].update(prem={k: v for k, v in PN.items() if k != "f"}),
    )
    case("unknown prem item g", _prem(g=["no", "a.js:1", ""]))
    case("prem value not yes|no|unk|na", _prem(a=["maybe", "a.js:1", "x"]))
    case("prem yes evidence is not file:line", _prem(a=["yes", "なし", "x"]))
    case("prem unk with empty explanation", _prem(b=["unk", "-", " "]))
    case("prem item is not an array", _prem(c="no"))
    case("prem (e) set to na (it applies to every finding)", _prem(e=["na", "-", ""]))
    case("--require-prem without prem", lambda d, r: None, require_prem=True)
    case(
        "--require-prem with prem on only some findings",
        lambda d, r: (_prem(0)(d, r), _prem(1)(d, r)),
        require_prem=True,
    )
    case(*case_reraw)
    fails = 0
    for name, f, k in cases:
        d2, r2 = copy.deepcopy(D), copy.deepcopy(R)
        f(d2, r2)
        ok, out = go(d2, r2, **k)
        nglines = [l for l in out.splitlines() if l.startswith("NG:")]
        if ok:
            fails += 1
            print(f"[NOT DETECTED!] {name}")
        else:
            print(
                f"[NG detected] {name} -> {nglines[0][4:].strip() if nglines else out.strip()}"
            )

    # preconditions check (prem): stays OK when the format is correct; contradicting metric choices are WARN
    def prem_warn(name, f, want, **k):
        nonlocal fails
        d2, r2 = copy.deepcopy(D), copy.deepcopy(R)
        f(d2, r2)
        ok, out = go(d2, r2, **k)
        ws = [x for x in out.splitlines() if x.startswith("WARN:") and "前提" in x]  # messages quote "前提(x)"
        got = all(any(w in x for x in ws) for w in want) and (want or not ws)
        if not ok or not got:
            fails += 1
            got_ = [x for x in out.splitlines() if x.startswith(("NG", "WARN"))]
            print(f"[NOT DETECTED!] prem {name}: {got_}")
        else:
            print(f"[OK confirmed] prem {name}")

    def allp(**kv):  # prem on all 3 findings
        return lambda d, r: [_prem(i, **kv)(d, r) for i in range(3)]

    prem_warn("all no: no WARN", allp(), [])
    prem_warn("all no with --require-prem", allp(), [], require_prem=True)
    prem_warn("(e) host intrusion with AV:N", allp(e=["yes", "a.js:2", "要侵入"]), ["前提(e)"])
    prem_warn("(c) already public with C:H", allp(c=["yes", "a.js:3", "直書き"]), ["前提(c)"])
    prem_warn("(d) condition not causable with AC:L", allp(d=["unk", "-", "障害時"]), [])
    prem_warn("(d) yes with AT:N", allp(d=["yes", "a.js:4", "障害時のみ"]), ["前提(d)"])

    def _d_vec(ac):  # set v4.0 to AT:P and v3.1 AC to ac (raw and alternatives too)
        def f(d, r):
            allp(d=["yes", "a.js:4", "障害時のみ"])(d, r)
            for _, x in d:
                x["v4"] = x["v4"].replace("/AT:N/", "/AT:P/")
                x["v3"] = x["v3"].replace("/AC:L/", f"/AC:{ac}/")
                x["m3"]["AC"][0] = ac
            for _, x in r:
                v = x["raw"]
                if isinstance(v.get("v4"), dict) and "vector" in v["v4"]:
                    v["v4"]["vector"] = v["v4"]["vector"].replace("/AT:N/", "/AT:P/")
                v["v3"]["vector"] = v["v3"]["vector"].replace("/AC:L/", f"/AC:{ac}/")

        return f

    # both v3.1 and v4.0 are checked: even with AT:P only in v4.0, v3.1 AC:L without a reason is WARN
    prem_warn("(d) yes with AT:P only in v4.0", _d_vec("L"), ["前提(d)", "v3.1 AC:L"])
    prem_warn("(d) yes with AC:H and AT:P: no WARN", _d_vec("H"), [])
    prem_warn("(a) dev dependency with default AV/AC", allp(a=["yes", "a.js:5", "dev"]), ["前提(a)"])
    d2, r2 = copy.deepcopy(D), copy.deepcopy(R)
    _d_vec("L")(d2, r2)
    if "v4.0 AT" in go(d2, r2)[1]:
        fails += 1
        print("[NOT DETECTED!] prem (d) listed v4.0 although AT:P")
    prem_warn("prem on only some findings", _prem(0), [])
    d2, r2 = copy.deepcopy(D), copy.deepcopy(R)
    _prem(0)(d2, r2)
    if "prem exists on only some findings" not in go(d2, r2)[1]:
        fails += 1
        print("[NOT DETECTED!] prem on only some findings")
    # "前提(x)" written in section 6 (with --report)
    pr = {"prem": {**copy.deepcopy(PN), "b": ["yes", "a.js:1", "lockfile"]}}
    pr["prem"]["f"] = ["unk", "-", "将来"]
    p6 = (("前提(b): lockfileあり。前提（f）: 不明", 0), ("前提(b)のみ", 1))
    for body, want in p6:
        w6: list[str] = []
        prem_report({"F1": (1, {**pr, "id": "5.1"})}, {"1": ("### 6.1", body)}, w6)
        if len(w6) != want or (want and "(f)" not in w6[0]):
            fails += 1
            print(f"[NOT DETECTED!] prem written in section 6 {body}: {w6}")
    # "前提(x)" in the matching section-6 row counts as reflected (per version; if only one has it, the other is WARN)
    H6 = "| メトリクス | 値 | 判定根拠 |\n| --- | --- | --- |\n"

    def body6(v3rows, v4rows):
        return "**CVSS v3.1**\n\n" + H6 + v3rows + "\n\n**CVSS v4.0**\n\n" + H6 + v4rows

    ac = "| AC（攻撃条件の複雑さ） | L | {} |\n"
    at = "| AT（攻撃条件） | N | {} |\n"
    av = "| AV（攻撃元区分） | N | {} |\n"
    cc, vc = "| C（機密性） | H | {} |\n", "| VC（機密性） | H | {} |\n"
    for name, x, body, want, nothave in (
        (
            "d in one version",
            "d",
            body6(ac.format("前提(d): 障害時のみ"), at.format("x")),
            1,
            "v3.1 AC",
        ),
        (
            "d in both versions",
            "d",
            body6(ac.format("前提(d): x"), at.format("前提（d）: x")),
            0,
            "",
        ),
        (
            "a reflected",
            "a",
            body6(av.format("前提(a): x"), at.format("前提(a): x")),
            0,
            "",
        ),
        ("c in one version", "c", body6(cc.format("前提(c): x"), vc.format("x")), 1, "v3.1 C:H"),
        ("e not written", "e", body6(av.format("x"), av.format("x")), 1, "-"),
    ):
        row = {**copy.deepcopy(D[0][1]), "id": "5.1"}
        row["prem"] = {**copy.deepcopy(PN), x: ["yes", "a.js:1", "前提"]}
        w6 = []
        prem_report({"F1": (1, row)}, {"1": ("### 6.1", body)}, w6)
        if len(w6) != want or (
            want and (f"前提({x})" not in w6[0] or nothave in w6[0])
        ):
            fails += 1
            print(f"[NOT DETECTED!] prem matching section-6 row {name}: {w6}")
    print('[OK confirmed] prem "前提(x)" in the matching section-6 row (per version)')
    if not row_problems({**D[0][1], "prem": {"a": "x"}}):
        fails += 1
        print("[NOT DETECTED!] prem format check of --append")
    print("[OK confirmed] prem written in section 6 / format check of --append")

    # hints in NG messages (operational pitfalls not in the procedure; HISTORY sections 43 and 44)
    def hint(name, f, want, **k):
        nonlocal fails
        d2, r2 = copy.deepcopy(D), copy.deepcopy(R)
        f(d2, r2)
        ok, out = go(d2, r2, **k)
        nglines = [l for l in out.splitlines() if l.startswith("NG:")]
        if ok or "internal error" in out or not any(want in l for l in nglines):
            fails += 1
            print(f"[HINT MISSING!] {name}: {out.strip()[:300]}")
        else:
            print(f"[hint shown] {name}")

    def _wk(d, r):  # a working ID (F12 etc.) written in tmp
        d[0][1].update(tmp="F12")
        r[0][1].update(id="F12")

    hint(
        "hint for tmp mismatch (not a working ID)",
        lambda d, r: None,
        "not the group's working ID (F12 etc.)",
        mapping={"5.1": {"F1", "F9"}, "5.2": {"F2"}, "5.3": {"F3"}},
    )
    hint(
        "hint for invalid tmp format",
        lambda d, r: d[0][1].update(tmp="F 1"),
        "working ID (F12 etc.)",
    )
    hint(
        "hint to remove hyphens for invalid tmp format",
        lambda d, r: d[0][1].update(tmp="R01-01+R05-02"),
        "without the hyphens",
    )
    hint(
        "list of allowed prefixes for an invalid rule tag",
        lambda d, r: d[0][1]["m3"]["C"].__setitem__(3, "例:なんとなく"),
        "allowed prefixes: start with one of default / table:<row name> / principle:<name> / unsure: / exception: / deviation:",
    )
    hint(
        'invalid rule tag states that "例:" is not allowed',
        lambda d, r: d[0][1]["m3"]["C"].__setitem__(3, "例:なんとなく"),
        '"例:" is not allowed',
    )

    # [["I",{alt…}]] (array of arrays). The correct form is ["I"] + a dict as the 5th element of m3.I
    def _bl_pairs(d, r):
        d[2][1]["borderline"] = [["I", d[2][1]["m3"]["I"][4]]]

    hint(
        "borderline is an array of arrays (no crash; shows the cause)",
        _bl_pairs,
        "borderline is an array of metric-name strings",
    )
    hint(
        "dict element in borderline",
        lambda d, r: d[2][1].update(borderline=[{"I": 1}]),
        "are not strings (metric names)",
    )
    hint(
        "dev is an array of arrays",
        lambda d, r: d[2][1].update(dev=[["I"]]),
        "dev",
    )
    hint(
        "unknown metric name in borderline",
        lambda d, r: d[2][1].update(borderline=["I", "ZZ"]),
        "unknown metric names",
    )
    hint(
        "hint also when the 5th element of borderline is missing",
        lambda d, r: d[2][1]["m3"]["I"].pop(),
        "in the 5th element of m3.<metric>",
    )
    hint(
        "hint for a different idmap join order",
        lambda d, r: (
            d[0][1].update(tmp="F1+A1"),
            r[0][1].update(id="F1+A1"),
            d[0][1].update(),
        ),
        "joined in ascending order",
        idmap={"A1+F1": "5.1", "F2": "5.2", "F3": "5.3"},
    )
    hint(
        "hint when tmp is not in idmap (working ID)",
        _wk,
        "not the group's working ID (F12 etc.)",
        idmap={"F1": "5.1"},
    )
    assert idmap_hint("F1", {"F1": "5.1"}) == ""
    assert "ascending" in idmap_hint("B1+A1", {"A1+B1": "5.1"})
    # row_problems of --append: a row whose borderline is an array of arrays is refused before appending
    assert any(
        "borderline" in x
        for x in row_problems({"st": "memo", "borderline": [["I", {}]]})
    ), "row_problems missed a borderline that is an array of arrays"
    assert not [
        x
        for x in row_problems({"st": "memo", "borderline": ["I"], "dev": []})
        if "elements" in x
    ]
    # --idmap is a JSON string if it starts with {, otherwise a file path (avoids File name too long)
    with tempfile.TemporaryDirectory() as td_:
        pp = lambda n, t_: (
            open(os.path.join(td_, n), "w", encoding="utf-8").write(t_),
            os.path.join(td_, n),
        )[1]
        dpp = pp(
            "d.jsonl", "".join(json.dumps(x[1], ensure_ascii=False) + "\n" for x in D)
        )
        rpp = pp(
            "r.jsonl", "".join(json.dumps(x[1], ensure_ascii=False) + "\n" for x in R)
        )
        ipp = pp("i.json", '{"F1":"5.1"}')
        me = os.path.abspath(_MAIN_FILE)
        for nm, arg in (
            ("JSON string", '{"F1":"5.1","F2":"5.2","F3":"5.3"}'),
            ("file", ipp),
        ):
            pr = subprocess.run(
                [
                    sys.executable,
                    me,
                    "--fill-ids",
                    "--decisions",
                    dpp,
                    "--raw",
                    rpp,
                    "--idmap",
                    arg,
                ],
                capture_output=True,
                text=True,
            )
            fine = (
                pr.returncode == 0 and "File name too long" not in pr.stdout + pr.stderr
            )
            if not fine:
                fails += 1
            print(
                ("[OK] " if fine else "[FAILED!] ") + f"--idmap with {nm}: rc={pr.returncode}"
            )
        pr = subprocess.run(
            [
                sys.executable,
                me,
                "--fill-ids",
                "--decisions",
                dpp,
                "--raw",
                rpp,
                "--idmap",
                "{bad",
            ],
            capture_output=True,
            text=True,
        )
        if pr.returncode == 0 or "RESULT: NG" not in pr.stdout:
            fails += 1
            print("[FAILED!] invalid JSON string for --idmap is not NG")
    # checks of seq/ts, time order, concentration and rechk (--strict). Times are set in the order memo (rev1) -> raw -> final row (rev2)
    T0 = datetime.datetime(2026, 10, 8, 10, 0, tzinfo=datetime.timezone.utc)
    iso = lambda sec: (T0 + datetime.timedelta(seconds=sec)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    def fixture(nf):
        xs = [mk(f"F{i}") for i in range(1, nf + 1)]
        return [(i, x) for i, x in enumerate(xs, 1)], [
            (i, rw(x["tmp"], x)) for i, x in enumerate(xs, 1)
        ]

    def stampedgo(nf=3, step=60, rawat=None, mut=None, **k):
        d, r = fixture(nf)
        memo = [(100 + i, {**x, "st": "memo", "rev": 1}) for i, (_, x) in enumerate(d)]
        fin = [(n, {**x, "rev": 2}) for n, x in d]
        dd, rr = memo + fin, r
        at = step * nf if rawat is None else rawat
        for i, (_, x) in enumerate(dd):
            x.update(seq=i + 1, ts=iso(step * i + (step * nf if i >= nf else 0)))
        for i, (_, x) in enumerate(rr):
            x.update(seq=i + 1, ts=iso(at + step * i))
        if mut:
            mut(dd, rr)
        return go(dd, rr, nomemo=True, adopted=nf, **k)

    ok, out = stampedgo(strict=True)
    assert ok and "seq/ts" not in out and "concentrated" not in out, f"with timestamps: {out}"
    ok, out = stampedgo(nf=12, step=0, rawat=0)
    assert ok and "concentrated" in out and "same time" in out, f"concentration is WARN only: {out}"
    chg = lambda d, r: d[0][1].update(by="sub", v3=V + "/CR:H")
    ok, out = stampedgo(mut=chg)
    assert ok and "rechk" in out, f"missing rechk is WARN only: {out}"
    full = lambda d, r: (chg(d, r), d[3][1].update(rechk=list(RECHK)))
    ok, out = stampedgo(mut=full, strict=True)
    assert ok, f"all rechk items: {out}"
    assert "history rows" not in stampedgo(strict=True)[1], "memo rev1 -> final rev2 is normal"
    def rsn(d, r):  # record with the JUDGE output appended as is by --append (memo -> reasons)
        d.insert(1, (150, {"tmp": d[0][1]["tmp"], "r3": {}, "r4": {}, "ts": d[0][1]["ts"]}))
        for i, (_, x) in enumerate(d, 1):
            x["seq"] = i

    ok, out = stampedgo(mut=rsn, strict=True)
    assert ok and "rechk" not in out, f"a reasons row (no rev) after the memo row is not an overwrite: {out}"

    def hist(d, r):  # history remains: the first final row was appended earlier with rev1, the same as the memo row
        d.insert(3, (99, {**d[3][1], "rev": 1}))
        for i, (_, x) in enumerate(d, 1):
            x["seq"] = i

    ok, out = stampedgo(mut=hist, strict=True)
    assert ok and "(1 row(s): L99)" in out and "history rows with" in out, f"history rows are WARN only: {out}"

    def memo_after(d, r):  # a memo row with the same rev2 remains after the final row rev2 (an ignored row)
        d.append((98, {**d[3][1], "st": "memo", "rev_why": "x", "seq": 7}))
        d[-1][1]["ts"] = iso(900)

    ok, out = stampedgo(mut=memo_after, strict=True)
    assert ok and "preceding-row rev (1 row(s): L98)" in out, f"WARN only: {out}"

    def whys(*ws, vc="H"):  # make the bands of F1 and F2 differ and write v4diff.why; F2's v4 has VC:vc
        def f(d, r):
            for i, w in enumerate(ws):
                r[i][1]["raw"]["v4"]["severity"] = "Medium"
                d[3 + i][1]["v4diff"] = {"cause": "spec", "why": w}
            v4 = V4.replace("VC:H", f"VC:{vc}")
            for x in (d[1][1], d[4][1], r[1][1]["raw"]["v4"]):
                x.update({"v4" if "tmp" in x else "vector": v4})

        return f

    W1 = "ATの扱い"
    ok, out = stampedgo(mut=whys(W1, W1), strict=True)
    assert ok and "v4diff.why" not in out, f"same text with the same vector: no WARN: {out}"
    ok, out = stampedgo(mut=whys(W1, W1, vc="L"), strict=True)
    assert ok and "v4diff.why reused (same text in findings with different vectors" in out, f"WARN only: {out}"
    ok, out = stampedgo(mut=whys(W1, "ATとVCの扱い", vc="L"), strict=True)
    assert ok and "v4diff.why" not in out, f"different text: no WARN: {out}"

    def wr(*rows):  # why_reuse alone: rows (id, v3, st); every why is the same
        w = []
        e = {
            f"F{i}": (i, {"id": x, "v3": v3, "v4": V4, "st": st, "v4diff": {"why": W1}})
            for i, (x, v3, st) in enumerate(rows)
        }
        why_reuse(e, w)
        return w

    V2 = V.replace("C:H", "C:L")
    assert wr(("5.1", V, "final"), ("5.2", V2, "final")), "same text, different vector"
    assert not wr(("5.1", V, "final"), ("5.2", V + "/CR:H", "final")), "environmental only"
    assert not wr(("5.1", V, "final"), ("5.2", V2, "memo")), "only final rows are checked"
    print("[OK confirmed] timestamps, concentration WARN only, rechk, history rows by rev order, v4diff.why reuse")

    def late(d, r):  # re-append the first memo row at the end (with the latest time)
        d.append(d.pop(0))
        d[-1][1].update(seq=7, ts=iso(900))

    stamp_cases = [
        ("seq does not increase", dict(mut=lambda d, r: d[3][1].update(seq=1))),
        ("ts goes back", dict(mut=lambda d, r: d[4][1].update(ts=iso(1)))),
        ("ts cannot be parsed", dict(mut=lambda d, r: d[0][1].update(ts="昨日"))),
        ("seq missing on some rows only", dict(mut=lambda d, r: d[2][1].pop("seq"))),
        ("gap in seq", dict(mut=lambda d, r: d[5][1].update(seq=9))),
        ("ts is a date only", dict(mut=lambda d, r: d[0][1].update(ts="2026-10-08"))),
        ("raw output before the memo row", dict(rawat=-1000)),
        ("final row before the raw output", dict(rawat=5000)),
        ("memo row appended after the final row", dict(mut=late)),
        ("final row rev equals the memo row", dict(mut=lambda d, r: d[3][1].update(rev=1))),
        ("overwrite without rechk with --strict", dict(mut=chg, strict=True)),
        (
            "overwrite with partial rechk with --strict",
            dict(
                mut=lambda d, r: (chg(d, r), d[3][1].update(rechk=["body"])),
                strict=True,
            ),
        ),
    ]
    for name, kw in stamp_cases:
        ok, out = stampedgo(**kw)
        nglines = [x for x in out.splitlines() if x.startswith("NG:")]
        if ok:
            fails += 1
            print(f"[NOT DETECTED!] {name}")
        else:
            print(f"[NG detected] {name} -> {nglines[0][4:].strip()}")

    def report_cases(td, p, dp, rp, bd):
        """Checks of the scores/values in sections 5-6, the unused display, duplicate rationales and --append"""
        rng = random.Random(7)
        rtxt = lambda: "".join(
            rng.choice("あいうえおかきくけこさしすせそたちつてと") for _ in range(50)
        )
        fixed = {(v_, m): rtxt() for v_ in "34" for m in {**vec(V), **vec(V4)}}
        head = ["| メトリクス | 値 | 判定根拠 |", "| --- | --- | --- |"]

        def mkrep(n=3, why=None, unused=(), mut=None):
            why = why or (lambda i, ver, m: rtxt())

            def rows(i, ver, vc):
                return [
                    f"| {m}（x） | {v} | {why(i, ver, m)} |" for m, v in vec(vc).items()
                ]

            out = ["## 4. 指摘サマリー", ""]
            for i in range(1, n + 1):
                u = "（未使用・実質問題なし）" if i in unused else ""
                out.append(f"| [5.{i}](#x) | High | 7.5 | 8.7 | a.js | CONFIRMED{u} |")
            out += ["", "## 5. 指摘詳細", ""]
            for i in range(1, n + 1):
                out += [
                    f"### 5.{i} [High] x",
                    "",
                    f"| CVSS v3.1 | 7.5（High）。ベクター文字列: `{V}` |",
                    f"| CVSS v4.0 | 8.7（High）。ベクター文字列: `{V4}` |",
                    "",
                ]
                if i in unused:
                    out += ["**実害の有無（未使用の欠陥）**", "", UNUSED_MSG + "。", ""]
            out += ["## 6. リスク分析", ""]
            for i in range(1, n + 1):
                out += [f"### 6.{i} [High] x", "", "**CVSS v3.1**", ""] + head
                out += rows(i, "3", V)
                out += [
                    "",
                    f"- ベクター文字列: `{V}`",
                    "- ベーススコア: 7.5（High）",
                    "",
                ]
                out += ["**CVSS v4.0**", ""] + head
                out += rows(i, "4", V4)
                out += ["", f"- ベクター文字列: `{V4}`", "- スコア: 8.7（High）", ""]
            t = "\n".join(out + ["## 7. 後続", ""])
            return mut(t) if mut else t

        def verdict(text, d=dp, r=rp, n=3, strict=False):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                ok = run(d, r, p("rep3.md", text), n, None, True, None, strict)
            return ok, buf.getvalue()

        dump = lambda xs: "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in xs)
        memo = lambda ds: [{**x, "st": "memo"} for _, x in ds]
        d12, r12 = fixture(12)
        dp12 = p("d12.jsonl", dump([x for _, x in d12] + memo(d12)))
        rp12 = p("r12.jsonl", dump([x for _, x in r12]))
        du = copy.deepcopy(D)
        du[2][1].update(unused=True, unused_why=UW)
        dpu = p("du.jsonl", dump([x for _, x in du] + memo(du)))
        reuse = lambda i, ver, m: fixed[ver, m] if m == "AV" and i < 6 else rtxt()

        def tagged(i, ver, m):
            if i == 1 and m == "AC":
                return "基準からの逸脱: " + fixed["3", "AV"]
            return (
                fixed["3", "AV"] + "（根拠: a.js:1）"
                if i == 1 and m == "PR"
                else rtxt()
            )

        def same(i, ver, m):
            return fixed["3", "AV"] if i == 1 and m in ("AC", "PR") else rtxt()

        const = lambda i, ver, m: fixed[ver, m]
        sw = lambda a_, b_: lambda t: t.replace(a_, b_, 1)
        ok, o = verdict(mkrep())
        assert ok, f"normal case where sections 5-6 match the record: {o}"
        ok, o = verdict(mkrep(unused=(3,)), dpu)
        assert ok, f"normal case with consistent unused statements: {o}"
        ok, o = verdict(mkrep(12, reuse), dp12, rp12, 12)
        assert ok and "4+ findings" in o, f"reuse in 5 findings is WARN only: {o}"
        ok, o = verdict(mkrep(unused=(3,)))
        assert ok and "says unused" in o, f"missing unused is WARN only: {o}"
        ok, o = verdict(mkrep(unused=(3,)), strict=True)
        assert not ok and "NG: F3: 5.3 says unused" in o, f"NG with --strict: {o}"
        mention = "### 5.2 [High] x\n\n5.3の指摘は" + UNUSED_MSG + "だが\n"
        other = sw("### 5.2 [High] x\n", mention)
        ok, o = verdict(mkrep(unused=(3,), mut=other), dpu)
        assert ok and "says unused" not in o, f"mentions in other findings are ignored: {o}"

        def twin(i, ver, m):
            return fixed[ver, "C"] if m in ("C", "I", "VC", "VI") else rtxt()

        ok, o = verdict(mkrep(why=twin))
        assert ok and "similar rationales" in o, f"duplicates in the C/I pair are WARN only: {o}"
        boldbody = sw(UNUSED_MSG + "。", "**" + UNUSED_MSG + "。**")
        ok, o = verdict(mkrep(unused=(3,), mut=boldbody), dpu)
        assert ok, f"read as body even if the whole body is bold: {o}"
        lack = sw("### 5.3 [High] x", "### 5.3 [High] 認証機構の欠如")
        ok, o = verdict(mkrep(unused=(3,), mut=lack), dpu)
        assert ok and "decision question 3" in o, f"unused with a heading stating a lack is WARN only: {o}"
        S = "v4.0のACは防御機構の回避難度だけを表す。"  # 22 chars after normalization
        HIT, NO = "sentence-level reuse of rationales (same sentence in 3+ findings", "sentence-level reuse"

        def sdup(cells, strict=False, head=None, n=3):  # sentence at the end of the cell (head: at the start)
            def why(i, ver, m):
                h = (head or {}).get((i, ver, m), "")
                return h + rtxt() + "。" + cells.get((i, ver, m), "")

            t = mkrep(n, why)
            if strict:  # --strict with a record that has seq/ts
                return stampedgo(strict=True, report=p("sd.md", t))
            return verdict(t) if n == 3 else verdict(t, dp12, rp12, 12)

        three = {(i, "4", "AC"): S for i in (1, 2, 3)}
        for strict in (False, True):
            ok, o = sdup(three, strict)
            assert ok and HIT in o and "6.1(v4.0 AC)" in o, o
        ok, o = sdup({(i, "4", "AC"): S for i in (1, 2)})
        assert ok and NO not in o, f"2 findings: no WARN: {o}"
        s19, s20 = (
            "このACは防御機構の回避難度だけを表す。",
            "そこでACは防御機構の回避難度だけを表す。",
        )
        assert (len(sent_key(s19)), len(sent_key(s20))) == (19, 20)
        ok, o = sdup({(i, "4", "AC"): s19 for i in (1, 2, 3)})
        assert ok and NO not in o, f"under 20 chars is not counted: {o}"
        ok, o = sdup({(i, "4", "AC"): s20 for i in (1, 2, 3)})
        assert ok and HIT in o, f"20 chars is counted: {o}"
        paren = "回避すべき機構（CSRF。署名）が無いためL。"  # splitting at "。" inside the brackets would give under 20 chars
        ok, o = sdup({(i, "4", "AC"): paren for i in (1, 2, 3)})
        assert ok and HIT in o, f'does not split at "。" inside brackets: {o}'
        tagged3 = {(2, "4", "AC"): S[:-1] + "（根拠: a.js:1）。", (3, "4", "AC"): S}
        ok, o = sdup(tagged3, head={(1, "4", "AC"): "迷: " + S})
        assert ok and HIT in o, f"compared without rule tags and （根拠: …）: {o}"
        kana = {
            (1, "4", "AC"): S[:-1] + "．そのためL。",
            (2, "4", "AC"): S[:-1] + "．だからL。",
        }
        ok, o = sdup({**kana, (3, "4", "AC"): S})
        assert ok and HIT in o, f'splits at "．" even when kana follows: {o}'
        own = {(1, "3", "AC"): S, (1, "4", "AC"): S, (2, "4", "AC"): S}
        ok, o = sdup(own)
        assert ok and NO not in o, f"other versions within the same finding count as 1 finding: {o}"
        wide = {
            (1, "4", "AC"): "ｖ４．０のＡＣは防御機構の回避難度だけを表す．",
            (2, "4", "AC"): "v4.0の AC は防御機構の回避難度だけを表す",
            (3, "3", "AC"): S,
        }
        ok, o = sdup(wide)
        assert ok and HIT in o, f"normalizes full/half width, whitespace and periods: {o}"
        ms = list(vec(V)) + list(vec(V4))  # 5 sentences reused in all 19 cells of 12 findings
        tpl = "番目の定型文としてこの指摘にも同じように書いた。"
        many = {
            (i, v_, m): f"{ms.index(m) % 5}{tpl}"
            for i in range(1, 13)
            for v_ in "34"
            for m in ms
        }
        ok, o = sdup(many, n=12)
        line = next((x for x in o.splitlines() if NO in x), "")
        assert ok and "etc.)" in line and "and 2 more sentence(s)" in line and len(line) < 700, line  # English is longer than the Japanese (limit was 500)
        ok, o = sdup({k: S for k in many}, n=12)  # 1 sentence reused in all 19 cells of 12 findings
        line = next((x for x in o.splitlines() if NO in x), "")
        assert ok and "and 8 more finding(s)" in line and len(line) < 300, line  # English is longer than the Japanese (limit was 200)
        print("[OK confirmed] sections 5-6 match, unused display, rationale reuse (WARN), sentence-level reuse")
        T7 = "## 7. 後続\n"
        NRC = "Arbiterの実機確認（記録#1）で停止しなかった。部分的な影響だけのためN。"

        def nrrep(
            s7, s12, cell=(1, "3", "A"), txt=NRC, far=False, h7="## 7. 要確認事項"
        ):
            def why(i, ver, m):
                far_ = {1: "攻撃は起きなかった。", 2: "成立しなかったためL。"}
                far_[3] = "可用性への影響は観測されていない。"  # weak word (A:N)
                if far and (i, ver, m) in (
                    (1, "3", "AV"),
                    (2, "3", "AC"),
                    (3, "3", "A"),
                ):
                    return far_[i] + rtxt()
                return txt if (i, ver, m) == cell and not far else rtxt()

            sec = h7 + "\n\n" + s7 + "\n\n## 12. 留意事項\n\n" + s12 + "\n"
            return verdict(mkrep(why=why, mut=sw(T7, sec)))

        def a5(o):  # NG/WARN lines of A-5
            return [x for x in o.splitlines() if x[:3] in ("NG:", "WAR") and "A-5" in x]

        H7 = "**実機で再現できなかった主張**\n\n"
        P7 = (
            H7
            + "- 5.1のdicerによる停止は再現できなかった。陽性対照は取ってある（記録#1）。"
        )
        N7 = (
            H7
            + "- 5.1のdicerによる停止は再現できなかった。陽性対照（停止する版）は無い。"
        )
        U12 = "**未検証の事項**: 実ブラウザでの実行は未検証である。"
        NG12 = "**未検証の事項**: dicerの停止は再現できなかったが、陽性対照は無く、未検証である。"
        ok, o = nrrep(P7, U12)
        assert ok and "(A-5): 1 cell(s) 6.1(v3.1 A)" in o and not a5(o), f"A-5 consistency: {o}"
        ok, o = nrrep(
            "- 5.1のdicerの停止は再現できなかった。陽性対照は取ってある。", U12
        )
        assert ok and not a5(o), f"without the item heading, the whole of section 7 is searched: {o}"
        ok, o = nrrep(P7, NG12)
        assert ok and "disagree on whether a positive control exists (A-5; 1 pair(s); dicer" in o, f"positive control in sections 7 and 12: {o}"
        L12 = "**未検証の事項**: lodashの汚染は、陽性対照は無く、未検証である。"
        ok, o = nrrep(P7, L12)
        assert ok and not a5(o), f"a different package is not a disagreement: {o}"
        ok, o = nrrep(N7, "特記事項なし。")
        assert ok and 'section 12 does not mention "未検証"' in o, f"未検証 in section 12: {o}"
        GR = "used in section 6 as grounds for lowering (A-5; human check): "
        ok, o = nrrep(N7, NG12)
        assert ok and len(a5(o)) == 1 and GR + "6.1(v3.1 A)" in o, f"self-declared: {o}"
        C7 = H7 + "- 5.1のdicerの停止は再現できず、条件2を満たさないため未検証とする。"
        ok, o = nrrep(C7, U12)
        assert ok and GR + "6.1(v3.1 A)" in o, f"self-declared condition 2: {o}"
        ok, o = nrrep(sw("条件2を満たさない", "3条件を満たさない")(C7), U12)
        assert ok and GR in o, f"3条件を満たさない: {o}"
        ok, o = nrrep(
            sw("条件2を満たさないため未検証とする", "条件1〜3をすべて満たしている")(C7),
            U12,
        )
        assert ok and GR not in o, f"conditions met (affirmative) is ignored: {o}"
        ok, o = nrrep(N7, NG12, cell=(1, "3", "AV"))
        assert ok and GR not in o, f"cells not on the lowering side are ignored: {o}"
        ok, o = nrrep(H7 + "- x\n\n**dicer（5.1）**\n\n" + P7[len(H7) :], U12)
        assert ok and not a5(o), f"does not cut at a bold subheading inside the item: {o}"
        D12 = "**未検証の事項**: dicerのビルドは未検証。lodashの汚染は陽性対照は無く、未検証。"
        ok, o = nrrep(P7, D12)
        assert ok and not a5(o), f"section 12 does not carry over the words of the paragraph's first sentence: {o}"
        PoC = {
            "1": (
                "",
                "| I（x） | N | 汚染されなかった。 |\n| AV（x） | N | 再現しない。 |",
            )
        }
        PoC["2"] = (
            "",
            "| AC（x） | L | PoCが再現しない。 |\n| A（x） | L | 書き換えなかった。 |",
        )
        got = nonrepro_cells(PoC)
        assert got == [
            ("1", "v3.1 I", True),
            ("2", "v3.1 AC", False),
            ("2", "v3.1 A", True),
        ], got  # "再現しない" is not counted for AV without PoC words etc.
        ok, o = nrrep("なし。", "なし。", far=True)
        assert ok and "A-5" not in o, f"words unrelated to lowering, weak words: {o}"
        pol = [
            pc_polarity(x, 4)
            for x in (
                "陽性対照（停止する版）は無い",
                "陽性対照を実行していない",
                "陽性対照を取っていない",
                "陽性対照を取ったが影響はない",
                "陽性対照として",
                "陽性対照の取り方",
                "陽性対照は取っておらず",
                "陽性対照は実行しておらず",
                "陽性対照は取得していない",
                "陽性対照はありません",
                "陽性対照は確認済みではない",
                "陽性対照は取れた",
                "陽性対照を用意した",
                "陽性対照を取った",
            )
        ]
        assert (
            pol == [False, False, False, True, None, None] + [False] * 5 + [True] * 3
        ), pol
        assert topics("[5.20](#520-low-設定apiのbody) `qs`") == {"5.20", "qs"}
        assert refs("5.32はMedium（5.3）。qs 6.5.1、6.2/High") == {"5.32"}
        assert refs("5.16/5.25、スコア5.3、CVSS 6.1、v5.2") == {"5.16", "5.25"}
        # not quadratic (unclosed bold lines, many numbers)
        t0 = datetime.datetime.now(datetime.timezone.utc)
        refs("5.1 " * 50000), nr_scope("**" + "再現できなかった" * 30000 + "\n- x")
        assert (
            datetime.datetime.now(datetime.timezone.utc) - t0
        ).total_seconds() < 3, "refs/nr_scope is slow"
        drop_pc = sw("陽性対照は取ってある", "")
        nrres = [
            ("section-6 rationale relying on non-reproduction not mentioned in section 7", nrrep(sw("5.1の", "")(P7), U12)[0]),
            (
                'section 7 mentions it only outside the item "再現できなかった主張"',
                nrrep(
                    "**判定に迷い**\n\n- 5.1\n\n" + drop_pc(sw("5.1の", "")(P7)), U12
                )[0],
            ),
            (
                "mentioned only under a known heading after the item (判定に迷い)",
                nrrep(H7 + "- x\n\n**判定に迷い**\n\n- 5.1", U12)[0],
            ),
            (
                'section-6 "再現しない" (PoC) not mentioned in section 7',
                nrrep("なし。", U12, txt="勧告のPoCが再現しないためN。")[0],
            ),
        ]
        ok, o = nrrep(P7, U12, h7="## ７． 要確認事項")
        assert not ok and "section-7 heading (`## 7. `) not found" in o, o
        nrres.append(("section-7 heading in a different form (## ７．)", ok))
        print(
            "[OK confirmed] A-5 consistency of sections 6, 7 and 12 (mention, positive-control disagreement, 未検証, self-declaration)"
        )
        PL, TD = "わかりやすい解説（専門知識を前提としない説明）", "技術的詳細解説"
        INT, ALT = "元の処理の意図と、修正による挙動の変化", "設計方針に従えない場合の代替案"
        RES = "修正後に残るリスクと別経路"
        DE = "誰でも削除できる。全件を消せる。回数の制限も無い。"
        MS = "誰でも削除できます。全件を消せます。回数の制限もありません。"

        def st(fs):  # style WARN for one finding {heading: body}
            w = []
            body = "".join(f"**{h}**\n\n{x}\n\n" for h, x in fs.items())
            style_check({"1": ("", body)}, w)
            return w

        X = "説明する。\n\n"  # without the exclusion, the following です・ます sentences would be the majority
        BUL = "- `12行目`: 認証が無いです\n- `20行目`: 誰でも呼べます"
        for name_, fs, hit in (
            ("である style only", {PL: DE}, False),
            ("です・ます style", {PL: MS}, True),
            (
                "mixed (2/4 sentences is not a majority)",
                {PL: "削除できます。消せます。制限は無い。復旧できない。"},
                False,
            ),
            (
                "code block",
                {PL: X + "```\n削除しました。\n\n消せます。\n\n止まります。\n```"},
                False,
            ),
            # code fence opening/closing (CommonMark): lines inside do not close it
            (
                'code block (diff context line " ```" inside an outer ````)',
                {PL: X + "````diff\n ```\n削除しました。\n\n消せます。\n\n止まります。\n````"},
                False,
            ),
            (
                "code block (``` inside ~~~)",
                {PL: X + "~~~\n```\n削除しました。\n\n消せます。\n\n止まります。\n~~~"},
                False,
            ),
            (
                "code block (~~~ inside ```)",
                {PL: X + "```\n~~~\n削除しました。\n\n消せます。\n\n止まります。\n```"},
                False,
            ),
            (
                "code block (closing shorter than the opening)",
                {PL: X + "````\n```\n削除しました。\n\n消せます。\n\n止まります。\n````"},
                False,
            ),
            (
                "code block (opening/closing with one leading space)",
                {PL: X + " ```\n削除しました。\n\n消せます。\n\n止まります。\n   ```"},
                False,
            ),
            (  # an outer ``` is closed by " ```" (CommonMark); the following sentences are body
                'code block (outer ``` is closed by " ```")',
                {
                    PL: X
                    + "```diff\n-a\n ```\n削除しました。\n\n消せます。\n\n止まります。"
                },
                True,
            ),
            ("quote", {PL: X + "> 削除しました。\n> 消せます。"}, False),
            (
                "table",
                {
                    PL: X
                    + "| a | 削除しました。 |\n| b | 消せます。 |\n| c | 止まります。 |"
                },
                False,
            ),
            ("one sentence only", {PL: "誰でも削除できます。"}, False),
            ("でした", {PL: "説明する。脆弱でした。危険でした。"}, True),
            ("ください / ましょう", {PL: "削除してください。確認しましょう。"}, True),
            ("〜か?", {PL: X + "消せますか？\n\n止まりますか？"}, True),
            ("!", {PL: X + "消せます！\n\n止まります！"}, True),
            (".", {PL: X + "消せます.\n\n止まります."}, True),
            (
                "trailing parenthetical note",
                {PL: "削除できます（認証なし）。消せます（全件（一度に））。"},
                True,
            ),
            ("list items (no periods)", {"該当コードの問題点": BUL}, True),
            ("not diluted by a long cell", {PL: MS, TD: DE * 4}, True),
            ("attack scenario", {"攻撃シナリオ": MS}, True),
            ("heading not targeted", {"概要": MS}, False),
            # the S1-3 new blocks use the same criterion (targeted even after the fix explanation)
            ("new block: original intent (です・ます)", {INT: MS}, True),
            ("new block: original intent (である)", {INT: DE}, False),
            ("new block: alternatives (です・ます)", {ALT: MS}, True),
            (
                "new block: alternatives (tables not targeted)",
                {ALT: X + "| 案 | 消せます。 |\n| 1 | 止まります。 |"},
                False,
            ),
            ("new block: after the fix explanation", {"修正内容の解説": DE, INT: MS}, True),
            # the new block right after the fix explanation uses the same criterion
            ("new block: residual risk (です・ます)", {RES: MS}, True),
            ("new block: residual risk (である)", {RES: DE}, False),
            ("new block: residual risk (list items)", {RES: BUL}, True),
            (
                "new block: residual risk right after the explanation",
                {"修正内容の解説": DE, RES: MS, INT: DE},
                True,
            ),
            (
                "new block: explanation ends with residual risk",
                {"修正内容の解説": DE, RES: DE, INT: DE},
                False,
            ),
        ):
            w = st(fs)
            assert bool(w) == hit and (not w or "5.1(" in w[0]), f"style: {name_}: {w}"
        # fence_step alone: sequence of lines, and whether each line is a fence line (opening/closing) (1) or content/body (0)
        for seq, exp in (
            (["````diff", " ```", "-a", "````"], "1001"),
            (["```diff", " ```", "```"], "111"),
            (["~~~", "```", "~~~"], "101"),
            (["```", "~~~", "```"], "101"),
            (["````", "```", "````"], "101"),
            (["```", "`````", "```"], "111"),
            (["```", "``` x", "```  "], "101"),
            (["```", "    ```", "   ```"], "101"),
            (["    ```", "```"], "01"),
            (["```x`y", "~~~x`y", "~~~"], "011"),
        ):
            fs_, got = None, ""
            for ln in seq:
                isf, fs_ = fence_step(ln, fs_)
                got += "1" if isf else "0"
            assert got == exp, f"fence_step: {seq}: {got} (expected {exp})"
        for v_ in [
            "なりすます",
            "励ます",
            "冷ます",
            "覚ます",
            "醒ます",
            "済ます",
            "悩ます",
            "澄ます",
            "さます",
            "飲ます",
        ]:
            assert not st({PL: f"{v_}。{v_}。"}), f"style: plain-form {v_}"
        w = st({PL: MS, "攻撃シナリオ": MS})
        assert (
            w
            and "(わかりやすい解説: 1, 攻撃シナリオ: 1) 5.1(plain/attack scenario). "
            in w[0]
        ), w
        # not quadratic (long sentence with consecutive closed parentheses)
        t0 = datetime.datetime.now(datetime.timezone.utc)
        st({PL: "()" * 500000})
        assert (
            datetime.datetime.now(datetime.timezone.utc) - t0
        ).total_seconds() < 1, "tail is slow"
        ins = sw("### 5.2 [High] x\n", f"### 5.2 [High] x\n\n**{PL}**\n\n{MS}\n")
        ok, o = verdict(mkrep(mut=ins))
        assert ok and "1/3 (わかりやすい解説: 1)" in o, o
        assert "5.2(わかりやすい解説 3/3 sentences)" in o and "5.1(" not in o, o
        assert "Use である style throughout" in o, o
        print("[OK confirmed] section-5 style (headings with a です・ます majority; WARN only)")
        swaps = [
            ("section-4 score differs from the record", "| High | 7.5 | 8.7 |", "| High | 9.8 | 8.7 |"),
            ("section-4 severity differs from the record", "| [5.2](#x) | High", "| [5.2](#x) | Low"),
            ("section-5 score differs from the record", "| CVSS v3.1 | 7.5（", "| CVSS v3.1 | 5.0（"),
            ("section-5 heading severity differs from the record", "### 5.2 [High]", "### 5.2 [Low]"),
            ("section-6 base score differs from the record", "ベーススコア: 7.5", "ベーススコア: 6.5"),
            ("section-6 v4 score differs from the record", "- スコア: 8.7", "- スコア: 9.9"),
            ("section-6 metric value differs from the vector", "| AV（x） | N |", "| AV（x） | L |"),
            # the class in the score's parentheses follows the calculation (0.0（None） is not written as Low; v4.0 is not re-read either)
            ("section-5 v3.1 class differs from the calculation", "| CVSS v3.1 | 7.5（High）", "| CVSS v3.1 | 7.5（Low）"),
            ("section-5 v4.0 class differs from the calculation", "| CVSS v4.0 | 8.7（High）", "| CVSS v4.0 | 8.7（Low）"),
            ("section-6 base score class differs from the calculation", "ベーススコア: 7.5（High）", "ベーススコア: 7.5（Low）"),
            ("section-6 v4 score class differs from the calculation", "- スコア: 8.7（High）", "- スコア: 8.7（Medium）"),
        ]
        ok, o = verdict(mkrep(mut=sw("ベーススコア: 7.5（High）", "ベーススコア: 7.5（High。注記）")))
        assert ok, f"a note after the class does not prevent the class from matching: {o}"
        # v3.1=0.0: score cells "0.0（None）" (v4.0 too), headings and section 4 Low, count note in section 1
        z3 = {"vector": V, "base_score": 0.0, "base_severity": "None"}
        zraw = {"F1": {"raw": {"v3": z3, "v4": {"vector": V4, "score": 0.0, "severity": "None"}}}}
        zeff = {"F1": (1, {"id": "5.1", "band": "Low"})}
        znote = "CVSS v3.1のスコアが0.0（None）の1件はLowに数えている。"

        def zrep(note, w3, w4):
            return "\n".join(["## 1. エグゼクティブサマリー", "", "| Low | 1 |", "", note, "",
                              "## 4. 指摘サマリー", "", "| [5.1](#x) | Low | 0.0 | 0.0 | a.js | CONFIRMED |", "",
                              "## 5. 指摘詳細", "", "### 5.1 [Low] x", "",
                              f"| CVSS v3.1 | 0.0（{w3}）。ベクター文字列: `{V}` |",
                              f"| CVSS v4.0 | 0.0（{w4}）。ベクター文字列: `{V4}` |", "", "## 6. リスク分析", ""])

        for txt_, want in ((zrep(znote, "None", "None"), 0), (zrep("", "None", "None"), 1),
                           (zrep(znote, "Low", "None"), 1), (zrep(znote, "None", "Low"), 1)):
            ng_ = []
            report_scores(txt_, zeff, zraw, False, ng_, [])
            assert len(ng_) == want, (want, ng_)
        print("[OK confirmed] 0.0 (None): score cells None, headings/section 4 Low, count note in section 1 (NG if missing)")
        # en report (report_i18n.py / cvss-scoring.md wording): same checks with the English labels
        EN = (("（x）", " (x)"), ("7.5（High）", "7.5 (High)"), ("8.7（High）", "8.7 (High)"),
              ("- ベーススコア:", "- Base score:"), ("- スコア:", "- Score:"),
              ("**実害の有無（未使用の欠陥）**", "**Actual impact (unused defect)**"),
              (UNUSED_MSG, "unused at present, therefore of no practical impact"),
              ("（未使用・実質問題なし）", " (unused; no practical impact)"),
              # section headings (report_i18n.py _SECTIONS)
              ("## 4. 指摘サマリー", "## 4. Findings Summary"), ("## 5. 指摘詳細", "## 5. Finding Details (by Severity)"),
              ("## 6. リスク分析", "## 6. Risk Analysis (CVSS Metric Details)"),
              ("## 7. 後続", "## 7. Items Requiring Confirmation (PLAUSIBLE Verdicts)"))

        def en(t):
            for a_, b_ in EN:
                t = t.replace(a_, b_)
            return t

        ok, o = verdict(en(mkrep()))
        assert ok and "6.1 (v3.1)" not in o, f"en report: normal case: {o}"
        ok, o = verdict(en(mkrep(unused=(3,))), dpu)
        assert ok, f"en report: unused statements: {o}"
        old_msg = sw("unused at present, therefore of no practical impact", "not a practical issue at present because it is unused")
        ok, o = verdict(old_msg(en(mkrep(unused=(3,)))), dpu)
        assert not ok, f"en report: the superseded wording of the unused phrase must be NG: {o}"
        for n_, a_, b_ in (("en section-4 score", "| High | 7.5 | 8.7 |", "| High | 9.8 | 8.7 |"),
                           ("en section-5 class", "| CVSS v3.1 | 7.5 (High)", "| CVSS v3.1 | 7.5 (Low)"),
                           ("en section-6 base score", "- Base score: 7.5", "- Base score: 6.5"),
                           ("en section-6 v4 score", "- Score: 8.7", "- Score: 9.9"),
                           ("en section-6 metric value", "| AV (x) | N |", "| AV (x) | L |")):
            assert not verdict(sw(a_, b_)(en(mkrep())))[0], n_
        assert not verdict(en(mkrep()), dpu)[0], "en report: unused without the phrase"
        for note_, want in (("The 1 finding(s) with a CVSS v3.1 score of 0.0 (None) are counted as Low.", 0),
                            ("1 findings with a CVSS v3.1 score of 0.0 (None) are counted as Low.", 0),
                            ("2 findings with a CVSS v3.1 score of 0.0 (None) are counted as Low.", 1)):
            ng_ = []
            report_scores(zrep(note_, "None", "None").replace("（None）", " (None)"), zeff, zraw, False, ng_, [])
            assert len(ng_) == want, (note_, ng_)
        w6 = []
        rowp = {**copy.deepcopy(D[0][1]), "id": "5.1", "prem": {**copy.deepcopy(PN), "e": ["yes", "a.js:1", "x"]}}
        prem_report({"F1": (1, rowp)}, {"1": ("### 6.1", body6(av.format("Precondition (e): x"), av.format("Precondition (e): y")))}, w6)
        assert not w6, w6
        # en template wording: "**Actual impact (unused defect)**" + "Unused at present, therefore of no practical impact."
        tpl_en = sw("**Actual impact (unused defect)**\n\nunused at present, therefore of no practical impact",
                    "**Actual impact (unused defect)**\n\nUnused at present, therefore of no practical impact")
        ok, o = verdict(tpl_en(en(mkrep(unused=(3,)))), dpu)
        assert ok and "Actual impact" not in o, f"en report: template heading/phrase: {o}"
        # the です・ます style check applies only to ja reports
        ok, o = verdict(en(mkrep(mut=ins)))
        assert ok and "です・ます" not in o, f"en report: no style check: {o}"
        # A-5 in an en report (report_i18n.py asm.unrepro_h, en report_template.md sections 7 and 12)
        NRC_EN = "Arbiter's check on a running system (record #1): the process did not stop. N because only partial impact."
        H7E = "**Claims that could not be reproduced on a running system**\n\n"
        P7E = H7E + "- The stop of 5.1 by `dicer` could not be reproduced. A positive control was run (record #1)."
        N7E = H7E + "- The stop of 5.1 by `dicer` could not be reproduced. No positive control was available."
        U12E = "**Unverified matters**: execution in a real browser is not verified."
        NG12E = "**Unverified matters**: the stop of `dicer` could not be reproduced and there is no positive control; not verified."

        def nren(s7, s12, txt=NRC_EN):
            def why(i, ver, m):
                return txt if (i, ver, m) == (1, "3", "A") else rtxt()

            sec = "## 7. 後続\n\n" + s7 + "\n\n## 12. Notes on This Report\n\n" + s12 + "\n"
            return verdict(en(mkrep(why=why, mut=sw(T7, sec))))

        ok, o = nren(P7E, U12E)
        assert ok and "(A-5): 1 cell(s) 6.1(v3.1 A)" in o and not a5(o), f"en A-5 consistency: {o}"
        assert not nren(sw("5.1 ", "the ")(P7E), U12E)[0], "en A-5: section 7 does not mention 5.1"
        ok, o = nren(P7E, NG12E)
        assert ok and "disagree on whether a positive control exists (A-5; 1 pair(s); dicer" in o, f"en positive control: {o}"
        ok, o = nren(N7E, "No special notes.")
        assert ok and 'does not mention "未検証"/"not verified"' in o, f"en not verified: {o}"
        ok, o = nren(N7E, NG12E)
        assert ok and GR + "6.1(v3.1 A)" in o, f"en self-declared: {o}"
        C7E = H7E + "- The stop of 5.1 by `dicer` could not be reproduced; condition 2 is not met, so it is treated as not verified."
        ok, o = nren(C7E, U12E)
        assert ok and GR + "6.1(v3.1 A)" in o, f"en self-declared condition 2: {o}"
        ok, o = nren(H7E + "- x", U12E, txt="The advisory PoC does not reproduce, so N.")
        assert not ok, f"en PoC does not reproduce without a section-7 mention: {o}"
        assert [pc_polarity_en(x, x.lower().find("positive control"), x.lower().find("positive control") + 16) for x in (
            "No positive control was available", "without a positive control", "the positive control was not run",
            "A positive control was run", "with a positive control", "the positive control design")] == [
            False, False, False, True, True, None]
        print("[OK confirmed] en report: scores, classes, metric rows, headings, unused phrase/heading, 0.0 note, "
              "Precondition (x), no style check, A-5 (sections 7/12)")
        res = [(n_, verdict(mkrep(mut=sw(a_, b_)))[0]) for n_, a_, b_ in swaps]
        res += nrres
        nohead = sw("**実害の有無（未使用の欠陥）**", "**概要**")
        after = sw(UNUSED_MSG + "。", "別の内容。\n\n**概要**\n\n" + UNUSED_MSG + "。")
        nomark = sw("CONFIRMED（未使用・実質問題なし）", "CONFIRMED")
        res += [
            ("unused but the report has no unused statement", verdict(mkrep(), dpu)[0]),
            (
                "unused but section 4 has no 未使用",
                verdict(mkrep(unused=(3,), mut=nomark), dpu)[0],
            ),
            ("same long rationale for other metrics within one finding", verdict(mkrep(why=same))[0]),
            ("same sentence after removing rule tags and evidence", verdict(mkrep(why=tagged))[0]),
            (
                'unused statement not under "実害の有無"',
                verdict(mkrep(unused=(3,), mut=nohead), dpu)[0],
            ),
            (
                "unused statement after the next heading",
                verdict(mkrep(unused=(3,), mut=after), dpu)[0],
            ),
            (
                "same rationale in all findings (boilerplate)",
                verdict(mkrep(12, const), dp12, rp12, 12)[0],
            ),
        ]
        op = os.path.join(td, "ap.jsonl")
        rows = '{"a": 1}\n{"b": 2, "seq": 99, "ts": "x"}\n'
        for _ in range(2):
            assert append_rows(op, read_objs(rows))
        ao, ab = load(op)
        assert [o["seq"] for _, o in ao] == [1, 2, 3, 4] and not ab
        assert all(parse_ts(o["ts"]) for _, o in ao) and ao[1][1]["b"] == 2
        w = read_objs('{"v3": {}}', {"id": "F1", "kind": "alt", "of": "AC"})
        assert list(w[0]) == ["id", "kind", "of", "raw"] and read_objs("{bad") is None
        before = open(bd, encoding="utf-8").read()
        assert not append_rows(bd, w) and open(bd, encoding="utf-8").read() == before
        res.append(("empty --append input", read_objs("") is not None))
        nodir = os.path.join(td, "x", "y")
        res.append(("--append target directory missing", append_rows(nodir, w)))
        cli = [sys.executable, os.path.abspath(_MAIN_FILE)]
        both = cli + ["--append", op, "--final"]
        rc = subprocess.run(both, input=b"{}", stderr=subprocess.DEVNULL).returncode
        assert rc != 0, "--append combined with other flags is an error"
        memo = {k: 1 for k in BASE_K} | {"tmp": "F1", "st": "memo", "m3": {}}
        memo |= {"dev": [], "borderline": [], "rev": 1}
        mp_ = os.path.join(td, "memo.jsonl")
        assert append_rows(mp_, [memo]), "a memo row with the required keys can be appended"
        before = open(mp_, encoding="utf-8").read()
        short = {"tmp": "F2", "st": "memo"}
        res.append(("appending a memo row without required keys", append_rows(mp_, [short])))
        res.append(
            ("appending a memo row whose rev is a string", append_rows(mp_, [{**memo, "rev": "1"}]))
        )
        assert open(mp_, encoding="utf-8").read() == before, "unchanged when refused"
        fin = {**memo, "st": "final"}
        res.append(("appending a final row whose rev equals the memo row", append_rows(mp_, [fin])))
        two = [{**memo, "tmp": "F2"}, {**fin, "tmp": "F2"}]
        res.append(("final row with the same rev as a memo row in the same stdin", append_rows(mp_, two)))
        np_ = os.path.join(td, "new.jsonl")
        res.append(("same rev as the memo row into a new file", append_rows(np_, two)))
        assert not os.path.exists(np_), "no file is created when refused"
        assert open(mp_, encoding="utf-8").read() == before, "unchanged when refused"
        q = subprocess.run(
            cli + ["--append", mp_], input=json.dumps(fin).encode(), capture_output=True
        )
        assert q.returncode == 1 and "Use rev 2 or higher" in q.stdout.decode("utf-8"), q
        assert append_rows(mp_, [{**fin, "rev": 2}]), "final row with max memo rev + 1"
        assert append_rows(mp_, [{**fin, "tmp": "F3"}]), "final row without a memo row"
        two2 = [{**memo, "tmp": "F4", "rev": 3}, {**fin, "tmp": "F4", "rev": 4}]
        assert append_rows(mp_, two2), "memo rev3 -> final rev4 in the same stdin"
        before = open(mp_, encoding="utf-8").read()
        memo2 = [{**memo, "rev": 2}]
        res.append(("memo row rev2 after final row rev2", append_rows(mp_, memo2)))
        rev2 = [{**fin, "tmp": "F5"}, {**memo, "tmp": "F5"}]
        res.append(("memo row with the same rev after a final row in the same stdin", append_rows(mp_, rev2)))
        assert open(mp_, encoding="utf-8").read() == before, "unchanged when refused"
        assert append_rows(mp_, [{**memo, "rev": 3}]), "memo row rev3 after final row rev2"
        ao, ab = load(mp_)
        assert [o["seq"] for _, o in ao] == [1, 2, 3, 4, 5, 6] and not ab
        errs = []
        for extra in (["--kind", "alt"], ["--of", "AC"]):
            c = cli + ["--append-raw", op, "--id", "F1"] + extra
            q = subprocess.run(c, input=b"{}", stderr=subprocess.PIPE)
            errs.append((q.returncode, q.stderr.decode("utf-8")))
        assert errs[0][0] == 2 and "--of" in errs[0][1] and "requires" in errs[0][1], errs
        assert errs[1][0] == 2 and "--kind alt" in errs[1][1], errs
        old_ = p("legacy.jsonl", '{"a": 1}\n')
        q = subprocess.run(
            cli + ["--append", old_], input=b'{"b": 2}\n', stderr=subprocess.PIPE
        )
        assert q.returncode == 0 and "old format" in q.stderr.decode("utf-8")
        # even if the stdin encoding is the locale (cp932), UTF-8 Japanese is appended as is
        jp_ = os.path.join(td, "jp.jsonl")
        env_ = {**os.environ, "PYTHONIOENCODING": "cp932:surrogateescape"}
        env_.pop("PYTHONUTF8", None)
        q = subprocess.run(
            cli + ["--append", jp_],
            input='{"why": "攻撃者が任意の値を送れる"}\n'.encode("utf-8"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env_,
        )
        assert q.returncode == 0, q.stderr.decode("utf-8", "replace")
        assert load(jp_)[0][0][1]["why"] == "攻撃者が任意の値を送れる", "UTF-8 stdin"
        if fcntl:  # parallel --append does not duplicate seq
            pp = os.path.join(td, "par.jsonl")
            pipe, null = subprocess.PIPE, subprocess.DEVNULL
            procs = [
                subprocess.Popen(cli + ["--append", pp], stdin=pipe, stdout=null)
                for _ in range(8)
            ]
            for q in procs:
                q.communicate(b'{"a": 1}\n{"b": 2}\n')
            po, pb = load(pp)
            seqs = [o["seq"] for _, o in po]
            assert seqs == list(range(1, 17)) and not pb, "seq of parallel appends"
            print("[OK confirmed] --append from 8 parallel processes gives seq 1..16 consecutively")
        return res

    with tempfile.TemporaryDirectory() as td:
        p = lambda n, s: (
            open(os.path.join(td, n), "w", encoding="utf-8").write(s),
            os.path.join(td, n),
        )[1]
        dp = p(
            "d.jsonl",
            "\n".join(
                json.dumps(x, ensure_ascii=False)
                for _, x in D + [(0, {**x, "st": "memo"}) for _, x in D]
            )
            + "\n",
        )
        rp = p(
            "r.jsonl", "\n".join(json.dumps(x, ensure_ascii=False) for _, x in R) + "\n"
        )
        rep = (
            "".join(f"### 5.{i} [High] x\n" for i in (1, 2, 3))
            + "".join(f"### 6.{i} [High] x\n`{V}` `{V4}`\n" for i in (1, 2, 3))
            + "## 7. 後続\n`"
            + V
            + "`\n"
        )
        with contextlib.redirect_stdout(io.StringIO()):
            assert run(dp, rp, p("rep.md", rep), 3, None, True), "normal case of the report cross-check"
            bad = [
                (
                    "report vector mismatch",
                    rep.replace(
                        "`" + V4 + "`", "`" + V4.replace("AV:N", "AV:L") + "`", 1
                    ),
                ),
                (
                    "report heading severity differs",
                    rep.replace("### 6.2 [High]", "### 6.2 [Low]"),
                ),
                ("report section 5 heading missing", rep.replace("### 5.3 [High] x\n", "")),
            ]
            res = [(n, run(dp, rp, p("rep2.md", t), 3, None, True)) for n, t in bad]
            open(os.path.join(td, "b.bin"), "wb").write(b"\xff\xfe{")
            bd = p("bad.jsonl", "{bad\n" + json.dumps(a) + "\n")
            before = open(bd, encoding="utf-8").read()
            assert (
                not fill_ids(bd, rp, {}) and open(bd, encoding="utf-8").read() == before
            ), "--fill-ids rewrote a log with invalid lines"
            assert not fill_ids(
                dp,
                os.path.join(td, "nonexistent.jsonl"),
                {},
            ), "--fill-ids does not fail without raw"
            res += report_cases(td, p, dp, rp, bd)
            res += [
                ("non-UTF-8", run(dp, os.path.join(td, "b.bin"), None, 3, None, True)),
                ("invalid JSON line", run(p("j.jsonl", "{bad\n"), rp, None, 3, None, True)),
                ("line that is not a dict", run(p("l.jsonl", "[1]\n"), rp, None, 3, None, True)),
            ]
        for n, ok in res:
            if ok:
                fails += 1
                print(f"[NOT DETECTED!] {n}")
            else:
                print(f"[NG detected] {n}")
    assert not fails, f"{fails} case(s) not detected"
    print(
        f"self-test OK (normal cases + all {len(cases) + len(stamp_cases) + len(res)} broken cases NG)"
    )


def _st_entry(main_globals, *args, **kwargs):
    """Copy the names (globals()) of the main module, run selftest and return its result."""
    global _MAIN_FILE, _MAIN_GLOBALS
    g = globals()
    for k, v in main_globals.items():
        if not (k.startswith("__") and k.endswith("__")) and k not in g:
            g[k] = v
    _MAIN_FILE = main_globals["__file__"]
    _MAIN_GLOBALS = main_globals
    return selftest(*args, **kwargs)
