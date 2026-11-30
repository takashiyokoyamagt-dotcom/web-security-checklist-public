#!/usr/bin/env python3
"""Build findings.jsonl and sources.json from saved files only (mode 3; handoff-files.md section 5).

Usage:
  python3 build_findings.py --work WORK --sources sources-in.json
      [--integrated 5c/integrated.diff --base F1 --base-audit audit.json [--not-merged F7,F9]]
      [--target TARGET --mask-file FILE] [--lang ja|en] [--owasp-top10 TABLE.md] [--owasp-api TABLE.md]
      [--nist-800-63b TABLE.md] [--force]
  python3 build_findings.py --self-test

Input (WORK): `members.json`, `final.json`, `findings-log.jsonl`, `cvss-decisions.jsonl` (the valid row is the final
row), `cvss-raw-output.jsonl`, `out/judge-K.jsonl` (reasons rows; for the same `tmp` the later file wins: judge-3b comes
after judge-3), `out/writer-K.jsonl`, `5b-pair-table.md` and, if present, `epss-kev.json`.
`--sources`: the 5a source tags (the Arbiter writes them because they involve judgment).
  `{"F1":[{"type":"IPA","citation":"1章 SQLインジェクション"},...]}`. type is `IPA`, `OWASP_ASVS`, `OWASP_CheatSheet`,
  `ISM` (the ISM control behind a DB item; citation like `ISM-1277`) or `SCA`. Do not write `CWE` (old name
  `CWE_Top25`): the script adds the CWEs of the final row's `cwe` that are in the table of
  `references/sources/cwe-top25.md`. Do not write `OWASP_TOP10` either: the script adds the OWASP Top 10:2025
  categories mapped from the final row's `cwe` by `references/sources/owasp-top10-2025.md` (`--owasp-top10`).
  The same holds for `OWASP_API` (OWASP API Security Top 10:2023, `owasp-api-top10-2023.md`, `--owasp-api`; only
  when at least one finding is in the Business Logic & API category, i.e. the target exposes an HTTP API) and
  `NIST_800_63B` (NIST SP 800-63B-4, `nist-sp800-63b-4.md`, `--nist-800-63b`; only findings in the Authentication or
  Session Management category). Such tags in the input are dropped with a WARN. Every item needs a key (an empty array is allowed).
`--integrated`, `--base`: the 5c combined diff and the working ID (or final number 5.N) of the finding (a) it is placed
  under. `--base-audit` is that finding's `audit` (`{"method","verdict","evidence"}`; the Arbiter writes it from the
  check of the integrated diff). `--not-merged`: findings not taken into the combination (no note). Without `--base`
  every finding uses its BLUE final diff and gets no note. Every change block of `--integrated` must be tied to a finding
  (`check_5c_components.py --integrated`); an untied block is NG.
`--target`, `--mask-file`: the records are masked (secret values of the target's configuration files and of the mask
  file become `<masked>`; group.diff and the integrated diff stay byte-exact in WORK, so their copies here are masked).
Keys and where they come from: `n`, `key`, `members`, `severity` (the final row's `band`), `verdict`, `unused`, `files`
(WRITER's `code_ranges`), `categories`, `cwe`, `cwe_note`, `references`, `exploit_status` from the aggregation and the
final row; `cvss_v3`, `cvss_v4` from the main row (rating as calculated: 0.0 is None, only `severity` becomes Low);
`cvss_reasons` from the reasons row; `short_summary`, `summary_line`, `body`, `compat`, `design`, `audit`, `review` from
WRITER; `xref` from the pair table. `fix.diff` is `synth/<owner>/<work_id>/group.diff` written by SYNTH in 5c supplement
3 if it exists (the group's combined diff; `source` is `synth`), else the BLUE final diff of the representative (chosen
as in `make_packets.py`; the automatic `synth/auto/` of `prepare` has the same content and is not read).
`exploit_status` only for findings with an `SCA` tag, from the advisories of `epss-kev.json` whose advisory ID or CVE
appears in the RED summaries and diffs of the finding's members or in WRITER's `summary` and `tech` (all advisories
when there is one SCA finding and none appears).
WRITER's `code_ranges`, `annot`, `residual` (arrays of strings) and `alts` (array of rows) that arrive as strings etc.
are split by line with a WARN (render_findings_s56.as_lists; never one bullet per character).
Machine values: `design_conflict` `yes`/`no` and the pair-table verdicts `chain-cut`/`same-location` (canonical,
scripts/enums.py); the legacy Japanese values are accepted.
Text written into the records (the merge note of `fix`, `exploit_status`) is in the report language (`--lang`, else
report_lang in WORK/run-config.json, else en).
Output: `WORK/findings.jsonl` (5.N order) and `WORK/sources.json` (`{"5.N":[tags...]}`, for the by-source reports).
Existing output gives rc2 unless `--force`. With any NG nothing is written (rc1). No judgment. Stdlib only, Python 3.9+.
"""
import argparse
import glob
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from make_packets import representative  # noqa: E402
import check_5c_components as c5c  # noqa: E402
import check_secret_leak as csl  # noqa: E402
from render_findings_s56 import as_lists  # noqa: E402
from enums import canon  # noqa: E402
import report_i18n as I  # noqa: E402
from report_i18n import T  # noqa: E402

TYPES = ("IPA", "OWASP_ASVS", "OWASP_CheatSheet", "ISM", "SCA")
WRITER_K = ("id", "short_summary", "summary", "plain", "tech", "code_ranges", "annot", "scenario", "fix_expl",
            "residual", "intent", "behavior", "compat", "design_conflict", "design_refs", "audit_method",
            "audit_verdict", "audit_evidence")
BODY_K = ("summary", "plain", "tech", "code_ranges", "annot", "scenario", "fix_expl", "residual", "intent", "behavior")
COMPAT = ("①", "②", "③", "②③", "①③")  # render_findings_s56.py COMPAT (①③ is the union of 5b supplement 3)
NOTE = T("bf.note", "ja")  # kept for callers; build() uses T("bf.note", lang)
DROP = ("diff --git", "index ", "new file mode")


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(s) for s in (l.strip() for l in f) if s]


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def cwe_table(path=None):
    path = path or os.path.join(HERE, "..", "references", "sources", "cwe-top25.md")
    with open(path, encoding="utf-8") as f:
        return {int(m.group(1)) for m in re.finditer(r"^\| CWE-(\d+) \|", f.read(), re.M)}


def batch_key(p):
    m = re.search(r"-(\d+)([a-z]*)\.jsonl$", p)
    return (int(m.group(1)), m.group(2)) if m else (10 ** 9, p)


def ref_str(s):
    t, c = s["type"], s["citation"]
    return {"IPA": "IPA " + c, "OWASP_ASVS": "OWASP ASVS " + c, "OWASP_CheatSheet": 'OWASP Cheat Sheet "%s"' % c, "ISM": c,
            "SCA": "SCA: " + c, "OWASP_TOP10": "OWASP Top 10 " + c, "OWASP_API": "OWASP API Security Top 10 " + c,
            "NIST_800_63B": "NIST SP 800-63B-4 " + c}.get(t, c)


def pairs(path, unit_of, num):
    chain, same = {}, {}
    if not os.path.exists(path):
        return chain, same
    with open(path, encoding="utf-8") as f:
        for line in f:
            c = [x.strip() for x in line.strip().strip("|").split("|")]
            if len(c) < 3 or not re.fullmatch(r"[0-9A-Za-z.]+-[0-9A-Za-z.]+", c[0]):
                continue
            v = canon(c[2])
            tgt = chain if v == "chain-cut" else same if v == "same-location" else None
            a, b = c[0].split("-")
            if tgt is None or a not in unit_of or b not in unit_of or unit_of[a] == unit_of[b]:
                continue
            ua, ub = unit_of[a], unit_of[b]
            tgt.setdefault(ua, set()).add(num[ub])
            tgt.setdefault(ub, set()).add(num[ua])
    return chain, same


def exploit_status(entries, lang="ja"):
    if not entries:
        return None
    sep = T("list_sep", lang)
    ids = sep.join(e["id"] for e in entries)
    items = [it for e in entries for it in e.get("items") or []]
    vals = [(it["epss"], it["cve"]) for it in items if isinstance(it.get("epss"), (int, float))]
    if vals:
        best = max(vals)
        epss = T("bf.epss_max", lang, v="%.5f" % best[0], cve=best[1])
    else:
        errs = sorted({str(it.get("epss_error") or e.get("error")) for e in entries for it in e.get("items") or []
                       if it.get("epss_status") not in ("ok", "not_found")})
        epss = T("bf.epss_err", lang, e=sep.join(errs)) if errs else T("bf.epss_na", lang)
    kev = sorted({it["cve"] for it in items if it.get("kev")})
    return T("bf.exploit", lang, ids=ids, epss=epss, n=len(kev), kev=T("bf.kev_list", lang, v=sep.join(kev)) if kev else "")


SCRIPT_TAGS = {"CWE": "cwe-top25.md", "CWE_Top25": "cwe-top25.md", "OWASP_TOP10": "owasp-top10-2025.md",
               "OWASP_API": "owasp-api-top10-2023.md", "NIST_800_63B": "nist-sp800-63b-4.md"}


def build(work, sources, integrated=None, base=None, base_audit=None, not_merged=(), table=None, lang="ja", top10=None,
          api=None, nist=None, target=None, mask_vals=()):
    ng, warn = [], []
    J = lambda n: os.path.join(work, n)  # noqa: E731
    members, final = load_json(J("members.json")), load_json(J("final.json"))
    log = {r["tmp_id"]: r for r in load_jsonl(J("findings-log.jsonl"))}
    dec = {}
    for o in load_jsonl(J("cvss-decisions.jsonl")):
        if o.get("tmp") is not None and (o["tmp"] not in dec or o.get("rev", 0) >= dec[o["tmp"]].get("rev", 0)):
            dec[o["tmp"]] = o
    raw = {r["id"]: r["raw"] for r in load_jsonl(J("cvss-raw-output.jsonl")) if r.get("kind") != "alt"}
    reasons = {}
    for p in sorted(glob.glob(J(os.path.join("out", "judge-*.jsonl"))), key=batch_key):
        for o in load_jsonl(p):
            if "r3" in o:
                reasons[o["tmp"]] = {"r3": o["r3"], "r4": o.get("r4")}
    writer = {}
    for p in sorted(glob.glob(J(os.path.join("out", "writer-*.jsonl"))), key=batch_key):
        for o in load_jsonl(p):
            writer[o.get("id")] = o
    ek = load_json(J("epss-kev.json")).get("entries", []) if os.path.exists(J("epss-kev.json")) else []
    top = table if table is not None else cwe_table()
    t10 = I.load_top10() if top10 is None else top10
    num = {}
    for u in members:
        m = re.fullmatch(r"5\.(\d+)", str(final.get(u, "")))
        if m:
            num[u] = int(m.group(1))
        else:
            ng.append("%s: no final number in final.json" % u)
    if base is not None and base not in members:
        by_final = [u for u in members if str(final.get(u)) == str(base)]
        if len(by_final) == 1:
            base = by_final[0]  # given as the final number (5.N)
        else:
            ng.append("--base %s: not in members.json" % base)
            return [], {}, ng, warn
    if base is not None and not (integrated and base_audit):
        ng.append("--base needs --integrated and --base-audit")
    if integrated:
        with open(integrated, encoding="utf-8") as f:
            ng += ["--integrated: change not tied to a finding (BUILDER lists it as a suggestion): %s" % x
                   for x in c5c.untied_changes(work, f.read(), target)]
    ng += ["--not-merged %s: not in members.json" % u for u in not_merged if u not in members]
    synth = {}  # group.diff written by SYNTH (synth/<owner>/<work_id>/; the automatic synth/auto/ of prepare is left out)
    for p in glob.glob(J(os.path.join("synth", "**", "group.diff")), recursive=True):
        parts = os.path.relpath(p, J("synth")).split(os.sep)
        if parts[0] != "auto":
            synth.setdefault(parts[-2], []).append(p)
    unit_of = {m: u for u, ms in members.items() for m in ms}
    chain, same = pairs(J("5b-pair-table.md"), unit_of, num) if not ng else ({}, {})
    recs, srcs = [], {}
    for u, ms in members.items():
        tmp = "+".join(sorted(ms))
        d, rr, w = dec.get(tmp), raw.get(tmp), writer.get(u)
        miss = [n for n, x in (("final row in cvss-decisions.jsonl", d and d.get("st") == "final"),
                               ("main row in cvss-raw-output.jsonl", rr), ("reasons row in out/judge-*.jsonl", tmp in reasons),
                               ("row in out/writer-*.jsonl", w), ("key in --sources", u in sources)) if not x]
        miss += ["%s in findings-log.jsonl" % m for m in ms if m not in log]
        if w:
            miss += ["writer key %s" % k for k in WRITER_K if k not in w]
        if miss or u not in num:
            ng += ["%s (%s): no %s" % (u, tmp, x) for x in miss]
            continue
        warn += ["writer " + x for x in as_lists(w, u)]  # split string annot/residual etc. by line (NG in check_handoff.py)
        tags = []
        for s in sources[u]:
            if s.get("type") in SCRIPT_TAGS:
                warn.append("%s: %s tag in --sources ignored (added from %s)" % (u, s["type"], SCRIPT_TAGS[s["type"]]))
            elif s.get("type") not in TYPES or not s.get("citation"):
                ng.append("%s: bad source tag %s" % (u, json.dumps(s, ensure_ascii=False)))
            elif {"type": s["type"], "citation": s["citation"]} not in tags:
                tags.append({"type": s["type"], "citation": s["citation"]})
        cw = sorted({int(x.split("-")[1]) for x in d.get("cwe") or [] if re.fullmatch(r"CWE-\d+", str(x))})
        tags = ([s for s in tags if s["type"] != "SCA"] + I.top10_tags(cw, t10)
                + [{"type": "CWE", "citation": "CWE-%d" % c} for c in cw if c in top] + [s for s in tags if s["type"] == "SCA"])
        if w["compat"] not in COMPAT:
            ng.append("%s: writer compat %r is not one of %s" % (u, w["compat"], ", ".join(COMPAT)))
        n = num[u]
        srcs["5.%d" % n] = tags
        rep = representative(ms, log)
        if u == base:
            with open(integrated, encoding="utf-8") as f:
                body = "\n".join(l for l in f.read().split("\n") if not l.startswith(DROP))
            fix = {"diff": body.rstrip("\n"), "note": "", "source": "integrated"}
            audit = load_json(base_audit)
            if not all(audit.get(k) for k in ("method", "verdict", "evidence")):
                ng.append("--base-audit: method/verdict/evidence required")
        else:
            note = T("bf.note", lang) % ("5.%d" % num[base]) if base is not None and u not in not_merged else ""
            fix = {"diff": (log[rep].get("diff") or "").rstrip("\n"), "note": note, "source": "blue"}
            sp = synth.get(u, [])
            if len(sp) > 1:
                ng.append("%s: several SYNTH group.diff (%s)" % (u, ", ".join(sp)))
            elif sp:
                with open(sp[0], encoding="utf-8") as f:
                    body = "\n".join(l for l in f.read().split("\n") if not l.startswith(DROP))
                fix = {"diff": body.rstrip("\n"), "note": note, "source": "synth"}
            audit = {"method": w["audit_method"], "verdict": w["audit_verdict"], "evidence": w["audit_evidence"]}
        files = []
        for cr in w["code_ranges"]:
            f, _, lines = str(cr).rpartition(":")
            files.append({"file": f, "lines": lines})
        rec = {"n": n, "key": u, "members": sorted(ms), "severity": d["band"],
               "verdict": "CONFIRMED" if any(log[m]["verdict"] == "CONFIRMED" for m in ms) else "PLAUSIBLE",
               "unused": bool(d.get("unused", False)), "files": files,
               "categories": [c.strip() for c in re.split("[、,]", d.get("cat") or "") if c.strip()],
               "cwe": ["CWE-%d" % c for c in cw], "references": [ref_str(s) for s in tags], "exploit_status": None,
               "cvss_v3": {"score": rr["v3"]["base_score"], "severity": rr["v3"]["base_severity"], "vector": rr["v3"]["vector"]},
               "cvss_v4": {"score": rr["v4"]["score"], "severity": rr["v4"]["severity"], "vector": rr["v4"]["vector"]},
               "cvss_reasons": reasons[tmp], "short_summary": w["short_summary"], "summary_line": w["summary"],
               "body": dict({k: w[k] for k in BODY_K}, alts=w.get("alts") or [], alts_note=w.get("alts_note", "")),
               "compat": {"classes": w["compat"], "note": w.get("compat_note", "")},
               "design": {"conflict": canon(w["design_conflict"]) == "yes", "refs_note": w["design_refs"]},
               "audit": audit, "fix": fix, "review": w.get("review", ""),
               "xref": {"chain": sorted(chain.get(u, ())), "same": sorted(same.get(u, ()))}}
        if d.get("cwe_note"):
            rec["cwe_note"] = d["cwe_note"]
        recs.append(rec)
    sca = [r for r in recs if any(s["type"] == "SCA" for s in srcs["5.%d" % r["n"]])]
    for r in sca:
        text = " ".join([log[m].get("summary") or "" for m in r["members"]] + [log[m].get("diff") or "" for m in r["members"]]
                        + [r["summary_line"], r["body"]["tech"]])
        hit = [e for e in ek if e["id"] in text or any(c in text for c in e.get("cves") or [])]
        if not hit and len(sca) == 1:
            hit = ek
        r["exploit_status"] = exploit_status(hit, lang)
        if ek and not hit:
            warn.append("5.%d: SCA tag but no advisory of epss-kev.json found in its text (exploit_status null)" % r["n"])
    # OWASP_API (only when the target exposes an HTTP API: a Business Logic & API finding) and NIST_800_63B tags
    exposed, api, nist = I.api_exposed(recs), I.load_api() if api is None else api, I.load_nist() if nist is None else nist
    for r in recs:
        tags = srcs["5.%d" % r["n"]]
        new = I.api_tags(r["cwe"], api, exposed)
        i = max([j + 1 for j, s in enumerate(tags) if s["type"] in ("IPA", "OWASP_TOP10")] or [0])
        tags[i:i] = new
        new = I.nist_tags(r, nist)
        i = min([j for j, s in enumerate(tags) if s["type"] in ("CWE", "ISM", "SCA")] or [len(tags)])
        tags[i:i] = new
        r["references"] = [ref_str(s) for s in tags]
    recs.sort(key=lambda r: r["n"])
    if mask_vals:
        recs = [json.loads(csl.mask_text(json.dumps(r, ensure_ascii=False), mask_vals)) for r in recs]
    return recs, srcs, ng, warn


def run(work, sources_path, integrated=None, base=None, base_audit=None, not_merged=(), force=False, lang=None,
        top10_path=None, api_path=None, nist_path=None, target=None, mask_file=None):
    lang = I.report_lang(work, lang)
    outs = [os.path.join(work, n) for n in ("findings.jsonl", "sources.json")]
    if any(os.path.exists(p) for p in outs) and not force:
        print("error: findings.jsonl or sources.json already exists (use --force)")
        return 2
    recs, srcs, ng, warn = build(work, load_json(sources_path), integrated, base, base_audit, not_merged, lang=lang,
                                 top10=I.load_top10(top10_path), api=I.load_api(api_path), nist=I.load_nist(nist_path),
                                 target=target, mask_vals=csl.mask_values(target, mask_file))
    for x in warn:
        print("WARN: " + x)
    for x in ng:
        print("NG: " + x)
    if ng:
        return 1
    with open(outs[0], "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in recs)
    with open(outs[1], "w", encoding="utf-8", newline="\n") as f:
        json.dump(srcs, f, ensure_ascii=False, indent=1)
        f.write("\n")
    cnt = {}
    for r in recs:
        cnt[r["severity"]] = cnt.get(r["severity"], 0) + 1
    print("findings.jsonl: %d record(s) %s; sources.json written" % (len(recs), json.dumps(cnt, ensure_ascii=False)))
    return 0


def self_test():
    def wj(path, rows):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)

    with tempfile.TemporaryDirectory() as d:
        J = lambda n: os.path.join(d, n)  # noqa: E731
        with open(J("members.json"), "w", encoding="utf-8") as f:
            json.dump({"F1": ["A1", "B1"], "F2": ["C1"]}, f)
        with open(J("final.json"), "w", encoding="utf-8") as f:
            json.dump({"F1": "5.1", "F2": "5.2"}, f)
        wj(J("findings-log.jsonl"), [
            {"tmp_id": "A1", "verdict": "PLAUSIBLE", "severity": "high", "summary": "s", "diff": "--- a\n+++ b\n-x\n+y\n",
             "file_line": "db.js:3-5"},
            {"tmp_id": "B1", "verdict": "CONFIRMED", "severity": "low", "summary": "t", "diff": "--- a\n+++ b\n-p\n+q\n"},
            {"tmp_id": "C1", "verdict": "CONFIRMED", "severity": "medium", "summary": "lodash GHSA-aaaa-bbbb-cccc", "diff": ""}])
        wj(J("cvss-decisions.jsonl"), [
            {"tmp": "A1+B1", "st": "memo", "rev": 1, "cwe": ["CWE-89"]},
            {"tmp": "A1+B1", "st": "final", "rev": 2, "band": "High", "cat": "入力値検証、データベース", "cwe": ["CWE-89", "CWE-1321"]},
            {"tmp": "C1", "st": "final", "rev": 2, "band": "Low", "cat": "依存関係管理", "cwe": ["CWE-1104"]}])
        v = {"v3": {"base_score": 7.5, "base_severity": "High", "vector": "CVSS:3.1/x"},
             "v4": {"score": 8.7, "severity": "High", "vector": "CVSS:4.0/x"}}
        v0 = {"v3": {"base_score": 0.0, "base_severity": "None", "vector": "CVSS:3.1/z"},
              "v4": {"score": 0.0, "severity": "None", "vector": "CVSS:4.0/z"}}
        wj(J("cvss-raw-output.jsonl"), [{"id": "A1+B1", "raw": v}, {"id": "A1+B1", "kind": "alt", "of": "AC", "raw": {}},
                                        {"id": "C1", "raw": v0}])
        wj(J("out/judge-1.jsonl"), [{"tmp": "A1+B1", "r3": {"AV": "old"}, "r4": {}}, {"tmp": "C1", "r3": {"AV": "c"}, "r4": {}}])
        wj(J("out/judge-1b.jsonl"), [{"tmp": "A1+B1", "r3": {"AV": "new"}, "r4": {}}])
        w = {k: "x" for k in WRITER_K}
        w.update(code_ranges=["db.js:3-5"], annot=[], residual=[], compat="①", design_conflict="無し")
        wj(J("out/writer-1.jsonl"), [dict(w, id="F1"), dict(w, id="F2", code_ranges=["package.json:7"])])
        with open(J("5b-pair-table.md"), "w", encoding="utf-8") as f:
            f.write("| ペア | 共有CWE | 判定 | 注記 |\n| --- | --- | --- | --- |\n| A1-B1 | 89 | 統合 | |\n"
                    "| B1-C1 | 20 | 連鎖切断 | |\n")
        with open(J("epss-kev.json"), "w", encoding="utf-8") as f:
            json.dump({"entries": [{"id": "GHSA-aaaa-bbbb-cccc", "cves": ["CVE-1"], "items": [
                {"cve": "CVE-1", "epss": 0.5, "epss_status": "ok", "kev": True}]},
                {"id": "GHSA-zzzz-zzzz-zzzz", "cves": ["CVE-2"], "items": [{"cve": "CVE-2", "epss": 0.9, "kev": False}]}]}, f)
        src = {"F1": [{"type": "IPA", "citation": "1章 SQLインジェクション"}, {"type": "CWE_Top25", "citation": "CWE-1"}],
               "F2": [{"type": "SCA", "citation": "npm audit"}]}
        recs, srcs, ng, warn = build(d, src, table={89, 1104}, top10=[])
        assert not ng, ng
        assert len(warn) == 1 and "CWE_Top25" in warn[0], warn
        # WRITER returned annot/residual as strings (r14, r15, DB run 3): split by line with WARN, not per character
        wj(J("out/writer-2.jsonl"), [dict(w, id="F2", code_ranges="package.json:7", annot="- 7行目: a\n\n- 8行目: b",
                                          residual="残る攻撃は1文。")])
        recs_s, _, ng_s, warn_s = build(d, src, table={89, 1104}, top10=[])
        b2 = recs_s[1]["body"]
        assert not ng_s and b2["annot"] == ["7行目: a", "8行目: b"] and b2["residual"] == ["残る攻撃は1文。"], b2
        assert recs_s[1]["files"] == [{"file": "package.json", "lines": "7"}], recs_s[1]["files"]
        assert sum("is a string" in x for x in warn_s) == 3, warn_s
        os.remove(J("out/writer-2.jsonl"))
        r1, r2 = recs
        # 0.0: severity (band) is Low, the rating in the score field stays None as calculated (cvss-scoring.md)
        assert r2["severity"] == "Low" and r2["cvss_v3"]["severity"] == "None" and r2["cvss_v4"]["severity"] == "None", r2
        assert r1["verdict"] == "CONFIRMED" and r1["fix"]["diff"].endswith("+q") and r1["fix"]["note"] == "", r1["fix"]
        # 5c supplement 3: a SYNTH group diff becomes the group's recommended diff (synth/auto/ of prepare is not read)
        for sub, body in ((os.path.join("K1", "F1"), "diff --git a/db.js b/db.js\n--- a/db.js\n+++ b/db.js\n@@ -1 +1 @@\n-x\n+s\n"),
                          (os.path.join("auto", "F2"), "--- a/p\n+++ b/p\n@@ -1 +1 @@\n-a\n+AUTO\n")):
            os.makedirs(J(os.path.join("synth", sub)))
            with open(J(os.path.join("synth", sub, "group.diff")), "w", encoding="utf-8") as f:
                f.write(body)
        recs2, _, ng, _ = build(d, src, table={89, 1104}, top10=[])
        assert not ng and recs2[0]["fix"] == {"diff": "--- a/db.js\n+++ b/db.js\n@@ -1 +1 @@\n-x\n+s", "note": "",
                                              "source": "synth"}, recs2[0]["fix"]
        assert recs2[1]["fix"]["source"] == "blue" and "AUTO" not in recs2[1]["fix"]["diff"], recs2[1]["fix"]
        os.makedirs(J(os.path.join("synth", "K2", "F1")))
        with open(J(os.path.join("synth", "K2", "F1", "group.diff")), "w", encoding="utf-8") as f:
            f.write("x\n")
        assert any("several SYNTH group.diff" in x for x in build(d, src, table={89, 1104}, top10=[])[2])
        shutil.rmtree(J("synth"))
        assert r1["cvss_reasons"]["r3"]["AV"] == "new" and r1["cwe"] == ["CWE-89", "CWE-1321"], r1
        assert r1["references"] == ["IPA 1章 SQLインジェクション", "CWE-89"], r1["references"]
        assert r1["xref"] == {"chain": [2], "same": []} and r2["xref"]["chain"] == [1]
        assert r2["exploit_status"] == "対象: GHSA-aaaa-bbbb-cccc。最大EPSS 0.50000（CVE-1）、KEV掲載 1件（CVE-1）。詳細は8節", r2
        assert r1["files"] == [{"file": "db.js", "lines": "3-5"}] and srcs["5.2"][0] == {"type": "CWE", "citation": "CWE-1104"}, srcs
        with open(J("int.diff"), "w", encoding="utf-8") as f:
            f.write("diff --git a/db.js b/db.js\nindex 1..2\n--- a/db.js\n+++ b/db.js\n@@ -1 +1 @@\n-x\n+z\n")
        with open(J("audit.json"), "w", encoding="utf-8") as f:
            json.dump({"method": "m", "verdict": "v", "evidence": "e"}, f)
        recs, _, ng, _ = build(d, src, J("int.diff"), "F1", J("audit.json"), table={89}, top10=[])
        assert not ng and recs[0]["fix"]["source"] == "integrated" and recs[0]["fix"]["diff"].startswith("--- a/db.js")
        assert recs[1]["fix"]["note"] == NOTE % "5.1", recs[1]["fix"]
        recs, _, ng, _ = build(d, src, J("int.diff"), "5.1", J("audit.json"), table={89}, top10=[])  # final number also works
        assert not ng and recs[0]["fix"]["source"] == "integrated", ng
        _, _, ng, _ = build(d, src, J("int.diff"), "5.9", J("audit.json"), table={89}, top10=[])
        assert ng == ["--base 5.9: not in members.json"], ng
        recs, _, ng, _ = build(d, src, J("int.diff"), "F1", J("audit.json"), ("F2",), table={89}, top10=[])
        assert recs[1]["fix"]["note"] == ""
        with open(J("int2.diff"), "w", encoding="utf-8") as f:  # a change not tied to a finding (BUILDER's own change)
            f.write("--- a/db.js\n+++ b/db.js\n@@ -1 +1 @@\n-x\n+z\n--- a/Dockerfile\n+++ b/Dockerfile\n@@ -4 +4 @@\n-a\n+b\n")
        _, _, ng, _ = build(d, src, J("int2.diff"), "F1", J("audit.json"), table={89}, top10=[])
        assert ng == ["--integrated: change not tied to a finding (BUILDER lists it as a suggestion): Dockerfile:4-4"], ng
        recs, _, ng, _ = build(d, src, J("int.diff"), "F1", J("audit.json"), table={89}, top10=[], mask_vals=["db.js"])
        assert not ng and "a/<masked>" in recs[0]["fix"]["diff"] and "db.js" not in json.dumps(recs), recs[0]["fix"]
        _, _, ng, _ = build(d, {"F1": []}, table={89}, top10=[])
        assert any("F2" in x and "--sources" in x for x in ng), ng
        _, _, ng, _ = build(d, dict(src, F2=[{"type": "OWASP", "citation": "x"}]), table={89}, top10=[])
        assert any("bad source tag" in x for x in ng), ng
        wj(J("out/writer-2.jsonl"), [dict(w, id="F2", code_ranges=["package.json:7"], compat="①②")])
        _, _, ng, _ = build(d, src, table={89}, top10=[])
        assert any("compat" in x and "F2" in x for x in ng), ng
        wj(J("out/writer-2.jsonl"), [dict(w, id="F2", code_ranges=["package.json:7"], compat="①③")])
        _, _, ng, _ = build(d, src, table={89}, top10=[])
        assert not any("compat" in x for x in ng), ng
        os.remove(J("out/writer-2.jsonl"))
        recs, _, _, _ = build(d, dict(src, F2=[{"type": "SCA", "citation": "npm audit"}, {"type": "IPA", "citation": "x"}]), table={1104}, top10=[])
        assert [s.split(":")[0].split(" ")[0] for s in recs[1]["references"]] == ["IPA", "CWE-1104", "SCA"], recs[1]["references"]
        assert exploit_status([{"id": "G", "items": [{"cve": "C", "epss": None, "epss_status": "not_found"}]}]) == \
            "対象: G。最大EPSS 該当なし、KEV掲載 0件。詳細は8節"
        assert 89 in cwe_table() and 1104 in cwe_table() and 1321 not in cwe_table()
        with open(J("src.json"), "w", encoding="utf-8") as f:
            json.dump(src, f)
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            assert run(d, J("src.json"), lang="ja") == 0 and run(d, J("src.json"), lang="ja") == 2
        assert len(load_jsonl(J("findings.jsonl"))) == 2 and "5.1" in load_json(J("sources.json"))
        # OWASP Top 10:2025 tags from the CWEs (before CWE, after the input tags); input OWASP_TOP10 tags dropped
        t10 = [("A03", "Software Supply Chain Failures", {1104}), ("A05", "Injection", {89})]
        src2 = dict(src, F2=[{"type": "OWASP_TOP10", "citation": "A09"}, {"type": "SCA", "citation": "npm audit"}])
        recs, srcs, ng, warn = build(d, src2, table={89, 1104}, top10=t10)
        assert not ng and any("OWASP_TOP10 tag in --sources ignored" in x for x in warn), warn
        assert recs[0]["references"] == ["IPA 1章 SQLインジェクション", "OWASP Top 10 A05:2025 Injection", "CWE-89"], recs[0]
        assert [s["type"] for s in srcs["5.2"]] == ["OWASP_TOP10", "CWE", "SCA"], srcs["5.2"]
        # OWASP_API only with a Business Logic & API finding; NIST_800_63B only for Authentication / Session Management
        api, nist = [("API8", "Security Misconfiguration", {89, 1104})], [("3.2.2", "Rate Limiting (Throttling)", {1104})]
        recs, srcs, ng, warn = build(d, dict(src, F2=[{"type": "NIST_800_63B", "citation": "x"}]), table={89, 1104}, top10=t10,
                                     api=api, nist=nist)
        assert not ng and any("NIST_800_63B tag in --sources ignored" in x for x in warn), warn
        assert [s["type"] for s in srcs["5.2"]] == ["OWASP_TOP10", "CWE"], srcs["5.2"]
        dec = load_jsonl(J("cvss-decisions.jsonl"))
        wj(J("cvss-decisions.jsonl"), dec[:1] + [dict(dec[1], cat="ビジネスロジック・API設計"), dict(dec[2], cat="認証 / 試行回数制限なし")])
        recs, srcs, ng, _ = build(d, src2, table={89, 1104}, top10=t10, api=api, nist=nist)
        assert not ng and [s["type"] for s in srcs["5.2"]] == ["OWASP_TOP10", "OWASP_API", "NIST_800_63B", "CWE", "SCA"], srcs["5.2"]
        assert recs[1]["references"][1:3] == ["OWASP API Security Top 10 API8:2023 Security Misconfiguration",
                                              "NIST SP 800-63B-4 §3.2.2 Rate Limiting (Throttling)"], recs[1]["references"]
        assert [s["type"] for s in srcs["5.1"]] == ["IPA", "OWASP_TOP10", "OWASP_API", "CWE"], srcs["5.1"]
        wj(J("cvss-decisions.jsonl"), dec)
        # English canonical machine values (yes / chain-cut) and en text
        wj(J("out/writer-2.jsonl"), [dict(w, id="F1", design_conflict="yes"), dict(w, id="F2", code_ranges=["package.json:7"])])
        with open(J("5b-pair-table.md"), "w", encoding="utf-8") as f:
            f.write("| Pair | Shared CWE | Verdict | Note |\n| --- | --- | --- | --- |\n| A1-B1 | 89 | merge | |\n"
                    "| B1-C1 | 20 | chain-cut | |\n")
        recs, _, ng, _ = build(d, src, J("int.diff"), "F1", J("audit.json"), table={89}, top10=[], lang="en")
        assert not ng and recs[0]["design"]["conflict"] is True and recs[0]["xref"]["chain"] == [2], recs[0]
        assert recs[1]["fix"]["note"] == "(Merged into the proposed fix of 5.1. This diff is for reference when applied on its own)"
        assert recs[1]["exploit_status"] == ("Advisories: GHSA-aaaa-bbbb-cccc. Max EPSS 0.50000 (CVE-1), KEV-listed 1 (CVE-1). "
                                             "Details in section 8"), recs[1]["exploit_status"]
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work")
    ap.add_argument("--sources")
    ap.add_argument("--integrated")
    ap.add_argument("--base")
    ap.add_argument("--base-audit")
    ap.add_argument("--not-merged", default="")
    ap.add_argument("--target", help="audit target (secret values of its configuration files are masked)")
    ap.add_argument("--mask-file", help="additional secret values, one per line (as check_secret_leak.py --extra-file)")
    ap.add_argument("--owasp-top10", help="OWASP Top 10:2025 table (default: references/sources/owasp-top10-2025.md)")
    ap.add_argument("--owasp-api", help="OWASP API Security Top 10:2023 table (default: references/sources/owasp-api-top10-2023.md)")
    ap.add_argument("--nist-800-63b", help="NIST SP 800-63B-4 table (default: references/sources/nist-sp800-63b-4.md)")
    I.add_lang_arg(ap)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.work and a.sources):
        ap.error("--work and --sources are required")
    nm = tuple(x for x in a.not_merged.split(",") if x)
    return run(a.work, a.sources, a.integrated, a.base, a.base_audit, nm, a.force, a.lang, a.owasp_top10, a.owasp_api,
               a.nist_800_63b, a.target, a.mask_file)


if __name__ == "__main__":
    sys.exit(main())
