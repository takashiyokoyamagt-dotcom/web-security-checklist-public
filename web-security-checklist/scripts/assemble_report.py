#!/usr/bin/env python3
"""Assemble the integrated report (Markdown; assets/templates/<lang>/report_template.md) from saved data and the Arbiter's prose (mode 3 step 5).

Usage:
  python3 assemble_report.py --work WORK --prose report-prose.json --out REPORT.md
      [--by-source-dir DIR] [--sca-raw sca-scan.txt] [--lang ja|en] [--force]
  python3 assemble_report.py --self-test

Data (WORK): `findings.jsonl`, `sources.json`, `s56.md` (render_findings_s56.py), `out/red-NN.jsonl`,
`out/blue-NN.jsonl` and, if present, `epss-kev.json`. The script writes: the cover, revision history, table of
contents and "About This Report"; the count table and notes of section 1; the table of section 2 (`meta_rows`
followed by the reference standards); section 3 (categories in the order of the 11 in principles.md; a category
without `red-NN` is "not launched"); the findings summary table and the design-intent summary table of section 4;
sections 5 and 6 (s56.md as is); the PLAUSIBLE list and the unused list of section 7; the EPSS/KEV table and
retrieval date of section 8; section 11 (the by-source files in `--by-source-dir`).
Arbiter's prose (`--prose`; JSON; strings are Markdown), written in the report language:
  required: `repo_name`, `date`, `author`, `overall_summary`, `meta_rows` ([[item, content], ...]; section 2 except the
  reference standards), `consistency_note` (start of section 6), `unreproduced` (body of "Claims that could not be
  reproduced" in section 7), `self_review`, `actions`, `disclaimer`
  optional: `report_id` (default "(unnumbered) (audit of <date>)"), `execution_label`, `intro`, `plausible_intro`,
  `sca_text` (start of section 8; if SCA was not performed, say so), `epss_status` (else the `EPSS/KEV:` line of
  `--sca-raw`), `design` (`{"decision":[N],"decision_note":...,"stale":[N],"violate":[N],"unclear":[N]}`; the rows of the
  section 4 summary that involve judgment), `unwritten` (unwritten items ["U1 (subject)", ...]), `s7_extra` (text added
  at the end of section 7, e.g. the sections for unwritten items), `by_source` (section 11 when there is no
  `--by-source-dir`), `ops_requests` (operational verification requests for the database: [[ID, request, reason], ...];
  a table at the end of section 12; references/checklists/database/ops-requests.md).
Compatibility classes, conflicts and needs-decision findings (WRITER `review` not empty) are counted from
findings.jsonl. An EPSS/KEV status line in the other language is made again in the report language
(report_i18n.epss_status), and the whole text goes through report_i18n.localize_text (mask token, ja display words of
`needs-decision` / `needs-re-review`). Order: 5.N. Report language: `--lang`, else report_lang in WORK/run-config.json, else en (fixed text
from report_i18n.T(); en reports list no IPA by-source file). An existing output gives rc2 unless `--force`.
Stdlib only, Python 3.9+.
"""
import argparse
import collections
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from render_findings_s56 import slug, heading  # noqa: E402
import report_i18n as I  # noqa: E402
from report_i18n import T  # noqa: E402

SEVS = ("Critical", "High", "Medium", "Low")
REQUIRED = ("repo_name", "date", "author", "overall_summary", "meta_rows", "consistency_note", "unreproduced",
            "self_review", "actions", "disclaimer")
TOC = I.toc("ja")  # kept for callers; use report_i18n.toc(lang)
STD_DECISION = T("asm.std_decision", "ja")


def source_files(lang):
    """[(slug, display name in section 11, type)] of the by-source files a report in lang lists."""
    return [(s, I.source_short(t, lang), t) for t, s, _ in I.sources(lang)]


def load_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(s) for s in (l.strip() for l in f) if s]


def categories(path=None, lang="ja"):
    """[(number, display name)] of the categories in principles.md (display in lang)."""
    return [(i, n) for i, n, _ in I.categories(lang, path)]


def ids(ns, lang="ja"):
    return T("list_sep", lang).join("5.%d" % n for n in ns) if ns else T("dash", lang)


def link(r):
    return "[5.%d](#%s)" % (r["n"], slug(heading(r)))


def compat_class(r):
    c = r["compat"]["classes"]
    return "③" if "③" in c else "②" if "②" in c else "①"


def short_reason(x):
    return str(x or "").split(" (")[0]


def epss_rows(ek, lang="ja"):
    rows = []
    for e in ek.get("entries", []):
        adv = "https://github.com/advisories/%s" % e["id"] if e["id"].startswith("GHSA-") else "https://osv.dev/vulnerability/%s" % e["id"]
        if e.get("status") in ("no_cve", "error"):
            why = short_reason(e.get("error")).replace("|", "\\|")
            cve = T("ek.no_cve", lang) if e["status"] == "no_cve" else T("ek.unknown", lang, v=why)
            dash = T("dash", lang) if e["status"] == "no_cve" else T("ek.same", lang)
            rows.append("| %s | %s | %s | %s | %s | [%s](%s) |" % (e["id"], cve, dash, dash, dash, T("ek.advisory", lang), adv))
            continue
        for it in e.get("items", []):
            u = it.get("urls") or {}
            urls = " ".join("[%s](%s)" % (T("ek.advisory", lang) if k == "advisory" else k.upper(), v) for k, v in u.items() if v)
            st = it.get("epss_status")
            if st == "ok":
                ep, pc = it["epss"], it["percentile"]
            elif st == "not_found":
                ep = pc = T("ek.na", lang)
            else:
                ep = pc = T("ek.err", lang, v=short_reason(it.get("epss_error")).replace("|", "\\|"))
            if it.get("kev") is True:
                kev = T("ek.kev_yes", lang, d=it["kev_date_added"]) if it.get("kev_date_added") else T("ek.kev_yes_nodate", lang)
            elif it.get("kev") is False:
                kev = T("ek.kev_no", lang)
            else:
                kev = T("ek.err", lang, v=short_reason((ek.get("sources") or {}).get("kev", {}).get("error")
                                                       or T("ek.unknown_word", lang)))
            rows.append("| %s | %s | %s | %s | %s | %s |" % (e["id"], it["cve"], ep, pc, kev, urls))
    return rows


def null_cell(ek, key, lang="ja"):
    """Cell for a null catalog_version (key="kev") or score_date ("epss"): "not retrieved (reason)" when retrieval
    failed, "none (reason)" when there is nothing to look up (report_template_appendix.md section 8; same rule as
    fetch_epss_kev.py --check-report)"""
    ents = ek.get("entries") or []
    items = [i for e in ents for i in e.get("items") or []]
    osv = [e.get("error") or "OSV" for e in ents if e.get("status") == "error"] if not items else []
    if key == "kev":
        kerr = ((ek.get("sources") or {}).get("kev") or {}).get("error")
        err = [kerr] if kerr else osv
    else:
        err = [i.get("epss_error") or "EPSS" for i in items if i.get("epss_status") == "error"] or osv
    if err:
        return T("ek.err", lang, v=short_reason(err[0]))
    if not ents:
        return T("ek.none", lang, v=T("ek.none_ids", lang))
    if not items:
        return T("ek.none", lang, v=T("ek.none_cve", lang))
    return T("ek.none", lang, v=T("ek.none_kev", lang) if key == "kev" else T("ek.none_epss", lang))


def assemble(work, prose, by_source_dir=None, sca_raw=None, lang="ja"):
    miss = [k for k in REQUIRED if not prose.get(k)]
    if miss:
        return None, ["--prose lacks " + ", ".join(miss)]
    J = lambda n: os.path.join(work, n)  # noqa: E731
    recs = sorted(load_jsonl(J("findings.jsonl")), key=lambda r: r["n"])
    with open(J("s56.md"), encoding="utf-8") as f:
        s56 = f.read()
    i6 = s56.find("\n### 6.")
    if i6 < 0:
        return None, ["s56.md has no ### 6.N section"]
    s5, s6 = s56[:i6].strip("\n"), s56[i6:].strip("\n")
    ek = None
    if os.path.exists(J("epss-kev.json")):
        with open(J("epss-kev.json"), encoding="utf-8") as f:
            ek = json.load(f)
    date = prose["date"]
    sep = T("list_sep", lang)
    L = []
    A = L.append
    cnt = collections.Counter(r["severity"] for r in recs)
    npl = sum(1 for r in recs if r["verdict"] == "PLAUSIBLE")
    A(T("asm.title", lang))
    A("")
    A(T("item_head", lang))
    A("| --- | --- |")
    A(T("cover.repo", lang, v=prose["repo_name"]))
    A(T("asm.cover.id", lang, v=prose.get("report_id", T("asm.cover.id_default", lang, date=date))))
    A(T("cover.date", lang, v=date))
    A(T("asm.cover.exec", lang, v=prose.get("execution_label", T("asm.exec_label", lang))))
    A(T("cover.class", lang))
    A("")
    L += [T("asm.h.rev", lang), "", T("asm.rev_head", lang), "| --- | --- | --- | --- |",
          T("asm.rev_row", lang, date=date, author=prose["author"]), "", T("asm.h.toc", lang), ""]
    L += ["%d. [%s](#%s)" % (i, t, s) for i, (t, s) in enumerate(I.toc(lang), 1)]
    L += ["", T("asm.h.about", lang), "", prose.get("intro", T("asm.intro", lang)), "", T("asm.roles_h", lang), "",
          T("asm.roles", lang),
          "",
          T("asm.role_red", lang),
          T("asm.role_blue", lang),
          T("asm.role_arb", lang),
          "", "---", "", I.section_heading(1, lang), "", prose["overall_summary"], "", T("sev_head", lang), "| --- | --- |"]
    L += ["| %s | %d |" % (s, cnt[s]) for s in SEVS]
    A(T("asm.plausible_row", lang, n=npl))
    A("")
    nz = sum(1 for r in recs if r["cvss_v3"]["score"] == 0)  # omit the note when there are none (cvss-checks.md)
    A(T("asm.count_note", lang, n=len(recs), p=npl, zero=T("asm.count_zero", lang, n=nz) if nz else ""))
    unused = [r["n"] for r in recs if r.get("unused")]
    if unused:
        A(T("asm.unused_line", lang, n=len(unused), ids=ids(unused, lang)))
    if prose.get("unwritten"):
        A(T("asm.unwritten_line", lang, v=sep.join(prose["unwritten"])))
    L += ["", I.section_heading(2, lang), "", T("item_head", lang), "| --- | --- |"]
    L += ["| %s | %s |" % (k, v) for k, v in prose["meta_rows"]]
    A(T("asm.ref_row", lang))
    L += ["", I.section_heading(3, lang), "", T("asm.cat_head", lang), "| --- | --- | --- | --- |"]
    for i, c, names in I.categories(lang):
        rp, bp = J("out/red-%02d.jsonl" % i), J("out/blue-%02d.jsonl" % i)
        # a recorded name matches in ja or en, also in the heading form "<ja> (<en>)" (before the English edition only
        # the bare ja name matched, so findings recorded with the heading form were missing from this column)
        fin = sorted({r["n"] for r in recs if any(str(x).strip().casefold() in names or I.category_matches(x, i)
                                                  for x in r["categories"])})
        if not os.path.exists(rp):
            A(T("asm.cat_off", lang, c=c, f=ids(fin, lang) if fin else T("none", lang)))
            continue
        red = load_jsonl(rp)
        blue = load_jsonl(bp) if os.path.exists(bp) else []
        v = collections.Counter(str(b.get("verdict", "")).split()[0] if b.get("verdict") else "" for b in blue)
        A(T("asm.cat_on", lang, c=c, b=1 if os.path.exists(bp) else 0, conf=v["CONFIRMED"], red=len(red),
            pl=v["PLAUSIBLE"], ref=v["REFUTED"], f=sep.join("5.%d" % n for n in fin) or T("none", lang)))
    L += ["", T("asm.cat_note", lang),
          "", I.section_heading(4, lang), "", T("asm.sum_head", lang),
          "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in recs:
        files = ", ".join("`%s:%s`" % (f["file"], f["lines"]) if f.get("lines") else "`%s`" % f["file"] for f in r["files"])
        A("| %s | %s | %s | %s | %s | %s | %s |" % (link(r), r["severity"], r["cvss_v3"]["score"], r["cvss_v4"]["score"], files,
                                                    r["short_summary"], r["verdict"] + (T("unused_suffix", lang) if r.get("unused") else "")))
    grp = collections.defaultdict(list)
    for r in recs:
        grp[compat_class(r)].append(r["n"])
    conf = [r["n"] for r in recs if r["design"]["conflict"]]
    rev = [r["n"] for r in recs if r.get("review")]
    d = prose.get("design") or {}
    dec = d.get("decision") or []
    dec_cell = ids(dec, lang) if dec else d.get("decision_note", T("asm.std_decision", lang) if "decision" not in d else T("dash", lang))
    L += ["", T("asm.design_h", lang), "", T("asm.design_head", lang), "| --- | --- | --- |",
          T("asm.d.c1", lang, n=len(grp["①"]), ids=ids(grp["①"], lang)),
          T("asm.d.c2", lang, n=len(grp["②"]), ids=ids(grp["②"], lang)),
          T("asm.d.c3", lang, n=len(grp["③"]), ids=ids(grp["③"], lang)),
          T("asm.d.conflict", lang, n=len(conf), ids=ids(conf, lang)),
          T("asm.d.review", lang, n=len(rev), ids=ids(rev, lang)),
          T("asm.d.decision", lang, n=len(dec), ids=dec_cell)]
    for k in ("stale", "violate", "unclear"):
        L.append(T("asm.d.gap", lang, lab=T("asm.d." + k, lang), n=len(d.get(k) or []), ids=ids(d.get(k) or [], lang)))
    L += ["", T("asm.decision_para", lang), ""]
    multi = sorted({r["compat"]["classes"] for r in recs if len(r["compat"]["classes"]) > 1}, reverse=True)
    if multi:
        L += [T("asm.multi_note", lang, v=T("asm.multi_sep", lang).join(multi)), ""]
    L += [I.section_heading(5, lang), "", s5, "", I.section_heading(6, lang), "",
          T("asm.consistency", lang) + prose["consistency_note"],
          T("asm.decision_rec", lang),
          "", s6, "", I.section_heading(7, lang), ""]
    pl = [r for r in recs if r["verdict"] == "PLAUSIBLE"]
    if prose.get("plausible_intro"):
        L += [prose["plausible_intro"], ""]
    if pl:
        L += [T("asm.pl_item", lang, link=link(r), sev=r["severity"], score=r["cvss_v3"]["score"], line=r["summary_line"]) for r in pl]
    else:
        L.append(T("asm.pl_none", lang))
    L += ["", T("asm.unrepro_h", lang), "", prose["unreproduced"], "", T("asm.unused_h", lang), ""]
    L += ([T("asm.unused_item", lang, link=link(r), t=r["short_summary"]) for r in recs if r.get("unused")]
          or [T("asm.unused_none", lang)])
    if prose.get("s7_extra"):
        L += ["", prose["s7_extra"]]
    L += ["", I.section_heading(8, lang), ""]
    if prose.get("sca_text"):
        L += [prose["sca_text"], ""]
    status = prose.get("epss_status")
    if not status and sca_raw and os.path.exists(sca_raw):
        with open(sca_raw, encoding="utf-8") as f:
            m = re.search(r"^EPSS/KEV: (.*)$", f.read(), re.M)
        status = m.group(1).strip() if m else None
    status = I.epss_status(status, ek, lang)  # a status line in the other language is made again in lang
    if status:
        L += [T("asm.epss_status", lang) + status, ""]
    if ek:
        rows = epss_rows(ek, lang)
        if rows:
            L += [T("asm.epss_head", lang), "| --- | --- | --- | --- | --- | --- |"] + rows + [""]
        src = ek.get("sources") or {}
        kv, sd = (src.get("kev") or {}).get("catalog_version"), (src.get("epss") or {}).get("score_date")
        L += [T("asm.epss_retrieved", lang, t=ek.get("retrieved_at"), k=kv or null_cell(ek, "kev", lang),
                e=sd or null_cell(ek, "epss", lang)), ""]
        notes = []
        lim = src.get("id_limit") or {}
        if lim.get("excluded"):
            notes.append(T("asm.note_excluded", lang, n=lim["excluded"], ids=sep.join(lim.get("excluded_ids") or [])))
        if (src.get("kev") or {}).get("error"):
            notes.append(T("asm.note_kev", lang, v=src["kev"]["error"]))
        if src.get("tls_ca"):
            notes.append(T("asm.note_tls", lang, v=src["tls_ca"]))
        if notes:
            L += notes + [""]
    L += [I.section_heading(9, lang), "", prose["self_review"], "", I.section_heading(10, lang), "",
          prose["actions"], "", I.section_heading(11, lang), ""]
    if by_source_dir:
        files = source_files(lang)
        made = [(disp, "security-audit-report-%s.md" % s) for s, disp, _ in files
                if os.path.exists(os.path.join(by_source_dir, "security-audit-report-%s.md" % s))]
        num = re.compile(r"^\| %s \| 5\.(\d+)" % re.escape(T("bs.f.num_label", lang)), re.M)
        for disp, name in made:
            with open(os.path.join(by_source_dir, name), encoding="utf-8") as f:
                t = f.read()
            heads = len(re.findall(r"^#### ", t, re.M))
            uniq = len(set(num.findall(t)))
            L.append(T("asm.by_source_item", lang, d=disp, f=name, h=heads, u=uniq))
        none = [disp for s, disp, _ in files if (disp, "security-audit-report-%s.md" % s) not in made]
        if none:
            L.append(T("asm.by_source_none", lang) + sep.join(none))
    else:
        L.append(prose.get("by_source") or T("asm.by_source_default", lang))
    L += ["", I.section_heading(12, lang), "", prose["disclaimer"], ""]
    ops = prose.get("ops_requests") or []
    if ops:
        if any(not isinstance(r, list) or len(r) != 3 or not all(str(x).strip() for x in r) for r in ops):
            return "", ["ops_requests: each row must be [ID, request, reason] with non-empty strings"]
        L += [T("asm.ops_h", lang), "", T("asm.ops_intro", lang), "", T("asm.ops_head", lang), "| --- | --- | --- |"]
        L += ["| %s | %s | %s |" % tuple(str(x).replace("|", "\\|").replace("\n", " ") for x in r) for r in ops]
        L.append("")
    return I.localize_text("\n".join(L), lang), []


def run(work, prose_path, out, by_source_dir=None, sca_raw=None, force=False, lang=None):
    lang = I.report_lang(work, lang)
    if os.path.exists(out) and not force:
        print("error: %s already exists (use --force)" % out)
        return 2
    with open(prose_path, encoding="utf-8") as f:
        prose = json.load(f)
    text, ng = assemble(work, prose, by_source_dir, sca_raw, lang)
    for x in ng:
        print("NG: " + x)
    if ng:
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("written %s (%d lines)" % (out, text.count("\n") + 1))
    return 0


def _fixture(d, rec, rec2):
    J = lambda n: os.path.join(d, n)  # noqa: E731
    os.makedirs(J("out"))
    with open(J("findings.jsonl"), "w", encoding="utf-8") as f:
        f.write(json.dumps(rec2, ensure_ascii=False) + "\n" + json.dumps(rec, ensure_ascii=False) + "\n")
    with open(J("s56.md"), "w", encoding="utf-8") as f:
        f.write("### 5.1 [High] SQLi\n\nbody\n\n### 6.1 [High] SQLi\n\nrisk\n")
    with open(J("out/red-01.jsonl"), "w", encoding="utf-8") as f:
        f.write('{"id":"R0101"}\n{"id":"R0102"}\n')
    with open(J("out/blue-01.jsonl"), "w", encoding="utf-8") as f:
        f.write('{"n":"R0101","verdict":"PLAUSIBLE 根拠"}\n{"n":"R0102","verdict":"REFUTED"}\n')
    with open(J("epss-kev.json"), "w", encoding="utf-8") as f:
        json.dump({"retrieved_at": "T", "sources": {"kev": {"catalog_version": "K"}, "epss": {"score_date": "E"}},
                   "entries": [{"id": "GHSA-a", "status": "ok", "items": [{"cve": "CVE-1", "epss": 0.1, "percentile": 0.2,
                                                                           "epss_status": "ok", "kev": True, "kev_date_added": None,
                                                                           "urls": {"epss": "u1", "advisory": "u2"}}]},
                               {"id": "PYSEC-1", "status": "no_cve"}]}, f)


def self_test():
    rec = {"n": 1, "severity": "High", "short_summary": "SQLi", "summary_line": "s", "verdict": "PLAUSIBLE", "unused": False,
           "files": [{"file": "a.js", "lines": "1-2"}], "categories": ["入力値検証"],
           "cvss_v3": {"score": 7.5}, "cvss_v4": {"score": 8.7}, "compat": {"classes": "②③"}, "design": {"conflict": True},
           "review": "x"}
    rec2 = dict(rec, n=2, severity="Low", short_summary="dep", verdict="CONFIRMED", unused=True, categories=["依存関係管理"],
                cvss_v3={"score": 0.0}, compat={"classes": "①"}, design={"conflict": False}, review="")
    prose = {k: "P-" + k for k in REQUIRED}
    prose["meta_rows"] = [["解析開始日時", "t0"]]
    with tempfile.TemporaryDirectory() as d:
        J = lambda n: os.path.join(d, n)  # noqa: E731
        _fixture(d, rec, rec2)
        bs = J("bs")
        os.makedirs(bs)
        open(os.path.join(bs, "security-audit-report-ipa.md"), "w").close()
        text, ng = assemble(d, prose, bs)
        assert not ng, ng
        assert "| Low | 1 |" in text and "| 要確認 (Plausible / Blue Teamで確証に至らず) | 1 |" in text
        assert "CVSS v3.1のスコアが0.0（None）の1件はLowに数えている。" in text and "実質問題なし: 1件（5.2）" in text
        assert "| 入力値検証 | Red 1 / Blue 1 | 0 | Red指摘2件（Blue判定: CONFIRMED 0・PLAUSIBLE 1・REFUTED 1）。統合後の最終指摘: 5.1 |" in text
        assert "| 認証 | 未起動 | 0 | 統合後の最終指摘: なし |" in text
        assert "| [5.1](#51-high-sqli) | High | 7.5 | 8.7 | `a.js:1-2` | SQLi | PLAUSIBLE |" in text
        assert "| dep | CONFIRMED（未使用・実質問題なし） |" in text
        assert "| 互換性の区分③（運用の変更が要る） | 1 | 5.1 |" in text and "| 互換性の区分①（正常な利用での挙動は変えない） | 1 | 5.2 |" in text
        assert "| 修正案が「要検討」の指摘（コードだけでは直せず設計判断が要る。`fix_suggestion`） | 1 | 5.1 |" in text
        assert "| 利用者判断事項 | 0 | " + STD_DECISION + " |" in text and "区分の併記（②③）" in text
        assert "- [5.1](#51-high-sqli)（High、CVSS v3.1 7.5）: s" in text and "- [5.2](#52-low-dep)（dep）: 現状は未使用" in text
        assert "| GHSA-a | CVE-1 | 0.1 | 0.2 | 掲載（登録日不明） | [EPSS](u1) [勧告](u2) |" in text
        assert "| PYSEC-1 | CVEなし（対象外） | ― | ― | ― | [勧告](https://osv.dev/vulnerability/PYSEC-1) |" in text
        assert "取得日時: T、KEVカタログ版: K、EPSSの基準日: E。" in text
        assert "- [IPA「安全なウェブサイトの作り方」](security-audit-report-ipa.md)（指摘見出し 0件、統合レポート上の指摘 0件）" in text
        assert "作成しなかった出典: OWASP Top 10:2025、OWASP API Security Top 10:2023、OWASP ASVS、" in text
        assert "NIST SP 800-63B-4、CWE" in text and "OWASP API Security Top 10:2023, OWASP ASVS, OWASP Cheat Sheet Series, NIST SP 800-63B-4" in text
        assert text.index("### 5.1") < text.index("## 6.") < text.index("### 6.1") < text.index("## 7.")
        _, ng = assemble(d, dict(prose, actions=""))
        assert ng and "actions" in ng[0]
        text, _ = assemble(d, dict(prose, design={"decision": [1], "stale": [2]}))
        assert "| 利用者判断事項 | 1 | 5.1 |" in text and "| 食い違い: 設計書が古い | 1 | 5.2 |" in text
        with open(J("findings.jsonl"), "w", encoding="utf-8") as f:  # ①③ of 5b supplement 3 is counted as ③
            f.write(json.dumps(dict(rec2, compat={"classes": "①③"}), ensure_ascii=False) + "\n" + json.dumps(rec, ensure_ascii=False) + "\n")
        text, _ = assemble(d, prose)
        assert "| 互換性の区分③（運用の変更が要る） | 2 | 5.1、5.2 |" in text
        assert "区分の併記（②③・①③）" in text
        with open(J("findings.jsonl"), "w", encoding="utf-8") as f:  # no 0.0 finding: the count note is left out
            f.write(json.dumps(dict(rec2, cvss_v3={"score": 3.1}), ensure_ascii=False) + "\n" + json.dumps(rec, ensure_ascii=False) + "\n")
        text, _ = assemble(d, prose)
        assert "含む）である。\n" in text and "0.0（None）" not in text
        text, ng = assemble(d, dict(prose, ops_requests=[["DB-OPS-03", "待受と規則の確認", "composeで5432を公開"]]))
        assert not ng and "### 運用の確認依頼（データベース）" in text
        assert "| DB-OPS-03 | 待受と規則の確認 | composeで5432を公開 |" in text
        assert text.index("## 12.") < text.index("### 運用の確認依頼")
        _, ng = assemble(d, dict(prose, ops_requests=[["DB-OPS-03", "", "x"]]))
        assert ng and "ops_requests" in ng[0]
        text, _ = assemble(d, prose)
        assert "運用の確認依頼" not in text
        # null KEV catalog version / EPSS score date carry a reason; matched against fetch_epss_kev.py --check-report
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import fetch_epss_kev as fek
        src = {"epss": {"api": "a", "score_date": None, "attribution": "x"},
               "kev": {"url": "k", "catalog_version": None, "date_released": None, "sha256": None, "error": None},
               "osv": {"api": "o"}, "tls_ca": None, "id_limit": {"max_ids": 200, "excluded": 0, "excluded_ids": [], "note": None}}
        cases = ((([], "KEVカタログ版: なし（脆弱性IDなし）、EPSSの基準日: なし（脆弱性IDなし）。",
                   "KEV catalog version: none (no vulnerability IDs), EPSS score date: none (no vulnerability IDs).")),
                 ([{"id": "GHSA-2222-3333-4444", "status": "error", "error": "OSV: タイムアウト (x)", "cves": [], "items": []}],
                  "KEVカタログ版: 未取得（OSV: タイムアウト）、EPSSの基準日: 未取得（OSV: タイムアウト）。",
                  "KEV catalog version: not retrieved (OSV: タイムアウト), EPSS score date: not retrieved (OSV: タイムアウト)."),
                 ([{"id": "PYSEC-2024-1", "status": "no_cve", "error": None, "cves": [], "items": []}],
                  "KEVカタログ版: なし（対象のCVEなし）、EPSSの基準日: なし（対象のCVEなし）。",
                  "KEV catalog version: none (no applicable CVEs), EPSS score date: none (no applicable CVEs)."))
        for ents, want, want_en in cases:
            doc = {"schema": 1, "retrieved_at": "2026-11-22T00:00:00Z", "sources": src, "entries": ents}
            with open(J("epss-kev.json"), "w", encoding="utf-8") as f:
                json.dump(doc, f)
            text, _ = assemble(d, dict(prose, epss_status=fek.status_line(doc)[len("EPSS/KEV: "):]))
            assert want in text, want
            ng, _ = fek.check_report_text(text, doc)
            assert not ng, ng
            text, _ = assemble(d, dict(prose, epss_status="s"), lang="en")
            assert want_en in text, (want_en, text[text.index("## 8."):][:600])
            # an en status line (run_sca_scan.sh run without SCA_REPORT_LANG) in a ja report is made again in ja
            st_en, st_ja = (fek.status_line(doc, x)[len("EPSS/KEV: "):] for x in ("en", "ja"))
            if not I.JP_CHARS.search(st_en):  # (the OSV case quotes a Japanese error text)
                text, _ = assemble(d, dict(prose, epss_status=st_en))
                assert T("asm.epss_status", "ja") + st_ja in text and st_en not in text, st_ja
        assert [c for _, c in categories()][:2] == ["入力値検証", "認証"] and len(categories()) == 11
        assert [c for _, c in categories(lang="en")][:2] == ["Input Validation", "Authentication"]
    # en: same data, English fixed text; agent prose and Japanese data are the only Japanese left
    with tempfile.TemporaryDirectory() as d:
        J = lambda n: os.path.join(d, n)  # noqa: E731
        _fixture(d, dict(rec, categories=["Input Validation"]), rec2)
        bs = J("bs")
        os.makedirs(bs)
        for s in ("ipa", "owasp-top10"):
            with open(os.path.join(bs, "security-audit-report-%s.md" % s), "w", encoding="utf-8") as f:
                f.write("#### 2.1.1 [High] SQLi\n\n| Number in the integrated report | 5.1 (x) |\n")
        prose_en = {k: "P-" + k for k in REQUIRED}
        prose_en["meta_rows"] = [["Analysis start", "t0"]]
        with open(J("run-config.json"), "w", encoding="utf-8") as f:
            json.dump({"report_lang": "en"}, f)
        with open(J("prose.json"), "w", encoding="utf-8") as f:
            json.dump(prose_en, f)
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            assert run(d, J("prose.json"), J("r.md"), bs) == 0
        with open(J("r.md"), encoding="utf-8") as f:
            text = f.read()
        assert text.startswith("# Web Application Security Audit Report\n") and "| Classification | Confidential |" in text
        assert "1. [Executive Summary](#1-executive-summary)" in text and "## 5. Finding Details (by Severity)" in text
        assert "| Input Validation | Red 1 / Blue 1 | 0 | 2 Red finding(s) (Blue verdicts: CONFIRMED 0, PLAUSIBLE 1, REFUTED 1). Final findings after merging: 5.1 |" in text
        assert "| Dependency / SCA | Not launched | 0 | Final findings after merging: 5.2 |" in text
        assert "| dep | CONFIRMED (unused; no practical impact) |" in text and "Combined classes (②③)" in text
        assert "| Items for the client's decision | 0 | " + T("asm.std_decision", "en") + " |" in text
        assert "| GHSA-a | CVE-1 | 0.1 | 0.2 | listed (date added unknown) | [EPSS](u1) [Advisory](u2) |" in text
        assert "| PYSEC-1 | No CVE (out of scope) | — | — | — | [Advisory](https://osv.dev/vulnerability/PYSEC-1) |" in text
        assert "- [OWASP Top 10:2025](security-audit-report-owasp-top10.md) (1 finding heading(s), 1 finding(s) in the integrated report)" in text
        assert "IPA" not in text.split("## 11.")[1] and "security-audit-report-ipa.md" not in text
        assert "The counts by severity above cover all 2 findings in section 5 (including 1 PLAUSIBLE). The 1 finding(s)" in text
        bad = [l for _, l in I.japanese_lines(text) if "根拠" not in l]
        assert not bad, bad[:5]
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ("--work", "--prose", "--out", "--by-source-dir", "--sca-raw"):
        ap.add_argument(k)
    I.add_lang_arg(ap)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.work and a.prose and a.out):
        ap.error("--work, --prose and --out are required")
    return run(a.work, a.prose, a.out, a.by_source_dir, a.sca_raw, a.force, a.lang)


if __name__ == "__main__":
    sys.exit(main())
