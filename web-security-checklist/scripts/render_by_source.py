#!/usr/bin/env python3
"""By-source reports (mode 3 step 7; assets/templates/<lang>/report_template_by_source.md) from findings.jsonl and sources.json.

Usage:
  python3 render_by_source.py --work WORK --target TARGET --mask-file FILE --out-dir REPORTS
      --repo-name NAME --date YYYY-MM-DD [--unified security-audit-report.md] [--sca-raw sca-scan.txt]
      [--lang ja|en] [--owasp-top10 TABLE.md] [--owasp-api TABLE.md] [--nist-800-63b TABLE.md] [--force]
  python3 render_by_source.py --self-test

Input: `WORK/findings.jsonl` and `WORK/sources.json` (output of `build_findings.py`), and `WORK/epss-kev.json`
if present. `--sca-raw` is the saved output of `run_sca_scan.sh` (the part before `== EPSS/KEV ==` becomes the raw
output of 3.2, the `EPSS/KEV:` line the EPSS/KEV summary). NG when findings have SCA tags and it is not given.
Finding details are built from the same parts as 5.N of `render_findings_s56.py`; only the table takes the
by-source form (number in the integrated report, basis in this source). Grouping follows each source's rule
(IPA: the 11 vulnerability names of chapter 1 in order plus chapter 2; OWASP Top 10: A01-A10 of 2025; ASVS:
chapter number; Cheat Sheet: sheet name in order of first appearance; CWE: number order, with "(outside the
Top 25; supplementary)" for CWEs of the supplementary table). Within each group, 5.N order. Unused findings get
"(unused; no practical impact)" after the verdict.
OWASP_TOP10 tags are assigned here from each finding's CWEs with references/sources/owasp-top10-2025.md
(`--owasp-top10` to use another table); findings whose CWEs map to no category are listed at the end of the
Top 10 report. OWASP_API tags (OWASP API Security Top 10:2023, references/sources/owasp-api-top10-2023.md; groups
API1-API10) are assigned the same way, but only when the target exposes an HTTP API, which is taken to be the case
when at least one finding is in the Business Logic & API category (report_i18n.api_exposed). NIST_800_63B tags (NIST
SP 800-63B-4, references/sources/nist-sp800-63b-4.md; groups by section) go to findings of the Authentication and
Session Management categories whose CWEs are in that table. Both reports list the unmapped findings (NIST: of those
two categories) at the end of section 2. Report language: `--lang`, else report_lang in WORK/run-config.json, else
en. en reports leave out IPA (no IPA file); ja reports include IPA and the script-assigned sources.
No file is made for a source with no findings. Output: `<out-dir>/security-audit-report-<slug>.md`, and on
stdout the lines to paste into the "By-source reports" section at the end of the integrated report (files
made, sources not made). Secret values are masked as in `render_findings_s56.py`. Existing output gives rc2
unless `--force`. No judgment. Stdlib only, Python 3.9+.
"""
import argparse
import collections
import contextlib
import io
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import render_findings_s56 as R  # noqa: E402
import report_i18n as I  # noqa: E402
from report_i18n import T  # noqa: E402

SEVS = ("Critical", "High", "Medium", "Low")
# the 11 vulnerability names of chapter 1 of references/sources/ipa-secure-website.md (template wording) and
# the words that match a citation
IPA_GROUPS = (("SQLインジェクション", "SQLインジェクション"), ("OSコマンドインジェクション", "OSコマンド"),
              ("パス名パラメータ未検証", "パス名パラメータ"), ("セッション管理不備", "セッション管理"),
              ("クロスサイトスクリプティング", "クロスサイト・?スクリプティング"), ("CSRF", "CSRF|リクエスト・?フォージェリ"),
              ("HTTPヘッダインジェクション", "HTTPヘッダ"), ("メールヘッダインジェクション", "メールヘッダ"),
              ("クリックジャッキング", "クリックジャッキング"), ("バッファオーバーフロー", "バッファ"),
              ("アクセス制御や認可制御の不備", "アクセス制御|認可制御"))
IPA_CH2 = "2章 ウェブサイトの安全性向上のための取り組み"
ASVS_NAMES = {1: "Encoding and Sanitization", 2: "Validation and Business Logic", 3: "Web Frontend Security",
              4: "API and Web Service", 5: "File Handling", 6: "Authentication", 7: "Session Management",
              8: "Authorization", 9: "Self-contained Tokens", 10: "OAuth and OIDC", 11: "Cryptography",
              12: "Secure Communication", 13: "Configuration", 14: "Data Protection",
              15: "Secure Coding and Architecture", 16: "Security Logging and Error Handling", 17: "WebRTC"}


def aux_cwes(path=None):
    path = path or os.path.join(HERE, "..", "references", "sources", "cwe-top25.md")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"^## (?:補助|Supplementary)", text, re.M)
    return {int(x.group(1)) for x in re.finditer(r"^\| CWE-(\d+) \|", text[m.start():], re.M)} if m else set()


def ipa_group(citation):
    """Group of an IPA citation. Chapter 2 is cited as "2章 ...", "§2 ..." or "Chapter 2 ..."; chapter-1 citations
    are matched by the Japanese vulnerability name (kept in parentheses in the English ipa-secure-website.md)."""
    if re.match(r"(?:2章|§\s*2\b|Chapter\s+2\b)", citation, re.I):
        return IPA_CH2
    for name, pat in IPA_GROUPS:
        if re.search(pat, citation):
            return name
    return None


def groups(t, recs, srcs, aux, lang="ja", top10=(), api=(), nist=()):
    """[(group_name, [(rec, citation_text)])]; group order follows each source's rule."""
    tagged = [(r, s) for r in recs for s in srcs["5.%d" % r["n"]] if s["type"] == t]
    g, warn = collections.OrderedDict(), []
    if t == "IPA":
        order = [n for n, _ in IPA_GROUPS] + [IPA_CH2]
        tmp = collections.defaultdict(list)
        for r, s in tagged:
            name = ipa_group(s["citation"])
            if name is None:
                warn.append("5.%d: IPA citation %r matches no chapter-1 name; grouped by itself" % (r["n"], s["citation"]))
                name = s["citation"]
                order.append(name)
            tmp[name].append((r, s["citation"] + T("bs.ipa_suffix", lang)))
        for name in order:
            if tmp.get(name):
                g[name] = tmp[name]
    elif t in ("OWASP_TOP10", "OWASP_API", "NIST_800_63B"):
        order = [{"OWASP_TOP10": I.top10_citation, "OWASP_API": I.api_citation, "NIST_800_63B": I.nist_citation}[t](row)
                 for row in {"OWASP_TOP10": top10, "OWASP_API": api, "NIST_800_63B": nist}[t]]
        tmp = collections.defaultdict(list)
        for r, s in tagged:
            if s["citation"] not in order:
                order.append(s["citation"])
            tmp[s["citation"]].append((r, s["citation"]))
        for name in order:
            if tmp.get(name):
                g[name] = tmp[name]
    elif t == "OWASP_ASVS":
        tmp = collections.defaultdict(list)
        for r, s in tagged:
            m = re.search(r"V(\d+)", s["citation"])
            if not m:
                warn.append("5.%d: ASVS citation %r has no chapter" % (r["n"], s["citation"]))
                continue
            tmp[int(m.group(1))].append((r, s["citation"]))
        for ch in sorted(tmp):
            g["V%d: %s" % (ch, ASVS_NAMES.get(ch, ""))] = tmp[ch]
    elif t == "OWASP_CheatSheet":
        for r, s in tagged:
            g.setdefault('"%s"' % s["citation"], []).append((r, 'OWASP Cheat Sheet "%s"' % s["citation"]))
    elif t == "ISM":
        tmp = collections.defaultdict(list)
        for r, s in tagged:
            m = re.match(r"ISM-(\d{4})$", s["citation"].strip())
            if not m:
                warn.append("5.%d: ISM citation %r is not ISM-NNNN" % (r["n"], s["citation"]))
                continue
            tmp[int(m.group(1))].append((r, s["citation"].strip()))
        for c in sorted(tmp):
            g["ISM-%04d" % c] = tmp[c]
    elif t == "CWE":
        tmp = collections.defaultdict(list)
        for r, s in tagged:
            tmp[int(s["citation"].split("-")[1])].append((r, s["citation"]))
        for c in sorted(tmp):
            g["CWE-%d%s" % (c, T("bs.cwe_aux", lang) if c in aux else "")] = tmp[c]
    return [(k, sorted(v, key=lambda x: x[0]["n"])) for k, v in g.items()], warn


def finding_block(r, num, citation, by_n, target, lang="ja"):
    lines = R.render_s5(r, by_n, target, lang)
    body = lines[lines.index(T("s5.summary", lang)):]
    meta = dict(R.meta_rows(r, lang))
    verdict = r["verdict"] + (T("unused_suffix", lang) if r.get("unused") else "")
    c3, c4 = r["cvss_v3"], r["cvss_v4"]
    out = ["#### %s [%s] %s" % (num, r["severity"], r["short_summary"]), "", T("item_head", lang), "| --- | --- |",
           T("bs.f.file", lang, v=meta[T("meta.file", lang)]), T("bs.f.verdict", lang, v=verdict),
           T("bs.f.cvss", lang, k="CVSS v3.1", s=c3["score"], sev=c3["severity"], vec=c3["vector"]),
           T("bs.f.cvss", lang, k="CVSS v4.0", s=c4["score"], sev=c4["severity"], vec=c4["vector"]),
           T("bs.f.num", lang, n=r["n"]),
           T("bs.f.cit", lang, v=citation), T("bs.f.compat", lang, v=meta[T("meta.compat", lang)]),
           T("bs.f.design", lang, v=meta[T("meta.design", lang)])]
    if r.get("exploit_status"):
        out.append(T("bs.f.exploit", lang, v=r["exploit_status"]))
    return out + [""] + body


def sca_parts(sca_raw, ek, lang="ja"):
    with open(sca_raw, encoding="utf-8") as f:
        text = f.read()
    i = text.find("== EPSS/KEV ==")
    raw = (text[:i] if i >= 0 else text).rstrip()
    m = re.search(r"^EPSS/KEV: (.*)$", text, re.M)
    summary = None
    if m:
        st = I.epss_status(m.group(1).strip(), ek, lang)  # a status line in the other language is made again in lang
        parts = [T("bs.sca_summary", lang, v=st.rstrip("。").rstrip("."))]
        if ek:
            src = ek.get("sources") or {}
            parts.append(T("bs.sca_dates", lang, t=ek.get("retrieved_at"), k=(src.get("kev") or {}).get("catalog_version"),
                           e=(src.get("epss") or {}).get("score_date")))
        parts.append(T("bs.sca_see", lang))
        if ek and (ek.get("sources") or {}).get("epss", {}).get("attribution"):
            parts.append(ek["sources"]["epss"]["attribution"])
        summary = ("" if lang == "ja" else " ").join(parts)
    return raw, summary


def unmapped_lines(recs, srcs, lang, t="OWASP_TOP10"):
    """Lines listing the findings without a t tag (end of section 2 of the OWASP Top 10 / OWASP API report; for
    NIST_800_63B only the findings of the Authentication and Session Management categories)."""
    miss = [r for r in recs if not any(s["type"] == t for s in srcs["5.%d" % r["n"]])
            and (t != "NIST_800_63B" or I.nist_applies(r))]
    if not miss:
        return []
    sfx = "" if t == "OWASP_TOP10" else "." + t
    out = [T("bs.unmapped_h" + sfx, lang), "", T("bs.unmapped_intro" + sfx, lang), ""]
    out += [T("bs.unmapped_item", lang, n=r["n"], sev=r["severity"], t=r["short_summary"],
              c=", ".join(r.get("cwe") or []) or T("bs.unmapped_nocwe", lang)) for r in miss]
    return out + [""]


def render(recs, srcs, target, repo, date, unified, sca_raw=None, ek=None, aux=None, lang="ja", top10=None,
           api=None, nist=None):
    aux = aux_cwes() if aux is None else aux
    top10 = I.load_top10() if top10 is None else top10
    api = I.load_api() if api is None else api
    nist = I.load_nist() if nist is None else nist
    by_n = {r["n"]: r for r in recs}
    made, skipped, warn, ng = [], [], [], []
    for r in recs:
        warn += R.as_lists(r.get("body", {}), "5.%s" % r.get("n"))
    missing = ["5.%d" % r["n"] for r in recs if "5.%d" % r["n"] not in srcs]
    if missing:
        return [], [], [], ["sources.json lacks " + ", ".join(missing)]
    if not top10:
        warn.append("OWASP Top 10 table not found or empty (references/sources/owasp-top10-2025.md); no OWASP_TOP10 tags")
    srcs = R.with_derived(recs, srcs, top10, api, nist)
    present = {t for t, *_ in I.SOURCES if any(s["type"] == t for v in srcs.values() for s in v)}
    if "SCA" in present and not sca_raw:
        return [], [], [], ["SCA tags exist but --sca-raw was not given"]
    texts = {}
    for t, slug_, disp in I.sources(lang):
        gh = T("bs.g." + t, lang) if t != "SCA" else None
        if t not in present:
            skipped.append(disp)
            continue
        L = [T("bs.title", lang, d=disp), "", T("item_head", lang), "| --- | --- |",
             T("cover.repo", lang, v=repo), T("bs.position", lang, u=unified, d=disp),
             T("cover.date", lang, v=date), T("cover.class", lang), "",
             T("bs.intro", lang, u=unified, d=disp), "", T("asm.h.toc", lang), "", T("bs.toc1", lang)]
        h2 = T("bs.h2_text", lang, g=gh) if gh else None
        if gh:
            L += ["2. [%s](#%s)" % (h2, R.slug("2. " + h2)), T("bs.toc3", lang)]
        else:
            L += [T("bs.toc3_only", lang)]
        L += ["", "---", ""]
        body, count = [], []
        if gh:
            gs, w = groups(t, recs, srcs, aux, lang, top10, api, nist)
            warn += w
            body += ["## 2. " + h2, ""]
            for gi, (gname, items) in enumerate(gs, 1):
                body += ["### 2.%d %s" % (gi, gname), ""]
                for ii, (r, cit) in enumerate(items, 1):
                    body += finding_block(r, "2.%d.%d" % (gi, ii), cit, by_n, target, lang)
                    count.append(r)
            if t in ("OWASP_TOP10", "OWASP_API", "NIST_800_63B"):
                body += unmapped_lines(recs, srcs, lang, t)
            body += [T("bs.h3", lang), "", T("bs.sca_ref_with", lang) if "SCA" in present else T("bs.sca_ref", lang), ""]
        else:
            raw, summary = sca_parts(sca_raw, ek, lang)
            body += [T("bs.h3", lang), "", T("bs.sca_items", lang), ""]
            items = [(r, s["citation"]) for r in recs for s in srcs["5.%d" % r["n"]] if s["type"] == "SCA"]
            for ii, (r, cit) in enumerate(items, 1):
                body += finding_block(r, "3.1.%d" % ii, "SCA: " + cit, by_n, target, lang)
                count.append(r)
            body += [T("bs.sca_raw", lang), "", "```text", raw, "```", ""]
            if summary:
                body += [summary, ""]
        c = collections.Counter(r["severity"] for r in count)
        L += [T("bs.h1", lang), "", T("sev_head", lang), "| --- | --- |"]
        L += ["| %s | %d |" % (s, c[s]) for s in SEVS]
        L += [T("bs.plausible_row", lang, n=sum(1 for r in count if r["verdict"] == "PLAUSIBLE")), "",
              T("bs.count_note", lang) + (T("bs.count_multi", lang) if gh else ""), ""]
        texts[slug_] = (L + body, t, disp)
        made.append((disp, "security-audit-report-%s.md" % slug_, len(count), len({r["n"] for r in count})))
    out = {}
    for slug_, (L, t, disp) in texts.items():
        others = ", ".join("[%s](security-audit-report-%s.md)" % (d, s) for tt, s, d in I.sources(lang) if tt != t and s in texts)
        L = L + ["---", "", T("bs.links", lang, u=unified, o=", " + others if others else ""), ""]
        out["security-audit-report-%s.md" % slug_] = "\n".join(L)
    return out, made, skipped, warn + ng


def run(work, target, mask_file, out_dir, repo, date, unified, sca_raw=None, force=False, lang=None, top10_path=None,
        api_path=None, nist_path=None):
    lang = I.report_lang(work, lang)
    with open(os.path.join(work, "findings.jsonl"), encoding="utf-8") as f:
        recs = sorted((json.loads(l) for l in f if l.strip()), key=lambda r: r["n"])
    srcs = R.load_sources(os.path.join(work, "sources.json"))
    ekp = os.path.join(work, "epss-kev.json")
    ek = None
    if os.path.exists(ekp):
        with open(ekp, encoding="utf-8") as f:
            ek = json.load(f)
    try:
        out, made, skipped, msgs = render(recs, srcs, target, repo, date, unified, sca_raw, ek, lang=lang,
                                          top10=I.load_top10(top10_path), api=I.load_api(api_path),
                                          nist=I.load_nist(nist_path))
    except R.RecordError as e:
        print("error: %s" % e)
        return 1
    if not out and msgs:
        for m in msgs:
            print("NG: " + m)
        return 1
    for m in msgs:
        print("WARN: " + m)
    exist = [n for n in out if os.path.exists(os.path.join(out_dir, n))]
    if exist and not force:
        print("error: %s already exist(s) (use --force)" % ", ".join(exist))
        return 2
    mask = R.LangMasker(target, mask_file, lang)
    os.makedirs(out_dir, exist_ok=True)
    for name, text in out.items():
        with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(mask(text))
    print(T("bs.stdout_head", lang))
    for disp, name, n_head, n_uniq in made:
        print(T("asm.by_source_item", lang, d=disp, f=name, h=n_head, u=n_uniq))
    if skipped:
        print(T("asm.by_source_none", lang) + T("list_sep", lang).join(skipped))
    return 0


def self_test():
    rec = {"n": 1, "severity": "High", "short_summary": "SQLi", "files": [{"file": "a.js", "lines": "1-2"}],
           "categories": ["入力値検証"], "cwe": ["CWE-89"], "verdict": "CONFIRMED", "unused": False,
           "references": ["x"], "exploit_status": None,
           "cvss_v3": {"score": 7.5, "severity": "High", "vector": "CVSS:3.1/AV:N"},
           "cvss_v4": {"score": 8.7, "severity": "High", "vector": "CVSS:4.0/AV:N"},
           "cvss_reasons": {"r3": {}, "r4": {}}, "body": {"summary": "s", "plain": "p", "tech": "t", "code_ranges": ["a.js:1-2"],
                                                         "annot": ["a"], "scenario": "sc", "fix_expl": "f", "residual": [],
                                                         "intent": "i", "behavior": "b", "alts": [], "alts_note": ""},
           "compat": {"classes": "①", "note": ""}, "design": {"conflict": False, "refs_note": ""},
           "audit": {"method": "m", "verdict": "v", "evidence": "e"}, "fix": {"diff": "-a\n+b", "note": "", "source": "blue"},
           "xref": {"chain": [], "same": []}}
    rec2 = dict(rec, n=2, severity="Low", short_summary="dep", unused=True, exploit_status="対象: GHSA-x。…", cwe=["CWE-1104"])
    srcs = {"5.1": [{"type": "IPA", "citation": "1章 SQLインジェクション"}, {"type": "OWASP_ASVS", "citation": "v5.0 第1章(V1)"},
                    {"type": "CWE", "citation": "CWE-89"}, {"type": "ISM", "citation": "ISM-1277"}],
            "5.2": [{"type": "IPA", "citation": "2章 ウェブサイトの安全性向上のための取り組み（HTTPS化）"},
                    {"type": "CWE", "citation": "CWE-1104"}, {"type": "SCA", "citation": "npm audit"}]}
    top = [("A01", "Broken Access Control", {22}), ("A05", "Injection", {89, 79})]
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "t"))
        with open(os.path.join(d, "t", "a.js"), "w", encoding="utf-8") as f:
            f.write("q = 'SELECT ' + x\nrun(q)\n")
        with open(os.path.join(d, "sca.txt"), "w", encoding="utf-8") as f:
            f.write("== npm audit ==\nlodash high\n== EPSS/KEV ==\nrow\nEPSS/KEV: 取得済み（CVE 1件、KEV掲載 0件）\n")
        out, made, skipped, msgs = render([rec, rec2], srcs, os.path.join(d, "t"), "app", "2026-01-01", "u.md",
                                          os.path.join(d, "sca.txt"), None, aux={1104}, lang="ja", top10=[])
        assert msgs == ["OWASP Top 10 table not found or empty (references/sources/owasp-top10-2025.md); no OWASP_TOP10 tags"], msgs
        # string annot/residual (r14, r15, DB run 3): split by line, not one bullet per character; WARN (render_findings_s56.as_lists)
        rs = json.loads(json.dumps(dict(rec, n=3)))
        rs["body"].update(annot="- 1行目: 連結している\n- 2行目: 実行している", residual="残る攻撃。")
        rs["cvss_reasons"] = {"r3": {k: "r" for k, _ in R.V3}, "r4": {k: "r" for k, _ in R.V4}}
        rs["cvss_v3"]["vector"] = "CVSS:3.1/" + "/".join(k + ":N" for k, _ in R.V3)
        rs["cvss_v4"]["vector"] = "CVSS:4.0/" + "/".join(k + ":N" for k, _ in R.V4)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            s56 = R.render([json.loads(json.dumps(rs))], os.path.join(d, "t"), [])
        assert "- 1行目: 連結している\n- 2行目: 実行している\n" in s56 and "- 残る攻撃。\n" in s56, s56
        assert not re.search(r"^- .$", s56, re.M) and err.getvalue().count("WARN: 5.3: ") == 2, err.getvalue()
        out3, _, _, msgs3 = render([rs], {"5.3": [{"type": "IPA", "citation": "1章 SQLインジェクション"}]}, os.path.join(d, "t"),
                                   "app", "d", "u.md", None, None, aux=set(), lang="ja", top10=top)
        assert not re.search(r"^- .$", out3["security-audit-report-ipa.md"], re.M) and len(msgs3) == 2, msgs3
        assert sorted(out) == ["security-audit-report-%s.md" % s for s in ("cwe-top25", "ipa", "ism", "owasp-asvs", "sca")], sorted(out)
        assert skipped == ["OWASP Top 10:2025", "OWASP API Security Top 10:2023", "OWASP Cheat Sheet Series",
                           "NIST SP 800-63B-4"], skipped
        ipa = out["security-audit-report-ipa.md"]
        assert "### 2.1 SQLインジェクション" in ipa and "### 2.2 2章 ウェブサイトの安全性向上のための取り組み" in ipa, ipa
        assert "#### 2.2.1 [Low] dep" in ipa and "CONFIRMED（未使用・実質問題なし）" in ipa and "| 悪用状況（EPSS/KEV） |" in ipa
        assert "2. [脆弱性名別の指摘](#2-脆弱性名別の指摘)" in ipa and "| 統合レポート上の番号 | 5.1（" in ipa
        cwe = out["security-audit-report-cwe-top25.md"]
        assert "### 2.2 CWE-1104（Top 25外・補助）" in cwe and "### 2.1 CWE-89\n" in cwe
        assert "2. [CWE番号別の指摘](#2-cwe番号別の指摘)" in cwe
        ism = out["security-audit-report-ism.md"]
        assert "### 2.1 ISM-1277" in ism and "| この出典での根拠 | ISM-1277 |" in ism, ism
        _, _, _, msgs2 = render([rec], {"5.1": [{"type": "ISM", "citation": "1277"}]}, os.path.join(d, "t"), "app",
                                "2026-01-01", "u.md", os.path.join(d, "sca.txt"), None, aux={1104}, lang="ja", top10=top)
        assert any("ISM-NNNN" in m for m in msgs2), msgs2
        asvs = out["security-audit-report-owasp-asvs.md"]
        assert "### 2.1 V1: Encoding and Sanitization" in asvs and "| Critical | 0 |" in asvs and "| High | 1 |" in asvs
        sca = out["security-audit-report-sca.md"]
        assert "#### 3.1.1 [Low] dep" in sca and "lodash high" in sca and "row" not in sca.split("```text")[1].split("```")[0]
        assert "EPSS・KEV（悪用状況）: 取得済み（CVE 1件、KEV掲載 0件）。" in sca and "2. [SCA" in sca
        assert "[統合レポート](u.md), [IPA" in sca
        # an en skip line (run_sca_scan.sh without SCA_REPORT_LANG) gives the ja summary in a ja report
        with open(os.path.join(d, "sca-en.txt"), "w", encoding="utf-8") as f:
            f.write("== npm audit ==\nx\n== EPSS/KEV ==\nEPSS/KEV: not retrieved (reason: skipped with SCA_EPSS_KEV=0)\n")
        assert sca_parts(os.path.join(d, "sca-en.txt"), None, "ja")[1].startswith(
            "EPSS・KEV（悪用状況）: 未取得（理由: SCA_EPSS_KEV=0 で省略）。"), sca_parts(os.path.join(d, "sca-en.txt"), None, "ja")
        # ja with the Top 10 table: an OWASP Top 10 file, A05 group, unmapped list; IPA kept
        outt, _, skt, _ = render([rec, rec2], srcs, os.path.join(d, "t"), "app", "2026-01-01", "u.md", os.path.join(d, "sca.txt"),
                                 None, aux={1104}, lang="ja", top10=top)
        t10 = outt["security-audit-report-owasp-top10.md"]
        assert "security-audit-report-ipa.md" in outt and skt == ["OWASP API Security Top 10:2023", "OWASP Cheat Sheet Series",
                                                                   "NIST SP 800-63B-4"], skt
        assert "# セキュリティ監査報告書（OWASP Top 10:2025観点）" in t10 and "2. [カテゴリ別の指摘](#2-カテゴリ別の指摘)" in t10
        assert "### 2.1 A05:2025 Injection\n" in t10 and "| この出典での根拠 | A05:2025 Injection |" in t10, t10
        assert "**OWASP Top 10:2025のカテゴリに対応しない指摘**" in t10 and "- 5.2 [Low] dep（CWE-1104）" in t10
        assert outt["security-audit-report-ipa.md"] == ipa.replace(
            "[統合レポート](u.md), [OWASP ASVS]", "[統合レポート](u.md), [OWASP Top 10:2025](security-audit-report-owasp-top10.md), [OWASP ASVS]")
        # en: no IPA file, English fixed text, IPA citations left out of the references row
        oute, made_e, ske, _ = render([dict(rec, references=["IPA x", "CWE-89"]), rec2], srcs, os.path.join(d, "t"), "app", "d",
                                      "u.md", os.path.join(d, "sca.txt"), None, aux={1104}, lang="en", top10=top)
        assert sorted(oute) == ["security-audit-report-%s.md" % s for s in ("cwe-top25", "ism", "owasp-asvs", "owasp-top10", "sca")]
        assert ske == ["OWASP API Security Top 10:2023", "OWASP Cheat Sheet Series", "NIST SP 800-63B-4"], ske
        assert made_e[0][0] == "OWASP Top 10:2025", made_e
        te = oute["security-audit-report-owasp-top10.md"]
        assert "# Security Audit Report (OWASP Top 10:2025 perspective)" in te and "| Classification | Confidential |" in te
        assert "2. [Findings by Category](#2-findings-by-category)" in te and "## 2. Findings by Category" in te
        assert "**Findings not mapped to an OWASP Top 10:2025 category**" in te and "- 5.2 [Low] dep (CWE-1104)" in te
        ce = oute["security-audit-report-cwe-top25.md"]
        assert "### 2.2 CWE-1104 (outside the Top 25; supplementary)" in ce and "CONFIRMED (unused; no practical impact)" in ce
        assert "| Number in the integrated report | 5.1 (rationale per CVSS metric in section 6.1 of the integrated report) |" in ce
        se = oute["security-audit-report-sca.md"]
        assert "EPSS and KEV (exploitation status): 取得済み（CVE 1件、KEV掲載 0件）. For the values" in se, se
        assert "[Integrated report](u.md), [OWASP Top 10:2025]" in se and "ipa" not in se
        for name, text in oute.items():  # Japanese data in this fixture: 5.2's exploit_status, the SCA line, the ASVS citation
            bad = [l for _, l in I.japanese_lines(text) if not re.search("対象: GHSA-x|取得済み|第1章", l)]
            assert not bad, (name, bad[:3])
        # OWASP API (a Business Logic & API finding exists) and NIST SP 800-63B-4 (Authentication / Session Management)
        api = [("API1", "Broken Object Level Authorization", {639}), ("API4", "Unrestricted Resource Consumption", {770})]
        nist = [("3.2.2", "Rate Limiting (Throttling)", {307}), ("5.2", "Reauthentication", {613})]
        ra = dict(rec, n=1, cwe=["CWE-639"], categories=["Business Logic & API"])
        rb = dict(rec, n=2, severity="Low", short_summary="brute", cwe=["CWE-307", "CWE-770"], categories=["認証 / 試行回数制限なし"])
        rc = dict(rec, n=3, severity="Low", short_summary="fix", cwe=["CWE-384"], categories=["セッション管理"])
        s3 = {"5.1": [], "5.2": [], "5.3": []}
        for lg in ("ja", "en"):
            o3, m3, sk3, _ = render([ra, rb, rc], s3, os.path.join(d, "t"), "app", "d", "u.md", None, None, aux=set(),
                                    lang=lg, top10=[], api=api, nist=nist)
            assert sorted(o3) == ["security-audit-report-nist-800-63b.md", "security-audit-report-owasp-api.md"], sorted(o3)
            ta, tn = o3["security-audit-report-owasp-api.md"], o3["security-audit-report-nist-800-63b.md"]
            assert "### 2.1 API1:2023 Broken Object Level Authorization\n" in ta and "### 2.2 API4:2023 Unrestricted" in ta, ta
            assert "### 2.1 §3.2.2 Rate Limiting (Throttling)\n" in tn and "#### 2.1.1 [Low] brute" in tn and "Reauthentication" not in tn
            assert "- 5.3 [Low] fix" in tn and "- 5.1 " not in tn and "- 5.3 [Low] fix" in ta, (tn, ta)
        assert "# Security Audit Report (OWASP API Security Top 10:2023 perspective)" in ta and "## 2. Findings by Risk" in ta
        assert "**Findings not mapped to a NIST SP 800-63B-4 section (Authentication / Session Management)**" in tn
        assert "## 2. Findings by Section" in tn and "[NIST SP 800-63B-4](security-audit-report-nist-800-63b.md)" in ta
        o3j = render([ra, rb, rc], s3, os.path.join(d, "t"), "app", "d", "u.md", None, None, aux=set(), lang="ja", top10=[],
                     api=api, nist=nist)[0]
        assert "## 2. リスク別の指摘" in o3j["security-audit-report-owasp-api.md"] and "## 2. 節別の指摘" in o3j["security-audit-report-nist-800-63b.md"]
        o4, _, sk4, _ = render([dict(ra, categories=["Access Control / Authorization"]), rb, rc], s3, os.path.join(d, "t"), "app", "d",
                               "u.md", None, None, aux=set(), lang="en", top10=[], api=api, nist=nist)
        assert sorted(o4) == ["security-audit-report-nist-800-63b.md"] and "OWASP API Security Top 10:2023" in sk4, (sorted(o4), sk4)
        _, _, _, msgs = render([rec, rec2], srcs, os.path.join(d, "t"), "app", "d", "u.md", None, None, aux=set(), top10=top)
        assert msgs and "--sca-raw" in msgs[0]
        _, _, _, msgs = render([rec], {}, os.path.join(d, "t"), "app", "d", "u.md", None, None, aux=set(), top10=top)
        assert msgs and "lacks 5.1" in msgs[0]
        assert ipa_group("1章 パス名パラメータの未検証によるディレクトリ・トラバーサル") == "パス名パラメータ未検証"
        assert ipa_group("1章 CSRF（クロスサイト・リクエスト・フォージェリ）") == "CSRF"
        assert ipa_group("1章 クロスサイト・スクリプティング") == "クロスサイトスクリプティング"
        assert ipa_group("Chapter 1 SQL injection (SQLインジェクション)") == "SQLインジェクション"
        assert ipa_group("§2 HTTPS") == IPA_CH2 and ipa_group("Chapter 2 (HTTPS)") == IPA_CH2
        with open(os.path.join(d, "cwe.md"), "w", encoding="utf-8") as f:
            f.write("## Top 25\n| CWE-89 | x |\n## Supplementary (not in the Top 25)\n| CWE-1104 | y |\n")
        assert aux_cwes(os.path.join(d, "cwe.md")) == {1104}
        assert 1104 in aux_cwes() and 89 not in aux_cwes()
        assert "# セキュリティ監査報告書（CWE観点）" in cwe
        with open(os.path.join(d, "s.json"), "w", encoding="utf-8") as f:  # old tag name (saved runs)
            json.dump({"5.1": [{"type": "CWE_Top25", "citation": "CWE-89"}]}, f)
        assert R.load_sources(os.path.join(d, "s.json")) == {"5.1": [{"type": "CWE", "citation": "CWE-89"}]}
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ("--work", "--target", "--mask-file", "--out-dir", "--repo-name", "--date", "--sca-raw"):
        ap.add_argument(k)
    ap.add_argument("--unified", default="security-audit-report.md")
    ap.add_argument("--owasp-top10", help="OWASP Top 10:2025 table (default: references/sources/owasp-top10-2025.md)")
    ap.add_argument("--owasp-api", help="OWASP API Security Top 10:2023 table (default: references/sources/owasp-api-top10-2023.md)")
    ap.add_argument("--nist-800-63b", help="NIST SP 800-63B-4 table (default: references/sources/nist-sp800-63b-4.md)")
    I.add_lang_arg(ap)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    need = [k for k in ("work", "target", "mask_file", "out_dir", "repo_name", "date") if not getattr(a, k)]
    if need:
        ap.error("required: " + ", ".join("--" + k.replace("_", "-") for k in need))
    return run(a.work, a.target, a.mask_file, a.out_dir, a.repo_name, a.date, a.unified, a.sca_raw, a.force,
               a.lang, a.owasp_top10, a.owasp_api, a.nist_800_63b)


if __name__ == "__main__":
    sys.exit(main())
