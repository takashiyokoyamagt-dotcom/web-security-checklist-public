#!/usr/bin/env python3
"""HTML version of the integrated report (mode 3 step 6; references/modes/mode3-html.md) from the assembled Markdown and findings.jsonl.

Usage:
  python3 render_html.py --work WORK --report REPORT.md --target TARGET --mask-file FILE --out REPORT.html
      [--lang ja|en] [--owasp-top10 TABLE.md] [--owasp-api TABLE.md] [--nist-800-63b TABLE.md] [--force]
  python3 render_html.py --self-test

Into `assets/templates/<lang>/report_shell.html` (implements the colors, structure, source tabs, diff coloring, 5<->6
links and run-time counts of mode3-html.md; `<html lang>` per language) it embeds the finding data (`FINDINGS`) made
from `WORK/findings.jsonl` and `WORK/sources.json` (plus the OWASP_TOP10, OWASP_API and NIST_800_63B tags assigned from each finding's CWEs as in render_by_source.py), and the HTML
of the Markdown's cover, revision history, section 1 text and notes, sections 2 and 3, the design-intent summary of
section 4, the start of section 6 and sections 7-12 (`STATIC`). Links in the Markdown to 5.N, 6.N and sections are
rewritten to HTML anchors. `</script` is escaped and secret values are masked as in render_findings_s56.py.
Report language: `--lang`, else report_lang in WORK/run-config.json, else en; the Markdown must be in the same
language (en: no IPA tab). Output is for local saving (with `<!doctype html>` and `<meta charset="utf-8">`). Read
artifact-design before publishing it as an Artifact. An existing output gives rc2 unless `--force`. No judgment.
Stdlib only, Python 3.9+.
"""
import argparse
import contextlib
import html
import io
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import render_findings_s56 as R  # noqa: E402
from make_packets import Masker  # noqa: E402
import report_i18n as I  # noqa: E402
from report_i18n import T  # noqa: E402


def shell_path(lang):
    return os.path.join(HERE, "..", "assets", "templates", lang, "report_shell.html")


SHELL = shell_path("ja")
TITLE = T("html.title", "ja")


def section(md, num):
    m = re.search(r"^## %d\. .*?$(.*?)(?=^## \d+\. |\Z)" % num, md, re.S | re.M)
    return m.group(1).strip("\n") if m else ""


def between(md, start, end):
    a = md.find(start)
    if a < 0:
        return ""
    a += len(start)
    b = md.find(end, a)
    return md[a:b if b >= 0 else len(md)].strip("\n")


def make_inline(anchors):
    def fix(href):
        return anchors.get(href[1:], href[1:])

    def inline(t):
        t = html.escape(t, quote=False)
        t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
        t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"\[([^\]]+)\]\(#([^)]+)\)", lambda m: '<a href="#%s">%s</a>' % (fix("#" + m.group(2)), m.group(1)), t)
        t = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2" target="_blank" rel="noopener noreferrer">\1</a>', t)
        t = re.sub(r"\[([^\]]+)\]\(([^)#:]+\.(?:md|html))\)", r'<a href="\2">\1</a>', t)
        return t
    return inline


def md2html(text, inline, table_class=None):
    out, lines, i = [], text.split("\n"), 0
    while i < len(lines):
        l = lines[i]
        if l.startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("```"):
                j += 1
            out.append("<pre>%s</pre>" % html.escape("\n".join(lines[i + 1:j]), quote=False))
            i = j + 1
            continue
        if l.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in re.split(r"(?<!\\)\|", lines[i].strip().strip("|"))])
                i += 1
            hd, body = rows[0], [r for r in rows[1:] if not re.fullmatch(r"[-: ]+", "".join(r))]
            cls = ' class="%s"' % table_class if table_class else ""
            out.append('<div class="tw"><table%s><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
                cls, "".join("<th>%s</th>" % inline(c) for c in hd),
                "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c.replace("\\|", "|")) for c in r) for r in body)))
            continue
        if re.match(r"^\s*(- |\d+\. )", l):
            tag = "ol" if re.match(r"^\s*\d+\. ", l) else "ul"
            items = []
            while i < len(lines) and (re.match(r"^\s*(- |\d+\. )", lines[i]) or (lines[i].startswith("   ") and items)):
                if re.match(r"^\s*(- |\d+\. )", lines[i]):
                    items.append(re.sub(r"^\s*(- |\d+\. )", "", lines[i]))
                else:
                    items[-1] += " " + lines[i].strip()
                i += 1
            out.append("<%s>%s</%s>" % (tag, "".join("<li>%s</li>" % inline(x) for x in items), tag))
            continue
        m = re.match(r"^(#{3,4}) (.*)$", l)
        if m:
            out.append("<h%d>%s</h%d>" % (len(m.group(1)), inline(m.group(2)), len(m.group(1))))
        elif l.strip() and l.strip() != "---" and not l.startswith("<!--"):
            out.append("<p>%s</p>" % inline(l))
        i += 1
    return "\n".join(out)


def build(recs, srcs, md, target, mask, lang="ja", top10=None, api=None, nist=None):
    srcs = R.with_derived(recs, srcs, I.load_top10() if top10 is None else top10, api, nist)
    by_n = {r["n"]: r for r in recs}
    anchors = {}
    for r in recs:
        anchors[R.slug(R.heading(r))] = "f%d" % r["n"]
        anchors[R.slug(R.heading(r, 6))] = "r%d" % r["n"]
    for i, (_, s) in enumerate(I.toc(lang), 1):
        anchors[s] = "s%d" % i
    inline = make_inline(anchors)
    F = []
    for r in recs:
        b = r["body"]
        for w in R.as_lists(b, "5.%s" % r["n"]):  # no one-<li>-per-character for string annot etc. (JS .map needs arrays)
            print("WARN: " + w)
        F.append(mask({
            "n": r["n"], "cvssV3Severity": r["severity"], "v3": r["cvss_v3"]["score"], "v3vec": r["cvss_v3"]["vector"],
            "v3sev": r["cvss_v3"]["severity"], "v4": r["cvss_v4"]["score"], "v4vec": r["cvss_v4"]["vector"],
            "v4sev": r["cvss_v4"]["severity"], "unused": bool(r.get("unused")), "title": r["short_summary"],
            "files": R.fmt_files(r["files"]).replace("`", ""), "cats": R.categories_text(r, lang),
            "cwe": ", ".join(r.get("cwe") or []) or r.get("cwe_note", ""), "verdict": r["verdict"],
            "refs": " / ".join(R.references(r, lang)),
            "types": sorted({s["type"] for s in srcs.get("5.%d" % r["n"], []) if I.source_in(s["type"], lang)}),
            "compat": R.joined(R.compat_label(r["compat"]["classes"], lang), r["compat"].get("note"), lang),
            "design": R.joined(R.conflict_text(r["design"]["conflict"], lang), r["design"].get("refs_note"), lang),
            "exploit": r.get("exploit_status") or "", "summary": b["summary"], "plain": b["plain"], "tech": b["tech"],
            "code": "\n".join(R.code_block(r, target)[1:-1]), "annot": b["annot"], "scenario": b["scenario"],
            "fix": R.fix_text(r["fix"], lang),
            "fixExpl": b["fix_expl"] + R.xref_text(r, by_n, lang), "residual": b["residual"], "intent": b["intent"],
            "behavior": b["behavior"], "alts": b.get("alts") or [], "altsNote": b.get("alts_note", ""),
            "audit": list(R.audit_cells(r["audit"], lang)),
            "r3": [[lab, R.metric(r["cvss_v3"]["vector"], k), r["cvss_reasons"]["r3"][k]] for k, lab in R.metric_labels(3, lang)],
            "r4": [[lab, R.metric(r["cvss_v4"]["vector"], k), r["cvss_reasons"]["r4"][k]] for k, lab in R.metric_labels(4, lang)]}))
    md = mask(md)  # mask before converting to HTML (values may not match after escaping)
    s1 = section(md, 1)
    t = s1.find(T("sev_head", lang))
    t_end = s1.find("\n\n", t) if t >= 0 else -1
    s4 = section(md, 4)
    k4 = s4.find(T("asm.design_h", lang))
    s6 = section(md, 6)
    k6 = s6.find("\n### 6.")
    static = {"cover": md2html(between(md, "\n", T("asm.h.rev", lang)).split("\n", 1)[-1], inline, "cover"),
              "rev": md2html(between(md, T("asm.h.rev", lang), T("asm.h.toc", lang)), inline),
              "1s": md2html(s1[:t] if t >= 0 else s1, inline),
              "1n": md2html(s1[t_end:] if t >= 0 and t_end >= 0 else "", inline),
              "4d": md2html(s4[k4:] if k4 >= 0 else "", inline),
              "6c": md2html(s6[:k6] if k6 >= 0 else s6, inline)}
    for n in (2, 3, 7, 8, 9, 10, 11, 12):
        static[str(n)] = md2html(section(md, n), inline)
    static = {k: mask(v) for k, v in static.items()}
    shell = shell_path(lang)
    with open(shell, encoding="utf-8") as f:
        page = f.read()
    js = lambda o: json.dumps(o, ensure_ascii=False).replace("</", "<\\/")  # noqa: E731
    for ph in ("/*FINDINGS*/[]", "/*STATIC*/{}", "/*TITLE*/"):
        if ph not in page:
            raise ValueError("placeholder %s not in %s" % (ph, shell))
    return page.replace("/*FINDINGS*/[]", js(F)).replace("/*STATIC*/{}", js(static)).replace("/*TITLE*/", T("html.title", lang))


def run(work, report, target, mask_file, out, force=False, lang=None, top10_path=None, api_path=None, nist_path=None):
    lang = I.report_lang(work, lang)
    if os.path.exists(out) and not force:
        print("error: %s already exists (use --force)" % out)
        return 2
    with open(os.path.join(work, "findings.jsonl"), encoding="utf-8") as f:
        recs = sorted((json.loads(l) for l in f if l.strip()), key=lambda r: r["n"])
    srcs = R.load_sources(os.path.join(work, "sources.json"))
    with open(report, encoding="utf-8") as f:
        md = f.read().replace("\r\n", "\n")
    try:
        page = build(recs, srcs, md, target, R.LangMasker(target, mask_file, lang), lang, I.load_top10(top10_path),
                     I.load_api(api_path), I.load_nist(nist_path))
    except (R.RecordError, ValueError, KeyError) as e:
        print("error: %s" % e)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(page)
    print("written %s (%d bytes, %d findings)" % (out, len(page.encode("utf-8")), len(recs)))
    return 0


def self_test():
    rec = {"n": 1, "severity": "High", "short_summary": "SQLi", "files": [{"file": "a.js", "lines": "1"}], "categories": ["入力値検証"],
           "cwe": ["CWE-89"], "verdict": "CONFIRMED", "unused": False, "references": ["IPA x"],
           "cvss_v3": {"score": 7.5, "severity": "High", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
           "cvss_v4": {"score": 8.7, "severity": "High", "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"},
           "cvss_reasons": {"r3": {k: "r" for k, _ in R.V3}, "r4": {k: "r" for k, _ in R.V4}},
           "body": {"summary": "s</script>x", "plain": "p", "tech": "t", "code_ranges": ["a.js:1"], "annot": ["SECRETVALUE1"],
                    "scenario": "sc", "fix_expl": "f", "residual": [], "intent": "i", "behavior": "b", "alts": [], "alts_note": ""},
           "compat": {"classes": "①", "note": ""}, "design": {"conflict": False, "refs_note": ""},
           "audit": {"method": "m", "verdict": "v", "evidence": "e"}, "fix": {"diff": "-a\n+b", "note": ""},
           "xref": {"chain": [], "same": []}}
    md = ("# Webアプリケーション セキュリティ監査報告書\n\n| 項目 | 内容 |\n| --- | --- |\n| 対象システム／リポジトリ | app |\n\n"
          "## 改訂履歴\n\n| 版 | 日付 |\n| --- | --- |\n| 1.0 | d |\n\n## 目次\n\n1. x\n\n## 1. エグゼクティブサマリー\n\n要約である。\n\n"
          "| 重大度 | 件数 |\n| --- | --- |\n| High | 1 |\n\n注記行。\n\n## 2. 実施メタデータ\n\n| 項目 | 内容 |\n| --- | --- |\n| 解析 | t |\n\n"
          "## 4. 指摘サマリー\n\n| No. |\n| --- |\n| [5.1](#51-high-sqli) |\n\n**設計方針との整合（要約）**\n\n| 項目 | 件数 |\n| --- | --- |\n| ① | 1 |\n\n"
          "## 6. リスク分析（CVSSメトリクス詳細）\n\n**CVSS整合性確認**: 整合。\n\n### 6.1 [High] SQLi\n\nx\n\n"
          "## 7. 要確認事項（Plausible判定）\n\n- [5.1](#51-high-sqli)（High）: a | b\n\n## 11. 出典別レポート\n\n- [IPA](security-audit-report-ipa.md)\n")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as f:
            f.write("const k = 'SECRETVALUE1';\n")
        with open(os.path.join(d, "mask.txt"), "w", encoding="utf-8") as f:
            f.write("SECRETVALUE1\n")
        page = build([rec], {"5.1": [{"type": "IPA", "citation": "x"}]}, md, d, Masker(d, os.path.join(d, "mask.txt")), "ja", [])
        rs = json.loads(json.dumps(rec))  # string annot/residual (JS .map needs arrays) become arrays split by line
        rs["body"].update(annot="- 1行目: a\n- 1行目: b", residual="残る攻撃。")
        with contextlib.redirect_stdout(io.StringIO()) as so:
            ps = build([rs], {"5.1": [{"type": "IPA", "citation": "x"}]}, md, d, Masker(d, os.path.join(d, "mask.txt")), "ja", [])
        assert '"annot": ["1行目: a", "1行目: b"]' in ps and '"residual": ["残る攻撃。"]' in ps, ps[ps.index("const FINDINGS"):][:600]
        assert so.getvalue().count("WARN: 5.1: ") == 2, so.getvalue()
        # canonical verdict / needs-decision fix / <masked> from the work files are shown in ja
        rv = json.loads(json.dumps(rec))
        rv.update(audit={"method": "m", "verdict": "needs-re-review", "evidence": "構文: fail"},
                  fix={"diff": "needs-decision: r <masked>", "note": ""})
        pv = build([rv], {"5.1": []}, md, d, R.LangMasker(d, os.path.join(d, "mask.txt"), "ja"), "ja", [])
        assert '"audit": ["m", "要再検討", "構文: 不合格"]' in pv and '"fix": "要検討: r <マスク>"' in pv, pv[pv.index("const FINDINGS"):][:900]
    assert page.startswith("<!doctype html>") and '<meta charset="utf-8">' in page
    assert "SECRETVALUE1" not in page and "<マスク>" in page
    data = page[page.index("const FINDINGS = "):page.index("const esc")]
    assert "</script" not in data and "<\\/script>" in data
    st = json.loads(re.search(r"const STATIC = (\{.*?\});\n", page).group(1).replace("<\\/", "</"))
    assert '<table class="cover">' in st["cover"] and "app" in st["cover"] and "1.0" in st["rev"]
    assert st["1s"] == "<p>要約である。</p>" and st["1n"] == "<p>注記行。</p>", (st["1s"], st["1n"])
    assert "<strong>設計方針との整合（要約）</strong>" in st["4d"] and "整合。" in st["6c"] and "6.1" not in st["6c"]
    assert '<a href="#f1">5.1</a>' in st["7"] and '<a href="security-audit-report-ipa.md">IPA</a>' in st["11"]
    assert '"types": ["IPA"]' in data and "<title>セキュリティ監査報告書</title>" in page and '<html lang="ja">' in page
    assert "['OWASP_TOP10','OWASP Top 10']" in page
    for lg in I.LANGS:  # the shell's source tabs are the sources of report_i18n
        with open(shell_path(lg), encoding="utf-8") as f:
            tabs = re.search(r"^const TABS = (\[.*\]);$", f.read(), re.M).group(1)
        assert json.loads(tabs.replace("'", '"')) == I.html_tabs(lg), (lg, tabs)
    # en: English shell and labels, no IPA type or reference, OWASP_TOP10 from the CWEs, <masked>
    md_en = ("# Web Application Security Audit Report\n\n| Item | Details |\n| --- | --- |\n| Target system / repository | app |\n\n"
             "## Revision History\n\n| Version | Date |\n| --- | --- |\n| 1.0 | d |\n\n## Table of Contents\n\n1. x\n\n"
             "## 1. Executive Summary\n\nSummary.\n\n| Severity | Count |\n| --- | --- |\n| High | 1 |\n\nNote.\n\n"
             "## 4. Findings Summary\n\n| No. |\n| --- |\n| [5.1](#51-high-sqli) |\n\n**Consistency with design intent (summary)**\n\n"
             "| Item | Count |\n| --- | --- |\n| ① | 1 |\n\n## 6. Risk Analysis (CVSS Metric Details)\n\n**CVSS consistency check**: ok.\n\n"
             "### 6.1 [High] SQLi\n\nx\n\n## 7. Items Requiring Confirmation (PLAUSIBLE Verdicts)\n\n- [5.1](#51-high-sqli) (High)\n"
             "\n## 11. By-Source Reports\n\n- [CWE](#1-executive-summary)\n")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.js"), "w", encoding="utf-8") as f:
            f.write("const k = 'SECRETVALUE1';\n")
        with open(os.path.join(d, "mask.txt"), "w", encoding="utf-8") as f:
            f.write("SECRETVALUE1\n")
        with contextlib.redirect_stdout(io.StringIO()):
            pe = build([dict(rec, references=["IPA x", "CWE-89"])], {"5.1": [{"type": "IPA", "citation": "x"}]}, md_en, d,
                       R.LangMasker(d, os.path.join(d, "mask.txt"), "en"), "en", [("A05", "Injection", {89})])
    de = pe[pe.index("const FINDINGS = "):pe.index("const esc")]
    st = json.loads(re.search(r"const STATIC = (\{.*?\});\n", pe).group(1).replace("<\\/", "</"))
    assert '<html lang="en">' in pe and "<title>Security Audit Report</title>" in pe and "IPA" not in pe
    assert '"types": ["OWASP_TOP10"]' in de and '"refs": "CWE-89"' in de and "<masked>" in de and "SECRETVALUE1" not in pe
    assert '"cats": "Input Validation"' in de and '"AV (Attack Vector)"' in de
    assert st["1s"] == "<p>Summary.</p>" and st["1n"] == "<p>Note.</p>" and "1.0" in st["rev"] and "ok." in st["6c"]
    assert "<strong>Consistency with design intent (summary)</strong>" in st["4d"] and '<a href="#f1">5.1</a>' in st["7"]
    assert '<a href="#s1">CWE</a>' in st["11"]
    assert not I.japanese_lines(pe.replace(de, "")), I.japanese_lines(pe.replace(de, ""))[:3]
    print("self-test OK")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ("--work", "--report", "--target", "--mask-file", "--out"):
        ap.add_argument(k)
    ap.add_argument("--owasp-top10", help="OWASP Top 10:2025 table (default: references/sources/owasp-top10-2025.md)")
    ap.add_argument("--owasp-api", help="OWASP API Security Top 10:2023 table (default: references/sources/owasp-api-top10-2023.md)")
    ap.add_argument("--nist-800-63b", help="NIST SP 800-63B-4 table (default: references/sources/nist-sp800-63b-4.md)")
    I.add_lang_arg(ap)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    need = [k for k in ("work", "report", "target", "mask_file", "out") if not getattr(a, k)]
    if need:
        ap.error("required: " + ", ".join("--" + k.replace("_", "-") for k in need))
    return run(a.work, a.report, a.target, a.mask_file, a.out, a.force, a.lang, a.owasp_top10, a.owasp_api, a.nist_800_63b)


if __name__ == "__main__":
    sys.exit(main())
