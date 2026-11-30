#!/usr/bin/env python3
"""Fixed report text in Japanese and English, and the report-language setting.

    from report_i18n import T, report_lang
    T("asm.h.toc", "en")                      -> "## Table of Contents"
    T("bs.cover.date", "ja", v="2026-11-27")  -> "| 作成日 | 2026-11-27 |"
    report_lang(work_dir, cli_value)          -> --lang if given, else work/run-config.json
                                                 "report_lang", else "en"

Every fixed string that report scripts write into a report (Markdown, HTML, by-source files,
findings.jsonl text such as exploit_status) is looked up here. The ja strings are the strings
the scripts wrote before the English edition, byte for byte, so saved runs replay unchanged.
Console messages, --help and NG/WARN text are English and are not localized.

Also here: the 11 audit categories (principles.md) in both languages, the report sources
(by-source files, HTML tabs) per language, and the readers of the tables behind the tags assigned by
script from finding CWEs: OWASP Top 10:2025 (references/sources/owasp-top10-2025.md, OWASP_TOP10),
OWASP API Security Top 10:2023 (owasp-api-top10-2023.md, OWASP_API; only when the target exposes an
HTTP API, see api_exposed) and NIST SP 800-63B-4 (nist-sp800-63b-4.md, NIST_800_63B; only findings in
the Authentication / Session Management categories).

Usage: python3 report_i18n.py --self-test
Stdlib only, Python 3.9+.
"""
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LANGS = ("ja", "en")
DEFAULT_LANG = "en"
JP_CHARS = re.compile(r"[　-ヿ㐀-䶿一-鿿！-｠]")

S = {}


def _add(key, ja, en):
    if key in S:
        raise KeyError("duplicate report_i18n key %s" % key)
    S[key] = {"ja": ja, "en": en}


# ---- shared --------------------------------------------------------------------------------
_add("item_head", "| 項目 | 内容 |", "| Item | Details |")
_add("sev_head", "| 重大度 | 件数 |", "| Severity | Count |")
_add("list_sep", "、", ", ")
_add("dash", "―", "—")
_add("none", "なし", "none")
_add("sentence_join", "。", ". ")
_add("mask", "<マスク>", "<masked>")
# display words of canonical machine values (enums.py) that reach a report; en shows the canonical value
_add("val.verified", "検証済み", "verified")
_add("val.needs-re-review", "要再検討", "needs-re-review")
_add("val.needs-decision", "要検討", "needs-decision")
_add("val.pass", "合格", "pass")
_add("val.fail", "不合格", "fail")
_add("val.unknown/not performed", "不明・未実施", "unknown/not performed")
_add("val.not performed", "未実施", "not performed")
_add("val.unknown", "不明", "unknown")
# fix_audit_method names given in fix-audit-strictness.md / finding-final.md (quoted there in English)
_add("method.blue", "Blue Teamによる強化検証", "Enhanced verification by Blue Team")
_add("method.self", "Arbiterによるセルフチェック（5c合成diff）", "Self-check by the Arbiter (5c composite diff)")
_add("method.audit", "専用監査エージェントによる独立検証", "Independent verification by a dedicated audit agent")
_add("unused_suffix", "（未使用・実質問題なし）", " (unused; no practical impact)")
_add("cover.repo", "| 対象システム／リポジトリ | {v} |", "| Target system / repository | {v} |")
_add("cover.date", "| 作成日 | {v} |", "| Date of issue | {v} |")
_add("cover.class", "| 機密区分 | 社外秘 |", "| Classification | Confidential |")

# ---- render_findings_s56: sections 5 and 6 -------------------------------------------------
_add("compat.①", "①（正常な利用での挙動は変えない）", "① (does not change behavior in normal use)")
_add("compat.②", "②（APIまたはデータ形式が変わる）", "② (the API or data format changes)")
_add("compat.③", "③（運用の変更が要る）", "③ (an operational change is required)")
_add("compat.②③", "②③（APIまたはデータ形式が変わる、運用の変更が要る）",
     "②③ (the API or data format changes; an operational change is required)")
_add("compat.①③", "①③（正常な利用での挙動は変えない、運用の変更が要る）",
     "①③ (does not change behavior in normal use; an operational change is required)")
_add("conflict.yes", "衝突あり（設計方針に従えない。代替案は下記）",
     "Conflict (the design policy cannot be followed; alternatives below)")
_add("conflict.no", "衝突なし（設計方針に従う）", "No conflict (follows the design policy)")
for _k, _ja, _en in (("AV", "AV（攻撃元区分）", "AV (Attack Vector)"),
                     ("AC", "AC（攻撃条件の複雑さ）", "AC (Attack Complexity)"),
                     ("PR", "PR（必要な権限）", "PR (Privileges Required)"),
                     ("UI", "UI（ユーザー関与）", "UI (User Interaction)"),
                     ("S", "S（スコープ）", "S (Scope)"),
                     ("C", "C（機密性への影響）", "C (Confidentiality Impact)"),
                     ("I", "I（完全性への影響）", "I (Integrity Impact)"),
                     ("A", "A（可用性への影響）", "A (Availability Impact)"),
                     ("AT", "AT（攻撃条件・前提）", "AT (Attack Requirements)"),
                     ("VC", "VC（脆弱コンポーネントの機密性）", "VC (Vulnerable System Confidentiality)"),
                     ("VI", "VI（脆弱コンポーネントの完全性）", "VI (Vulnerable System Integrity)"),
                     ("VA", "VA（脆弱コンポーネントの可用性）", "VA (Vulnerable System Availability)"),
                     ("SC", "SC（波及先の機密性）", "SC (Subsequent System Confidentiality)"),
                     ("SI", "SI（波及先の完全性）", "SI (Subsequent System Integrity)"),
                     ("SA", "SA（波及先の可用性）", "SA (Subsequent System Availability)")):
    _add("metric." + _k, _ja, _en)
_add("meta.file", "ファイル", "File")
_add("meta.category", "カテゴリ", "Category")
_add("meta.verdict", "判定", "Verdict")
_add("meta.refs", "根拠", "References")
_add("meta.compat", "互換性の区分", "Compatibility class")
_add("meta.design", "設計方針との整合", "Consistency with design intent")
_add("meta.exploit", "悪用状況（EPSS/KEV）", "Exploitation status (EPSS/KEV)")
_add("meta.cat_cwe", "{cats} ({cwe})", "{cats} ({cwe})")
_add("cvss_cell", "{score}（{sev}）`{vec}`", "{score} ({sev}) `{vec}`")
_add("s5.to6", "メトリクスごとの判定根拠は本節では繰り返さず、「6. リスク分析」の対応する6.{n}節に記載する（[6.{n}のリスク分析を見る](#{a})）。",
     "The rationale for each metric is not repeated here; it is given in the corresponding section 6.{n} of "
     "\"6. Risk Analysis\" ([see the risk analysis in 6.{n}](#{a})).")
_add("s5.summary", "**概要**", "**Summary**")
_add("s5.plain", "**わかりやすい解説（専門知識を前提としない説明）**",
     "**Plain-language explanation (no specialist knowledge assumed)**")
_add("s5.tech", "**技術的詳細解説**", "**Technical details**")
_add("s5.code", "**該当コード**", "**Affected code**")
_add("s5.annot", "**該当コードの問題点**", "**Problems in the affected code**")
_add("s5.scenario", "**攻撃シナリオ**", "**Attack scenario**")
_add("s5.fix", "**推奨される修正**", "**Recommended fix**")
_add("s5.fix_expl", "**修正内容の解説**", "**Explanation of the fix**")
_add("s5.residual", "**修正後に残るリスクと別経路**", "**Residual risk and other paths after the fix**")
_add("s5.intent_h", "**元の処理の意図と、修正による挙動の変化**",
     "**Intent of the original code and behavior change caused by the fix**")
_add("s5.intent", "- 元の処理の意図: ", "- Intent of the original code: ")
_add("s5.behavior", "- 修正による挙動の変化: ", "- Behavior change caused by the fix: ")
_add("s5.alts_h", "**設計方針に従えない場合の代替案**", "**Alternatives when the design policy cannot be followed**")
_add("s5.alts_head", "| 案 | 内容 | メリット | デメリット（互換性・運用・工数・残るリスク） | デグレの可能性 | 推奨度 |",
     "| Option | Content | Advantages | Disadvantages (compatibility, operations, effort, residual risk) "
     "| Possibility of regression | Recommendation |")
_add("s5.audit_h", "**修正案の監査レビュー**", "**Audit review of the proposed fix**")
_add("s5.audit_method", "| 検証方式 | {v} |", "| Verification method | {v} |")
_add("s5.audit_verdict", "| 判定 | {v} |", "| Verdict | {v} |")
_add("s5.audit_evidence", "| 検証根拠 | {v} |", "| Verification evidence | {v} |")
_add("xref.name", "5.{n}（{t}）", "5.{n} ({t})")
_add("xref.chain", " 同じ攻撃連鎖の別箇所を断つ指摘は {names} である。併用すると連鎖が二重に断たれ、本指摘の修正のみでは当該箇所に限って解消する。",
     " The findings that cut the same attack chain at another point are {names}. Applied together they cut "
     "the chain twice; the fix for this finding alone resolves only this location.")
_add("xref.same", " 同一箇所の別の欠陥として {names} がある。本指摘に固有の欠陥は「{s}」である。",
     " Other defects at the same location are {names}. The defect specific to this finding is \"{s}\".")
_add("s6.back", "[5.{n}の指摘に戻る](#{a})", "[Back to finding 5.{n}](#{a})")
_add("s6.metric_head", "| メトリクス | 値 | 判定根拠 |", "| Metric | Value | Rationale |")
_add("s6.vector", "- ベクター文字列: `{v}`", "- Vector string: `{v}`")
_add("s6.base", "- ベーススコア: {s}（{sev}）", "- Base score: {s} ({sev})")
_add("s6.score", "- スコア: {s}（{sev}）", "- Score: {s} ({sev})")

# ---- build_findings: text stored in findings.jsonl -------------------------------------------
_add("bf.note", "(%sの修正案に統合済み。本diffは単独で適用する場合の参考)",
     "(Merged into the proposed fix of %s. This diff is for reference when applied on its own)")
_add("bf.epss_max", "{v}（{cve}）", "{v} ({cve})")
_add("bf.epss_err", "未取得（{e}）", "not retrieved ({e})")
_add("bf.epss_na", "該当なし", "not found")
_add("bf.exploit", "対象: {ids}。最大EPSS {epss}、KEV掲載 {n}件{kev}。詳細は8節",
     "Advisories: {ids}. Max EPSS {epss}, KEV-listed {n}{kev}. Details in section 8")
_add("bf.kev_list", "（{v}）", " ({v})")

# ---- cvss_finalize: notes in cvss-decisions.jsonl -------------------------------------------
_add("cf.why_formula", "VC/VI/VAの算定式の違い", "difference in the VC/VI/VA formula")
_add("cf.why", "{names}（v3.1:{b3}→v4.0:{b4}）", "{names} (v3.1:{b3}→v4.0:{b4})")
_add("cf.names_sep", "・", ", ")
_add("cf.attn_sbs", "別案でv3.1の帯が変わる", "an alternative changes the v3.1 band")
_add("cf.attn_v4", "v4.0との帯の差の原因が判断", "the cause of the band difference from v4.0 is a judgment")
_add("cf.attn_border", "迷・例外・逸脱のメトリクスあり（{m}）", "metrics marked uncertain/exception/deviation ({m})")

# ---- assemble_report: the integrated Markdown report ---------------------------------------
_add("asm.title", "# Webアプリケーション セキュリティ監査報告書", "# Web Application Security Audit Report")
_add("asm.cover.id", "| 報告書番号 | {v} |", "| Report number | {v} |")
_add("asm.cover.id_default", "(未採番)（{date} 実施分）", "(unnumbered) (audit of {date})")
_add("asm.cover.exec", "| 実施体制 | {v} |", "| Audit organization | {v} |")
_add("asm.exec_label", "マルチエージェント監査レビュー（Red Team / Blue Team / Arbiter方式、総合監査モード）。各役割の説明は「本書について」参照",
     "Multi-agent audit review (Red Team / Blue Team / Arbiter method, full audit mode). "
     "See \"About This Report\" for the role descriptions")
_add("asm.h.rev", "## 改訂履歴", "## Revision History")
_add("asm.rev_head", "| 版 | 日付 | 内容 | 作成者 |", "| Version | Date | Description | Author |")
_add("asm.rev_row", "| 1.0 | {date} | 初版作成 | {author} |", "| 1.0 | {date} | Initial version | {author} |")
_add("asm.h.toc", "## 目次", "## Table of Contents")
_add("asm.h.about", "## 本書について", "## About This Report")
_add("asm.intro",
     "本報告書は、IPA「安全なウェブサイトの作り方」・OWASP ASVS・OWASP Cheat Sheet Series・CWE Top 25・依存関係のSCA（既知脆弱性の検査）を"
     "基準に、後述の3役割によるマルチエージェント監査レビューを実施した結果をまとめたものである。指摘ごとに、専門知識を前提としない解説と"
     "技術的な詳細解説の両方を併記し、技術者以外の読者にも内容を理解できるよう配慮している。重大度はCVSS v3.1の定量的区分を正とし、"
     "CVSS v4.0のスコアを併記する。",
     "This report presents the results of a multi-agent audit review performed by the three roles described below, "
     "against the OWASP Top 10:2025, OWASP ASVS, the OWASP Cheat Sheet Series, the CWE Top 25 and software composition "
     "analysis (SCA) of dependencies for known vulnerabilities. Each finding is given both a plain-language explanation "
     "that assumes no specialist knowledge and a detailed technical explanation, so that readers who are not engineers "
     "can also understand it. Severity follows the quantitative ratings of CVSS v3.1; CVSS v4.0 scores are given "
     "alongside.")
_add("asm.roles_h", "**実施体制（役割分担）**", "**Audit organization (division of roles)**")
_add("asm.roles",
     "本報告書は、以下の3つの役割によるマルチエージェント監査で作成している。単一視点によるレビューでは見落としが出やすいため、指摘を出す役割と検証する役割を分離し、誤検知を減らしている。",
     "This report was produced by a multi-agent audit with the following three roles. Because a review from a single "
     "viewpoint tends to miss issues, the role that raises findings is separated from the role that verifies them, "
     "which reduces false positives.")
_add("asm.role_red", "- **Red Team（検出担当）**: 攻撃者視点でコードの脆弱性を洗い出し、具体的な攻撃シナリオとともに指摘する。",
     "- **Red Team (detection)**: Identifies vulnerabilities in the code from an attacker's viewpoint and reports "
     "each with a concrete attack scenario.")
_add("asm.role_blue",
     "- **Blue Team（検証担当）**: Red Teamの指摘を、実コードの文脈（呼び出し元・ミドルウェア・既存の対策等）に照らして実際に悪用可能か検証し、誤検知を排除する。修正案が実際に機能するかの監査レビューもこの段階で行う。",
     "- **Blue Team (verification)**: Verifies whether each Red Team finding is actually exploitable in the context "
     "of the real code (callers, middleware, existing countermeasures, etc.) and eliminates false positives. The "
     "audit review of whether each proposed fix actually works is also performed at this stage.")
_add("asm.role_arb", "- **Arbiter（判定担当）**: Red Team・Blue Team双方の結果を集約し、重複の整理・最終的な重大度判定・本報告書の作成を行う。",
     "- **Arbiter (adjudication)**: Consolidates the results of both the Red Team and the Blue Team, resolves "
     "duplicates, determines the final severity and prepares this report.")
_add("asm.plausible_row", "| 要確認 (Plausible / Blue Teamで確証に至らず) | {n} |",
     "| Needs confirmation (PLAUSIBLE / not confirmed by the Blue Team) | {n} |")
_add("asm.count_note", "上表の重大度別件数は5節の全{n}件（Plausibleの{p}件を含む）である。{zero}",
     "The counts by severity above cover all {n} findings in section 5 (including {p} PLAUSIBLE).{zero}")
_add("asm.count_zero", "CVSS v3.1のスコアが0.0（None）の{n}件はLowに数えている。",
     " The {n} finding(s) with a CVSS v3.1 score of 0.0 (None) are counted as Low.")
_add("asm.unused_line", "うち参照0件で現状は未使用のため実質問題なし: {n}件（{ids}）",
     "Of these, unused at present (zero references) and therefore of no practical impact: {n} ({ids})")
_add("asm.unwritten_line", "上表は未執筆項目{v}を含まない（7節参照）",
     "The table above does not include the unwritten item(s) {v} (see section 7)")
_add("asm.ref_row",
     "| 参照基準 | IPA「安全なウェブサイトの作り方」, OWASP Top 10:2025, OWASP API Security Top 10:2023, OWASP ASVS, "
     "OWASP Cheat Sheet Series, NIST SP 800-63B-4, CWE Top 25, CVSS v3.1, CVSS v4.0 |",
     "| Reference standards | OWASP Top 10:2025, OWASP API Security Top 10:2023, OWASP ASVS, OWASP Cheat Sheet Series, "
     "NIST SP 800-63B-4, CWE Top 25, CVSS v3.1, CVSS v4.0 |")
_add("asm.cat_head", "| カテゴリ | 起動 | Confirmed件数 | 備考 |", "| Category | Launched | CONFIRMED count | Notes |")
_add("asm.cat_off", "| {c} | 未起動 | 0 | 統合後の最終指摘: {f} |", "| {c} | Not launched | 0 | Final findings after merging: {f} |")
_add("asm.cat_on", "| {c} | Red 1 / Blue {b} | {conf} | Red指摘{red}件（Blue判定: CONFIRMED {conf}・PLAUSIBLE {pl}・REFUTED {ref}）。統合後の最終指摘: {f} |",
     "| {c} | Red 1 / Blue {b} | {conf} | {red} Red finding(s) (Blue verdicts: CONFIRMED {conf}, PLAUSIBLE {pl}, "
     "REFUTED {ref}). Final findings after merging: {f} |")
_add("asm.cat_note",
     "Confirmed件数はBlue TeamがCONFIRMEDと判定したRed指摘の件数（統合前）である。統合（5b）により、複数カテゴリの指摘が1件の最終指摘にまとまっているため、カテゴリ別の件数の合計は5節の件数と一致しない。",
     "The CONFIRMED count is the number of Red findings that the Blue Team judged CONFIRMED (before merging). Because "
     "merging (5b) combines findings from several categories into one final finding, the sum of the counts by "
     "category does not equal the number of findings in section 5.")
_add("asm.sum_head", "| No. | 重大度 | CVSS v3.1 | CVSS v4.0 | ファイル | 概要 | 判定 |",
     "| No. | Severity | CVSS v3.1 | CVSS v4.0 | File | Summary | Verdict |")
_add("asm.design_h", "**設計方針との整合（要約）**", "**Consistency with design intent (summary)**")
_add("asm.design_head", "| 項目 | 件数 | 該当する指摘（5.N） |", "| Item | Count | Findings (5.N) |")
_add("asm.d.c1", "| 互換性の区分①（正常な利用での挙動は変えない） | {n} | {ids} |",
     "| Compatibility class ① (does not change behavior in normal use) | {n} | {ids} |")
_add("asm.d.c2", "| 互換性の区分②（APIまたはデータ形式が変わる） | {n} | {ids} |",
     "| Compatibility class ② (the API or data format changes) | {n} | {ids} |")
_add("asm.d.c3", "| 互換性の区分③（運用の変更が要る） | {n} | {ids} |",
     "| Compatibility class ③ (an operational change is required) | {n} | {ids} |")
_add("asm.d.conflict", "| 設計方針との衝突あり（設計方針に従えない。`design_conflict`有り） | {n} | {ids} |",
     "| Conflict with the design policy (the design policy cannot be followed; `design_conflict` yes) | {n} | {ids} |")
_add("asm.d.review", "| 修正案が「要検討」の指摘（コードだけでは直せず設計判断が要る。`fix_suggestion`） | {n} | {ids} |",
     "| Findings whose proposed fix is \"needs decision\" (cannot be fixed in code alone; a design decision is "
     "required. `fix_suggestion`) | {n} | {ids} |")
_add("asm.d.decision", "| 利用者判断事項 | {n} | {ids} |", "| Items for the client's decision | {n} | {ids} |")
_add("asm.d.gap", "| 食い違い: {lab} | {n} | {ids} |", "| Discrepancy: {lab} | {n} | {ids} |")
_add("asm.d.stale", "設計書が古い", "the design document is outdated")
_add("asm.d.violate", "コードが設計に反する", "the code violates the design")
_add("asm.d.unclear", "区別できない", "cannot be distinguished")
_add("asm.std_decision", "―（厳格度が標準のため5eの記録なし。設計方針に従えない場合は代替案の表を参照）",
     "— (no 5e record because the strictness is standard; where the design policy cannot be followed, see the "
     "alternatives tables)")
_add("asm.decision_para",
     "利用者判断事項は、貴社が決める必要のある事項である（設計方針に従うと脆弱性が残る場合や、修正で元の処理の意図が損なわれる場合に、どの案を採るか等）。内容は該当指摘の代替案のブロックと10節に記載する。設計書の有無は2節を参照。",
     "Items for the client's decision are matters that your organization needs to decide (for example, which option "
     "to adopt when following the design policy leaves a vulnerability in place, or when a fix would defeat the "
     "intent of the original code). They are described in the alternatives block of each affected finding and in "
     "section 10. See section 2 for whether design documents exist.")
_add("asm.multi_note", "区分の併記（{v}）は最も大きい番号の区分に1回だけ数えている。",
     "Combined classes ({v}) are counted once, under the highest-numbered class.")
_add("asm.multi_sep", "・", ", ")
_add("asm.consistency", "**CVSS整合性確認**: ", "**CVSS consistency check**: ")
_add("asm.decision_rec",
     "**判定記録**: 各指摘のメトリクス判定の証拠行・棄却した別案・レビュー要否は、2節記載の判定記録ファイルの`id`（本章の6.N）で参照できる（判定の理由文はこの章の`判定根拠`が正）。",
     "**Judgement record**: The evidence lines of each finding's metric judgements, the rejected alternatives and "
     "whether a review is needed can be looked up by `id` (6.N in this section) in the judgement record file named "
     "in section 2 (the rationale text in this section is authoritative).")
_add("asm.pl_item", "- {link}（{sev}、CVSS v3.1 {score}）: {line}", "- {link} ({sev}, CVSS v3.1 {score}): {line}")
_add("asm.pl_none", "- なし（Plausibleの指摘は無い）。", "- None (there are no PLAUSIBLE findings).")
_add("asm.unrepro_h", "**実機で再現できなかった主張**", "**Claims that could not be reproduced on a running system**")
_add("asm.unused_h", "**参照0件のコード・設定を採点した指摘**", "**Findings scored on code or settings with zero references**")
_add("asm.unused_item", "- {link}（{t}）: 現状は未使用のため実質問題なし。",
     "- {link} ({t}): unused at present, therefore of no practical impact.")
_add("asm.unused_none", "- なし（判定質問を全て満たす未使用の指摘は無い）。",
     "- None (there are no unused findings that satisfy all the decision questions).")
_add("asm.epss_status", "**EPSS・KEV（悪用状況）**: ", "**EPSS and KEV (exploitation status)**: ")
_add("asm.epss_head", "| 勧告ID | CVE | EPSS（確率） | パーセンタイル | KEV（掲載・登録日） | 根拠URL |",
     "| Advisory ID | CVE | EPSS (probability) | Percentile | KEV (listed, date added) | Evidence URLs |")
_add("asm.epss_retrieved", "取得日時: {t}、KEVカタログ版: {k}、EPSSの基準日: {e}。EPSS data from FIRST (https://www.first.org/epss/)",
     "Retrieved at: {t}, KEV catalog version: {k}, EPSS score date: {e}. EPSS data from FIRST (https://www.first.org/epss/)")
_add("asm.note_excluded", "- 件数上限で除外したID: {n}件（{ids}）", "- IDs excluded by the count limit: {n} ({ids})")
_add("asm.note_kev", "- KEV未取得: {v}", "- KEV not retrieved: {v}")
_add("asm.note_tls", "- CA証明書を切り替えて取得した: {v}", "- Retrieved with a different CA certificate: {v}")
_add("asm.by_source_item", "- [{d}]({f})（指摘見出し {h}件、統合レポート上の指摘 {u}件）",
     "- [{d}]({f}) ({h} finding heading(s), {u} finding(s) in the integrated report)")
_add("asm.by_source_none", "- 該当指摘が0件のため作成しなかった出典: ", "- Sources not created because they have no findings: ")
_add("asm.by_source_default", "出典別レポートは作成していない。", "No by-source reports were created.")
_add("asm.ops_h", "### 運用の確認依頼（データベース）", "### Operational verification requests (database)")
_add("asm.ops_intro", "リポジトリでは確かめられない事項。指摘ではなく、運用での確認をお願いするもの。",
     "Matters that cannot be verified from the repository. These are not findings; they are requests for "
     "verification in operations.")
_add("asm.ops_head", "| ID | 確認依頼 | 依頼の理由（リポジトリで見えたこと） |",
     "| ID | Verification request | Reason for the request (what was seen in the repository) |")
# EPSS/KEV table cells (section 8)
_add("ek.advisory", "勧告", "Advisory")
_add("ek.no_cve", "CVEなし（対象外）", "No CVE (out of scope)")
_add("ek.unknown", "不明（{v}）", "unknown ({v})")
_add("ek.same", "未取得（同上）", "not retrieved (same as above)")
_add("ek.na", "該当なし", "not found")
_add("ek.err", "未取得（{v}）", "not retrieved ({v})")
_add("ek.kev_yes", "掲載（{d}登録）", "listed (added {d})")
_add("ek.kev_yes_nodate", "掲載（登録日不明）", "listed (date added unknown)")
_add("ek.kev_no", "非掲載", "not listed")
_add("ek.unknown_word", "不明", "unknown")
_add("ek.none", "なし（{v}）", "none ({v})")
_add("ek.none_ids", "脆弱性IDなし", "no vulnerability IDs")
_add("ek.none_cve", "対象のCVEなし", "no applicable CVEs")
_add("ek.none_kev", "カタログに版の記載なし", "the catalog states no version")
_add("ek.none_epss", "全CVEがEPSSに該当なし", "no CVE is found in EPSS")

# report sections: (TOC label, heading) per section number; the ja anchors are the ones used before
_SECTIONS = (
    ("エグゼクティブサマリー", "エグゼクティブサマリー", "1-エグゼクティブサマリー",
     "Executive Summary", "Executive Summary"),
    ("実施メタデータ", "実施メタデータ", "2-実施メタデータ", "Audit Metadata", "Audit Metadata"),
    ("カテゴリ別実施状況", "カテゴリ別実施状況", "3-カテゴリ別実施状況", "Status by Category", "Status by Category"),
    ("指摘サマリー", "指摘サマリー", "4-指摘サマリー", "Findings Summary", "Findings Summary"),
    ("指摘詳細", "指摘詳細（重大度順）", "5-指摘詳細重大度順", "Finding Details", "Finding Details (by Severity)"),
    ("リスク分析（CVSSメトリクス詳細）", "リスク分析（CVSSメトリクス詳細）", "6-リスク分析cvssメトリクス詳細",
     "Risk Analysis (CVSS Metric Details)", "Risk Analysis (CVSS Metric Details)"),
    ("要確認事項（Plausible判定）", "要確認事項（Plausible判定）", "7-要確認事項plausible判定",
     "Items Requiring Confirmation (PLAUSIBLE Verdicts)", "Items Requiring Confirmation (PLAUSIBLE Verdicts)"),
    ("SCA（依存関係脆弱性）スキャン結果", "SCA（依存関係脆弱性）スキャン結果", "8-sca依存関係脆弱性スキャン結果",
     "SCA (Dependency Vulnerability) Scan Results", "SCA (Dependency Vulnerability) Scan Results"),
    ("自己レビュー（見落とし確認）", "自己レビュー（見落とし確認）", "9-自己レビュー見落とし確認",
     "Self-Review (Omission Check)", "Self-Review (Omission Check)"),
    ("次のアクション（推奨優先順位）", "次のアクション（推奨優先順位）", "10-次のアクション推奨優先順位",
     "Next Actions (Recommended Priority)", "Next Actions (Recommended Priority)"),
    ("出典別レポート", "出典別レポート", "11-出典別レポート", "By-Source Reports", "By-Source Reports"),
    ("本報告書に関する留意事項", "本報告書に関する留意事項", "12-本報告書に関する留意事項",
     "Notes on This Report", "Notes on This Report"),
)


def _slug(heading):
    """GitHub-style anchor (same rule as render_findings_s56.slug)."""
    text = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return text.replace(" ", "-")


def toc(lang):
    """[(TOC label, anchor)] for sections 1-12."""
    if lang == "ja":
        return tuple((t, a) for t, _, a, _, _ in _SECTIONS)
    return tuple((t, _slug("%d. %s" % (i, h))) for i, (_, _, _, t, h) in enumerate(_SECTIONS, 1))


def section_heading(n, lang):
    """'## N. <heading>' for section n of the integrated report."""
    s = _SECTIONS[n - 1]
    return "## %d. %s" % (n, s[1] if lang == "ja" else s[4])


# ---- render_html ---------------------------------------------------------------------------
_add("html.title", "セキュリティ監査報告書", "Security Audit Report")

# ---- render_by_source ----------------------------------------------------------------------
_add("bs.title", "# セキュリティ監査報告書（{d}観点）", "# Security Audit Report ({d} perspective)")
_add("bs.position", "| 本レポートの位置づけ | 統合レポート（`{u}`）から{d}の観点で根拠付けられる指摘のみを抽出し、{d}自身の構成で並べ替えた抽出版 |",
     "| Position of this report | An extract of only the findings in the integrated report (`{u}`) that are "
     "substantiated from the {d} perspective, rearranged in the structure of {d} itself |")
_add("bs.intro",
     "本レポートは、統合レポート（`{u}`）で検出した指摘のうち、**{d}の観点から根拠付けられるものだけ**を抽出し、{d}自身の構成で並べ替えたものである。他の出典も含めた全体像・実施メタデータ（解析日時・使用エージェント構成等）は統合レポートを参照のこと。",
     "This report extracts, from the findings detected in the integrated report (`{u}`), **only those substantiated "
     "from the {d} perspective**, and rearranges them in the structure of {d} itself. For the overall picture "
     "including the other sources and for the audit metadata (analysis date and time, agent configuration, etc.), "
     "refer to the integrated report.")
_add("bs.toc1", "1. [この観点でのサマリー](#1-この観点でのサマリー)", "1. [Summary from This Perspective](#1-summary-from-this-perspective)")
_add("bs.h2_text", "{g}別の指摘", "Findings by {g}")
_add("bs.toc3", "3. [SCA（依存関係脆弱性）スキャン結果](#3-sca依存関係脆弱性スキャン結果)",
     "3. [SCA (Dependency Vulnerability) Scan Results](#3-sca-dependency-vulnerability-scan-results)")
_add("bs.toc3_only", "2. [SCA（依存関係脆弱性）スキャン結果](#3-sca依存関係脆弱性スキャン結果)",
     "2. [SCA (Dependency Vulnerability) Scan Results](#3-sca-dependency-vulnerability-scan-results)")
_add("bs.h3", "## 3. SCA（依存関係脆弱性）スキャン結果", "## 3. SCA (Dependency Vulnerability) Scan Results")
_add("bs.sca_ref_with",
     "依存関係の既知脆弱性のスキャン結果と個別指摘は、統合レポートの8節とSCA観点の出典別レポート（`security-audit-report-sca.md`）を参照のこと。",
     "For the scan results for known vulnerabilities in dependencies and the individual findings, refer to section 8 "
     "of the integrated report and to the by-source report from the SCA perspective (`security-audit-report-sca.md`).")
_add("bs.sca_ref", "依存関係の既知脆弱性のスキャン結果は、統合レポートの8節を参照のこと。",
     "For the scan results for known vulnerabilities in dependencies, refer to section 8 of the integrated report.")
_add("bs.sca_items", "### 3.1 個別指摘", "### 3.1 Individual Findings")
_add("bs.sca_raw", "### 3.2 スキャンツール生出力（付録）", "### 3.2 Raw Scan Tool Output (Appendix)")
_add("bs.h1", "## 1. この観点でのサマリー", "## 1. Summary from This Perspective")
_add("bs.plausible_row", "| 要確認 (Plausible) | {n} |", "| Needs confirmation (PLAUSIBLE) | {n} |")
_add("bs.count_note", "件数は本レポートの指摘見出し（見出しレベル4）の数である。",
     "The counts are the number of finding headings (heading level 4) in this report.")
_add("bs.count_multi", "1件の指摘が複数のグループに属する場合は、グループごとに数えている（重複を含む）。",
     " A finding that belongs to several groups is counted once per group (duplicates included).")
_add("bs.links", "統合レポート・他の出典別レポートへのリンク: [統合レポート]({u}){o}",
     "Links to the integrated report and the other by-source reports: [Integrated report]({u}){o}")
_add("bs.f.file", "| ファイル | {v} |", "| File | {v} |")
_add("bs.f.verdict", "| 判定 | {v} |", "| Verdict | {v} |")
_add("bs.f.cvss", "| {k} | {s}（{sev}） / ベクター: `{vec}` |", "| {k} | {s} ({sev}) / Vector: `{vec}` |")
_add("bs.f.num_label", "統合レポート上の番号", "Number in the integrated report")
_add("bs.f.num", "| 統合レポート上の番号 | 5.{n}（CVSSメトリクス単位の判定根拠は統合レポート6.{n}） |",
     "| Number in the integrated report | 5.{n} (rationale per CVSS metric in section 6.{n} of the integrated report) |")
_add("bs.f.cit", "| この出典での根拠 | {v} |", "| Basis in this source | {v} |")
_add("bs.f.compat", "| 互換性の区分 | {v} |", "| Compatibility class | {v} |")
_add("bs.f.design", "| 設計方針との整合 | {v} |", "| Consistency with design intent | {v} |")
_add("bs.f.exploit", "| 悪用状況（EPSS/KEV） | {v} |", "| Exploitation status (EPSS/KEV) | {v} |")
_add("bs.sca_summary", "EPSS・KEV（悪用状況）: {v}。", "EPSS and KEV (exploitation status): {v}.")
_add("bs.sca_dates", "取得日時 {t}、KEVカタログ版 {k}、EPSSの基準日 {e}。",
     "Retrieved at {t}, KEV catalog version {k}, EPSS score date {e}.")
_add("bs.sca_see", "勧告ごとの値は統合レポート8節を参照。", "For the values per advisory, see section 8 of the integrated report.")
_add("bs.ipa_suffix", "（IPA）", " (IPA)")
_add("bs.cwe_aux", "（Top 25外・補助）", " (outside the Top 25; supplementary)")
_add("bs.stdout_head", "## 出典別レポート（統合レポートの末尾に貼る）",
     "## By-source reports (paste at the end of the integrated report)")
_add("bs.unmapped_h", "**OWASP Top 10:2025のカテゴリに対応しない指摘**",
     "**Findings not mapped to an OWASP Top 10:2025 category**")
_add("bs.unmapped_intro", "CWEが対応表（references/sources/owasp-top10-2025.md）に無いため、カテゴリを付けていない指摘である。",
     "These findings have no category because none of their CWEs is in the mapping table "
     "(references/sources/owasp-top10-2025.md).")
_add("bs.unmapped_item", "- 5.{n} [{sev}] {t}（{c}）", "- 5.{n} [{sev}] {t} ({c})")
_add("bs.unmapped_h.OWASP_API", "**OWASP API Security Top 10:2023のリスクに対応しない指摘**",
     "**Findings not mapped to an OWASP API Security Top 10:2023 risk**")
_add("bs.unmapped_intro.OWASP_API",
     "CWEが対応表（references/sources/owasp-api-top10-2023.md）に無いため、リスクを付けていない指摘である。",
     "These findings have no risk because none of their CWEs is in the mapping table "
     "(references/sources/owasp-api-top10-2023.md).")
_add("bs.unmapped_h.NIST_800_63B", "**NIST SP 800-63B-4の節に対応しない指摘（認証・セッション管理）**",
     "**Findings not mapped to a NIST SP 800-63B-4 section (Authentication / Session Management)**")
_add("bs.unmapped_intro.NIST_800_63B",
     "認証・セッション管理のカテゴリの指摘のうち、CWEが対応表（references/sources/nist-sp800-63b-4.md）に無いため、節を付けていない指摘である。",
     "These findings of the Authentication and Session Management categories have no section because none of their "
     "CWEs is in the mapping table (references/sources/nist-sp800-63b-4.md).")
_add("bs.unmapped_nocwe", "CWEなし", "no CWE")
# group heading word per source (template table "{{group_heading}}")
_add("bs.g.IPA", "脆弱性名", "Vulnerability Name")
_add("bs.g.OWASP_TOP10", "カテゴリ", "Category")
_add("bs.g.OWASP_API", "リスク", "Risk")
_add("bs.g.NIST_800_63B", "節", "Section")
_add("bs.g.OWASP_ASVS", "章番号", "Chapter")
_add("bs.g.OWASP_CheatSheet", "シート名", "Cheat Sheet")
_add("bs.g.CWE", "CWE番号", "CWE Number")
_add("bs.g.ISM", "管理策ID", "Control ID")

# report sources: (type, slug, ja display, en display, in ja, in en, HTML tab label)
SOURCES = (
    ("IPA", "ipa", "IPA「安全なウェブサイトの作り方」", None, "IPA"),
    ("OWASP_TOP10", "owasp-top10", "OWASP Top 10:2025", "OWASP Top 10:2025", "OWASP Top 10"),
    ("OWASP_API", "owasp-api", "OWASP API Security Top 10:2023", "OWASP API Security Top 10:2023", "OWASP API"),
    ("OWASP_ASVS", "owasp-asvs", "OWASP ASVS", "OWASP ASVS", "OWASP ASVS"),
    ("OWASP_CheatSheet", "owasp-cheatsheets", "OWASP Cheat Sheet Series", "OWASP Cheat Sheet Series", "OWASP Cheat Sheet"),
    ("NIST_800_63B", "nist-800-63b", "NIST SP 800-63B-4", "NIST SP 800-63B-4", "NIST SP 800-63B"),
    ("CWE", "cwe-top25", "CWE", "CWE", "CWE"),
    ("ISM", "ism", "ISM（Information Security Manual）データベースの管理策",
     "ISM (Information Security Manual) database controls", "ISM"),
    ("SCA", "sca", "SCA（依存関係の既知脆弱性）", "SCA (known vulnerabilities in dependencies)", "SCA"),
)
# the short display names used in section 11 of the integrated report (assemble_report.py)
SOURCE_SHORT = {"ja": {"ISM": "ISM（データベースの管理策）"}, "en": {"ISM": "ISM (database controls)"}}


def sources(lang):
    """[(type, slug, display)] of the sources a report in lang includes (en: no IPA)."""
    return [(t, s, ja if lang == "ja" else en) for t, s, ja, en, _ in SOURCES if (ja if lang == "ja" else en)]


def source_short(t, lang):
    for tt, _, ja, en, _ in SOURCES:
        if tt == t:
            return SOURCE_SHORT[lang].get(t, ja if lang == "ja" else en)
    return t


def html_tabs(lang):
    """[[key, label]] for the HTML source filter buttons; the first is all findings."""
    return [["all", "統合" if lang == "ja" else "All"]] + [
        [t, lab] for t, _, ja, en, lab in SOURCES if (ja if lang == "ja" else en)]


def source_in(t, lang):
    return any(tt == t for tt, _, _ in sources(lang))


# ---- categories (references/checklists/principles.md) --------------------------------------
CATEGORIES = {
    1: ("入力値検証", "Input Validation"),
    2: ("認証", "Authentication"),
    3: ("セッション管理", "Session Management"),
    4: ("アクセス制御・認可", "Access Control / Authorization"),
    5: ("データベース", "Database"),
    6: ("暗号・秘密情報管理", "Cryptography & Secrets Management"),
    7: ("エラー処理・ログ", "Error Handling & Logging"),
    8: ("通信・セキュリティ設定", "Transport & Configuration"),
    9: ("ファイルアップロード・ファイル操作", "File Handling"),
    10: ("依存関係管理", "Dependency / SCA"),
    11: ("ビジネスロジック・API設計", "Business Logic & API"),
}
_CAT_KEY = {}
for _i, _names in CATEGORIES.items():
    for _n in _names:
        _CAT_KEY[_n.casefold()] = _i


def category_number(name):
    """Category number for a ja or en category name, also in the heading form "<ja> (<en>)" (None if unknown)."""
    n = str(name).strip()
    i = _CAT_KEY.get(n.casefold())
    m = re.match(r"^(.*?) \((.+)\)$", n) if i is None else None
    return (_CAT_KEY.get(m.group(1).casefold()) or _CAT_KEY.get(m.group(2).casefold())) if m else i


def category_name(name, lang):
    """Display name of a category. ja: unchanged (the name as recorded, so saved runs replay byte for byte);
    en: the English name when the category is known, else unchanged."""
    i = category_number(name) if lang == "en" else None
    return CATEGORIES[i][1] if i else name


def category_matches(name, i):
    """True when a recorded category name denotes category number i."""
    return category_number(name) == i


def categories(lang, path=None):
    """[(number, display name, names that match)] in principles.md order.

    principles.md headings are '## N. <name>' or '## N. <ja name> (<en name>)'."""
    path = path or os.path.join(HERE, "..", "references", "checklists", "principles.md")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    out = []
    for m in re.finditer(r"^## (\d+)\. (.+?)\s*$", text, re.M):
        i, head = int(m.group(1)), m.group(2)
        p = re.match(r"^(.*?) \((.+)\)$", head)
        parsed = {head} | ({p.group(1), p.group(2)} if p else set())
        if i in CATEGORIES:
            names = set(CATEGORIES[i]) | parsed
            disp = CATEGORIES[i][0 if lang == "ja" else 1]
        else:
            names, disp = parsed, (p.group(1) if p and lang == "ja" else p.group(2) if p else head)
        out.append((i, disp, {n.casefold() for n in names}))
    return out


# ---- OWASP Top 10:2025 (references/sources/owasp-top10-2025.md) ----------------------------
TOP10_PATH = os.path.join(HERE, "..", "references", "sources", "owasp-top10-2025.md")
TOP10_ROW = re.compile(r"^\|\s*(A(\d{2}))(?::2025)?\s*\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|", re.M)


def load_top10(path=None):
    """[(id 'A01', name, {CWE numbers})] in A01..A10 order; [] when the file does not exist."""
    path = path or TOP10_PATH
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        text = f.read()
    rows = {}
    for m in TOP10_ROW.finditer(text):
        cwes = {int(x) for x in re.findall(r"CWE-(\d+)", m.group(4))}
        if cwes:
            rows.setdefault(m.group(1), (m.group(1), m.group(3), set()))[2].update(cwes)
    return [rows[k] for k in sorted(rows)]


def top10_citation(row):
    return "%s:2025 %s" % (row[0], row[1])


def top10_tags(cwes, table):
    """OWASP_TOP10 tags for a finding's CWEs ('CWE-79' strings or ints); [] when none is mapped."""
    nums = set()
    for c in cwes or []:
        m = re.fullmatch(r"(?:CWE-)?(\d+)", str(c).strip())
        if m:
            nums.add(int(m.group(1)))
    return [{"type": "OWASP_TOP10", "citation": top10_citation(r)} for r in table if r[2] & nums]


# ---- OWASP API Security Top 10:2023 and NIST SP 800-63B-4 (tags assigned by script) ---------
# normpath: without "scripts/.." the long names stay under the Windows MAX_PATH in deep checkouts
API_PATH = os.path.normpath(os.path.join(HERE, "..", "references", "sources", "owasp-api-top10-2023.md"))
NIST_PATH = os.path.normpath(os.path.join(HERE, "..", "references", "sources", "nist-sp800-63b-4.md"))
API_ROW = re.compile(r"^\|\s*(API(\d{1,2}))(?::2023)?\s*\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|", re.M)
NIST_ROW = re.compile(r"^\|\s*§?(\d+(?:\.\d+)*)\s*\|\s*([^|]+?)\s*\|\s*([^|]*?CWE-\d+[^|]*?)\s*\|", re.M)
API_CATEGORY = 11  # Business Logic & API (principles.md)
NIST_CATEGORIES = (2, 3)  # Authentication, Session Management


def _read(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return f.read()


def load_api(path=None):
    """[(id 'API1', name, {CWE numbers})] in API1..API10 order (risks without CWEs left out); [] when no file."""
    text = _read(path or API_PATH)
    rows = {}
    for m in API_ROW.finditer(text or ""):
        cwes = {int(x) for x in re.findall(r"CWE-(\d+)", m.group(4))}
        if cwes:
            rows.setdefault(int(m.group(2)), (m.group(1), m.group(3), set()))[2].update(cwes)
    return [rows[k] for k in sorted(rows)]


def api_citation(row):
    return "%s:2023 %s" % (row[0], row[1])


def load_nist(path=None):
    """[(section '3.1.1.2', title, {CWE numbers})] from the "CWE mapping" table, in table order; [] when no file."""
    text = _read(path or NIST_PATH) or ""
    i = text.find("## CWE mapping")
    rows = collections.OrderedDict()
    for m in NIST_ROW.finditer(text[i:] if i >= 0 else ""):
        rows.setdefault(m.group(1), (m.group(1), m.group(2), set()))[2].update(
            int(x) for x in re.findall(r"CWE-(\d+)", m.group(3)))
    return list(rows.values())


def nist_citation(row):
    return "§%s %s" % (row[0], row[1])


def _cwe_nums(cwes):
    nums = set()
    for c in cwes or []:
        m = re.fullmatch(r"(?:CWE-)?(\d+)", str(c).strip())
        if m:
            nums.add(int(m.group(1)))
    return nums


def recorded_category(name):
    """Category number of a recorded category name; also "<name> / <subcategory>" (the part before " / ")."""
    i = category_number(name)
    if i is None and " / " in str(name):
        i = category_number(str(name).split(" / ", 1)[0])
    return i


def api_exposed(recs):
    """True when the target is taken to expose an HTTP API: at least one finding in Business Logic & API.

    The pipeline has no route detection (detect_stack reports languages and DB use only), so this is the rule
    documented in references/sources/owasp-api-top10-2023.md."""
    return any(recorded_category(c) == API_CATEGORY for r in recs for c in r.get("categories") or [])


def api_tags(cwes, table, exposed=True):
    """OWASP_API tags for a finding's CWEs; [] when the target exposes no HTTP API or no risk is mapped."""
    nums = _cwe_nums(cwes) if exposed else set()
    return [{"type": "OWASP_API", "citation": api_citation(r)} for r in table if r[2] & nums]


def nist_applies(rec):
    return any(recorded_category(c) in NIST_CATEGORIES for c in rec.get("categories") or [])


def nist_tags(rec, table):
    """NIST_800_63B tags for a finding (Authentication / Session Management categories only)."""
    nums = _cwe_nums(rec.get("cwe")) if nist_applies(rec) else set()
    return [{"type": "NIST_800_63B", "citation": nist_citation(r)} for r in table if r[2] & nums]


# ---- lookup and language setting -----------------------------------------------------------
def T(key, lang, **fmt):
    """Fixed report text for key in lang ('ja' or 'en'), formatted with fmt when given."""
    if lang not in LANGS:
        raise ValueError("report language must be ja or en, not %r" % (lang,))
    s = S[key][lang]
    return s.format(**fmt) if fmt else s


def report_lang(work_dir=None, cli_value=None):
    """--lang if given, else "report_lang" in WORK/run-config.json, else "en"."""
    if cli_value:
        if cli_value not in LANGS:
            raise ValueError("--lang must be ja or en, not %r" % (cli_value,))
        return cli_value
    if work_dir:
        p = os.path.join(work_dir, "run-config.json")
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                v = json.load(f).get("report_lang")
            if v in LANGS:
                return v
            if v is not None:
                raise ValueError("%s: report_lang must be ja or en, not %r" % (p, v))
    return DEFAULT_LANG


# ---- display of machine values written by agents ---------------------------------------------
# Machine fields stay canonical (enums.py); these turn them into the report language's words at render time.
DISPLAY_VALUES = ("verified", "needs-re-review", "needs-decision")  # audit verdict, start of fix_suggestion
PROSE_VALUES = ("needs-re-review", "needs-decision")  # hyphenated values that never occur as ja prose words
# plain English check values that agents (WRITER's audit evidence and notes) also write into ja prose
# ("node --check が pass で", "結果は unknown/not performed である"); replaced only next to Japanese text, outside code
PROSE_WORDS = ("unknown/not performed", "not performed", "unknown", "verified", "pass", "fail")
_WORD_EDGE = r"A-Za-z0-9_/.`'\"-"


def _prose_words(text):
    """ja: PROSE_WORDS next to Japanese text (after at most one space) become their words; fenced code blocks and
    inline code spans are left unchanged ("（例: unknown host）" stays, "が pass で" -> "が合格で")."""
    def words(seg):
        for v in PROSE_WORDS:
            w = T("val." + v, "ja")
            # an English gloss after Japanese text goes ("未実施(unknown/not performed)" -> "未実施")
            seg = re.sub(r"(?<=%s) ?[（(]\s*`?%s`?\s*[）)]" % (JP_CHARS.pattern, re.escape(v)), "", seg)
            pat = r"( ?)(?<![%s])%s(?![%s])( ?)" % (_WORD_EDGE, re.escape(v), _WORD_EDGE)

            def sub(m, w=w):
                before, after = m.string[m.start() - 1:m.start()], m.string[m.end():m.end() + 1]
                jb, ja = bool(JP_CHARS.match(before or "x")), bool(JP_CHARS.match(after or "x"))
                cell = m.group(1) and m.group(2) and before == "|" and after == "|"  # a cell holding only the value
                if not (cell or jb or ja):
                    return m.group(0)
                # a space that only separated the value from Japanese text goes too
                return ("" if jb else m.group(1)) + w + ("" if ja else m.group(2))
            seg = re.sub(pat, sub, seg)
        return seg
    if text.strip() in PROSE_WORDS:  # a whole value on its own (an HTML table cell of the alternatives)
        return T("val." + text.strip(), "ja")
    out = []
    for i, block in enumerate(re.split(r"(^```[^\n]*\n.*?^```[^\n]*$)", text, flags=re.M | re.S)):
        if i % 2:
            out.append(block)
            continue
        out.append("".join(p if j % 2 else words(p) for j, p in enumerate(re.split(r"(`[^`\n]*`)", block))))
    return "".join(out)


def _lead_re():
    from enums import ALIASES
    alts = sorted({a for c in DISPLAY_VALUES for a in (c,) + ALIASES.get(c, ())}, key=len, reverse=True)
    return re.compile(r"^(\s*)(%s)(?=$|[\s:：(（,、。])" % "|".join(re.escape(a) for a in alts))


def display_value(text, lang):
    """A machine field shown in a report (fix_audit_verdict, a needs-decision fix_suggestion): a leading canonical
    value of DISPLAY_VALUES, or one of its enums.py aliases, becomes its word in lang (ja `needs-decision: x` ->
    `要検討: x`, `verified` -> `検証済み`); the rest of the text is kept. Other text (a diff) is returned unchanged."""
    if not isinstance(text, str):
        return text
    from enums import canon
    return _lead_re().sub(lambda m: m.group(1) + T("val." + canon(m.group(2)), lang), text, count=1)


def display_method(text, lang):
    """fix_audit_method: the method names quoted in the instructions (English) become the names of lang."""
    if not isinstance(text, str):
        return text
    other = "en" if lang == "ja" else "ja"
    for k in ("method.blue", "method.self", "method.audit"):
        text = text.replace(T(k, other), T(k, lang))
    return text


def display_evidence(text, lang):
    """fix_audit_evidence: the three checks recorded as `pass`/`fail` (fix-audit-strictness.md) after a colon become
    合格/不合格 in ja ("構文妥当性: pass" -> "構文妥当性: 合格"); unchanged in en."""
    if lang != "ja" or not isinstance(text, str):
        return text
    return re.sub(r"([:：]\s*)(pass|fail)(?![A-Za-z0-9_-])",lambda m: m.group(1) + T("val." + m.group(2), lang), text)


def localize_text(text, lang):
    """Report text (whole rendered sections, by-source files, HTML fields): the mask token of the other language
    becomes T("mask", lang) (`<masked>` from SYNTH packets and the work files shows as `<マスク>` in ja), and in ja
    the hyphenated machine values of PROSE_VALUES become their words (`要検討（needs-decision）` -> `要検討`,
    `needs-decision` -> `要検討`)."""
    if not isinstance(text, str):
        return text
    other = T("mask", "en" if lang == "ja" else "ja")
    text = text.replace(other, T("mask", lang))
    if lang == "ja":
        for v in PROSE_VALUES:
            w = T("val." + v, lang)
            text = re.sub(r"%s\s?[（(]\s*`?%s`?\s*[）)]" % (re.escape(w), re.escape(v)), w, text)
            # a space that only separated the value from Japanese text goes too ("が needs-decision で" -> "が要検討で")
            text = re.sub(r"(?:(?<=%s) )?(?<![A-Za-z0-9_-])%s(?![A-Za-z0-9_-])(?: (?=%s))?"
                          % (JP_CHARS.pattern, re.escape(v), JP_CHARS.pattern), w, text)
        text = _prose_words(text)
    return text


def epss_status(status, ek, lang):
    """The part after "EPSS/KEV: " of the status line, in lang. A line in the other language (run_sca_scan.sh run
    without SCA_REPORT_LANG and away from work/run-config.json writes en) is made again in lang: from epss-kev.json
    (ek) with fetch_epss_kev.status_line, else, for a skip line of run_sca_scan.py, from its SKIP_TEXT. Otherwise
    (or when it cannot be made again) status is returned unchanged."""
    if not status or bool(JP_CHARS.search(status)) == (lang == "ja"):
        return status
    other = "en" if lang == "ja" else "ja"
    if ek and ek.get("entries") is not None and ek.get("sources"):
        try:
            import fetch_epss_kev
            return fetch_epss_kev.status_line(ek, lang).split("EPSS/KEV: ", 1)[1]
        except (KeyError, TypeError, ImportError, IndexError):
            pass
    try:
        from run_sca_scan import SKIP_TEXT
    except ImportError:
        return status
    head = "EPSS/KEV: "
    for k, why in SKIP_TEXT[other].items():
        if k == "line":
            continue
        pat = re.escape(SKIP_TEXT[other]["line"][len(head):].format(why=why)).replace(re.escape("{rc}"), r"(\d+)")
        m = re.fullmatch(pat, status.strip().rstrip("。."))
        if m:
            w = SKIP_TEXT[lang][k].format(rc=m.group(1)) if m.groups() else SKIP_TEXT[lang][k]
            return SKIP_TEXT[lang]["line"][len(head):].format(why=w)
    return status


def add_lang_arg(ap):
    ap.add_argument("--lang", choices=LANGS,
                    help="report language (default: report_lang in WORK/run-config.json, else en)")


def japanese_lines(text):
    """[(line number, line)] of lines with Japanese characters (for checking en output)."""
    return [(i, l) for i, l in enumerate(text.split("\n"), 1) if JP_CHARS.search(l)]


def self_test():
    import tempfile
    for k, v in S.items():
        assert set(v) == set(LANGS), k
        assert not JP_CHARS.search(v["en"]), (k, v["en"])
        assert set(re.findall(r"\{(\w+)\}", v["ja"])) == set(re.findall(r"\{(\w+)\}", v["en"])), k
        assert v["ja"].count("%s") == v["en"].count("%s"), k
    assert T("cover.date", "ja", v="d") == "| 作成日 | d |" and T("cover.date", "en", v="d") == "| Date of issue | d |"
    assert T("bf.note", "ja") % "5.1" == "(5.1の修正案に統合済み。本diffは単独で適用する場合の参考)"
    try:
        T("dash", "fr")
        raise AssertionError("bad lang accepted")
    except ValueError:
        pass
    assert toc("ja")[4] == ("指摘詳細", "5-指摘詳細重大度順")
    assert toc("en")[4] == ("Finding Details", "5-finding-details-by-severity"), toc("en")[4]
    assert toc("en")[7][1] == "8-sca-dependency-vulnerability-scan-results"
    assert all(_slug("%d. %s" % (i, s[1])) == s[2] for i, s in enumerate(_SECTIONS, 1))
    assert section_heading(5, "ja") == "## 5. 指摘詳細（重大度順）"
    assert [t for t, _, _ in sources("en")][0] == "OWASP_TOP10" and not source_in("IPA", "en") and source_in("IPA", "ja")
    assert [t for t, _ in html_tabs("ja")][:4] == ["all", "IPA", "OWASP_TOP10", "OWASP_API"] and html_tabs("en")[1][0] == "OWASP_TOP10"
    assert source_in("NIST_800_63B", "en") and source_in("OWASP_API", "ja")
    assert category_name("認証", "en") == "Authentication" and category_name("authentication", "ja") == "authentication"
    assert category_name("other", "en") == "other" and category_name("認証 (Authentication)", "en") == "Authentication"
    assert category_name("認証 (Authentication)", "ja") == "認証 (Authentication)" and category_matches("Authentication", 2)
    with tempfile.TemporaryDirectory() as d:
        for head in ("## 1. 入力値検証 (Input Validation)\n## 2. Authentication\n## 12. New Thing\n",):
            p = os.path.join(d, "p.md")
            with open(p, "w", encoding="utf-8") as f:
                f.write("# x\n" + head)
            c = categories("en", p)
            assert [(i, n) for i, n, _ in c] == [(1, "Input Validation"), (2, "Authentication"), (12, "New Thing")], c
            assert "入力値検証" in c[0][2] and "認証" in c[1][2] and categories("ja", p)[0][1] == "入力値検証"
        t10 = os.path.join(d, "top10.md")
        with open(t10, "w", encoding="utf-8") as f:
            f.write("| ID | Name | Mapped CWEs |\n| --- | --- | --- |\n| A01 | Broken Access Control | CWE-22, CWE-862 |\n"
                    "| A05:2025 | Injection | CWE-79, CWE-89 |\n| A10 | Mishandling of Exceptional Conditions | |\n")
        tab = load_top10(t10)
        assert [r[0] for r in tab] == ["A01", "A05"] and tab[1][2] == {79, 89}, tab
        assert top10_tags(["CWE-89", "CWE-862"], tab) == [
            {"type": "OWASP_TOP10", "citation": "A01:2025 Broken Access Control"},
            {"type": "OWASP_TOP10", "citation": "A05:2025 Injection"}]
        assert top10_tags(["CWE-1"], tab) == [] and load_top10(os.path.join(d, "missing.md")) == []
        ap = os.path.join(d, "api.md")
        with open(ap, "w", encoding="utf-8") as f:
            f.write("| ID | Name | Mapped CWEs |\n| --- | --- | --- |\n| API1 | Broken Object Level Authorization | CWE-285, CWE-639 |\n"
                    "| API6 | Unrestricted Access to Sensitive Business Flows | (none listed) |\n| API10 | Unsafe Consumption of APIs | CWE-20 |\n")
        at = load_api(ap)
        assert [r[0] for r in at] == ["API1", "API10"] and at[0][2] == {285, 639}, at
        assert api_tags(["CWE-639", "CWE-20"], at) == [
            {"type": "OWASP_API", "citation": "API1:2023 Broken Object Level Authorization"},
            {"type": "OWASP_API", "citation": "API10:2023 Unsafe Consumption of APIs"}]
        assert api_tags(["CWE-639"], at, exposed=False) == [] and load_api(os.path.join(d, "missing.md")) == []
        assert api_exposed([{"categories": ["Business Logic & API"]}]) and api_exposed([{"categories": ["ビジネスロジック・API設計"]}])
        assert not api_exposed([{"categories": ["Access Control / Authorization"]}, {}])
        npth = os.path.join(d, "nist.md")
        with open(npth, "w", encoding="utf-8") as f:
            f.write("| Section | Title | What |\n| --- | --- | --- |\n| §5.2 | Reauthentication | timeouts CWE-1 |\n## CWE mapping\n"
                    "| Section | Title | Mapped CWEs |\n| --- | --- | --- |\n| §3.2.2 | Rate Limiting (Throttling) | CWE-307 |\n"
                    "| §5.2 | Reauthentication | CWE-613 |\n")
        nt = load_nist(npth)
        assert nt == [("3.2.2", "Rate Limiting (Throttling)", {307}), ("5.2", "Reauthentication", {613})], nt
        assert nist_tags({"categories": ["認証 / 試行回数制限なし"], "cwe": ["CWE-307"]}, nt) == [
            {"type": "NIST_800_63B", "citation": "§3.2.2 Rate Limiting (Throttling)"}]
        assert nist_tags({"categories": ["Session Management"], "cwe": ["CWE-613", "CWE-307"]}, nt)[1]["citation"] == "§5.2 Reauthentication"
        assert nist_tags({"categories": ["Cryptography & Secrets Management"], "cwe": ["CWE-307"]}, nt) == []
        # the real tables
        assert [r[0] for r in load_api()] == ["API%d" % i for i in (1, 2, 3, 4, 5, 7, 8, 9, 10)], load_api()
        assert [r[0] for r in load_nist()][:3] == ["2.2", "3.1.1.2", "3.2.2"] and len(load_nist()) == 9, load_nist()
        assert report_lang(d, None) == "en" and report_lang(d, "ja") == "ja"
        with open(os.path.join(d, "run-config.json"), "w", encoding="utf-8") as f:
            json.dump({"report_lang": "ja"}, f)
        assert report_lang(d, None) == "ja" and report_lang(d, "en") == "en"
        with open(os.path.join(d, "run-config.json"), "w", encoding="utf-8") as f:
            json.dump({"report_lang": "de"}, f)
        try:
            report_lang(d, None)
            raise AssertionError("bad run-config accepted")
        except ValueError:
            pass
    assert japanese_lines("a\n要約\nb") == [(2, "要約")] and not japanese_lines("① (x) — y")
    # machine values shown in reports (ja display words; en keeps the canonical value)
    for v, w in (("verified", "検証済み"), ("needs-re-review", "要再検討"), ("needs-decision", "要検討")):
        assert display_value(v, "ja") == w and display_value(v, "en") == v, v
    assert display_value("needs-decision: 仕様が不明", "ja") == "要検討: 仕様が不明"
    assert display_value("needs-decision（理由）", "ja") == "要検討（理由）"
    assert display_value("needs decision: x", "ja") == "要検討: x" and display_value("要検討（x）", "ja") == "要検討（x）"
    assert display_value("検証済み", "ja") == "検証済み" and display_value("要再検討（x）", "ja") == "要再検討（x）"
    assert display_value("--- a/x\n+++ b/x\n needs-decision", "ja") == "--- a/x\n+++ b/x\n needs-decision"
    assert display_value("verifiedness", "ja") == "verifiedness" and display_value("needs-decision: x", "en") == "needs-decision: x"
    assert display_evidence("構文妥当性: pass（x）。整合性：fail。passed", "ja") == "構文妥当性: 合格（x）。整合性：不合格。passed"
    assert display_evidence("Syntax: pass", "en") == "Syntax: pass"
    assert display_method("Self-check by the Arbiter (5c composite diff)", "ja") == "Arbiterによるセルフチェック（5c合成diff）"
    assert display_method("Enhanced verification by Blue Team (x)", "ja") == "Blue Teamによる強化検証 (x)"
    assert display_method("Blue Teamによる強化検証", "en") == "Enhanced verification by Blue Team"
    assert display_method("Arbiterによる自己検証（5c合成diff）", "ja") == "Arbiterによる自己検証（5c合成diff）"
    assert localize_text("値 <masked> と <マスク>", "ja") == "値 <マスク> と <マスク>"
    assert localize_text("value <マスク>", "en") == "value <masked>"
    assert localize_text("修正案が needs-decision（仕様判断が必要）で", "ja") == "修正案が要検討（仕様判断が必要）で"
    assert localize_text("修正案は要検討（needs-decision）であり、x-needs-decision と needs-re-review", "ja") == \
        "修正案は要検討であり、x-needs-decision と要再検討"
    assert localize_text("本指摘は needs-decision である。`needs-decision` / F1 needs-decision 1", "ja") == \
        "本指摘は要検討である。`要検討` / F1 要検討 1"
    assert localize_text("needs-decision and <masked>", "en") == "needs-decision and <masked>"
    assert localize_text("node --check が pass で、当初 fail（x）。結果は unknown/not performed である", "ja") == \
        "node --check が合格で、当初不合格（x）。結果は不明・未実施である"
    assert localize_text("（例: unknown host）、`pass` と pass_rate、意図は unknown。", "ja") == \
        "（例: unknown host）、`pass` と pass_rate、意図は不明。"
    assert localize_text("説明\n```diff\n+ // 検証 pass する\n```\n検査は fail", "ja") == \
        "説明\n```diff\n+ // 検証 pass する\n```\n検査は不合格"
    assert localize_text("| 案A | unknown/not performed | 中 |\n| x | unknown host |", "ja") == \
        "| 案A | 不明・未実施 | 中 |\n| x | unknown host |"
    assert localize_text("確認は未実施(unknown/not performed)。判定は合格（pass）", "ja") == "確認は未実施。判定は合格"
    assert localize_text("unknown/not performed", "ja") == "不明・未実施" and localize_text("unknown", "en") == "unknown"
    assert localize_text("node --check が pass で", "en") == "node --check が pass で"
    # EPSS/KEV status line in the other language (run_sca_scan.sh without SCA_REPORT_LANG) is made again
    ek = {"entries": [{"status": "ok", "error": None, "items": [
        {"cve": "CVE-1", "epss_status": "ok", "epss_error": None, "kev": False}]}],
        "sources": {"kev": {"error": None}, "id_limit": {"note": None}}}
    assert epss_status("retrieved (1 CVE(s), KEV-listed 0)", ek, "ja") == "取得済み（CVE 1件、KEV掲載 0件）"
    assert epss_status("取得済み（CVE 1件、KEV掲載 0件）", ek, "ja") == "取得済み（CVE 1件、KEV掲載 0件）"
    assert epss_status("取得済み（CVE 1件、KEV掲載 0件）", ek, "en") == "retrieved (1 CVE(s), KEV-listed 0)"
    assert epss_status("not retrieved (reason: skipped with SCA_EPSS_KEV=0)", None, "ja") == "未取得（理由: SCA_EPSS_KEV=0 で省略）"
    assert epss_status("not retrieved (reason: fetch_epss_kev.py failed (exit code 3))", None, "ja") == \
        "未取得（理由: fetch_epss_kev.py が失敗（終了コード3））"
    assert epss_status("未取得（理由: SCA未実施）", None, "en") == "not retrieved (reason: SCA not performed)"
    assert epss_status("something else", None, "ja") == "something else" and epss_status(None, ek, "ja") is None
    print("self-test OK")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    print(__doc__)
    sys.exit(2)
