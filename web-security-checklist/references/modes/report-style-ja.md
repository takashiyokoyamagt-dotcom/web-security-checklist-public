# Report style: Japanese (report_lang ja)

Read this file only when `report_lang` is `ja` (mode 3 step 5, gate G5; `references/modes/mode3-report.md`). For `en`, read `references/modes/report-style-en.md` instead, not this file.
The rules below are the Japanese-specific writing and presentation rules that were in the templates and in `mode3-html.md` before the English edition. They are kept verbatim (in Japanese) because they govern Japanese text. Apply them to all report prose (Arbiter prose in the JSON of prose, WRITER fields, CVSS rationale, SYNTH notes quoted in the report) and to the HTML version. The writing-style supplement for the finding fields is `references/pipeline/finding-5d-notes.md` 5d supplement (style).

## 1. Report as a whole (from assets/templates/ja/report_template.md)

> 本テンプレートは「日本の大手企業間の取引でも提出できる、厳格な監査報告書」としての体裁を前提にしている。
> 表紙情報・改訂履歴・目次・番号体系（1. / 1.1 のような通し番号）・罫線ベースの表組みを備え、
> 無意味な装飾（絵文字、過剰な色使い、口語的な前置き）は入れないこと。指摘本文の文体は「である調」で統一する。

## 2. By-source reports (from assets/templates/ja/report_template_by_source.md)

> 本テンプレートも統合レポートと同じく「日本の大手企業間の取引でも提出できる、厳格な監査報告書」の
> 体裁（表紙情報・目次・番号体系・罫線ベースの表組み、装飾を排した文体）を前提にする。
> 文体は「である調」で統一する。

## 3. Plain-language explanation (from assets/templates/ja/report_template_details.md, section 5)

> 専門用語・エンジニア経験を前提とせず、「何が起こりうるか」「なぜ問題か」をビジネス上の
> 影響（情報漏えい、改ざん、なりすまし等）の言葉で説明する。1〜3文程度。平易に書くが文末は
> である調にする（例:「〜を盗み見できる」「〜のおそれがある」）。

## 4. HTML version (from references/modes/mode3-html.md)

> **見た目の方針（日本の大手企業間の取引でも提出できる、厳格な監査報告書であること）**

The color, layout and structure rules that follow that heading are language-independent and stay in `references/modes/mode3-html.md`.

## 5. Classification and fixed wording

- 機密区分: 表紙の「機密区分」は「社外秘」とする（`assemble_report.py`・`render_by_source.py`・HTMLの表紙が固定の文言で書く。mode3-html.md「機密区分「社外秘」を罫線表で表示」）。
- 固定の文言（見出し・表の列名・「衝突あり（設計方針に従えない。代替案は下記）」「衝突なし（設計方針に従う）」・「（未使用・実質問題なし）」等）はスクリプトが `scripts/report_i18n.py` の ja の表から書く。文章側で言い換えない。

## 6. 用字用語

No separate 用字用語 (orthography and terminology) table existed before the English edition. Follow the terms used by the fixed wording of `scripts/report_i18n.py` (ja) and by `assets/templates/ja/report_template.md` (e.g. 指摘, 修正案, 互換性の区分, 設計方針との整合, 利用者判断事項, 要検討, 要再検討), and keep one notation per term within a report.
