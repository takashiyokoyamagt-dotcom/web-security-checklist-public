# 変更履歴

`web-security-checklist`の版ごとの主な変更。版番号は`web-security-checklist/manifest.json`の`skill.version`。

## 未リリース（main）

- **DBの接続先の設定（DB-NET-08）**: DBの接続先（ホスト・ポート・DB名、SQLiteはファイルの場所）を環境ごとの設定から読み、コードに直書きしないことを確かめる項目を`references/checklists/database/network-tls.md`に足した。
- **ORMの既定のクエリログ**: DB-LOG-02の手掛かりに、ORM・ドライバのクエリログが既定または設定で有効な場合（Sequelizeで`logging: false`が無い等）を足した。
- **CWEの補助の表**: DBのチェックリストが挙げるCWE 21件を`references/sources/cwe-top25.md`の補助の表に足し、出典別レポートのCWE別に出るようにした。
- **消費トークンの削減（一部）**: SYNTHが修正diffを`return.json`に書き写さずに済むようにし（`"@group.diff"`）、末尾に改行の無いファイルでも代表のdiffを事前に当て、WRITERの入力に該当するSYNTHの結果を含めた。同梱スクリプトの`--help`は説明全文を出す。監査の手順・検査・RED/BLUEの入力は変えていない。
- 読込量の予算は、上の追加に合わせて実測値に更新した。
- **英語版**: スキル本体の手順書を英語にし、報告書の言語を英語・日本語から選べるようにした（`report_lang`、依頼の言語が既定。スクリプトは`--lang en|ja`）。英語の報告書はIPAの代わりにOWASP Top 10:2025を使い、日本語の報告書はIPAに加えてTop 10も載せる。OWASP API Security Top 10:2023とNIST SP 800-63B-4を出典に足した。
- **REDの読み込みの確認**: REDは候補ごとにチェックリストの項目IDを書き、`check_handoff.py --role red`がそのIDがカテゴリの文書にあるかを確かめる。
- **秘密値のマスク**: 受け渡しファイルを取り込むときに、対象の設定ファイルにある秘密値を機械的にマスクする。`check_secret_leak.py --work`で作業フォルダも確かめる。
- **統合修正版の範囲**: 統合修正版（BUILDER）の変更が指摘の近くにあるかを`check_5c_components.py --integrated`で確かめ、指摘に結び付かない変更は「適用しない提案」として別に挙げる。
- **日本語の報告書の表示**: 判定や要検討の決まった文言、マスクの表示、SCAの状況行が英語のまま出ていたのを直した。未使用の指摘の採番順も直した。
- **REDのモデル**: REDのモデルの段階を「strong」にした（DVNAで下位のモデルだと候補が約3〜4割少なかった）。
- **5bの統合**: CWE-94（コードインジェクション）とCWE-330（弱い乱数）だけを共有する、別のファイルの指摘を統合しないようにした。
- **読込予算の撤廃とファイルの分割**: 読み手ごとの読込予算をやめ、エージェントが読むファイルは1本 20,000 B までとした。超えていた次のファイルを話題ごとに分けた: `finding-arbiter.md`（5cを`finding-5c.md`へ）、`finding-final.md`（5d補足を`finding-5d-notes.md`へ）、`cvss-scoring.md`（前提の確認から判定記録までを`cvss-checks.md`へ）、`mode3-report.md`（保存後の検査を`mode3-report-checks.md`へ）、報告書テンプレート（5〜6節を`report_template_details.md`、7〜12節を`report_template_appendix.md`へ）。移した本文は変えていない。`check_read_budget.py`は`check_manifest.py`に改名した。
- **日本語の報告書の文章**: エージェントが日本語の文章の中に書いた英語の判定値（pass、fail、unknown、not performed、verified）を、組み立てのときに日本語にする（コードの中と、日本語に接しない引用は変えない）。
- **5bの統合（パスワード再設定）**: CWE-640（パスワード再設定の弱さ）だけを共有する指摘は、行が重なるか隣接するときだけ統合する。同じ再設定の流れにある別の欠陥（有効期限なし等）が、予測できるトークンの指摘と統合されないようにした。
- **書き直しの依頼**: 検査のNG行は、1回の依頼ですべてそのまま渡す（`tail`等で切らない）と`handoff-files.md`に明記した。
- **OWASP Cheat Sheetの一覧**: 新しい3件（React Security、Secure Application Development、Server Side Document and Media Rendering）を記録した（142件）。Server Side Document and Media Renderingは「ファイルの扱い」の出典に加えた。
- **ソースコードの秘密値**: `check_secret_leak.py`が、設定ファイルに加えてソースコードからも、秘密値らしい鍵名に書かれた文字列を集める（例: `server.js`のexpress-sessionの`secret`）。マスクと漏えいの検査の両方に効く。`.min.*`と1,000文字を超える行は読まない。
- **5bの統合（単独で残った指摘）**: すべての組が条件を満たす集合だけを群にする規則で単独に残った指摘は、ある群の誰かと条件を満たし、要約の近さが0.6以上ならその群に加える（5b補足9、組の表の判定`attach`）。別のCWEで書かれた同じ欠陥（例: 同じリセットトークンのCWE-640とCWE-330）が2項目に分かれないようにした。
- **役割エージェント（Claude Code）**: `scripts/install_role_agents.py`で、モード3のRED・BLUE・CVSS-JUDGE・WRITER用のサブエージェント定義（`wsc-red`等）を書き出せるようにした。ツールを役割に必要なものだけに絞り、PreToolUseフック（`scripts/role_guard.py`）で表示だけのコマンド以外、自分の出力ファイル以外への書き込み、正解表・`~/.ssh`・`.env`の読み込みを止める。定義があれば使い、なければ従来どおり`general-purpose`を使う。DVNAで品質は変わらず、この4役割の消費トークンは約半分になった。
- **パケットの見やすい版**: `make_packets.py`が`batch-K.jsonl`の隣にReadツールで読める`batch-K.md`を作り、CVSS-JUDGEとWRITERにはこちらを渡す。
- **実行後の検査**: `scripts/check_run_compliance.py`で、`run-config.json`、起動記録と`out/`の出力の対応、役割エージェントの使い分け、パケットの見やすい版、EPSS/KEVのJSONの保存先を確かめる（`mode3-report-checks.md`の最後の検査）。
- **許可する読み取りコマンド**: エージェントが実際に使う表示用のコマンド（`cat -n`、`sed -n`、`head`等）と読み取りだけの`git`を許可の一覧に足した。書き込み、ネットワーク、対象のコードの実行は引き続き禁止。

## v2.0.0（2026-11-23）

最初の版番号付きの版。

### 主な変更

- **安全網**: `manifest.json`（版、環境、手順、役割ごとの読込ファイル、予算）、読み手別の読込予算の検査（`check_read_budget.py`）、モード2の手順検査、`.sh`のPython移植（`detect_stack.py`・`run_sca_scan.py`）。
- **構造の再編**: `references/`を下位フォルダ（core、modes、pipeline、cvss、design、checklists、sources、lang）に、`assets/`を`templates/`に分けた。
- **DBの強化**: `references/checklists/database.md`を`database/`の7ファイル（`_index`、SQLi、アクセス、データ保護、ネットワークとTLS、ログ、運用の確認依頼）に分け、ACSC ISMの管理策を取り込んだ。運用でしか確かめられない事項は指摘にせず、報告書の「運用の確認依頼（データベース）」に載せる（DB-OPS-01〜11）。出典ISM（タグ、出典別レポート、HTMLのタブ）、`detect_stack.py`のDB検出の修正、TLSは`verify-full`を求める記述を足した。
- **処理のスクリプト化**: 指摘の集約、CVSSの確定と最終番号、JUDGE・WRITERの入力、`findings.jsonl`、出典別レポート、統合レポートとHTMLの組み立てを同梱スクリプトにした（`aggregate_findings.py`、`synth_groups.py`、`make_packets.py`、`cvss_finalize.py`、`build_findings.py`、`render_findings_s56.py`、`render_by_source.py`、`assemble_report.py`、`render_html.py`）。サブエージェントの結果はファイル経由で受け渡し、書き出し後に検査する（`references/core/handoff-files.md`、`scripts/check_handoff.py`）。
- **読込量の削減と遅延ロード**: モード2の`finding-arbiter.md`・`cvss-scoring.md`を遅延ロードに移し、手順1〜3の読込を約半分にした。`finding-arbiter.md`の後半を`finding-final.md`に分け、WRITER・CVSS-JUDGE・SYNTHの読込を減らした。
- **総合検証での修正**: モード2の文書の不足、KEV・EPSSが無いときの報告書の欄、OWASP Cheat Sheetの一覧（139件）、CVSS 0.0の表示、SYNTHの戻り値の保存と検査（`check_handoff.py --schema`）、WRITERの出力の型の検査を直した。
- **他の環境向けの雛形**（`web-security-checklist/adapters/`）: GitHub Copilotと、GitHub Agentic Workflows（PRレビューと、手動起動だけの総合確認）の雛形を公式文書に沿って作った。

### 未検証

- CopilotとGitHub Agentic Workflowsの雛形は実環境で確かめていない（`manifest.json`の`environments`は`unverified`）。
- LLMを含むSKILL全体の実行は、すべてのOSでは確かめていない。
