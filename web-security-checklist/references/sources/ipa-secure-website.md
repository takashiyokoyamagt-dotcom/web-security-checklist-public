# IPA "How to Secure Your Website" (安全なウェブサイトの作り方) reference notes

Source: Information-technology Promotion Agency, Japan (IPA), "How to Secure Your Website" (安全なウェブサイトの作り方; Japanese-language publication)
https://www.ipa.go.jp/security/vuln/websecurity.html
(Refer to the latest published edition, such as the 7th revised edition (改訂第7版).)

The categories of `principles.md` are organized on the basis of the structure of this document. In particular, cite the chapters below
as the basis during reviews (cite only the key points; out of respect for copyright, do not reproduce the full text).

> **About the chapter structure (2026-09-08: the actual table of contents was checked with WebSearch and the earlier description corrected)**:
> An earlier version of these notes gave the chapter numbers incorrectly (it said "chapter 3 covers the individual vulnerabilities", which was wrong).
> The actual structure is as follows:
> - **Chapter 1 "Security implementation of web applications" (ウェブアプリケーションのセキュリティ実装)**: the chapter cited most often. It explains
>   **11 types of vulnerabilities** one by one — threats, characteristics of sites that are likely to be affected, fundamental solutions and
>   safeguard measures: SQL injection (SQLインジェクション), OS command injection (OSコマンド・インジェクション),
>   unchecked path name parameters / directory traversal (パス名パラメータの未検証・ディレクトリトラバーサル), improper session management (セッション管理の不備),
>   cross-site scripting (クロスサイトスクリプティング), CSRF, HTTP header injection (HTTPヘッダインジェクション), mail header injection (メールヘッダインジェクション),
>   clickjacking (クリックジャッキング), buffer overflow (バッファオーバーフロー), and missing or improper access control and authorization control
>   (アクセス制御や認可制御の不備). Within each vulnerability's explanation it distinguishes the "fundamental solution (根本的解決; removes the cause of
>   the vulnerability itself)" from the "safeguard measure (保険的対策; reduces the damage)"; use this distinction when a review comment
>   states "is this a fundamental solution, or does it stay a safeguard measure?".
> - **Chapter 2 "Efforts to improve website security" (ウェブサイトの安全性向上のための取り組み)**: operational measures such as web server operation
>   and password handling (including HTTPS adoption and topics related to security configuration).
> - **Chapter 3 "Failure examples" (失敗例)**: a collection of failure cases (8 types) with actual source code examples and fixes. Rather than being cited
>   as the basis for individual principle-level check items, it suits cases where you want to show a concrete example in an implementation review.
> - Statistical data such as "vulnerability trends seen from reported cases" (届出状況からみる脆弱性の傾向) is in statistical materials separate from
>   chapters 1–3 above (reporting status, survey reports, etc.), and this skill does not use it as the basis for
>   the categories of `principles.md`.
>
> Search results consulted: the overview page on the official IPA site (ipa.go.jp) and several third-party commentary articles.
> When the exact wording is needed, ask the user to refer to the original (https://www.ipa.go.jp/security/vuln/websecurity/about.html ).

- Chapter 1: individual vulnerabilities and countermeasures (the 11 types above; each corresponds to a category of `principles.md`.
  Examples: SQLi / OS command injection / unchecked path name parameters → Input Validation, improper session management →
  Session Management, CSRF → Transport & Configuration, missing or improper access control and authorization control → Access Control / Authorization)
- Chapter 2: operational measures such as HTTPS adoption and server configuration → may be cited as the basis for the Transport & Configuration category of `principles.md`
- Chapter 3: failure examples (with code) → may be cited as a supplement in review comments that want to show a concrete implementation example

## How to use
- When making findings or proposals in mode 1 (generation) or modes 2/3 (review), attach it as the basis where a matching section exists,
  in the form "IPA 'How to Secure Your Website' chapter N: <vulnerability name (Japanese name)>". Note that references to individual vulnerabilities are
  basically to **chapter 1** (talk of statistical trends is in separate materials, not chapters 2/3).
- This file is a set of notes, not the full text; when the detailed wording is needed, ask the user to refer to the original.
