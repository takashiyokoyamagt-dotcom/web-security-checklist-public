"""Body of the check_refs.py self-test (--self-test). Split off from the script (to reduce reading; P6).
Not run on its own; `python3 scripts/check_refs.py --self-test` calls it.
Copies the script module's names (functions, constants) into this module's namespace, then runs the original code as is.
Report fixtures stay in Japanese (they are report text)."""
from __future__ import annotations

import argparse
import contextlib
import io
import os
import re
import stat
import sys
import tempfile

_MAIN_FILE = None  # path of the script file (set by _st_entry)
_MAIN_GLOBALS = None  # the script's globals(); checks that change its constants temporarily rewrite this


FILES = {
    "app/routes/session.js": "\n".join(
        [
            "const UserDAO = require('../data/user-dao');",  # 1
            "function SessionHandler(db) {",  # 2
            "  const userDAO = new UserDAO(db);",  # 3
            "  this.handleSignup = (req, res) => {",  # 4
            "    const userName = req.body.userName;",  # 5
            "    userDAO.getUserByUserName(userName, (err, user) => {",  # 6
            "      if (user) { return res.render('signup'); }",  # 7
            "      userDAO.addUser(userName, (e, u) => res.redirect('/'));",  # 8
            "    });",  # 9
            "  };",  # 10
            "}",  # 11
        ]
    )
    + "\n",
    "app/data/user-dao.js": "\n".join(
        ["function UserDAO(db) {", "  this.addUser = (userName, cb) => {"]
        + ["    // pad"] * 40
        + [
            "  };",  # 43
            "  this.getUserByUserName = (userName, cb) => {",  # 44
            "    usersCol.findOne({ userName: userName }, cb);",  # 45
            "  };",  # 46
            "}",  # 47
        ]
    )
    + "\n",
    "app/index.js": "const a = 1;\nconst b = 2;\n",
    "lib/index.js": "line1\nline2\nline3\n",
    "Gruntfile.js": "\n".join(["// x"] * 9 + ['grunt.loadNpmTasks("grunt-retire");'])
    + "\n",
    "Dockerfile": "FROM node:12\nCOPY . .\nRUN npm install\n",
    "config/env/all.js": (
        "module.exports = {\n  cookieSecret: 'x',\n  cryptoKey: 'y'\n};\n"
    ),
    "node_modules/jsonwebtoken/verify.js": "module.exports = function verify() {};\n",
    "docs/README.md": "# x\n\nMONGO_URL を設定する\n",
}


def _report(*paras: str) -> str:
    body = "\n\n".join(paras)
    return f"# 報告書\n\n## 5. 指摘詳細\n\n### 5.1 [High] テスト\n\n{body}\n\n## 6. リスク分析\n"


def _report_en(*paras: str) -> str:
    body = "\n\n".join(paras)
    return (
        "# Report\n\n## 5. Finding Details (by Severity)\n\n### 5.1 [High] Test\n\n"
        f"{body}\n\n## 6. Risk Analysis (CVSS Metric Details)\n"
    )


def self_test() -> int:
    fails: list[str] = []

    def ok(label, cond):
        if not cond:
            fails.append(label)

    with tempfile.TemporaryDirectory() as tmp:
        for rel, s in FILES.items():
            p = os.path.join(tmp, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(s)
        repo = Repo(tmp)

        def go(*paras, **k):
            return check(_report(*paras), repo, **k)

        # 1. Valid: the identifier is near the referenced line (backquoted, camelCase in the text)
        r = go("`getUserByUserName` が検索する（app/data/user-dao.js:44-46）。")
        ok("valid (backquoted)", not r["ng"] and not r["warn"] and r["chk"] == 1)
        r = go("サインアップは userDAO.getUserByUserName（session.js:6）で調べる。")
        ok(
            "valid (short path, dotted)",
            not r["ng"] and not r["warn"] and r["res"] == 1,
        )
        # 2. (c) line-number drift: another function's position (outside ±30 lines) and a near drift (within ±30)
        r = go("まず userDAO.getUserByUserName（app/data/user-dao.js:2-3）で調べる。")
        w = r["warn"][0] if r["warn"] else ""
        ok(
            "drift (other function)",
            len(r["warn"]) == 1 and "not within ±30 lines" in w and "L44" in w,
        )
        r = go("`findOne` で探す（app/data/user-dao.js:38）。")
        ok("drift (near)", len(r["warn"]) == 1 and "L45 (+7 lines)" in r["warn"][0])
        # 3. within 3 lines is not WARN (counted as near when outside the range)
        r = go("`findOne` で探す（app/data/user-dao.js:42）。")
        ok("near is not WARN", not r["warn"] and len(r["near"]) == 1)
        r = go("`findOne` で探す（app/data/user-dao.js:41）。")
        ok("outside 3 lines is WARN", len(r["warn"]) == 1)
        r = go("`findOne` で探す（app/data/user-dao.js:41）。", window=4)
        ok("--window widens", not r["warn"])
        # 4. (a) missing file, (b) line count exceeded, reversed range, line 0
        r = go("認証が無い（app/routes/nothere.js:3）。")
        ok("missing file is NG", len(r["ng"]) == 1 and "not in the repository" in r["ng"][0])
        r = go("設定（config/env/all.js:5）と（config/env/all.js:3-9）。")
        ok("line count exceeded is NG", len(r["ng"]) == 2 and "line count 4" in r["ng"][0])
        r = go("逆（config/env/all.js:3-2）と（config/env/all.js:0）。")
        ok("reversed range / line 0 is NG", len(r["ng"]) == 2)
        # 5. identifiers not in the referenced file are not matched (words of other files, words stating absence)
        r = go("`helmet` が無い（app/index.js:1）。`csrfProtection` も無い。")
        ok("words not in the file are not used", not r["warn"] and r["chk"] == 0)
        # 6. short and common words are not used
        r = go("`data` と `user` と `cb` を渡す（app/data/user-dao.js:44）。")
        ok("short words / STOP", r["chk"] == 0)
        # 7. inside code fences (diff +/- lines, affected code) is not read
        r = go("```diff\n+ x (app/routes/nothere.js:3)\n- y\n```")
        ok("inside a fence is out of scope", r["n"] == 0 and not r["ng"])
        # 8. several ranges, separators (, 、 ・), #L form
        r = go("`grunt-retire` を読む（Gruntfile.js:1-2,10）。")
        ok("several ranges (,)", not r["warn"] and r["chk"] == 1)
        r = go(
            "`grunt-retire`（Gruntfile.js:1・10）。`grunt-retire`（Gruntfile.js#L9-L10）。"
        )
        ok("separators and #L", not r["warn"] and r["chk"] == 2 and r["n"] == 2)
        r = go("`grunt-retire` を読む（Gruntfile.js:1-2、4）。")
        ok("WARN when outside all of several ranges", len(r["warn"]) == 1)
        r = go("参照（config/env/all.js:2、30行目）")
        ok("\"30行目\" is not a following number", r["n"] == 1 and not r["ng"])
        # 9. URLs, ports, IPs, product names, dependency internals, words without an extension
        r = go(
            "http://localhost:3000 と mongodb://mongo:27017 と 192.168.56.20:8080 に"
            "接続し、localhost:4000 で待つ。Node.js:12 と node_modules/x/y.js:3 も。"
        )
        ok(
            "URLs, ports etc. are not references",
            not r["ng"] and r["n"] == 2 and len(r["skip"]) == 2,
        )
        r = go("基底イメージ（Dockerfile:1）と `npm install`（Dockerfile:3）。")
        ok("existing file without an extension", r["n"] == 2 and not r["ng"] and not r["warn"])
        # 9b. files not in the repository: NG under an existing directory, out of scope in a dependency location,
        # otherwise unresolved (WARN; target without installed dependencies, build-artifact file names)
        r = go("検証（verify.js:1）と（lib/types/json.js:57）と（json.js:3）。")
        ok(
            "dependency internal / unresolved",
            not r["ng"]
            and len(r["skip"]) == 1
            and sorted(r["unres"]) == ["json.js", "lib/types/json.js"],
        )
        r = go("（config/nothere.js:1）と（env/nothere.js:1）。")
        ok("under an existing directory is NG", len(r["ng"]) == 2 and not r["unres"])
        # 9c. route paths, commands and similar phrases are not identifiers even when backquoted
        r = go(
            "`/login` の応答（app/data/user-dao.js:2）と `npm install`（Dockerfile:1）。"
        )
        ok("route path / command", r["chk"] == 0)
        r = go("`res.redirect('/')`（app/routes/session.js:2）。")
        ok("code spans with symbols are used", len(r["warn"]) == 1)
        # 10. several candidates (index.js): the line count of any suffices, and nearness in any suffices
        r = go("定数（index.js:3）。")
        ok("several candidates", not r["ng"] and r["amb"] == 1)
        r = go("定数（index.js:4）。")
        ok("several candidates all exceeded is NG", len(r["ng"]) == 1)
        # 11. identifiers go to the nearest reference (not matched with words of another reference in the sentence)
        r = go(
            "`cookieSecret`（config/env/all.js:2）を使い、"
            "userDAO.addUser（app/routes/session.js:8）で登録する。"
        )
        ok("assigned to the nearest reference", not r["warn"] and r["chk"] == 2)
        r = go(
            "検索は `getUserByUserName` を使い、登録は（app/data/user-dao.js:2）で行う。"
        )
        ok("not assigned across a clause comma", r["chk"] == 0)
        # 12. units are table cells and sentences: words of another cell or sentence are not assigned
        r = go(
            "| ファイル | `app/data/user-dao.js:2` | `getUserByUserName` |",
            "参照 app/data/user-dao.js:2。`getUserByUserName` は別の文。",
        )
        ok("split by cell and sentence", not r["warn"] and r["chk"] == 0 and r["n"] == 2)
        r = go("| 項目 | `getUserByUserName`（app/data/user-dao.js:2） |")
        ok("matched within the same cell", len(r["warn"]) == 1)
        # 13. outside section 5 (section 6) and headings are not read
        t = (
            _report("本文なし。")
            + "\n| AV | N | `findOne`（app/data/user-dao.js:2） |\n"
        )
        r = check(t, repo)
        ok("section 6 is out of scope", r["n"] == 0)
        # 14. CLI (exit codes) and input errors
        rp = os.path.join(tmp, "r.md")

        def cli(text, *extra):
            with open(rp, "w", encoding="utf-8") as f:
                f.write(text)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["--report", rp, "--repo", tmp, *extra])
            return rc, buf.getvalue()

        rc, out = cli(_report("`findOne`（app/data/user-dao.js:45）。"))
        ok("CLI OK", rc == 0 and out.rstrip().endswith("RESULT: OK"))
        rc, out = cli(_report("`findOne`（app/data/user-dao.js:2）。"))
        ok("CLI WARN is rc0", rc == 0 and "WARN:" in out and "100.0%" in out)
        rc, out = cli(_report("（app/data/user-dao.js:99）。"))
        ok("CLI NG is rc1", rc == 1 and "RESULT: NG (1)" in out)
        rc, out = cli(_report("（sign.js:1）と（sign.js:2）。"))
        ok("CLI unresolved is WARN with rc0", rc == 0 and out.count("WARN: unresolved: sign.js") == 1)
        rc, out = cli("# 5節なし\n")
        ok("CLI missing section is rc2", rc == 2 and "RESULT: ERROR" in out)
        rc, out = cli(_report("`findOne`（app/data/user-dao.js:42）。"), "--verbose")
        ok("CLI --verbose", rc == 0 and "INFO: near:" in out)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--report", os.path.join(tmp, "none.md"), "--repo", tmp])
        ok("CLI missing report is rc2", rc == 2)
        # 15. identifiers right before a negation word are not used (same clause, next clause after "が、")
        r = go("`getUserByUserName` を呼ばず（app/data/user-dao.js:2）。")
        ok("negation (呼ばず)", r["chk"] == 0)
        r = go("app/data/user-dao.js:2 は getUserByUserName による確認が、存在しない。")
        ok("negation (predicate of the next clause)", r["chk"] == 0)
        r = go("app/data/user-dao.js:2 は getUserByUserName を呼び、結果を返す。")
        ok("matched without negation", len(r["warn"]) == 1)
        # 16. references listed with separators only form one group (near any of them is enough)
        r = go(
            "（app/routes/session.js:6, app/data/user-dao.js:2）: getUserByUserName を呼ぶ。"
        )
        ok("listed references form one group", not r["warn"] and r["chk"] == 1)
        # 17. a definition above the range (within --search lines) makes it a reference to the body
        r = go("addUser の中（app/data/user-dao.js:20）で保存する。")
        ok("body of a definition", not r["warn"] and r["chk"] == 1)
        r = go("addUser の中（app/data/user-dao.js:40）で保存する。")
        ok("body far from the definition is WARN", len(r["warn"]) == 1)
        # 18. references to documents (README etc.) are not matched by identifiers
        r = go("`MONGO_URL` の説明（docs/README.md:1）。")
        ok("documents are out of scope for (c)", r["n"] == 1 and r["chk"] == 0 and not r["ng"])
        # 19. full-width colon; "6節" "3組" are not following numbers; code spans with symbols
        r = go("`findOne`（app/data/user-dao.js：45）と（app/data/user-dao.js：99）。")
        ok("full-width colon", r["n"] == 2 and r["chk"] == 1 and len(r["ng"]) == 1)
        r = go("（config/env/all.js:2、6節を参照）と（config/env/all.js:2、3組）。")
        ok("\"6節\" \"3組\" are not numbers", r["n"] == 2 and not r["ng"])
        r = go("`cookieSecret: 'x'`（config/env/all.js:2）。")
        ok("code span with symbols", r["chk"] == 1 and not r["warn"])
        # 20. the proposed-fix part may also pass in --extra-root (the tree after the fix)
        after = os.path.join(tmp, "after")
        os.makedirs(os.path.join(after, "app"))
        with open(os.path.join(after, "app", "new.js"), "w", encoding="utf-8") as f:
            f.write("a\nb\nfunction csrfCheck() {}\n")
        fixrep = "**推奨される修正**\n\n新設の `csrfCheck`（app/new.js:3）。"
        r = go(fixrep)
        ok("new file in the proposed fix (no extra) is NG", len(r["ng"]) == 1)
        r = go(fixrep, extra=Repo(after))
        ok("new file in the proposed fix (with extra)", not r["ng"] and r["chk"] == 1)
        r = go("新設の `csrfCheck`（app/new.js:3）。", extra=Repo(after))
        ok("outside the proposed fix extra is not used", len(r["ng"]) == 1)
        # 20b. English report ("## 5." heading without Japanese characters): English labels, sentence
        # split at ". ", English negation words before/after, English counter words
        def go_en(*paras, **k):
            return check(_report_en(*paras), repo, **k)

        r = go_en("`getUserByUserName` looks it up (app/data/user-dao.js:44-46).")
        ok("en: valid", r["lang"] == "en" and not r["ng"] and not r["warn"] and r["chk"] == 1)
        r = go_en("It first calls userDAO.getUserByUserName (app/data/user-dao.js:2-3).")
        ok("en: drift is WARN", len(r["warn"]) == 1 and "L44" in r["warn"][0])
        r = go_en("Reference app/data/user-dao.js:2. `getUserByUserName` is in another sentence.")
        ok("en: split at the sentence period", r["n"] == 1 and r["chk"] == 0)
        r = go_en("`getUserByUserName` is not called (app/data/user-dao.js:2).")
        ok("en: negation after", r["chk"] == 0)
        r = go_en("app/data/user-dao.js:2 does not call getUserByUserName.")
        ok("en: negation before", r["chk"] == 0)
        r = go_en("There is no check by `getUserByUserName` (app/data/user-dao.js:2).")
        ok("en: no before", r["chk"] == 0)
        r = go_en("app/data/user-dao.js:2 calls getUserByUserName and returns the result.")
        ok("en: matched without negation", len(r["warn"]) == 1)
        r = go_en("Another note: getUserByUserName is known (app/data/user-dao.js:2) nowhere else.")
        ok("en: negation is whole words only", len(r["warn"]) == 1)
        r = go_en("(config/env/all.js:2, 30 lines) and (config/env/all.js:2, 6 findings).")
        ok("en: English counter words are not line numbers", r["n"] == 2 and not r["ng"])
        r = go("（config/env/all.js:2, 30 lines）。")
        ok("ja: English counter words unchanged (30 is a line number)", len(r["ng"]) == 1)
        r = go("`getUserByUserName` is not called（app/data/user-dao.js:2）で行う。")
        ok("ja: English negation words not used", r["lang"] == "ja" and len(r["warn"]) == 1)
        fixen = "**Recommended fix**\n\nThe new `csrfCheck` (app/new.js:3)."
        r = go_en(fixen)
        ok("en: new file in the proposed fix (no extra) is NG", len(r["ng"]) == 1)
        r = go_en(fixen, extra=Repo(after))
        ok("en: new file in the proposed fix (with extra)", not r["ng"] and r["chk"] == 1)
        r = go_en("**Explanation of the fix**\n\nUses `csrfCheck` (app/new.js:3).", extra=Repo(after))
        ok("en: Explanation of the fix is part of the proposed fix", not r["ng"])
        r = go_en("**Attack scenario**\n\nThe new `csrfCheck` (app/new.js:3).", extra=Repo(after))
        ok("en: outside the proposed fix extra is not used", len(r["ng"]) == 1)
        # 21. report with BOM and CRLF, target file with CRLF
        with open(os.path.join(tmp, "crlf.js"), "wb") as f:
            f.write(b"a\r\nb\r\nfindMe();\r\n")
        with open(rp, "wb") as f:
            f.write(
                b"\xef\xbb\xbf"
                + _report("`findMe`（crlf.js:3）と（crlf.js:4）。")
                .replace("\n", "\r\n")
                .encode("utf-8")
            )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--report", rp, "--repo", tmp])
        out = buf.getvalue()
        ok("BOM / CRLF", rc == 1 and "line count 3" in out and "1 matched by identifier" in out)
    # 22. special files, links outside the repository and ".." are not read (no blocking on a FIFO)
    with tempfile.TemporaryDirectory() as top:
        sp = os.path.join(top, "repo")
        os.makedirs(sp)
        with open(os.path.join(top, "outside.js"), "w", encoding="utf-8") as f:
            f.write("secret();\n")
        with open(os.path.join(sp, "a.js"), "w", encoding="utf-8") as f:
            f.write("ok();\n")
        made = []
        for name, make in (
            ("fifo.js", lambda p: os.mkfifo(p)),
            ("hosts.js", lambda p: os.symlink("/etc/hosts", p)),
            ("zero.js", lambda p: os.symlink("/dev/zero", p)),
            ("out.js", lambda p: os.symlink(os.path.join(top, "outside.js"), p)),
        ):
            try:
                make(os.path.join(sp, name))
                made.append(name)
            except (OSError, AttributeError):
                pass  # skipped where they cannot be created (Windows etc.)
        rsp = Repo(sp)
        ok("special files are not listed", rsp.files == ["a.js"])
        refs = "".join(f"（{n}:1）" for n in made)
        r = check(_report(f"{refs}と（../outside.js:1）と（a.js:1）。"), rsp)
        ok(
            "special files / outside links are unresolved",
            not r["ng"] and sorted(r["special"]) == sorted(made),
        )
        ok("\"..\" is not resolved", "../outside.js" in r["unres"] and r["res"] == 1)
        ok("special files are not read", all(rsp.lines(n) is None for n in made))
    if fails:
        print("self-test NG: " + ", ".join(fails))
        return 1
    print(
        "self-test OK (valid cases + line drift, existence, line count, separators, out of scope, assignment,"
        " negation, definitions, tree after the fix, special files, CLI)"
    )
    return 0


def _st_entry(main_globals, *args, **kwargs):
    """Copy the script module's names (globals()), run self_test and return its result."""
    global _MAIN_FILE, _MAIN_GLOBALS
    g = globals()
    for k, v in main_globals.items():
        if not (k.startswith("__") and k.endswith("__")) and k not in g:
            g[k] = v
    _MAIN_FILE = main_globals["__file__"]
    _MAIN_GLOBALS = main_globals
    return self_test(*args, **kwargs)
