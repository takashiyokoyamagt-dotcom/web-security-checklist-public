"""Body of the self-test (--self-test) of check_sources.py. Split out of the main file (to reduce
what is read; P6). Not run on its own; called by `python3 scripts/check_sources.py --self-test`.
The names (functions, constants) of the main module are copied into this module's namespace, and
then the original code is run as it is."""
from __future__ import annotations

import argparse
import datetime
import difflib
import html
import http.client
import json
import math
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

_MAIN_FILE = None  # Path of the main file (set by _st_entry)
_MAIN_GLOBALS = None  # globals() of the main module. Tests that temporarily change a constant of the main module rewrite this


# Data equivalent to VERSIONS.json for the self-test (independent of the bundled
# references/sources/VERSIONS.json, so that the self-test does not fail when the update procedure
# changes the confirmation dates or adopted editions in VERSIONS.json)
_CATS = ["1 Input Validation", "2 Authentication"]
_SHEETS = [f"Sheet{i:02d}_Cheat_Sheet" for i in range(20)] + [
    "Input_Validation_Cheat_Sheet",
    "Logging_Cheat_Sheet",
    "Session_Management_Cheat_Sheet",
    "Password_Storage_Cheat_Sheet",
    "Mass_Assignment_Cheat_Sheet",
    "HTTP_Headers_Cheat_Sheet",
]
TEST_DOC = {
    "schema": 1,
    "stale_after_months": 6,
    "sources": {
        "asvs": {
            "title": "OWASP ASVS",
            "adopted": "v5.0.0",
            "adopted_text": "v5.0.0",
            "adopted_in": "references/checklists/principles.md",
            "confirmed_on": "2026-09-02",
            "confirmed_basis": "human",
            "check": {
                "method": "github_releases",
                "url": "https://api.github.com/repos/OWASP/ASVS/releases?per_page=30",
                "page": "https://github.com/OWASP/ASVS/releases",
            },
            "affects": [{"file": "references/checklists/principles.md", "categories": _CATS}],
        },
        "cwe_top25": {
            "title": "CWE Top 25",
            "adopted": "2025",
            "adopted_text": "2025 edition",
            "adopted_in": "references/sources/cwe-top25.md",
            "adopted_detail": {
                "ranking": ["CWE-79", "CWE-89"] + [f"CWE-{1000 + i}" for i in range(23)]
            },
            "confirmed_on": "2026-10-10",
            "confirmed_basis": "human",
            "check": {
                "method": "cwe_top25",
                "url": "https://cwe.mitre.org/top25/",
                "list_url": (
                    "https://cwe.mitre.org/top25/archive/{year}/{year}_cwe_top25.html"
                ),
                "page": "https://cwe.mitre.org/top25/",
            },
            "affects": [
                {"file": "references/sources/cwe-top25.md", "categories": [], "scope": "table"},
                {"file": "references/checklists/principles.md", "categories": _CATS},
            ],
        },
        "ipa": {
            "title": "IPA \"How to Secure Your Website\"",
            "adopted": "改訂第7版",
            "adopted_text": "改訂第7版",
            "adopted_in": "references/sources/ipa-secure-website.md",
            "adopted_detail": {"printing": 4, "published": "2021-03-31"},
            "confirmed_on": "2026-10-12",
            "confirmed_basis": "introduced",
            "check": {
                "method": "ipa_page",
                "url": "https://www.ipa.go.jp/security/vuln/websecurity/about.html",
            },
            "affects": [{"file": "references/sources/ipa-secure-website.md", "categories": []}],
        },
        "owasp_cheatsheets": {
            "title": "OWASP Cheat Sheet Series",
            "adopted": "sheet list",
            "adopted_in": "references/sources/owasp-cheatsheets.md",
            "adopted_detail": {
                "sheets": _SHEETS,
                "referenced": [
                    {
                        "name": "Input Validation",
                        "file": "Input_Validation_Cheat_Sheet",
                    },
                    {"name": "Logging", "file": "Logging_Cheat_Sheet"},
                    {
                        "name": "Session Management",
                        "file": "Session_Management_Cheat_Sheet",
                    },
                    {
                        "name": "Password Storage",
                        "file": "Password_Storage_Cheat_Sheet",
                    },
                    {
                        "name": "HTTP Security Response Headers",
                        "file": None,
                        "likely_current": "HTTP_Headers_Cheat_Sheet",
                    },
                ],
            },
            "confirmed_on": "2026-10-12",
            "confirmed_basis": "introduced",
            "check": {
                "method": "github_dir",
                "url": (
                    "https://api.github.com/repos/OWASP/CheatSheetSeries"
                    "/contents/cheatsheets"
                ),
                "page": "https://cheatsheetseries.owasp.org/",
            },
            "affects": [{"file": "references/sources/owasp-cheatsheets.md", "categories": []}],
            "known_issues": ["known issue for testing"],
        },
    },
}


def self_test() -> int:
    import contextlib
    import copy
    import email.message
    import io
    import tempfile

    fails = 0

    def check(name, ok, detail=""):
        nonlocal fails
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}{'' if ok else ': ' + str(detail)}")

    today = datetime.date(2026, 10, 12)
    real_path = default_versions()
    real = copy.deepcopy(
        TEST_DOC
    )  # Input for the following tests. Does not depend on the bundled VERSIONS.json
    check("TEST_DOC for the tests passes validation", validate_versions(real) == [])
    try:
        load_versions(real_path)
        check("bundled VERSIONS.json passes validation", True)
    except VersionsError as e:
        check("bundled VERSIONS.json passes validation", False, e)
    S = real["sources"]

    def js(o):
        return json.dumps(o).encode()

    def fake(table):
        """Build get from a table of URL -> bytes or exception (records the requested URLs in calls)"""
        calls = []

        def get(url):
            calls.append(url)
            if url not in table:
                raise FetchError(f"unexpected URL {url}", retry=False)
            v = table[url]
            if isinstance(v, Exception):
                raise v
            return v

        get.calls = calls
        return get

    def runone(key, table, mutate=None, doc=None):
        d = copy.deepcopy(doc or real)
        if mutate:
            mutate(d["sources"][key])
        g = fake(table)
        return one(key, d["sources"][key], g, False, today), g

    # --- ASVS ---
    au = S["asvs"]["check"]["url"]

    def rel(
        tag, pre=False, draft=False, name="n", body="b", pub="2025-05-30T09:35:31Z"
    ):
        return {
            "tag_name": tag,
            "prerelease": pre,
            "draft": draft,
            "name": name,
            "body": body,
            "published_at": pub,
            "html_url": f"https://github.com/x/releases/tag/{tag}",
        }

    base_rel = [
        rel("latest", name="Bleeding Edge"),
        rel("v5.0.0_release"),
        rel("v4.0.3_release"),
    ]
    r, g = runone("asvs", {au: js(base_rel)})
    check(
        "ASVS: match (development tag latest ignored; 1 request)",
        r["status"] == "same" and r["latest"] == "v5.0.0" and len(g.calls) == 1,
        r,
    )
    r, _ = runone(
        "asvs", {au: js([rel("v5.1.0_release", body="New features\n\nAdded V18"), *base_rel])}
    )
    check(
        "ASVS: minor update is differs (excerpt, URLs, list of newer versions)",
        r["status"] == "diff"
        and r["latest"] == "v5.1.0"
        and r["details"]["newer_versions"] == ["v5.1.0"]
        and "New features Added V18" in r["details"]["notes_excerpt"]
        and r["details"]["release_url"].endswith("v5.1.0_release")
        and r["details"]["tree_url"].endswith("/tree/v5.1.0_release"),
        r,
    )
    r, _ = runone("asvs", {au: js([rel("v6.0.0"), rel("v5.1.0_release"), *base_rel])})
    check(
        "ASVS: major update is differs (chapter-structure note; different tag format allowed)",
        r["status"] == "diff"
        and r["latest"] == "v6.0.0"
        and any("major" in c for c in r["changes"])
        and r["details"]["newer_versions"] == ["v5.1.0", "v6.0.0"],
        r,
    )
    r, _ = runone(
        "asvs",
        {au: js([rel("v6.0.0", pre=True), rel("v7.0.0", draft=True), *base_rel])},
    )
    check("ASVS: prerelease and draft are ignored", r["status"] == "same", r)
    r, _ = runone("asvs", {au: js([rel("latest")])})
    check(
        "ASVS: no stable tag means could not check",
        r["status"] == "unknown" and r["reason"],
        r,
    )
    r, _ = runone("asvs", {au: b"{not json"})
    check(
        "ASVS: broken JSON means could not check (no traceback)",
        r["status"] == "unknown" and "JSON" in r["reason"],
        r,
    )
    r, _ = runone("asvs", {au: js({"message": "API rate limit exceeded"})})
    check(
        "ASVS: a non-array response means could not check (with the message)",
        r["status"] == "unknown" and "rate limit" in r["reason"],
        r,
    )
    r, _ = runone("asvs", {au: FetchError("timed out")})
    check(
        "ASVS: timeout means could not check",
        r["status"] == "unknown" and r["reason"] == "timed out",
        r,
    )
    r, _ = runone("asvs", {au: js([rel("v4.0.3_release")])})
    check(
        "ASVS: adopted newer than latest is differs (unexpected note)",
        r["status"] == "diff" and any("unexpected" in c for c in r["changes"]),
        r,
    )
    r, _ = runone(
        "asvs", {au: js(base_rel)}, lambda s: s.update(adopted="v5.0.0_release")
    )
    check(
        "ASVS: adopted in VERSIONS with _release can still be compared",
        r["status"] == "same",
        r,
    )

    # --- CWE ---
    cu, tpl = S["cwe_top25"]["check"]["url"], S["cwe_top25"]["check"]["list_url"]
    old_rank = S["cwe_top25"]["adopted_detail"]["ranking"]

    def arch(*years):
        return "".join(
            f'<a href="/top25/archive/{y}/{y}_cwe_top25.html">{y}</a>' for y in years
        ).encode()

    def table(ids):
        rows = "".join(
            f'<tr><td style="x"><b>{i + 1}</b></td>\n'
            f'<td><a href="/d/{c[4:]}.html">{c}</a></td><td>n</td></tr>'
            for i, c in enumerate(ids)
        )
        return f"<table>{rows}</table>".encode()

    r, g = runone("cwe_top25", {cu: arch(2023, 2024, 2025)})
    check(
        "CWE: match (1 request)",
        r["status"] == "same" and r["latest"] == "2025" and len(g.calls) == 1,
        r,
    )
    new_rank = ["CWE-89", "CWE-79"] + old_rank[2:24] + ["CWE-1321"]
    r, g = runone(
        "cwe_top25",
        {cu: arch(2024, 2025, 2026), tpl.format(year=2026): table(new_rank)},
    )
    ch = r["changes"]
    check(
        "CWE: a newer year is differs (additions, removals, rank changes; 2 requests)",
        r["status"] == "diff"
        and r["latest"] == "2026"
        and "added: CWE-1321 (rank 25)" in ch
        and f"removed: {old_rank[24]} (was rank 25)" in ch
        and "rank change: CWE-79 rank 1 → rank 2" in ch
        and "rank change: CWE-89 rank 2 → rank 1" in ch
        and len(g.calls) == 2,
        r,
    )
    r, _ = runone(
        "cwe_top25",
        {
            cu: arch(2025, 2026),
            tpl.format(year=2026): FetchError("HTTP 404", retry=False),
        },
    )
    check(
        "CWE: different year with the ranking table not retrievable is still differs (states not verified)",
        r["status"] == "diff" and any("not verified" in c for c in r["changes"]),
        r,
    )
    r, _ = runone(
        "cwe_top25",
        {cu: arch(2025, 2026), tpl.format(year=2026): b"<html>no table</html>"},
    )
    check(
        "CWE: ranking table that cannot be parsed is still differs (states not verified)",
        r["status"] == "diff" and any("not verified" in c for c in r["changes"]),
        r,
    )
    r, _ = runone(
        "cwe_top25", {cu: arch(2025, 2026), tpl.format(year=2026): table(old_rank)}
    )
    check(
        "CWE: different year with the same ranking says so",
        r["status"] == "diff" and any("same as" in c for c in r["changes"]),
        r,
    )
    welcome = b"<p>Welcome to the 2026 Common Weakness Enumeration (CWE) Top 25</p>"
    r, _ = runone(
        "cwe_top25", {cu: arch(2025) + welcome, tpl.format(year=2026): table(old_rank)}
    )
    check(
        "CWE: also picks up a \"Welcome to the YYYY\" year newer than the links",
        r["status"] == "diff" and r["latest"] == "2026",
        r,
    )
    r, _ = runone("cwe_top25", {cu: b"<html>no links</html>"})
    check("CWE: no year found means could not check", r["status"] == "unknown", r)
    r, _ = runone("cwe_top25", {cu: arch(2099)})
    check("CWE: a year too far in the future (2099) is ignored; could not check", r["status"] == "unknown", r)
    r, _ = runone(
        "cwe_top25", {cu: FetchError("cannot verify the certificate", retry=False, cert=True)}
    )
    check(
        "CWE: certificate error means could not check",
        r["status"] == "unknown" and "certificate" in r["reason"],
        r,
    )

    # --- IPA ---
    iu = S["ipa"]["check"]["url"]

    def ipa(*entries):
        body = "".join(f"<li> 日本語版（{e}）</li>" for e in entries)
        fake_js = "<script>日本語版（2099年1月1日改訂第99版公開）</script>"
        return f"<html>{fake_js}<body>{body}<p>旧版（改訂第6版）</p></body></html>".encode()

    r, g = runone("ipa", {iu: ipa("2021年3月31日改訂第7版第4刷公開")})
    check(
        "IPA: match (1 request)",
        r["status"] == "same" and r["latest"] == "改訂第7版" and len(g.calls) == 1,
        r,
    )
    r, _ = runone(
        "ipa", {iu: ipa("2021年3月31日改訂第7版第4刷公開", "2030年4月1日改訂第8版公開")}
    )
    check(
        "IPA: a newer edition is differs (fake statement inside script ignored)",
        r["status"] == "diff"
        and r["latest"] == "改訂第8版"
        and r["details"]["latest_edition"] == 8,
        r,
    )
    r, _ = runone("ipa", {iu: ipa("2027年1月5日改訂第7版第5刷公開")})
    check(
        "IPA: a new printing/date of the same edition is differs (explained as a printing update)",
        r["status"] == "diff"
        and r["latest"] == "改訂第7版"
        and any("printing" in c for c in r["changes"]),
        r,
    )
    spaced = (
        "<html><body>\n日本語版（ 2021年 3月 31日\n改訂第7版第4刷公開）</body></html>"
    )
    r, _ = runone("ipa", {iu: spaced.encode()})
    check("IPA: readable even with spaces and line breaks inside", r["status"] == "same", r)
    r, _ = runone("ipa", {iu: "<html>site redesigned</html>".encode()})
    check(
        "IPA: no edition statement means could not check (no guessing)",
        r["status"] == "unknown" and r["latest"] is None,
        r,
    )
    r, _ = runone("ipa", {iu: ipa("2021年2月31日改訂第7版第4刷公開")})
    check("IPA: a nonexistent date is ignored; could not check", r["status"] == "unknown", r)
    r, _ = runone("ipa", {iu: FetchError("HTTP 503")})
    check(
        "IPA: HTTP 503 means could not check",
        r["status"] == "unknown" and "503" in r["reason"],
        r,
    )
    r, _ = runone(
        "ipa",
        {iu: ipa("2021年3月31日改訂第7版第4刷公開")},
        lambda s: s["adopted_detail"].clear(),
    )
    check("IPA: without a recorded printing/date, only the edition is compared", r["status"] == "same", r)

    # --- Cheat Sheet ---
    ku = S["owasp_cheatsheets"]["check"]["url"]
    sheets = list(S["owasp_cheatsheets"]["adopted_detail"]["sheets"])

    def listing(stems, extra=()):
        return js([{"name": s + ".md", "type": "file"} for s in stems] + list(extra))

    r, g = runone(
        "owasp_cheatsheets",
        {
            ku: listing(
                sheets,
                [{"name": "README.md", "type": "file"}, {"name": "sub", "type": "dir"}],
            )
        },
    )
    check(
        "Cheat Sheet: match (non-sheet files and directories ignored; 1 request)",
        r["status"] == "same" and len(g.calls) == 1,
        r,
    )
    r, _ = runone(
        "owasp_cheatsheets", {ku: listing(sheets + ["Brand_New_Cheat_Sheet"])}
    )
    check(
        "Cheat Sheet: an addition is differs",
        r["status"] == "diff"
        and r["details"]["added"] == ["Brand_New_Cheat_Sheet"]
        and any("added: Brand New" in c for c in r["changes"]),
        r,
    )
    kept = [
        s
        for s in sheets
        if s != "Logging_Cheat_Sheet" and s != "Session_Management_Cheat_Sheet"
    ]
    r, _ = runone("owasp_cheatsheets", {ku: listing(kept)})
    check(
        "Cheat Sheet: a removal is differs (removal of a referenced sheet is warned about first)",
        r["status"] == "diff"
        and r["changes"][0].startswith("sheets referenced by references/sources/owasp-cheatsheets.md")
        and "Logging" in r["changes"][0]
        and "Session Management" in r["changes"][0],
        r,
    )
    ren = [
        (
            s
            if s != "Password_Storage_Cheat_Sheet"
            else "Password_Storage_And_Hashing_Cheat_Sheet"
        )
        for s in sheets
    ]
    r, _ = runone("owasp_cheatsheets", {ku: listing(ren)})
    check(
        "Cheat Sheet: a rename is shown as removal + addition with a possible rename attached",
        r["status"] == "diff"
        and r["details"]["removed"] == ["Password_Storage_Cheat_Sheet"]
        and r["details"]["added"] == ["Password_Storage_And_Hashing_Cheat_Sheet"]
        and r["details"]["rename_candidates"]
        == [
            ["Password_Storage_Cheat_Sheet", "Password_Storage_And_Hashing_Cheat_Sheet"]
        ]
        and any("possible renames" in c for c in r["changes"]),
        r,
    )
    ren3 = [
        (
            s
            if s != "Mass_Assignment_Cheat_Sheet"
            else "Mass_Assignment_Prevention_Cheat_Sheet"
        )
        for s in sheets
    ]
    ren3 = [
        (
            s
            if s != "HTTP_Headers_Cheat_Sheet"
            else "HTTP_Security_Response_Headers_Cheat_Sheet"
        )
        for s in ren3
    ]
    r, _ = runone("owasp_cheatsheets", {ku: listing(ren3)})
    check(
        "Cheat Sheet: a rename that adds words (word containment) is also a possible rename",
        r["status"] == "diff"
        and sorted(r["details"]["rename_candidates"])
        == [
            ["HTTP_Headers_Cheat_Sheet", "HTTP_Security_Response_Headers_Cheat_Sheet"],
            ["Mass_Assignment_Cheat_Sheet", "Mass_Assignment_Prevention_Cheat_Sheet"],
        ],
        r["details"],
    )
    ren2 = [s if s != "Logging_Cheat_Sheet" else "Zebra_Cheat_Sheet" for s in sheets]
    r, _ = runone("owasp_cheatsheets", {ku: listing(ren2)})
    check(
        "Cheat Sheet: removal/addition with distant names is not a possible rename",
        r["status"] == "diff" and r["details"]["rename_candidates"] == [],
        r,
    )
    r, _ = runone("owasp_cheatsheets", {ku: js({"message": "Not Found"})})
    check(
        "Cheat Sheet: a non-array response means could not check",
        r["status"] == "unknown" and "Not Found" in r["reason"],
        r,
    )
    r, _ = runone("owasp_cheatsheets", {ku: js([])})
    check(
        "Cheat Sheet: an empty list means could not check (not misjudged as all removed)",
        r["status"] == "unknown",
        r,
    )
    r, _ = runone(
        "owasp_cheatsheets",
        {
            ku: js(
                [
                    {"name": f"X{i}_Cheat_Sheet.md", "type": "file"}
                    for i in range(DIR_LIMIT)
                ]
            )
        },
    )
    check(
        "Cheat Sheet: a list at the entry limit may be incomplete; could not check",
        r["status"] == "unknown" and "API limit" in r["reason"],
        r,
    )
    r, _ = runone(
        "owasp_cheatsheets",
        {
            ku: FetchError(
                rate_limit_msg(
                    {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1791764487"}
                )
                or "",
                retry=False,
            )
        },
    )
    check(
        "Cheat Sheet: rate limit means could not check (with the reset time)",
        r["status"] == "unknown"
        and "60 requests/hour" in r["reason"]
        and "resets at about" in r["reason"]
        and "UTC" in r["reason"],
        r,
    )
    r, _ = runone("owasp_cheatsheets", {ku: js([1, None, "x", {"name": 5}])})
    check(
        "Cheat Sheet: unexpected elements are ignored (no sheets means could not check)",
        r["status"] == "unknown",
        r,
    )

    # --- network layer ---
    def hdr(**kw):
        m = email.message.Message()
        for k, v in kw.items():
            m[k.replace("_", "-")] = v
        return m

    def raiser(exc):
        def op(req, timeout, ctx):
            raise exc

        return op

    def code(c, **h):
        return urllib.error.HTTPError("https://x", c, "m", hdr(**h), None)

    def fe(exc):
        try:
            get_once("https://x", 1, None, raiser(exc))
        except FetchError as e:
            return e
        return None

    e = fe(code(403, X_RateLimit_Remaining="0", X_RateLimit_Reset="1791764487"))
    check(
        "network: 403 with 0 remaining is the rate limit (no retry)",
        e and "rate limit" in str(e) and not e.retry,
        e,
    )
    e = fe(code(403, X_RateLimit_Remaining="12"))
    check(
        "network: 403 with requests remaining is a plain HTTP error",
        e and str(e) == "HTTP 403" and not e.retry,
        e,
    )
    e = fe(code(404))
    check("network: 404 is not retried", e and str(e) == "HTTP 404" and not e.retry, e)
    e = fe(code(503))
    check("network: 503 is retried", e and e.retry, e)
    e = fe(urllib.error.URLError(socket.timeout("t")))
    check("network: timeout", e and str(e) == "timed out", e)
    e = fe(urllib.error.URLError(ssl.SSLCertVerificationError(1, "bad")))
    check(
        "network: certificate error (cert=True, no retry)", e and e.cert and not e.retry, e
    )
    e = fe(http.client.IncompleteRead(b""))
    check("network: malformed HTTP response", e and "malformed" in str(e), e)
    check(
        "network: a response of exactly the limit is accepted",
        len(get_once("https://x", 1, None, lambda r, t, c: b"x" * MAX_BYTES))
        == MAX_BYTES,
    )
    try:
        get_once("https://x", 1, None, lambda r, t, c: b"x" * (MAX_BYTES + 1))
        check("network: limit exceeded", False)
    except FetchError as ex:
        check("network: limit exceeded", "exceeds" in str(ex), ex)
    try:
        http_get("http://x/", 1)
        check("network: HTTP (non-TLS) URL is refused", False)
    except FetchError as ex:
        check("network: HTTP (non-TLS) URL is refused", "non-HTTPS" in str(ex), ex)
    seen = []

    def op2(req, timeout, ctx):
        seen.append((req.get_header("User-agent"), req.full_url, timeout))
        return b"ok"

    check(
        "network: User-Agent contains web-security-checklist; timeout is passed",
        get_once("https://x/y", 7, None, op2) == b"ok"
        and seen == [(UA, "https://x/y", 7)]
        and "web-security-checklist" in UA,
        seen,
    )
    n = []

    def flaky(url):
        n.append(url)
        if len(n) == 1:
            raise FetchError("HTTP 503")
        return b"ok"

    sl = []
    check(
        "network: 503 is retried once only (waits 1 second)",
        with_retry(flaky, sl.append)("u") == b"ok" and len(n) == 2 and sl == [1],
        (n, sl),
    )
    n2 = []

    def dead(url):
        n2.append(1)
        raise FetchError("HTTP 404", retry=False)

    try:
        with_retry(dead, sl.append)("u")
    except FetchError:
        pass
    check("network: 404 is not retried (1 attempt)", len(n2) == 1)
    t = Tls(
        exists=lambda p: p == "/private/etc/ssl/cert.pem",
        paths=lambda: ssl.DefaultVerifyPaths(None, None, "", "", "", ""),
        make_ctx=lambda c: "ctx:" + c,
    )
    check(
        "network: without a default CA, switches once to a known bundle",
        t.fallback() and t.ctx == "ctx:/private/etc/ssl/cert.pem" and not t.fallback(),
        t.ctx,
    )

    # --- VERSIONS.json validation ---
    def bad(mutate, expect):
        d = copy.deepcopy(real)
        mutate(d)
        p = validate_versions(d)
        return any(expect in x for x in p), p

    for name, mut, exp in (
        ("schema differs", lambda d: d.update(schema=2), "schema"),
        ("sources is empty", lambda d: d.update(sources={}), "sources"),
        (
            "invalid key",
            lambda d: d["sources"].update({"Bad-Key": d["sources"]["asvs"]}),
            "source key",
        ),
        ("adopted missing", lambda d: d["sources"]["asvs"].pop("adopted"), "adopted"),
        (
            "confirmed_on is a nonexistent date",
            lambda d: d["sources"]["asvs"].update(confirmed_on="2026-02-30"),
            "confirmed_on",
        ),
        (
            "unknown method",
            lambda d: d["sources"]["asvs"]["check"].update(method="x"),
            "check.method",
        ),
        (
            "url is not https",
            lambda d: d["sources"]["asvs"]["check"].update(url="http://x"),
            "check.url",
        ),
        ("affects missing", lambda d: d["sources"]["asvs"].pop("affects"), "affects"),
        (
            "invalid categories in affects",
            lambda d: d["sources"]["asvs"]["affects"][0].update(categories="x"),
            "affects[0]",
        ),
        (
            "invalid ASVS version format",
            lambda d: d["sources"]["asvs"].update(adopted="5"),
            "v5.0.0",
        ),
        (
            "invalid CWE year",
            lambda d: d["sources"]["cwe_top25"].update(adopted="25"),
            "4-digit year",
        ),
        (
            "duplicate in CWE ranking",
            lambda d: d["sources"]["cwe_top25"]["adopted_detail"].update(
                ranking=["CWE-1", "CWE-1"]
            ),
            "ranking",
        ),
        (
            "list_url without {year}",
            lambda d: d["sources"]["cwe_top25"]["check"].update(list_url="https://x/"),
            "list_url",
        ),
        (
            "invalid IPA edition format",
            lambda d: d["sources"]["ipa"].update(adopted="7"),
            "改訂第N版",
        ),
        (
            "invalid IPA printing",
            lambda d: d["sources"]["ipa"]["adopted_detail"].update(printing="4"),
            "printing",
        ),
        (
            "invalid IPA date",
            lambda d: d["sources"]["ipa"]["adopted_detail"].update(
                published="2021-13-01"
            ),
            "published",
        ),
        (
            "duplicate in sheet list",
            lambda d: d["sources"]["owasp_cheatsheets"]["adopted_detail"].update(
                sheets=["a", "a"]
            ),
            "sheets",
        ),
        (
            "empty sheet list",
            lambda d: d["sources"]["owasp_cheatsheets"]["adopted_detail"].update(
                sheets=[]
            ),
            "sheets",
        ),
        (
            "invalid referenced",
            lambda d: d["sources"]["owasp_cheatsheets"]["adopted_detail"].update(
                referenced=[1]
            ),
            "referenced",
        ),
        (
            "confirmed_basis missing",
            lambda d: d["sources"]["asvs"].pop("confirmed_basis"),
            "confirmed_basis",
        ),
        (
            "invalid confirmed_basis",
            lambda d: d["sources"]["asvs"].update(confirmed_basis="user"),
            "confirmed_basis",
        ),
        (
            "referenced file not in sheets",
            lambda d: d["sources"]["owasp_cheatsheets"]["adopted_detail"]["referenced"][
                0
            ].update(file="Nope_Cheat_Sheet"),
            "not in sheets",
        ),
        (
            "invalid known_issues",
            lambda d: d["sources"]["asvs"].update(known_issues="x"),
            "known_issues",
        ),
    ):
        ok, p = bad(mut, exp)
        check(f"VERSIONS validation: {name} is NG", ok, p)
    check("VERSIONS validation: a top-level array is NG", validate_versions([]) != [])

    # --- main (arguments, exit codes, output) ---
    def cli(argv, table=None, versions=None, doc=None, clock=None, raw=None, inject_today=True):
        a = parse_args(argv)
        if doc is None and versions is None:
            doc = copy.deepcopy(TEST_DOC)
        if doc is not None:
            tf = tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False, encoding="utf-8"
            )
            json.dump(doc, tf)
            tf.close()
            a.versions = tf.name
        elif versions is not None:
            a.versions = versions
        g = fake(table or {})
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            t = today if inject_today else None
            rc = main(a, None, t, clock, raw) if raw else main(a, g, t)
        if doc is not None:
            os.unlink(a.versions)
        return rc, out.getvalue(), err.getvalue(), g

    ok_table = {
        au: js(base_rel),
        cu: arch(2025),
        iu: ipa("2021年3月31日改訂第7版第4刷公開"),
        ku: listing(sheets),
    }
    rc, out, err, g = cli([], ok_table)
    check(
        "CLI: all match gives rc=0, 1 request per source (4 in total)",
        rc == 0
        and out.count("[match]") == 4
        and "differs 0, match 4" in out
        and len(g.calls) == 4,
        (rc, out),
    )
    rc, out, err, g = cli(
        [], {**ok_table, cu: arch(2025, 2026), tpl.format(year=2026): table(old_rank)}
    )
    check(
        "CLI: differs gives rc=10 with the warning text, affects and known issues",
        rc == 10
        and "[differs] CWE Top 25" in out
        and "affects: references/sources/cwe-top25.md" in out
        and "ask the user whether to update" in out
        and "known issue:" in out,
        (rc, out),
    )
    rc, out, err, g = cli([], {**ok_table, iu: FetchError("HTTP 503", retry=False)})
    check(
        "CLI: only could not check gives rc=0, not a warning",
        rc == 0
        and "[could not check] IPA" in out
        and "warnings present" not in out
        and "could not check 1" in out,
        (rc, out),
    )
    rc, out, err, g = cli(["--offline"])
    check(
        "CLI: --offline makes no requests, rc=0 (not checked 4)",
        rc == 0 and out.count("[not checked]") == 4 and not g.calls,
        (rc, out, g.calls),
    )
    rc, out, err, g = cli(["--source", "ipa"], ok_table)
    check(
        "CLI: --source checks only the given source",
        rc == 0 and g.calls == [iu] and out.count("[match]") == 1,
        (rc, g.calls),
    )
    rc, out, err, g = cli(["--source", "nope"], ok_table)
    check(
        "CLI: unknown --source gives rc=2",
        rc == 2 and "nope" in err and not g.calls,
        (rc, err),
    )
    rc, out, err, g = cli(
        ["--json"], {**ok_table, ku: listing(sheets + ["New_Cheat_Sheet"])}
    )
    try:
        doc = json.loads(out)
    except ValueError:
        doc = {}
    check(
        "CLI: --json gives JSON (summary, warn, results) with rc=10",
        rc == 10
        and doc.get("warn") is True
        and doc.get("summary", {}).get("diff") == 1
        and len(doc.get("results", [])) == 4
        and doc["results"][3]["status"] == "diff"
        and doc["results"][3]["details"]["added"] == ["New_Cheat_Sheet"]
        and doc.get("schema") == SCHEMA,
        (rc, out[:200]),
    )
    d2 = copy.deepcopy(real)
    del d2["sources"]["asvs"]["check"]
    rc, out, err, g = cli([], ok_table, doc=d2)
    check(
        "CLI: invalid VERSIONS.json gives rc=2 (no requests)",
        rc == 2 and "check" in err and not g.calls,
        (rc, err),
    )
    rc, out, err, g = cli([], ok_table, versions="/nonexistent/VERSIONS.json")
    check(
        "CLI: missing VERSIONS.json gives rc=2", rc == 2 and "cannot read" in err, (rc, err)
    )
    tf = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    )
    tf.write("{broken")
    tf.close()
    rc, out, err, g = cli([], ok_table, versions=tf.name)
    os.unlink(tf.name)
    check(
        "CLI: VERSIONS.json that is not JSON gives rc=2", rc == 2 and "JSON" in err, (rc, err)
    )
    argc = []
    for argv in (
        ["--timeout", "0"],
        ["--timeout", "nan"],
        ["--timeout", "-1"],
        ["--timeout", "inf"],
        ["--bogus"],
    ):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(argv)
            argc.append(0)
        except SystemExit as ex:
            argc.append(ex.code)
    check("CLI: invalid arguments give rc=2", argc == [2] * 5, argc)
    a = parse_args([])
    check(
        "CLI: defaults are timeout=20 and network access",
        a.timeout == 20.0 and not a.offline and not a.json and a.source is None,
        a,
    )
    # --- B: confirmation-date age (no network access) ---
    D = datetime.date

    def st(conf, now, months=STALE_MONTHS):
        return stale_info(conf, now, months)

    check(
        "B: exactly 6 months (the deadline day) is not stale (default is 6 months)",
        STALE_MONTHS == 6
        and real.get("stale_after_months") == 6
        and not st("2026-04-12", D(2026, 10, 12))["stale"]
        and st("2026-04-12", D(2026, 10, 12))["due_on"] == "2026-10-12"
        and st("2026-04-12", D(2026, 10, 12))["months"] == 6,
    )
    check(
        "B: 1 day before the deadline is not stale, 1 day after is stale (1 day over)",
        not st("2026-04-12", D(2026, 10, 11))["stale"]
        and st("2026-04-12", D(2026, 10, 13))["stale"]
        and st("2026-04-12", D(2026, 10, 13))["overdue_days"] == 1,
    )
    x = st("2026-08-31", D(2027, 2, 28))
    y = st("2026-08-31", D(2027, 3, 1))
    check(
        "B: month-end rounding (8/31 + 6 months = 2/28 of the next year; 2/28 not stale, 3/1 stale)",
        x["due_on"] == "2027-02-28" and not x["stale"] and y["stale"],
        (x, y),
    )
    check(
        "B: month-end rounding (2/29 in a leap year; 1/31 + 1 month, 8/31 + 6 months, 12/31 + 2 months)",
        add_months(D(2027, 11, 30), 3) == D(2028, 2, 29)
        and add_months(D(2028, 1, 31), 1) == D(2028, 2, 29)
        and add_months(D(2027, 1, 31), 1) == D(2027, 2, 28)
        and add_months(D(2026, 8, 31), 6) == D(2027, 2, 28)
        and add_months(D(2026, 12, 31), 2) == D(2027, 2, 28),
    )
    check(
        "B: starting on a leap day 2/29 (+3 months = 5/29, +12 months = 2/28 of the next year, +48 months = 2/29) and crossing years",
        add_months(D(2028, 2, 29), 3) == D(2028, 5, 29)
        and add_months(D(2028, 2, 29), 12) == D(2029, 2, 28)
        and add_months(D(2028, 2, 29), 48) == D(2032, 2, 29)
        and add_months(D(2026, 11, 15), 3) == D(2027, 2, 15)
        and add_months(D(2026, 10, 12), 24) == D(2028, 10, 12),
    )
    check(
        "B: December carry (9/30 + 3 months = 12/30, 10/31 + 2 months = 12/31, 12/1 + 1 month = 1/1 of the next year)",
        add_months(D(2026, 9, 30), 3) == D(2026, 12, 30)
        and add_months(D(2026, 10, 31), 2) == D(2026, 12, 31)
        and add_months(D(2026, 12, 1), 1) == D(2027, 1, 1),
    )
    f = st("2026-10-20", D(2026, 10, 12))
    check(
        "B: a future confirmation date is state=future and counted as stale (negative elapsed)",
        f["state"] == "future" and f["stale"] and f["elapsed_days"] == -8,
        f,
    )
    check(
        "B: elapsed days (2026-09-02 -> 2026-10-12 is 40 days)",
        st("2026-09-02", D(2026, 10, 12))["elapsed_days"] == 40,
    )
    check(
        "B: overriding N months (with 1 month, 40 days elapsed is stale; with 6 months, not stale)",
        st("2026-09-02", D(2026, 10, 12), 1)["stale"]
        and not st("2026-09-02", D(2026, 10, 12), 6)["stale"],
    )

    def stale_doc(months=None, conf="2026-03-01"):
        d = copy.deepcopy(real)
        for k in d["sources"]:
            d["sources"][k]["confirmed_on"] = conf
        if months is None:
            d.pop("stale_after_months", None)
        else:
            d["stale_after_months"] = months
        return d

    # Confirmation date 2026-03-01 is past 6 months (9/1) on 2026-10-12
    rc, out, err, g = cli(["--offline", "--today", "2026-10-12"], doc=stale_doc())
    check(
        "B: evaluated also with --offline (all stale -> rc=11, warning lines, no requests)",
        rc == 11
        and out.count("[warning] stale confirmation date") == 4
        and "stale confirmation date 4" in out
        and not g.calls,
        (rc, out),
    )
    rc, out, err, g = cli(["--offline", "--today", "2026-09-01"], doc=stale_doc())
    check(
        "B: with --offline, the deadline day gives no warning (rc=0)",
        rc == 0 and "[warning]" not in out and "stale confirmation date 0" in out,
        (rc, out),
    )
    all_fail = {k: FetchError("HTTP 503", retry=False) for k in (au, cu, iu, ku)}
    rc, out, err, g = cli(["--today", "2026-10-12"], all_fail, doc=stale_doc())
    check(
        "B: evaluated even when all retrievals could not check (rc=11; could not check is not a warning)",
        rc == 11
        and out.count("[could not check]") == 4
        and out.count("[warning] stale confirmation date") == 4,
        (rc, out),
    )
    rc, out, err, g = cli(["--today", "2026-10-12"], all_fail)
    check(
        "B: could not check with current confirmation dates gives rc=0",
        rc == 0 and "stale confirmation date 0" in out,
        (rc, out),
    )
    dd = stale_doc()
    rc, out, err, g = cli(
        ["--today", "2026-10-12"],
        {**ok_table, cu: arch(2025, 2026), tpl.format(year=2026): table(old_rank)},
        doc=dd,
    )
    check(
        "B: differs and stale together give rc=10 (A takes precedence; both shown)",
        rc == 10 and "[differs] CWE" in out and "[warning] stale confirmation date" in out,
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12", "--stale-months", "12"], doc=stale_doc()
    )
    check("B: overridden by --stale-months (not stale with 12 months)", rc == 0, (rc, out))
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12", "--stale-months", "3"],
        doc=stale_doc(conf="2026-06-01"),
    )
    check(
        "B: with --stale-months 3, confirmation date 2026-06-01 is stale (not stale with the default 6 months)",
        rc == 11 and "3-month" in out,
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12", "--stale-months", "1"],
        doc=stale_doc(months=12),
    )
    check(
        "B: --stale-months takes precedence over stale_after_months in VERSIONS.json",
        rc == 11 and "1-month" in out,
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12"], doc=stale_doc(months=12)
    )
    check(
        "B: stale_after_months in VERSIONS.json is the default (not stale with 12 months)",
        rc == 0,
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12"], doc=stale_doc(months=None)
    )
    check(
        "B: without stale_after_months, 6 months (confirmation date 2026-03-01 is stale)",
        rc == 11 and "6-month" in out,
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12"],
        doc=stale_doc(months=None, conf="2026-06-01"),
    )
    check(
        "B: without stale_after_months, 6 months (confirmation date 2026-06-01 is not stale)",
        rc == 0 and "6-month deadline 2026-12-01" in out,
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--offline", "--json", "--today", "2026-10-12"], doc=stale_doc()
    )
    try:
        dj = json.loads(out)
    except ValueError:
        dj = {}
    r0 = (dj.get("results") or [{}])[0]
    check(
        "B: --json contains stale (per source), warn_stale and stale_after_months",
        rc == 11
        and dj.get("warn_stale") is True
        and dj.get("warn_diff") is False
        and dj.get("stale_after_months") == 6
        and dj["summary"]["stale"] == 4
        and r0.get("stale", {}).get("state") == "stale"
        and r0["stale"]["elapsed_days"] == 225
        and r0["stale"]["due_on"] == "2026-09-01"
        and r0["stale"]["overdue_days"] == 41,
        (rc, out[:300]),
    )
    rc, out, err, g = cli(
        ["--offline", "--today", "2026-10-12"], doc=stale_doc(conf="2026-10-20")
    )
    check(
        "B: a future confirmation date gives a warning (rc=11, not invalid input)",
        rc == 11 and "confirmation date is in the future" in out,
        (rc, out),
    )
    d3 = stale_doc()
    d3["sources"]["asvs"]["confirmed_on"] = "2026-9-2"
    rc, out, err, g = cli(["--offline"], doc=d3)
    check(
        "B: an invalid confirmation-date format makes VERSIONS.json invalid (rc=2)",
        rc == 2 and "confirmed_on" in err,
        (rc, err),
    )
    d3["sources"]["asvs"]["confirmed_on"] = "2026-02-30"
    rc, out, err, g = cli(["--offline"], doc=d3)
    check("B: a nonexistent confirmation date also gives rc=2", rc == 2, (rc, err))
    for bad_m in (0, -1, 121, "3", True, 2.5):
        rc, out, err, g = cli(["--offline"], doc=stale_doc(months=bad_m))
        check(
            f"B: stale_after_months={bad_m!r} gives rc=2",
            rc == 2 and "stale_after_months" in err,
            (rc, err),
        )
    rc, out, err, g = cli(
        ["--offline", "--brief", "--today", "2026-10-12"], doc=stale_doc()
    )
    lines = out.strip().split("\n")
    check(
        "B: --brief prints the warnings one per line (4 lines)",
        rc == 11
        and len(lines) == 4
        and all("stale confirmation date" in x for x in lines)
        and "[not checked]" not in out,
        (rc, out),
    )
    rc, out, err, g = cli(["--offline", "--brief", "--today", "2026-10-12"])
    check(
        "B: --brief prints nothing without warnings (rc=0)",
        rc == 0 and out == "",
        (rc, out),
    )
    rc, out, err, g = cli(
        ["--brief", "--today", "2026-10-12"],
        {**ok_table, ku: listing(sheets + ["New_Cheat_Sheet"])},
    )
    check(
        "B: --brief also prints differs on one line",
        rc == 10 and out.count("source differs") == 1,
        (rc, out),
    )
    argc = []
    for argv in (
        ["--stale-months", "0"],
        ["--stale-months", "x"],
        ["--stale-months", "121"],
        ["--today", "2026-13-01"],
        ["--today", "yesterday"],
        ["--json", "--brief"],
    ):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(argv)
            argc.append(0)
        except SystemExit as ex:
            argc.append(ex.code)
    check(
        "B: invalid --stale-months, --today, and --json with --brief give rc=2",
        argc == [2] * 6,
        argc,
    )
    rc, out, err, g = cli(["--offline"], inject_today=False)
    check(
        "B: without --today, evaluated on the run date (the actual date)",
        out.startswith(f"Latest-edition check of sources ({datetime.date.today().isoformat()}"),
        (rc, out[:60]),
    )

    # --- low-6: sanitizing external text ---
    evil = "a\x85b\u202ec\u200bd\u2066e\ufeffg\x1b[31m\n\u2069"
    check(
        "sanitize: C1 controls, direction controls, zero-width, BOM, ESC and newlines become spaces",
        clean(evil) == "a b c d e g [31m"
        and not UNSAFE_RE.search(clean(evil))
        and clean("\u200f\u200e") == "",
        repr(clean(evil)),
    )
    bad_rel = rel(
        "v5.1.0_release", name="\u202eevil\x85", body="x\u200by\u2066z\x9b[0m"
    )
    r, _ = runone("asvs", {au: js([bad_rel, *base_rel])})
    txt = render(
        run(real, fake({au: js([bad_rel, *base_rel])}), False, ["asvs"], today)
    )
    check(
        "sanitize: invisible characters in release name and body do not remain in the output",
        r["status"] == "diff"
        and not UNSAFE_RE.search(
            r["details"]["release_name"] + r["details"]["notes_excerpt"]
        )
        and not re.search("[\u202e\u200b\u2066\x85\x9b]", txt),
        r["details"],
    )
    odd = [
        {"name": "Evil\u202e_Cheat_Sheet.md", "type": "file"},
        {"name": "A B_Cheat_Sheet.md", "type": "file"},
        {"name": "x\x1b[0m_Cheat_Sheet.md", "type": "file"},
        {"name": "日本語_Cheat_Sheet.md", "type": "file"},  # non-ASCII name (must be rejected)
        {"name": "Good-Name.v2_Cheat_Sheet.md", "type": "file"},
    ]
    r, _ = runone(
        "owasp_cheatsheets",
        {ku: js([{"name": x + ".md", "type": "file"} for x in sheets] + odd)},
    )
    check(
        "sanitize: only sheet names matching [A-Za-z0-9_.-]+ are taken (others ignored)",
        r["status"] == "diff" and r["details"]["added"] == ["Good-Name.v2_Cheat_Sheet"],
        r["details"],
    )

    # --- low-7: interpreting the CWE ranking table ---
    def table_r(pairs):
        rows = "".join(
            f'<tr><td style="x"><b>{rk}</b></td>\n'
            f'<td><a href="/d/{c[4:]}.html">{c}</a></td></tr>'
            for rk, c in pairs
        )
        return f"<table>{rows}</table>".encode()

    def cwe_diff(tbl):
        r, _ = runone("cwe_top25", {cu: arch(2025, 2026), tpl.format(year=2026): tbl})
        return r

    two = list(enumerate(old_rank, 1))
    r = cwe_diff(table_r(two + [(26, "CWE-5000"), (27, "CWE-5001")]))
    check(
        "CWE ranking table: with 26 or more rows only ranks 1-25 are taken (rank 26 and below are not additions)",
        r["status"] == "diff"
        and not any(c.startswith("added") for c in r["changes"])
        and any("same as" in c for c in r["changes"]),
        r["changes"],
    )
    for name, pairs in (
        ("duplicate rank", two[:3] + [(3, "CWE-5000")] + two[4:]),
        ("missing rank (24 rows)", two[:24]),
        ("duplicate CWE number", two[:24] + [(25, old_rank[0])]),
        ("missing rank with rank 26 mixed in", two[:24] + [(26, "CWE-5000")]),
    ):
        r = cwe_diff(table_r(pairs))
        check(
            f"CWE ranking table: {name} gives no false additions/removals, only 'could not be checked (cannot interpret the ranking table)'",
            r["status"] == "diff"
            and any(
                "ranking table could not be checked (cannot interpret the ranking table" in c for c in r["changes"]
            )
            and not any(
                c.startswith(("added:", "removed:", "rank change:")) for c in r["changes"]
            ),
            r["changes"],
        )

    # --- low-7: a mention of a newer IPA edition gives "needs checking" (not differs) ---
    r, _ = runone(
        "ipa",
        {
            iu: ipa("2021年3月31日改訂第7版第4刷公開").replace(
                b"</body>", "<p>次の改訂第8版を準備中</p></body>".encode()
            )
        },
    )
    check(
        "IPA: a mention of an edition newer than the Japanese edition attaches needs checking (status stays match)",
        r["status"] == "same" and r["hints"] and "改訂第8版" in r["hints"][0],
        r,
    )
    txt = render(
        run(
            real,
            fake(
                {
                    iu: ipa("2021年3月31日改訂第7版第4刷公開").replace(
                        b"</body>", "<p>改訂第8版</p></body>".encode()
                    )
                }
            ),
            False,
            ["ipa"],
            today,
        )
    )
    check(
        "IPA: needs checking appears in the output as \"needs checking:\"",
        "needs checking: the page mentions 改訂第8版" in txt,
        txt,
    )
    r, _ = runone("ipa", {iu: ipa("2021年3月31日改訂第7版第4刷公開")})
    check("IPA: mentions of older editions only give no needs checking", r["hints"] == [], r["hints"])

    # --- low-9: origin of the confirmation date ---
    out_ = run(real, fake({}), True, None, today)
    txt = render(out_)
    br = brief(run(real, fake({}), True, None, datetime.date(2030, 1, 1)))
    jr = {x["key"]: x for x in out_["results"]}
    check(
        "confirmation-date origin: introduced gets the introduction-date note, human does not",
        "last confirmed on" not in txt.split("[not checked] IPA")[0].split("OWASP ASVS")[0]
        and txt.count(INTRODUCED) == 2
        and "confirmed on 2026-09-02;" in txt
        and jr["ipa"]["confirmed_basis"] == "introduced"
        and jr["ipa"]["stale"]["confirmed_basis"] == "introduced"
        and jr["asvs"]["confirmed_basis"] == "human",
        txt,
    )
    check(
        "confirmation-date origin: --brief (stale confirmation date) also shows the introduction-date note (not for human)",
        br.count(INTRODUCED) == 2 and "ASVS: stale confirmation date (confirmed on 2026-09-02;" in br,
        br,
    )
    rc, out, err, g = cli(["--offline", "--json", "--today", "2026-10-12"])
    dj = json.loads(out)
    check(
        "confirmation-date origin: --json contains confirmed_basis",
        [x["confirmed_basis"] for x in dj["results"]]
        == ["human", "human", "introduced", "introduced"],
        out[:200],
    )

    # --- mid-3: overall deadline for the run ---
    class Clock:
        t = 0.0

        def __call__(self):
            return self.t

    def dl_run(argv, per_call, table, doc=None):
        clk, seen = Clock(), []

        def raw(url, timeout):
            seen.append((url, timeout))
            clk.t += per_call
            v = table.get(url)
            if v is None:
                raise FetchError("HTTP 404", retry=False)
            if isinstance(v, Exception):
                raise v
            return v

        rc, out, err, g = cli(argv, doc=doc, clock=clk, raw=raw)
        return rc, out, seen

    rc, out, seen = dl_run(["--today", "2026-10-12"], 50, ok_table)
    check(
        "deadline (90 s): when exceeded, the remaining sources are 'could not check (overall deadline exceeded)' with no requests",
        rc == 0
        and len(seen) == 2
        and out.count("[match]") == 2
        and out.count("[could not check]") == 2
        and out.count("overall deadline exceeded") == 2,
        (rc, out, seen),
    )
    rc, out, seen = dl_run(["--today", "2026-10-12"], 50, ok_table, doc=stale_doc())
    check(
        "deadline: confirmation-date age (B) is evaluated for all even after the deadline (rc=11)",
        rc == 11
        and out.count("[warning] stale confirmation date") == 4
        and out.count("overall deadline exceeded") == 2,
        (rc, out),
    )
    rc, out, seen = dl_run(["--deadline", "30", "--today", "2026-10-12"], 25, ok_table)
    check(
        "deadline: the per-request timeout is cut down to the time left (20 s -> 5 s left)",
        [t for _, t in seen] == [20.0, 5.0] and out.count("overall deadline exceeded") == 2,
        seen,
    )
    rc, out, seen = dl_run(["--deadline", "5", "--timeout", "20"], 1, ok_table)
    check(
        "deadline: if in time, all are retrieved, with the timeout cut down to the time left (5, 4, 3, 2 s)",
        [t for _, t in seen] == [5.0, 4.0, 3.0, 2.0] and "overall deadline exceeded" not in out,
        seen,
    )
    rc, out, seen = dl_run(["--today", "2026-10-12"], 1, ok_table)
    check(
        "deadline: default is 90 s (4 sources in 4 s do not exceed it; timeout stays 20 s)",
        len(seen) == 4
        and {t for _, t in seen} == {20.0}
        and "overall deadline exceeded" not in out,
        seen,
    )
    rc, out, seen = dl_run(["--deadline", "1", "--today", "2026-10-12"], 5, ok_table)
    check(
        "deadline: exceeded by the first retrieval, the remaining 3 make no requests",
        len(seen) == 1 and out.count("overall deadline exceeded") == 3,
        (seen, out),
    )
    argc = []
    for argv in (
        ["--deadline", "0"],
        ["--deadline", "nan"],
        ["--deadline", "-5"],
        ["--deadline", "inf"],
    ):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(argv)
            argc.append(0)
        except SystemExit as ex:
            argc.append(ex.code)
    check("deadline: invalid --deadline gives rc=2", argc == [2] * 4, argc)
    check("deadline: default is 90 s", parse_args([]).deadline == 90.0 and DEADLINE < 120)

    # No traceback even for an unexpected exception (a response that breaks the code's assumptions)
    r, _ = runone("asvs", {au: js([{"tag_name": 5, "draft": False}, "x", None])})
    check(
        "a response with only unexpected elements means could not check (no traceback)",
        r["status"] == "unknown",
        r,
    )
    r, _ = runone("asvs", {au: ValueError("boom")})
    check(
        "an unexpected exception means could not check (type is shown)",
        r["status"] == "unknown" and "ValueError" in r["reason"],
        r,
    )
    # Sanitizing external text
    r, _ = runone(
        "asvs", {au: js([rel("v5.1.0_release", body="a\x1b[31m\n\n" + "x" * 2000)])}
    )
    ex = r["details"]["notes_excerpt"]
    check(
        "release notes excerpt is one line, without control characters, length-limited",
        "\n" not in ex and "\x1b" not in ex and len(ex) <= EXCERPT,
        len(ex),
    )
    # Bundled VERSIONS.json: only checks that it passes validation (at the top) and that --offline gives rc 0 or 11
    rc, out, err, g = cli(["--offline"], versions=real_path)
    check(
        "bundled VERSIONS.json with --offline gives rc 0 or 11 (no requests)",
        rc in (0, 11) and "[not checked]" in out and not g.calls,
        (rc, out[:200], err[:200]),
    )
    print("SELF-TEST", "OK" if not fails else f"NG({fails})")
    return 1 if fails else 0


def _st_entry(main_globals, *args, **kwargs):
    """Copy the names (globals()) of the main module, run self_test and return its result."""
    global _MAIN_FILE, _MAIN_GLOBALS
    g = globals()
    for k, v in main_globals.items():
        if not (k.startswith("__") and k.endswith("__")) and k not in g:
            g[k] = v
    _MAIN_FILE = main_globals["__file__"]
    _MAIN_GLOBALS = main_globals
    return self_test(*args, **kwargs)
