"""Body of the fetch_epss_kev.py self-test (--self-test). Split out of the main file (to reduce reading; P6).
Not run on its own; `python3 scripts/fetch_epss_kev.py --self-test` calls it.
Copies the names (functions, constants) of the main module into this module's namespace, then runs the original code
unchanged. Report fixtures (sections 5 and 8) and failure reasons stay in Japanese: they are the Japanese report format."""
from __future__ import annotations

import argparse
import datetime
import decimal
import hashlib
import http.client
import json
import math
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

_MAIN_FILE = None  # path of the main file (set by _st_entry)
_MAIN_GLOBALS = None  # globals() of the main file; tests that change a main constant temporarily rewrite this


def self_test() -> int:
    import contextlib
    import io
    import types

    fails = 0

    def check(name, ok, detail=""):
        nonlocal fails
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}{'' if ok else ': ' + str(detail)}")

    def js(o):
        return json.dumps(o).encode()

    kev_doc = {
        "catalogVersion": "2026.10.08",
        "dateReleased": "2026-10-08T15:00:00.000Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "dateAdded": "2021-12-10",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "requiredAction": "x" * 250,
            }
        ],
    }
    base = {
        f"{OSV_API}GHSA-aaaa-bbbb-cccc": js(
            {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2021-44228"]}
        ),
        f"{OSV_API}GHSA-dddd-eeee-ffff": js(
            {"id": "GHSA-dddd-eeee-ffff", "aliases": ["CVE-2099-0001"]}
        ),
        f"{OSV_API}PYSEC-2020-1": js(
            {"id": "PYSEC-2020-1", "aliases": ["GHSA-zzzz-yyyy-xxxx"]}
        ),
        KEV_URL: js(kev_doc),
    }

    def queried(url):
        return urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["cve"][0].split(
            ","
        )

    def epss_resp(url):
        rows = [
            {
                "cve": c,
                "epss": "0.034250000",
                "percentile": "0.885880000",
                "date": "2026-10-08",
            }
            for c in queried(url)
            if c != "CVE-2099-0001"
        ]
        return js({"status": "OK", "data": rows})

    def fake(over=None, log=None):
        def get(url):
            if log is not None:
                log.append(url)
            r = (over or {}).get(url, base.get(url))
            if url.startswith(EPSS_API + "?") and r is None:
                r = (over or {}).get("EPSS", epss_resp)
            if callable(r):
                return r(url)
            if isinstance(r, Exception):
                raise r
            if r is None:
                raise FetchError("HTTP 404", retry=False)
            return r

        return get

    def net(over=None, log=None):  # goes through http_get and retries (only the opener is replaced)
        f = fake(over, log)
        return with_retry(
            lambda u: http_get(u, 1, None, lambda req, t, ctx: f(req.full_url)),
            lambda s: None,
        )

    def run_main(ids, get, out=None, kev_cache=None, text=None, status=False, lang="ja"):
        with tempfile.TemporaryDirectory() as td:
            src = None
            if text is not None:
                src = os.path.join(td, "sca.txt")
                with open(src, "w", encoding="utf-8") as f:
                    f.write(text)
            a = argparse.Namespace(
                from_text=src,
                id=ids,
                out=out or os.path.join(td, "o.json"),
                kev_cache=kev_cache,
                timeout=1.0,
                status_line=status,
                lang=lang,
            )
            buf, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                rc = main(a, get)
            doc = None
            if rc == 0 and os.path.exists(a.out):
                with open(a.out, encoding="utf-8") as f:
                    doc = json.load(f)
            return rc, doc, buf.getvalue() + err.getvalue()

    now = "2026-10-09T00:00:00Z"
    # Normal: GHSA->CVE->EPSS->KEV listed/not listed, no_cve, EPSS not_found, direct CVE (no OSV lookup)
    log: list[str] = []
    d = build(
        ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff", "PYSEC-2020-1", "CVE-2023-0001"],
        fake(log=log),
        now=now,
    )
    e = {x["id"]: x for x in d["entries"]}
    it = e["GHSA-aaaa-bbbb-cccc"]["items"][0]
    check(
        "normal GHSA->CVE->EPSS->KEV listed",
        it["cve"] == "CVE-2021-44228"
        and it["epss"] == 0.03425
        and it["percentile"] == 0.88588
        and it["epss_date"] == "2026-10-08"
        and it["epss_error"] is None
        and it["kev"] is True
        and it["kev_ransomware"] == "Known"
        and len(it["kev_required_action"]) == ACTION_MAX
        and it["urls"]["advisory"]
        == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"
        and it["urls"]["nvd"] == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        it,
    )
    it = e["CVE-2023-0001"]["items"][0]
    check(
        "direct CVE, not in KEV, no OSV lookup",
        it["kev"] is False
        and it["kev_date_added"] is None
        and it["urls"]["advisory"] == "https://osv.dev/vulnerability/CVE-2023-0001"
        and not any(u.startswith(OSV_API + "CVE") for u in log),
        (it, log),
    )
    it = e["GHSA-dddd-eeee-ffff"]["items"][0]
    check(
        "EPSS not_found",
        it["epss_status"] == "not_found"
        and it["epss"] is None
        and it["epss_error"] is None
        and it["kev"] is False,
        it,
    )
    check(
        "no_cve",
        e["PYSEC-2020-1"]["status"] == "no_cve" and e["PYSEC-2020-1"]["items"] == [],
        e["PYSEC-2020-1"],
    )
    check(
        "sources (KEV version, sha256, score_date)",
        d["sources"]["kev"]["catalog_version"] == "2026.10.08"
        and d["sources"]["kev"]["sha256"] == hashlib.sha256(js(kev_doc)).hexdigest()
        and d["sources"]["epss"]["score_date"] == "2026-10-08"
        and sum(u == KEV_URL for u in log) == 1,
        d["sources"],
    )
    check("output JSON schema (normal)", validate(d) == [], validate(d))
    # OSV failure (network failure, invalid JSON)
    d2 = build(
        ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"],
        fake(
            {
                OSV_API + "GHSA-aaaa-bbbb-cccc": FetchError("タイムアウト"),
                OSV_API + "GHSA-dddd-eeee-ffff": b"<html>",
            }
        ),
        now=now,
    )
    e2 = {x["id"]: x for x in d2["entries"]}
    check(
        "OSV failure",
        e2["GHSA-aaaa-bbbb-cccc"]["status"] == "error"
        and "タイムアウト" in e2["GHSA-aaaa-bbbb-cccc"]["error"],
        e2,
    )
    check(
        "invalid JSON response (OSV)",
        e2["GHSA-dddd-eeee-ffff"]["status"] == "error"
        and "不正なJSON" in e2["GHSA-dddd-eeee-ffff"]["error"],
        e2,
    )
    check(
        "KEV is not fetched when OSV fails for every ID",
        d2["sources"]["kev"]["catalog_version"] is None and validate(d2) == [],
    )
    # EPSS failure (network failure, invalid JSON, no data)
    for name, r in (
        ("network", FetchError("HTTP 503")),
        ("invalid JSON", b"{"),
        ("no data", js({"status": "OK"})),
    ):
        d3 = build(["CVE-2021-44228"], fake({"EPSS": r}), now=now)
        it = d3["entries"][0]["items"][0]
        check(
            f"EPSS failure ({name})",
            it["epss"] is None
            and it["epss_status"] == "error"
            and it["epss_error"]
            and it["kev"] is True
            and validate(d3) == []
            and "EPSS failed" in summary(d3, "o"),
            it,
        )
    # KEV fetch failure, invalid KEV
    for name, r in (
        ("network", FetchError("接続失敗 (x)")),
        ("invalid JSON", b"\xff\xfe"),
        ("wrong shape", js([])),
    ):
        d4 = build(["CVE-2021-44228"], fake({KEV_URL: r}), now=now)
        it = d4["entries"][0]["items"][0]
        check(
            f"KEV fetch failure ({name})",
            it["kev"] is None
            and d4["sources"]["kev"]["error"]
            and it["epss_status"] == "ok"
            and validate(d4) == [],
            (it, d4["sources"]["kev"]),
        )
    # Abnormal HTTP response (IncompleteRead, BadStatusLine): other IDs continue, rc=0
    log = []
    rc, doc, _ = run_main(
        ["GHSA-aaaa-bbbb-cccc", "CVE-2023-0001"],
        net({OSV_API + "GHSA-aaaa-bbbb-cccc": http.client.IncompleteRead(b"x")}, log),
    )
    ent = {x["id"]: x for x in (doc or {}).get("entries", [])}
    check(
        "IncompleteRead (OSV) -> only that ID is error, retried, rc=0",
        rc == 0
        and "IncompleteRead" in ent["GHSA-aaaa-bbbb-cccc"]["error"]
        and ent["CVE-2023-0001"]["items"][0]["epss_status"] == "ok"
        and log.count(OSV_API + "GHSA-aaaa-bbbb-cccc") == RETRIES + 1,
        (rc, ent, log),
    )
    rc, doc, out = run_main(
        ["CVE-2021-44228"], net({"EPSS": http.client.BadStatusLine("x")})
    )
    it = doc["entries"][0]["items"][0] if doc else {}
    check(
        "BadStatusLine (EPSS) -> only EPSS is error, KEV continues, rc=0",
        rc == 0
        and it.get("epss_status") == "error"
        and "BadStatusLine" in it.get("epss_error", "")
        and it.get("kev") is True
        and "EPSS failed" in out,
        (rc, it, out),
    )
    # Type and range of external values (NaN, out of range, wrong type, date) and an EPSS response with one broken row
    bad_rows = {
        "CVE-2024-00001": {"epss": "NaN", "percentile": "0.5"},
        "CVE-2024-00002": {"epss": "1.5", "percentile": "0.5"},
        "CVE-2024-00003": {"epss": "0.1", "percentile": [1]},
        "CVE-2024-00004": {"epss": float("nan"), "percentile": 0.5},
        "CVE-2024-00005": {"epss": True, "percentile": 0.5},
        "CVE-2024-00006": {"percentile": "0.5"},
        "CVE-2024-00007": {"epss": "０.５", "percentile": "0.5"},
        "CVE-2024-00010": {"epss": 10**400, "percentile": "0.5"},
        "CVE-2024-00011": {"epss": "1" + "0" * 400, "percentile": "0.5"},
    }

    def epss_bad(url):
        rows = [dict(v, cve=c, date="2026-10-08") for c, v in bad_rows.items()]
        rows.append(
            {
                "cve": "CVE-2024-00008",
                "epss": "0.2",
                "percentile": "0.9",
                "date": "2026/10/08",
            }
        )
        rows.append(
            {"cve": "CVE-2024-00009", "epss": 0, "percentile": 1, "date": "2026-10-08"}
        )
        rows.append("broken")
        return json.dumps({"data": rows}).encode()

    kev_bad = dict(
        kev_doc,
        catalogVersion=5,
        vulnerabilities=[
            {
                "cveID": "CVE-2024-00008",
                "dateAdded": 20211210,
                "dueDate": "2021-12-24",
                "requiredAction": ["x"],
            }
        ],
    )
    d8 = build(
        sorted(bad_rows) + ["CVE-2024-00008", "CVE-2024-00009"],
        fake({"EPSS": epss_bad, KEV_URL: js(kev_bad)}),
        now=now,
    )
    its = {x["id"]: x["items"][0] for x in d8["entries"]}
    bad_ok = all(
        its[c]["epss_status"] == "error"
        and its[c]["epss"] is None
        and its[c]["epss_error"]
        for c in bad_rows
    )
    i8, i9 = its["CVE-2024-00008"], its["CVE-2024-00009"]
    check(
        "an EPSS row with NaN/out of range/wrong type makes only that CVE error",
        bad_ok,
        {c: its[c]["epss_error"] for c in bad_rows},
    )
    check(
        "with one broken EPSS row the other rows are ok (an invalid date is null)",
        i8["epss_status"] == "ok"
        and i8["epss_date"] is None
        and i9["epss"] == 0.0
        and i9["percentile"] == 1.0,
        (i8, i9),
    )
    check(
        "wrong KEV types become null (catalog_version, dates, requiredAction)",
        d8["sources"]["kev"]["catalog_version"] is None
        and i8["kev"] is True
        and i8["kev_date_added"] is None
        and i8["kev_due_date"] == "2021-12-24"
        and i8["kev_required_action"] is None
        and validate(d8) == []
        and json.dumps(d8, allow_nan=False) != "",
        i8,
    )
    # KEV cache saving
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "kev.json")
        build(["CVE-2021-44228"], fake(), kev_cache=p, now=now)
        with open(p, "rb") as fb:
            check("--kev-cache keeps the fetched content", fb.read() == js(kev_doc))
    # Write destinations are checked before any network access
    log = []
    rc, _, _ = run_main(
        ["CVE-2021-44228"], fake(log=log), out="/nonexistent-dir/o.json"
    )
    check("--out not writable -> rc=2, no network access", rc == 2 and log == [], (rc, log))
    with tempfile.TemporaryDirectory() as td:
        rc, _, _ = run_main(["CVE-2021-44228"], fake(log=log), kev_cache=td)
    check("--kev-cache not writable -> rc=2, no network access", rc == 2 and log == [], (rc, log))
    # Batch split (51 -> 50 + 1)
    log = []
    many = [f"CVE-2024-{n:05d}" for n in range(51)]
    d5 = build(many, fake(log=log), now=now)
    q = [u for u in log if u.startswith(EPSS_API)]
    check(
        "EPSS batch split (51)",
        [len(queried(u)) for u in q] == [50, 1]
        and all(i["epss_status"] == "ok" for x in d5["entries"] for i in x["items"]),
        q,
    )
    # ID extraction (several forms, duplicates, boundaries)
    text = (
        "lodash  GHSA-jf85-cpcp-j695 https://github.com/advisories/"
        "GHSA-jf85-cpcp-j695\n"
        "CVE-2021-44228, CVE-2021-44228 PYSEC-2021-19 GO-2022-0969 RUSTSEC-2021-0078 "
        "OSV-2020-111\n"
        "XCVE-2020-1111 CVE-2020-12 GHSA-AAAA-bbbb-cccc"
    )
    got = extract_ids(text)
    want = [
        "GHSA-jf85-cpcp-j695",
        "CVE-2021-44228",
        "PYSEC-2021-19",
        "GO-2022-0969",
        "RUSTSEC-2021-0078",
        "OSV-2020-111",
        "GHSA-aaaa-bbbb-cccc",
    ]
    check("ID extraction (several forms, duplicates, boundaries)", got == want, got)
    # Boundaries around IDs (Japanese and é are boundaries; full-width letters/digits and a preceding - are part of a word)
    bounds: tuple[tuple[str, list[str]], ...] = (
        ("脆弱性CVE-2021-44228が見つかった", ["CVE-2021-44228"]),
        ("CVE-2021-44228の修正", ["CVE-2021-44228"]),
        ("CVE-2021-44228é", ["CVE-2021-44228"]),
        ("éCVE-2021-44228", ["CVE-2021-44228"]),
        ("ａCVE-2021-44228", []),
        ("CVE-2021-4422８", []),
        ("CVE-2021-44228ｂ", []),
        ("-CVE-2021-44228", []),
        ("CVE-2021-44228-", ["CVE-2021-44228"]),
        ("CVE-2021-44228", ["CVE-2021-44228"]),
        ("x\nCVE-2021-44228\n", ["CVE-2021-44228"]),
        (
            "（GHSA-jf85-cpcp-j695）、PYSEC-2021-19。",
            ["GHSA-jf85-cpcp-j695", "PYSEC-2021-19"],
        ),
    )
    for t, w in bounds:
        check(f"ID boundary: {t!r}", extract_ids(t) == w, extract_ids(t))
    # ID normalization (both --id and --from-text are validated and de-duplicated after normalization)
    ids, bad = collect_ids(
        "cve-2021-44228 ghsa-JF85-CPCP-J695 pysec-2021-19 Go-2022-0969 "
        "rustsec-2021-0078 osv-2020-111"
        " GO-2022-0969 OSV-2020-111",
        [
            "CVE-2021-44228",
            "Cve-2021-44228",
            " GHSA-jf85-cpcp-j695",
            "rustsec-2021-0078",
            "go-2022-0969",
            "Osv-1-2",
        ],
    )
    check(
        "ID normalization (upper case, GHSA body lower case, de-duplication, GO/OSV upper case only)",
        ids
        == [
            "CVE-2021-44228",
            "GHSA-jf85-cpcp-j695",
            "PYSEC-2021-19",
            "RUSTSEC-2021-0078",
            "GO-2022-0969",
            "OSV-2020-111",
        ]
        and bad == ["go-2022-0969", "Osv-1-2"],
        (ids, bad),
    )
    rc, doc, _ = run_main(["cve-2021-44228"], fake())
    check(
        "lower-case --id is accepted and the output id is normalized",
        rc == 0 and doc["entries"][0]["id"] == "CVE-2021-44228",
        doc,
    )
    # IDs with full-width digits (--id gives rc=2, --from-text ignores them, no effect on the batch of valid CVEs)
    rc, _, _ = run_main(["CVE-２０２１-44228"], fake())
    check("--id with full-width digits gives rc=2", rc == 2, rc)
    log = []
    rc, doc, _ = run_main(
        [],
        fake(log=log),
        text="CVE-２０２１-44228 CVE-2021-4422８ CVE-2021-44228 ｃｖｅ-2021-1234",
    )
    check(
        "IDs containing full-width characters are ignored in --from-text; valid CVEs are ok",
        rc == 0
        and [x["id"] for x in doc["entries"]] == ["CVE-2021-44228"]
        and doc["entries"][0]["items"][0]["epss_status"] == "ok",
        (doc, log),
    )
    log = []
    d9 = build(["CVE-２０２１-44228", "CVE-2021-44228"], fake(log=log), now=now)
    check(
        "a malformed ID is error (no network access); valid CVEs in the same run are unaffected",
        d9["entries"][0]["status"] == "error"
        and d9["entries"][1]["items"][0]["epss_status"] == "ok"
        and all(u.isascii() for u in log)
        and validate(d9) == [],
        (d9["entries"], log),
    )
    check(
        "epss_url encodes the CVE",
        epss_url(["CVE-1/2", "CVE-2021-44228"]).endswith(
            "cve=CVE-1%2F2,CVE-2021-44228"
        ),
    )
    log = []
    d6 = build([], fake(log=log), now=now)
    check(
        "no IDs (entries empty, no network access)",
        d6["entries"] == [] and log == [] and validate(d6) == [],
        log,
    )
    # Retries (2 failures -> success on the 3rd; 429 is retried; 4xx is not)
    calls = []

    def flaky(url):
        calls.append(url)
        if len(calls) < 3:
            raise FetchError("HTTP 503")
        return b"ok"

    waits: list[int] = []
    check(
        "retries (up to 2, with waits)",
        with_retry(flaky, waits.append)("https://x") == b"ok" and waits == [1, 2],
    )
    calls.clear()

    def busy(req, timeout, ctx):
        calls.append(req.full_url)
        if len(calls) < 3:
            raise urllib.error.HTTPError(
                req.full_url, 429, "Too Many Requests", {}, None
            )
        return b"ok"

    waits = []
    r = with_retry(lambda u: http_get(u, 1, None, busy), waits.append)("https://x")
    check("429 is retried", r == b"ok" and waits == [1, 2] and len(calls) == 3, calls)
    calls.clear()

    def nf(url):
        calls.append(url)
        raise FetchError("HTTP 404", retry=False)

    try:
        with_retry(nf, lambda s: None)("https://x")
        ok = False
    except FetchError:
        ok = len(calls) == 1
    check("4xx is not retried", ok, calls)
    try:
        http_get("http://example.invalid/", 1)
        ok = False
    except FetchError as ex:
        ok = "HTTPS以外" in str(ex)
    check("non-HTTPS URL is rejected", ok)
    h = HttpsOnlyRedirect()
    req = urllib.request.Request("https://api.osv.dev/v1/vulns/X")
    try:
        h.redirect_request(req, None, 302, "Found", {}, "http://api.osv.dev/v1/vulns/X")
        ok = False
    except FetchError as ex:
        ok = "リダイレクトを拒否" in str(ex) and not ex.retry
    ok2 = (
        h.redirect_request(
            req, None, 302, "Found", {}, "https://api.osv.dev/v1/vulns/Y"
        )
        is not None
    )
    check("redirect to non-HTTPS is rejected (HTTPS passes)", ok and ok2)
    saved = MAX_BYTES
    _MAIN_GLOBALS["MAX_BYTES"] = 10
    try:
        http_get("https://x", 1, None, lambda req, t, ctx: b"x" * 11)
        ok = False
    except FetchError as ex:
        ok = "超える" in str(ex) and not ex.retry
    finally:
        _MAIN_GLOBALS["MAX_BYTES"] = saved
    check("exceeding MAX_BYTES is error (not retried)", ok)
    # --timeout accepts positive finite numbers only
    for v in ("inf", "nan", "0", "-1"):
        code: int | str | None
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(
                    ["--id", "CVE-2021-44228", "--out", "o.json", "--timeout", v]
                )
            code = 0
        except SystemExit as ex:
            code = ex.code
        check(f"--timeout {v} gives rc=2", code == 2, code)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            parse_args(["--id", "CVE-2021-44228", "--out", "o.json", "--kev-cache", ""])
        code = 0
    except SystemExit as ex:
        code = ex.code
    check("empty --kev-cache gives rc=2", code == 2, code)
    for opt, v in (
        ("--max-seconds", "0"),
        ("--max-seconds", "inf"),
        ("--max-ids", "0"),
    ):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(["--id", "CVE-2021-44228", "--out", "o.json", opt, v])
            code = 0
        except SystemExit as ex:
            code = ex.code
        check(f"{opt} {v} gives rc=2", code == 2, code)
    a0 = parse_args(["--id", "CVE-2021-44228", "--out", "o.json"])
    check(
        "defaults of --max-seconds and --max-ids (120, 200)",
        (a0.max_seconds, a0.max_ids) == (MAX_SECONDS, MAX_IDS),
    )
    ok = True
    for big in (10**400, "1" + "0" * 400, "1e400"):
        try:
            unit(big)
            ok = False
        except ValueError:
            pass
    check("unit: huge integers/overflow raise ValueError (not OverflowError)", ok)
    # Control characters are removed from the summary
    d10 = build(
        ["GHSA-aaaa-bbbb-cccc"],
        fake({OSV_API + "GHSA-aaaa-bbbb-cccc": FetchError("x\x1b[2J\u202ey\n")}),
        now=now,
    )
    s10 = summary(d10, "o")
    check(
        "control characters are removed from the summary",
        "\x1b" not in s10 and "\u202e" not in s10 and "x[2Jy" in s10,
        repr(s10),
    )
    # CA switch (verification fails with the default context -> if the default CA file etc. do not exist, retry once with a known bundle)

    def tls_case(have, default_ca=None):
        opened = []

        def opener(req, timeout, ctx):
            opened.append(ctx)
            if ctx is None:
                raise urllib.error.URLError(
                    ssl.SSLCertVerificationError(1, "certificate verify failed")
                )
            return b"ok"

        t = Tls(
            exists=lambda x: x in have,
            paths=lambda: types.SimpleNamespace(cafile=default_ca, capath=None),
            make_ctx=lambda c: ("ctx", c),
        )
        try:
            r = http_get("https://x", 1, t, opener)
        except FetchError as ex:
            r = ex
        return t, r, opened

    t, r, opened = tls_case(
        {"/private/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"}
    )
    r2 = http_get(
        "https://x", 1, t, lambda req, timeout, ctx: opened.append(ctx) or b"ok2"
    )
    d7 = build(["CVE-2021-44228"], fake(), now=now, tls=t)
    check(
        "CA: default fails verification -> bundle succeeds (bundle used afterwards, recorded in tls_ca and the summary)",
        r == b"ok"
        and r2 == b"ok2"
        and t.cafile == "/private/etc/ssl/cert.pem"
        and opened == [None, ("ctx", t.cafile), ("ctx", t.cafile)]
        and d7["sources"]["tls_ca"] == t.cafile
        and validate(d7) == []
        and f"CA bundle: {t.cafile}" in summary(d7, "o"),
        (r, opened, t.cafile),
    )
    t, r, opened = tls_case(set())
    check(
        "CA: no bundle -> the usual error (asks to fix the setup)",
        isinstance(r, FetchError)
        and "Install Certificates" in str(r)
        and t.cafile is None
        and opened == [None],
        (r, opened),
    )
    t, r, opened = tls_case(
        {"/etc/ssl/cert.pem", "/py/cert.pem"}, default_ca="/py/cert.pem"
    )
    check(
        "CA: no switch when the default CA file exists",
        isinstance(r, FetchError) and t.cafile is None and opened == [None],
        r,
    )
    t, r, opened = tls_case(
        {"/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"}
    )
    check(
        "CA: the first existing known path is used, in order",
        r == b"ok" and t.cafile == "/etc/ssl/certs/ca-certificates.crt",
        t.cafile,
    )
    with open(os.path.abspath(_MAIN_FILE), encoding="utf-8") as f:
        src = f.read()
    banned = (
        "CERT_" + "NONE",
        "check_hostname" + r"\s*=\s*False",
        "_create_" + "unverified_context",
    )
    hit = [b for b in banned if re.search(b, src)]
    check(
        "CA: certificate verification is not disabled (no disabling setting in the code)",
        hit == [],
        hit,
    )
    # Schema check failure cases
    breaks = {
        "epss is a string": lambda x: x["entries"][0]["items"][0].update(epss="0.03425"),
        "epss is NaN": lambda x: x["entries"][0]["items"][0].update(epss=float("nan")),
        "epss out of range": lambda x: x["entries"][0]["items"][0].update(epss=1.5),
        "epss_error and epss_status inconsistent": lambda x: x["entries"][0]["items"][0].update(
            epss_error="x"
        ),
        "epss_error missing (status=error)": lambda x: x["entries"][0]["items"][0].update(
            epss=None, percentile=None, epss_status="error", epss_error=None
        ),
        "kev_date_added format": lambda x: x["entries"][0]["items"][0].update(
            kev_date_added="2021/12/10"
        ),
        "kev is a string": lambda x: x["entries"][0]["items"][0].update(kev="yes"),
        "invalid status": lambda x: x["entries"][0].update(status="unknown"),
        "error and status inconsistent": lambda x: x["entries"][0].update(status="error"),
        "items and cves do not match": lambda x: x["entries"][0].update(cves=["CVE-2000-0001"]),
        "attribution missing": lambda x: x["sources"]["epss"].pop("attribution"),
        "sources.kev.sha256 missing": lambda x: x["sources"]["kev"].pop("sha256"),
        "catalog_version is a number": lambda x: x["sources"]["kev"].update(
            catalog_version=5
        ),
        "invalid retrieved_at": lambda x: x.update(retrieved_at="2026-10-09 00:00"),
        "tls_ca missing": lambda x: x["sources"].pop("tls_ca"),
        "urls use http": lambda x: x["entries"][0]["items"][0]["urls"].update(
            nvd="http://nvd.nist.gov/"
        ),
    }
    for name, brk in breaks.items():
        x = json.loads(json.dumps(d))
        brk(x)
        check(f"schema broken: {name}", validate(x) != [], name)
    s = summary(d, "out.json")
    check(
        "summary (one line per ID, trailer)",
        len(s.splitlines()) == 1 + 4 + 1
        and "0.03425/0.88588/2026-10-08" in s
        and "KEV version: 2026.10.08" in s,
        s,
    )
    check(
        "schema violations are shown in the summary as WARN",
        "WARN: output JSON check: x" in summary(d, "o", ["x"]),
    )
    # --status-line (the last line of run_sca_scan.sh; report text, Japanese)
    cert = FetchError("証明書を検証できない（x）", retry=False, cert=True)

    def one(over):  # one CVE (in KEV) built with the failure in over
        return build(["CVE-2021-44228"], fake(over), now=now)

    cases = (
        (
            "retrieved (not_found and no_cve are not failures)",
            d,
            "取得済み（CVE 3件、KEV掲載 1件）",
        ),
        ("zero IDs", build([], fake(), now=now), "スキャン出力に脆弱性IDなし"),
        (
            "only advisories without CVE",
            build(["PYSEC-2020-1"], fake(), now=now),
            "対象のCVEなし（CVEなしの勧告1件は対象外）",
        ),
        ("OSV fails for every ID", d2, "未取得（理由: OSV: タイムアウト）"),
        (
            "only EPSS fails",
            one({"EPSS": FetchError("HTTP 503")}),
            "一部未取得（理由: EPSS: HTTP 503）",
        ),
        (
            "both EPSS and KEV fail",
            one({"EPSS": FetchError("HTTP 503"), KEV_URL: FetchError("x")}),
            "未取得（理由: EPSS: HTTP 503）",
        ),
        (
            "certificate verification failure",
            one({"EPSS": cert, KEV_URL: cert}),
            "未取得（理由: CA証明書）",
        ),
        (
            "certificate verification failure for KEV only",
            one({KEV_URL: cert}),
            "一部未取得（理由: CA証明書）",
        ),
    )
    for name, doc_, want_line in cases:
        line = status_line(doc_)
        check(f"status line: {name}", line == "EPSS/KEV: " + want_line, line)
    en_wants = (
        "retrieved (3 CVE(s), KEV-listed 1)",
        "no vulnerability IDs in the scan output",
        "no applicable CVEs (advisories without a CVE, out of scope: 1)",
        "not retrieved (reason: OSV: タイムアウト)",
        "partly not retrieved (reason: EPSS: HTTP 503)",
        "not retrieved (reason: EPSS: HTTP 503)",
        "not retrieved (reason: CA certificate)",
        "partly not retrieved (reason: CA certificate)",
    )
    for (name, doc_, _), want_line in zip(cases, en_wants):
        line = status_line(doc_, "en")
        check(f"status line (en): {name}", line == "EPSS/KEV: " + want_line, line)
    cert_en = FetchError("certificate verification failed (x)", retry=False, cert=True)
    check(
        "status line (en): an English certificate failure reason is also CA certificate",
        status_line(one({"EPSS": cert_en, KEV_URL: cert_en}), "en") == "EPSS/KEV: not retrieved (reason: CA certificate)"
        and status_line(one({"EPSS": cert_en, KEV_URL: cert_en})) == "EPSS/KEV: 未取得（理由: CA証明書）",
    )
    rc, _, out = run_main(["CVE-2021-44228"], fake(), status=True, lang="en")
    check(
        "status line (en): --lang en prints the English status line",
        rc == 0 and out.splitlines()[-1] == "EPSS/KEV: retrieved (1 CVE(s), KEV-listed 1)",
        out,
    )
    with tempfile.TemporaryDirectory() as td:
        rc_d, _, out_d = run_main(["CVE-2021-44228"], fake(), out=os.path.join(td, "e.json"), status=True, lang=None)
        with open(os.path.join(td, "run-config.json"), "w", encoding="utf-8") as f:
            json.dump({"report_lang": "ja"}, f)
        rc_j, _, out_j = run_main(["CVE-2021-44228"], fake(), out=os.path.join(td, "e.json"), status=True, lang=None)
        with open(os.path.join(td, "run-config.json"), "w", encoding="utf-8") as f:
            json.dump({"report_lang": "fr"}, f)
        rc_x, _, _ = run_main(["CVE-2021-44228"], fake(), out=os.path.join(td, "e.json"), status=True, lang=None)
    check(
        "report language: default en; report_lang in run-config.json next to --out; an invalid value gives rc=2",
        (rc_d, rc_j, rc_x) == (0, 0, 2)
        and out_d.splitlines()[-1].startswith("EPSS/KEV: retrieved")
        and out_j.splitlines()[-1].startswith("EPSS/KEV: 取得済み"),
        (out_d, out_j, rc_x),
    )
    check("report language: main restores the reason language (library default ja)", _MAIN_GLOBALS["REASON_LANG"] == "ja")
    rc, _, out = run_main(["CVE-2021-44228"], fake(), status=True)
    check(
        "status line: --status-line prints it as the last line after the summary",
        rc == 0 and out.splitlines()[-1].startswith("EPSS/KEV: 取得済み"),
        out,
    )
    rc, _, out = run_main(["CVE-2021-44228"], fake())
    check(
        "status line: not printed without --status-line",
        rc == 0 and "EPSS/KEV:" not in out,
        out,
    )
    # Cut-off (Guard): consecutive connection-level failures to the same host, time limit (clock replaced)
    refused = FetchError("接続失敗 ([Errno 61] Connection refused)", conn=True)

    def guarded(over, clock=None, tick=0.0, max_seconds=MAX_SECONDS, calls=None):
        t = [0.0]

        def raw(url, timeout):
            if calls is not None:
                calls.append((url, timeout))
            t[0] += tick
            return fake(over)(url)

        g = Guard(raw, 10.0, max_seconds, clock or (lambda: t[0]))
        return with_retry(g, lambda s: None), g

    def conn_of(exc):
        def opener(req, t, ctx):
            raise exc

        try:
            get_once("https://api.osv.dev/v1/vulns/x", 1, None, opener)
        except FetchError as e:
            return e.conn
        return None

    kinds = {
        "connection refused": (
            urllib.error.URLError(ConnectionRefusedError(61, "refused")),
            True,
        ),
        "name resolution failure": (urllib.error.URLError(socket.gaierror(8, "nodename")), True),
        "timeout": (urllib.error.URLError(socket.timeout("t")), True),
        "OSError": (OSError("x"), True),
        "HTTP 503": (
            urllib.error.HTTPError(
                "https://x", 503, "x", http.client.HTTPMessage(), None
            ),
            False,
        ),
        "certificate": (urllib.error.URLError(ssl.SSLCertVerificationError("x")), False),
    }
    conns = {k: conn_of(v[0]) for k, v in kinds.items()}
    check(
        "only connection-level failures set conn",
        all(conns[k] is v[1] for k, v in kinds.items()),
        conns,
    )
    ghsa = ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff", "PYSEC-2020-1"]
    calls = []
    get, _ = guarded({OSV_API + x: refused for x in ghsa}, calls=calls)
    d11 = build(ghsa + ["CVE-2021-44228"], get, now=now)
    e11 = {x["id"]: x for x in d11["entries"]}
    osv_calls = [u for u, _ in calls if u.startswith(OSV_API)]
    check(
        "cut-off: after 3 consecutive connection failures to a host the rest are error with the same reason (retries stop too)",
        len(osv_calls) == CONN_FAILS
        and all(
            e11[x]["status"] == "error" and "Connection refused" in e11[x]["error"]
            for x in ghsa
        )
        and all("打ち切り" in e11[x]["error"] for x in ghsa)
        and validate(d11) == [],
        (osv_calls, e11),
    )
    it = e11["CVE-2021-44228"]["items"][0]
    check(
        "cut-off: other hosts (EPSS, KEV) continue",
        it["epss_status"] == "ok"
        and it["kev"] is True
        and status_line(d11).startswith("EPSS/KEV: 一部未取得"),
        (it, status_line(d11)),
    )
    seq = [
        refused,
        refused,
        FetchError("HTTP 503"),
        refused,
        js({"id": "GHSA-dddd-eeee-ffff", "aliases": []}),
    ]

    def flaky_seq(url):
        r = seq.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    get, g = guarded(
        {
            OSV_API + "GHSA-aaaa-bbbb-cccc": flaky_seq,
            OSV_API + "GHSA-dddd-eeee-ffff": flaky_seq,
        }
    )
    d12 = build(["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"], get, now=now)
    check(
        "cut-off: an HTTP response resets the count (no cut-off unless the connection failures are consecutive)",
        g.cut == {}
        and d12["entries"][0]["error"] == "OSV: HTTP 503"
        and d12["entries"][1]["status"] == "no_cve"
        and seq == [],
        (g.cut, d12["entries"], seq),
    )
    get, g = guarded({OSV_API + x: FetchError("HTTP 503") for x in ghsa})
    d13 = build(ghsa, get, now=now)
    check(
        "cut-off: non-connection failures (HTTP 503) are not counted",
        g.cut == {} and all(e["error"] == "OSV: HTTP 503" for e in d13["entries"]),
        d13["entries"],
    )
    get, g = guarded({OSV_API + x: cert for x in ghsa})
    build(ghsa, get, now=now)
    check(
        "cut-off: certificate verification failures are not counted (existing handling)", g.cut == {}, g.cut
    )
    calls = []
    get, _ = guarded({}, tick=50.0, max_seconds=100.0, calls=calls)
    d14 = build(
        ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff", "PYSEC-2020-1", "CVE-2023-0001"],
        get,
        now=now,
    )
    e14 = {x["id"]: x for x in d14["entries"]}
    it = e14["CVE-2023-0001"]["items"][0]
    check(
        "time limit: after the limit the rest are 「時間切れ」 errors and the output is still written",
        e14["GHSA-aaaa-bbbb-cccc"]["status"] == "ok"
        and e14["GHSA-dddd-eeee-ffff"]["status"] == "ok"
        and e14["PYSEC-2020-1"]["status"] == "error"
        and "時間切れ" in e14["PYSEC-2020-1"]["error"]
        and "時間切れ" in it["epss_error"]
        and "時間切れ" in d14["sources"]["kev"]["error"]
        and len(calls) == 2
        and validate(d14) == []
        and "時間切れ" in status_line(d14),
        (calls, e14, d14["sources"]["kev"]),
    )
    check(
        "time limit: each request timeout is at most the remaining time",
        [t for _, t in calls] == [10.0, 10.0],
        calls,
    )
    calls = []
    get, _ = guarded({}, tick=115.0, calls=calls)
    build(["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"], get, now=now)
    check(
        "time limit: the timeout shrinks when little time remains",
        [t for _, t in calls] == [10.0, 5.0],
        calls,
    )
    # ID limit
    ids5 = [
        "CVE-2021-0001",
        "CVE-2021-0002",
        "CVE-2021-0003",
        "CVE-2021-0004",
        "CVE-2021-0005",
        "CVE-2021-0006",
    ]
    log = []
    d15 = build(ids5, fake(log=log), now=now, max_ids=2)
    lim = d15["sources"]["id_limit"]
    check(
        "ID limit: the excess is not processed and is recorded in sources.id_limit and the summary",
        [e["id"] for e in d15["entries"]] == ids5[:2]
        and lim
        == {
            "max_ids": 2,
            "excluded": 4,
            "excluded_ids": ids5[2:],
            "note": "件数上限により除外: 4件",
        }
        and not any("CVE-2021-0003" in u for u in log)
        and "件数上限により除外: 4件 (--max-ids 2; CVE-2021-0003" in summary(d15, "o")
        and validate(d15) == [],
        (lim, summary(d15, "o")),
    )
    check(
        "ID limit: the status line is 一部未取得",
        status_line(d15) == "EPSS/KEV: 一部未取得（理由: 件数上限により除外: 4件）",
        status_line(d15),
    )
    check(
        "ID limit: when not set or within the limit, the record is empty and not shown in the summary",
        d["sources"]["id_limit"]
        == {"max_ids": MAX_IDS, "excluded": 0, "excluded_ids": [], "note": None}
        and "件数上限" not in summary(d, "o"),
        d["sources"]["id_limit"],
    )
    for name, brk in (
        ("id_limit missing", lambda x: x["sources"].pop("id_limit")),
        (
            "excluded and the list do not match",
            lambda x: x["sources"]["id_limit"].update(excluded=1),
        ),
        ("note is a string with 0 excluded", lambda x: x["sources"]["id_limit"].update(note="x")),
    ):
        x = json.loads(json.dumps(d))
        brk(x)
        check(f"schema broken: {name}", validate(x) != [], name)
    # --check-report: a mock report (section 8 and 5 notation of templates/ja/report_template.md) against the JSON
    dr = build(
        [
            "GHSA-aaaa-bbbb-cccc",
            "GHSA-dddd-eeee-ffff",
            "PYSEC-2020-1",
            "CVE-2023-0001",
            "GHSA-1111-2222-3333",
        ],
        fake(),
        now=now,
    )

    def links(vid, cve=None):
        if cve is None:
            return f"[勧告]({advisory_url(vid)})"
        return (
            f"[EPSS]({EPSS_API}?cve={cve}) [KEV]({KEV_URL}) [NVD](https://nvd.nist.gov/"
            f"vuln/detail/{cve})"
            f" [勧告]({advisory_url(vid)})"
        )

    rep = "\n".join(
        [
            "# セキュリティ監査報告書",
            "## 5. 指摘詳細（重大度順）",
            "### 5.1 [High] 依存ライブラリの既知脆弱性",
            "| 項目 | 内容 |",
            "| --- | --- |",
            "| ファイル | `package.json:1` |",
            (
                "| 悪用状況（EPSS/KEV） | 対象: GHSA-aaaa-bbbb-cccc、GHSA-dddd-eeee-ffff。最大EPSS "
                "0.03425（CVE-2021-44228）、"
                "KEV掲載 1件（CVE-2021-44228）。詳細は8節 |"
            ),
            "```markdown",
            "## 8. コード中の見出し（数えない）",
            "~~~",
            "| 悪用状況（EPSS/KEV） | 対象: PYSEC-2020-1。最大EPSS 該当なし、KEV掲載 0件。詳細は8節 |",
            "```",
            "### 5.2 [Medium] CVEを直接持つ指摘",
            (
                "| 悪用状況（EPSS/KEV） | 対象: CVE-2023-0001。最大EPSS 0.034（CVE-2023-0001）、"
                "KEV掲載 0件。"
                "詳細は8節 |"
            ),
            "### 5.3 [Low] OSVで失敗した勧告",
            (
                "| 悪用状況（EPSS/KEV） | 対象: GHSA-1111-2222-3333。最大EPSS 未取得（OSV: HTTP 404）、"
                "KEV掲載 未取得（同上）。詳細は8節 |"
            ),
            "## 6. リスク分析",
            "## 8. SCA（依存関係脆弱性）スキャン結果",
            "npm audit: GHSA-aaaa-bbbb-cccc（CVE-2021-44228）ほか",
            "~~~text",
            "**EPSS・KEV（悪用状況）**: 取得済み",
            "取得日時: x、KEVカタログ版: x、EPSSの基準日: x。",
            "```",
            "~~~",
            "**EPSS・KEV（悪用状況）**: 一部未取得（理由: OSV: HTTP 404）",
            "",
            "| 勧告ID | CVE | EPSS（確率） | パーセンタイル | KEV（掲載・登録日） | 根拠URL |",
            "| --- | --- | --- | --- | --- | --- |",
            "| GHSA-aaaa-bbbb-cccc | CVE-2021-44228 | 0.03425 | 0.88588 | "
            "掲載（2021-12-10登録） | "
            + links("GHSA-aaaa-bbbb-cccc", "CVE-2021-44228")
            + " |",
            "| GHSA-dddd-eeee-ffff | CVE-2099-0001 | 該当なし | 該当なし | 非掲載 | "
            + links("GHSA-dddd-eeee-ffff", "CVE-2099-0001")
            + " |",
            "| PYSEC-2020-1 | CVEなし（対象外） | ― | ― | ― | "
            + links("PYSEC-2020-1")
            + " |",
            "| CVE-2023-0001 | CVE-2023-0001 | 0.034 | 0.886 | 非掲載 | "
            + links("CVE-2023-0001", "CVE-2023-0001")
            + " |",
            "| GHSA-1111-2222-3333 | 不明（OSV: HTTP 404 \\| x） | 未取得（同上） | 未取得（同上） | "
            "未取得（同上） | " + links("GHSA-1111-2222-3333") + " |",
            (
                "<!-- 例: | GHSA-xxxx-xxxx-xxxx | CVE-2024-0001 | 0.12345 | 0.98765 | "
                "掲載（2026-01-15登録） | -->"
            ),
            "",
            (
                "取得日時: 2026-10-09T00:00:00Z、KEVカタログ版: 2026.10.08、EPSSの基準日: 2026-10-08。"
                "EPSS data from FIRST (https://www.first.org/epss/)"
            ),
            "## 9. 自己レビュー（見落とし確認）",
            "CVE-2000-0001 は SCA 外の参考情報",
        ]
    )
    ng, warn = check_report_text(rep, dr)
    check(
        "report check: normal (rounding, no_cve, error, lines in comments and code fences excluded)",
        ng == [] and warn == [],
        (ng, warn),
    )
    a_rep = (
        "GHSA-aaaa-bbbb-cccc | CVE-2021-44228 | 0.03425 | 0.88588 | "
        "掲載（2021-12-10登録）"
    )
    row5 = "最大EPSS 0.03425（CVE-2021-44228）、KEV掲載 1件（CVE-2021-44228）"
    rbreaks = (
        ("tampered value (EPSS)", a_rep, a_rep.replace("0.03425", "0.04425"), "EPSS"),
        (
            "tampered value (rounded to 2 decimal places)",
            "| 0.034 | 0.886 |",
            "| 0.03 | 0.886 |",
            "EPSS",
        ),
        (
            "tampered value (percentile)",
            a_rep,
            a_rep.replace("0.88588", "0.8"),
            "パーセンタイル",
        ),
        ("tampered value (KEV date added)", "2021-12-10登録", "2021-12-11登録", "KEV"),
        (
            "tampered value (KEV not listed -> listed)",
            "| 0.886 | 非掲載 |",
            "| 0.886 | 掲載（登録日不明） |",
            "KEV",
        ),
        (
            "URL missing (NVD)",
            " [NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-44228)",
            "",
            "根拠URL",
        ),
        (
            "URL missing (no_cve advisory)",
            "[勧告](https://osv.dev/vulnerability/PYSEC-2020-1)",
            "",
            "根拠URL",
        ),
        ("retrieval date missing", "取得日時: 2026-10-09T00:00:00Z、", "", "取得日時"),
        (
            "retrieval date mismatch",
            "2026-10-09T00:00:00Z",
            "2026-10-08T00:00:00Z",
            "取得日時",
        ),
        (
            "KEV catalog version mismatch",
            "KEVカタログ版: 2026.10.08",
            "KEVカタログ版: 2026.10.01",
            "KEVカタログ版",
        ),
        ("EPSS score date missing", "、EPSSの基準日: 2026-10-08", "", "wrong form of the 取得日時 line"),
        (
            "attribution missing",
            "EPSS data from FIRST (https://www.first.org/epss/)",
            "",
            "attribution",
        ),
        (
            "no_cve written wrongly (as 不明)",
            "| CVEなし（対象外） |",
            "| 不明（OSV: x） |",
            "does not match the JSON",
        ),
        (
            "no_cve written wrongly (未取得 in value columns)",
            "| CVEなし（対象外） | ― |",
            "| CVEなし（対象外） | 未取得（x） |",
            "―",
        ),
        (
            "未取得 written wrongly (未取得 although there is a value)",
            "| 0.034 | 0.886 |",
            "| 未取得（x） | 0.886 |",
            "未取得",
        ),
        (
            "未取得 written wrongly (no reason)",
            "未取得（同上） | 未取得（同上） | 未取得（同上）",
            "未取得 | 未取得（同上） | 未取得（同上）",
            "未取得",
        ),
        (
            "number although there is no value (error)",
            "未取得（同上） | 未取得（同上） | 未取得（同上）",
            "0.1 | 未取得（同上） | 未取得（同上）",
            "未取得",
        ),
        (
            "number although there is no value (not_found)",
            "| 該当なし | 該当なし | 非掲載 |",
            "| 0.0 | 該当なし | 非掲載 |",
            "該当なし",
        ),
        (
            "error is not written as 未取得 (CVE column)",
            "| 不明（OSV: HTTP 404 \\| x） |",
            "| CVEなし（対象外） |",
            "does not match the JSON",
        ),
        (
            "maximum EPSS mismatch",
            row5,
            row5.replace("最大EPSS 0.03425", "最大EPSS 0.01"),
            "最大EPSS",
        ),
        (
            "maximum EPSS CVE mismatch",
            row5,
            row5.replace("0.03425（CVE-2021-44228）", "0.03425（CVE-2099-0001）"),
            "the CVE of 最大EPSS",
        ),
        (
            "KEV-listed count mismatch",
            row5,
            row5.replace("KEV掲載 1件", "KEV掲載 2件"),
            "KEV掲載",
        ),
        (
            "最大EPSS 未取得 although there is a value",
            "最大EPSS 0.034（CVE-2023-0001）",
            "最大EPSS 未取得（x）",
            "最大EPSS",
        ),
        (
            "最大EPSS is a number although there is no value",
            "最大EPSS 未取得（OSV: HTTP 404）",
            "最大EPSS 0.1（CVE-2023-0001）",
            "最大EPSS",
        ),
        (
            "row on a finding without CVE",
            "## 6. リスク分析",
            (
                "### 5.4 [Low] x\n| 悪用状況（EPSS/KEV） | 対象: PYSEC-2020-1。最大EPSS 該当なし、"
                "KEV掲載 0件。"
                "詳細は8節 |\n## 6."
            ),
            "a finding without CVE",
        ),
        (
            "target not in the JSON",
            "対象: CVE-2023-0001。",
            "対象: CVE-2023-0001、GHSA-9999-9999-9999。",
            "not in the JSON",
        ),
        (
            "table row missing",
            "| CVE-2023-0001 | CVE-2023-0001 |",
            "| GHSA-9999-9999-9999 | CVE-2023-0001 |",
            "is not in the section 8 table",
        ),
        (
            "status line missing",
            "**EPSS・KEV（悪用状況）**: 一部",
            "EPSS/KEV: 一部",
            "must be exactly 1",
        ),
        (
            "status line does not match the JSON",
            "一部未取得（理由: OSV: HTTP 404）",
            "取得済み（CVE 3件、KEV掲載 1件）",
            "status",
        ),
        (
            "empty reason in the status line",
            "一部未取得（理由: OSV: HTTP 404）",
            "一部未取得（理由: ）",
            "has no reason",
        ),
        (
            "parentheses of KEV掲載 missing (list all)",
            row5,
            row5.replace("1件（CVE-2021-44228）", "1件"),
            "the text in parentheses",
        ),
        (
            "two 取得日時 lines (the second is wrong)",
            "## 9. 自己レビュー",
            (
                "取得日時: 2026-10-09T00:00:00Z、KEVカタログ版: 2026.10.01、EPSSの基準日: 2026-10-08。"
                "\n## 9. 自己レビュー"
            ),
            "has 2 取得日時 lines",
        ),
        (
            "full-width colon (対象)",
            "対象: CVE-2023-0001。",
            "対象：CVE-2023-0001。",
            "notation variants",
        ),
        (
            "full-width colon (取得日時 line)",
            "KEVカタログ版: 2026.10.08",
            "KEVカタログ版：2026.10.08",
            "notation variants",
        ),
        (
            "KEV count on a row with 「詳細は8節を参照」",
            "0001）、KEV掲載 0件。詳細は8節",
            "0001）、KEV掲載 2件。詳細は8節を参照",
            "「2件」",
        ),
    )
    for name, old, new, word in rbreaks:
        ng, _ = check_report_text(rep.replace(old, new, 1), dr)
        check(
            f"report check broken: {name}",
            old in rep and ng != [] and any(word in x for x in ng),
            ng,
        )
    ng, warn = check_report_text(
        rep.replace("npm audit: GHSA-aaaa-bbbb-cccc", "npm audit: GHSA-zzzz-zzzz-zzzz"),
        dr,
    )
    check(
        "report check: an ID in section 8 that is not in the JSON is WARN (not NG)",
        ng == [] and len(warn) == 1 and "GHSA-zzzz" in warn[0],
        (ng, warn),
    )
    alias = rep.replace(
        "対象: GHSA-aaaa-bbbb-cccc、", "対象: GHSA-aaaa-bbbb-cccc（CVE-2021-44228）、"
    )
    ng, warn = check_report_text(alias, dr)
    check(
        "report check: the advisory CVE may be written next to the target",
        ng == [] and warn == [],
        (ng, warn),
    )
    ng, warn = check_report_text(
        rep.replace(
            "0001）、KEV掲載 0件。詳細は8節 |", "0001）、KEV掲載 0件。詳細は8節を参照 |"
        ),
        dr,
    )
    check(
        "report check: 「詳細は8節を参照」 is also accepted", ng == [] and warn == [], (ng, warn)
    )
    lack = rep.replace(
        "### 5.2 [Medium] CVEを直接持つ指摘",
        "### 5.2 [Medium] CVEを直接持つ指摘\n関連: GHSA-dddd-eeee-ffff",
    )
    ng, warn = check_report_text(lack, dr)
    check(
        "report check: a JSON ID appearing in the same finding but not in the target is WARN (left out)",
        ng == []
        and len(warn) == 1
        and "left out" in warn[0]
        and "GHSA-dddd-eeee-ffff" in warn[0],
        (ng, warn),
    )
    # A 「。」 inside a reason (CA certificate failure): split at the first 「。」 outside parentheses (取得日時 line, section 5 row, status line)
    why_ca = (
        "OSV: 証明書を検証できない（PythonのCA証明書の設定を確認。macOSのpython.org版なら「Install "
        "Certificates.command」を実行）"
    )
    cert_full = FetchError(why_ca[5:] + " (x)", retry=False, cert=True)
    dca = build(
        ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"],
        fake({OSV_API + x: cert_full for x in ghsa}),
        now=now,
    )
    rep_ca = (
        "## 5. 指摘詳細\n### 5.1 [High] x\n"
        f"| 悪用状況（EPSS/KEV） | 対象: GHSA-aaaa-bbbb-cccc。最大EPSS 未取得（{why_ca}）、KEV掲載 "
        f"未取得（{why_ca}）。詳細は8節 |\n"
        f"## 8. SCA\n**EPSS・KEV（悪用状況）**: 未取得（理由: {why_ca}）\n"
        "| 勧告ID | CVE | EPSS（確率） | パーセンタイル | KEV（掲載・登録日） | 根拠URL |\n|---|---|---|---|"
        "---|---|\n"
        + "".join(
            f"| {v} | 不明（{why_ca}） | 未取得（同上） | 未取得（同上） | 未取得（同上） | {links(v)} |\n"
            for v in ("GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff")
        )
        + f"取得日時: {now}、KEVカタログ版: 未取得（{why_ca}）、EPSSの基準日: 未取得（{why_ca}）。"
        "EPSS data from FIRST (https://www.first.org/epss/)\n"
    )
    ng, warn = check_report_text(rep_ca, dca)
    check(
        "report check: CA certificate failure with 「。」 in the reason (取得日時 line, section 5 row, status line) -> OK",
        ng == [] and warn == [],
        (ng, warn),
    )
    ng, _ = check_report_text(
        rep_ca.replace(f"KEV掲載 未取得（{why_ca}）", "KEV掲載 0件"), dca
    )
    check(
        "report check: a wrong value is NG even on a line whose reason contains 「。」",
        any("KEV掲載 「0件」" in x for x in ng),
        ng,
    )
    # 「取得日時は…」 in prose, inline code and indented ``` are not treated as the 取得日時 line or a fence
    prose = rep.replace(
        "**EPSS・KEV（悪用状況）**: 一部",
        "取得日時はJSONを参照。\n```x```\n    ```\n**EPSS・KEV（悪用状況）**: 一部",
    )
    ng, warn = check_report_text(prose, dr)
    check(
        "report check: no false detection of 取得日時 in prose, inline code or indented ```",
        ng == [] and warn == [],
        (ng, warn),
    )
    ng, _ = check_report_text(
        rep.replace("0001）、KEV掲載 0件。", "0001）、KEV掲載 0 件。"), dr
    )
    check(
        "report check: 「KEV掲載 0 件」 (space before 件) gives a message that identifies the form error",
        any("no space" in x for x in ng),
        ng,
    )
    a2 = parse_args(["--self-test"])
    check(
        "defaults (20, 120, 200) are also set with --self-test",
        (a2.timeout, a2.max_seconds, a2.max_ids) == (20.0, MAX_SECONDS, MAX_IDS),
    )
    # Small values: the tolerance follows the digits written (tampering with 0.00162 or swapping rows is not missed)
    dr_s = json.loads(json.dumps(dr))
    es_ = {e["id"]: e for e in dr_s["entries"]}
    es_["GHSA-aaaa-bbbb-cccc"]["items"][0]["epss"] = 0.00162
    es_["CVE-2023-0001"]["items"][0]["epss"] = 0.00156
    rep_s = (
        rep.replace("| 0.03425 | 0.88588 |", "| 0.00162 | 0.88588 |")
        .replace("| 0.034 | 0.886 |", "| 0.00156 | 0.886 |")
        .replace("最大EPSS 0.03425（", "最大EPSS 0.00162（")
        .replace("最大EPSS 0.034（", "最大EPSS 0.0016（")
    )
    ng, warn = check_report_text(rep_s, dr_s)
    check(
        "report check: small values, normal (as is, rounded to the digits written)",
        ng == [] and warn == [],
        (ng, warn),
    )
    for name, old, new, word in (
        (
            "tampered small value (0.00162->0.00201)",
            "| 0.00162 | 0.88588 |",
            "| 0.00201 | 0.88588 |",
            "EPSS",
        ),
        (
            "tampered small value (0.00162->0.00126)",
            "| 0.00162 | 0.88588 |",
            "| 0.00126 | 0.88588 |",
            "EPSS",
        ),
        (
            "small maximum EPSS mismatch",
            "最大EPSS 0.00162（",
            "最大EPSS 0.00156（",
            "最大EPSS",
        ),
    ):
        ng, _ = check_report_text(rep_s.replace(old, new, 1), dr_s)
        check(
            f"report check broken: {name}", old in rep_s and any(word in x for x in ng), ng
        )
    swap = (
        rep_s.replace("| 0.00162 |", "| @ |")
        .replace("| 0.00156 |", "| 0.00162 |")
        .replace("| @ |", "| 0.00156 |")
    )
    ng, _ = check_report_text(swap, dr_s)
    check(
        "report check broken: rows swapped (0.00162<->0.00156)",
        sum(" EPSS: " in x for x in ng) == 2,
        ng,
    )
    # Long input still finishes in linear time (no catastrophic regex backtracking)
    t0 = time.monotonic()
    long_rep = (
        "## 5. x\n### 5.1 x\n| 悪用状況（EPSS/KEV） | 対象: "
        + "GHSA-aaaa-bbbb-cccc、" * 200
        + "。最大EPSS" * 200
        + "未取得（"
        + " " * 5000
        + "|\n"
        + "<!--" * 5000
        + "\n## 8. SCA\n**EPSS・KEV（悪用状況）**: 一部未取得（理由:"
        + " x" * 5000
        + "\n取得日時: "
        + "、KEVカタログ版: " * 200
        + "、EPSSの基準日: " * 200
        + "未取得（" * 2000
        + "\n"
        + "| 勧告ID | CVE | EPSS（確率） | パーセンタイル | KEV（掲載・登録日） | 根拠URL |\n"
        + "| GHSA-aaaa-bbbb-cccc | 不明（"
        + "（" * 5000
        + " | 0."
        + "1" * 5000
        + " | x | x | "
        + "https://" * 2000
        + " |\n"
    )
    check_report_text(long_rep, dr)
    check_report_text(long_rep, None)
    check(
        "report check: long input (200+ repetitions) within 1 second",
        time.monotonic() - t0 < 1.0,
        time.monotonic() - t0,
    )
    check(
        "report check: number tolerance (rounding to 3 decimal places, exponent notation)",
        num_near("0.123", 0.12345)
        and num_near("9e-05", 0.00009)
        and not num_near("0.12", 0.12345),
    )
    # No JSON (only the status line), no IDs, OSV fails for every ID
    nojson = (
        "## 8. SCA\nnpm audit: 実施\n**EPSS・KEV（悪用状況）**: 未取得（理由: SCA_EPSS_KEV=0 "
        "で省略）\n## 9. x\n"
    )
    check(
        "report check: no JSON, only the 未取得 line -> OK",
        check_report_text(nojson, None) == ([], []),
    )
    table_line = "| 勧告ID | CVE | EPSS（確率） | パーセンタイル | KEV（掲載・登録日） | 根拠URL |\n"
    for name, txt in (
        ("has a table", nojson.replace("## 9.", table_line + "## 9.")),
        (
            "has a 取得日時 line",
            nojson.replace(
                "## 9.", "取得日時: x、KEVカタログ版: x、EPSSの基準日: x。\n## 9."
            ),
        ),
        (
            "numbers in section 5",
            "## 5. x\n| 悪用状況（EPSS/KEV） | 対象: CVE-2023-0001。最大EPSS 0.1、KEV掲載 0件 |\n"
            + nojson,
        ),
        (
            "status is 取得済み",
            nojson.replace(
                "未取得（理由: SCA_EPSS_KEV=0 で省略）",
                "取得済み（CVE 1件、KEV掲載 0件）",
            ),
        ),
        ("no status line", nojson.replace("**EPSS・KEV（悪用状況）**", "EPSS/KEV")),
        ("no section 8", nojson.replace("## 8. SCA", "## 7. SCA")),
    ):
        check(
            f"report check: no JSON, {name} -> NG",
            check_report_text(txt, None)[0] != [],
            name,
        )
    empty = (
        "## 8. SCA\n**EPSS・KEV（悪用状況）**: スキャン出力に脆弱性IDなし\n"
        "取得日時: 2026-10-09T00:00:00Z、KEVカタログ版: なし（対象のCVEなし）、EPSSの基準日: なし（対象のCVEなし）。"
        "EPSS data from FIRST (https://www.first.org/epss/)\n"
    )
    check(
        "report check: no IDs (なし（reason）) -> OK",
        check_report_text(empty, d6) == ([], []),
        check_report_text(empty, d6),
    )
    ng, _ = check_report_text(
        empty.replace(
            "KEVカタログ版: なし（対象のCVEなし）", "KEVカタログ版: 2026.10.08"
        ),
        d6,
    )
    check(
        "report check: a value for KEVカタログ版 that is null in the JSON -> NG",
        any("KEVカタログ版" in x for x in ng),
        ng,
    )
    osvf = (
        empty.replace(
            "スキャン出力に脆弱性IDなし", "未取得（理由: OSV: タイムアウト）"
        ).replace("なし（対象のCVEなし）", "未取得（OSV: タイムアウト）")
        + (
            "| 勧告ID | CVE | EPSS（確率） | パーセンタイル | KEV（掲載・登録日） | 根拠URL |\n"
            "|---|---|---|---|---|---|\n"
        )
        + "".join(
            f"| {v} | 不明（OSV: タイムアウト） | 未取得（同上） | 未取得（同上） | 未取得（同上） | {links(v)} |\n"
            for v in ("GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff")
        )
    )
    ng, warn = check_report_text(osvf, d2)
    check(
        "report check: OSV fails for every ID (未取得（reason）) -> OK",
        ng == [] and warn == [],
        (ng, warn),
    )
    ng, _ = check_report_text(
        osvf.replace(
            "EPSSの基準日: 未取得（OSV: タイムアウト）",
            "EPSSの基準日: なし（対象のCVEなし）",
        ),
        d2,
    )
    check(
        "report check: 「なし（理由）」 although retrieval failed -> NG",
        any("EPSSの基準日" in x for x in ng),
        ng,
    )
    # I/O (files, exit codes, arguments)
    with tempfile.TemporaryDirectory() as td:
        rp, jp = os.path.join(td, "r.md"), os.path.join(td, "e.json")
        with open(rp, "w", encoding="utf-8") as f:
            f.write(rep)
        with open(jp, "w", encoding="utf-8") as f:
            json.dump(dr, f)
        codes = []
        for args in (
            (rp, jp),
            (rp, None),
            (os.path.join(td, "none.md"), jp),
            (rp, os.path.join(td, "none.json")),
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                codes.append(check_report(*args))
        bad_doc = dict(dr, schema=2)
        with open(jp, "w", encoding="utf-8") as f:
            json.dump(bad_doc, f)
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            codes.append(check_report(rp, jp))
        # Malformed JSON: detected by validate(), rc=2 without a traceback
        jbreaks = {
            "sources is an array": lambda x: x.update(sources=[]),
            "epss is a string": lambda x: x["sources"].update(epss="x"),
            "urls is an array": lambda x: x["entries"][0]["items"][0].update(urls=[]),
            "extra numeric key in urls": lambda x: x["entries"][0]["items"][0][
                "urls"
            ].update(extra=5, nvd="https://x/"),
            "score_date key missing": lambda x: x["sources"]["epss"].pop("score_date"),
            "kev_date_added key missing": lambda x: x["entries"][0]["items"][0].pop(
                "kev_date_added"
            ),
            "null in cves": lambda x: x["entries"][0].update(cves=[None]),
            "kev is 1": lambda x: x["entries"][0]["items"][0].update(kev=1),
        }
        jcodes = {}
        for name, brk in jbreaks.items():
            x = json.loads(json.dumps(dr))
            brk(x)
            found: bool | str
            try:
                found = validate(x) != []
            except Exception as ex:  # fail if validate itself crashes
                found = f"exception {type(ex).__name__}"
            with open(jp, "w", encoding="utf-8") as fp:
                json.dump(x, fp)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                jcodes[name] = (
                    found,
                    check_report(rp, jp),
                    "Traceback" in buf.getvalue(),
                )
        with open(jp, "w", encoding="utf-8") as fp:
            fp.write("[" * 100000 + "]" * 100000)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            jcodes["deeply nested JSON"] = (
                True,
                check_report(rp, jp),
                "Traceback" in buf.getvalue(),
            )
    for name, jgot in jcodes.items():
        check(
            f"report check: malformed JSON ({name}) -> detected by validate, rc=2",
            jgot == (True, 2, False),
            jgot,
        )
    check(
        "report check: exit codes (OK=0, NG=1, unreadable=2, malformed JSON=2)",
        codes == [0, 1, 2, 2, 2],
        codes,
    )
    a1 = parse_args(["--check-report", "r.md", "--json", "e.json"])
    arg_codes: list[int | str | None] = []
    for argv in (
        ["--json", "e.json"],
        ["--check-report", "r.md", "--out", "o.json"],
        ["--check-report", "r.md", "--status-line"],
        ["--check-report", "r.md", "--timeout", "5"],
        ["--check-report", "r.md", "--max-ids", "3"],
        ["--check-report", "r.md", "--max-seconds", "9"],
        ["--check-report", "r.md", "--kev-cache", "k.json"],
    ):
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(argv)
            arg_codes.append(0)
        except SystemExit as ex:
            arg_codes.append(ex.code)
    check(
        "report check: arguments (--out not needed; --json alone or with fetch arguments gives rc=2)",
        a1.check_report == "r.md" and arg_codes == [2] * 7,
        arg_codes,
    )
    # English reports (templates/en/report_template.md; labels as in scripts/report_i18n.py)
    rep_en = "\n".join(
        [
            "# Web Application Security Audit Report",
            "## 5. Finding Details (by Severity)",
            "### 5.1 [High] Known vulnerabilities in dependencies",
            "| Item | Details |",
            "| --- | --- |",
            "| File | `package.json:1` |",
            "| Exploitation status (EPSS/KEV) | Advisories: GHSA-aaaa-bbbb-cccc, GHSA-dddd-eeee-ffff. Max EPSS "
            "0.03425 (CVE-2021-44228), KEV-listed 1 (CVE-2021-44228). Details in section 8 |",
            "### 5.2 [Medium] Finding with a direct CVE",
            "| Exploitation status (EPSS/KEV) | Advisories: CVE-2023-0001. Max EPSS 0.034 (CVE-2023-0001), "
            "KEV-listed 0. Details in section 8 |",
            "### 5.3 [Low] Advisory where OSV failed",
            "| Exploitation status (EPSS/KEV) | Advisories: GHSA-1111-2222-3333. Max EPSS not retrieved (OSV: HTTP 404), "
            "KEV-listed not retrieved (same as above). Details in section 8 |",
            "## 6. Risk Analysis (CVSS Metric Details)",
            "## 8. SCA (Dependency Vulnerability) Scan Results",
            "npm audit: GHSA-aaaa-bbbb-cccc (CVE-2021-44228) and others",
            "**EPSS and KEV (exploitation status)**: partly not retrieved (reason: OSV: HTTP 404)",
            "",
            "| Advisory ID | CVE | EPSS (probability) | Percentile | KEV (listed, date added) | Evidence URLs |",
            "| --- | --- | --- | --- | --- | --- |",
            "| GHSA-aaaa-bbbb-cccc | CVE-2021-44228 | 0.03425 | 0.88588 | listed (added 2021-12-10) | "
            + links("GHSA-aaaa-bbbb-cccc", "CVE-2021-44228") + " |",
            "| GHSA-dddd-eeee-ffff | CVE-2099-0001 | not found | not found | not listed | "
            + links("GHSA-dddd-eeee-ffff", "CVE-2099-0001") + " |",
            "| PYSEC-2020-1 | No CVE (out of scope) | — | — | — | " + links("PYSEC-2020-1") + " |",
            "| CVE-2023-0001 | CVE-2023-0001 | 0.034 | 0.886 | not listed | "
            + links("CVE-2023-0001", "CVE-2023-0001") + " |",
            "| GHSA-1111-2222-3333 | unknown (OSV: HTTP 404) | not retrieved (same as above) | "
            "not retrieved (same as above) | not retrieved (same as above) | " + links("GHSA-1111-2222-3333") + " |",
            "",
            "Retrieved at: 2026-10-09T00:00:00Z, KEV catalog version: 2026.10.08, EPSS score date: 2026-10-08. "
            "EPSS data from FIRST (https://www.first.org/epss/)",
            "## 9. Self-Review (Omission Check)",
        ]
    )
    check("report language detection (ja / en)", detect_report_lang(rep) == "ja" and detect_report_lang(rep_en) == "en")
    ng, warn = check_report_text(rep_en, dr)
    check("report check (en): normal (rounding, no_cve, error)", ng == [] and warn == [], (ng, warn))
    ng, _ = check_report_text(rep_en, dr, "ja")
    check("report check (en): forcing ja on an English report is NG", ng != [], ng)
    for name, old, new, word in (
        ("tampered EPSS", "| 0.03425 | 0.88588 |", "| 0.04425 | 0.88588 |", "EPSS"),
        ("tampered KEV date", "listed (added 2021-12-10)", "listed (added 2021-12-11)", "KEV"),
        ("number although not found", "| not found | not found | not listed |", "| 0.0 | not found | not listed |",
         "not found"),
        ("Japanese cell in an English report", "| not found | not found | not listed |",
         "| 該当なし | 該当なし | not listed |", "not found"),
        ("no_cve written as unknown", "| No CVE (out of scope) |", "| unknown (OSV: x) |", "does not match the JSON"),
        ("table row missing", "| CVE-2023-0001 | CVE-2023-0001 |", "| GHSA-9999-9999-9999 | CVE-2023-0001 |",
         "is not in the section 8 table"),
        ("status does not match", "partly not retrieved (reason: OSV: HTTP 404)", "retrieved (3 CVE(s), KEV-listed 1)",
         "status"),
        ("empty reason", "partly not retrieved (reason: OSV: HTTP 404)", "partly not retrieved (reason: )", "has no reason"),
        ("status line missing", "**EPSS and KEV (exploitation status)**: partly", "EPSS/KEV: partly", "must be exactly 1"),
        ("retrieval line form", ", EPSS score date: 2026-10-08", "", "wrong form of the Retrieved at line"),
        ("KEV catalog version", "KEV catalog version: 2026.10.08", "KEV catalog version: 2026.10.01",
         "KEV catalog version"),
        ("attribution missing", "EPSS data from FIRST (https://www.first.org/epss/)", "", "attribution"),
        ("maximum EPSS", "Max EPSS 0.034 (CVE-2023-0001)", "Max EPSS 0.01 (CVE-2023-0001)", "Max EPSS"),
        ("maximum EPSS CVE", "0.03425 (CVE-2021-44228), KEV", "0.03425 (CVE-2099-0001), KEV", "the CVE of Max EPSS"),
        ("maximum EPSS not retrieved although there is a value", "Max EPSS 0.034 (CVE-2023-0001)",
         "Max EPSS not retrieved (x)", "Max EPSS"),
        ("KEV-listed count", "KEV-listed 1 (CVE-2021-44228)", "KEV-listed 2 (CVE-2021-44228)",
         "does not match the count"),
        ("KEV-listed parentheses missing", "KEV-listed 1 (CVE-2021-44228)", "KEV-listed 1", "the text in parentheses"),
        ("row form", "Advisories: CVE-2023-0001.", "Advisories CVE-2023-0001.", "wrong form of the Exploitation status row"),
        ("target not in the JSON", "Advisories: CVE-2023-0001.", "Advisories: CVE-2023-0001, GHSA-9999-9999-9999.",
         "not in the JSON"),
    ):
        ng, _ = check_report_text(rep_en.replace(old, new, 1), dr)
        check(f"report check broken (en): {name}", old in rep_en and any(word in x for x in ng), ng)
    nojson_en = (
        "## 8. SCA\n**EPSS and KEV (exploitation status)**: not retrieved (reason: skipped with SCA_EPSS_KEV=0)\n"
        "## 9. x\n"
    )
    check("report check (en): no JSON, only the not retrieved line -> OK", check_report_text(nojson_en, None) == ([], []))
    for name, txt in (
        ("has a table", nojson_en.replace("## 9.", "| Advisory ID | CVE | EPSS (probability) | Percentile | "
                                                   "KEV (listed, date added) | Evidence URLs |\n## 9.")),
        ("has a Retrieved at line", nojson_en.replace("## 9.", "Retrieved at: x, KEV catalog version: x, "
                                                               "EPSS score date: x.\n## 9.")),
        ("status is retrieved", nojson_en.replace("not retrieved (reason: skipped with SCA_EPSS_KEV=0)",
                                                  "retrieved (1 CVE(s), KEV-listed 0)")),
    ):
        ng, _ = check_report_text(txt, None, "en")
        check(f"report check (en): no JSON, {name} -> NG", ng != [], ng)
    d0 = build([], fake(), now=now)
    rep0 = (
        "## 8. SCA\n**EPSS and KEV (exploitation status)**: no vulnerability IDs in the scan output\n"
        "Retrieved at: 2026-10-09T00:00:00Z, KEV catalog version: none (no vulnerability IDs), EPSS score date: "
        "none (no vulnerability IDs). EPSS data from FIRST (https://www.first.org/epss/)\n"
    )
    check("report check (en): no IDs (none (reason), as written by assemble_report --lang en) -> OK",
          check_report_text(rep0, d0) == ([], []), check_report_text(rep0, d0))
    why_en = "OSV: certificate verification failed (check the setup. x) (y)"
    dca_en = build(["GHSA-aaaa-bbbb-cccc"], fake({OSV_API + "GHSA-aaaa-bbbb-cccc": FetchError(why_en[5:], cert=True)}),
                   now=now)
    rep_ca_en = (
        "## 5. Finding Details\n### 5.1 [High] x\n"
        f"| Exploitation status (EPSS/KEV) | Advisories: GHSA-aaaa-bbbb-cccc. Max EPSS not retrieved ({why_en}), "
        f"KEV-listed not retrieved ({why_en}). Details in section 8 |\n"
        "## 8. SCA\n**EPSS and KEV (exploitation status)**: not retrieved (reason: CA certificate)\n"
        "| Advisory ID | CVE | EPSS (probability) | Percentile | KEV (listed, date added) | Evidence URLs |\n"
        "|---|---|---|---|---|---|\n"
        f"| GHSA-aaaa-bbbb-cccc | unknown ({why_en}) | not retrieved (same as above) | not retrieved (same as above) | "
        f"not retrieved (same as above) | {links('GHSA-aaaa-bbbb-cccc')} |\n"
        f"Retrieved at: {now}, KEV catalog version: not retrieved ({why_en}), EPSS score date: not retrieved "
        f"({why_en}). EPSS data from FIRST (https://www.first.org/epss/)\n"
    )
    check("report check (en): a reason containing \".\" inside parentheses -> OK",
          check_report_text(rep_ca_en, dca_en) == ([], []), check_report_text(rep_ca_en, dca_en))
    # Failure reasons in the report language (REASON_LANG, set by main from --lang)
    _MAIN_GLOBALS["REASON_LANG"] = "en"
    try:
        de = build(["CVE-２０２１-44228", "CVE-2021-44228", "CVE-2021-0002", "CVE-2021-0003"],
                   fake({"EPSS": b"{"}), now=now, max_ids=3)
        g = Guard(lambda u, t: b"", 5, 0.0, clock=lambda: 0.0)
        try:
            g("https://x/")
            tu = ""
        except FetchError as ex:
            tu = str(ex)
    finally:
        _MAIN_GLOBALS["REASON_LANG"] = "ja"
    check(
        "reasons (en): malformed ID, invalid JSON response, ID limit, timed out",
        de["entries"][0]["error"] == "malformed ID"
        and de["entries"][1]["items"][0]["epss_error"].startswith("ValueError: invalid JSON response (")
        and de["sources"]["id_limit"]["note"] == "excluded by the ID limit: 1"
        and tu == "timed out (--max-seconds 0 s exceeded)"
        and status_line(de, "en") == "EPSS/KEV: partly not retrieved (reason: malformed ID)",
        (de["entries"][:2], de["sources"]["id_limit"], tu),
    )
    with tempfile.TemporaryDirectory() as td:
        rp_en, jp_en = os.path.join(td, "r.md"), os.path.join(td, "e.json")
        with open(rp_en, "w", encoding="utf-8") as f:
            f.write(rep_en)
        with open(jp_en, "w", encoding="utf-8") as f:
            json.dump(dr, f)
        with contextlib.redirect_stdout(io.StringIO()):
            en_codes = [check_report(rp_en, jp_en), check_report(rp_en, jp_en, "en"), check_report(rp_en, jp_en, "ja")]
    check("report check (en): CLI exit codes (detected en=0, --lang en=0, --lang ja=1)", en_codes == [0, 0, 1], en_codes)
    print("SELF-TEST", "OK" if not fails else f"NG({fails})")
    return 1 if fails else 0


def _st_entry(main_globals, *args, **kwargs):
    """Copy the names of the main module (globals()), run self_test and return its result."""
    global _MAIN_FILE, _MAIN_GLOBALS
    g = globals()
    for k, v in main_globals.items():
        if not (k.startswith("__") and k.endswith("__")) and k not in g:
            g[k] = v
    _MAIN_FILE = main_globals["__file__"]
    _MAIN_GLOBALS = main_globals
    return self_test(*args, **kwargs)
