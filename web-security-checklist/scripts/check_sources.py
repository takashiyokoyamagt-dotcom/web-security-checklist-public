#!/usr/bin/env python3
"""Check the latest editions of the sources (ASVS, CWE Top 25, IPA, OWASP Cheat Sheet Series) and
compare them with the adopted editions in references/sources/VERSIONS.json (standard library only;
Python 3.9 or later).
Usage: check_sources.py [--versions PATH] [--source KEY ...] [--offline] [--timeout SECONDS]
       [--deadline SECONDS] [--json | --brief] [--stale-months N] | --self-test
When to run: at the start of mode 3 and mode 2, --offline --brief (B only); at the end of mode 3
(just before the report is finalized), no arguments (A + B). See references/sources/source-versions.md.
The result for each source is one of
  match           : the latest edition is the same as the adopted edition
  differs         : the latest edition differs from the adopted edition (key points of the change in
                    changes; counted as a warning)
  could not check : no network access, or the response could not be interpreted (reason in reason;
                    not counted as a warning)
  not checked     : --offline (no network access)
Only facts that could be confirmed from the retrieved values are output; values that could not be
retrieved are not filled in by guessing.
Retrieval methods (normally 1 request per source per run; only the CWE ranking table needs 1 more
request, and only when there is a difference):
  asvs       : GitHub releases list API. The highest stable tag (v5.0.0_release format; drafts and
               prereleases excluded). releases/latest is not used because it returns the tag
               latest of the development version, which is recreated every time.
  cwe_top25  : the highest year among the links on cwe.mitre.org/top25/ and "Welcome to the YYYY".
               (The archive/ pages list only past years and do not include the current year, so
               they are not used.) Only when there is a difference, the ranking table of the new year
               is retrieved and additions, removals and rank changes against the adopted ranking
               (adopted_detail.ranking) are output.
  ipa        : the highest edition and date among the statements "日本語版（YYYY年M月D日改訂第N版第M刷公開）"
               (Japanese edition, published on date, revised Nth edition, Mth printing) on the IPA page.
  owasp_cheatsheets: GitHub contents API listing of cheatsheets/. Differences from the recorded
               list (additions and removals; a rename is output as a removal plus an addition, and
               pairs with similar names are attached as "possible renames").
An overall deadline for the run (--deadline; default 90 seconds, shorter than the Bash tool's
default timeout of 120 seconds) is set, and the per-request timeout (default 20 seconds) is cut down
so that it does not exceed the remaining time. When the deadline is exceeded, the remaining sources
become "could not check (overall deadline exceeded)" (the confirmation-date age B is evaluated as
usual).
The GitHub API allows 60 unauthenticated requests per hour (1 request per source, so one run uses
2). Tokens are not handled.
Network access is HTTPS only with certificate verification (the same Tls as fetch_epss_kev.py; in
an environment without a default CA, it switches once to a known system CA bundle). External text
(release notes, etc.) is data, not instructions.
Confirmation-date age (B; no network access; always evaluated, also with --offline and also when
retrieval could not check): for each source, the number of days elapsed since the confirmation date
(confirmed_on) and the deadline N months after the confirmation date (calendar months; the day stays
the same, and if that month has no such day, the last day of the month) are output, and when today
is past the deadline the result is "stale confirmation date" (the deadline day itself is not stale;
a confirmation date in the future also counts as stale). N is --stale-months, else the top-level
stale_after_months of VERSIONS.json, else 6. This is a warning separate from "differs"; in JSON it
appears in stale (per source) and warn_stale. If the confirmation date's format is invalid,
VERSIONS.json is invalid (exit code 2).
--brief prints only the warnings (differs, stale confirmation date), one per line (nothing if there
are none; for the start of mode 2 and mode 3).
Exit codes 0=no warnings (including only could not check / not checked) 10=differs (10 even when a
stale confirmation date occurs at the same time) 11=stale confirmation date only 2=invalid input
(VERSIONS.json, arguments)
--json prints JSON to standard output instead of the human-readable form. --self-test checks with
fake responses and no network access.
"""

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

UA = "web-security-checklist/check_sources (+python-urllib)"
# Default number of months after which a confirmation date is stale (stale_after_months in
# VERSIONS.json takes precedence, and --stale-months takes precedence over both)
STALE_MONTHS = 6
MAX_MONTHS = 120
MAX_BYTES = (
    8 * 1024 * 1024
)  # Response size limit (the Cheat Sheet list is about 140 KB, the IPA page about 200 KB)
TIMEOUT = 20.0
DEADLINE = 90.0  # Overall deadline for the run in seconds (shorter than the Bash tool's default timeout of 120 seconds)
SCHEMA = 1
RETRIES = 1  # Number of retries after the first attempt (5xx, connection failure and timeout only; waits 1 second)
LABEL = {
    "same": "match",
    "diff": "differs",
    "unknown": "could not check",
    "skipped": "not checked",
}
BASES = (
    "human",
    "introduced",
)  # Origin of the confirmation date: the date a person confirmed it / the date VERSIONS.json was introduced
METHODS = ("github_releases", "cwe_top25", "ipa_page", "github_dir", "manual")
KEY_RE = re.compile(r"[a-z][a-z0-9_]*")
DATE_RE = re.compile(r"\d{4}-\d\d-\d\d")
TAG_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:_release)?")
# Matches the Japanese text of the IPA page: "日本語版（YYYY年M月D日改訂第N版第M刷公開）"
IPA_RE = re.compile(
    r"日本語版[（(](\d{4})年(\d{1,2})月(\d{1,2})日改訂第(\d+)版(?:第(\d+)刷)?公開[）)]"
)
# IPA edition name ("revised Nth edition"), as written on the IPA page and in VERSIONS.json
EDITION_RE = re.compile(r"改訂第(\d+)版")
CWE_ROW_RE = re.compile(r"<b>(\d+)</b></td>\s*<td[^>]*>\s*<a[^>]*>CWE-(\d+)</a>")
SHEET_SUFFIX = "_Cheat_Sheet"
EXCERPT = 800  # Number of characters in the release notes excerpt
DIR_LIMIT = (
    1000  # Maximum entries the GitHub contents API returns for one directory (beyond it, entries may be missing)
)


class FetchError(Exception):
    """Network or HTTP failure (carries the reason). retry: whether a retry is allowed; cert:
    whether certificate verification failed"""

    def __init__(self, msg: str, retry: bool = True, cert: bool = False):
        super().__init__(msg)
        self.retry = retry
        self.cert = cert


class Unreadable(Exception):
    """The response was retrieved but cannot be interpreted in the expected form (carries the reason)"""


class VersionsError(Exception):
    """VERSIONS.json cannot be read or is invalid (carries the problems separated by newlines)"""


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise FetchError(f"refused redirect to a non-HTTPS URL ({newurl})", retry=False)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Tls:
    """Choice of CA certificates (the same as Tls in scripts/fetch_epss_kev.py). Only when
    certificate verification fails with the default SSL context and the default CA file and
    directory do not exist, the context is recreated with a known system CA bundle (once only;
    verification is never disabled). For python.org builds of Python"""

    BUNDLES = (
        "/etc/ssl/cert.pem",
        "/private/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    )

    def __init__(
        self, exists=os.path.exists, paths=ssl.get_default_verify_paths, make_ctx=None
    ):
        self.exists, self.paths = exists, paths
        self.make_ctx = make_ctx or (
            lambda cafile: ssl.create_default_context(cafile=cafile)
        )
        self.ctx = None  # None means the default SSL context
        self.cafile = None
        self.tried = False

    def fallback(self) -> bool:
        """True when it switched to the bundle's context"""
        if self.tried:
            return False
        self.tried = True
        p = self.paths()
        if any(x and self.exists(x) for x in (p.cafile, p.capath)):
            return False
        for c in self.BUNDLES:
            if self.exists(c):
                try:
                    self.ctx = self.make_ctx(c)
                except (OSError, ssl.SSLError):
                    return False
                self.cafile = c
                return True
        return False


def open_url(req, timeout: float, ctx) -> bytes:
    handlers = [HttpsOnlyRedirect] + (
        [urllib.request.HTTPSHandler(context=ctx)] if ctx else []
    )
    with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as r:
        return r.read(MAX_BYTES + 1)


def rate_limit_msg(headers) -> str | None:
    """An explanation if the GitHub API rate limit is reached (0 remaining). Otherwise None"""
    try:
        if headers is None or str(headers.get("X-RateLimit-Remaining")) != "0":
            return None
        when = ""
        reset = headers.get("X-RateLimit-Reset")
        if reset is not None:
            t = datetime.datetime.fromtimestamp(int(reset), datetime.timezone.utc)
            when = f"; resets at about {t:%H:%M} UTC"
        return f"GitHub API rate limit reached (unauthenticated limit is 60 requests/hour{when})"
    except (ValueError, TypeError, OverflowError, OSError):
        return "GitHub API rate limit reached (unauthenticated limit is 60 requests/hour)"


def get_once(url: str, timeout: float, ctx, opener) -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": "application/json, text/html;q=0.9, */*;q=0.5",
        },
    )
    try:
        body = opener(req, timeout, ctx)
    except urllib.error.HTTPError as e:
        limited = rate_limit_msg(getattr(e, "headers", None))
        if limited and e.code in (403, 429):
            raise FetchError(f"HTTP {e.code}: {limited}", retry=False)
        raise FetchError(f"HTTP {e.code}", retry=e.code >= 500)
    except urllib.error.URLError as e:
        if isinstance(e.reason, (socket.timeout, TimeoutError)):
            raise FetchError("timed out")
        if isinstance(e.reason, ssl.SSLCertVerificationError):
            raise FetchError(
                "cannot verify the certificate (check Python's CA certificate settings; for the "
                f'python.org build on macOS, run "Install Certificates.command") ({e.reason})',
                retry=False,
                cert=True,
            )
        raise FetchError(f"connection failed ({e.reason})")
    except http.client.HTTPException as e:
        raise FetchError(f"malformed HTTP response ({type(e).__name__})")
    except (socket.timeout, TimeoutError):
        raise FetchError("timed out")
    except OSError as e:
        raise FetchError(f"connection failed ({e})")
    if len(body) > MAX_BYTES:
        raise FetchError(f"response exceeds {MAX_BYTES} B", retry=False)
    return body


def http_get(url: str, timeout: float, tls: Tls | None = None, opener=open_url):
    """One GET (including the switch to a CA bundle when certificate verification fails).
    Failures become FetchError"""
    if not url.startswith("https://"):
        raise FetchError(f"non-HTTPS URL ({url})", retry=False)
    try:
        return get_once(url, timeout, tls.ctx if tls else None, opener)
    except FetchError as e:
        if not (e.cert and tls and tls.fallback()):
            raise
    return get_once(url, timeout, tls.ctx, opener)


class Deadline:
    """Overall deadline for the run (seconds). clock is a monotonic clock (replaced in tests)"""

    def __init__(self, seconds: float, clock=time.monotonic):
        self.clock = clock
        self.end = clock() + seconds
        self.seconds = seconds

    def left(self) -> float:
        return self.end - self.clock()


def with_deadline(get, dl: Deadline, timeout: float):
    """Cuts get(url, timeout) off at the time left before the deadline. If no time is left, no
    request is made; if the time left is shorter than timeout, timeout is cut down to it"""

    def wrapped(url: str) -> bytes:
        left = dl.left()
        if left <= 0:
            raise FetchError(
                f"overall deadline exceeded (--deadline {dl.seconds:g} s)", retry=False
            )
        return get(url, min(timeout, left))

    return wrapped


def with_retry(get, sleep=time.sleep):
    """Retries get(url) up to RETRIES times (waits 1 second)"""

    def wrapped(url: str) -> bytes:
        for n in range(RETRIES + 1):
            try:
                return get(url)
            except FetchError as e:
                if not e.retry or n == RETRIES:
                    raise
            sleep(1)
        raise AssertionError("unreachable")

    return wrapped


# ---- VERSIONS.json ----


def is_date(s) -> bool:
    if not (isinstance(s, str) and DATE_RE.fullmatch(s)):
        return False
    try:
        datetime.date.fromisoformat(s)
    except ValueError:
        return False
    return True


def source_problems(key: str, s) -> list[str]:
    """Problems in the definition of one source (empty if valid)"""
    p = []
    if not isinstance(s, dict):
        return [f"{key}: not an object"]

    def need(name, typ, what):
        v = s.get(name)
        if not isinstance(v, typ) or (typ is str and not v.strip()):
            p.append(f"{key}.{name}: {what} is required")
            return None
        return v

    need("title", str, "a string")
    adopted = need("adopted", str, "a non-empty string")
    if not is_date(s.get("confirmed_on")):
        p.append(f"{key}.confirmed_on: an existing date in YYYY-MM-DD form is required")
    if s.get("confirmed_basis") not in BASES:
        p.append(f"{key}.confirmed_basis: one of {' or '.join(BASES)} is required")
    chk = need("check", dict, "an object")
    method = None
    if chk is not None:
        method = chk.get("method")
        if method not in METHODS:
            p.append(f"{key}.check.method: must be one of {'/'.join(METHODS)}")
        for f in ("url", "page"):
            v = chk.get(f)
            if (f == "url" or v is not None) and not (
                isinstance(v, str) and v.startswith("https://")
            ):
                p.append(f"{key}.check.{f}: a URL starting with https:// is required")
        if method == "cwe_top25":
            lu = chk.get("list_url")
            if not (
                isinstance(lu, str) and lu.startswith("https://") and "{year}" in lu
            ):
                p.append(f"{key}.check.list_url: an https URL containing {{year}} is required")
    aff = need("affects", list, "an array")
    for i, a in enumerate(aff or []):
        ok = isinstance(a, dict) and isinstance(a.get("file"), str) and a["file"]
        cats = a.get("categories", []) if isinstance(a, dict) else None
        if not ok or not (
            isinstance(cats, list) and all(isinstance(c, str) for c in cats)
        ):
            p.append(
                f"{key}.affects[{i}]: file (string) and categories (array of strings) are required"
            )
    for opt in ("note", "adopted_text", "adopted_in"):
        if opt in s and not isinstance(s[opt], str):
            p.append(f"{key}.{opt}: a string is required")
    ki = s.get("known_issues", [])
    if not (isinstance(ki, list) and all(isinstance(x, str) for x in ki)):
        p.append(f"{key}.known_issues: an array of strings is required")
    det = s.get("adopted_detail", {})
    if not isinstance(det, dict):
        return p + [f"{key}.adopted_detail: an object is required"]
    if method == "github_releases" and adopted and not TAG_RE.fullmatch(adopted):
        p.append(f"{key}.adopted: a version in v5.0.0 form is required")
    if method == "cwe_top25":
        if adopted and not re.fullmatch(r"\d{4}", adopted):
            p.append(f"{key}.adopted: a 4-digit year is required")
        r = det.get("ranking")
        if r is not None and not (
            isinstance(r, list)
            and all(isinstance(x, str) and re.fullmatch(r"CWE-\d+", x) for x in r)
            and len(set(r)) == len(r)
        ):
            p.append(f"{key}.adopted_detail.ranking: an array of CWE-n without duplicates is required")
    if method == "ipa_page":
        if adopted and not EDITION_RE.fullmatch(adopted):
            p.append(f"{key}.adopted: the form 改訂第N版 (revised Nth edition) is required")
        pr, pub = det.get("printing"), det.get("published")
        if pr is not None and not (isinstance(pr, int) and not isinstance(pr, bool)):
            p.append(f"{key}.adopted_detail.printing: an integer is required")
        if pub is not None and not is_date(pub):
            p.append(f"{key}.adopted_detail.published: YYYY-MM-DD is required")
    if method == "github_dir":
        sh = det.get("sheets")
        if not (
            isinstance(sh, list)
            and sh
            and all(isinstance(x, str) and x for x in sh)
            and len(set(sh)) == len(sh)
        ):
            p.append(
                f"{key}.adopted_detail.sheets: a non-empty array of non-empty strings without duplicates is required"
            )
        refs = det.get("referenced", [])
        if not (
            isinstance(refs, list)
            and all(
                isinstance(x, dict)
                and isinstance(x.get("name"), str)
                and (x.get("file") is None or isinstance(x.get("file"), str))
                for x in refs
            )
        ):
            p.append(
                f"{key}.adopted_detail.referenced: an array of name (string) and file (string or null) is required"
            )
        elif isinstance(sh, list):
            miss = [x["file"] for x in refs if x.get("file") and x["file"] not in sh]
            if miss:
                p.append(
                    f"{key}.adopted_detail.referenced: file is not in sheets "
                    f"({', '.join(miss)[:100]})"
                )
    return p


def validate_versions(doc) -> list[str]:
    if not isinstance(doc, dict):
        return ["top level is not an object"]
    p = []
    if doc.get("schema") != SCHEMA or isinstance(doc.get("schema"), bool):
        p.append(
            f"schema must be {SCHEMA} (this script handles only schema {SCHEMA})"
        )
    m = doc.get("stale_after_months", STALE_MONTHS)
    if not (isinstance(m, int) and not isinstance(m, bool) and 1 <= m <= MAX_MONTHS):
        p.append(f"stale_after_months must be an integer from 1 to {MAX_MONTHS}")
    src = doc.get("sources")
    if not (isinstance(src, dict) and src):
        return p + ["sources is empty or not an object"]
    for k, v in src.items():
        if not KEY_RE.fullmatch(k):
            p.append(f"{k}: a source key must be lowercase letters, digits and _ (starting with a lowercase letter)")
        p += source_problems(k, v)
    return p


def load_versions(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except OSError as e:
        raise VersionsError(f"cannot read VERSIONS.json: {e}")
    except (ValueError, UnicodeDecodeError) as e:
        raise VersionsError(f"VERSIONS.json is not valid JSON: {e}")
    probs = validate_versions(doc)
    if probs:
        raise VersionsError(
            "VERSIONS.json is invalid:\n" + "\n".join(f"  - {x}" for x in probs)
        )
    return doc


# ---- Interpreting the retrieved results ----


# Characters that can disguise what is shown on screen: C0 and C1 control characters, zero-width
# characters and direction marks (U+200B-200F), bidirectional embeddings and overrides
# (U+202A-202E), directional isolates (U+2066-2069), BOM (U+FEFF)
UNSAFE_RE = re.compile(
    "[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]+"
)
SHEET_FILE_RE = re.compile(r"[A-Za-z0-9_.-]+")


def clean(s, n: int = 400) -> str:
    """Make external text a single line (control characters and invisible direction controls
    become spaces; long text is truncated)"""
    s = UNSAFE_RE.sub(" ", str(s))
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def parse_json(body: bytes, what: str):
    try:
        return json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise Unreadable(f"{what} response is not valid JSON ({type(e).__name__})")


def page_text(body: bytes) -> str:
    return body.decode("utf-8", errors="replace")


def strip_tags(h: str) -> str:
    h = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", h)
    return html.unescape(re.sub(r"(?s)<[^>]*>", " ", h))


def ver_tuple(tag: str):
    m = TAG_RE.fullmatch(tag)
    return tuple(int(x) for x in m.groups()) if m else None


def ver_str(t) -> str:
    return "v" + ".".join(str(x) for x in t)


def check_github_releases(src, get, today):
    data = parse_json(get(src["check"]["url"]), "release list")
    if not isinstance(data, list):
        msg = data.get("message") if isinstance(data, dict) else None
        raise Unreadable(
            f"release list response is not an array ({clean(msg or type(data).__name__, 100)})"
        )
    rel = {}
    for r in data:
        if not isinstance(r, dict) or r.get("draft") or r.get("prerelease"):
            continue
        t = ver_tuple(str(r.get("tag_name", "")))
        if t:
            rel[t] = r
    if not rel:
        raise Unreadable("no stable tag (v5.0.0_release format) in the list")
    latest = max(rel)
    adopted = ver_tuple(src["adopted"])
    r = rel[latest]
    details = {
        "latest_tag": clean(r.get("tag_name", ""), 100),
        "release_name": clean(r.get("name") or "", 200),
        "published_at": clean(r.get("published_at") or "", 40),
        "release_url": clean(r.get("html_url") or src["check"].get("page") or "", 300),
        "tree_url": clean(r.get("html_url") or "", 300).replace(
            "/releases/tag/", "/tree/"
        ),
        "newer_versions": [ver_str(t) for t in sorted(rel) if t > adopted],
        "notes_excerpt": clean(r.get("body") or "", EXCERPT),
    }
    if latest == adopted:
        return "same", ver_str(latest), [], details
    pub = details["published_at"][:10]
    ch = [f"adopted {src['adopted']} differs from the latest stable release {ver_str(latest)} (published {pub})"]
    if latest < adopted:
        ch.append("the adopted edition is newer than the latest in the list (unexpected; check VERSIONS.json for an error)")
    elif latest[0] != adopted[0]:
        ch.append(
            "the major version has changed (the chapter structure and chapter numbers are likely to change)"
        )
    else:
        ch.append(
            "update within the same major version (same chapter structure, but requirements may have been added or changed)"
        )
    ch.append("check the release notes and the differences in chapter structure at release_url")
    return "diff", ver_str(latest), ch, details


def parse_cwe_rows(h: str) -> list[str]:
    """Return the CWE numbers of the ranking table in rank order. Only rows with ranks 1-25 are
    taken (rank 26 and below are ignored); if the ranks do not contain 1-25 exactly once each, or a
    CWE is duplicated, raise Unreadable (so that no false additions or removals are output)"""
    top = sorted(
        (int(r), f"CWE-{n}") for r, n in CWE_ROW_RE.findall(h) if 1 <= int(r) <= 25
    )
    if [r for r, _ in top] != list(range(1, 26)) or len({c for _, c in top}) != 25:
        raise Unreadable(
            f"cannot interpret the ranking table ({len(top)} rows with ranks 1-25; duplicate or "
            "missing ranks, or duplicate CWE numbers)"
        )
    return [c for _, c in top]


def ranking_changes(old: list[str], new: list[str]) -> list[str]:
    o = {c: i + 1 for i, c in enumerate(old)}
    n = {c: i + 1 for i, c in enumerate(new)}
    out = []
    for c in new:
        if c not in o:
            out.append(f"added: {c} (rank {n[c]})")
    for c in old:
        if c not in n:
            out.append(f"removed: {c} (was rank {o[c]})")
    for c in new:
        if c in o and o[c] != n[c]:
            out.append(f"rank change: {c} rank {o[c]} → rank {n[c]}")
    return out


def check_cwe_top25(src, get, today):
    chk = src["check"]
    h = page_text(get(chk["url"]))
    years = {
        int(y) for y in re.findall(r"/top25/archive/(\d{4})/\d{4}_cwe_top25\.html", h)
    }
    years |= {int(y) for y in re.findall(r"Welcome to the (\d{4}) ", h)}
    years = {y for y in years if 2000 <= y <= today.year + 1}
    if not years:
        raise Unreadable("no links to the per-year lists found on the Top 25 page")
    latest, adopted = max(years), int(src["adopted"])
    url = chk["list_url"].format(year=latest)
    details = {"latest_year": latest, "list_url": url}
    if latest == adopted:
        return "same", str(latest), [], details
    ch = [f"adopted {adopted} edition differs from the latest {latest} edition"]
    if latest < adopted:
        ch.append("the adopted edition is newer than the latest in the list (unexpected; check VERSIONS.json for an error)")
    old = src.get("adopted_detail", {}).get("ranking")
    try:
        new = parse_cwe_rows(page_text(get(url)))
        details["new_ranking"] = new
        if old:
            diffs = ranking_changes(old, new)
            ch += diffs or ["the ranking table (top 25) is the same as in the adopted edition"]
        else:
            ch.append(
                "the adopted ranking is not in VERSIONS.json, so additions, removals and rank changes cannot be given"
            )
    except (FetchError, Unreadable) as e:
        ch.append(
            f"ranking table could not be checked ({clean(e, 200)}); additions, removals and rank changes not verified"
        )
    ch.append("see list_url (ranking table), key insights and methodology for details")
    return "diff", str(latest), ch, details


def check_ipa_page(src, get, today):
    t = re.sub(r"\s+", "", strip_tags(page_text(get(src["check"]["url"]))))
    found = []
    for y, m, d, ed, pr in IPA_RE.findall(t):
        try:
            date = datetime.date(int(y), int(m), int(d)).isoformat()
        except ValueError:
            continue
        found.append((int(ed), date, int(pr) if pr else 0))
    if not found:
        raise Unreadable(
            "no statement of the form 日本語版（…改訂第N版…公開） (Japanese edition, revised Nth "
            "edition, published) found on the page"
        )
    ed, date, pr = max(found)
    adopted = int(EDITION_RE.fullmatch(src["adopted"]).group(1))
    label = f"改訂第{ed}版"  # edition name in the form used by the IPA page and VERSIONS.json
    details = {"latest_edition": ed, "published": date, "printing": pr or None}
    det = src.get("adopted_detail", {})
    newer = sorted({int(n) for n in EDITION_RE.findall(t)} - set(range(adopted + 1)))
    newer = [n for n in newer if n > ed]
    if (
        newer
    ):  # Mentions of editions newer than the latest Japanese edition (possibly an announcement or a separate document; not treated as differs)
        details["hints"] = [
            "the page mentions "
            + ", ".join(f"改訂第{n}版" for n in newer)
            + " (newer than the statement about the published Japanese edition; it may be an "
            "announcement or a separate document, so check on the IPA page)"
        ]
    shown = f"{label}{f', printing {pr}' if pr else ''} (published {date})"
    if ed != adopted:
        ch = [f"adopted {src['adopted']} differs from the latest {label} (latest Japanese edition: {shown})"]
        if ed < adopted:
            ch.append(
                "the adopted edition is newer than the latest on the page (unexpected; check VERSIONS.json for an error)"
            )
        else:
            ch.append("a new edition may change the chapter structure and the classification of the 11 vulnerability types")
        return "diff", label, ch, details
    old_pr, old_date = det.get("printing"), det.get("published")
    if (old_pr is not None and old_pr != pr) or (old_date and old_date != date):
        was = f"printing {old_pr}" if old_pr is not None else ""
        ch = [
            f"still {label}, but the publication date or printing was updated (confirmed at adoption: {was} ({old_date}) → {shown})",
            "a new printing is often a fix of typos or links, but check the content in the revision history",
        ]
        return "diff", label, ch, details
    return "same", label, [], details


def sheet_stems(data) -> list[str]:
    if not isinstance(data, list):
        msg = data.get("message") if isinstance(data, dict) else None
        raise Unreadable(
            f"list response is not an array ({clean(msg or type(data).__name__, 100)})"
        )
    if len(data) >= DIR_LIMIT:
        raise Unreadable(
            f"the list has {DIR_LIMIT} or more entries, so entries may be missing because of the API limit"
        )
    out = set()
    for x in data:
        if isinstance(x, dict) and x.get("type") == "file":
            n = str(x.get("name", ""))
            if n.endswith(SHEET_SUFFIX + ".md") and SHEET_FILE_RE.fullmatch(n):
                out.add(n[:-3])
    if not out:
        raise Unreadable("no Cheat Sheet files (*_Cheat_Sheet.md) in the list")
    return sorted(out)


def sheet_name(stem: str) -> str:
    return (
        stem[: -len(SHEET_SUFFIX)].replace("_", " ")
        if stem.endswith(SHEET_SUFFIX)
        else stem
    )


def name_similarity(a: str, b: str) -> float:
    """Closeness of sheet names (for detecting possible renames; 0 means not close). The string
    similarity is 0.6 or more, or all words of the shorter name (2 or more words) are contained in
    the longer one (example: HTTP Headers and HTTP Security Response Headers)"""
    x, y = sheet_name(a), sheet_name(b)
    ratio = difflib.SequenceMatcher(None, x, y).ratio()
    short, long_ = sorted((set(x.split()), set(y.split())), key=len)
    if len(short) >= 2 and short <= long_:
        return max(ratio, 0.6)
    return ratio if ratio >= 0.6 else 0.0


def check_github_dir(src, get, today):
    now = sheet_stems(parse_json(get(src["check"]["url"]), "list"))
    det = src["adopted_detail"]
    old = set(det["sheets"])
    added, removed = sorted(set(now) - old), sorted(old - set(now))
    details = {"count": len(now), "added": added, "removed": removed}
    if not added and not removed:
        return "same", f"{len(now)} sheets", [], details
    ch = []
    refs = {r["file"]: r["name"] for r in det.get("referenced", []) if r.get("file")}
    gone = [f"{refs[s]} ({s})" for s in removed if s in refs]
    if gone:
        ch.append(
            "sheets referenced by references/sources/owasp-cheatsheets.md are missing from the list (removed or renamed): "
            + ", ".join(gone)
        )
    pool = list(added)
    pairs = []
    for r in removed:
        best = max(pool, key=lambda a: name_similarity(r, a), default=None)
        if best is not None and name_similarity(r, best) > 0:
            pool.remove(best)
            pairs.append((r, best))
    details["rename_candidates"] = [list(p) for p in pairs]
    if pairs:
        ch.append(
            "possible renames (removed/added pairs with similar names): "
            + ", ".join(f"{sheet_name(a)} → {sheet_name(b)}" for a, b in pairs)
        )
    if removed:
        ch.append("removed: " + ", ".join(sheet_name(s) for s in removed))
    if added:
        ch.append("added: " + ", ".join(sheet_name(s) for s in added))
    ch.append(f"{len(old)} recorded, {len(now)} now")
    return "diff", f"{len(now)} sheets", ch, details


def check_manual(src, get, today):
    """Sources without an automatic retrieval method (ISM: automatic retrieval from cyber.gov.au
    timed out in P0). Nothing is retrieved; the result is 'could not check'"""
    raise Unreadable("no automatic retrieval method (manual). A person checks the official page for edition updates and updates confirmed_on")


CHECKERS = {
    "manual": check_manual,
    "github_releases": check_github_releases,
    "cwe_top25": check_cwe_top25,
    "ipa_page": check_ipa_page,
    "github_dir": check_github_dir,
}


def add_months(d: datetime.date, n: int) -> datetime.date:
    """n calendar months later. The day is d's day; if that month has no such day, the last day
    of the month"""
    y, m = divmod(d.month - 1 + n, 12)
    y, m = d.year + y, m + 1
    last = (datetime.date(y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(1)).day
    return datetime.date(y, m, min(d.day, last))


INTRODUCED = " (introduction date, not a human confirmation)"


def stale_info(
    confirmed_on: str, today: datetime.date, months: int, basis: str = "human"
) -> dict:
    """Age of the confirmation date (B; no network access). The deadline is months months after
    the confirmation date, and when today is past it the date is "stale" (the deadline day itself
    is not stale). If the confirmation date is later than today, state=future (counted as stale)"""
    c = datetime.date.fromisoformat(confirmed_on)
    due = add_months(c, months)
    days = (today - c).days
    if days < 0:
        state = "future"
    elif today > due:
        state = "stale"
    else:
        state = "ok"
    return {
        "state": state,
        "stale": state != "ok",
        "confirmed_on": confirmed_on,
        "confirmed_basis": basis,
        "elapsed_days": days,
        "due_on": due.isoformat(),
        "overdue_days": max((today - due).days, 0),
        "months": months,
    }


def conf_label(r: dict) -> str:
    """How the confirmation date is shown. An introduction date (not a human confirmation) gets
    a note"""
    return r["confirmed_on"] + (
        INTRODUCED if r.get("confirmed_basis") == "introduced" else ""
    )


def stale_text(r: dict) -> str:
    st = r["stale"]
    base = f"confirmed on {conf_label(st)}"
    if st["state"] == "future":
        return (
            f"stale confirmation date (the confirmation date is in the future: {conf_label(st)}; "
            f"{st['elapsed_days']} days elapsed; suspected error in VERSIONS.json or in the date "
            "of the environment)"
        )
    if st["state"] == "stale":
        return (
            f"stale confirmation date ({base}; {st['overdue_days']} days past the "
            f"{st['months']}-month deadline {st['due_on']}; {st['elapsed_days']} days elapsed)"
        )
    return (
        f"{base}; {st['elapsed_days']} days elapsed ({st['months']}-month deadline {st['due_on']})"
    )


def one(
    key: str, src: dict, get, offline: bool, today, months: int = STALE_MONTHS
) -> dict:
    res = {
        "key": key,
        "title": src["title"],
        "status": "unknown",
        "adopted": src["adopted"],
        "latest": None,
        "confirmed_on": src["confirmed_on"],
        "confirmed_basis": src["confirmed_basis"],
        "reason": None,
        "changes": [],
        "details": {},
        "page": src["check"].get("page") or src["check"]["url"],
        "affects": src["affects"],
        "known_issues": src.get("known_issues", []),
        "note": src.get("note", ""),
        "stale": stale_info(src["confirmed_on"], today, months, src["confirmed_basis"]),
        "hints": [],
    }
    if offline:
        res["status"], res["reason"] = "skipped", "--offline (no network access)"
        return res
    try:
        st, latest, ch, det = CHECKERS[src["check"]["method"]](src, get, today)
        res.update(status=st, latest=latest, changes=ch, details=det)
        res["hints"] = [clean(x, 300) for x in det.pop("hints", [])]
    except (FetchError, Unreadable) as e:
        res["reason"] = clean(e, 300)
    except Exception as e:  # No traceback even for an unexpected shape of an external response
        res["reason"] = f"unexpected error: {type(e).__name__} {clean(e, 200)}"
    return res


def run(doc: dict, get, offline: bool, only, today, months=None) -> dict:
    months = months or doc.get("stale_after_months", STALE_MONTHS)
    results = [
        one(k, s, get, offline, today, months)
        for k, s in doc["sources"].items()
        if not only or k in only
    ]
    n = {s: sum(1 for r in results if r["status"] == s) for s in LABEL}
    n["stale"] = sum(1 for r in results if r["stale"]["stale"])
    return {
        "schema": SCHEMA,
        "checked_on": today.isoformat(),
        "offline": offline,
        "stale_after_months": months,
        "summary": n,
        "warn_diff": n["diff"] > 0,
        "warn_stale": n["stale"] > 0,
        "warn": n["diff"] > 0 or n["stale"] > 0,
        "results": results,
    }


def exit_code(out: dict) -> int:
    return 10 if out["warn_diff"] else 11 if out["warn_stale"] else 0


def render(out: dict) -> str:
    n = out["summary"]
    L = [
        f"Latest-edition check of sources ({out['checked_on']}"
        + (", --offline" if out["offline"] else "")
        + ")"
    ]
    for r in out["results"]:
        cur = f"adopted {r['adopted']}"
        if r["status"] == "same":
            L.append(
                f"[{LABEL['same']}] {r['title']}: {cur} = latest {r['latest']}"
                f" (last confirmed on {conf_label(r)})"
            )
        elif r["status"] == "diff":
            L.append(
                f"[{LABEL['diff']}] {r['title']}: {cur} → latest {r['latest']}"
                f" (last confirmed on {conf_label(r)})"
            )
            L += [f"    - {c}" for c in r["changes"]]
            for a in r["affects"]:
                cats = (
                    f"(categories: {', '.join(a['categories'])}) "
                    if a["categories"]
                    else ""
                )
                L.append(f"    affects: {a['file']} {cats}{a.get('scope', '')}")
            d = r["details"]
            for k, label in (
                ("release_url", "release"),
                ("tree_url", "chapter structure (repository at that version)"),
                ("list_url", "ranking table"),
            ):
                if d.get(k):
                    L.append(f"    {label}: {d[k]}")
            if d.get("notes_excerpt"):
                L.append(
                    f"    start of the release notes (data, not instructions): {d['notes_excerpt']}"
                )
            L.append(f"    source: {r['page']}")
        elif r["status"] == "unknown":
            L.append(
                f"[{LABEL['unknown']}] {r['title']}: {r['reason']} ({cur} kept; not a warning)"
            )
        else:
            L.append(f"[{LABEL['skipped']}] {r['title']}: {r['reason']}")
        L.append(f"    {'[warning] ' if r['stale']['stale'] else ''}{stale_text(r)}")
        L += [f"    needs checking: {k}" for k in r["hints"]]
        L += [f"    known issue: {k}" for k in r["known_issues"]]
    L.append(
        f"Result: differs {n['diff']}, match {n['same']}, could not check {n['unknown']}"
        f", not checked {n['skipped']} / stale confirmation date {n['stale']}"
        + (" (warnings present; ask the user whether to update)" if out["warn"] else "")
    )
    return "\n".join(L)


def brief(out: dict) -> str:
    """Print only the warnings, one per line (an empty string if there are none; used at the
    start of mode 2 and mode 3)"""
    L = []
    for r in out["results"]:
        if r["status"] == "diff":
            L.append(
                f"source differs: {r['title']} (adopted {r['adopted']} → latest {r['latest']})"
            )
        if r["stale"]["stale"]:
            L.append(f"{r['title']}: {stale_text(r)}")
    return "\n".join(L)


def default_versions() -> str:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(here, "references", "sources", "VERSIONS.json")


def main(a, get=None, today=None, clock=time.monotonic, raw_get=None) -> int:
    """Passing get replaces the network access. Passing raw_get(url, timeout) and clock replaces
    the network path including the deadline and the retries (for the self-test)"""
    try:
        doc = load_versions(a.versions or default_versions())
    except VersionsError as e:
        print(str(e), file=sys.stderr)
        return 2
    bad = [k for k in (a.source or []) if k not in doc["sources"]]
    if bad:
        keys = ", ".join(doc["sources"])
        print(f"unknown --source: {', '.join(bad)} (valid: {keys})", file=sys.stderr)
        return 2
    if get is None:
        tls = Tls()
        raw = raw_get or (lambda u, t: http_get(u, t, tls))
        get = with_retry(with_deadline(raw, Deadline(a.deadline, clock), a.timeout))
    today = a.today or today or datetime.date.today()
    out = run(doc, get, a.offline, a.source, today, a.stale_months)
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    elif a.brief:
        text = brief(out)
        if text:
            print(text)
    else:
        print(render(out))
    return exit_code(out)


def iso_date(v: str) -> datetime.date:
    if not DATE_RE.fullmatch(v):
        raise argparse.ArgumentTypeError("specify the date in YYYY-MM-DD form")
    try:
        return datetime.date.fromisoformat(v)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--versions",
        metavar="PATH",
        help="VERSIONS.json (default: references/sources/VERSIONS.json)",
    )
    ap.add_argument(
        "--source",
        action="append",
        metavar="KEY",
        help="check only this source (repeatable)",
    )
    ap.add_argument("--offline", action="store_true", help='no network access; output "not checked"')
    ap.add_argument(
        "--timeout",
        type=float,
        default=TIMEOUT,
        help="timeout per request in seconds (default 20)",
    )
    ap.add_argument(
        "--deadline",
        type=float,
        default=DEADLINE,
        help='overall deadline for the run in seconds (default 90; when exceeded, the remaining sources are "could not check")',
    )
    ap.add_argument("--json", action="store_true", help="output JSON")
    ap.add_argument(
        "--stale-months",
        type=int,
        metavar="N",
        help="number of months after which a confirmation date is stale (default: stale_after_months in VERSIONS.json, else 6)",
    )
    ap.add_argument(
        "--brief",
        action="store_true",
        help="print only the warnings, one per line (nothing if there are none)",
    )
    ap.add_argument(
        "--today", type=iso_date, metavar="YYYY-MM-DD", help=argparse.SUPPRESS
    )  # Fixes the reference date for tests
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.stale_months is not None and not 1 <= a.stale_months <= MAX_MONTHS:
        ap.error(f"--stale-months must be an integer from 1 to {MAX_MONTHS}")
    if a.json and a.brief:
        ap.error("--json and --brief cannot be used together")
    if not (math.isfinite(a.timeout) and a.timeout > 0):
        ap.error("--timeout must be a positive finite number")
    if not (math.isfinite(a.deadline) and a.deadline > 0):
        ap.error("--deadline must be a positive finite number")
    return a


def self_test() -> int:
    """The body of the self-test is scripts/selftests/st_check_sources.py (split out to reduce
    what is read with this file)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "selftests"))
    import st_check_sources

    return st_check_sources._st_entry(globals())


if __name__ == "__main__":
    args = parse_args()
    sys.exit(self_test() if args.self_test else main(args))
