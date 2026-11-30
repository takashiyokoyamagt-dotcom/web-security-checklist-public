#!/usr/bin/env python3
"""Fetch EPSS (FIRST) and KEV (CISA) values and their source URLs for vulnerability IDs from SCA (stdlib only).
Usage: fetch_epss_kev.py [--from-text SCA-output.txt] [--id ID ...] --out result.json
        [--kev-cache PATH] [--timeout SEC] [--max-seconds SEC] [--max-ids N] [--status-line] [--lang ja|en]
      | --check-report report.md [--json result.json] [--lang ja|en] | --self-test
Input: extract CVE, GHSA, PYSEC, GO, RUSTSEC and OSV IDs from the --from-text text, combine them with --id
(repeatable), normalize them (CVE etc. upper case, GHSA body lower case), then validate and de-duplicate. Zero IDs
ends normally as "no IDs" (entries is empty, no network access). CVE, GHSA, PYSEC and RUSTSEC are accepted in any
case; GO and OSV only in upper case (so that words in prose are not picked up). In text, IDs preceded by - or
preceded/followed by an ASCII letter or digit (including full-width ones after NFKC) are skipped (kanji, kana, é
etc. count as boundaries). entries[].id in the output is the normalized ID, not the input.
ID -> CVE: for non-CVE IDs, get the CVE from the id and aliases of OSV (https://api.osv.dev/v1/vulns/<ID>)
(no_cve if there is none).
EPSS: query https://api.first.org/data/v1/epss?cve=... in batches of up to 50 (CVEs missing from the response
are not_found).
KEV: fetch the CISA catalog once (saved to --kev-cache; if omitted, a temporary file deleted on exit) and match
on cveID. If there is no CVE at all, KEV is not fetched and catalog_version etc. and error in sources.kev are null.
entries[].status only says whether OSV gave a CVE (ok/no_cve/error; a malformed ID is also error).
EPSS and KEV failures appear in items[] (epss_status=error with epss_error, kev=null) and in sources.kev.error.
items[].epss_error is the reason EPSS could not be fetched or parsed (a string only when epss_status=error,
otherwise null).
sources.tls_ca is the path of the CA bundle used to verify certificates (null when the default CA was enough;
see Tls).
External values are checked for type and range before they are stored (EPSS and percentile must be finite numbers
in 0-1; a row outside that makes that CVE error. Dates are YYYY-MM-DD strings, each KEV field a string only.
Anything else is null).
Only IDs (CVE/GHSA etc.) are sent; no code or content of the target. HTTPS only, with certificate verification
(where the default CA file and directory do not exist, switch once to a known system CA bundle and record it in
sources.tls_ca; see Tls).
The User-Agent includes web-security-checklist. Each request is retried up to 2 times (waiting 1 s and 2 s;
HTTP 4xx other than 429 and certificate verification failures are not retried).
Cut-off (see Guard): after 3 consecutive connection-level failures (connection refused, timeout, name resolution
failure) to the same host, the rest for that host become error with the same reason; once --max-seconds
(default 120) has passed since the start, the rest become a "時間切れ" (timed out) error. Only the first
--max-ids (default 200) IDs are processed; the excess is recorded in sources.id_limit and in the summary.
Report language (--lang ja|en; default: report_i18n.report_lang(), i.e. "report_lang" in run-config.json in the
directory of --out, else en): failure reasons stored in the JSON (error, epss_error, sources.kev.error,
id_limit.note) are copied into the report (未取得（reason） / not retrieved (reason)), so they and the status line
are written in the report language. The summary and all diagnostics are English.
EPSS and KEV are supplementary information and do not change the CVSS severity. See validate() for the shape of
the output JSON (schema 1). The schema stays 1 and sources.id_limit is required (JSON from the T4 period does not
pass validate()). The output passes through validate() before it is written; violations are shown in the summary
as WARN.
Standard output gets a summary with one line per ID (ID | CVE | EPSS(prob/percentile/date) |
KEV(yes/no/not retrieved) | status).
--status-line adds one retrieval-status line after the summary (see status_line(); used by run_sca_scan.sh).
Exit codes 0=done (network failures make that ID error and continue, still 0) 2=argument error (ID format,
input file, --timeout, --max-seconds, --max-ids, output destination; the write destinations of --out and
--kev-cache are checked before any network access).
--check-report does no network access and checks against the JSON: the report's (the notation of
assets/templates/ja/report_template.md or assets/templates/en/report_template.md; the language is --lang, else
detected from the labels) section 8 status line, the EPSS/KEV table (values, source URLs, no_cve/error
rows), the retrieval-date line and the attribution, and the "悪用状況（EPSS/KEV）" / "Exploitation status (EPSS/KEV)" rows in section 5 (maximum EPSS
and KEV-listed count computed from the target advisories) (see check_report_text(); numbers may be rounded to the
digits written, ROUND_PLACES). An ID that appears in section 8 etc. but not in the JSON is a WARN (lines inside
code fences and HTML comments are used neither for checking nor for WARN). Without --json, checks the no-JSON
case (only the one status line; no table, no retrieval-date line, no numbers).
Exit codes 0=OK (including WARN only) 1=NG 2=input error (cannot read the report or JSON, the JSON does not pass
validate()).
--self-test does no network access and checks normal and failure cases with fixed data. Runs on Python 3.9+.
"""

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

EPSS_API = "https://api.first.org/data/v1/epss"
OSV_API = "https://api.osv.dev/v1/vulns/"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_ATTR = "EPSS data from FIRST (https://www.first.org/epss/)"
UA = "web-security-checklist/fetch_epss_kev (+python-urllib)"
EPSS_BATCH = 50
RETRIES = 2  # number of retries after the first attempt
CONN_FAILS = (
    3  # after this many consecutive connection-level failures to a host, cut off the rest for that host
)
MAX_SECONDS = 120.0  # time limit for all network access (default of --max-seconds)
MAX_IDS = 200  # maximum number of IDs processed (default of --max-ids; the excess is not processed)
MAX_BYTES = 32 * 1024 * 1024  # response size limit (the KEV catalog is about 1.8 MB, measured 2026-10-09)
ACTION_MAX = 200  # number of characters of requiredAction kept
ID_PATTERNS = (
    r"CVE-\d{4}-\d{4,}",
    r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}",
    r"PYSEC-\d+-\d+",
    r"GO-\d+-\d+",
    r"RUSTSEC-\d+-\d+",
    r"OSV-\d+-\d+",
)
NOCASE = (
    "CVE-",
    "GHSA-",
    "PYSEC-",
    "RUSTSEC-",
)  # case-insensitive prefixes (GO and OSV upper case only)
# Input form (before normalization). extract_ids checks the boundaries; ID_RE validates after normalization
ID_FIND = re.compile(
    "|".join(f"(?i:{x})" if x.startswith(NOCASE) else x for x in ID_PATTERNS),
    re.ASCII,
)
ID_RE = re.compile(
    "(?:" + "|".join(ID_PATTERNS) + ")", re.ASCII
)  # form after normalization (used with fullmatch)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
DATE_RE = re.compile(r"\d{4}-\d\d-\d\d", re.ASCII)


# Failure reasons stored in the JSON are copied into the report (未取得（reason） / not retrieved (reason)), so
# they follow the report language: REASON_LANG is set by main() from --lang (library callers get ja, as before).
REASON_LANG = "ja"
REASONS = {
    "timeout": ("タイムアウト", "timeout"),
    "cert": (
        "証明書を検証できない（PythonのCA証明書の設定を確認。macOSのpython.org版なら"
        "「Install Certificates.command」を実行） ({r})",
        "certificate verification failed (check the CA certificate setup of Python; for the python.org build on "
        "macOS, run \"Install Certificates.command\") ({r})",
    ),
    "conn": ("接続失敗 ({r})", "connection failed ({r})"),
    "http_bad": ("HTTP応答の異常 ({r})", "abnormal HTTP response ({r})"),
    "too_big": ("応答が{n}Bを超える", "response exceeds {n} B"),
    "non_https": ("HTTPS以外のURL ({u})", "non-HTTPS URL ({u})"),
    "redirect": ("HTTPS以外へのリダイレクトを拒否 ({u})", "redirect to non-HTTPS refused ({u})"),
    "time_up": ("時間切れ（--max-seconds {s}秒を超過）", "timed out (--max-seconds {s} s exceeded)"),
    "cut": (
        "{e}（{h} への接続失敗が{n}回続いたため以降を打ち切り）",
        "{e} (the rest were cut off after {n} consecutive connection failures to {h})",
    ),
    "bad_json": ("不正なJSON応答 ({r})", "invalid JSON response ({r})"),
    "not_num": ("数値でない ({r})", "not a number ({r})"),
    "not_01": ("0〜1の有限の数値でない ({r})", "not a finite number in 0-1 ({r})"),
    "osv_noid": ("不正なOSV応答 (idが無い)", "invalid OSV response (no id)"),
    "osv_alias": ("不正なOSV応答 (aliasesが配列でない)", "invalid OSV response (aliases is not an array)"),
    "epss_data": ("不正なEPSS応答 (dataが配列でない)", "invalid EPSS response (data is not an array)"),
    "epss_row": ("不正なEPSSの行 ({e})", "invalid EPSS row ({e})"),
    "kev_bad": ("不正なKEV応答 (vulnerabilitiesが配列でない)", "invalid KEV response (vulnerabilities is not an array)"),
    "bad_id": ("IDの形式が不正", "malformed ID"),
    "limit": ("件数上限により除外: {n}件", "excluded by the ID limit: {n}"),
}
INVALID_PREFIX = ("不正な", "invalid ")  # reasons that are already "invalid ... response"
CERT_MARK = ("証明書を検証できない", "certificate verification failed")


def R(key: str, **fmt) -> str:
    """Failure reason in REASON_LANG"""
    s = REASONS[key][0 if REASON_LANG == "ja" else 1]
    return s.format(**fmt) if fmt else s


def resolve_lang(work_dir, cli_value=None) -> str:
    """Report language: report_i18n.report_lang(work_dir, cli_value) when report_i18n is importable; otherwise the
    same rule here (--lang, else "report_lang" in WORK/run-config.json, else en). ValueError on an invalid value"""
    try:
        import report_i18n
    except ImportError:
        report_i18n = None
    if report_i18n is not None:
        return report_i18n.report_lang(work_dir, cli_value)
    if cli_value:
        if cli_value not in ("ja", "en"):
            raise ValueError(f"--lang must be ja or en, not {cli_value!r}")
        return cli_value
    p = os.path.join(work_dir, "run-config.json") if work_dir else None
    if p and os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            v = json.load(f).get("report_lang")
        if v in ("ja", "en"):
            return v
        if v is not None:
            raise ValueError(f"{p}: report_lang must be ja or en, not {v!r}")
    return "en"


class FetchError(Exception):
    """Network/HTTP failure. The reason is in the report language (REASON_LANG) because it is copied into the report. retry: may be
    retried; cert: certificate verification failure; conn: connection-level failure (connection refused, timeout,
    name resolution failure etc.; counted by Guard)"""

    def __init__(
        self, msg: str, retry: bool = True, cert: bool = False, conn: bool = False
    ):
        super().__init__(msg)
        self.retry = retry
        self.cert = cert
        self.conn = conn


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise FetchError(R("redirect", u=newurl), retry=False)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Tls:
    """CA certificate selection. Only when certificate verification fails with the default SSL context and the
    default CA file and directory (cafile, capath) do not exist, rebuild the context with a known system CA bundle
    (the first one in BUNDLES that exists; tried once; verification is never disabled). An existing SSL_CERT_FILE
    is used by the default context, so it is not looked at here.
    For python.org builds of Python (Install Certificates.command not run). cafile is the bundle used (None if unused)
    """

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
        """True if it switched to the bundle context"""
        if self.tried:
            return False
        self.tried = True
        p = self.paths()
        if any(x and self.exists(x) for x in (p.cafile, p.capath)):
            return False  # the default CA file/directory exists (switching to a bundle would not help)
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


def get_once(url: str, timeout: float, ctx, opener) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": UA, "Accept": "application/json"}
    )
    try:
        body = opener(req, timeout, ctx)
    except urllib.error.HTTPError as e:
        raise FetchError(f"HTTP {e.code}", retry=e.code == 429 or e.code >= 500)
    except urllib.error.URLError as e:
        if isinstance(e.reason, (socket.timeout, TimeoutError)):
            raise FetchError(R("timeout"), conn=True)
        if isinstance(
            e.reason, ssl.SSLCertVerificationError
        ):  # not transient, so not retried
            raise FetchError(
                R("cert", r=e.reason),
                retry=False,
                cert=True,
            )
        raise FetchError(R("conn", r=e.reason), conn=True)
    except http.client.HTTPException as e:  # IncompleteRead, BadStatusLine etc.
        raise FetchError(R("http_bad", r=type(e).__name__))
    except (socket.timeout, TimeoutError):
        raise FetchError(R("timeout"), conn=True)
    except OSError as e:
        raise FetchError(R("conn", r=e), conn=True)
    if len(body) > MAX_BYTES:
        raise FetchError(R("too_big", n=MAX_BYTES), retry=False)
    return body


def http_get(
    url: str, timeout: float, tls: Tls | None = None, opener=open_url
) -> bytes:
    """One GET (including the switch to a CA bundle on certificate verification failure). Failures become FetchError"""
    if not url.startswith("https://"):
        raise FetchError(R("non_https", u=url), retry=False)
    try:
        return get_once(url, timeout, tls.ctx if tls else None, opener)
    except FetchError as e:
        if not (e.cert and tls and tls.fallback()):
            raise
    return get_once(url, timeout, tls.ctx, opener)


def with_retry(get, sleep=time.sleep):
    """Retry get(url) up to RETRIES times (waiting 1 s and 2 s)"""

    def wrapped(url: str) -> bytes:
        for n in range(RETRIES + 1):
            try:
                return get(url)
            except FetchError as e:
                if not e.retry or n == RETRIES:
                    raise
            sleep(n + 1)
        raise AssertionError("unreachable")

    return wrapped


class Guard:
    """Cut-off for each request (get(url, timeout)). After CONN_FAILS consecutive connection-level failures
    (FetchError.conn) to the same host, the rest for that host become error with the same reason (an HTTP response
    or a success resets the count). Once max_seconds has passed since the start, the rest become a "時間切れ"
    (timed out) error (each request's timeout is also kept within the remaining time).
    Neither is retried. clock can be replaced (for the self-test)"""

    def __init__(
        self,
        get,
        timeout: float,
        max_seconds: float = MAX_SECONDS,
        clock=time.monotonic,
    ):
        self.get, self.timeout, self.max, self.clock = get, timeout, max_seconds, clock
        self.t0 = clock()
        self.fails: dict = {}
        self.cut: dict = {}  # host -> reason for the cut-off

    def __call__(self, url: str) -> bytes:
        host = urllib.parse.urlsplit(url).hostname or ""
        if host in self.cut:
            raise FetchError(self.cut[host], retry=False)
        left = self.max - (self.clock() - self.t0)
        if left <= 0:
            raise FetchError(
                R("time_up", s=f"{self.max:g}"), retry=False
            )
        try:
            body = self.get(url, min(self.timeout, left))
        except FetchError as e:
            self.fails[host] = self.fails.get(host, 0) + 1 if e.conn else 0
            if self.fails[host] >= CONN_FAILS:
                self.cut[host] = (
                    R("cut", e=e, h=host, n=CONN_FAILS)
                )
                raise FetchError(self.cut[host], retry=False, cert=e.cert)
            raise
        self.fails[host] = 0
        return body


def norm_id(x: str) -> str:
    """Upper-case CVE, PYSEC, GO, RUSTSEC and OSV; for GHSA upper-case the prefix and lower-case the body (non-ASCII unchanged)"""
    x = x.strip()
    if not x.isascii():
        return x
    return "GHSA-" + x[5:].lower() if x.upper().startswith("GHSA-") else x.upper()


def ascii_alnum(ch: str) -> bool:
    """Characters that become ASCII letters or digits under NFKC (includes full-width ones; not kanji, kana, é etc.)"""
    n = unicodedata.normalize("NFKC", ch)
    return n.isascii() and n.isalnum()


def extract_ids(text: str) -> list[str]:
    """Extract IDs from text in order of appearance, normalize and de-duplicate. IDs preceded by - or an ASCII
    letter/digit, or followed by an ASCII letter/digit (both including full-width ones under NFKC), are part of a
    longer word and skipped"""
    out = []
    for m in ID_FIND.finditer(text):
        a, b = m.start(), m.end()
        if (a and (text[a - 1] == "-" or ascii_alnum(text[a - 1]))) or (
            b < len(text) and ascii_alnum(text[b])
        ):
            continue
        out.append(norm_id(m.group(0)))
    return list(dict.fromkeys(out))


def collect_ids(text: str, given: list[str]):
    """(normalized, de-duplicated IDs, malformed --id values)"""
    ids, bad = extract_ids(text), []
    for x in given:
        n = norm_id(x)
        if ID_FIND.fullmatch(x.strip()) and ID_RE.fullmatch(n):
            ids.append(n)
        else:
            bad.append(x)
    return list(dict.fromkeys(ids)), bad


def why(e: Exception) -> str:
    return str(e) if isinstance(e, FetchError) else f"{type(e).__name__}: {e}"


def get_json(get, url: str):
    try:
        return json.loads(get(url).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError(R("bad_json", r=str(e)[:80]))


def str_or_none(v):
    return v if isinstance(v, str) else None


def date_or_none(v):
    return v if isinstance(v, str) and DATE_RE.fullmatch(v) else None


def unit(v) -> float:
    """A finite number in 0-1 (an ASCII numeric string is also accepted). Anything else raises ValueError"""
    if (
        isinstance(v, bool)
        or not isinstance(v, (int, float, str))
        or (isinstance(v, str) and not v.isascii())
    ):
        raise ValueError(R("not_num", r=type(v).__name__))
    try:
        x = float(v)
    except OverflowError:  # huge integer
        raise ValueError(R("not_01", r=f"{str(v)[:20]}…"))
    if not math.isfinite(x) or not 0 <= x <= 1:
        raise ValueError(R("not_01", r=str(v)[:20]))
    return x


def osv_cves(get, vid: str) -> list[str]:
    d = get_json(get, OSV_API + urllib.parse.quote(vid, safe=""))
    if not isinstance(d, dict) or not isinstance(d.get("id"), str):
        raise ValueError(R("osv_noid"))
    al = d.get("aliases") or []
    if not isinstance(al, list):
        raise ValueError(R("osv_alias"))
    names = [d["id"]] + [a for a in al if isinstance(a, str)]
    return sorted({a for a in names if CVE_RE.fullmatch(a)})


def epss_url(cves: list[str]) -> str:
    return f"{EPSS_API}?cve={','.join(urllib.parse.quote(c, safe='') for c in cves)}"


def fetch_epss(get, cves: list[str]):
    """Return {CVE: (epss, percentile, date)} and {CVE: failure reason}. Query 50 at a time and check each row"""
    got, err = {}, {}
    for i in range(0, len(cves), EPSS_BATCH):
        part = cves[i : i + EPSS_BATCH]
        try:
            d = get_json(get, epss_url(part))
            rows = d.get("data") if isinstance(d, dict) else None
            if not isinstance(rows, list):
                raise ValueError(R("epss_data"))
        except Exception as e:  # a network/response failure makes this batch's CVEs error and continues
            err.update({c: why(e) for c in part})
            continue
        for r in rows:
            c = r.get("cve") if isinstance(r, dict) else None
            if not isinstance(c, str) or c not in part or c in got:
                continue
            try:
                got[c] = (
                    unit(r.get("epss")),
                    unit(r.get("percentile")),
                    date_or_none(r.get("date")),
                )
                err.pop(c, None)
            except ValueError as e:
                err.setdefault(c, R("epss_row", e=e))
    return got, err


def fetch_kev(get, cache: str | None):
    """(src, {CVE: catalog row} or None). src is sources.kev. Saves the fetched content to cache"""
    src = {
        "url": KEV_URL,
        "catalog_version": None,
        "date_released": None,
        "sha256": None,
        "error": None,
    }
    try:
        raw = get(KEV_URL)
    except Exception as e:  # every network failure is recorded and processing continues
        src["error"] = why(e)
        return src, None
    src["sha256"] = hashlib.sha256(raw).hexdigest()
    tmp = None
    try:
        if cache is None:
            fd, tmp = tempfile.mkstemp(prefix="kev-", suffix=".json")
            os.close(fd)
            dest = tmp
        else:
            dest = cache
        with open(dest, "wb") as f:
            f.write(raw)
    except OSError as e:
        print(f"WARN: cannot save the KEV catalog ({e})", file=sys.stderr)
    finally:
        if tmp and os.path.exists(tmp):
            os.remove(tmp)
    try:
        d = json.loads(raw.decode("utf-8"))
        vs = d.get("vulnerabilities") if isinstance(d, dict) else None
        if not isinstance(vs, list):
            raise ValueError(R("kev_bad"))
    except (UnicodeDecodeError, ValueError) as e:
        src["error"] = (
            str(e) if str(e).startswith(INVALID_PREFIX) else R("bad_json", r=str(e)[:80])
        )
        return src, None
    src["catalog_version"] = str_or_none(d.get("catalogVersion"))
    src["date_released"] = str_or_none(d.get("dateReleased"))
    return src, {
        v["cveID"]: v
        for v in vs
        if isinstance(v, dict) and isinstance(v.get("cveID"), str)
    }


def advisory_url(vid: str) -> str:
    return (
        f"https://github.com/advisories/{vid}"
        if vid.startswith("GHSA-")
        else f"https://osv.dev/vulnerability/{vid}"
    )


def item(vid: str, cve: str, epss, epss_err, kev) -> dict:
    e = epss.get(cve)
    k = (None if kev is None else kev.get(cve)) or {}
    act = str_or_none(k.get("requiredAction"))
    return {
        "cve": cve,
        "epss": e[0] if e else None,
        "percentile": e[1] if e else None,
        "epss_date": e[2] if e else None,
        "epss_status": "ok" if e else ("error" if cve in epss_err else "not_found"),
        "epss_error": None if e else epss_err.get(cve),
        "kev": None if kev is None else cve in kev,
        "kev_date_added": date_or_none(k.get("dateAdded")),
        "kev_due_date": date_or_none(k.get("dueDate")),
        "kev_ransomware": str_or_none(k.get("knownRansomwareCampaignUse")),
        "kev_required_action": act[:ACTION_MAX] if act is not None else None,
        "urls": {
            "epss": epss_url([cve]),
            "kev": KEV_URL,
            "nvd": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "advisory": advisory_url(vid),
        },
    }


def build(
    ids: list[str],
    get,
    kev_cache: str | None = None,
    now: str | None = None,
    tls: Tls | None = None,
    max_ids: int = MAX_IDS,
) -> dict:
    """Build the output JSON (dict) from the (normalized) IDs. get(url)->bytes can be replaced (for the self-test).
    Only the first max_ids are processed; the excess is recorded in sources.id_limit (not put in entries)"""
    ids, excluded = ids[:max_ids], ids[max_ids:]
    entries = []
    for vid in ids:
        ent: dict[str, Any] = {
            "id": vid,
            "cves": [],
            "status": "ok",
            "error": None,
            "items": [],
        }
        if not ID_RE.fullmatch(vid):
            ent["status"], ent["error"] = "error", R("bad_id")
        elif CVE_RE.fullmatch(vid):
            ent["cves"] = [vid]
        else:
            try:
                ent["cves"] = osv_cves(get, vid)
            except Exception as e:  # a network/response failure makes that ID error and continues
                ent["status"], ent["error"] = "error", f"OSV: {why(e)}"
            if ent["status"] == "ok" and not ent["cves"]:
                ent["status"] = "no_cve"
        entries.append(ent)
    cves = list(dict.fromkeys(c for ent in entries for c in ent["cves"]))
    epss, epss_err = fetch_epss(get, cves) if cves else ({}, {})
    kev_src = {
        "url": KEV_URL,
        "catalog_version": None,
        "date_released": None,
        "sha256": None,
        "error": None,
    }
    kev = None
    if cves:
        kev_src, kev = fetch_kev(get, kev_cache)
    for ent in entries:
        ent["items"] = [item(ent["id"], c, epss, epss_err, kev) for c in ent["cves"]]
    dates = sorted({v[2] for v in epss.values() if v[2] is not None})
    return {
        "schema": 1,
        "retrieved_at": now
        or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {
            "epss": {
                "api": EPSS_API,
                "score_date": dates[-1] if dates else None,
                "attribution": EPSS_ATTR,
            },
            "kev": kev_src,
            "osv": {"api": OSV_API},
            "tls_ca": tls.cafile if tls else None,
            "id_limit": {
                "max_ids": max_ids,
                "excluded": len(excluded),
                "excluded_ids": excluded,
                "note": R("limit", n=len(excluded)) if excluded else None,
            },
        },
        "entries": entries,
    }


def validate(doc) -> list[str]:
    """Check the shape of the output JSON (list of problems; empty means OK)"""
    p = []
    opt_s = (str, type(None))

    def is_unit(v):
        return (
            isinstance(v, (int, float))
            and not isinstance(v, bool)
            and math.isfinite(v)
            and 0 <= v <= 1
        )

    def is_date(v):
        return v is None or (isinstance(v, str) and DATE_RE.fullmatch(v) is not None)

    if not isinstance(doc, dict) or doc.get("schema") != 1:
        return ["schema is not 1"]
    if not isinstance(doc.get("retrieved_at"), str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", doc["retrieved_at"], re.ASCII
    ):
        p.append("retrieved_at is not UTC ISO8601")

    def obj(
        v, name
    ):  # if not a dict, add a problem and return an empty dict (so later checks do not crash)
        if isinstance(v, dict):
            return v
        p.append(f"{name} is not a dict (or missing)")
        return {}

    s = obj(doc.get("sources"), "sources")
    ep = obj(s.get("epss"), "sources.epss")
    if (
        ep.get("attribution") != EPSS_ATTR
        or "api" not in ep
        or "score_date" not in ep
        or not is_date(ep["score_date"])
    ):
        p.append("sources.epss is invalid")
    k = obj(s.get("kev"), "sources.kev")
    for key in ("url", "catalog_version", "date_released", "sha256", "error"):
        if not isinstance(k.get(key, 0), opt_s):
            p.append(f"sources.kev.{key} is not a string/null (or missing)")
    if "api" not in obj(s.get("osv"), "sources.osv"):
        p.append("sources.osv.api is missing")
    if not isinstance(s.get("tls_ca", 0), opt_s):
        p.append("sources.tls_ca is not a string/null (or missing)")
    lim = s.get("id_limit")
    if (
        not isinstance(lim, dict)
        or not isinstance(lim.get("max_ids"), int)
        or not isinstance(lim.get("excluded_ids"), list)
        or lim.get("excluded") != len(lim["excluded_ids"])
        or not all(isinstance(x, str) for x in lim["excluded_ids"])
        or not isinstance(lim.get("note", 0), opt_s)
        or (lim["note"] is None) != (lim["excluded"] == 0)
    ):
        p.append("sources.id_limit is invalid (or missing)")
    ents = doc.get("entries")
    if not isinstance(ents, list):
        return p + ["entries is not an array"]
    for e in ents:
        if not isinstance(e, dict) or not isinstance(e.get("id"), str):
            p.append("entry has no id")
            continue
        n = e["id"]
        if e.get("status") not in ("ok", "no_cve", "error"):
            p.append(f"{n}: invalid status")
        if not isinstance(e.get("error"), opt_s) or (e.get("status") == "error") != (
            e.get("error") is not None
        ):
            p.append(f"{n}: error and status are inconsistent")
        if not isinstance(e.get("cves"), list) or not isinstance(e.get("items"), list):
            p.append(f"{n}: cves/items is not an array")
            continue
        if not all(isinstance(c, str) for c in e["cves"]):
            p.append(f"{n}: an element of cves is not a string")
        if [i.get("cve") for i in e["items"] if isinstance(i, dict)] != e["cves"]:
            p.append(f"{n}: items and cves do not match")
        for i in e["items"]:
            if not isinstance(i, dict):
                p.append(f"{n}: invalid item")
                continue
            st = i.get("epss_status")
            if st not in ("ok", "not_found", "error"):
                p.append(f"{n}: invalid epss_status")
            for key in (
                "cve",
                "epss_status",
                "epss",
                "percentile",
                "kev",
                "kev_date_added",
                "urls",
            ):
                if key not in i:
                    p.append(f"{n}: item has no {key}")
            for key in ("epss", "percentile"):
                v = i.get(key)
                if (st == "ok") != is_unit(v) or (v is not None and not is_unit(v)):
                    p.append(f"{n}: {key} is not a number in 0-1 / inconsistent with the status")
            if not isinstance(i.get("epss_error", 0), opt_s) or (st == "error") != (
                i.get("epss_error") is not None
            ):
                p.append(f"{n}: epss_error and epss_status are inconsistent")
            if not (i.get("kev") is None or isinstance(i.get("kev"), bool)):
                p.append(f"{n}: kev is not a boolean/null")
            for key in ("epss_date", "kev_date_added", "kev_due_date"):
                if not is_date(i.get(key)):
                    p.append(f"{n}: {key} is not YYYY-MM-DD/null")
            for key in ("kev_ransomware", "kev_required_action"):
                if not isinstance(i.get(key), opt_s):
                    p.append(f"{n}: {key} is not a string/null")
            u = i.get("urls")
            if not isinstance(u, dict) or not isinstance(i.get("cve"), str):
                p.append(f"{n}: urls is not a dict, or cve is not a string")
            elif not all(isinstance(x, str) for x in u.values()):
                p.append(f"{n}: a value in urls is not a string")
            elif any(
                not str(u.get(key, "")).startswith("https://")
                for key in ("epss", "kev", "nvd", "advisory")
            ):
                p.append(f"{n}: invalid urls")
    return p


def clean(s) -> str:
    """Remove control characters (Unicode category C) from strings shown in the summary"""
    return "".join(ch for ch in str(s) if unicodedata.category(ch)[0] != "C")


def summary(doc: dict, out: str, warns=()) -> str:
    lines = ["ID | CVE | EPSS(prob/percentile/date) | KEV(yes/no/not retrieved) | status"]
    for e in doc["entries"]:
        ep, kv, notes = [], [], []
        for i in e["items"]:
            if i["epss_status"] == "ok":
                ep.append(
                    f"{i['epss']:.5f}/{i['percentile']:.5f}/{i['epss_date'] or '-'}"
                )
            else:
                ep.append("not_found" if i["epss_status"] == "not_found" else "failed")
            kv.append("not retrieved" if i["kev"] is None else ("yes" if i["kev"] else "no"))
        errs = [i["epss_error"] for i in e["items"] if i["epss_error"]]
        if errs:
            notes.append(f"EPSS failed: {errs[0]}")
        if any(i["kev"] is None for i in e["items"]):
            notes.append("KEV not retrieved")
        st = e["status"] if e["status"] != "error" else f"error({e['error']})"
        st += f" ({'; '.join(notes)})" if notes else ""
        lines.append(
            " | ".join(
                [
                    e["id"],
                    ", ".join(e["cves"]) or "-",
                    ", ".join(ep) or "-",
                    ", ".join(kv) or "-",
                    st,
                ]
            )
        )
    if not doc["entries"]:
        lines.append("no IDs (nothing to look up in EPSS/KEV)")
    k = doc["sources"]["kev"]
    kev = k["catalog_version"] or (
        f"not retrieved ({k['error']})" if k["error"] else "not retrieved (no CVE)"
    )
    ca = doc["sources"]["tls_ca"] or "default"
    lim = doc["sources"]["id_limit"]
    if lim["excluded"]:
        head = ", ".join(lim["excluded_ids"][:5]) + (
            " etc." if lim["excluded"] > 5 else ""
        )
        lines.append(f"{lim['note']} (--max-ids {lim['max_ids']}; {head})")
    lines.append(
        f"retrieved_at: {doc['retrieved_at']} / KEV version: {kev} / CA bundle: {ca} / output: {out}"
    )
    lines += [f"WARN: output JSON check: {w}" for w in warns]
    return "\n".join(clean(x) for x in lines)


STATUS_TEXT = {  # status line words per report language (the part after "EPSS/KEV: " goes into the report)
    "ja": {
        "no_ids": "スキャン出力に脆弱性IDなし",
        "none": "未取得（理由: {why}）",
        "no_cve": "対象のCVEなし",
        "no_cve_n": "（CVEなしの勧告{n}件は対象外）",
        "partial": "一部未取得（理由: {why}）",
        "ok": "取得済み（CVE {c}件、KEV掲載 {k}件）",
        "ca": "CA証明書",
    },
    "en": {
        "no_ids": "no vulnerability IDs in the scan output",
        "none": "not retrieved (reason: {why})",
        "no_cve": "no applicable CVEs",
        "no_cve_n": " (advisories without a CVE, out of scope: {n})",
        "partial": "partly not retrieved (reason: {why})",
        "ok": "retrieved ({c} CVE(s), KEV-listed {k})",
        "ca": "CA certificate",
    },
}


def status_line(doc: dict, lang: str = "ja") -> str:
    """The --status-line line (for run_sca_scan.sh). The part after "EPSS/KEV: " is report text in lang
    (STATUS_TEXT): retrieved / partly not retrieved / not retrieved (nothing obtained) / no applicable CVEs /
    no vulnerability IDs in the scan output. The reason is the first failure (exclusion by the ID limit comes
    last); if any certificate verification failed, it is "CA certificate" (ja 「CA証明書」)"""
    t = STATUS_TEXT[lang]
    items = [i for e in doc["entries"] for i in e["items"]]
    errs = [e["error"] for e in doc["entries"] if e["status"] == "error"]
    errs += [f"EPSS: {i['epss_error']}" for i in items if i["epss_error"]]
    if doc["sources"]["kev"]["error"]:
        errs.append(f"KEV: {doc['sources']['kev']['error']}")
    if doc["sources"]["id_limit"]["note"]:
        errs.append(doc["sources"]["id_limit"]["note"])
    why_ = (
        t["ca"]
        if any(m in x for x in errs for m in CERT_MARK)
        else (errs[0][:120] if errs else "")
    )
    if not doc["entries"]:
        return "EPSS/KEV: " + t["no_ids"]
    if not items:
        if errs:
            return clean("EPSS/KEV: " + t["none"].format(why=why_))
        n = sum(e["status"] == "no_cve" for e in doc["entries"])
        return "EPSS/KEV: " + t["no_cve"] + (t["no_cve_n"].format(n=n) if n else "")
    if errs:
        got = any(i["epss_status"] != "error" or i["kev"] is not None for i in items)
        return clean("EPSS/KEV: " + t["partial" if got else "none"].format(why=why_))
    cves = {i["cve"] for i in items}
    kev = {i["cve"] for i in items if i["kev"]}
    return "EPSS/KEV: " + t["ok"].format(c=len(cves), k=len(kev))


# --check-report: check the report (the section 8 and section 5 notation of assets/templates/ja/report_template_appendix.md and _details.md
# and their en counterparts) against the JSON. RL holds the labels and cell values of each report
# language (en strings as in scripts/report_i18n.py); the module constants below are the ja ones
# Only linear regular expressions are used; splitting on labels uses str.find (no slowdown on long input)
ROUND_PLACES = 3  # rounding tolerance: half a unit of the last digit written; values written coarser than the 3rd decimal place (0, 0.03 etc.) get half a unit of the 3rd place (0.0005)
STATUS_HEAD = "**EPSS・KEV（悪用状況）**:"
ROW_LABEL = "悪用状況（EPSS/KEV）"
DASHES = ("―", "—", "–", "-")
NUM_RE = re.compile(
    r"\d+(?:\.\d+)?(?:[eE]-\d{1,3})?", re.ASCII
)  # also accepts copies of JSON values (9e-05 etc.)
URL_RE = re.compile(r"https://[^\s()<>\[\]|]+")
DATE_LABELS = ("取得日時:", "、KEVカタログ版:", "、EPSSの基準日:")
ROW5_LABELS = ("対象:", "。最大EPSS", "、KEV掲載")
VARIANT_HINT = "; also check notation variants (full-width colon / half-width parentheses)"
RL = {
    "ja": {
        "status_head": STATUS_HEAD,
        "row_label": ROW_LABEL,
        "date_labels": DATE_LABELS,
        "date_re": r"取得日時\s*[:：]",
        "row5_labels": ROW5_LABELS,
        "row5_form": "対象: …。最大EPSS …、KEV掲載 …。詳細は8節",
        "date_form": "取得日時: …、KEVカタログ版: …、EPSSの基準日: …。",
        "adv_head": "勧告ID",
        "open": "（", "open0": "（", "close": "）", "stop": "。",
        "reason_open": "（理由:",
        "ungot": "未取得", "ungot_form": "未取得（理由）", "none": "なし", "none_form": "なし／未取得（理由）",
        "na": "該当なし",
        "kev_yes": "掲載（{d}登録）", "kev_nodate": "掲載（登録日不明）", "kev_no": "非掲載",
        "kev_words": ("掲載", "非掲載"),
        "no_cve": "CVEなし（対象外）", "unknown": "不明", "dash": "―",
        "cve_forms": "CVE, CVEなし（対象外）, 不明（理由）",
        "nums": r"最大EPSS\s*\d|KEV掲載\s*\d",
        "count_sep": "件",
        "max_epss": "最大EPSS", "kev_listed": "KEV掲載", "percentile": "パーセンタイル",
        "retrieved": "取得日時", "kev_version": "KEVカタログ版", "score_date": "EPSSの基準日",
        "urls": "根拠URL", "row_word": "悪用状況", "target": "対象",
        "kinds_whole": ("取得済み", "対象のCVEなし"), "kinds_reason": ("一部未取得", "未取得"),
        "no_json_ok": ("スキャン出力に脆弱性IDなし", "対象のCVEなし"),
    },
    "en": {
        "status_head": "**EPSS and KEV (exploitation status)**:",
        "row_label": "Exploitation status (EPSS/KEV)",
        "date_labels": ("Retrieved at:", ", KEV catalog version:", ", EPSS score date:"),
        "date_re": r"Retrieved at\s*:",
        "row5_labels": ("Advisories:", ". Max EPSS", ", KEV-listed"),
        "row5_form": "Advisories: …. Max EPSS …, KEV-listed …. Details in section 8",
        "date_form": "Retrieved at: …, KEV catalog version: …, EPSS score date: ….",
        "adv_head": "Advisory ID",
        "open": " (", "open0": "(", "close": ")", "stop": ".",
        "reason_open": " (reason:",
        "ungot": "not retrieved", "ungot_form": "not retrieved (reason)", "none": "none",
        "none_form": "none/not retrieved (reason)",
        "na": "not found",
        "kev_yes": "listed (added {d})", "kev_nodate": "listed (date added unknown)", "kev_no": "not listed",
        "kev_words": ("listed", "not listed"),
        "no_cve": "No CVE (out of scope)", "unknown": "unknown", "dash": "—",
        "cve_forms": "CVE, No CVE (out of scope), unknown (reason)",
        "nums": r"Max EPSS\s*\d|KEV-listed\s*\d",
        "count_sep": None,
        "max_epss": "Max EPSS", "kev_listed": "KEV-listed", "percentile": "Percentile",
        "retrieved": "Retrieved at", "kev_version": "KEV catalog version", "score_date": "EPSS score date",
        "urls": "Evidence URLs", "row_word": "Exploitation status", "target": "Advisories",
        "kinds_whole": ("retrieved", "no applicable CVEs"), "kinds_reason": ("partly not retrieved", "not retrieved"),
        "no_json_ok": ("no vulnerability IDs in the scan output", "no applicable CVEs"),
    },
}
JA = RL["ja"]


def detect_report_lang(text: str) -> str:
    """en when the report uses the English EPSS/KEV labels (status line, section 5 row or table head), else ja"""
    en = RL["en"]
    for line in text.splitlines():
        s = line.strip()
        if s.startswith(en["status_head"]) or s.startswith("| " + en["row_label"] + " |") or s.startswith(
            "| " + en["adv_head"] + " |"
        ):
            return "en"
    return "ja"


def paren(cell: str, head: str, L: dict = JA) -> bool:
    """cell has the form 「head（reason）」 (en: "head (reason)", or "(reason)" for an empty head) with a non-empty
    reason"""
    op = (L["open"] if head else L["open0"])
    return (
        cell.startswith(head + op)
        and cell.endswith(L["close"])
        and cell[len(head) + len(op) : -len(L["close"])].strip() != ""
    )


def ungot(cell: str, L: dict = JA) -> bool:
    return paren(cell, L["ungot"], L)


def reason_ok(got: str, kind: str, L: dict = JA) -> bool:
    """The status line has the form 「kind（理由: …）」 (en: "kind (reason: …)") with a non-empty reason"""
    head = kind + L["reason_open"]
    return (
        got.startswith(head)
        and got.endswith(L["close"])
        and got[len(head) : -len(L["close"])].strip() != ""
    )


def cut_outside(s: str, stop: str = "。") -> int:
    """Position of the first stop outside parentheses (（） and ()), or -1. So that a 「。」 inside a reason does not split"""
    depth = 0
    for k, ch in enumerate(s):
        if ch in "（(":
            depth += 1
        elif ch in "）)":
            depth = max(depth - 1, 0)
        elif ch == stop and depth == 0:
            return k
    return -1


def split_labels(s: str, labels):
    """Split s on the labels (which appear in order) and return the value after each. None if s does not start with labels[0] or a label is missing"""
    if not s.startswith(labels[0]):
        return None
    out, pos = [], len(labels[0])
    for lab in labels[1:]:
        i = s.find(lab, pos)
        if i < 0:
            return None
        out.append(s[pos:i].strip())
        pos = i + len(lab)
    out.append(s[pos:].strip())
    return out


def strip_comments(text: str) -> str:
    """Remove HTML comments (<!-- -->), keeping the line count; unclosed ones are left"""
    out, pos = [], 0
    while True:
        i = text.find("<!--", pos)
        j = text.find("-->", i + 4) if i >= 0 else -1
        if j < 0:
            out.append(text[pos:])
            return "".join(out)
        out += [text[pos:i], "\n" * text.count("\n", i, j + 3)]
        pos = j + 3


def report_sections(text: str) -> dict:
    """{"5": [(line number, line)], "8": [...], ...}. Lines inside HTML comments and code fences (``` closed by ```,
    ~~~ by ~~~) are excluded (not counted as headings, tables, status lines or exploit-status rows)"""
    out: dict[str, list[tuple[int, str]]] = {}
    cur, fence = None, None
    for n, line in enumerate(strip_comments(text).splitlines(), 1):
        s = line.lstrip()
        if fence:
            if (
                not line.startswith(("    ", "\t"))
                and s.startswith(fence)
                and s.rstrip() == fence[0] * len(s.rstrip())
            ):
                fence = None
            continue
        m = None if line.startswith(("    ", "\t")) else re.match(r"`{3,}|~{3,}", s)
        if m and not (
            m.group(0)[0] == "`" and "`" in s[m.end() :]
        ):  # skip inline code (```x```)
            fence = m.group(0)
            continue
        m = re.match(r"##\s+(\d+)\.", line)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
        elif cur is not None:
            out[cur].append((n, line))
    return out


def md_cells(line: str) -> list[str]:
    """Split one Markdown table row into cells (`\\|` is a | inside a cell)"""
    s = line.strip()
    s = s.removeprefix("|")
    s = s[:-1] if s.endswith("|") and not s.endswith("\\|") else s
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", s)]


def epss_table(lines, L: dict = JA):
    """Rows of the section 8 EPSS/KEV table [(line number, cells)]. None if there is no table"""
    for k, (_, line) in enumerate(lines):
        c = md_cells(line) if line.lstrip().startswith("|") else []
        if (
            len(c) >= 3
            and c[0] == L["adv_head"]
            and c[1] == "CVE"
            and c[2].startswith("EPSS")
        ):
            rows = []
            for n, l2 in lines[k + 1 :]:
                if not l2.lstrip().startswith("|"):
                    break
                c2 = md_cells(l2)
                if not all(re.fullmatch(r":?-+:?", x) for x in c2):
                    rows.append((n, c2))
            return rows
    return None


def exploit_rows(lines, L: dict = JA):
    """Section 5 「悪用状況（EPSS/KEV）」 rows [(finding number, line number, content, text of the other lines of the same finding)]"""
    found = [("section 5", [])]
    for n, line in lines:
        m = re.match(r"###\s+(5\.\d+)", line)
        if m:
            found.append((m.group(1), []))
        else:
            c = md_cells(line) if line.lstrip().startswith("|") else []
            found[-1][1].append(
                (n, line, c[1] if len(c) >= 2 and c[0] == L["row_label"] else None)
            )
    out = []
    for f, ls in found:
        other = "\n".join(line for _, line, r in ls if r is None)
        out += [(f, n, r, other) for n, _, r in ls if r is not None]
    return out


def num_near(cell: str, v) -> bool:
    """Whether cell is v rounded to the digits written (tolerance: half a unit of the last digit written; if coarser than decimal place ROUND_PLACES, half a unit of that place)"""
    if NUM_RE.fullmatch(cell) is None:
        return False
    d = decimal.Decimal(cell)
    exponent = d.as_tuple().exponent
    if not isinstance(exponent, int):  # NaN, infinity (cannot happen because of NUM_RE)
        return False
    places = max(-exponent, ROUND_PLACES)
    return abs(d - decimal.Decimal(repr(float(v)))) <= decimal.Decimal(5).scaleb(
        -places - 1
    )


def value_cell(cell: str, st: str, v, L: dict = JA):
    """Problem with an EPSS or percentile cell (None if none)"""
    if st == "ok":
        if num_near(cell, v):
            return None
        return (
            f"the JSON has a value ({v}) but the cell is 「{cell}」"
            if cell.startswith(L["ungot"])
            else f"「{cell}」 does not match the JSON value {v}"
        )
    if st == "not_found":
        return (
            None
            if cell == L["na"]
            else f"「{cell}」 must be 「{L['na']}」 (not_found)"
        )
    return (
        None
        if ungot(cell, L)
        else f"「{cell}」 must be 「{L['ungot_form']}」 (epss_status=error)"
    )


def kev_cell(cell: str, i: dict, L: dict = JA):
    k = i["kev"]
    if k is None:
        return (
            None
            if ungot(cell, L)
            else f"「{cell}」 must be 「{L['ungot_form']}」 (KEV not retrieved)"
        )
    want = (
        (L["kev_yes"].format(d=i["kev_date_added"]) if i["kev_date_added"] else L["kev_nodate"])
        if k
        else L["kev_no"]
    )
    return None if cell == want else f"「{cell}」 does not match the JSON ({want})"


def null_value(cell: str, failed: bool, L: dict = JA):
    """A retrieval-date item that is null in the JSON (「なし（理由）」 or 「未取得（理由）」; only 「未取得」 if failed;
    en: "none (reason)" / "not retrieved (reason)")"""
    if ungot(cell, L) or (not failed and paren(cell, L["none"], L)):
        return None
    return f"「{cell}」 must be 「{L['ungot_form'] if failed else L['none_form']}」 (null in the JSON)"


def check_report_text(text: str, doc, lang: str | None = None) -> tuple[list[str], list[str]]:
    """Check sections 8 and 5 of the report against doc (None when there is no JSON). (NG list, WARN list).
    lang: the report language (ja/en); None detects it from the labels (detect_report_lang)"""
    lang = lang or detect_report_lang(text)
    L = RL[lang]
    STATUS_HEAD, VH = L["status_head"], VARIANT_HINT if lang == "ja" else ""
    sec = report_sections(text)
    ng: list[str] = []
    warn: list[str] = []
    if "8" not in sec:
        return ["no section 8 (SCA) heading 「## 8.」"], []
    s8 = sec["8"]
    status = [
        (n, line[len(STATUS_HEAD) :].strip())
        for n, line in s8
        if line.startswith(STATUS_HEAD)
    ]
    table = epss_table(s8, L)
    dates = [(n, line) for n, line in s8 if re.match(L["date_re"], line)]
    rows5 = exploit_rows(sec.get("5", []), L)
    if len(status) != 1:
        ng.append(
            f"section 8 has {len(status)} 「{STATUS_HEAD}」 line(s) (must be exactly 1{VH})"
        )
    if doc is None:  # no JSON: only the status line, no numbers
        got = status[0][1] if status else ""
        if status and not (
            reason_ok(got, L["kinds_reason"][1], L)
            or got in L["no_json_ok"]
            or paren(got, L["no_json_ok"][1], L)
        ):
            ng.append(
                f"L{status[0][0]}: there is no JSON but the status is 「{got}」 "
                f"(must be {L['kinds_reason'][1]}{L['reason_open']} …{L['close']} or similar)"
            )
        if table is not None:
            ng.append("there is no JSON but section 8 has an EPSS/KEV table")
        ng += [f"L{n}: there is no JSON but there is a {L['retrieved']} line" for n, _ in dates]
        ng += [
            f"L{n} ({f}): there is no JSON but the {L['row_word']} row has numbers"
            for f, n, c, _ in rows5
            if re.search(L["nums"], c)
        ]
        return ng, warn
    ents = doc["entries"]
    by_id = {e["id"]: e for e in ents}
    items = [i for e in ents for i in e["items"]]
    excluded = set(doc["sources"]["id_limit"]["excluded_ids"])
    osv_fail = not items and any(e["status"] == "error" for e in ents)
    # Status line: the kind (before the first 「（」) equals --status-line; for 取得済み and 対象のCVEなし the whole line.
    # 一部未取得 and 未取得 need a non-empty reason
    want = status_line(doc, lang)[len("EPSS/KEV: ") :]
    if len(status) == 1:
        got = status[0][1]
        kind = want.split(L["open"])[0]
        if got.split(L["open"])[0] != kind or (
            kind in L["kinds_whole"] and got != want
        ):
            ng.append(f"L{status[0][0]}: status 「{got}」 does not match the JSON ({want})")
        elif kind in L["kinds_reason"] and not reason_ok(got, kind, L):
            ng.append(
                f"L{status[0][0]}: status 「{got}」 has no reason (must be {kind}{L['reason_open']} …{L['close']})"
            )
    # 取得日時, KEVカタログ版, EPSSの基準日 (one line; if several, check them all) and the attribution
    if not dates:
        ng.append(
            f"section 8 has no {L['retrieved']} line ({L['date_form']})"
        )
    elif len(dates) > 1:
        ng.append(
            f"section 8 has {len(dates)} {L['retrieved']} lines (must be exactly 1; L{', L'.join(str(n) for n, _ in dates)})"
        )
    kev_src, score = doc["sources"]["kev"], doc["sources"]["epss"]["score_date"]
    for n, line in dates:
        parts = split_labels(line, L["date_labels"])
        end = cut_outside(parts[2], L["stop"]) if parts else -1
        if end < 0:
            ng.append(
                f"L{n}: wrong form of the {L['retrieved']} line ({L['date_form']}){VH}"
            )
            continue
        if doc["retrieved_at"] not in parts[0]:
            ng.append(
                f"L{n}: {L['retrieved']} 「{parts[0]}」 does not match the JSON ({doc['retrieved_at']})"
            )
        for name, cell, v, failed in (
            (
                L["kev_version"],
                parts[1],
                kev_src["catalog_version"],
                bool(kev_src["error"]) or osv_fail,
            ),
            (
                L["score_date"],
                parts[2][:end].strip(),
                score,
                any(i["epss_status"] == "error" for i in items) or osv_fail,
            ),
        ):
            p = (
                (None if cell == v else f"「{cell}」 does not match the JSON ({v})")
                if v
                else null_value(cell, failed, L)
            )
            if p:
                ng.append(f"L{n}: {name}: {p}")
    if "EPSS data from FIRST" not in "\n".join(line for _, line in s8):
        ng.append("section 8 has no attribution 「EPSS data from FIRST」")
    # Section 8 table: one row per advisory ID x CVE (no_cve and error: one row per advisory)
    exp = {}
    for e in ents:
        if e["status"] == "ok":
            exp.update({(e["id"], i["cve"]): (e, i) for i in e["items"]})
        else:
            exp[(e["id"], "no_cve" if e["status"] == "no_cve" else "unknown")] = (e, None)
    seen = set()
    for n, c in table or []:
        if len(c) != 6:
            ng.append(f"L{n}: the section 8 table has {len(c)} columns (must be 6)")
            continue
        vids, cv = extract_ids(c[0]), c[1]
        cves = [x for x in extract_ids(cv) if CVE_RE.fullmatch(x)]
        if not vids:
            ng.append(f"L{n}: no ID in the {L['adv_head']} column 「{c[0]}」")
            continue
        vid = vids[0]
        if cv == L["no_cve"]:
            key = "no_cve"
        elif paren(cv, L["unknown"], L):
            key = "unknown"
        elif len(cves) == 1:
            key = cves[0]
        else:
            ng.append(
                f"L{n}: cannot read the CVE column 「{cv}」 of {vid} ({L['cve_forms']}){VH}"
            )
            continue
        if (vid, key) in seen:
            ng.append(f"L{n}: duplicate row {vid} / {cv}")
            continue
        seen.add((vid, key))
        if (vid, key) not in exp:
            if vid in excluded:  # ID excluded by the ID limit: no values are written
                if any(NUM_RE.fullmatch(x) for x in c[2:4]) or c[4].startswith(
                    L["kev_words"]
                ):
                    ng.append(f"L{n}: {vid} was excluded by the ID limit (no values) but has values")
                continue
            e = by_id.get(vid)
            j = (
                "ID not in the JSON"
                if e is None
                else f"JSON: status={e['status']}, CVE={','.join(e['cves']) or 'none'}"
            )
            ng.append(f"L{n}: row {vid} / {cv} does not match the JSON ({j})")
            continue
        e, i = exp[(vid, key)]
        if i is None:  # no_cve: 「―」; error: 「未取得（理由）」
            nocve = e["status"] == "no_cve"
            for col, name in ((2, "EPSS"), (3, L["percentile"]), (4, "KEV")):
                if not (c[col] in DASHES if nocve else ungot(c[col], L)):
                    want_c = L["dash"] if nocve else L["ungot_form"]
                    ng.append(
                        f"L{n}: {name} 「{c[col]}」 of {vid} must be 「{want_c}」"
                        f" (status={e['status']})"
                    )
            want_urls = {advisory_url(vid)}
        else:
            for col, name, key2 in (
                (2, "EPSS", "epss"),
                (3, L["percentile"], "percentile"),
            ):
                p = value_cell(c[col], i["epss_status"], i[key2], L)
                if p:
                    ng.append(f"L{n}: {vid} / {key} {name}: {p}")
            p = kev_cell(c[4], i, L)
            if p:
                ng.append(f"L{n}: {vid} / {key} KEV: {p}")
            want_urls = set(i["urls"].values())
        got_urls = set(URL_RE.findall(c[5]))
        if got_urls != want_urls:
            miss = sorted(want_urls - got_urls, key=str)
            extra = sorted(got_urls - want_urls, key=str)
            ng.append(
                f"L{n}: the {L['urls']} of {vid} / {cv} do not match the JSON (missing: {miss or 'none'}, extra: "
                f"{extra or 'none'})"
            )
    missing = [k for k in exp if k not in seen]
    if missing and table is None:
        ng.append(f"section 8 has no EPSS/KEV table ({len(missing)} row(s) in the JSON)")
    else:
        ng += [f"{v} ({ {'no_cve': L['no_cve'], 'unknown': L['unknown']}.get(k, k)}) from the JSON is not in the section 8 table"
               for v, k in missing]
    # Section 5 悪用状況 rows: compute the maximum EPSS and the KEV-listed count from the JSON of the target advisories and compare
    json_ids = set(by_id) | {i["cve"] for i in items}
    for f, n, c, other in rows5:
        where = f"L{n} ({f})"
        parts = split_labels(c, L["row5_labels"])
        if not parts:
            ng.append(
                f"{where}: wrong form of the {L['row_word']} row ({L['row5_form']}){VH}"
            )
            continue
        tg, es, unknown = extract_ids(parts[0]), [], False
        for t in tg:  # an advisory ID (entries[].id in the JSON) or a CVE of one of the advisories
            hit = [by_id[t]] if t in by_id else [e for e in ents if t in e["cves"]]
            if hit:
                es += [e for e in hit if e not in es]
            elif t in excluded:
                unknown = True
            else:
                ng.append(f"{where}: target {t} is not in the JSON")
        if not tg:
            ng.append(f"{where}: no target advisory ID")
            continue
        covered = set(tg) | {e["id"] for e in es} | {x for e in es for x in e["cves"]}
        lack = [x for x in extract_ids(other) if x in json_ids and x not in covered]
        if lack:
            warn.append(
                f"{where}: JSON IDs appearing in the same finding ({', '.join(lack)}) are not in {L['target']} (advisory IDs left out)"
            )
        its = [i for e in es for i in e["items"]]
        unknown = unknown or any(e["status"] == "error" for e in es)
        if es and not its and not unknown:
            ng.append(f"{where}: a finding without CVE ({', '.join(tg)}) has a {L['row_word']} row")
            continue
        ep, kv = parts[1], parts[2]
        if (
            cut_outside(kv, L["stop"]) >= 0
        ):  # KEV: only the 「KEV掲載 N件（…）」 part (up to the first 「。」/"." outside parentheses)
            kv = kv[: cut_outside(kv, L["stop"])].strip()
        ok = [i for i in its if i["epss_status"] == "ok"]
        if ok:
            mx = max(i["epss"] for i in ok)
            tops = {i["cve"] for i in ok if i["epss"] == mx}
            num = ep.split(L["open0"])[0].strip()
            listed = {x for x in extract_ids(ep[len(num) :]) if CVE_RE.fullmatch(x)}
            if not num_near(num, mx):
                ng.append(
                    f"{where}: {L['max_epss']} 「{ep}」 does not match the value computed from the JSON {mx} ({','.join(sorted(tops))})"
                )
            elif (
                not paren(ep[len(num) :].strip(), "", L)
                or not listed
                or not listed <= tops
            ):
                ng.append(
                    f"{where}: the CVE of {L['max_epss']} 「{ep[len(num) :].strip()}」"
                    f" is not the CVE with the maximum ({','.join(sorted(tops))})"
                )
        elif its and not unknown and all(i["epss_status"] == "not_found" for i in its):
            if ep != L["na"]:
                ng.append(
                    f"{where}: {L['max_epss']} 「{ep}」 must be 「{L['na']}」 (all CVEs are not_found)"
                )
        elif not ungot(ep, L):
            ng.append(
                f"{where}: {L['max_epss']} 「{ep}」 must be 「{L['ungot_form']}」 (no value)"
            )
        known = [i for i in its if i["kev"] is not None]
        if known:
            kset = {i["cve"] for i in known if i["kev"]}
            if L["count_sep"]:
                cnt = kv.split("件")[0] if "件" in kv else None
                rest = kv[len(cnt) + 1 :].strip() if cnt is not None else None
            else:  # en: "KEV-listed N (CVE-…)" (no counter word)
                cnt = kv.split(" ")[0] if kv else None
                rest = kv[len(cnt) :].strip() if cnt is not None else None
            listed = {x for x in extract_ids(rest or "") if CVE_RE.fullmatch(x)}
            if (
                cnt is not None
                and cnt != cnt.strip()
                and cnt.strip().isascii()
                and cnt.strip().isdigit()
            ):
                ng.append(
                    f"{where}: wrong form of KEV掲載 「{kv}」 (write 「{cnt.strip()}件」 with no space between the number and 「件」)"
                )
            elif cnt is None or not (cnt.isascii() and cnt.isdigit()):
                ng.append(
                    f"{where}: wrong form of {L['kev_listed']} 「{kv}」 (computed from the JSON: "
                    f"「{len(kset)}{L['count_sep'] or ''}」){VH}"
                )
            elif int(cnt) != len(kset):
                ng.append(
                    f"{where}: {L['kev_listed']} 「{kv}」 does not match the count computed from the JSON, "
                    f"{len(kset)}{L['count_sep'] or ''}"
                )
            elif (
                (rest and not paren(rest, "", L)) or listed != kset or (not kset and rest)
            ):
                ng.append(
                    f"{where}: the text in parentheses of {L['kev_listed']} 「{rest}」"
                    f" does not match the listed CVEs ({','.join(sorted(kset)) or 'none'}; list all of them, omit the parentheses for 0)"
                )
        elif not ungot(kv, L):
            ng.append(
                f"{where}: {L['kev_listed']} 「{kv}」 must be 「{L['ungot_form']}」 (no KEV value)"
            )
    # IDs appearing in section 8 (including other places) and in 悪用状況 rows that are not in the JSON
    known_ids = json_ids | excluded
    text8 = (
        "\n".join(line for _, line in s8) + "\n" + "\n".join(c for _, _, c, _ in rows5)
    )
    extra = [x for x in extract_ids(text8) if x not in known_ids]
    if extra:
        warn.append(
            f"SCA IDs in the report are not in the JSON ({len(extra)}: "
            f"{', '.join(extra[:10])}{' etc.' if len(extra) > 10 else ''})"
        )
    return ng, warn


def check_report(report: str, json_path: str | None, lang: str | None = None) -> int:
    """Body of --check-report. Exit codes 0=OK (including WARN only) 1=NG 2=input error.
    lang: --lang (the report language); None detects it from the report's labels"""
    try:
        with open(report, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as e:
        print(f"cannot read the report: {e}", file=sys.stderr)
        return 2
    doc = None
    if (
        json_path is not None
    ):  # wraps only loading and the shape check (unexpected exceptions in the check itself are not hidden)
        try:
            with open(json_path, encoding="utf-8") as f:
                doc = json.load(f)
            bad = validate(doc)
        except (OSError, ValueError) as e:
            print(f"cannot read the JSON: {e}", file=sys.stderr)
            return 2
        except (RecursionError, AttributeError, KeyError, TypeError) as e:
            print(f"invalid JSON shape ({type(e).__name__})", file=sys.stderr)
            return 2
        if bad:
            print(f"invalid JSON shape (validate): {'; '.join(bad[:5])}", file=sys.stderr)
            return 2
    ng, warn = check_report_text(text, doc, lang)
    for x in ng:
        print("NG:", clean(x))
    for x in warn:
        print("WARN:", clean(x))
    print(
        f"RESULT: {f'NG ({len(ng)})' if ng else 'OK'}"
        f"{'' if doc is not None else ' (checked as no JSON)'}"
    )
    return 1 if ng else 0


def writable(path: str) -> bool:
    if os.path.isdir(path):
        return False
    if os.path.exists(path):
        return os.access(path, os.W_OK)
    d = os.path.dirname(os.path.abspath(path))
    return os.path.isdir(d) and os.access(d, os.W_OK)


def main(a, get=None) -> int:
    """Passing get replaces network access (for the self-test). The report language (--lang, else report_lang in
    run-config.json next to --out, else en) decides the failure reasons in the JSON and the status line"""
    global REASON_LANG
    try:
        lang = resolve_lang(os.path.dirname(os.path.abspath(a.out)) if a.out else None, getattr(a, "lang", None))
    except (OSError, ValueError) as e:
        print(f"cannot decide the report language: {e}", file=sys.stderr)
        return 2
    saved, REASON_LANG = REASON_LANG, lang
    try:
        return _main(a, get, lang)
    finally:
        REASON_LANG = saved


def _main(a, get, lang: str) -> int:
    text = ""
    if a.from_text:
        try:
            with open(a.from_text, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            print(f"cannot read the input file: {e}", file=sys.stderr)
            return 2
    ids, bad = collect_ids(text, a.id)
    if bad:
        print(f"malformed ID: {clean(', '.join(bad))}", file=sys.stderr)
        return 2
    for path, name in ((a.out, "--out"), (a.kev_cache, "--kev-cache")):
        if path and not writable(path):
            print(f"cannot write to the {name} destination: {path}", file=sys.stderr)
            return 2
    tls = Tls()
    if get is None:
        mx = getattr(a, "max_seconds", MAX_SECONDS)
        get = with_retry(Guard(lambda u, t: http_get(u, t, tls), a.timeout, mx))
    doc = build(ids, get, a.kev_cache, tls=tls, max_ids=getattr(a, "max_ids", MAX_IDS))
    warns = validate(doc)
    try:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write("\n")
    except (OSError, ValueError) as e:
        print(f"cannot write the output file: {e}", file=sys.stderr)
        return 2
    print(summary(doc, a.out, warns))
    if getattr(a, "status_line", False):
        print(status_line(doc, lang))
    return 0


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--from-text", metavar="FILE", help="raw SCA output text (IDs are extracted from it)"
    )
    ap.add_argument(
        "--id", action="append", default=[], metavar="ID", help="vulnerability ID (repeatable)"
    )
    ap.add_argument("--out", metavar="FILE", help="output JSON")
    ap.add_argument(
        "--kev-cache",
        metavar="PATH",
        help="where to save the KEV catalog (default: a temporary file)",
    )
    ap.add_argument(
        "--timeout", type=float, help="timeout per request in seconds (default 20)"
    )
    ap.add_argument("--max-seconds", type=float, help="time limit for all network access in seconds (default 120)")
    ap.add_argument("--max-ids", type=int, help="maximum number of IDs processed (default 200)")
    ap.add_argument(
        "--status-line",
        action="store_true",
        help="print one retrieval-status line after the summary (for run_sca_scan.sh)",
    )
    ap.add_argument(
        "--check-report",
        metavar="REPORT",
        help="check EPSS/KEV in sections 8 and 5 of the report (Markdown) against the JSON",
    )
    ap.add_argument(
        "--json",
        metavar="FILE",
        help="output JSON to check against with --check-report (omit to check the no-JSON case)",
    )
    ap.add_argument(
        "--lang",
        choices=("ja", "en"),
        help="report language of the status line, the failure reasons in the JSON and --check-report "
        "(default: report_lang in run-config.json next to --out, else en; --check-report detects it from the report)",
    )
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if not a.self_test and (a.check_report is not None or a.json is not None):
        if a.check_report is None:
            ap.error("--json is used with --check-report")
        fetch_opts = (
            a.out,
            a.from_text,
            a.id or None,
            a.kev_cache,
            a.timeout,
            a.max_seconds,
            a.max_ids,
        )
        if a.status_line or any(x is not None for x in fetch_opts):
            ap.error(
                "--check-report is not used with the fetch arguments (--out, --from-text, --id, --kev-cache, "
                "--timeout, --max-seconds, --max-ids, --status-line)"
            )
        return a
    # Defaults are set here (argparse defaults are None so that combining --check-report with fetch arguments can be detected)
    a.timeout = 20.0 if a.timeout is None else a.timeout
    a.max_seconds = MAX_SECONDS if a.max_seconds is None else a.max_seconds
    a.max_ids = MAX_IDS if a.max_ids is None else a.max_ids
    if a.self_test:
        return a
    if not a.out or (a.from_text is None and not a.id):
        ap.error("--out and either --from-text or --id are required")
    if not (math.isfinite(a.timeout) and a.timeout > 0):
        ap.error("--timeout must be a positive finite number")
    if not (math.isfinite(a.max_seconds) and a.max_seconds > 0):
        ap.error("--max-seconds must be a positive finite number")
    if a.max_ids < 1:
        ap.error("--max-ids must be 1 or more")
    if a.kev_cache == "":
        ap.error("--kev-cache is empty")
    return a


def self_test() -> int:
    """The self-test body is scripts/selftests/st_fetch_epss_kev.py (split out to reduce reading of this file)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "selftests"))
    import st_fetch_epss_kev

    return st_fetch_epss_kev._st_entry(globals())


if __name__ == "__main__":
    a = parse_args()
    if a.self_test:
        sys.exit(self_test())
    sys.exit(
        check_report(a.check_report, a.json, a.lang) if a.check_report is not None else main(a)
    )
