#!/usr/bin/env python3
"""Mechanical completeness check of cvss-decisions.jsonl (standard library only; no cvss dependency).
Exit code 0=OK / 1=NG (including internal errors and invalid input; a RESULT line is always printed).
Checks: number of effective rows = number of adopted findings / presence of working-memo rows (st:memo) /
tmp format (temporary IDs joined with +) and agreement with the mapping table (--mapping) / required keys, types, enums /
consistency of rule tags, borderline, dev and alt / alt vector = main vector with exactly one metric changed /
cross-check of alt, band and score / v3.1 and v4.0 = raw output = report section 6 /
duplicate ids and v3.1/v4.0 band mismatch (v4diff required). --fill-ids back-fills id and raw.
Unused flag (unused/unused_why) and ordering (within the same band, unused findings go last).
Monotonic seq/ts (sequence number, time) and the time order memo row -> raw -> final row (the old format without seq/ts is NG only with --strict).
rechk (re-check record) for findings whose values were overwritten.
With --report: whether the scores, severities and metric values in sections 5 and 6 match the record,
whether the class in parentheses in the score cells matches the calculated class (0.0 stays None; reading it as Low applies only to headings and the severity column of section 4),
whether section 1 contains "CVSS v3.1のスコアが0.0（None）のn件はLowに数えている" when any finding scores 0.0,
NG/WARN when the section-6 rationales are reused boilerplate (duplicates within one finding, reuse across findings),
WARN when the same sentence appears in 3 or more findings (per sentence). WARN when v4diff.why is identical to that of a finding with a different vector.
NG when a section-6 rationale relies on non-reproduction and section 7 does not mention it; WARN when sections 7 and 12
disagree about the positive control, when "未検証" is missing from section 12, or when a non-reproduction self-declared as not meeting the conditions is used to lower a value (A-5).
WARN (style) when more than half of a finding's sentences in the four 5d fields and the attack-scenario heading of section 5 are in です・ます style.
The same criterion applies to the S1-3 new blocks "元の処理の意図と、修正による挙動の変化" and "設計方針に従えない場合の代替案",
and to the new block right after the fix explanation, "修正後に残るリスクと別経路".
For rows with the preconditions check prem (optional; six items a-f, each [value yes|no|unk|na, evidence, explanation]; (e)(f) are never na):
the format (NG), and values that may contradict a yes precondition ((a) AV:N and AC:L [v4: AV:N and AT:N], (c) C:H / VC:H, (d) AC:L / AT:N,
(e) AV:N; v3.1 and v4.0 are checked separately): with --report, WARN when the rationale of the matching section-6 metric lacks "前提(x)"
(without --report, WARN on the values alone). Also WARN when a yes/unk "前提(x)" appears nowhere in 6.N, or when prem exists on only
some findings.
--require-prem reports NG for effective rows without prem (for new runs; old records without prem are treated as before).
--append / --append-raw append to the record with seq and ts (--append skips CVSS-JUDGE reasons rows;
reasons rows in the record are also ignored by the checks). --self-test runs the self-test.
--append refuses a final row whose rev is <= the maximum rev of the working-memo rows of the same tmp, and a working-memo row whose
rev is <= the maximum rev of the existing rows of the same tmp (with --final such history rows are WARN).
Runs on Python 3.9+ (`--final`, `--append` and `--fill-ids` confirmed on 3.9).
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import datetime
import difflib
import io
import itertools
import json
import os
import re
import sys
import tempfile
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enums import RULE_TAG_PREFIXES, canon, canon_prefix  # noqa: E402

try:
    import fcntl
except ImportError:  # no locking on Windows etc. (do not call in parallel)
    fcntl = None  # type: ignore[assignment]

V3 = {
    "AV": "NALP",
    "AC": "LH",
    "PR": "NLH",
    "UI": "NR",
    "S": "UC",
    "C": "NLH",
    "I": "NLH",
    "A": "NLH",
}
BASE_K = "tmp cat cwe type v3 v4 m3 v4map dev borderline by rev st".split()
FINAL_K = "id grp band sbs attn calc raw".split()
# rule-tag prefixes of m3 (canonical; the legacy 表: 原則: 迷: 例外: 逸脱: are canonicalized on read, enums.py)
TAGS = ("default",) + RULE_TAG_PREFIXES
# Hints for NG messages (pitfalls hit in real runs; docs/HISTORY.md section 43)
TMP_HINT = "tmp is the 5b temporary IDs (column 1 of the mapping TSV) joined with + in ascending order, not the group's working ID (F12 etc.)"
TAG_HINT = (
    "allowed prefixes: start with one of default / table:<row name> / principle:<name> / unsure: / exception: / deviation:"
    " (or the legacy 表: / 原則: / 迷: / 例外: / 逸脱:)"
    ' ("例:" is not allowed; PR exceptions and AC/AT rules use "exception:" / "例外:")'
)
HYPHEN_HINT = (
    "write a temporary ID that contains hyphens without the hyphens (same as make_idmap.py --strip-hyphen;"
    " in the pair table, the group table and tmp alike)"
)
BORDER_HINT = (
    'borderline is an array of metric-name strings (e.g. ["I"]; the form [["I",{...}]] is not allowed). '
    "Write the alternative as a dict {alt,score,why} in the 5th element of m3.<metric>"
)
EVID = re.compile(
    r"^(grep:.+|\S+:\d+(-\d+)?(,\d+(-\d+)?)*)$"
)  # file:line / a.js:9,10 / C:\\x\\a.js:9
UNCALC = "not-computed"  # value of v3/v4 when the score could not be calculated (legacy 未算出 is canonicalized on read)
V4M = re.compile(
    r"(?<![A-Za-z])(AV|AC|AT|PR|UI|VC|VI|VA|SC|SI|SA)(?![A-Za-z])"
)  # v4 metric names required in v4diff.why


def band_of(sev):
    return (
        "Low" if sev == "None" else sev
    )  # v3.1 class None (0.0) maps to band Low by rule (cvss-checks.md)


def canon_row(o):
    """Canonical record values (enums.py): type (表外), v3/v4 (未算出) and the m3 rule-tag prefixes. Mutates and returns o"""
    if not isinstance(o, dict):
        return o
    for k in ("type", "v3", "v4"):
        if isinstance(o.get(k), str):
            o[k] = canon(o[k])
    m3 = o.get("m3")
    if isinstance(m3, dict):
        for e in m3.values():
            if isinstance(e, list) and len(e) >= 4 and isinstance(e[3], str):
                e[3] = canon_prefix(e[3], RULE_TAG_PREFIXES)
    return o


def load(p):
    try:
        lines = open(p, encoding="utf-8-sig").read().split("\n")
    except UnicodeDecodeError:
        return None, [f"{p}: cannot be read as UTF-8"]
    except OSError as e:
        return None, [f"{p}: cannot be read ({e})"]
    out, ng = [], []
    for n, l in enumerate(lines, 1):
        if l.strip():
            try:
                o = json.loads(l)
                if isinstance(o, dict):
                    out.append((n, canon_row(o)))
                else:
                    ng.append(f"{p} L{n}: not a JSON object")
            except ValueError as e:
                ng.append(f"{p} L{n}: invalid JSON ({e})")
    return out, ng


def vec(s):
    return dict(x.split(":", 1) for x in s.split("/")[1:])


def sc(v, k):  # adopted score and band (the environmental ones when present)
    if not isinstance(v, dict) or "vector" not in v or "error" in v:
        return None  # a calculation-error output has both vector and error
    if "environmental_score" in v:
        return v["environmental_score"], v.get("environmental_severity")
    return v.get(k), v.get("base_severity")


BASEK = ("CVSS",) + tuple(V3)


def basepart(s):  # the vector without environmental metrics (CR/IR/AR/MAV etc.)
    return [x for x in str(s).split("/") if x.split(":", 1)[0] in BASEK]


BANDS = ("Critical", "High", "Medium", "Low")
REVST = {"final": "final-row rev <= memo-row rev", "memo": "working-memo-row rev <= preceding-row rev"}
RECHK = ("reason", "body", "sections", "rank", "flags")
# Preconditions check (cvss-checks.md, preconditions check). yes = a precondition that constrains the assessment exists
PREM = {
    "a": "dev dependency / build time only",
    "b": "existing mechanism that acts as a defense",
    "c": "value already public",
    "d": "condition the attacker cannot cause",
    "e": "requires host/local intrusion",
    "f": "assumes a future omission",
}
PREM_VALS = ("yes", "no", "unk", "na")
PREM_HINT = (
    'prem has the form {"a":["yes","package.json:41","devDependencies only"],…,"f":[…]}'
    " (six items a-f; value yes|no|unk|na; the evidence for yes/no is file:line or grep:<expr>;"
    " write an explanation for yes/unk)"
)
UNUSED_MSG = "現状は未使用のため実質問題なし"  # report text under "実害の有無" (ja report)
# the en report: references/cvss/cvss-scoring.md, assets/templates/en/report_template.md and report_i18n.py
# (asm.unused_item): heading "Actual impact (unused defect)" and the phrase below
UNUSED_MSGS = (UNUSED_MSG, "unused at present, therefore of no practical impact")
HARM_HEADS = ("実害の有無", "Actual impact")
# English form of "参照0件" accepted in unused_why
ZERO_HITS = re.compile(r"(?<![\d.])0 (?:hits?|matches|references?|refs?|uses?)\b", re.I)
ROW = r"^\| ([A-Z]{1,2})(?:（| \()[^|]*\| [A-Z] \| ([^|]+) \|$"  # metric row of section 6 (ja "AV（…）" / en "AV (…)")
DUP_NG_LEN, DUP_WARN_LEN, DUP_SIM = 40, 20, 0.9  # thresholds of the duplicate-rationale check


def parse_ts(s):
    if not isinstance(s, str):
        return None
    if not re.search(r"\d:\d\d", s):  # a date alone is not allowed (time required)
        return None
    try:
        d = datetime.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def stamps(name, rows, strict, ng, warn):
    """seq (increasing integer) and ts (ISO 8601, non-decreasing in append order) of all rows. Returns {line number: time}"""
    out = {}
    if not any("seq" in r or "ts" in r for _, r in rows):
        if rows:
            (ng if strict else warn).append(
                f"{name}: no seq/ts (old format; cannot verify by time that rows were appended right after each decision)"
            )
        return out
    ls = lt = None
    for n, r in rows:
        s, t = r.get("seq"), parse_ts(r.get("ts"))
        if not isinstance(s, int) or isinstance(s, bool) or t is None:
            ng.append(f"{name} L{n}: every row needs seq (integer) and ts (ISO 8601)")
            continue
        if s != (ls or 0) + 1:
            ng.append(
                f"{name} L{n}: seq {s} is not {(ls or 0) + 1} (consecutive numbers starting at 1, no gaps)"
            )
        if lt is not None and t < lt:
            ng.append(f"{name} L{n}: ts is earlier than the previous row (time must advance in append order)")
        ls, lt, out[n] = s, t, t
    return out


def timing(dec, raw, eff, rawline, strict, ng, warn):
    """Time order memo row -> raw -> final row, and whether all rows are concentrated in a short time (the latter is WARN only)"""
    dts = stamps("decisions", dec, strict, ng, warn)
    rts = stamps("raw", raw, strict, ng, warn)
    if not dts:
        return
    fm = {}
    for n, r in dec:
        if r.get("st") == "memo" and n in dts:
            fm.setdefault(r.get("tmp"), dts[n])
    gaps = []
    for t, (n, r) in sorted(eff.items()):
        if r.get("st") != "final" or n not in dts or t not in fm:
            continue
        if dts[n] < fm[t]:
            ng.append(f"{t}: ts of the final row is earlier than the first working-memo row")
        rt = rts.get(rawline.get(t))
        if rt is not None and not fm[t] <= rt <= dts[n]:
            ng.append(f"{t}: not in the time order memo row -> raw output -> final row")
        gaps.append((dts[n] - fm[t]).total_seconds())
    if len(dts) >= 10:
        span = (max(dts.values()) - min(dts.values())).total_seconds()
        if span < 3 * len(dts):
            warn.append(
                f"decisions: {len(dts)} rows concentrated within {span:.0f}s (suspected bulk generation afterwards instead of appending right after each decision)"
            )
    if len(gaps) >= 10 and sum(g < 5 for g in gaps) >= 0.8 * len(gaps):
        warn.append(
            "80% or more of the findings have the working-memo row and the final row at almost the same time (suspected generation afterwards instead of appending right after the decision)"
        )


def rechk_check(dec, eff, final, strict, ng, warn):
    """A finding whose values (v3/v4 vectors) the Arbiter overwrote needs the re-check record rechk"""
    hist = {}
    for _, r in dec:
        if is_reasons(r):
            continue
        t, rv = r.get("tmp"), r.get("rev", 1)
        if isinstance(t, str) and isinstance(rv, int) and not isinstance(rv, bool):
            hist.setdefault(t, {})[rv] = r
    vals = lambda x: (x.get("v3"), x.get("v4"))
    for t, revs in sorted(hist.items()):
        if not final or t not in eff:
            continue
        ks = sorted(revs)
        changed = any(
            revs[b].get("by") == "arbiter" and vals(revs[a]) != vals(revs[b])
            for a, b in zip(ks, ks[1:])
        )
        rc = eff[t][1].get("rechk")
        if changed and rc is None:
            (ng if strict else warn).append(
                f"{t}: the Arbiter overwrote values but there is no rechk (re-check record)"
            )
        elif changed and (not isinstance(rc, list) or set(RECHK) - set(rc)):
            ng.append(f"{t}: rechk must be an array containing all of {'/'.join(RECHK)}")


def dup_pairs(rows):
    """Pairs among [(metric, sentence without whitespace)] that match exactly or have similarity >= DUP_SIM, with the shorter length"""
    out = []
    for (a, x), (b, y) in itertools.combinations(rows, 2):
        m = min(len(x), len(y))
        if m < DUP_WARN_LEN:
            continue
        sm = difflib.SequenceMatcher(None, x, y, autojunk=False)
        if x == y or (
            sm.real_quick_ratio() >= DUP_SIM
            and sm.quick_ratio() >= DUP_SIM
            and sm.ratio() >= DUP_SIM
        ):
            out.append((a, b, m))
    return out


def facts_check(eff, warn):
    """Reuse of the m3 "fact the line shows" (short text). WARN only"""
    tot, dist = 0, set()
    for t, (n, r) in sorted(eff.items()):
        m3 = r.get("m3")
        if not isinstance(m3, dict):
            continue
        rows = [
            (m, re.sub(r"\s+", "", str(e[2])))
            for m, e in m3.items()
            if isinstance(e, list) and len(e) >= 3
        ]
        tot += len(rows)
        dist |= {x for _, x in rows}
        dp = dup_pairs(rows)
        if dp:
            warn.append(
                f"{t}: m3 fact duplicated across metrics ({dp[0][0]} and {dp[0][1]}; {len(dp)} pair(s) in total)"
            )
    if tot >= 40 and len(dist) / tot < 0.5:
        warn.append(f"m3 facts reused ({len(dist)} distinct out of {tot})")


def order_check(eff, ng, warn):
    """Order of 5.N: severity bands descending (WARN); within a band, unused findings go last (NG)"""
    order, seen_u = [], set()
    for t, (n, r) in eff.items():
        m = re.fullmatch(r"5\.(\d+)", str(r.get("id", "")))
        if m and r.get("band") in BANDS:
            order.append((int(m.group(1)), t, r))
    order.sort(key=lambda x: x[0])
    for (_, _, a), (_, t, b) in zip(order, order[1:]):
        if BANDS.index(b["band"]) < BANDS.index(a["band"]):
            warn.append(f"{t}: not in severity order ({b['band']} after {a['band']})")
    for _, t, r in order:
        if r.get("unused"):
            seen_u.add(r["band"])
        elif r["band"] in seen_u:
            ng.append(
                f"{t}: a finding in use comes after an unused finding in the same band {r['band']}"
            )


def sect(txt, num):
    """{N: (heading line, body)} for each `### {num}.N ` heading. The body runs to the next heading (# to ###)"""
    out, nxt = {}, re.compile(r"^#{1,3} ", re.M)
    for m in re.finditer(rf"^### {num}\.(\d+) .*$", txt, re.M):
        e = nxt.search(txt, m.end())
        out[m.group(1)] = (m.group(0), txt[m.end() : e.start() if e else len(txt)])
    return out


GROUPS = ({"C", "I", "A"}, {"VC", "VI", "VA"}, {"SC", "SI", "SA"})  # paired impact cells
TAG = re.compile(
    r"^(基準からの逸脱|迷|例外|逸脱|Deviation from baseline|unsure|exception|deviation)[:：]|（根拠[:：][^）]*）"
)


def reasons_check(s6, ng, warn):
    """Duplicate section-6 rationales: other metrics within one finding, reuse across findings, overall diversity.
    Rule-tag prefixes and "（根拠: …）" are removed before comparing. Pairs such as C/I/A are not NG"""
    tot, use, short = 0, {}, []
    for k, (_, body) in sorted(s6.items(), key=lambda x: int(x[0])):
        for ver, part in zip(
            ("v3.1", "v4.0"), re.split(r"^\*\*CVSS v4\.0\*\*", body, flags=re.M)
        ):
            rows = [(m, re.sub(r"\s+", "", x)) for m, x in re.findall(ROW, part, re.M)]
            tot += len(rows)
            for _, x in rows:
                use.setdefault(x, set()).add(k)
            for a, b, ln in dup_pairs([(m, TAG.sub("", x)) for m, x in rows]):
                pair = any({a, b} <= g for g in GROUPS)
                if ln >= DUP_NG_LEN and not pair:
                    ng.append(
                        f"6.{k} ({ver}): rationales of {a} and {b} are identical/nearly identical ({ln}+ chars). "
                        "Write the consequence specific to that metric (what happens / does not happen)"
                    )
                elif k not in short:
                    short.append(k)
    if short:
        warn.append(
            f"findings with similar rationales across metrics: {len(short)} (6.{short[0]} etc.)"
        )
    rep = sorted(
        ((len(v), x) for x, v in use.items() if len(v) >= 4 and len(x) >= 15),
        reverse=True,
    )
    if rep:
        warn.append(
            "same rationale reused in 4+ findings: "
            + ", ".join(f'"{x[:16]}…" in {c} findings' for c, x in rep[:3])
        )
    if tot >= 40:
        if len(use) / tot < 0.6:
            ng.append(
                f"rationales are boilerplate ({len(use)} distinct out of {tot} rows; rewrite them for each finding)"
            )
        elif len(use) / tot < 0.85:
            warn.append(f"many reused rationales ({len(use)} distinct out of {tot} rows)")


SENT_LEN, SENT_FIND = 20, 3  # sentence-level reuse (WARN): minimum normalized sentence length and number of findings
OPEN_BR, CLOSE_BR = "（「『【［(", "）」』】］)"
ALNUM = re.compile(r"[0-9A-Za-z０-９Ａ-Ｚａ-ｚ]")


JA = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")  # Japanese text (kana/kanji)


def sentences(cell):
    """Split a rationale cell into sentences: at "。" and at "．！？" not followed by an alphanumeric.
    A cell without Japanese (en report) is also split at ".!?" followed by whitespace or the end.
    Does not split inside brackets or `code`"""
    out, st, depth, code = [], 0, 0, False
    en = not JA.search(cell)
    for i, ch in enumerate(cell):
        if ch == "`":
            code = not code
        elif code:
            continue
        elif ch in OPEN_BR:
            depth += 1
        elif ch in CLOSE_BR:
            depth = max(depth - 1, 0)
        elif depth == 0 and (
            ch == "。"
            or (ch in "．！？" and not ALNUM.match(cell, i + 1))
            or (en and ch in ".!?" and (i + 1 == len(cell) or cell[i + 1].isspace()))
        ):
            out.append(cell[st : i + 1])
            st = i + 1
    return out + [cell[st:]]


def sent_key(s):  # for comparison: normalize full/half width (NFKC), whitespace and trailing periods
    s = re.sub(r"\s+", "", unicodedata.normalize("NFKC", s))
    return re.sub(r"[。.]+$", "", s)


def cut(s, n):
    return s[:n] + ("…" if len(s) > n else "")


def sentence_reuse(s6, warn):
    """WARN when the same section-6 rationale sentence (SENT_LEN+ chars) appears in SENT_FIND+ findings.
    Duplicates within one finding (corresponding v3.1 and v4.0 metrics etc.) count as one finding"""
    use = {}  # normalized sentence -> (first original sentence, {finding: ["version metric"]})
    for k, (_, body) in sorted(s6.items(), key=lambda x: int(x[0])):
        for ver, part in zip(
            ("v3.1", "v4.0"), re.split(r"^\*\*CVSS v4\.0\*\*", body, flags=re.M)
        ):
            for m, x in re.findall(ROW, part, re.M):
                for s in sentences(TAG.sub("", x.strip())):
                    key = sent_key(s)
                    if len(key) >= SENT_LEN:
                        e = use.setdefault(key, (s.strip(), {}))[1].setdefault(k, [])
                        e += [] if f"{ver} {m}" in e else [f"{ver} {m}"]
    rep = [x for x in use.values() if len(x[1]) >= SENT_FIND]
    rep.sort(key=lambda x: -len(x[1]))  # stable sort: ties keep the order of appearance in section 6
    if not rep:
        return

    def show(s, v):  # up to 40 chars per sentence, 4 findings and 2 cells per finding (keeps the line short)
        at = [
            f"6.{k}({'/'.join(ms[:2])}{' etc.' if len(ms) > 2 else ''})"
            for k, ms in v.items()
        ]
        more = f" and {len(at) - 4} more finding(s)" if len(at) > 4 else ""
        return f'"{cut(s.rstrip("。．"), 40)}" {", ".join(at[:4])}{more}'

    more = f" / and {len(rep) - 3} more sentence(s)" if len(rep) > 3 else ""
    warn.append(
        f"sentence-level reuse of rationales (same sentence in {SENT_FIND}+ findings; {len(rep)} sentence(s)): "
        + " / ".join(show(s, v) for s, v in rep[:3])
        + f"{more}. Rewrite them with the facts of each finding"
    )


BASE4 = BASEK + ("AT", "VC", "VI", "VA", "SC", "SI", "SA")  # base metrics of v3.1 and v4.0


def why_reuse(eff, warn):
    """WARN when v4diff.why of a final row is the same string as that of a finding with a different base vector
    (environmental metrics etc. excluded). Identical text among findings with the same vector is not counted (the facts are the same too)"""
    use = {}  # why -> {(base parts of v3, v4): [id]}
    for t, (_, r) in sorted(eff.items()):
        vd = r.get("v4diff")
        w = vd.get("why") if isinstance(vd, dict) else None
        if r.get("st") == "final" and isinstance(w, str) and w.strip():
            vs = tuple(
                tuple(x for x in str(r.get(k)).split("/") if x.split(":")[0] in BASE4)
                for k in ("v3", "v4")
            )
            use.setdefault(w, {}).setdefault(vs, []).append(str(r.get("id") or t))
    rep = [(w, [i for xs in g.values() for i in xs]) for w, g in use.items()]
    rep = [x for x in rep if len(use[x[0]]) >= 2]
    rep.sort(key=lambda x: -len(x[1]))
    if not rep:
        return

    def show(w, xs):
        xs = sorted(xs, key=lambda s: (len(s), s))  # 5.9 before 5.10
        more = f" and {len(xs) - 4} more" if len(xs) > 4 else ""
        return f'{", ".join(xs[:4])}{more} "{cut(w, 30)}"'

    more = f" / and {len(rep) - 3} more group(s)" if len(rep) > 3 else ""
    warn.append(
        "v4diff.why reused (same text in findings with different vectors): "
        + " / ".join(show(w, xs) for w, xs in rep[:3])
        + f"{more}. Rewrite it with the facts (scores, metrics) of each finding"
    )


NONREPRO = re.compile(
    r"再現せず|再現できな|再現しなかった|起きなかった|成立しなかった|発動しなかった"
    r"|停止しなかった|プロセスは生存|実機.{0,10}(?:確認|試験).{0,20}(?:なかった|せず)"
    r"|汚染(?:し|され)なかった|書き換え(?:なかった|られなかった)"
)  # words that rely on non-reproduction (A-5; ja report text)
NONREPRO_P = re.compile(r"再現しない")  # only when in the same cell as a hands-on/PoC/Arbiter word
POC_CTX = re.compile(r"実機|PoC|Arbiter")
NONREPRO_W = re.compile(
    r"影響は観測|観測されなかった"
)  # weak words; only together with hands-on words etc.
REPRO_CTX = re.compile(r"実機|Arbiter|再現|記録#?\d|original-app-reproduction")
# en report: the same word groups in English (case-insensitive)
NONREPRO_EN = re.compile(
    r"\b(?:could not (?:be )?reproduced?|(?:did|does) not reproduce|(?:was|were) not reproduced|failed to reproduce"
    r"|did not (?:occur|happen|succeed|trigger|fire|stop|crash|take effect)|(?:stayed|remained) (?:alive|up|running)"
    r"|(?:was|were) not (?:polluted|overwritten|tampered with|modified))\b",
    re.I,
)
NONREPRO_P_EN = re.compile(r"\bdoes not reproduce\b", re.I)
POC_CTX_EN = re.compile(r"running system|hands-on|PoC|Arbiter", re.I)
NONREPRO_W_EN = re.compile(r"\bno (?:impact|effect) (?:was |is )?observed|\bnot observed\b", re.I)
REPRO_CTX_EN = re.compile(r"running system|hands-on|Arbiter|reproduc|record #?\d|original-app-reproduction", re.I)
ROWV = r"^\| ([A-Z]{1,2})(?:（| \()[^|]*\| ([A-Z]) \| ([^|]+) \|$"  # ROW plus the value
IMPACT = {"C", "I", "A", "VC", "VI", "VA", "SC", "SI", "SA"}
PC_NEG = "無い 無く 無し 無か ない なく なし なか 取れていな 取っていな 取れず 取らず"
PC_NEG += " 実行していな 実施していな 行っていな 未実施 未取得"
PC_POS = "取って 取った 取り 取れた 取得し 用意し ある あり 確認済 実施し 実行し"
PC_NOT = re.compile(r"み?(?:ていな|ておらず|おらず|いな|ず|ません|ではな|でな|ない)")
REF = re.compile(r"(?<![\d.])[56]\.(\d+)(?!\d|\.\d)")  # 5.N/6.N (excluding version numbers such as 6.5.1)
NOTREF = re.compile(
    r"(?:Critical|High|Medium|Low|スコア|[Ss]core|CVSS|(?<![A-Za-z])[vV])[\s:：（(]{0,2}$"
)
WORD = re.compile(  # lowercase English words (package names etc.); excludes file names (a.js) and the a.b form
    r"(?<![A-Za-z0-9_./-])[a-z][a-z0-9_-]*[a-z0-9](?![A-Za-z0-9_/-]|\.[A-Za-z])"
)
STOPW = set(  # common words not counted when comparing topics
    "multipart http https npm node grep json true false null name body id express"
    " query params req res app user users admin login api url path file error err"
    " status get post".split()
)
SELFNG = re.compile(  # "条件N / N条件 / 3つの条件 ... not met" (negative forms only)
    r"(?:条件[1-3１-３]|[1-3１-３]つ?の?条件)[^。]{0,20}?"
    r"(?:満たしていな|満たさ|満たせ(?:ず|な))"
)
SELFNG_EN = re.compile(  # "condition N / the three conditions ... not met" (negative forms only)
    r"(?:conditions? [1-3]|(?:all )?(?:three|3) conditions)[^.]{0,30}?"
    r"(?:(?:is|are) not (?:met|satisfied)|unmet|(?:does|do) not (?:meet|satisfy|hold))"
    r"|(?:does|do) not (?:meet|satisfy) (?:condition [1-3]|the (?:three )?conditions)",
    re.I,
)
# words of the section-7 item heading (ja; en "Claims that could not be reproduced on a running system", report_i18n.py asm.unrepro_h)
NRKEY = re.compile(r"再現できなかった|再現しなかった|非再現|could not be reproduced|not reproduced|non-reproduc", re.I)
END7 = re.compile(  # known section-7 headings (end of the item); en: report_i18n.py asm.unused_h
    r"^(?:#{2,3} |\*\*(?:Blue Team|参照0件|判定に迷い|7\.\d|Findings scored on code or settings with zero references))",
    re.MULTILINE,
)
UNVERIFIED = re.compile(r"未検証|not verified|unverified", re.I)  # section 12 (en: assets/templates/en/report_template_appendix.md)
PC_RE = re.compile(r"陽性対照|positive control", re.I)


def chap(txt, num):
    """Body of the chapter `## {num}. ` (up to the next `## `). Empty if absent"""
    m = re.search(rf"^## {num}\. .*$", txt, re.MULTILINE)
    if not m:
        return ""
    e = re.compile(r"^## ", re.MULTILINE).search(txt, m.end())
    return txt[m.end() : e.start() if e else len(txt)]


def blocks(text):
    """Split into paragraphs, list items and lines starting with bold (continuation lines are joined)"""
    out = []
    for ln in text.split("\n"):
        if not ln.strip() or re.match(r"\s*(?:[-*+] |\d+\. |\*\*)", ln) or not out:
            out.append("")
        out[-1] += ln.strip()
    return [b for b in out if b]


def refs(s):
    """Set of finding numbers (5.N/6.N, normalized to "5.N"). Excludes numbers after a severity, スコア, CVSS or v,
    and "5.3/Medium" (both of "5.16/5.25" count)"""
    return {
        "5." + m.group(1)
        for m in REF.finditer(s)
        if not re.match(r"/[A-Za-z]", s[m.end() : m.end() + 2])
        and not NOTREF.search(s[max(m.start() - 12, 0) : m.start()])
    }


def topics(s):
    s = re.sub(r"\]\(#[^)]*\)", "]", s)  # anchors of table-of-contents links are not counted as words
    if not JA.search(s):  # en: ordinary words are English too, so only numbers and `code` (package names etc.)
        return refs(s) | {w.lower() for c in re.findall(r"`([^`\n]+)`", s) for w in WORD.findall(c.lower())} - STOPW
    return refs(s) | {w for w in WORD.findall(s) if w not in STOPW}


def pc_polarity_en(s, i, j):
    """en: s[i:j] is "positive control". True if present, False if absent, None if unreadable"""
    before, after = s[max(i - 30, 0) : i].lower(), re.sub(r"^\s*\([^)]{0,60}\)", "", s[j : j + 80].lower())
    if re.search(r"\b(?:no|without|lacks?|lacking|missing)(?: an?| any| the)?\s*$", before) or re.match(
        r"\s*(?:was|is|were|has|had|have)?\s*(?:not|never|been not)\b|\s*(?:is |was )?(?:missing|absent|unavailable)\b", after
    ):
        return False
    if re.search(r"\bwith(?: an?| the)?\s*$", before) or re.match(
        r"\s*(?:was|is|were|has been|had been)\s+(?:run|taken|obtained|prepared|available|present|done|performed|"
        r"confirmed|used|executed)\b|\s*(?:exists|is available|is present)\b",
        after,
    ):
        return True
    return None


def pc_polarity(s, i):
    """s[i:] follows "陽性対照" (positive control). True if present, False if absent, None if unreadable.
    Skips a parenthetical note and decides by the first word within 14 chars after the particle (the longer word at the same position)"""
    w = re.sub(r"^（[^）]{0,60}）", "", s[i : i + 90])
    if w[:1] not in ("は", "が", "を", "に", "も"):
        return None
    wl = w.split("。")[0]
    w = wl[:14]
    hit = [
        (w.find(t), -len(t), p, t)
        for p, ts in ((False, PC_NEG), (True, PC_POS))
        for t in ts.split()
        if t in w
    ]
    if not hit:
        return None
    j, _n, p, t = min(hit)
    return p and not PC_NOT.match(
        wl, j + len(t)
    )  # a negation right after a positive word (取っておらず etc.)


def pc_claims(text, lead=True):
    """Statements on whether a positive control exists: [(present, topics (numbers and words of the sentence; with lead, also those of the item's first sentence),
    sentence, item)]"""
    out = []
    for b in blocks(text):
        ss = sentences(b)
        for s in ss:
            for m in PC_RE.finditer(s):
                p = pc_polarity(s, m.end()) if m.group(0) == "陽性対照" else pc_polarity_en(s, m.start(), m.end())
                if p is not None:
                    tp = topics(s) | (topics(ss[0]) if lead else set())
                    out.append((p, tp, s.strip(), b))
    return out


def nr_scope(t7):
    """The section-7 item "実機で再現できなかった主張" (from a bold-only heading line to the next known section-7 heading
    or ##/###). The whole of section 7 if absent. Works line by line (linear even with unclosed bold lines)"""
    pos = 0
    for ln in t7.split("\n"):
        x = ln.rstrip()
        if x.startswith("**") and x.endswith("**") and len(x) > 4 and NRKEY.search(x):
            e = END7.search(t7, pos + len(ln))
            return t7[pos : e.start() if e else len(t7)]
        pos += len(ln) + 1
    return t7


def nonrepro_cells(s6):
    """Section-6 rationale cells with words relying on non-reproduction: [(N, "v3.1 AC", lowering side)].
    Limited to cells with a lowering value (AC:H, AT:P, impact L/N) or with hands-on/reproduction words.
    Weak words such as "影響は観測されていない" need hands-on/reproduction words in the cell, "再現しない" needs hands-on/PoC/
    Arbiter words. Limitation: the "〜にならなかった" type (エラーにならなかった etc.) is not detected"""
    out = []
    for k, (_, body) in sorted(s6.items(), key=lambda x: int(x[0])):
        for ver, part in zip(
            ("v3.1", "v4.0"), re.split(r"^\*\*CVSS v4\.0\*\*", body, flags=re.MULTILINE)
        ):
            for m, v, x in re.findall(ROWV, part, re.MULTILINE):
                down = (m, v) in (("AC", "H"), ("AT", "P")) or (
                    m in IMPACT and v in ("L", "N")
                )
                ctx = REPRO_CTX.search(x) or REPRO_CTX_EN.search(x)
                if (
                    ((NONREPRO.search(x) or NONREPRO_EN.search(x)) and (down or ctx))
                    or ((NONREPRO_W.search(x) or NONREPRO_W_EN.search(x)) and ctx)
                    or (NONREPRO_P.search(x) and POC_CTX.search(x))
                    or (NONREPRO_P_EN.search(x) and POC_CTX_EN.search(x))
                ):
                    out.append((k, f"{ver} {m}", down))
    return out


def repro_check(txt, ng, warn):
    """Consistency of sections 6, 7 and 12 for A-5. NG when a section-6 rationale relying on non-reproduction is not mentioned in section 7.
    WARN for disagreement between sections 7 and 12 about the positive control, a missing "未検証" in section 12, and use of a
    non-reproduction self-declared as not meeting the conditions to lower a value. Returns the matching cells for display"""
    hits = nonrepro_cells(sect(txt, 6))
    t7, t12 = chap(txt, 7), chap(txt, 12)
    seen = refs(nr_scope(t7))
    by = {}
    for k, cell, _ in hits:
        by.setdefault(k, []).append(cell)
    if by and not re.search(r"^## 7\. ", txt, re.MULTILINE):
        ng.append(
            f"section-7 heading (`## 7. `) not found; cannot verify that section 7 mentions 6.{next(iter(by))} etc., which rely on"
            " non-reproduction (A-5)"
        )
        by = {}
    for k, cells in by.items():
        if "5." + k not in seen:
            ng.append(
                f"6.{k}: the rationale ({', '.join(cells)}) relies on non-reproduction but section 7 does not mention it"
                f' (A-5; in the section-7 item "実機で再現できなかった主張", write 5.{k}, the input sent and whether a positive control exists)'
            )
    c7, c12 = pc_claims(t7), pc_claims(t12, lead=False)
    bad = [
        (sorted(a[1] & b[1]), a[2], b[2])
        for a in c7
        for b in c12
        if a[0] != b[0] and a[1] & b[1]
    ]
    if bad:
        w, s7, s12 = bad[0]
        warn.append(
            f"sections 7 and 12 disagree on whether a positive control exists (A-5; {len(bad)} pair(s); "
            f'{", ".join(w[:3])}: section 7 "{cut(s7, 40)}" / section 12 "{cut(s12, 40)}"). '
            "Check whether condition 2 is met and make both sections agree"
        )
    if not UNVERIFIED.search(t12) and any(not c[0] for c in c7):
        warn.append(
            'section 7 has a non-reproduction stated without a positive control, but section 12 does not mention "未検証"/"not verified" (A-5)'
        )
    own = set()  # finding numbers of section-7 items self-declared as not meeting the conditions
    for b in blocks(t7):
        if SELFNG.search(b) or SELFNG_EN.search(b) or any(not c[0] for c in pc_claims(b)):
            own |= refs(b)
    used = [f"6.{k}({cell})" for k, cell, down in hits if down and "5." + k in own]
    if used:
        warn.append(
            "a non-reproduction that section 7 says lacks a positive control / does not meet the conditions is"
            " used in section 6 as grounds for lowering (A-5; human check): "
            + ", ".join(used[:4])
            + (f" and {len(used) - 4} more cell(s)" if len(used) > 4 else "")
        )
    return [f"6.{k}({cell})" for k, cell, _ in hits]


def harm_text(body, name="実害の有無"):
    """Body from right under the heading "**{name}…**" to the next heading-like line (a line that is only `**…**`).
    The first body line right after the heading is treated as body even if it is entirely bold"""
    hm = re.search(rf"^\*\*{re.escape(name)}[^*\n]*\*\*[ \t]*\n", body, re.MULTILINE)
    if not hm:
        return ""
    rest = body[hm.end() :]
    eol = rest.find("\n", len(rest) - len(rest.lstrip()))
    first = eol if eol >= 0 else len(rest)
    nxt = re.compile(r"^\*\*[^\n]*\*\*[ \t]*$", re.M).search(rest, first)
    return rest[: nxt.start() if nxt else len(rest)]


STYLE_FIELDS = {  # targets of 5d supplement (style): report headings (prefix match) -> short display names
    "わかりやすい解説": "plain",
    "技術的詳細解説": "technical",
    "修正内容の解説": "fix",
    "該当コードの問題点": "code problem",
    "攻撃シナリオ": "attack scenario",
    # S1-3 new blocks (separate blocks starting with a bold-only line after the fix explanation)
    "元の処理の意図と、修正による挙動の変化": "original intent",
    "設計方針に従えない場合の代替案": "alternatives",
    # new block right after the fix explanation (separate block starting with a bold-only line)
    "修正後に残るリスクと別経路": "residual risk",
}
DESU = re.compile(  # matched after removing trailing parenthetical notes and periods; excludes なりすます, 冷ます etc.
    r"(?:です|(?<![す励冷覚醒済悩澄さ飲])ます|でした|ました|ません|でしょう"
    r"|ください|ましょう)か?$"
)
TAIL_LEN, TAIL_END = 300, " 。．.！!？?"  # number of trailing chars used to judge the sentence end, and chars removed


def tail(s):
    """The sentence without trailing periods etc. and trailing parenthetical notes (nesting allowed); looks only at the last TAIL_LEN chars"""
    s = s[-TAIL_LEN:].rstrip(TAIL_END)
    while s.endswith(("）", ")")):
        depth = 0
        for i in range(len(s) - 1, -1, -1):
            depth += (s[i] in "）)") - (s[i] in "（(")
            if depth == 0:
                break
        if depth:  # unbalanced parenthesis
            break
        s = s[:i].rstrip(TAIL_END)
    return s


# code fence line (CommonMark): 0-3 leading spaces + 3 or more of the same char (` or ~) + the rest
FENCE = re.compile(r"( {0,3})(`{3,}|~{3,})(.*)$")


def fence_step(ln, open_):
    """Decide the opening/closing of code fences line by line, following CommonMark.
    open_ is the open fence (char, count), or None outside. Returns (whether this line is a fence line, the next open_).
    Opening: 0-3 leading spaces + ``` or ~~~ (3 or more) + an optional info string (a ``` info string may not contain `).
    Closing: the same char as the opening, the same count or more, + whitespace only (at most 3 leading spaces).
    Lines inside a fence that do not close it (``` inside an outer ````, a diff context line " ```", ``` inside ~~~,
    ``` shorter than the opening) are content. Outside a fence, " ```" (one space) opens one.
    Limitation: fences inside lists and quotes (4+ leading spaces, "> " prefix) are not counted as fences"""
    m = FENCE.match(ln)
    if not m:
        return False, open_
    ch, n, rest = m.group(2)[0], len(m.group(2)), m.group(3)
    if not open_:
        if ch == "`" and "`" in rest:  # inline code (```x```) does not open a fence
            return False, None
        return True, (ch, n)
    if ch == open_[0] and n >= open_[1] and not rest.strip():
        return True, None
    return False, open_


def prose(text):
    """Body text without code blocks, quotes (>) and tables (|), with inline code masked.
    Fence opening/closing follows CommonMark (fence_step)"""
    out, fence = [], None
    for ln in text.split("\n"):
        s = ln.lstrip()
        isfence, fence = fence_step(ln, fence)
        if isfence:
            pass
        elif not fence and not s.startswith((">", "|")):
            out.append(re.sub(r"`[^`\n]*`", "コード", ln))  # placeholder: not alphanumeric (see sentences())
    return "\n".join(out)


def style_check(s5, warn):
    """For each STYLE_FIELDS heading of each section-5 finding, WARN for that finding when more than half (and 2 or more)
    of the sentences end in です・ます style. Judged per heading (so a short explanation is not diluted by a long cell).
    Sentences are split per paragraph/list item with sentences(). Limitations: sentence ends with unbalanced brackets,
    example sentences/quotes without brackets, and plain-form "〜ます" verbs not excluded by DESU may be misjudged"""
    hits, per = [], {}
    for k, (_, body) in sorted(s5.items(), key=lambda x: int(x[0])):
        bad = []
        for f in STYLE_FIELDS:
            ss = [
                s.strip()
                for b in blocks(prose(harm_text(body, f)))
                for s in sentences(b)
                if s.strip()
            ]
            d = sum(1 for s in ss if DESU.search(tail(s)))
            if d >= 2 and d * 2 > len(ss):
                bad.append((f, f"{d}/{len(ss)} sentences"))
                per[f] = per.get(f, 0) + 1
        if len(bad) == 1:
            hits.append(f"5.{k}({bad[0][0]} {bad[0][1]})")
        elif bad:  # several cells: short names only
            hits.append(f"5.{k}({'/'.join(STYLE_FIELDS[f] for f, _ in bad)})")
    if hits:
        more = f" and {len(hits) - 3} more" if len(hits) > 3 else ""
        kinds = ", ".join(f"{f}: {c}" for f, c in per.items())
        warn.append(
            f"findings in section 5 where more than half of the sentences are in です・ます style (style): {len(hits)}/{len(s5)}"
            f" ({kinds}) {', '.join(hits[:3])}{more}. "
            "Use である style throughout; end sentences with 〜である / 〜できる"
            " (machine check on sentence-final words; です・ます in example sentences also counts)"
        )


def sev_word(c, w, where, ng):
    """NG when the class in the score's parentheses (0.0（None） etc.) differs from the calculated class. Parentheses without a class word are ignored"""
    if c and w and c.group(2) and c.group(2) != w:
        ng.append(
            f"{where}: class {c.group(2)} does not match the calculated {w}"
            " (score cells follow the calculation; None->Low only in headings, the severity column and the count table; cvss-checks.md)"
        )


def report_scores(txt, eff, rawmain, strict, ng, warn):
    """Whether the report's scores, severities and metric values match the record (raw output, final rows)"""
    s5, s6 = sect(txt, 5), sect(txt, 6)
    f1 = lambda x: f"{x:.1f}"
    zero = 0  # number of findings with v3.1 0.0 (None) counted as Low (the count in the section-1 note)
    for t, (n, r) in sorted(eff.items()):
        k, rw = str(r.get("id", "")).split(".")[-1], rawmain.get(t)
        if not rw or k not in s5:
            continue
        v3, v4 = rw["raw"].get("v3"), rw["raw"].get("v4")
        e3 = sc(v3, "base_score")
        s4 = v4.get("score") if isinstance(v4, dict) and "error" not in v4 else None
        w4 = v4.get("severity") if s4 is not None else None
        head, body = s5[k]
        zero += bool(e3 and e3[0] == 0)
        m = re.match(r"### 5\.\d+ \[(\w+)\]", head)
        if r.get("band") and m and m.group(1) != r["band"]:
            ng.append(f"{t}: severity in the heading of report 5.{k} is not {r['band']}")
        row = re.search(
            rf"^\| \[5\.{k}\]\(.*?\) \| (\w+) \| ([^|]+?) \| ([^|]+?) \|(.*)$",
            txt,
            re.M,
        )
        if not row:
            warn.append(f"{t}: section 4 has no row for 5.{k}")
        else:
            if r.get("band") and row.group(1) != r["band"]:
                ng.append(f"{t}: severity of 5.{k} in section 4 is not {r['band']}")
            for i, v in ((2, e3 and e3[0]), (3, s4)):
                if v is not None and row.group(i) != f1(v):
                    ng.append(
                        f"{t}: score {row.group(i)} of 5.{k} in section 4 does not match the record {f1(v)}"
                    )
            if r.get("unused") and "未使用" not in row.group(4) and "unused" not in row.group(4).lower():
                ng.append(f'{t}: unused but the verdict cell of 5.{k} in section 4 lacks "未使用"/"unused"')
        for lab, v, w in (("CVSS v3.1", e3 and e3[0], e3 and e3[1]), ("CVSS v4.0", s4, w4)):
            c = re.search(rf"^\| {re.escape(lab)} \| ([\d.]+) ?[（(]([A-Za-z]*)", body, re.M)
            if c and v is not None and c.group(1) != f1(v):
                ng.append(f"{t}: {lab} score {c.group(1)} of 5.{k} does not match the record {f1(v)}")
            sev_word(c, w, f"{t}: 5.{k} {lab}", ng)
        # judge only the body right under the heading "実害の有無"/"Actual impact" (mentions in other findings must not trigger it)
        harm = "".join(harm_text(body, h) for h in HARM_HEADS)
        has = UNUSED_MSG in harm or any(x.lower() in harm.lower() for x in UNUSED_MSGS[1:])
        if r.get("unused") and not has:
            ng.append(
                f'{t}: unused but "{UNUSED_MSG}" (en: "{UNUSED_MSGS[1]}") is missing under "実害の有無"/"Actual impact" of 5.{k}'
            )
        elif has and not r.get("unused"):
            (ng if strict else warn).append(
                f"{t}: 5.{k} says unused but the record has no unused"
            )
        if r.get("unused") and (
            re.search(r"欠如|不在|欠落|未実装|無し|なし", head)
            or re.search(r"\b(?:missing|absent|absence|lacks?|lacking|not implemented)\b", head, re.I)
        ):
            warn.append(
                f"{t}: unused but the heading of 5.{k} states an absence/lack"
                ' (absence of a defense mechanism is not "unused"; decision question 3)'
            )
        if k not in s6:
            continue
        b6 = s6[k][1]
        for lab, pat, v, w in (  # ja / en labels (report_i18n.py s6.base / s6.score)
            ("base score", r"(?:ベーススコア|Base score)", v3.get("base_score") if e3 else None, e3 and v3.get("base_severity")),
            ("environmental score", r"(?:環境スコア|Environmental score)", v3.get("environmental_score") if e3 else None,
             e3 and v3.get("environmental_severity")),
            ("score", r"(?:スコア|Score)", s4, w4),
        ):
            c = re.search(rf"^- {pat}: ([\d.]+) ?[（(]([A-Za-z]*)", b6, re.M)
            if c and v is not None and c.group(1) != f1(v):
                ng.append(f"{t}: {lab} {c.group(1)} of 6.{k} does not match the record {f1(v)}")
            sev_word(c, w, f"{t}: 6.{k} {lab}", ng)
        for ver, part in zip(
            ("v3", "v4"), re.split(r"^\*\*CVSS v4\.0\*\*", b6, flags=re.M)
        ):
            if r.get(ver) == UNCALC or not isinstance(r.get(ver), str):
                continue
            want = vec(r[ver])
            mrows = re.findall(r"^\| ([A-Z]{1,2})(?:（| \()[^|]*\| ([A-Z]) \|", part, re.M)
            for mt, val in mrows:
                if mt in want and want[mt] != val:
                    ng.append(
                        f"{t}: value {val} of {mt} in 6.{k} does not match the vector ({want[mt]})"
                    )
    s1 = re.search(r"^## 1\..*?(?=^## |\Z)", txt, re.M | re.S)
    note = f"CVSS v3.1のスコアが0.0（None）の{zero}件はLowに数えている"
    # en: "The n finding(s) with a CVSS v3.1 score of 0.0 (None) are counted as Low" (cvss-checks.md, report_i18n) or
    # "The n finding(s) with ..." (report_i18n.py asm.count_zero)
    note_en = re.compile(
        rf"(?<![\d.]){zero} finding(?:s|\(s\))? with a CVSS v3\.1 score of 0\.0 \(None\) (?:are|is) counted as Low", re.I
    )
    if zero and s1 and note not in s1.group(0) and not note_en.search(s1.group(0)):
        ng.append(f'section 1 lacks "{note}。" below the count table (cvss-checks.md)')


def prem_problems(p):
    """List of format problems of prem (empty if the form is correct)"""
    if not isinstance(p, dict):
        return [f"prem is not a dict. {PREM_HINT}"]
    miss = [k for k in PREM if k not in p]
    extra = sorted(set(p) - set(PREM), key=str)
    if miss or extra:
        return [f"prem items missing {miss} / unknown {extra}. {PREM_HINT}"]
    out = []
    for k in PREM:
        e = p[k]
        if not (
            isinstance(e, list) and len(e) >= 3 and all(isinstance(x, str) for x in e)
        ):
            out.append(f"prem.{k} is not an array of strings [value, evidence, explanation]")
        elif e[0] not in PREM_VALS:
            out.append(f"prem.{k} value {e[0]!r} is not yes|no|unk|na")
        elif e[0] in ("yes", "no") and not EVID.match(e[1]):
            out.append(f"prem.{k} evidence is not file:line / grep:<expr>: {e[1]!r}")
        elif e[0] in ("yes", "unk") and not e[2].strip():
            out.append(f"prem.{k} is {e[0]} but the explanation is empty")
        elif e[0] == "na" and k in PREM_NO_NA:
            out.append(f"prem.{k} must not be na (it applies to every finding; yes|no|unk)")
    return [x + ". " + PREM_HINT for x in out[:1]] + out[1:]


# For a "yes" precondition: metric values that may contradict it, and the section-6 rows where the reason is written (per version).
# (a) applies when v3.1 is AV:N and AC:L (v4.0: AV:N and AT:N). In every case, when the rationale of the matching row contains "前提(x)",
# it counts as reflected and is not WARNed (cvss-checks.md, preconditions check)
PREM_CONTRA = {
    "a": (
        (3, {"AV": "N", "AC": "L"}, ("AV", "AC")),
        (4, {"AV": "N", "AT": "N"}, ("AV", "AT")),
    ),
    "c": ((3, {"C": "H"}, ("C",)), (4, {"VC": "H"}, ("VC",))),
    "d": ((3, {"AC": "L"}, ("AC",)), (4, {"AT": "N"}, ("AT",))),
    "e": ((3, {"AV": "N"}, ("AV",)), (4, {"AV": "N"}, ("AV",))),
}
PREM_FIX = {
    "a": "reflect in AV/AC (v4.0: AT) that it does not reach production, or write why not",
    "c": "judge only by what this finding newly leaks, or write the reason",
    "d": (
        'for v3.1 write "前提(d): … so AC:L is kept (reason)" in the AC rationale; '
        "for v4.0 set AT:P or write the reason"
    ),
    "e": "set AV:L etc., or write why it is reachable from the network",
}
PREM_NO_NA = ("e", "f")  # items that apply to every finding (na is not used)


def prem_check(eff, require, ng, warn):
    """Presence and format of the preconditions check (prem) (NG; present on only some findings is WARN)"""
    have = [t for t, (_, r) in sorted(eff.items()) if "prem" in r]
    lack = [t for t in sorted(eff) if t not in have]
    if require:
        for t in lack:
            ng.append(f"{t}: no prem (preconditions check) (--require-prem)")
    elif have and lack:
        more = f" and {len(lack) - 5} more" if len(lack) > 5 else ""
        warn.append(
            f"prem exists on only some findings ({len(have)}/{len(eff)}; "
            f"findings without it: {', '.join(lack[:5])}{more})"
        )
    for t in have:
        ng += [f"{t}: {x}" for x in prem_problems(eff[t][1]["prem"])]


def reason_rows(body):
    """{version (3/4): {metric: rationale}} from the body of 6.N"""
    out = {3: {}, 4: {}}
    for ver, part in zip((3, 4), re.split(r"^\*\*CVSS v4\.0\*\*", body, flags=re.M)):
        for m in re.finditer(
            r"^\| ([A-Z]{1,2})(?:（| \()[^|]*\| [A-Z] \| ([^|]*) \|", part, re.M
        ):
            out[ver][m.group(1)] = m.group(2)
    return out


def prem_report(eff, s6, warn):
    """WARN when a metric choice that contradicts a yes in prem lacks "前提(x)" in the matching section-6 row
    (s6=None means no --report: judge by the values alone). Also WARN when a yes/unk precondition is written nowhere
    in 6.N"""
    for t, (_, r) in sorted(eff.items()):
        p = r.get("prem")
        if not isinstance(p, dict) or prem_problems(p):
            continue
        try:
            vs = {
                3: vec(r["v3"]) if r.get("v3") not in (None, UNCALC) else {},
                4: vec(r["v4"]) if r.get("v4") not in (None, UNCALC) else {},
            }
        except (ValueError, AttributeError, TypeError):
            continue  # the vector format is reported NG by another check
        k = str(r.get("id", "")).split(".")[-1]
        body = s6[k][1] if s6 is not None and k in s6 else None
        rows = reason_rows(body) if body is not None else {3: {}, 4: {}}
        done = set()
        for x, specs in PREM_CONTRA.items():
            if p[x][0] != "yes":
                continue
            tag = re.compile(rf"(?:前提|[Pp]recondition ?)[(（]{x}[)）]")
            fails = []
            for ver, cond, mets in specs:
                if vs[ver] and all(vs[ver].get(m) == v for m, v in cond.items()):
                    if not any(tag.search(rows[ver].get(m, "")) for m in mets):
                        name = "v3.1" if ver == 3 else "v4.0"
                        fails.append(
                            name + " " + "/".join(f"{m}:{v}" for m, v in cond.items())
                        )
            if fails:
                done.add(x)
                where = f" in 6.{k}" if body is not None else ""
                warn.append(
                    f'{t}: precondition ({x}) "{PREM[x]}" is yes but {"; ".join(fails)}, and the rationale of the matching metric{where}'
                    f' lacks "前提({x})" ({PREM_FIX[x]})'
                )
        if body is None:
            continue
        miss = [
            x
            for x in PREM
            if x not in done
            and p[x][0] in ("yes", "unk")
            and not re.search(rf"(?:前提|[Pp]recondition ?)[(（]{x}[)）]", body)
        ]
        if miss:
            warn.append(
                f"{t}: precondition(s) {', '.join(f'({x})' for x in miss)} are yes/unknown but"
                f' the rationale of 6.{k} does not mention "前提({miss[0]})" etc.'
                " (write how it is reflected in the metric choice)"
            )


def low_revs(rows):
    """Rows whose rev is not greater than preceding rows of the same tmp. [(index, tmp, rev, st, required rev)]
    final: <= the maximum rev of the working-memo rows (with an equal value the effective row stays the memo row)
    memo: <= the maximum rev of the memo and final rows (appending it is ignored; it never becomes the effective row)"""
    memo, top, out = {}, {}, []
    for i, o in enumerate(rows):
        t, rv, st = o.get("tmp"), o.get("rev"), o.get("st")
        if not isinstance(t, str) or type(rv) is not int or st not in REVST:
            continue
        ref = (memo if st == "final" else top).get(t)
        if ref is not None and rv <= ref:
            out.append((i, t, rv, st, top[t] + 1))
        top[t] = max(top.get(t, rv), rv)
        if st == "memo":
            memo[t] = max(memo.get(t, rv), rv)
    return out


def check(
    dec,
    raw,
    report=None,
    adopted=None,
    idmap=None,
    final=False,
    mapping=None,
    strict=False,
    require_prem=False,
):
    ng, warn = [], []
    NG = ng.append
    eff, seen = {}, set()
    dec = [(n, canon_row(copy.deepcopy(r))) for n, r in dec]  # accept legacy values (enums.py)
    for n, r in dec:
        if is_reasons(r):
            continue
        t, rv = r.get("tmp"), r.get("rev", 1)
        if not isinstance(t, str) or not isinstance(rv, int) or isinstance(rv, bool):
            NG(f"L{n}: invalid type of tmp/rev")
            continue
        if (t, rv, r.get("st")) in seen:
            NG(f"L{n}: {t} rev{rv} duplicated")
            continue
        seen.add((t, rv, r.get("st")))
        if t not in eff or rv > eff[t][1]["rev"]:
            eff[t] = (n, r)
    rawmain, rawalt, rawline = {}, {}, {}
    for n, r in raw:
        if not isinstance(r.get("raw"), dict) or "id" not in r:
            NG(f"raw L{n}: no id/raw key")
            continue
        if r.get("kind") == "alt":
            rawalt[(r["id"], r.get("of"))] = r
        else:
            if r["id"] in rawmain:  # re-appended after overwriting values; the last row is effective
                warn.append(f"raw L{n}: {r['id']} appended again (the last row is used)")
            rawmain[r["id"]] = r
            rawline[r["id"]] = n
    if adopted is not None and len(eff) != adopted:
        NG(f"effective rows {len(eff)} != adopted {adopted}")
    if set(rawmain) != set(eff):
        NG(f"tmp sets of raw and decisions differ: {sorted(set(rawmain) ^ set(eff))}")
    ids = {}
    tmps = {x for t in eff for x in t.split("+") if x}
    memo = {r.get("tmp") for _, r in dec if r.get("st") == "memo"}
    timing(dec, raw, eff, rawline, strict, ng, warn)
    rechk_check(dec, eff, final, strict, ng, warn)
    if final:
        for t, (n, r) in sorted(eff.items()):
            if t not in memo:
                NG(
                    f"{t}: no working-memo row (st:memo) (step 1 of the two-stage write in 5f-2; append right after the decision)"
                )
            if not re.fullmatch(r"[A-Za-z0-9.]+(\+[A-Za-z0-9.]+)*", t):
                NG(
                    f"{t}: invalid tmp format (join merged temporary IDs with +, e.g. I3+U1). {TMP_HINT}. {HYPHEN_HINT}"
                )
            if mapping is not None:
                want = mapping.get(str(r.get("id", "")))
                if want is None:
                    NG(f"{t}: id {r.get('id')} is not in the temporary-ID mapping table")
                elif set(t.split("+")) != want:
                    NG(
                        f"{t}: tmp does not match the temporary IDs {sorted(want)} in the mapping table. {TMP_HINT}"
                    )
        lows = low_revs([r for _, r in dec])
        # if the effective rows are correct, history rows are WARN only (even with --strict; for re-checking existing records)
        for st, what in REVST.items():
            low = [f"L{dec[x[0]][0]}" for x in lows if x[3] == st]
            if low:
                warn.append(
                    f"history rows with {what} ({len(low)} row(s): {','.join(low)}). "
                    "Disclose them in the decision-record cell of report section 2"
                )
    for t, (n, r) in sorted(eff.items()):
        need = BASE_K + (FINAL_K if final else [])
        miss = [k for k in need if k not in r or (k in FINAL_K and r[k] is None)]
        if miss:
            NG(f"{t}: required keys missing/null {miss}")
            continue
        if r["st"] == "memo" and r["rev"] > 1 and not r.get("rev_why"):
            NG(f"{t}: memo row with a value change (rev>1) has no rev_why")
        u, uw = r.get("unused"), r.get("unused_why")
        if u is not None and not isinstance(u, bool):
            NG(f"{t}: unused must be a boolean")
        elif u and not (isinstance(uw, str) and ("0件" in uw or ZERO_HITS.search(uw))):
            NG(f"{t}: unused=true requires unused_why (grep expression -> 0 references)")
        elif not u and uw:
            NG(f"{t}: unused_why is present but unused is not true")
        if final and r["st"] != "final":
            NG(f"{t}: effective row is not st=final")
            continue
        if (
            not isinstance(r["m3"], dict)
            or not isinstance(r["dev"], list)
            or not isinstance(r["borderline"], list)
        ):
            NG(f"{t}: types of m3/dev/borderline")
            continue
        badel = [
            k
            for k in ("dev", "borderline")
            if not all(isinstance(x, str) for x in r[k])
        ]
        if badel:
            NG(
                f"{t}: elements of {'/'.join(badel)} are not strings (metric names). {BORDER_HINT}"
            )
            continue
        unk = sorted(
            {x for k in ("dev", "borderline") for x in r[k]} - set(V3), key=str
        )
        if unk:
            NG(f"{t}: unknown metric names in dev/borderline {unk}. {BORDER_HINT}")
            continue
        rw = rawmain.get(t)
        v3s = r["v3"]
        v3ok = v3s != UNCALC
        rv3 = rw["raw"].get("v3") if rw else None
        rv4 = rw["raw"].get("v4") if rw else None
        if rw:
            e3 = sc(rv3, "base_score")
            e4 = rv4 if isinstance(rv4, dict) else {}
            if e3 is None:
                if v3s != UNCALC:
                    NG(f'{t}: raw v3 is a calculation error but v3 is not "{UNCALC}"')
                warn.append(f"{t}: v3 not calculated (cross-check skipped; severity provisional)")
            elif rv3["vector"] != v3s:
                NG(f"{t}: v3 does not match the raw output")
            if "error" in e4 or "vector" not in e4:
                if r["v4"] != UNCALC:
                    NG(f'{t}: raw v4 is a calculation error but v4 is not "{UNCALC}"')
                warn.append(f"{t}: v4 not calculated (cross-check skipped)")
            elif e4["vector"] != r["v4"]:
                NG(f"{t}: v4 does not match the raw output")
            # v4diff: required only for findings where the band of the v3.1 base value and the v4.0 severity differ (None->Low for both; base values are compared, not environmental severities)
            if final:
                vd = r.get("v4diff")
                b3 = rv3.get("base_severity") if isinstance(rv3, dict) else None
                mismatch = bool(
                    e3 and b3 and e4.get("severity") and "error" not in e4
                ) and band_of(b3) != band_of(e4["severity"])
                if vd is not None and not mismatch:
                    NG(
                        f"{t}: v4diff present but the bands match / v3.1 or v4.0 not calculated (write v4diff only for findings whose bands differ)"
                    )
                if mismatch:
                    if not (
                        isinstance(vd, dict)
                        and vd.get("cause") in ("spec", "judgment")
                        and isinstance(vd.get("why"), str)
                        and V4M.search(vd["why"])
                    ):
                        NG(
                            f"{t}: v3.1 base band {band_of(b3)} differs from v4.0 {band_of(e4['severity'])}, but v4diff{{cause:spec|judgment, why:v4 metric names that differ + reason}} is missing/invalid"
                        )
                    elif vd["cause"] == "judgment" and r.get("attn") != "high":
                        NG(f"{t}: v4diff=judgment requires attn=high")
                    elif vd["cause"] == "spec" and r.get("v4map") != "std":
                        NG(
                            f"{t}: v4diff=spec only when v4map=std (a non-standard mapping is a judgment)"
                        )
            if e3 and band_of(e3[1]) != r.get("band", band_of(e3[1])):
                NG(
                    f"{t}: band {r.get('band')} != raw {e3[1]} (Low is required only for None (0.0))"
                )
        if not v3ok:
            continue
        try:
            v3 = vec(v3s)
        except ValueError:
            NG(f"{t}: invalid v3 format")
            continue
        tagd, tagb = set(), set()
        for m, allowed in V3.items():
            e = r["m3"].get(m)
            if not (isinstance(e, list) and len(e) >= 4):
                NG(f"{t}: m3.{m} must be an array of 4 or more elements")
                continue
            if e[0] != v3.get(m) or e[0] not in allowed:
                NG(f"{t}: m3.{m}={e[0]} does not match the v3 vector ({v3.get(m)})")
            if not EVID.match(str(e[1])):
                NG(f"{t}: m3.{m} evidence is not file:line / grep:<expr>: {e[1]!r}")
            if not str(e[2]).strip():
                NG(f"{t}: m3.{m} fact is empty")
            if not str(e[3]).startswith(TAGS):
                NG(f"{t}: m3.{m} invalid rule tag: {e[3]!r}. {TAG_HINT}")
            if str(e[3]).startswith("deviation:"):
                tagd.add(m)
            if str(e[3]).startswith(("unsure:", "exception:", "deviation:")):
                tagb.add(m)
        if set(r["dev"]) != tagd:
            NG(f'{t}: dev={sorted(r["dev"])} does not match the "deviation:" (逸脱:) tags {sorted(tagd)}')
        if not tagb <= set(r["borderline"]) or not set(r["dev"]) <= set(
            r["borderline"]
        ):
            NG(f"{t}: metrics with unsure:/exception:/deviation: (迷/例外/逸脱) tags are not in borderline")
        diff = False
        for m in r["borderline"]:
            e = r["m3"].get(m)
            if not (isinstance(e, list) and len(e) >= 5 and isinstance(e[4], dict)):
                NG(f"{t}: borderline {m} has no alt (dict) as the 5th element. {BORDER_HINT}")
                continue
            a = e[4]
            ar = rawalt.get((t, m))
            if a.get("alt") == e[0] or a.get("alt") not in V3.get(m, ""):
                NG(f"{t}: alt({m}) value invalid / same as the main value")
                continue
            if not ar:
                NG(f"{t}: the script run for alt({m}) is not in the raw output")
                continue
            want = ["CVSS:3.1"] + [
                f"{k}:{a['alt'] if k == m else v3[k]}" for k in V3 if k in v3
            ]
            av = ar["raw"].get("v3", {})
            if basepart(av.get("vector", "")) != want:
                NG(f"{t}: alt({m}) vector is not the main vector with only {m} replaced")
            s2 = sc(av, "base_score")
            if not s2:
                NG(f"{t}: raw v3 of alt({m}) is a calculation error")
                continue
            if a.get("score") != f"{s2[0]}/{s2[1]}":
                NG(f"{t}: alt({m}) score {a.get('score')} != raw {s2[0]}/{s2[1]}")
            if band_of(s2[1]) != r.get("band"):
                diff = True
        if final:
            if r["sbs"] != diff:
                NG(f"{t}: sbs={r['sbs']} but the band change by the alternative is {diff}")
            if r["sbs"] and r["attn"] != "high":
                NG(f"{t}: sbs=true requires attn=high")
            if r["borderline"] and r["attn"] == "none":
                NG(f"{t}: borderline present but attn=none")
            if r["attn"] not in ("none", "low", "high"):
                NG(f"{t}: invalid attn")
            if r["attn"] != "none" and not r.get("attn_why"):
                NG(f"{t}: no attn_why")
            if r["raw"] != rawline.get(t):
                NG(
                    f"{t}: raw={r['raw']} does not match the line number {rawline.get(t)} of the main row in the raw output"
                )
            if r["id"] in ids:
                NG(f"{t}: id {r['id']} duplicates {ids[r['id']]}")
            ids[r["id"]] = t
            if idmap is not None and idmap.get(t) != r["id"]:
                NG(f"{t}: id {r['id']} != mapping table {idmap.get(t)}{idmap_hint(t, idmap)}")
        for k in (
            "attn_why",
            "rev_why",
            "grp",
        ):  # do not write this record's tmp (temporary ID) itself in free text (common words such as "F5 load balancer" are excluded)
            if any(
                re.search(
                    r"(?<![A-Za-z0-9_])" + re.escape(x) + r"(?![A-Za-z0-9_])",
                    str(r.get(k, "")),
                )
                for x in tmps
            ):
                NG(f"{t}: {k} contains what looks like a temporary ID")
    facts_check(eff, warn)
    prem_check(eff, require_prem, ng, warn)
    if final:
        order_check(eff, ng, warn)
        why_reuse(eff, warn)
    nr = []  # section-6 rationales relying on non-reproduction (with --report; display only)
    if report is not None:
        try:
            txt = open(report, encoding="utf-8-sig").read()
        except (OSError, UnicodeDecodeError) as e:
            NG(f"cannot read the report: {e}")
            txt = None
        if txt is not None:
            heads = re.findall(r"^### 5\.(\d+) ", txt, re.M)
            if len(heads) != len(eff) or (
                adopted is not None and len(heads) != adopted
            ):
                NG(
                    f"report section 5 has {len(heads)} heading(s) != effective rows {len(eff)}/adopted {adopted}"
                )
            secs = {
                m.group(1): txt[
                    m.end() : (
                        re.compile(r"^#{1,3} ", re.M).search(txt, m.end())
                        or re.search(r"\Z", txt)
                    ).start()
                ]
                for m in re.finditer(r"^(?=### 6\.(\d+) )(.*)$", txt, re.M)
            }
            hd = {
                m.group(1): m.group(0)
                for m in re.finditer(r"^### 6\.(\d+) .*$", txt, re.M)
            }
            for t, (n, r) in eff.items():
                k = str(r.get("id", "")).split(".")[-1]
                if k not in hd:
                    NG(f"{t}: report has no 6.{k}")
                    continue
                body = secs.get(k, "")
                if any(
                    v != UNCALC and f"`{v}`" not in body for v in (r["v3"], r["v4"])
                ):
                    NG(f"{t}: vector in report 6.{k} does not match the record")
                if r.get("band") and f"[{r['band']}]" not in hd[k]:
                    NG(f"{t}: severity in the heading of report 6.{k} is not {r['band']}")
                if r.get("dev") and "基準からの逸脱" not in body and "deviation from baseline" not in body.lower():
                    NG(f'{t}: dev present but report 6.{k} lacks "基準からの逸脱"/"Deviation from baseline"')
        if txt is not None:
            rows = {}
            for m in re.finditer(
                r"^\| ([A-Z]{1,2})(?:（| \()[^|]*\| [A-Z] \| ([^|]+) \|$", txt, re.M
            ):
                rows.setdefault(m.group(1), []).append(m.group(2).strip())
            for k, v in rows.items():
                if k in ("AV", "AC", "PR", "UI", "C", "I", "A", "VC", "VI", "VA") and (
                    len(v) >= 4 and len(set(v)) / len(v) < 0.3
                ):
                    warn.append(
                        f"section-6 rationales for {k} are reused ({len(set(v))} distinct out of {len(v)} rows). Rewrite each with the facts in the code"
                    )
            reasons_check(sect(txt, 6), ng, warn)
            sentence_reuse(sect(txt, 6), warn)
            report_scores(txt, eff, rawmain, strict, ng, warn)
            prem_report(eff, sect(txt, 6), warn)
            nr = repro_check(txt, ng, warn)
            if JA.search("".join(re.findall(r"^## \d+\. .*$", txt, re.M))):  # です・ます check: ja reports only
                style_check(sect(txt, 5), warn)
    else:
        warn.append("report cross-check: not performed (no --report)")
        prem_report(eff, None, warn)
    print(
        "  effective rows:",
        len(eff),
        " by=post:",
        sum(1 for _, r in eff.values() if r.get("by") == "post"),
        " attn=high:",
        sum(1 for _, r in eff.values() if r.get("attn") == "high"),
        " sbs:",
        sum(1 for _, r in eff.values() if r.get("sbs")),
    )
    if nr:
        more = f" and {len(nr) - 6} more cell(s)" if len(nr) > 6 else ""
        print(
            f"  rationales relying on non-reproduction (A-5): {len(nr)} cell(s) {', '.join(nr[:6])}{more}"
        )
    for m in warn:
        print("WARN:", m)
    for m in ng:
        print("NG:", m)
    print("RESULT:", f"NG ({len(ng)})" if ng else "OK")
    return not ng


def run(
    dp,
    rp,
    report=None,
    adopted=None,
    idmap=None,
    final=False,
    mapping=None,
    strict=False,
    require_prem=False,
):
    try:
        d, e1 = load(dp)
        r, e2 = load(rp)
        if d is None or r is None:
            for m in e1 + e2:
                print("NG:", m)
            print("RESULT: NG (invalid input)")
            return False
        for m in e1 + e2:
            print("NG:", m)
        ok = check(d, r, report, adopted, idmap, final, mapping, strict, require_prem)
        return ok and not (e1 or e2)
    except Exception as e:  # no traceback even for unexpected shapes
        print("NG: internal error", type(e).__name__, e)
        print("RESULT: NG (internal error)")
        return False


def idmap_hint(t, idmap):
    """Hint when tmp is not a key of --idmap / --fill-ids (different join order, recorded with a working ID)"""
    if t in idmap:
        return ""
    srt = "+".join(sorted(str(t).split("+")))
    if srt != t and srt in idmap:
        return (
            f". idmap keys are the member temporary IDs joined in ascending order ({srt}). Write tmp in the same order"
        )
    return f". {TMP_HINT} (idmap keys are exactly the same string as tmp)"


def fill_ids(dp, rp, idmap):
    d, e1 = load(dp)
    r, e2 = load(rp)
    if (
        d is None or r is None or e1 or e2
    ):  # do not rewrite a log that has invalid lines (do not break the append-only log)
        for m in (e1 or []) + (e2 or []):
            print("NG:", m)
        print("RESULT: NG (--fill-ids aborted; file unchanged)")
        return False
    rawline = {x.get("id"): n for n, x in r if x.get("kind") != "alt"}
    for n, x in d:
        t = x.get("tmp")
        if t not in rawline:
            print(f"WARN: {t}: no main row in the raw output (raw left unset)")
        if t not in idmap:
            print(f"WARN: {t}: not in the mapping table (id left unset){idmap_hint(t, idmap)}")
    with open(dp + ".tmp", "w", encoding="utf-8") as f:
        for n, x in d:
            t = x.get("tmp")
            x["id"] = idmap.get(t, x.get("id"))
            x["raw"] = rawline.get(t, x.get("raw"))
            f.write(json.dumps(x, ensure_ascii=False) + "\n")
    os.replace(dp + ".tmp", dp)
    print("fill-ids: done")
    return True


def is_reasons(o):
    """A CVSS-JUDGE reasons row (rationales r3/r4; has neither st nor rev). Not put in the record (build_findings reads it from out/judge-K.jsonl)"""
    return o.get("st") is None and ("r3" in o or "r4" in o)


def row_problems(o):
    """Required keys and types of a row whose st is memo/final (same criteria as the --final check). Returns the list of problems"""
    if o.get("st") not in ("memo", "final"):
        return []
    out = [f"required key missing {k}" for k in BASE_K if k not in o]
    rv = o.get("rev")
    if "tmp" in o and not isinstance(o["tmp"], str):
        out.append("tmp must be a string")
    if "rev" in o and (not isinstance(rv, int) or isinstance(rv, bool)):
        out.append("rev must be an integer")
    for k, typ in (("m3", dict), ("dev", list), ("borderline", list)):
        if k in o and not isinstance(o[k], typ):
            out.append(f"type of {k}")
    for k in ("dev", "borderline"):
        if isinstance(o.get(k), list) and not all(isinstance(x, str) for x in o[k]):
            out.append(f"elements of {k} are not strings. {BORDER_HINT}")
    if "prem" in o:
        out += prem_problems(o["prem"])
    return out


def append_rows(path, objs, show=False):
    """Append each row with seq (sequence number) and ts (UTC). Hand-written seq/ts are overwritten.
    The last seq is read after taking an exclusive lock (fcntl.flock), so parallel runs never duplicate it"""
    objs = [canon_row(copy.deepcopy(o)) for o in objs]  # write canonical values (enums.py)
    bad_rows = [(i, row_problems(o)) for i, o in enumerate(objs, 1) if row_problems(o)]
    for i, pr in bad_rows:
        print(f"NG: stdin line {i}: {'; '.join(pr)}")
    if bad_rows:
        print("RESULT: NG (--append aborted; file unchanged)")
        return False

    # refuse when rev is not greater than the preceding rows of the same tmp (including rows in the same call)
    def low(old):
        k = len(old)
        out = [x for x in low_revs(old + objs) if x[0] >= k]
        for i, t, rv, st, need in out:
            print(
                f"NG: stdin line {i - k + 1}: {t}: {REVST[st]} (rev {rv}; "
                f"{'the effective row would stay the memo row' if st == 'final' else 'it would be ignored'}). "
                f"Use rev {need} or higher"
            )
        if out:
            print("RESULT: NG (--append aborted; file unchanged)")
        return out

    if low([]):  # before creating a new file, refuse what can be judged from stdin alone
        return False
    try:
        with open(path, "ab") as f:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_EX)
            # ts is decided after taking the lock, in the same section as computing seq (time never goes backwards in parallel)
            now = datetime.datetime.now(datetime.timezone.utc)
            now = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            n = mx = 0
            tail = b""
            old = []
            if os.path.getsize(path):
                old, bad = load(path)
                if old is None or bad:
                    for m in bad:
                        print("NG:", m)
                    print("RESULT: NG (--append aborted; file unchanged)")
                    return False
                n = len(old)
                seqs = [o["seq"] for _, o in old if type(o.get("seq")) is int]
                mx = max(seqs, default=0)
                if old and not seqs:
                    print(
                        f"WARN: {path} is in the old format (no seq/ts). Appending anyway, "
                        "but the --strict check will report NG",
                        file=sys.stderr,
                    )
                with open(path, "rb") as g:
                    g.seek(-1, os.SEEK_END)
                    tail = b"" if g.read(1) == b"\n" else b"\n"
            if low([o for _, o in old]):
                return False
            f.write(tail)
            base = max(n, mx)
            for i, o in enumerate(objs, 1):
                o = {**o, "seq": base + i, "ts": now}
                f.write((json.dumps(o, ensure_ascii=False) + "\n").encode("utf-8"))
                if show:  # print the appended raw output so the Arbiter can check it
                    print(json.dumps(o, ensure_ascii=False))
            f.flush()
    except OSError as e:
        print(f"NG: cannot append to {path} (check that the directory exists and the permissions): {e}")
        print("RESULT: NG (--append aborted)")
        return False
    print(f"append: {len(objs)} row(s) (seq {base + 1}-{base + len(objs)}, ts {now})")
    return True


def read_objs(text, wrap=None):
    """Turn JSON Lines from stdin into a list of dicts. With wrap, treat the whole input as one JSON value and wrap it"""
    try:
        if wrap is None:
            objs = [json.loads(x) for x in text.split("\n") if x.strip()]
        else:
            objs = [{**wrap, "raw": json.loads(text)}]
    except ValueError as e:
        print("NG: invalid JSON on stdin:", e)
        return None
    if not objs or not all(isinstance(o, dict) for o in objs):
        print("NG: no JSON object on stdin")
        return None
    return objs


def selftest(verbose=False):
    """The self-test body is scripts/selftests/st_check_cvss_decisions.py (split out to reduce what is read of the main file)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "selftests"))
    import st_check_cvss_decisions

    return st_check_cvss_decisions._st_entry(globals(), verbose)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--decisions")
    ap.add_argument("--raw")
    ap.add_argument("--report")
    ap.add_argument("--adopted", type=int)
    ap.add_argument(
        "--idmap",
        help='path of a JSON file, or a JSON string starting with {. Form: {"I3+U1":"5.3"}'
        " (key = the member temporary IDs of that final item joined with + in ascending order = tmp in decisions; not a working ID)",
    )
    ap.add_argument(
        "--mapping", help="mapping TSV temporary ID -> final number (temp_id, final_number, work_id)"
    )
    ap.add_argument("--final", action="store_true")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="also report NG for records without seq/ts and for overwrites without rechk (for new runs; not for re-checking old-format records)",
    )
    ap.add_argument(
        "--require-prem",
        action="store_true",
        help="report NG for effective rows without prem (preconditions check) (for new runs)",
    )
    ap.add_argument("--fill-ids", action="store_true")
    ap.add_argument(
        "--append",
        metavar="FILE",
        help="append JSON Lines from stdin (one object per line) to FILE with seq and ts",
    )
    ap.add_argument(
        "--append-raw",
        metavar="FILE",
        help="wrap stdin (output of calculate_cvss.py) as {id,raw,seq,ts} and append it to FILE (requires --id)",
    )
    ap.add_argument("--id", help="temporary ID (tmp) for --append-raw")
    ap.add_argument("--kind", choices=["alt"], help="make it an alternative row with --append-raw")
    ap.add_argument("--of", help="metric name of the alternative for --kind alt (AC etc.)")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        selftest()
        sys.exit(0)
    if a.append or a.append_raw:
        others = (
            a.decisions,
            a.raw,
            a.report,
            a.adopted,
            a.idmap,
            a.mapping,
            a.final,
            a.strict,
            a.fill_ids,
            a.require_prem,
        )
        if (a.append and a.append_raw) or any(x not in (None, False) for x in others):
            ap.error("--append/--append-raw cannot be combined with the other check or back-fill flags")
        if a.append_raw:
            if not a.id:
                ap.error("--append-raw requires --id")
            if a.kind and not a.of:
                ap.error("--kind alt requires --of <metric name>")
            if a.of and not a.kind:
                ap.error("--of is used together with --kind alt")
            wrap = {"id": a.id, **({"kind": a.kind, "of": a.of} if a.kind else {})}
        # read stdin as bytes and decode it as UTF-8 (avoids decoding with the Windows locale (cp932))
        raw_in = sys.stdin.buffer.read().decode("utf-8-sig")
        objs = read_objs(raw_in, wrap if a.append_raw else None)
        if objs and a.append:
            skip = [o for o in objs if is_reasons(o)]
            objs = [o for o in objs if not is_reasons(o)]
            if skip:
                print(f"skip: {len(skip)} reasons row(s) (not put in the record; build_findings reads them from out/judge-K.jsonl)")
                if not objs:
                    sys.exit(0)
        sys.exit(0 if objs and append_rows(a.append or a.append_raw, objs, True) else 1)
    if not (a.decisions and a.raw):
        ap.error("--decisions and --raw are required")
    try:
        if a.idmap and a.idmap.lstrip().startswith("{"):
            idm = json.loads(a.idmap)
        else:
            idm = json.load(open(a.idmap, encoding="utf-8")) if a.idmap else None
    except (OSError, ValueError) as e:
        print("NG: cannot read idmap:", e)
        print("RESULT: NG (invalid input)")
        sys.exit(1)
    if idm is not None and not isinstance(idm, dict):
        print("NG: idmap must be a JSON object")
        print("RESULT: NG (invalid input)")
        sys.exit(1)
    if a.fill_ids:
        sys.exit(0 if fill_ids(a.decisions, a.raw, idm or {}) else 1)
    mp: dict[str, set[str]] | None = None
    if a.mapping:
        try:
            rows = [
                ln.split("\t")
                for ln in open(a.mapping, encoding="utf-8").read().split("\n")
                if ln.strip()
            ]
        except (OSError, UnicodeDecodeError) as e:
            print("NG: cannot read mapping:", e)
            print("RESULT: NG (invalid input)")
            sys.exit(1)
        mp = {}
        for r_ in rows[1:] if rows and rows[0][0] == "temp_id" else rows:
            if len(r_) >= 2:
                mp.setdefault(r_[1], set()).add(r_[0])
    sys.exit(
        0
        if run(
            a.decisions,
            a.raw,
            a.report,
            a.adopted,
            idm,
            a.final,
            mp,
            a.strict,
            a.require_prem,
        )
        else 1
    )
