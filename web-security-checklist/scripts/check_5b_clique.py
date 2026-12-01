#!/usr/bin/env python3
"""Cross-check for 5b supplement 2. Re-derives the groups from the pair table + group table and reports
chains, mismatches and missing entries as NG.
Among maximum cliques of equal size that share a node, merge one at a time starting from the set whose
ascending list of member IDs is lexicographically smallest.
5b supplement 9: an "attach" row (note with "summary closeness X", X >= ATTACH_MIN) adds a single of that
derivation to the group of the other side; the attached finding is exempt from the every-pair-merge check.
When a temp-ID -> final-number mapping (TSV: temp_id, final_number, work_id) is given as the 2nd argument,
also checks that the judgement table agrees with the final numbers.
With --report REPORT.md, additionally checks, for each chain-cut pair between different final findings,
that the "修正内容の解説" (fix explanation) block of both 5.N sections contains the other final number
(missing = NG; a missing 5.N heading or explanation block = rc2).
--unwritten ID1,ID2 suppresses the "temp ID not in mapping" WARNs for the temp IDs of unwritten items
(finding-5d-notes.md 5d supplement) and prints the count on one line (only pairs whose IDs missing from the
mapping are all in the given list. Excluded chain-cut pairs are listed and their mutual mentions are not
checked. IDs not in the pair table, and IDs present in the mapping, are WARN. Requires the mapping TSV).
--report also checks the 5c(c) note: in the "推奨される修正" (recommended fix) of every 5.N other than the
base finding (--base 5.N; otherwise the finding whose verification-method row contains "5c合成" or whose
recommended fix contains "合成した統合版", and whose recommended fix has no "(5.Nの…統合済み" line), the run
of lines starting with "(" at the end of the last code block (inside the fence) or the line right after
the closing fence must contain "(5.Nの修正案に統合済み。本diffは単独で適用する場合の参考)" (ASCII
parentheses) with the base finding's number. Missing note, different wording or wrong number = NG. With
no base finding, prints that the check was skipped; notes present but base not identifiable, several bases
found (without --base), zero findings checked, or a note on the base finding itself = WARN (rc0).
Findings not taken into the merge are excluded with --not-merged 5.N,5.M (if they have a note, its number
is still checked).
Backward compatibility: with --report, a duplicated 5.N heading is rc2 regardless of chain-cut pairs
(previously only for the parties of a pair).
Limitation: with several 5c groups, a note's number is OK if it matches any base (the group correspondence
is not checked).
Limitation: accidental number matches, HTML comments, #### headings and full-width digits are not told apart.
Limitation: only checks the table's internal consistency. Whether the shared CWEs exist and whether the line
overlaps are correct is not verified.
Code fences open and close per CommonMark (fence_step: inside a fence of ```` or longer, a ``` line or a
diff context line " ```" does not close it; inside ```, " ```" closes it).
Limitation: fences inside lists or quotes (4+ leading spaces, "> " prefix) are not counted as fences.
5b supplement 4 (cross-references between findings at the same location): reference-table rows
| I3-U5 | routes/users.js:20-34 | same-location | are not used to derive groups (no merge). Checks: the 2nd
column contains "file:line", no duplicate pair, and the pair was not judged merge / no-merge / chain-cut / attach in
the pair table (all NG). With the mapping TSV the two must have different final numbers (NG); with --report,
as for chain-cut, both "修正内容の解説" blocks must contain the other final number (missing = NG). Tables
without same-location rows behave as before (with same-location rows, zero pair rows is not an empty table).
--findings findings-log.jsonl (requires the mapping TSV): from each row's temp ID (tmp_id / tmp / temp_id,
matching a mapping ID as is, with hyphens removed, or with hyphens replaced by ".") and file_line (or
file/line), lists the pairs that satisfy the 5b-supplement overlap (closed integer ranges, shared lines at
least half of the longer range), are not in the pair table (none of merge / no-merge / chain-cut / attach) and do not
share a final number. NG if such a pair is not in the reference table (missed same-location pair); WARN if
a reference-table pair does not overlap. WARN with a hint on how to condense when more than 20 pairs of
final numbers result. --emit-same prints the reference-table rows.
Limitation: a finding's file/line may differ from the location settled in the report (it is RED's text).
Non-numeric lines and the "a.js,b.js / 43 / 12" positional format are treated as having no range.
Pair row | I3-U3 | 79 | merge |  (judgement = merge / no-merge / chain-cut / attach; the legacy Japanese values
統合 / 非統合 / 連鎖切断 / 同一箇所 are also accepted)   Group row | F6 | I3+U1 |
The table header is not parsed (e.g. | Pair | Shared CWE | Decision |, | Pair | Overlapping location | Decision |
or | ペア | 共有CWE | 判定 |; a row whose first cell is Pair or ペア is skipped).
Report labels and the 5c(c) note are accepted in both the Japanese and the English report wording
(English: "Explanation of the fix", "Recommended fix", "| Verification method |" with "5c composite" /
"5c composition", and "(Merged into the proposed fix of 5.N. This diff is for reference when applied on its own)").
Exit codes 0=OK (also with warnings) 1=NG 2=input error"""

import itertools
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enums import canon  # noqa: E402

DASH = "-‐‑–—－ー―"
NOTAIL = r"(?![0-9A-Za-z]|\.\d)"  # 5.1 is not part of 5.12, 5.1a or 5.1.2
JUDGE = ("merge", "no-merge", "chain-cut", "attach")  # canonical pair-table judgements (enums.py)
# 5b supplement 9: a finding the clique rule leaves single is attached to a group when it qualifies with a member and
# their summary closeness is at least this (the "attach" row of the pair table; its note gives the closeness).
# Chosen on 22 saved runs: all 17 attachments at >= 0.6 were one defect split in two except one borderline pair
# (DVNA run 6 left the md5 reset token as 5.1 and 5.2; dev/p9/chain-attach-20261201.md)
ATTACH_MIN = 0.6
ATTACH_RE = re.compile(r"summary closeness ([01]\.\d+)")
# Report-format patterns: Japanese and English report text (English labels from scripts/report_i18n.py s5.*).
# End of the fix-explanation block (5.N sub-headings of assets/templates/ja/report_template_details.md and
# assets/templates/en/report_template_details.md; not every bold-only line ends it)
LABELS = (
    "概要|実害の有無|わかりやすい解説|技術的詳細解説|該当コード|攻撃シナリオ"
    "|推奨される修正|修正案の監査レビュー|CVSS|判定記録"
    # New S1-3 blocks. The block ends here, so the other number is still required in the fix explanation itself
    "|元の処理の意図と、修正による挙動の変化|設計方針に従えない場合の代替案"
    # New block right after the fix explanation. It also ends here (the other number is required in the
    # fix explanation itself)
    "|修正後に残るリスクと別経路"
    # English report labels (same blocks)
    "|Summary|Plain-language explanation|Technical details|Affected code|Problems in the affected code"
    "|Attack scenario|Recommended fix|Audit review of the proposed fix|Judgement record"
    "|Intent of the original code and behavior change caused by the fix"
    "|Alternatives when the design policy cannot be followed|Residual risk and other paths after the fix"
)
EXPL = ("**修正内容の解説", "**Explanation of the fix")  # fix-explanation label (report text)
FIX = ("**推奨される修正", "**Recommended fix")  # recommended-fix label (report text)
EXPL_RE = "修正内容の解説|Explanation of the fix"
# Code-fence line (CommonMark): 0-3 leading spaces + 3 or more of the same character (` or ~) + rest
FENCE = re.compile(r"( {0,3})(`{3,}|~{3,})(.*)$")


def fence_step(ln, open_):
    """Decide code-fence opening/closing line by line per CommonMark.
    open_ is the open fence's (character, count), or None outside. Returns (is this a fence line, next open_).
    Open: 0-3 leading spaces + ``` or ~~~ (3 or more) + optional info string (no ` in a ``` info string).
    Close: the opening character, the same count or more, then only spaces (at most 3 leading spaces).
    Lines inside a fence that do not close it (``` inside ````, a diff context line " ```", ``` inside ~~~,
    a ``` shorter than the opening) are content. Outside a fence, " ```" (one space) opens one"""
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


def derive(nodes, ok):
    nodes, out = set(nodes), []
    while True:
        merged = False
        seen = set()
        for n in sorted(nodes):
            if n in seen:
                continue
            st, comp = [n], set()
            while st:
                x = st.pop()
                if x not in comp:
                    comp.add(x)
                    st += [y for y in nodes if y != x and ok(x, y)]
            seen |= comp
            if len(comp) < 2:
                continue
            adj = {x: {y for y in comp if y != x and ok(x, y)} for x in comp}
            cl = []

            def bk(r, p, x):  # Bron-Kerbosch (with pivot)
                if not p and not x:
                    cl.append(r)
                    return
                u = max(p | x, key=lambda v: len(adj[v] & p))
                for v in sorted(p - adj[u]):
                    bk(r | {v}, p & adj[v], x & adj[v])
                    p = p - {v}
                    x = x | {v}

            bk(frozenset(), set(comp), set())
            k = max(len(c) for c in cl)
            top = [c for c in cl if len(c) == k]
            if k < 2:
                continue
            taken = (
                set()
            )  # among tied sets sharing a node, take the one whose ascending ID list is lexicographically smallest
            for c in sorted(top, key=sorted):
                if not (c & taken):
                    out.append(frozenset(c))
                    taken |= c
                    merged = True
        nodes -= set().union(*out) if out else set()
        if not merged:
            return out


def numkey(s):  # 5.2 < 5.10
    return [int(x) for x in re.findall(r"\d+", s)]


def mentions(report, cuts, label="chain-cut"):
    """For chain-cut (or same-location) pairs {(A, B): [pairs]}, whether both fix-explanation blocks
    contain the other final number. Returns (list of missing mentions, list of structure errors)"""
    try:
        lines = open(report, encoding="utf-8").read().split("\n")
    except (OSError, UnicodeDecodeError) as e:
        return [], [str(e)]
    sec, dup, cur, blk, fence = {}, set(), None, False, None
    for ln in lines:
        s = ln.strip()
        isfence, fence = fence_step(ln, fence)  # open/close per CommonMark (fence_step)
        if isfence:
            pass
        elif not fence and re.match(r"#{1,3} ", s):  # a heading ends the section and the block
            m = re.match(rf"### (\d+(?:\.\d+)+){NOTAIL}", s)
            cur, blk = m.group(1) if m else None, False
            if cur in sec:
                dup.add(cur)
            elif cur:
                sec[cur] = None
            continue
        elif not fence and cur and s.startswith(EXPL):
            blk, sec[cur] = True, sec[cur] or ""  # text on the same line counts too
        elif not fence and re.match(rf"\*\*({LABELS})", s):  # up to the next section label
            blk = False
        if blk and cur:
            sec[cur] += ln + "\n"
    miss, err = [], []
    for (a, b), ps in sorted(cuts.items(), key=lambda kv: list(map(numkey, kv[0]))):
        for x, y in ((a, b), (b, a)):
            if x not in sec or x in dup:
                err.append(f"### {x} heading {'duplicated' if x in dup else 'missing'}")
            elif sec[x] is None:
                err.append(f"### {x} has no **修正内容の解説** (fix explanation)")
            elif not re.search(rf"(?<![0-9A-Za-z.]){re.escape(y)}{NOTAIL}", sec[x]):
                miss.append(
                    f"{label} {a}<->{b} ({', '.join(ps)}): the fix explanation of {x} does not mention {y}"
                )
    return miss, sorted(set(err))


# Report text (the 5c(c) note is written in the report's Japanese wording)
NOTE5C = re.compile(
    r"\((5\.\d+)の修正案に統合済み。本diffは単独で適用する場合の参考\)"
    # English report (report_i18n bf.note; the same wording as references/pipeline/finding-5c.md 5c(c))
    r"|\(Merged into the proposed fix of (5\.\d+)\. This diff is "
    r"for reference when applied on its own\)"
)
# lines that look like the note, including wording variants
NOTELIKE = re.compile(r"\(5\.\d+の[^()]*統合済み|\([Mm]erged into [^()]*5\.\d+")
MERGED = ("統合済み", "Merged into", "merged into")  # words of a note with the wrong wording or position
NOTE_EN = "(Merged into the proposed fix of {n}. This diff is for reference when applied on its own)"
NM = " (exclude findings not taken into the merge with --not-merged)"


def notes5c(report, base=None, notmerged=()):
    """Check the 5c(c) notes. Returns (list of base findings, number checked, NG list, WARN list,
    structure-error list, message when skipped). The base list is empty when nothing was checked"""
    try:
        with open(report, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
    except (OSError, UnicodeDecodeError) as e:
        return [], 0, [], [], [str(e)], None
    sec, dup, cur, blk, fence = {}, set(), None, False, None
    for ln in lines:
        s = ln.strip()
        isfence, fence = fence_step(ln, fence)  # open/close per CommonMark (fence_step)
        if isfence:
            if blk:
                sec[cur]["fix"].append(("F", s))
            continue
        if fence:
            if blk:
                sec[cur]["fix"].append(("C", s))
            continue
        if re.match(r"#{1,3} ", s):
            m = re.match(rf"### (5\.\d+){NOTAIL}", s)
            cur, blk = (m.group(1) if m else None), False
            if cur in sec:
                dup.add(cur)
            elif cur:
                sec[cur] = {"fix": None, "base": False}
            continue
        if not cur:
            continue
        if s.startswith(FIX):
            blk, sec[cur]["fix"] = True, sec[cur]["fix"] or []
            continue
        if re.match(rf"\*\*({EXPL_RE}|{LABELS})", s):
            blk = False
        if s.startswith("|") and (  # report text (ja / en)
            ("検証方式" in s and "5c合成" in s)
            or ("Verification method" in s and re.search(r"5c compos(?:ite|ition)", s))
        ):
            sec[cur]["base"] = True
        if blk:
            sec[cur]["fix"].append(("T", s))
            sec[cur]["base"] |= "合成した統合版" in s  # report text
    err = [f"### {x} heading duplicated" for x in sorted(dup, key=numkey)]
    err += [f"### {b} heading missing (--base)" for b in base or () if b not in sec]
    warn = [
        f"{x}: --not-merged number is not in section 5" for x in notmerged or () if x not in sec
    ]
    if err:
        return [], 0, [], warn, err, None
    noted = {  # sections whose recommended fix has a note-like line (not base candidates)
        x for x in sec if any(NOTELIKE.match(t) for _, t in sec[x]["fix"] or [])
    }
    found = [x for x in sorted(sec, key=numkey) if sec[x]["base"] and x not in noted]
    bases = list(base) if base else found
    if not bases:
        if noted:
            warn.append("notes exist but the base finding cannot be identified; specify --base 5.N")
            return [], 0, [], warn, [], None
        return [], 0, [], warn, [], "SKIP: no 5c base finding (check skipped)"
    if len(bases) > 1 and not base:
        warn.append(
            f"several base findings found ({', '.join(bases)}); specify --base 5.N"
        )
        return [], 0, [], warn, [], None
    warn += [
        f"{x}: the base finding's recommended fix has a merged note (self-reference)"
        for x in bases
        if x in noted
    ]
    ng, n = [], 0
    for x in sorted(sec, key=numkey):
        fix = sec[x]["fix"]
        if x in bases:
            continue
        free = x in (notmerged or ())
        n += not free
        idx = [i for i, (k, _) in enumerate(fix or []) if k == "F"]
        # the run of lines starting with "(" at the end of the last code block, and the line after the closing fence
        cand = []
        if len(idx) >= 2:
            inner = [t for _, t in fix[idx[-2] + 1 : idx[-1]] if t]
            after = [t for _, t in fix[idx[-1] + 1 :] if t]
            while inner and inner[-1].startswith("("):
                cand.append(inner.pop())
            cand += after[:1]
        hit = [m.group(1) or m.group(2) for m in map(NOTE5C.fullmatch, cand) if m]
        if hit:
            if hit[0] not in bases:
                ng.append(
                    f"{x}: 5c(c) note number {hit[0]} differs from the base finding ({', '.join(bases)})"
                )
        elif free:
            continue
        elif fix is None or len(idx) < 2:
            ng.append(f"{x}: the recommended fix has no diff{NM}")
        elif any(w in t for _, t in fix for w in MERGED):
            ng.append(
                f"{x}: 5c(c) note wording or position differs from the required form (last line of the diff"
                f" or the line right after it: \"({bases[0]}の修正案に統合済み。本diffは単独で適用する場合の参考)\""
                f" in a Japanese report, \"{NOTE_EN.format(n=bases[0])}\" in an English report)"
            )
        else:
            ng.append(f"{x}: no 5c(c) note right after the diff in the recommended fix{NM}")
    if not n:
        warn.append("5c(c) note: 0 findings to check")
    return bases, n, ng, warn, [], None


SAME_MANY = 20  # above this many same-location pairs (of final numbers), print how to condense them


def spans(file_line):
    """{file: set of lines} from a `file/line` string (5b-supplement expansion: "6,9-14" is 6 and 9-14,
    a single N is N). Non-numeric parts (whole file, various, -) have no range"""
    out = {}
    for f, spec in re.findall(
        r"([^\s,:;、（）()]+?)\s*:\s*(\d+(?:\s*-\s*\d+)?(?:\s*,\s*\d+(?:\s*-\s*\d+)?)*)",
        str(file_line or ""),
    ):
        for part in re.split(r"\s*,\s*", spec):
            a, _, b = part.partition("-")
            lo, hi = int(a), int(b or a)
            if lo <= hi:
                out.setdefault(f, set()).update(range(lo, hi + 1))
    return out


def overlaps(x, y):
    """5b-supplement overlap: at least one shared line in the same file name, and at least half of the
    longer range. Returns (file, set of shared lines) for the overlapping file, or None"""
    for f in sorted(set(x) & set(y)):
        sh = x[f] & y[f]
        if sh and 2 * len(sh) >= max(len(x[f]), len(y[f])):
            return f, sh
    return None


def compact(lines):
    """A set of lines in the form "3-5,9\""""
    out, xs = [], sorted(lines)
    for v in xs:
        if out and v == out[-1][1] + 1:
            out[-1][1] = v
        else:
            out.append([v, v])
    return ",".join(f"{a}" if a == b else f"{a}-{b}" for a, b in out)


def load_findings(path, known):
    """{temp ID: {file: set of lines}} from findings-log.jsonl. The ID is one of tmp_id / tmp / temp_id,
    using the form that matches a mapping ID (as is, hyphens removed, hyphens replaced by ".").
    For rows with the same ID, the last row with file_line (or file/line) wins. (result, unreadable rows)"""
    out, bad = {}, 0
    with open(path, encoding="utf-8-sig") as fh:
        for ln in fh:
            if not ln.strip():
                continue
            try:
                o = json.loads(ln)
            except ValueError:
                bad += 1
                continue
            if not isinstance(o, dict):
                bad += 1
                continue
            raw = next((o[k] for k in ("tmp_id", "tmp", "temp_id") if o.get(k)), None)
            fl = o.get("file_line") or o.get("file/line")
            if raw is None or not fl:
                continue
            raw = str(raw)
            for c in (raw, re.sub(f"[{DASH}]", "", raw), re.sub(f"[{DASH}]", ".", raw)):
                if c in known:
                    out[c] = spans(fl)
                    break
    return out, bad


def main(
    path,
    tsv=None,
    report=None,
    unwritten=None,
    base=None,
    notmerged=None,
    findings=None,
    emit_same=False,
):
    if report and not tsv:
        print("ERROR: --report requires the temp-ID mapping TSV (2nd argument)")
        return 2
    if (base or notmerged) and not report:
        print("ERROR: --base / --not-merged require --report")
        return 2
    if unwritten is not None and not tsv:
        print("ERROR: --unwritten requires the temp-ID mapping TSV (2nd argument)")
        return 2
    if (findings or emit_same) and not tsv:
        print("ERROR: --findings / --emit-same require the temp-ID mapping TSV (2nd argument)")
        return 2
    if emit_same and not findings:
        print("ERROR: --emit-same requires --findings")
        return 2
    try:
        lines = open(path, encoding="utf-8").read().split("\n")
    except (OSError, UnicodeDecodeError) as e:
        print("ERROR:", e)
        return 2
    pairs, groups, bad, warn, sloc, att = {}, {}, [], [], {}, []
    for i, l in enumerate(lines, 1):
        if not l.strip().startswith("|"):
            continue
        if re.fullmatch(r"[|\-: ]+", l.strip()):
            continue
        c = [x.strip() for x in l.strip().strip("|").split("|")]
        m = re.fullmatch(rf"([\w.]+)[{DASH}]([\w.]+)", c[0]) if c else None
        j = canon(c[2]) if len(c) >= 3 else None  # legacy Japanese values are accepted (enums.py)
        if len(c) >= 3 and m and j in JUDGE:
            k = frozenset(m.groups())
            if k in pairs:
                bad.append(f"L{i}: duplicate pair {c[0]}")
            pairs[k] = j
            if j == "attach":
                att.append((k, c[0], c[3] if len(c) >= 4 else ""))
        elif len(c) >= 3 and m and j == "same-location":  # 5b supplement 4 reference table
            k = frozenset(m.groups())
            if k in sloc:
                bad.append(f"L{i}: duplicate same-location pair {c[0]}")
            if not re.search(r"\S+:\d+", c[1]):
                bad.append(f"L{i}: same-location 2nd column is not \"file:line\": {c[1][:40]}")
            sloc[k] = c[0]
        elif len(c) >= 2 and re.fullmatch(r"F\d+", c[0]):
            if c[0] in groups:
                bad.append(f"L{i}: duplicate group key {c[0]}")
            groups[c[0]] = frozenset(c[1].split("+"))
        elif (
            len(c) >= 3
            and (
                any(d in c[0] for d in DASH)
                or re.match("統合|非統合|連鎖切断|merge|no-merge|chain-cut", c[2])
            )
            and c[0] not in ("ペア", "Pair")
        ):
            warn.append(f"L{i}: ignored a row that could not be parsed: {l.strip()[:50]}")
    if not pairs and not sloc:
        bad.append("0 pair rows (empty table or format mismatch)")
    ok = lambda a, b: pairs.get(frozenset((a, b))) in ("merge", "chain-cut", "attach")
    nodes = {x for p in pairs for x in p} | {x for g in groups.values() for x in g}
    want, have = set(derive(nodes, ok)), set(groups.values())
    # 5b supplement 9: each "attach" row adds a single of the clique derivation to the group of the other side
    attached = {}
    for p, raw, note in att:
        a, b = sorted(p)
        ga = [g for g in want if a in g]
        gb = [g for g in want if b in g]
        if bool(ga) == bool(gb):
            bad.append(f"{raw}: attach needs one side single and the other in a group of the clique rule")
            continue
        s, g = (b, ga[0]) if ga else (a, gb[0])
        mm = ATTACH_RE.search(note)
        if not mm or float(mm.group(1)) < ATTACH_MIN:
            bad.append(f"{raw}: attach needs \"summary closeness X\" with X >= {ATTACH_MIN} in the note")
        if s in attached:
            bad.append(f"{raw}: {s} is attached more than once")
            continue
        attached[s] = g
    for s, g in attached.items():
        want = {(x | {s}) if x == g else x for x in want}
    att_nodes = set(attached)
    for n, g in groups.items():
        miss = [
            tuple(sorted(p))
            for p in itertools.combinations(sorted(g - att_nodes), 2)
            if pairs.get(frozenset(p)) != "merge"
        ]
        if miss:
            bad.append(f"{n}: not every pair is \"merge\" (chain): {miss}")
    for p, v in pairs.items():
        same = any(p <= g for g in have)
        if v in ("merge", "attach") and not same:
            bad.append(f"{sorted(p)}: {v} but in different groups")
        if v == "chain-cut" and same and not (p & att_nodes):
            bad.append(f"{sorted(p)}: chain-cut but in the same group")
    for p, raw in sloc.items():
        if p in pairs:
            bad.append(
                f"{raw}: a same-location row has a pair judged {pairs[p]} in the pair table"
                " (same-location is for pairs without a shared CWE; a pair with a shared CWE that"
                " satisfies the overlap becomes merge or chain-cut in 5b)"
            )
    if want != have:
        bad.append(
            f"groups do not match the rule's derivation: expected {sorted(map(sorted, want))}"
            f" actual {sorted(map(sorted, have))}"
        )
    if tsv:
        try:
            rows = [
                ln.split("\t")
                for ln in open(tsv, encoding="utf-8").read().split("\n")
                if ln.strip()
            ]
        except (OSError, UnicodeDecodeError) as e:
            print("ERROR:", e)
            return 2
        fin, cuts, skipped, skipcut = {}, {}, 0, []
        for r in rows[1:] if rows and rows[0][0] == "temp_id" else rows:
            if len(r) >= 2:
                fin.setdefault(r[0], set()).add(r[1])
        for t, v in sorted(fin.items()):
            if len(v) > 1:
                bad.append(f"{t}: temp ID maps to several final numbers: {sorted(v)}")
        pids = {x for p in pairs for x in p}
        for u in sorted(set(unwritten or ())):
            if u not in pids:
                warn.append(f"{u}: --unwritten ID is not in the pair table")
            if u in fin:
                warn.append(
                    f"{u}: --unwritten ID is in the mapping"
                    " (remove it from the mapping, or drop it from the option)"
                )
        for p, v in pairs.items():
            a, b = sorted(p)
            fa, fb = fin.get(a), fin.get(b)
            if fa is None or fb is None:
                if unwritten and {x for x in p if x not in fin} <= set(unwritten):
                    skipped += 1  # excluded only if every ID missing from the mapping is an unwritten item
                    if v == "chain-cut":  # the mutual mention is checked by a person in section 7 and the other 5.N
                        skipcut.append(f"{a}-{b}")
                else:
                    warn.append(f"{a}-{b}: temp ID not in the mapping")
                continue
            if v in ("merge", "attach") and not (fa & fb):
                bad.append(f"{a}-{b}: {v} but different final numbers")
            if v not in ("merge", "attach") and (fa & fb):
                if not (v == "chain-cut" and p & att_nodes):  # a pair of an attached single (5b supplement 9)
                    bad.append(f"{a}-{b}: {v} but merged into the same final number")
            elif v == "chain-cut" and len(fa) == len(fb) == 1:  # between different final numbers
                k = tuple(sorted(fa | fb, key=numkey))
                cuts.setdefault(k, []).append(f"{a}-{b}")
        sames = {}  # same-location pairs (between different final numbers)
        for p in sloc:
            a, b = sorted(p)
            fa, fb = fin.get(a), fin.get(b)
            if fa is None or fb is None:
                if not (unwritten and {x for x in p if x not in fin} <= set(unwritten)):
                    warn.append(f"{a}-{b}: same-location temp ID not in the mapping")
                continue
            if fa & fb:
                bad.append(f"{a}-{b}: same-location but merged into the same final number")
            elif len(fa) == len(fb) == 1:
                k = tuple(sorted(fa | fb, key=numkey))
                sames.setdefault(k, []).append(f"{a}-{b}")
        if findings:  # find the 5b supplement 4 pairs from file/line in findings-log.jsonl
            try:
                loc, unread = load_findings(findings, set(fin))
            except (OSError, UnicodeDecodeError) as e:
                print("ERROR:", e)
                return 2
            want_s = {}
            for a, b in itertools.combinations(sorted(loc), 2):
                p, fa, fb = frozenset((a, b)), fin[a], fin[b]
                hit = overlaps(loc[a], loc[b])
                if hit and p not in pairs and not (fa & fb):
                    want_s[p] = f"{hit[0]}:{compact(hit[1])}"
            lost = sorted(set(want_s) - set(sloc), key=sorted)
            extra = [p for p in sloc if p not in want_s and all(x in loc for x in p)]
            for p in lost:
                bad.append(
                    f"{'-'.join(sorted(p))}: missed same-location pair (findings file/line overlap at"
                    f" {want_s[p]}, and 5b neither merged nor chain-cut it)"
                )
            for p in sorted(extra, key=sorted):
                warn.append(
                    f"{sloc[p]}: same-location row, but the findings file/line do not overlap"
                )
            nr = len(set(fin) - set(loc))
            if unread or nr:
                warn.append(
                    f"findings: {unread} row(s) with unreadable file/line; {nr} temp ID(s) of the"
                    " mapping not in findings (not compared)"
                )
            fins = {
                tuple(sorted(fin[a] | fin[b], key=numkey))
                for a, b in map(sorted, want_s)
            }
            if len(fins) > SAME_MANY:
                warn.append(
                    f"{len(fins)} same-location pairs (of final numbers), more than {SAME_MANY}: paste the"
                    " --emit-same output as the reference table as is; the fix explanation may list the"
                    " other numbers in one sentence (5b supplement 4)"
                )
            if emit_same:
                print("| Pair | Overlapping location | Decision |\n| --- | --- | --- |")
                for p in sorted(want_s, key=sorted):
                    print(f"| {'-'.join(sorted(p))} | {want_s[p]} | same-location |")
        if report:
            miss, err = mentions(report, cuts)
            if not err and sames:
                m2, err = mentions(report, sames, "same-location")
                miss += m2
            if err:
                print("\n".join("ERROR: report structure: " + x for x in err))
                return 2
            bad += miss
            bases, n5c, ng5c, w5c, err, skip = notes5c(report, base, notmerged)
            if err:
                print("\n".join("ERROR: report structure: " + x for x in err))
                return 2
            bad, warn = bad + ng5c, warn + w5c
    for w in warn:
        print("WARN:", w)
    if unwritten is not None and tsv:
        cut = f"; {len(skipcut)} of them chain-cut" if skipped else ""
        cut += f": {', '.join(skipcut)}" if skipcut else ""
        print(f"(excluded as unwritten items: {skipped} pair(s){cut})")
    print(
        "\n".join("NG: " + b for b in bad)
        or "OK: every group is a clique and matches the derivation (table consistency only;"
        " shared CWEs not verified)"
    )
    if report and not bad:
        print(f"OK: {len(cuts)} chain-cut pair(s) mention each other in the fix explanation (both ways)")
        if sloc:
            print(
                f"OK: {len(sames)} same-location pair(s) mention each other in the fix explanation (both ways)"
            )
    if report and skip:
        print(skip)
    elif report and bases and n5c and not bad:
        print(f"OK: 5c(c) notes present (base {', '.join(bases)}, {n5c} finding(s))")
    return 1 if bad else 0


def self_test():
    """Built-in self-test: valid cases are all OK (rc0), broken cases all NG (rc1), input errors rc2."""
    import os
    import random
    import tempfile
    import time

    def tbl(edges, groups, cut=()):
        c = {frozenset(e) for e in cut}
        t = "".join(
            f"| {a}-{b} | x | {'連鎖切断' if frozenset((a, b)) in c else '統合'} |\n"
            for a, b in edges
        )
        return t + "".join(
            f"| F{i} | {'+'.join(g)} |\n" for i, g in enumerate(groups, 1)
        )

    tri = [("A", "B"), ("A", "C"), ("B", "C")]
    tri2 = [("D", "E"), ("D", "F"), ("E", "F")]
    allcut = lambda e: e
    cases = [
        (
            "two_triangles_bridge_ok",
            tbl(
                tri + tri2 + [("C", "D")],
                [("A", "B", "C"), ("D", "E", "F")],
                cut=[("C", "D")],
            ),
            0,
        ),
        (
            "chain_tiebreak_ok",
            tbl([("A", "B"), ("B", "C")], [("A", "B")], cut=[("B", "C")]),
            0,
        ),
        (
            "chain_all_cut_ng",
            tbl([("A", "B"), ("B", "C")], [], cut=[("A", "B"), ("B", "C")]),
            1,
        ),
        (
            "bowtie_tiebreak_ok",
            tbl(
                tri + [("C", "D"), ("C", "E"), ("D", "E")],
                [("A", "B", "C"), ("D", "E")],
                cut=[("C", "D"), ("C", "E")],
            ),
            0,
        ),
        (
            "bowtie_none_ng",
            tbl(
                tri + [("C", "D"), ("C", "E"), ("D", "E")],
                [],
                cut=tri + [("C", "D"), ("C", "E"), ("D", "E")],
            ),
            1,
        ),
        (
            "triangle_tail_ok",
            tbl(tri + [("C", "D")], [("A", "B", "C")], cut=[("C", "D")]),
            0,
        ),
        (
            "two_triangles_bridge_overmerge",
            tbl(tri + tri2 + [("C", "D")], [("A", "B", "C", "D", "E", "F")]),
            1,
        ),
        (
            "two_triangles_bridge_undermerge",
            tbl(tri + tri2 + [("C", "D")], [], cut=tri + tri2 + [("C", "D")]),
            1,
        ),
        ("chain_merged", tbl([("A", "B"), ("B", "C")], [("A", "B", "C")]), 1),
        ("empty_table", "| ペア | 共有CWE | 判定 |\n|---|---|---|\n", 1),
        ("annotated_verdict", "| X-Y | 1 | 統合（SQLi） |\n", 1),
        ("dup_group_key", "| X-Y | 1 | 統合 |\n| F1 | X+Y |\n| F1 | X+Y |\n", 1),
        (
            "hyphen_id_warn_ok",
            "| A-1-B-2 | 79 | 統合 |\n| X-Y | 1 | 統合 |\n| F1 | X+Y |\n",
            0,
        ),
        # 5b supplement 4: same-location reference table (not used to derive groups)
        (
            "same_ok",
            tbl([("A", "B")], [("A", "B")]) + "| A-C | a.js:1-3 | 同一箇所 |\n",
            0,
        ),
        ("same_only_ok", "| A-C | a.js:1-3, b.js:4 | 同一箇所 |\n", 0),
        # 5b supplement 9: a single of the clique rule attached to a group (attach row, closeness >= ATTACH_MIN)
        (
            "attach_ok",
            "| A-B | 640 | merge | x |\n| A-C | 330 | attach | y; attached to F1 (summary closeness 0.61) |\n"
            "| F1 | A+B+C |\n",
            0,
        ),
        (
            "attach_low",
            "| A-B | 640 | merge | x |\n| A-C | 330 | attach | y (summary closeness 0.55) |\n| F1 | A+B+C |\n",
            1,
        ),
        ("attach_no_note", "| A-B | 640 | merge | x |\n| A-C | 330 | attach |\n| F1 | A+B+C |\n", 1),
        (
            "attach_not_applied",
            "| A-B | 640 | merge | x |\n| A-C | 330 | attach | summary closeness 0.7 |\n| F1 | A+B |\n",
            1,
        ),
        (
            "attach_cut_member_ok",
            "| A-B | 640 | merge | x |\n| A-D | 640 | merge | x |\n| B-D | 640 | merge | x |\n"
            "| A-S | 330 | attach | summary closeness 0.7 |\n| B-S | 330 | chain-cut | z |\n| F1 | A+B+D+S |\n",
            0,
        ),
        ("attach_both_grouped", "| A-B | 640 | attach | summary closeness 0.7 |\n| F1 | A+B |\n", 1),
        ("same_dup", "| A-C | a.js:1 | 同一箇所 |\n| C-A | a.js:1 | 同一箇所 |\n", 1),
        ("same_no_location", "| A-C | 全体 | 同一箇所 |\n", 1),
        (
            "same_but_merged",
            tbl([("A", "B")], [("A", "B")]) + "| A-B | a.js:1 | 同一箇所 |\n",
            1,
        ),
        (
            "same_but_cut",
            tbl([("A", "B"), ("B", "C")], [("A", "B")], cut=[("B", "C")])
            + "| B-C | a.js:1 | 同一箇所 |\n",
            1,
        ),
        # canonical (English) judgement values and the English header are read the same way
        (
            "canonical_values_ok",
            "| Pair | Shared CWE | Decision |\n| --- | --- | --- |\n"
            "| A-B | 89 | merge |\n| B-C | 89 | chain-cut |\n| A-D | 1 | no-merge |\n"
            "| A-E | a.js:1 | same-location |\n| F1 | A+B |\n",
            0,
        ),
        ("canonical_chain_merged", "| A-B | x | merge |\n| B-C | x | merge |\n| F1 | A+B+C |\n", 1),
        ("canonical_empty_table", "| Pair | Shared CWE | Decision |\n|---|---|---|\n", 1),
        (
            "english_same_table_ok",
            "| Pair | Shared CWE | Decision |\n| --- | --- | --- |\n| A-B | 89 | merge |\n| F1 | A+B |\n\n"
            "| Pair | Overlapping location | Decision |\n| --- | --- | --- |\n| A-C | a.js:1-3 | same-location |\n",
            0,
        ),
        ("canonical_annotated", "| X-Y | 1 | merge (SQLi) |\n", 1),
        ("mixed_values_ok", "| A-B | 89 | 統合 |\n| B-C | 89 | chain-cut |\n| F1 | A+B |\n", 0),
    ]
    fails = 0
    d = tempfile.mkdtemp()
    for name, text, exp in cases:
        p = os.path.join(d, name + ".md")
        open(p, "w", encoding="utf-8").write(text)
        import contextlib
        import io

        with contextlib.redirect_stdout(io.StringIO()):
            rc = main(p)
        ok = rc == exp
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    tp = os.path.join(d, "t.md")
    open(tp, "w", encoding="utf-8").write(
        tbl([("A", "B"), ("B", "C")], [("A", "B")], cut=[("B", "C")])
    )
    for name, tsv, exp in [
        ("mapping_ok", "A\t5.1\nB\t5.1\nC\t5.2\n", 0),
        ("mapping_overmerge", "A\t5.1\nB\t5.1\nC\t5.1\n", 1),
        ("mapping_split", "A\t5.1\nB\t5.2\nC\t5.3\n", 1),
        ("mapping_multi", "A\t5.1\nA\t5.2\nB\t5.1\nC\t5.3\n", 1),
    ]:
        mp = os.path.join(d, name + ".tsv")
        open(mp, "w", encoding="utf-8").write("temp_id\tfinal_number\twork_id\n" + tsv)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = main(tp, mp)
        ok = rc == exp
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    # --report: chain-cut B-C (5.1<->5.2), the other number in both fix explanations
    rep = (
        "## 5. 指摘詳細\n\n### 5.1 [High] a\n\n**修正内容の解説**\n\n"
        "相手は認証の欠如（[5.2](#52-x)）。\n\n**修正案の監査レビュー**\n\n5.2も見た。\n\n"
        "### 5.2 [High] b\n\n**修正内容の解説**\n\n```\n**x**\n```\n**併用時**\n\n相手は5.1。\n"
        "\n## 6. リスク分析\n"
    )
    mok = os.path.join(d, "mapping_ok.tsv")
    inl = rep.replace("**修正内容の解説**\n\n`", "**修正内容の解説**: 相手は5.1\n\n`")
    nb = rep.replace(
        "相手は5.1。\n",
        "相手の説明。\n\n**元の処理の意図と、修正による挙動の変化**\n\n- 修正による挙動の変化: 5.1と連動\n"
        "\n**設計方針に従えない場合の代替案**\n\n| 案 | 内容 |\n| --- | --- |\n| 1 | 5.1 |\n",
    )
    # the new block right after the fix explanation ("修正後に残るリスクと別経路") also ends the block
    nr = rep.replace(
        "相手は5.1。\n",
        "相手の説明。\n\n**修正後に残るリスクと別経路**\n\n- 別経路: 5.1と同じ入力から到達できる（`a.js:1`）\n"
        "\n**元の処理の意図と、修正による挙動の変化**\n\n- 修正による挙動の変化: なし\n",
    )
    # code fences (CommonMark): a fence before 5.1's explanation; a heading inside it does not end the section
    def fenced(*body):
        return rep.replace(
            "相手は認証の欠如", "\n".join(body) + "\n\n相手は認証の欠如", 1
        )

    h59 = "### 5.9 [Low] z"  # not a heading inside a fence (5.1's explanation does not end)
    fence_reports = [
        # " ```" (diff context line) inside ```` does not close; an odd count does not lose later headings
        ("report_fence_outer4", fenced("````diff", " ```", "-a", h59, "````")),
        ("report_fence_outer4_info", fenced("````diff", " ```js", h59, " ```", "````")),
        ("report_fence_tilde_mix", fenced("~~~diff", "```", h59, "~~~")),
        ("report_fence_backtick_mix", fenced("```diff", "~~~", h59, "```")),
        ("report_fence_short_close", fenced("````", "```", h59, "````")),
        ("report_fence_indent4", fenced("```", "    ```", h59, "```")),
        ("report_fence_info_after", fenced("```", "``` x", h59, "```")),
        ("report_fence_open_space1", fenced(" ```", h59, "   ```")),
    ]
    for name, text, tsv, exp in [
        ("report_ok", rep, mok, 0),
        *((n, t, mok, 0) for n, t in fence_reports),
        # " ```" (one space) outside a fence opens one; unclosed, the rest of the document is content (headings lost)
        ("report_fence_unclosed", fenced(" ```", "-a"), mok, 2),
        # inside ```, " ```" closes (CommonMark); later headings count as headings
        ("report_fence_closed_by_space1", fenced("```diff", " ```", h59), mok, 1),
        ("report_one_side", rep.replace("（[5.2](#52-x)）", "（5.21）"), mok, 1),
        ("report_prefix_only", rep.replace("相手は5.1。", "相手は5.10。"), mok, 1),
        ("report_inline", inl.replace("相手は5.1。", "なし。"), mok, 0),
        ("report_no_heading", rep.replace("### 5.2 [High] b", "5.2 b"), mok, 2),
        ("report_no_block", rep.replace("**修正内容の解説**\n\n`", "`"), mok, 2),
        ("report_without_tsv", rep, None, 2),
        # the S1-3 blocks are not part of the fix explanation: NG if the other number is only in a new block
        ("report_newblock_only_ng", nb, mok, 1),
        ("report_newblock_ok", nb.replace("相手の説明。", "相手は5.1。"), mok, 0),
        # NG if the other number is only in "修正後に残るリスクと別経路" (it is required in the explanation)
        ("report_residual_only_ng", nr, mok, 1),
        ("report_residual_ok", nr.replace("相手の説明。", "相手は5.1。"), mok, 0),
    ]:
        rp = os.path.join(d, name + ".md")
        open(rp, "w", encoding="utf-8").write(text)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = main(tp, tsv, rp)
        ok = rc == exp
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    # 5b supplement 4: mutual mention and final numbers of the same-location pair (A-C, 5.1<->5.2)
    ts = os.path.join(d, "same.md")
    with open(ts, "w", encoding="utf-8") as fh:
        fh.write(tbl([("A", "B")], [("A", "B")]) + "| A-C | a.js:1-3 | 同一箇所 |\n")
    m1 = os.path.join(d, "same_merged.tsv")
    with open(m1, "w", encoding="utf-8") as fh:
        fh.write("A\t5.1\nB\t5.1\nC\t5.1\n")
    mab = os.path.join(d, "same_ab.tsv")
    with open(mab, "w", encoding="utf-8") as fh:
        fh.write("A\t5.1\nB\t5.1\n")
    rp0, rp1 = (os.path.join(d, n + ".md") for n in ("report_ok", "report_one_side"))
    for name, args, exp, has in [
        ("same_report_ok", (ts, mok, rp0), 0, ["OK: 1 same-location pair(s)"]),
        ("same_report_one_side", (ts, mok, rp1), 1, ["same-location 5.1<->5.2 (A-C)"]),
        ("same_same_final", (ts, m1), 1, ["A-C: same-location but merged into the same final number"]),
        ("same_unknown_id", (ts, mab), 0, ["A-C: same-location temp ID not in the mapping"]),
    ]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(*args)
        ok = rc == exp and all(h in buf.getvalue() for h in has)
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")

    # --findings: find same-location pairs from file/line in findings-log.jsonl; a missed one is NG
    def fjson(path, rows):
        with open(path, "w", encoding="utf-8") as fh:
            for tid, fl in rows:
                fh.write(json.dumps({"tmp_id": tid, "file_line": fl}) + "\n")
        return path

    f_ok = fjson(
        os.path.join(d, "f_ok.jsonl"),
        [("A", "a.js:1-3"), ("B", "b.js:1"), ("C", "a.js:2-4")],
    )
    f_far = fjson(
        os.path.join(d, "f_far.jsonl"), [("A", "a.js:1-10"), ("C", "a.js:9-10")]
    )
    f_cut = fjson(  # B-C is chain-cut (in the pair table), so not a same-location candidate
        os.path.join(d, "f_cut.jsonl"),
        [("A", "z.js:1"), ("B", "a.js:1-3"), ("C", "a.js:1-3")],
    )
    tno = os.path.join(d, "same_none.md")
    with open(tno, "w", encoding="utf-8") as fh:
        fh.write(tbl([("A", "B")], [("A", "B")]))
    th = os.path.join(d, "same_dot.md")
    with open(th, "w", encoding="utf-8") as fh:
        fh.write("| R1.1-R2.1 | x.js:1 | 同一箇所 |\n")
    mh = os.path.join(d, "same_dot.tsv")
    with open(mh, "w", encoding="utf-8") as fh:
        fh.write("R1.1\t5.1\nR2.1\t5.2\n")
    f_h = fjson(os.path.join(d, "f_h.jsonl"), [("R1-1", "x.js:1"), ("R2-1", "x.js:1")])
    many = [f"M{i}" for i in range(22)]
    tm, mm = os.path.join(d, "many.md"), os.path.join(d, "many.tsv")
    with open(tm, "w", encoding="utf-8") as fh:
        fh.write(
            "".join(
                f"| {a}-{b} | m.js:1 | 同一箇所 |\n"
                for a, b in itertools.combinations(many, 2)
            )
        )
    with open(mm, "w", encoding="utf-8") as fh:
        fh.write("".join(f"{x}\t5.{i + 1}\n" for i, x in enumerate(many)))
    f_m = fjson(os.path.join(d, "f_m.jsonl"), [(x, "m.js:1") for x in many])
    for name, args, kw, exp, has in [
        ("findings_ok", (ts, mok), {"findings": f_ok}, 0, []),
        ("findings_lost", (tno, mok), {"findings": f_ok}, 1, ["A-C: missed same-location pair"]),
        (
            "findings_extra",
            (ts, mok),
            {"findings": f_far},
            0,
            ["the findings file/line do not overlap"],
        ),
        (
            "findings_emit",
            (tno, mok),
            {"findings": f_ok, "emit_same": True},
            1,
            ["| Pair | Overlapping location | Decision |", "| A-C | a.js:2-3 | same-location |"],
        ),
        ("findings_hyphen_id", (th, mh), {"findings": f_h}, 0, []),
        (
            "findings_hyphen_lost",
            (tno, mh),
            {"findings": f_h},
            1,
            ["R1.1-R2.1: missed same-location pair"],
        ),
        (
            "findings_missing_id",
            (ts, mok),
            {"findings": f_far},
            0,
            ["1 temp ID(s) of the mapping not in findings"],
        ),
        ("findings_cut_excluded", (tp, mok), {"findings": f_cut}, 0, []),
        ("findings_many", (tm, mm), {"findings": f_m}, 0, ["more than 20"]),
        ("findings_without_tsv", (ts,), {"findings": f_ok}, 2, []),
        ("emit_without_findings", (ts, mok), {"emit_same": True}, 2, []),
    ]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(*args, **kw)
        ok = rc == exp and all(h in buf.getvalue() for h in has)
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    # a table with only chain-cut rows prints no same-location line (output unchanged)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(tp, mok, rp0)
    ok = rc == 0 and "same-location" not in buf.getvalue()
    fails += not ok
    print(f"[{'PASS' if ok else 'FAIL'}] same_absent_unchanged: rc={rc} (expected 0)")
    # --unwritten: only the "temp ID not in the mapping" WARNs for unwritten items are suppressed
    nc = os.path.join(d, "no_c.tsv")
    with open(nc, "w", encoding="utf-8") as fh:
        fh.write("A\t5.1\nB\t5.1\n")
    t2 = os.path.join(d, "t2.md")
    with open(t2, "w", encoding="utf-8") as fh:
        fh.write(
            tbl(
                [("A", "B"), ("B", "C"), ("D", "E")],
                [("A", "B"), ("D", "E")],
                [("B", "C")],
            )
            + "| C-E | x | 非統合 |\n"
        )
    m2 = os.path.join(d, "t2.tsv")
    with open(m2, "w", encoding="utf-8") as fh:
        fh.write("A\t5.1\nB\t5.1\nD\t5.2\n")
    miss = "temp ID not in the mapping"
    for name, args, exp, has, hasnot in [
        ("unwritten_none", (tp, nc), 0, ["B-C: " + miss], ["unwritten items"]),
        (
            "unwritten_c_cut",
            (tp, nc, None, ["C"]),
            0,
            ["(excluded as unwritten items: 1 pair(s); 1 of them chain-cut: B-C)"],
            [miss],
        ),
        (
            "unwritten_other_kept",
            (t2, m2, None, ["C"]),
            0,
            ["D-E: " + miss, "C-E: " + miss, "excluded as unwritten items: 1 pair(s); 1 of them chain-cut: B-C)"],
            ["B-C: " + miss],
        ),
        (
            "unwritten_no_cut",
            (t2, m2, None, ["E"]),
            0,
            [
                "B-C: " + miss,
                "C-E: " + miss,
                "(excluded as unwritten items: 1 pair(s); 0 of them chain-cut)",
            ],
            ["D-E: " + miss],
        ),
        (
            "unwritten_unknown_id",
            (tp, nc, None, ["C", "Z"]),
            0,
            ["Z: --unwritten ID is not in the pair table", "unwritten items: 1 pair(s)"],
            [miss],
        ),
        (
            "unwritten_in_tsv",
            (tp, mok, None, ["C"]),
            0,
            ["C: --unwritten ID is in the mapping", "(excluded as unwritten items: 0 pair(s))"],
            ["of them chain-cut"],
        ),
        (
            "unwritten_report_ok",
            (tp, nc, rp0, ["C"]),
            0,
            ["OK: 0 chain-cut pair(s)", "unwritten items: 1 pair(s)"],
            [miss],
        ),
        (
            "unwritten_report_ng_kept",
            (tp, mok, rp1, ["C"]),
            1,
            ["unwritten items: 0 pair(s)", "does not mention 5.2"],
            [],
        ),
        ("unwritten_without_tsv", (tp, None, None, ["C"]), 2, [], []),
    ]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(*args)
        out = buf.getvalue()
        ok = (
            rc == exp
            and all(h in out for h in has)
            and not any(h in out for h in hasnot)
        )
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    # 5c(c) note: 5.1 is the base (5c合成 in the verification method); 5.2 right after the closing fence, 5.3 at the end inside the fence
    note = "(5.1の修正案に統合済み。本diffは単独で適用する場合の参考)"
    r5 = (
        "## 5. 指摘詳細\n\n### 5.1 [High] a\n\n**推奨される修正**\n\n"
        "全指摘の修正を合成した統合版である。\n\n```diff\n-a\n+b\n```\n\n"
        "**修正内容の解説**\n\n相手は5.2。\n\n**修正案の監査レビュー**\n\n"
        "| 検証方式 | 独立検証（5c合成diff） |\n\n"
        f"### 5.2 [High] b\n\n**推奨される修正**\n\n```diff\n-c\n+d\n```\n\n{note}\n\n"
        "**修正内容の解説**\n\n相手は5.1。\n\n"
        f"### 5.3 [Low] c\n\n**推奨される修正**\n\n```diff\n-e\n+f\n\n{note}\n"
        "(補足の1行)\n```\n\n**修正内容の解説**\n\nなし。\n\n## 6. リスク分析\n"
    )
    nob = r5.replace("合成した統合版", "x").replace("5c合成", "x")  # no hint of the base
    gone = r5.replace(f"\n\n{note}\n\n**", "\n\n**")  # 5.2's note removed
    n52 = r5.replace(f"\n{note}\n(", "\n(5.2の" + note[5:] + "\n(")  # wrong number in 5.3
    wide = r5.replace(f"{note}\n\n**", "（" + note[1:-1] + "）\n\n**")  # full-width parentheses
    other = r5.replace(f"\n{note}\n(", "\n(5.1に統合済み)\n(")
    first = gone.replace("```diff\n-c", f"{note}\n\n```diff\n-c")  # before the diff
    mid = r5.replace(f"\n{note}\n(補足の1行)\n", f"\n{note}\n+g\n")  # a diff line after it
    nodiff = r5.replace("```diff\n-c\n+d\n```", "要検討。")
    pos = "5c(c) note wording or position"
    fake = "合成した統合版にも含む。\n\n```diff\n-c"  # base hint in a non-base section
    audit = "\n\n**修正案の監査レビュー**\n\n| 検証方式 | 5c合成diff |\n\n"
    allm = r5.replace("5.1。\n\n", "5.1。" + audit)  # 5c合成 in every section's verification method
    allm = allm.replace("なし。\n\n", "なし。" + audit)
    two = gone.replace(f"\n{note}\n(", "\n(5.2の" + note[5:] + "\n(")  # 5.3 -> 5.2
    two = two.replace("5.1。\n\n", "5.1。" + audit)  # 5.1 and 5.2 are bases
    selfref = r5.replace("+b\n```\n\n", f"+b\n```\n\n{note}\n\n")
    inner = r5.replace("-c\n+d", "-c\n### 5.9 [Low] z\n## 6. x\n+d")  # inside the fence
    # a ```` diff with a context line " ```" (e.g. a README.md change); only ```` closes
    out4 = r5.replace("```diff\n-c\n+d\n```", "````diff\n-c\n ```\n+d\n````")
    # ``` inside a ~~~ diff does not close (5.2); likewise ~~~ inside ``` (5.3, note at the end inside the fence)
    tilde = r5.replace("```diff\n-c\n+d\n```", "~~~diff\n-c\n```\n+d\n~~~")
    tilde = tilde.replace("```diff\n-e", "```diff\n-e\n~~~")
    # a ``` shorter than the opening does not close
    short = r5.replace("```diff\n-c\n+d\n```", "````diff\n-c\n```\n+d\n````")
    multi, nob5, zero = "several base findings found (", "base finding cannot be identified", "0 findings"
    for name, text, kw, exp, has in [
        ("c5_ok", r5, {}, 0, ["OK: 5c(c) notes present (base 5.1, 2 finding(s))"]),
        ("c5_missing", gone, {}, 1, ["5.2: no 5c(c) note right after the diff"]),
        ("c5_wrong_number", n52, {}, 1, ["5.3: 5c(c) note number 5.2 differs from the base finding (5.1)"]),
        ("c5_no_base", nob.replace(note, "x"), {}, 0, ["SKIP: no 5c base finding"]),
        ("c5_wording_fullwidth", wide, {}, 1, ["5.2: " + pos]),
        ("c5_wording_other", other, {}, 1, ["5.3: " + pos]),
        ("c5_before_diff", first, {}, 1, ["5.2: " + pos]),
        ("c5_mid_fence", mid, {}, 1, ["5.3: " + pos]),
        ("c5_only_integrated", r5.replace("5c合成", "x"), {}, 0, ["base 5.1, 2 finding(s)"]),
        ("c5_base_opt", nob, {"base": ["5.1"]}, 0, ["base 5.1, 2 finding(s)"]),
        ("c5_base_opt_wrong", r5, {"base": ["5.2"]}, 1, ["5.1: no 5c(c) note", "number 5.1 differs"]),
        ("c5_base_opt_missing", r5, {"base": ["5.9"]}, 2, ["5.9 heading missing"]),
        ("c5_not_merged", gone, {"notmerged": ["5.2", "5.8"]}, 0, [", 1 finding(s)", "5.8: "]),
        ("c5_not_merged_num", n52, {"notmerged": ["5.3"]}, 1, ["number 5.2"]),
        ("c5_no_diff", nodiff, {}, 1, ["5.2: the recommended fix has no diff"]),
        ("c5_dup_heading", r5 + "### 5.2 [Low] d\n", {}, 2, ["5.2 heading duplicated"]),
        ("c5_fake_base_noted", r5.replace("```diff\n-c", fake), {}, 0, ["base 5.1, 2"]),
        ("c5_fake_base_missing", gone.replace("```diff\n-c", fake), {}, 0, [multi]),
        ("c5_all_marked", allm, {}, 0, ["OK: 5c(c) notes present (base 5.1, 2 finding(s))"]),
        ("c5_all_marked_no_note", allm.replace(note, "x"), {}, 0, [multi, "!OK: 5c"]),
        ("c5_multi_base", two, {}, 0, [multi + "5.1, 5.2)", "!OK: 5c"]),
        ("c5_multi_base_opt", two, {"base": ["5.1", "5.2"]}, 0, ["base 5.1, 5.2, 1"]),
        ("c5_notes_no_base", nob, {}, 0, [nob5, "!SKIP", "!OK: 5c"]),
        ("c5_zero", r5, {"notmerged": ["5.2", "5.3"]}, 0, [zero, "!OK: 5c"]),
        ("c5_self_ref_auto", selfref, {}, 0, [nob5]),
        ("c5_self_ref_opt", selfref, {"base": ["5.1"]}, 0, ["(self-reference)", "OK: 5c"]),
        ("c5_crlf", r5.replace("\n", "\r\n"), {}, 0, ["base 5.1, 2 finding(s)"]),
        ("c5_heading_in_fence", inner, {}, 0, ["base 5.1, 2 finding(s)"]),
        ("c5_fence_outer4_context", out4, {}, 0, ["OK: 5c(c) notes present (base 5.1, 2 finding(s))"]),
        ("c5_fence_tilde_mix", tilde, {}, 0, ["OK: 5c(c) notes present (base 5.1, 2 finding(s))"]),
        ("c5_fence_short_close", short, {}, 0, ["OK: 5c(c) notes present (base 5.1, 2 finding(s))"]),
        (
            "c5_fence_outer4_missing",
            out4.replace(f"\n\n{note}\n\n**", "\n\n**"),
            {},
            1,
            ["5.2: no 5c(c) note right after the diff"],
        ),
    ]:
        rp = os.path.join(d, name + ".md")
        with open(rp, "w", encoding="utf-8") as fh:
            fh.write(text)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(tp, mok, rp, None, kw.get("base"), kw.get("notmerged"))
        out = buf.getvalue()  # words starting with "!" must not be in the output
        ok = rc == exp and all(
            h[1:] not in out if h[0] == "!" else h in out for h in has
        )
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    # English report wording (report_i18n s5.* labels and bf.note): same checks as the Japanese cases
    def en(t):
        for a, b in (
            ("**修正内容の解説**", "**Explanation of the fix**"),
            ("**推奨される修正**", "**Recommended fix**"),
            ("**修正案の監査レビュー**", "**Audit review of the proposed fix**"),
            ("**修正後に残るリスクと別経路**", "**Residual risk and other paths after the fix**"),
            ("**元の処理の意図と、修正による挙動の変化**",
             "**Intent of the original code and behavior change caused by the fix**"),
            ("| 検証方式 | 独立検証（5c合成diff） |", "| Verification method | Independent verification (5c composite diff) |"),
            ("全指摘の修正を合成した統合版である。", "The fixes of all findings composed into one."),
            ("(5.1の修正案に統合済み。本diffは単独で適用する場合の参考)",
             "(Merged into the proposed fix of 5.1. This diff is for reference when applied on its own)"),
        ):
            t = t.replace(a, b)
        return t

    note_doc = "(Merged into the proposed fix of 5.1. This diff is a reference for applying it alone.)"
    for name, text, kw, exp, has in [
        ("en_report_ok", en(rep), None, 0, ["OK: 1 chain-cut pair(s)"]),
        ("en_report_one_side", en(rep).replace("（[5.2](#52-x)）", "（5.21）"), None, 1, ["does not mention 5.2"]),
        ("en_report_residual_only_ng", en(nr), None, 1, ["does not mention 5.1"]),
        ("en_report_no_block", en(rep).replace("**Explanation of the fix**\n\n`", "`"), None, 2, ["has no"]),
        ("en_c5_ok", en(r5), {}, 0, ["OK: 5c(c) notes present (base 5.1, 2 finding(s))"]),
        ("en_c5_old_doc_wording_ng", en(r5).replace(note.replace("5.1の修正案に統合済み。本diffは単独で適用する場合の参考",
                                                          "Merged into the proposed fix of 5.1. This diff is for "
                                                          "reference when applied on its own"), note_doc),
         {}, 1, ["5c(c) note wording or position"]),  # the old e2 wording is no longer accepted (one wording)
        ("en_c5_missing", en(gone), {}, 1, ["5.2: no 5c(c) note right after the diff"]),
        ("en_c5_wrong_number", en(n52).replace("(5.2の修正案に統合済み。本diffは単独で適用する場合の参考)",
                                               "(Merged into the proposed fix of 5.2. This diff is for reference"
                                               " when applied on its own)"),
         {}, 1, ["5.3: 5c(c) note number 5.2 differs"]),
        ("en_c5_wording_other", en(other).replace("(5.1に統合済み)", "(merged into 5.1)"), {}, 1,
         ["5.3: 5c(c) note wording or position", "Merged into the proposed fix of 5.1"]),
        ("en_c5_no_base", en(nob).replace("Independent verification (5c composite diff)", "x"), {}, 0,
         ["base finding cannot be identified"]),
    ]:
        rp = os.path.join(d, name + ".md")
        with open(rp, "w", encoding="utf-8") as fh:
            fh.write(text)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            if kw is None:
                rc = main(tp, mok, rp)
            else:
                rc = main(tp, mok, rp, None, kw.get("base"), kw.get("notmerged"))
        out = buf.getvalue()
        ok = rc == exp and all(h in out for h in has)
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={rc} (expected {exp})")
    rp5 = os.path.join(d, "c5_ok.md")
    import subprocess

    for name, extra, exp in [
        ("cli_unwritten_ok", ["--unwritten", "C, X"], 0),
        ("cli_unwritten_bad_id", ["--unwritten", "C-D"], 2),
        ("cli_unwritten_empty", ["--unwritten", ","], 2),
        ("cli_unwritten_no_value", ["--unwritten"], 2),
        ("cli_base_ok", ["--report", rp5, "--base", "5.1"], 0),
        ("cli_base_bad_id", ["--report", rp5, "--base", "U1"], 2),
        ("cli_not_merged_ok", ["--not-merged", "5.2,5.3", "--report", rp5], 0),
        ("cli_not_merged_empty", ["--report", rp5, "--not-merged", ","], 2),
        ("cli_base_without_report", ["--base", "5.1"], 2),
    ]:
        r = subprocess.run(
            [sys.executable, os.path.abspath(__file__), tp, nc] + extra,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        opt = b"--base" if "base" in name or "merged" in name else b"--unwritten"
        ok = r.returncode == exp and (exp != 2 or opt in r.stdout)
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: rc={r.returncode} (expected {exp})")
    bp = os.path.join(d, "bad_utf8.md")
    open(bp, "wb").write(b"| X-Y | 1 \xff\xfe |\n")
    with contextlib.redirect_stdout(io.StringIO()):
        rc = main(bp)
    ok = rc == 2
    fails += not ok
    print(f"[{'PASS' if ok else 'FAIL'}] non_utf8: rc={rc} (expected 2)")
    with contextlib.redirect_stdout(io.StringIO()):
        rc = main(os.path.join(d, "no_such.md"))
    ok = rc == 2
    fails += not ok
    print(f"[{'PASS' if ok else 'FAIL'}] missing_file: rc={rc} (expected 2)")

    # fence_step alone: line sequence, and whether each line is a fence line (open/close) (1) or content/text (0)
    for name, seq, exp in [
        ("outer4_inner3", ["````diff", " ```", "-a", "````"], "1001"),
        ("outer3_space1_closes", ["```diff", " ```", "```"], "111"),
        ("tilde_inner_backtick", ["~~~", "```", "~~~"], "101"),
        ("backtick_inner_tilde", ["```", "~~~", "```"], "101"),
        ("short_close", ["````", "```", "````"], "101"),
        ("long_close", ["```", "`````", "```"], "111"),
        ("close_with_text", ["```", "``` x", "```  "], "101"),
        ("close_indent4", ["```", "    ```", "   ```"], "101"),
        ("open_indent4", ["    ```", "```"], "01"),
        ("open_space1", [" ```", "### x", "   ```"], "101"),
        ("inline_code", ["```x`y", "~~~x`y", "~~~"], "011"),
        ("two_backticks", ["``", "~~", "x"], "000"),
    ]:
        st, got = None, ""
        for ln in seq:
            isf, st = fence_step(ln, st)
            got += "1" if isf else "0"
        ok = got == exp
        fails += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] fence_{name}: {got} (expected {exp})")

    # compare with a brute-force reference implementation
    def spec(n, E):
        nodes, out = set(range(n)), []
        while True:
            seen, mg = set(), False
            for s in sorted(nodes):
                if s in seen:
                    continue
                comp, stk = set(), [s]
                while stk:
                    x = stk.pop()
                    if x not in comp:
                        comp.add(x)
                        stk += [y for y in nodes if y != x and frozenset((x, y)) in E]
                seen |= comp
                cl = [
                    set(c)
                    for k in range(len(comp), 1, -1)
                    for c in itertools.combinations(sorted(comp), k)
                    if all(frozenset(q) in E for q in itertools.combinations(c, 2))
                ]
                if not cl:
                    continue
                k = len(cl[0])
                top = [c for c in cl if len(c) == k]
                taken = set()
                for c in sorted(top, key=sorted):
                    if not (c & taken):
                        out.append(frozenset(c))
                        taken |= c
                        mg = True
            nodes -= set().union(*out) if out else set()
            if not mg:
                return set(out)

    rnd = random.Random(1)
    bad = 0
    for _ in range(300):
        n = rnd.randint(3, 9)
        pr = rnd.choice([0.2, 0.4, 0.6])
        E = {
            frozenset(e)
            for e in itertools.combinations(range(n), 2)
            if rnd.random() < pr
        }
        if set(derive(range(n), lambda x, y: frozenset((x, y)) in E)) != spec(n, E):
            bad += 1
    ok = bad == 0
    fails += not ok
    print(f"[{'PASS' if ok else 'FAIL'}] random300_vs_bruteforce: mismatches={bad}")
    t = time.time()
    g = derive(range(22), lambda x, y: True)
    dt = time.time() - t
    ok = dt < 5 and [len(x) for x in g] == [22]
    fails += not ok
    print(f"[{'PASS' if ok else 'FAIL'}] K22: {dt:.3f}s")
    print("SELF-TEST", "OK" if not fails else f"NG({fails})")
    return 1 if fails else 0


if __name__ == "__main__":
    av, rep, unw = sys.argv[1:], None, None
    if "--report" in av:  # --report REPORT.md (any position)
        i = av.index("--report")
        rep, av = (av[i + 1 : i + 2] or [""])[0], av[:i] + av[i + 2 :]
    if "--unwritten" in av:  # --unwritten ID1,ID2 (any position)
        i = av.index("--unwritten")
        s, av = (av[i + 1 : i + 2] or [""])[0], av[:i] + av[i + 2 :]
        ids = [x.strip() for x in s.split(",") if x.strip()]
        # empty or invalid IDs are a usage error ("")
        unw = ids if ids and all(re.fullmatch(r"[\w.]+", x) for x in ids) else ""
    fnd, emit = None, False
    if "--findings" in av:  # --findings findings-log.jsonl (any position)
        i = av.index("--findings")
        fnd, av = (av[i + 1 : i + 2] or [""])[0], av[:i] + av[i + 2 :]
    if "--emit-same" in av:
        emit, av = True, [x for x in av if x != "--emit-same"]
    opt = {}
    for o in ("--base", "--not-merged"):  # 5.N,5.M (any position)
        if o in av:
            i = av.index(o)
            s, av = (av[i + 1 : i + 2] or [""])[0], av[:i] + av[i + 2 :]
            v = [x.strip() for x in s.split(",") if x.strip()]
            opt[o] = v if v and all(re.fullmatch(r"5\.\d+", x) for x in v) else ""
    if (
        av == ["--self-test"]
        and rep is None
        and unw is None
        and not opt
        and fnd is None
    ):
        sys.exit(self_test())
    sys.exit(
        main(
            av[0],
            av[1] if len(av) == 2 else None,
            rep,
            unw,
            opt.get("--base"),
            opt.get("--not-merged"),
            fnd,
            emit,
        )
        if len(av) in (1, 2)
        and rep != ""
        and unw != ""
        and fnd != ""
        and "" not in opt.values()
        else (
            print(
                "usage: check_5b_clique.py TABLE.md [MAPPING.tsv [--report REPORT.md"
                " [--base 5.N] [--not-merged 5.N,5.M]] [--unwritten ID1,ID2]"
                " [--findings findings-log.jsonl [--emit-same]]] | "
                "--self-test"
            )
            or 2
        )
    )
