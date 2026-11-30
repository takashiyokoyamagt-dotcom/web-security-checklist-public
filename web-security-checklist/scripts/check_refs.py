#!/usr/bin/env python3
"""Check the "file:line" references in the finding text of a report against the actual files of the
target repository (standard library only). Addresses cases where line numbers in the finding text drift
or point at a different function (docs/HISTORY.md section 47, run6 NodeGoat). locate_snippet.py only
checks the "該当コード" (affected code) fragments, so references in the text (table cells, explanation
sentences) are checked by this script (references/pipeline/finding-5d-notes.md 5d supplement, checking the
references in the text).

Usage:
  check_refs.py --report <REPORT.md> --repo <TARGET_DIR> [--extra-root <TREE_AFTER_FIX>]
                [--section 5] [--window 3] [--search 30] [--verbose]
  check_refs.py --self-test
Scope: the text of each "### <section>.N" finding in the report's "## <section>." section (default
  section 5; reports saved in mode 2 have the same structure). Inside code fences (affected code, the
  +/- lines of the recommended fix's diff) and heading lines are not read. --repo is the audited target
  in mode 3, and the tree after applying the diff in mode 2.
Reference forms: `path:line`, `path:start-end`, `path:line,line` (separators , 、 ・; ranges - – 〜 ~;
  the full-width "：" is accepted for ":"), `path#Lline-Lline`. path is a word containing / or having
  an extension (a name without an extension only when the repository has a file of that name). URLs
  (://), IP addresses with ports and `localhost:3000` are not references. A following number followed
  by a Japanese counter word (行・節・章・組・番・箇所 etc., as in "、6節を参照") is not a line number.
  Short paths (`session.js:208`) are resolved by matching the end of repository paths (all candidates
  are checked if there are several). node_modules, .git etc. are not counted as the repository's own files.
Files read: only regular files (S_ISREG) whose realpath is inside --repo (--extra-root), up to MAX_BYTES
  (opened with O_NONBLOCK and checked again for a regular file after opening). FIFOs, devices and
  symlinks pointing outside the repository are not read and become an "unresolved" WARN. References
  containing ".." are not resolved.
Checks:
  (a) The file exists. An unresolvable reference is NG only when its directory part exists in the
      repository (app/routes/ exists for app/routes/x.js). References found in the dependency locations
      (top-level node_modules, vendor etc.), references written as node_modules/..., and product names
      such as Node.js are out of scope. Anything else (dependency internals in a target without
      installed dependencies, build-artifact file names, wrong short names) is an "unresolved" WARN,
      one line per path.
  (b) The lines are within the file (at least 1, at most the line count, start <= end). Otherwise NG.
  References in the proposed-fix part (under the sub-headings 推奨される修正, 修正内容の解説,
  修正後に残るリスクと別経路, 修正案の監査レビュー, 元の処理の意図と、修正による挙動の変化,
  設計方針に従えない場合の代替案) pass when (a)-(c) hold in either --repo or --extra-root, if given
  (they may describe files created by the fix or line numbers after the fix). Without it only --repo
  is checked.
  (c) Among the identifiers in the same unit (a table cell or a sentence; sentences are split at "。")
      and the same clause (split at "、" "；"), those that appear in the referenced file are assigned
      to the reference nearest in character position. Identifiers are the words of backquoted code
      spans (except route paths `/login` and phrases/commands of only letters, digits and spaces such
      as `npm start`) and, in the text, camelCase, snake_case, calls `f(`, dotted words, and hyphenated
      words (taken as package names and used only for references to dependency manifests such as
      package.json). Words shorter than 4 characters, common words (STOP), words not in the referenced
      file, and words directly followed by a negation word (ず・ない・無い・なし・欠如・未適用 etc.;
      within 12 characters in the same clause, and in the next clause when the clause ends with が, は
      etc.) are not used (so that words stating absence do not cause false positives). References
      listed with separators only ("（a.js:43, b.js:12）") form one group; being near any of them is
      enough. References to documents (.md, .txt etc.) are not checked by (c). If none of the assigned
      identifiers is within --window lines of the referenced lines, and no definition of the
      identifier (function, variable, method, class) is within --search lines above the range, WARN
      (suspected line-number drift) with the nearest occurrence (within --search lines, otherwise the
      nearest in the file).
  Identifiers within --window lines but not inside the referenced range itself are counted as "near"
  (listed with --verbose; this is normal for references in sentences spanning several lines, so no WARN).
Limitations: references without identifiers (e.g. only the reference column of a "file" row) are not
  checked by (c). A drift of 1-3 lines is not detected when the identifier is within --window lines. A
  correct reference to a line other than where the identifier is used (definition, configuration) may
  become WARN (check WARNs by eye). The meaning of the sentence (whether the line behaves as stated) is
  not checked.
English reports (the "## <section>." heading has no Japanese characters, e.g. "## 5. Finding Details"):
  the English labels of assets/templates/en/report_template.md are used for the proposed-fix part, sentences
  are also split at "." followed by whitespace, negation words are the whole English words of NEG_EN looked
  for in the same clause after (25 chars) and before (20 chars) the identifier, and English counter words
  (EN_COUNTER: lines, sections, findings ...) end a following number. Japanese reports are checked as before.
Exit codes 0=OK (also with WARNs only) / 1=NG ((a)(b)) / 2=input error (report or repo unreadable,
  section missing). The last line is RESULT: OK / RESULT: NG (N) / RESULT: ERROR. Runs on Python 3.9+."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import re
import stat
import sys
import tempfile

MAX_BYTES = 5_000_000  # upper limit of a file to read (so huge generated files do not stall the check)
SKIP_DIRS = {".git", "node_modules", ".hg", ".svn", "__pycache__"}
# references to dependency internals (normally absent from the repository) are out of scope for (a)
DEP_DIRS = set("node_modules vendor site-packages .venv venv bower_components".split())
# words with an extension that are written as product names, not files (not NG when unresolved)
PRODUCTS = set(
    (
        "node.js vue.js express.js next.js nuxt.js react.js angular.js d3.js chart.js "
        "three.js moment.js ember.js backbone.js socket.io asp.net ado.net"
    ).split()
)
# words too common to help matching (keywords, frequent words)
STOP = set(
    (
        "true false null none undefined function return const this self async await "
        "else then catch error value data user users name type string number object "
        "array http https json html path file line lines code text body item items "
        "list from import export default class require module exports console bool "
        "void with when where while break case continue throw throws static public "
        "private "
        "protected final super yield print length index count todo note test tests"
    ).split()
)
CODE_EXT = (
    "js|mjs|cjs|jsx|ts|tsx|json|ya?ml|md|html?|ejs|pug|hbs|njk|twig|vue|svelte|py|rb|"
    "php|java|kt|go|rs|cs|c|h|cpp|hpp|swift|sql|sh|bash|toml|ini|cfg|conf|env|xml|css|"
    "scss|less|lock|txt|gradle|properties|tf|erb|jinja2?|tpl|mustache|graphql|proto"
)
NUM = r"\d+(?:\s?[-–〜~]\s?\d+)?"
# Following numbers: ", 16", "、16", "・149-155". A number followed by a Japanese counter word such as
# 行, 節, 組 ("、6節を参照", "、3組") is not a line number (report text)
COUNTER = "行件個つ目回年月日時分秒%節章項組番本名通種箇点倍人台例部段"
MORE = rf"(?:\s?[,、・]\s?{NUM}(?!\d|\.\d|[{COUNTER}]))"
PATHPAT = r"(?:\.{1,2}/)?(?:[\w.\-]+/)*[\w.\-]*[A-Za-z][\w.\-]*"
# the full-width "：" is also accepted as the ":" separator (login.js：2)
REF_RE = re.compile(
    rf"(?<![\w./\-@#:：])({PATHPAT})[:：]({NUM}(?!\d|\.\d){MORE}*)", re.ASCII
)
# English reports only: a following number followed by an English counter word ("a.js:2, 3 lines",
# ", 6 findings") is not a line number
EN_COUNTER = (
    r"lines?|sections?|chapters?|findings?|items?|places?|locations?|times?|pairs?|chars?|characters?"
    r"|rows?|cases?|files?|steps?|points?|days?|hours?|minutes?|seconds?|years?|months?"
)
MORE_EN = rf"(?:\s?[,、・]\s?{NUM}(?!\d|\.\d|[{COUNTER}]|\s?(?:{EN_COUNTER})\b))"
REF_RE_EN = re.compile(
    rf"(?<![\w./\-@#:：])({PATHPAT})[:：]({NUM}(?!\d|\.\d){MORE_EN}*)", re.ASCII | re.I
)
LREF_RE = re.compile(rf"(?<![\w./\-@#:])({PATHPAT})#L(\d+)(?:-L?(\d+))?", re.ASCII)
URL_RE = re.compile(r"[A-Za-z][\w+.\-]*://\S+|\]\(#[^)]*\)", re.ASCII)
FILE_RE = re.compile(rf"[\w./\-]+\.(?:{CODE_EXT})(?![\w])", re.ASCII)
NOISE_RE = re.compile(r"\b(?:CWE|CVE|GHSA|CAPEC)-[\w\-]+|CVSS:[\w./:]+", re.ASCII)
# dependency manifests (package names appear only on these lines; code uses them under other variable names)
MANIFEST_RE = re.compile(
    r"(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml"
    r"|bower\.json|requirements[\w.\-]*\.txt|Pipfile(?:\.lock)?|pyproject\.toml"
    r"|poetry\.lock|setup\.(?:py|cfg)|Gemfile(?:\.lock)?|go\.(?:mod|sum)"
    r"|composer\.(?:json|lock)|pom\.xml|build\.gradle(?:\.kts)?|Cargo\.(?:toml|lock))$"
)
# Words stating negation/absence (Japanese report text). An identifier directly followed by one says
# "not on that line", so it is not used for matching
NEG_RE = re.compile(
    r"ず|ない|無い|なし|無し|欠如|欠落|不在|未適用|未設定|未導入|未使用|未実装|未指定"
)
# English reports only: negation/absence words (whole words), looked for in the same clause both after
# the identifier ("`helmet` is not used") and before it ("does not call getUserFromToken")
NEG_EN = re.compile(
    r"\b(?:not|no|never|none|without|missing|absent|lacks?|lacking|cannot|can't|isn't|aren't|"
    r"doesn't|don't|didn't|wasn't|weren't|won't)\b",
    re.I,
)
CJK_RE = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff\uff00-\uffef]")
# document files: prose lines do not correspond to identifier positions, so (c) is not checked
DOC_RE = re.compile(r"\.(?:md|markdown|rst|txt|adoc)$", re.I)
TOKEN_RE = re.compile(r"[A-Za-z_$][\w$]*(?:-[A-Za-z0-9_$]+)*", re.ASCII)
TICK_RE = re.compile(r"`([^`\n]+)`")
FENCE = re.compile(r"( {0,3})(`{3,}|~{3,})(.*)$")


def fence_step(ln, open_):
    """Code-fence opening/closing per CommonMark (same rules as check_5b_clique.py).
    Returns (is this a fence line, next open_). open_ is the open fence's (character, count)"""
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


def split_outside(text: str, seps: str) -> list[tuple[int, str]]:
    """Split at the characters of seps outside backquotes; returns a list of (original position, part)"""
    out, start, tick = [], 0, False
    for i, ch in enumerate(text):
        if ch == "`":
            tick = not tick
        elif not tick and ch in seps and not (ch == "|" and i and text[i - 1] == "\\"):
            out.append((start, text[start:i]))
            start = i + 1
    out.append((start, text[start:]))
    return out


def ranges_of(spec: str) -> list[tuple[int, int]]:
    """"12-37, 40" -> [(12, 37), (40, 40)]"""
    out = []
    for part in re.split(r"\s?[,、・]\s?", spec):
        m = re.fullmatch(r"(\d+)(?:\s?[-–〜~]\s?(\d+))?", part.strip())
        if m:
            a = int(m.group(1))
            out.append((a, int(m.group(2)) if m.group(2) else a))
    return out


def find_refs(text: str, lang: str = "ja") -> list[dict]:
    """Extract references from a unit string. A list of {path, ranges, span, raw}"""
    refs = []
    for m in (REF_RE_EN if lang == "en" else REF_RE).finditer(text):
        refs.append(
            {
                "path": m.group(1),
                "ranges": ranges_of(m.group(2)),
                "span": m.span(),
                "raw": m.group(0).strip(),
            }
        )
    for m in LREF_RE.finditer(text):
        a = int(m.group(2))
        b = int(m.group(3)) if m.group(3) else a
        refs.append(
            {
                "path": m.group(1),
                "ranges": [(a, b)],
                "span": m.span(),
                "raw": m.group(0),
            }
        )
    return [r for r in refs if r["ranges"]]


def distinctive(tok: str, text: str, end: int, start: int) -> bool:
    """Whether a word outside backquotes counts as an identifier
    (camelCase, snake_case, hyphenated, call, dotted)"""
    if "_" in tok.strip("_$") or "-" in tok:
        return True
    if re.search(r"[a-z][A-Z]", tok) and tok[0].islower():
        return True
    nxt = text[end : end + 1]
    prv = text[start - 1 : start] if start else ""
    dotted = nxt == "." and text[end + 1 : end + 2].isalpha()
    return nxt == "(" or dotted or prv == "."


def prose(span: str) -> bool:
    """Backquoted content that is not an identifier: route paths (/login), phrases/commands without
    symbols (npm start, POST /upload)"""
    t = span.strip()
    return t.startswith("/") or (" " in t and bool(re.fullmatch(r"[\w\s/@-]+", t)))


def usable(tok: str) -> bool:
    core = tok.strip("_$")
    return len(core) >= 4 and tok.lower() not in STOP and not core.isdigit()


def negated(text: str, end: int, start: int = 0, lang: str = "ja") -> bool:
    """Whether a negation word follows position end. Looks at 12 characters of the same clause (up to
    the comma), ignoring spaces, brackets and quotes, and, when that clause ends with a particle such
    as が or は, at 20 characters of the next clause (the predicate).
    E.g. "`helmet` が無い", "getUserFromTokenを呼ばず", "Xによる確認が、ここに存在しない"."""
    if lang == "en":
        return negated_en(text, end, start)
    parts = re.split(r"[、，；;:：]", re.split(r"。", text[end:], maxsplit=1)[0])

    def squeeze(x):
        return re.sub(r"[\s`（）()「」『』]", "", x)

    first = squeeze(parts[0])
    if NEG_RE.search(first[:12]):
        return True
    if len(parts) > 1 and re.search(r"[がはもをに]$", first):
        return bool(NEG_RE.search(squeeze(parts[1])[:20]))
    return False


def negated_en(text: str, end: int, start: int) -> bool:
    """English report: a negation word (NEG_EN) within 25 characters after position end, or 20
    characters before position start, without crossing a clause or sentence boundary (, ; : . 。).
    E.g. "`helmet` is not used", "does not call getUserFromToken", "without `csrfProtection`"."""
    after = re.split(r"[,;:。、]|\.(?:\s|$)", text[end:], maxsplit=1)[0][:25]
    before = re.split(r"[,;:。、]|\.(?:\s|$)", text[:start])[-1][-20:]
    return bool(NEG_EN.search(after) or NEG_EN.search(before))


def find_idents(text: str, refs: list[dict], lang: str = "ja") -> list[tuple[str, int, bool]]:
    """Extract the identifiers used for matching and their positions from a unit string. The 3rd item
    is True for a hyphenated word outside backquotes (a package name, used only for references to
    dependency manifests). Identifiers directly followed by a negation word (stating absence) are excluded"""
    masked = list(text)

    def blank(a, b):
        masked[a:b] = " " * (b - a)

    for r in refs:
        blank(*r["span"])
    for rx in (URL_RE, NOISE_RE):
        for m in rx.finditer(text):
            blank(*m.span())
    plain = "".join(masked)  # the text with only references and URLs blanked (for the negation check)
    out = []
    ticks = []
    for m in TICK_RE.finditer("".join(masked)):
        ticks.append(m.span())
        inner = m.group(1)
        if prose(inner):
            continue
        inner_m = FILE_RE.sub(lambda x: " " * len(x.group(0)), inner)
        if negated(plain, m.end(), m.start(), lang):
            continue
        for t in TOKEN_RE.finditer(inner_m):
            if usable(t.group(0)):
                out.append((t.group(0), m.start(1) + t.start(), False))
    for a, b in ticks:
        blank(a, b)
    for m in FILE_RE.finditer("".join(masked)):
        blank(*m.span())
    s = "".join(masked)
    for t in TOKEN_RE.finditer(s):
        tok = t.group(0)
        if usable(tok) and distinctive(tok, s, t.end(), t.start()):
            if not negated(plain, t.end(), t.start(), lang):
                out.append((tok, t.start(), "-" in tok))
    return out


def clauses(text: str, refs: list[dict]) -> list[int]:
    """Character positions of the clause boundaries at 、，；;
    (except inside references and backquotes)"""
    cuts, tick = [], False
    for i, ch in enumerate(text):
        if ch == "`":
            tick = not tick
        elif not tick and ch in "、，；;":
            if not any(a <= i < b for a, b in (r["span"] for r in refs)):
                cuts.append(i)
    return cuts


def split_lines(raw: bytes) -> list[str]:
    """Split only at newlines (\\n), as in locate_snippet.py.
    The empty line after the final newline is not counted"""
    text = raw.decode("utf-8-sig", "replace")
    lines = [ln.removesuffix("\r") for ln in text.split("\n")]
    if lines and lines[-1] == "":
        lines.pop()
    return lines


class Repo:
    """The target repository's file list, line reading, and index of identifier occurrences"""

    def __init__(self, root: str):
        self.root = os.path.realpath(root)
        self.files: list[str] = []  # files that may be read (regular files inside root)
        self.unsafe: list[str] = []  # FIFOs, devices, links outside root etc. (not read)
        for d, dirs, names in os.walk(self.root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
            for n in sorted(names):
                path = os.path.join(d, n)
                rel = os.path.relpath(path, self.root).replace(os.sep, "/")
                (self.files if self.safe(path) else self.unsafe).append(rel)
        self.names = {f.rsplit("/", 1)[-1] for f in self.files}
        # existing directories (as "/a/b/"; used to match the end of a reference's directory part)
        parts = [f.split("/")[:-1] for f in self.files]
        anc = {"/" + "/".join(p[:k]) + "/" for p in parts for k in range(1, len(p) + 1)}
        self.dirs = {d[i:] for d in anc for i in range(len(d) - 1) if d[i] == "/"}
        self._deps: list[str] | None = None
        self._lines: dict[str, list[str] | None] = {}
        self._occ: dict[tuple[str, str], list[int]] = {}

    def safe(self, path: str) -> bool:
        """Whether the realpath is inside root and a regular file (S_ISREG). stat does not block on a FIFO"""
        real = os.path.realpath(path)
        try:
            st = os.stat(real)
        except OSError:
            return False
        inside = os.path.commonpath([self.root, real]) == self.root
        return inside and stat.S_ISREG(st.st_mode)

    def resolve(self, path: str, pool=None) -> list[str]:
        p = re.sub(r"^(?:\./)+", "", path.replace("\\", "/")).lstrip("/")
        if ".." in p.split("/"):
            return []
        pool = self.files if pool is None else pool
        if p in pool:
            return [p]
        return [f for f in pool if f.endswith("/" + p)]

    def in_deps(self, path: str) -> bool:
        """Whether a file with a matching end exists in the dependency locations (top-level node_modules etc.)"""
        if self._deps is None:
            self._deps = []
            for top in sorted(DEP_DIRS):
                base = os.path.join(self.root, top)
                for d, dirs, names in os.walk(base):
                    dirs[:] = sorted(x for x in dirs if x != ".git")
                    for n in names:
                        rel = os.path.relpath(os.path.join(d, n), self.root)
                        self._deps.append("/" + rel.replace(os.sep, "/"))
        p = "/" + re.sub(r"^(?:\./)+", "", path.replace("\\", "/")).lstrip("/")
        return any(f.endswith(p) for f in self._deps)

    def own_dir(self, path: str) -> bool:
        """Whether the reference's directory part matches the end of a directory existing in the repository"""
        p = re.sub(r"^(?:\./)+", "", path.replace("\\", "/")).lstrip("/")
        return "/" in p and "/" + p.rsplit("/", 1)[0] + "/" in self.dirs

    def lines(self, rel: str) -> list[str] | None:
        """The list of lines. None when outside root, not a regular file, over MAX_BYTES, or unreadable.
        Checks again for a regular file after opening (O_NONBLOCK does not wait on a FIFO) and reads up to the limit"""
        if rel not in self._lines:
            self._lines[rel] = None
            path = os.path.join(self.root, rel)
            if rel in self.files and self.safe(path):
                flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                try:
                    fd = os.open(os.path.realpath(path), flags)
                    with os.fdopen(fd, "rb") as f:
                        if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                            raw = f.read(MAX_BYTES + 1)
                            if len(raw) <= MAX_BYTES:
                                self._lines[rel] = split_lines(raw)
                except OSError:
                    pass
        return self._lines[rel]

    def occ(self, rel: str, ident: str) -> list[int]:
        """Ascending list of line numbers where the identifier appears (at word boundaries)"""
        key = (rel, ident)
        if key not in self._occ:
            b = r"[\w$\-]" if "-" in ident else r"[\w$]"
            rx = re.compile(rf"(?<!{b}){re.escape(ident)}(?!{b})")
            ls = self.lines(rel) or []
            self._occ[key] = [i for i, s in enumerate(ls, 1) if rx.search(s)]
        return self._occ[key]


def fence_lines(text: str):
    """Yield (line number, line) outside code fences in order (fence lines themselves excluded)"""
    fence = None
    for n, ln in enumerate(text.split("\n"), 1):
        isf, fence = fence_step(ln, fence)
        if not (isf or fence):
            yield n, ln


# Sub-headings of the proposed-fix part (may describe files created by the fix, line numbers after the fix).
# Report text (Japanese report labels)
FIX_LABELS = (
    "推奨される修正",
    "修正内容の解説",
    "修正後に残るリスクと別経路",
    "修正案の監査レビュー",
    "元の処理の意図と、修正による挙動の変化",
    "設計方針に従えない場合の代替案",
    # English report labels (scripts/report_i18n.py s5.*, assets/templates/en/report_template.md)
    "Recommended fix",
    "Explanation of the fix",
    "Residual risk and other paths after the fix",
    "Audit review of the proposed fix",
    "Intent of the original code and behavior change caused by the fix",
    "Alternatives when the design policy cannot be followed",
)


def sentences(part: str, lang: str):
    """Split a unit into sentences: at "。" outside backquotes, and in English reports also at "." followed
    by whitespace or the end (outside backquotes)"""
    out = split_outside(part, "。")
    if lang != "en":
        return out
    res = []
    for pos, s in out:
        start, tick = 0, False
        for i, ch in enumerate(s):
            if ch == "`":
                tick = not tick
            elif not tick and ch == "." and (i + 1 == len(s) or s[i + 1].isspace()):
                res.append((pos + start, s[start:i]))
                start = i + 1
        res.append((pos + start, s[start:]))
    return res


def units(report_text: str, section: str, lang: str = "ja"):
    """Yield (finding number, report line number, unit string, in the proposed-fix part) in order.
    A unit is a table cell or a sentence. The proposed-fix part runs from a FIX_LABELS sub-heading to the next sub-heading"""
    in_sec, cur, fix = False, None, False
    head = re.compile(rf"^## {re.escape(section)}\.")
    item = re.compile(rf"^### ({re.escape(section)}\.\d+)(?![\d.])")
    for n, ln in fence_lines(report_text):
        if re.match(r"^#{1,2} ", ln):
            in_sec, cur = bool(head.match(ln)), None
            continue
        if not in_sec:
            continue
        m = item.match(ln)
        if m:
            cur, fix = m.group(1), False
            continue
        if cur is None or ln.startswith("#"):
            continue
        s = ln.strip()
        lab = re.match(r"\*\*([^*]+)\*\*", s)
        if lab:
            fix = lab.group(1).startswith(FIX_LABELS)
        if s.startswith("|"):
            if re.fullmatch(r"[|\-: ]+", s):
                continue
            parts = [p for _, p in split_outside(s.strip("|"), "|")]
        else:
            parts = [s]
        for part in parts:
            for _, sent in sentences(part, lang):
                if sent.strip():
                    yield cur, n, sent, fix


def defines(line: str, ident: str) -> bool:
    """Whether the line defines ident (function, method, function assigned to a variable, class)"""
    i = re.escape(ident)
    return bool(
        re.search(
            rf"\b(?:function|def|class|func|fn)\s+{i}\b"
            rf"|\b(?:const|let|var)\s+{i}\s*="
            rf"|\b(?:this|exports|self)\.{i}\s*="
            r"|^\s*(?:(?:public|private|protected|static|async|export)\s+)*"
            rf"{i}\s*\([^)]*\)\s*(?::[^{{=]*)?\{{",
            line,
        )
    )


def near(occ: list[int], a: int, b: int) -> tuple[int, int] | None:
    """The occurrence nearest to range a-b and its signed distance (0 inside the range)"""
    best = None
    for x in occ:
        d = 0 if a <= x <= b else (x - b if x > b else x - a)
        if best is None or abs(d) < abs(best[1]):
            best = (x, d)
    return best


def groups_of(text: str, live: list) -> list[list[int]]:
    """Group references listed with separators only (, 、 ・ と and spaces), as in "（a.js:43, b.js:12）".
    An identifier near any reference of the group is enough (the sentence describes one of the listed places)"""
    order = sorted(range(len(live)), key=lambda k: live[k][0]["span"][0])
    out: list[list[int]] = []
    for k in order:
        if out:
            prev = live[out[-1][-1]][0]["span"][1]
            if re.fullmatch(r"[\s,、・と]*", text[prev : live[k][0]["span"][0]]):
                out[-1].append(k)
                continue
        out.append([k])
    return out


def check(
    report_text: str,
    repo: Repo,
    section="5",
    window=3,
    search=30,
    extra: Repo | None = None,
) -> dict:
    """extra is the tree after the fix (--extra-root). References in the proposed-fix part pass in either
    repo or extra (they may describe files created by the fix or line numbers after the fix)"""
    res = {"ng": [], "warn": [], "near": [], "skip": [], "n": 0, "res": 0}
    res.update({"amb": 0, "chk": 0, "units": 0, "unres": {}, "special": {}})
    heads = [ln for _, ln in fence_lines(report_text) if ln.startswith("## ")]
    sh = [h for h in heads if re.match(rf"## {re.escape(section)}\.", h)]
    res["section"] = bool(sh)
    # report language: Japanese if the section heading has Japanese characters ("## 5. 指摘詳細"), else
    # English ("## 5. Finding Details"). The English word rules apply only to English reports
    lang = res["lang"] = "ja" if any(CJK_RE.search(h) for h in sh) else "en"
    for no, rl, text, fix in units(report_text, section, lang):
        refs = find_refs(text, lang)
        if not refs:
            continue
        res["units"] += 1
        trees = [repo] + ([extra] if extra is not None and fix else [])
        live = []
        for r in refs:
            where = f"{no} L{rl}: {r['raw']}"
            base = r["path"].rsplit("/", 1)[-1]
            top = r["path"].lstrip("./").split("/", 1)[0]
            if "/" not in r["path"] and "." not in base:
                if not any(base in t.names for t in trees):
                    continue  # words without an extension (localhost:3000 etc.) are not references
            res["n"] += 1
            cands = [(t, c) for t in trees for c in t.resolve(r["path"])]
            if not cands:
                if r["path"].lower() in PRODUCTS or top in DEP_DIRS:
                    res["skip"].append(f"{where} (out of scope as a product name or dependency internal)")
                elif any(t.resolve(r["path"], t.unsafe) for t in trees):
                    res["special"].setdefault(r["path"], []).append(f"{no} L{rl}")
                elif repo.in_deps(r["path"]):
                    res["skip"].append(f"{where} (out of scope as a dependency internal)")
                elif repo.own_dir(r["path"]):
                    res["ng"].append(f"{where}: file not in the repository")
                else:
                    res["unres"].setdefault(r["path"], []).append(f"{no} L{rl}")
                continue
            res["res"] += 1
            res["amb"] += len(cands) > 1
            known = [len(ls) for ls in (t.lines(c) for t, c in cands) if ls is not None]
            bad = []
            for a, b in r["ranges"]:
                if a < 1 or b < a:
                    bad.append(f"invalid range {a}-{b} (at least 1, start <= end)")
                elif known and all(b > n for n in known):  # unreadable files are not checked
                    bad.append(f"line {b} exceeds the file's line count {max(known)}")
            if bad:
                names = ", ".join(c for _, c in cands)
                res["ng"].append(f"{where}: {'; '.join(bad)} ({names})")
                continue
            live.append((r, cands))
        if not live:
            continue
        bound: dict[int, set[str]] = {}
        cuts = clauses(text, refs)

        def part(pos):  # index of the clause
            return sum(c < pos for c in cuts)

        for ident, pos, weak in find_idents(text, refs, lang):
            best, who = None, []
            for k, (r, cands) in enumerate(live):
                if DOC_RE.search(r["path"]):
                    continue  # lines of documents (README etc.) are not matched by identifiers
                if part(r["span"][0]) != part(pos):
                    continue  # assign only to references in the same clause
                if weak and not any(MANIFEST_RE.search(c) for _, c in cands):
                    continue
                if not any(t.occ(c, ident) for t, c in cands):
                    continue
                a, b = r["span"]
                d = 0 if a <= pos < b else min(abs(pos - a), abs(pos - b))
                if best is None or d < best:
                    best, who = d, [k]
                elif d == best:
                    who.append(k)
            for k in who:
                bound.setdefault(k, set()).add(ident)
        for grp in groups_of(text, live):
            ids = sorted(set().union(*(bound.get(k, set()) for k in grp)))
            if not ids:
                continue
            res["chk"] += 1
            raw = ", ".join(live[k][0]["raw"] for k in grp)
            where = f"{no} L{rl}: {raw}"
            hits, inside, best = False, False, None
            for k in grp:
                r, cands = live[k]
                for t, c in cands:
                    for ident in ids:
                        occ = t.occ(c, ident)
                        ls = t.lines(c) or []
                        for a, b in r["ranges"]:
                            nb = near(occ, a, b)
                            if nb is None:
                                continue
                            hits |= abs(nb[1]) <= window
                            # a definition (function etc.) is above the range (within --search lines) and the range is its body
                            hits |= any(
                                a - search <= x < a and defines(ls[x - 1], ident)
                                for x in occ
                            )
                            inside |= nb[1] == 0
                            if best is None or abs(nb[1]) < abs(best[2]):
                                best = (ident, nb[0], nb[1], c)
            if not hits:
                ident, ln, d, c = best
                paths = {live[k][0]["path"] for k in grp}
                where_c = f" ({c})" if c not in paths else ""
                if abs(d) <= search:
                    hint = f"nearest: `{ident}` L{ln} ({d:+d} lines)"
                else:
                    hint = (
                        f"not within ±{search} lines (nearest in the file: `{ident}` L{ln})"
                    )
                names = ", ".join(f"`{x}`" for x in ids[:4])
                more = f" and {len(ids) - 4} more word(s)" if len(ids) > 4 else ""
                res["warn"].append(
                    f"{where}: {names}{more} not within {window} lines{where_c}. {hint}"
                )
            elif not inside:
                ident, ln, d, _ = best
                res["near"].append(f"{where}: `{ident}` L{ln} ({d:+d} lines)")
    return res


def run(
    report: str,
    repo_dir: str,
    section="5",
    window=3,
    search=30,
    verbose=False,
    extra_dir=None,
):
    try:
        with open(report, "rb") as f:
            text = f.read().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        print(f"ERROR: cannot read the report: {e}")
        print("RESULT: ERROR")
        return 2
    if not os.path.isdir(repo_dir):
        print(f"ERROR: --repo is not a directory: {repo_dir}")
        print("RESULT: ERROR")
        return 2
    if extra_dir is not None and not os.path.isdir(extra_dir):
        print(f"ERROR: --extra-root is not a directory: {extra_dir}")
        print("RESULT: ERROR")
        return 2
    extra = Repo(extra_dir) if extra_dir is not None else None
    r = check(text, Repo(repo_dir), section, window, search, extra)
    if not r["section"]:
        print(
            f"ERROR: the report has no \"## {section}.\" section (findings \"### {section}.N\")"
        )
        print("RESULT: ERROR")
        return 2
    for x in r["ng"]:
        print("NG:", x)
    for x in r["warn"]:
        print("WARN:", x)
    for path, at in r["unres"].items():
        print(
            f"WARN: unresolved: {path} is neither in the repository nor in the dependency locations ({len(at)} place(s): "
            f"{', '.join(at[:3])}{' and more' if len(at) > 3 else ''}). "
            "If it is a dependency internal, re-run on a target with dependencies installed; if the file name is wrong, fix it"
        )
    for path, at in r["special"].items():
        print(
            f"WARN: unresolved: {path} is not read because it is not a regular file or links outside the repository"
            f" ({len(at)} place(s): {', '.join(at[:3])}{' and more' if len(at) > 3 else ''})"
        )
    if verbose:
        for x in r["near"]:
            print("INFO: near:", x)
        for x in r["skip"]:
            print("INFO: out of scope:", x)
    pct = f"{100 * len(r['warn']) / r['chk']:.1f}%" if r["chk"] else "-"
    print(
        f"{r['n']} reference(s) (resolved {r['res']}, of which with several candidates {r['amb']}; "
        f"out of scope {len(r['skip'])}; "
        f"unresolved {sum(map(len, [*r['unres'].values(), *r['special'].values()]))}); "
        f"{r['chk']} matched by identifier, of which WARN {len(r['warn'])} ({pct}); "
        f"near {len(r['near'])} (outside the range but within {window} lines; list with --verbose)"
    )
    if r["ng"]:
        print(f"RESULT: NG ({len(r['ng'])})")
        return 1
    print("RESULT: OK")
    return 0


# ---- self-test ----
def self_test() -> int:
    """The self-test body is in scripts/selftests/st_check_refs.py (split off to reduce the read size of this script)."""
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "selftests"))
    import st_check_refs

    return st_check_refs._st_entry(globals())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Check the \"file:line\" references in a report's finding text against the target repository"
    )
    ap.add_argument("--report", help="the report (Markdown)")
    ap.add_argument("--repo", help="the target repository directory")
    ap.add_argument(
        "--extra-root",
        help="the tree after the fix. References in the proposed-fix part pass in either --repo or this tree",
    )
    ap.add_argument("--section", default="5", help="number of the section to check (default 5)")
    ap.add_argument("--window", type=int, default=3, help="lines before/after counted as near")
    ap.add_argument("--search", type=int, default=30, help="range for showing the nearest line")
    ap.add_argument("--verbose", action="store_true", help="also list near and out-of-scope references")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.report and a.repo):
        print("ERROR: --report and --repo are required")
        print("RESULT: ERROR")
        return 2
    return run(a.report, a.repo, a.section, a.window, a.search, a.verbose, a.extra_root)


if __name__ == "__main__":
    sys.exit(main())
