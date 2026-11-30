#!/usr/bin/env python3
"""Find a fragment quoted by Red in the actual file and return the actual line numbers (standard library only).
Addresses cases where the start_line of the "affected code" passed to WRITER (file, start_line, end_line, code) drifted
from the actual file because of omissions or excerpts in the fragment (docs/HISTORY.md sections 43 and 45). When the
Arbiter builds the 5d input, it uses the line numbers of this result instead of Red's file_line as is
(references/pipeline/finding-final.md 5d).

Usage:
  locate_snippet.py --repo <target directory> --file <path relative to repo> --code-file <fragment text>
                    [--hint-start N]
  locate_snippet.py --self-test
Output (one JSON line on standard output):
  {"file":..., "matched":true|false, "contiguous":true|false,
   "chunks":[{"start":N,"end":M},...], "start_line":N, "end_line":M,
   "candidates":K, ...}
  When matched=false: chunks=[] and the reason in reason; when only part of the fragment was found,
  unmatched_chunks (numbers of the chunks not found, 1-based) and partial_chunks (those found on their own) are added.
  unmatched_detail gives, for each chunk not found, the number of lines (lines), the number of lines that exist
  somewhere in the actual file (present), and the longest part that matches consecutively in the actual file
  (longest_run; null if none). If present equals lines and longest_run is short, Red dropped or reordered lines without
  an ellipsis; if present is low, Red's notes or fragments of other files are mixed in, or the fragment is a summarizing
  rewrite that is not in the original (in every case WRITER is to rewrite it with the actual file's line numbers).
Fragment handling:
  - A line consisting only of "..." or "…", optionally surrounded by comment markers or brackets (`// ...`, `# ...`,
    `/* ... */`, `<!-- ... -->`, `[...]`, `(...)`), is an omission line, and the fragment is split into chunks there.
    Omission lines at the start or end of the fragment are ignored. `...` in the middle of a code line (spread etc.) is
    not an omission line.
  - Each chunk is searched for as consecutive lines of the actual file (blank lines in between are allowed), ignoring
    differences in leading/trailing indentation and runs of whitespace (including tabs) and blank lines. Case and
    character differences are not ignored.
  - Chunks are found in fragment order, each after the previous chunk. When there are several matches, choose the set
    whose range contains the --hint-start line (Red's file_line; it may point into the middle of the fragment), else the
    one whose range edge is nearest (on a tie, the one whose start is nearest). Without --hint-start, the narrowest
    range (on a tie, the one nearest the start). candidates gives the number of matching sets.
  - contiguous is true when there is one chunk, or when there are no non-blank lines between the chunks.
    When false, the fragment joins distant parts of the actual file with ellipses, and start_line to end_line is the
    range containing all of it (the "File" line and the heading of the "affected code" in the report follow this
    range).
  - A mask token (`<masked>`, legacy `<マスク>`; the handoff files are masked on ingest) in a fragment line matches any
    text in its place (the line still has to match as a whole).
  - A --file pointing outside the repo (.., an absolute path, or via a symbolic link) is not read (error).
  - Lines are split only at newlines (\\n; the \\r of CRLF is removed), not at \\x0c, U+2028 etc. A UTF-8 BOM is removed.
  - When there are more than 10000 matching sets (e.g. a fragment of only `}`), matched=false (reason "too many
    candidates").
Exit code 0=match / 1=no match (matched=false; e.g. the fragment is a summarizing rewrite not in the original) /
  2=invalid input (file unreadable, empty fragment, outside the repo, missing arguments). On invalid input,
  {"matched":false,"chunks":[],"error":...} is also printed on standard output (only for unknown options rejected by
  argparse and a non-integer --hint-start, usage goes to standard error with exit code 2 and standard output is
  empty). Runs on Python 3.9+."""

from __future__ import annotations

import argparse
import bisect
import contextlib
import io
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_secret_leak  # noqa: E402  (mask_pattern)

MAX_BYTES = 5_000_000  # size limit of a file to read (so as not to stall on huge generated files)
MAX_CANDIDATES = (
    10000  # limit on the number of matching sets (above it matched=false; fragments of only frequent lines)
)
# omission line: a line of only "..." or "…", surrounded by markers or brackets
OMIT_RE = re.compile(
    r"^(?:(?://+|#+|--+|;+|\*+|/\*+|<!--|\[|\()\s*)?"
    r"(?:\.\.\.|…)"
    r"(?:\s*(?:\*+/|-->|\]|\)))?$"
)


class TooMany(Exception):
    """The matching sets exceeded MAX_CANDIDATES"""


def split_lines(text: str) -> list[str]:
    r"""Split into lines, only at newlines (\n; for CRLF the trailing \r is removed), not at \x0b, \x0c, \x1c-\x1e,
    \x85, U+2028, U+2029 (to agree with the line numbers of editors and git)"""
    return [ln.removesuffix("\r") for ln in text.split("\n")]


def norm(line: str) -> str:
    """Normalization for comparison: strip leading/trailing whitespace and turn runs of whitespace (tabs too) into one space"""
    return re.sub(r"\s+", " ", line.strip())


def is_omit(line: str) -> bool:
    return bool(OMIT_RE.match(line.strip()))


def split_chunks(code: str) -> list[list[str]]:
    """Split the fragment at omission lines into a list of chunks of normalized lines without blank lines.
    Empty chunks (consecutive omission lines, leading/trailing omission lines) are dropped"""
    chunks: list[list[str]] = [[]]
    for raw in split_lines(code):
        if is_omit(raw):
            chunks.append([])
        elif raw.strip():
            chunks[-1].append(norm(raw))
    return [c for c in chunks if c]


def index_lines(nonblank: list[tuple[int, str]]) -> dict[str, list[int]]:
    """normalized line -> ascending list of indices within nonblank"""
    pos: dict[str, list[int]] = {}
    for k, (_, text) in enumerate(nonblank):
        pos.setdefault(text, []).append(k)
    return pos


def chunk_matches(nonblank, pos, chunk) -> list[int]:
    """Ascending list of positions (first index within nonblank) where chunk matches consecutively"""
    m, n = len(chunk), len(nonblank)
    out = []
    for i in pos.get(chunk[0], ()):
        if i + m > n:
            break
        if all(nonblank[i + k][1] == chunk[k] for k in range(1, m)):
            out.append(i)
    return out


def placements(nonblank, chunks, matches):
    """Enumerate all sets in which every chunk can be placed in order (lists of (first line, last line) per chunk).
    matches[c] is the result of chunk_matches. For each candidate of the first chunk, each following chunk is placed
    at the first match after the end of the previous chunk (no overlap).
    TooMany when the sets exceed MAX_CANDIDATES"""
    out = []
    for i0 in matches[0]:
        placed = [i0]
        for c in range(1, len(chunks)):
            prev_end = placed[-1] + len(chunks[c - 1]) - 1
            k = bisect.bisect_right(matches[c], prev_end)
            if k == len(matches[c]):
                placed = None
                break
            placed.append(matches[c][k])
        if placed is not None:
            out.append(placed)
            if len(out) > MAX_CANDIDATES:
                raise TooMany()
    return [
        [(nonblank[i][0], nonblank[i + len(chunks[c]) - 1][0]) for c, i in enumerate(p)]
        for p in out
    ]


def longest_run(nonblank, pos, chunk):
    """The longest consecutive part of the chunk that matches consecutively in the actual file.
    {"lines":k,"start":N,"end":M} (actual file line numbers). None if not even one line"""
    best = (0, 0)  # (length, last index on the actual file side)
    prev: dict[int, int] = {}
    for line in chunk:
        cur: dict[int, int] = {}
        for j in pos.get(line, ()):
            cur[j] = prev.get(j - 1, 0) + 1
            if cur[j] > best[0]:
                best = (cur[j], j)
        prev = cur
    k, j = best
    if not k:
        return None
    return {"lines": k, "start": nonblank[j - k + 1][0], "end": nonblank[j][0]}


def locate(lines: list[str], code: str, hint=None) -> dict:
    """Return the result dict from the file's lines and the fragment (without the file name)"""
    chunks = split_chunks(code)
    if not chunks:
        return {"matched": False, "chunks": [], "reason": "the fragment has no lines to compare"}
    nonblank = [(i, norm(s)) for i, s in enumerate(lines, 1) if s.strip()]
    pats = [(ln, check_secret_leak.mask_pattern(ln)) for ch in chunks for ln in ch]
    pats = [(ln, p) for ln, p in pats if p]
    if pats:  # a masked fragment line stands for the actual line it matches with the token as a wildcard
        nonblank = [(i, next((ln for ln, p in pats if p.fullmatch(t)), t)) for i, t in nonblank]
    pos = index_lines(nonblank)
    matches = [chunk_matches(nonblank, pos, ch) for ch in chunks]
    try:
        found = placements(nonblank, chunks, matches) if all(matches) else []
    except TooMany:
        return {
            "matched": False,
            "chunks": [],
            "reason": f"too many candidates (more than {MAX_CANDIDATES} matching sets)",
        }
    if not found:
        res = {
            "matched": False,
            "chunks": [],
            "reason": "the fragment does not match the actual file consecutively",
        }
        part = []
        for idx, hits in enumerate(matches, 1):
            if hits:
                i = hits[0]
                part.append(
                    {
                        "chunk": idx,
                        "start": nonblank[i][0],
                        "end": nonblank[i + len(chunks[idx - 1]) - 1][0],
                    }
                )
        missing = [i for i in range(1, len(chunks) + 1) if not matches[i - 1]]
        if missing:
            res["unmatched_chunks"] = missing
            res["unmatched_detail"] = [
                {
                    "chunk": i,
                    "lines": len(chunks[i - 1]),
                    "present": sum(1 for t in chunks[i - 1] if t in pos),
                    "longest_run": longest_run(nonblank, pos, chunks[i - 1]),
                }
                for i in missing
            ]
        if part:
            res["partial_chunks"] = part
            if not missing:
                res["reason"] = "each chunk is found, but no set is in fragment order"
        return res
    if hint is None:
        best = min(found, key=lambda p: (p[-1][1] - p[0][0], p[0][0]))
    else:

        def dist(p):  # 0 for a range containing the hint, else the distance to the range edge
            a, b = p[0][0], p[-1][1]
            return 0 if a <= hint <= b else min(abs(a - hint), abs(b - hint))

        best = min(found, key=lambda p: (dist(p), abs(p[0][0] - hint), p[0][0]))
    text = [s.strip() for s in lines]
    contig = all(
        not any(text[k - 1] for k in range(best[i][1] + 1, best[i + 1][0]))
        for i in range(len(best) - 1)
    )
    return {
        "matched": True,
        "contiguous": contig,
        "chunks": [{"start": a, "end": b} for a, b in best],
        "start_line": best[0][0],
        "end_line": best[-1][1],
        "candidates": len(found),
    }


def read_target(repo: str, rel: str) -> list[str]:
    """Read a file in the repo. ValueError when outside the repo, unreadable or too large.
    The (UTF-8) BOM is removed and lines are split with split_lines"""
    root = os.path.realpath(repo)
    if not os.path.isdir(root):
        raise ValueError(f"--repo is not a directory: {repo}")
    path = os.path.realpath(os.path.join(root, rel))
    if os.path.commonpath([root, path]) != root:
        raise ValueError(f"--file points outside the repo: {rel}")
    try:
        if os.path.getsize(path) > MAX_BYTES:
            raise ValueError(f"file too large (over {MAX_BYTES} B): {rel}")
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise ValueError(f"cannot read --file: {rel} ({e.strerror or e})") from None
    return split_lines(raw.decode("utf-8-sig", errors="replace"))


def run(repo, rel, code_file, hint) -> tuple[int, dict]:
    try:
        lines = read_target(repo, rel)
        with open(code_file, "rb") as f:
            code = f.read().decode("utf-8-sig", errors="replace")
    except (ValueError, OSError) as e:
        return 2, {"file": rel, "matched": False, "chunks": [], "error": str(e)}
    if not split_chunks(code):
        return 2, {
            "file": rel,
            "matched": False,
            "chunks": [],
            "error": "the fragment has no lines to compare",
        }
    res = locate(lines, code, hint)
    out = {"file": rel}
    out.update(res)
    if hint is not None:
        out["hint_start"] = hint
    return (0 if res["matched"] else 1), out


# ---- self-test ----
SAMPLE = """\
'use strict';

function a(x) {
\tif (x) {
\t\treturn 1;
\t}
\treturn 0;
}

function b(q) {
  if (!q) {
    return null;
  }
  const r = db.find({ name: q.name });
  // 後処理
  log(r);
  return r;
}

function c(x) {
  if (x) {
    return 1;
  }
  return 0;
}
"""


def _case(tmp, name, code, hint=None, rel="s.js"):
    cf = os.path.join(tmp, name + ".txt")
    with open(cf, "w", encoding="utf-8") as f:
        f.write(code)
    return run(tmp, rel, cf, hint)


def self_test() -> int:
    fails: list[str] = []

    def check(label, cond):
        if not cond:
            fails.append(label)

    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "s.js"), "w", encoding="utf-8") as f:
            f.write(SAMPLE)
        # 1. normal case: single chunk
        rc, r = _case(
            tmp, "t1", "function b(q) {\n  if (!q) {\n    return null;\n  }\n"
        )
        check("single chunk", rc == 0 and r["chunks"] == [{"start": 10, "end": 13}])
        check("single is contiguous", r.get("contiguous") is True and r["start_line"] == 10)
        # 1b. masked fragment (handoff files are masked on ingest): the token matches the actual text
        rc, r = _case(tmp, "t1m", "function b(<masked>) {\n  if (!<マスク>) {\n")
        check("masked fragment", rc == 0 and r["chunks"] == [{"start": 10, "end": 11}])
        rc, r = _case(tmp, "t1n", "function b(<masked>) {\n  if (q) {\n")
        check("masked fragment, other text still compared", rc == 1)
        # 2. different indentation (tabs, runs of spaces, no leading whitespace)
        rc, r = _case(tmp, "t2", "if   (x)  {\nreturn   1;\n}\nreturn 0;\n", hint=3)
        check("different indentation", rc == 0 and r["chunks"] == [{"start": 4, "end": 7}])
        # 3. fragment with omission lines (..., // ...) joining distant parts
        code = "const r = db.find({ name: q.name });\n// ...\nreturn r;\n"
        rc, r = _case(tmp, "t3", code)
        check(
            "omission lines",
            rc == 0
            and r["chunks"] == [{"start": 14, "end": 14}, {"start": 17, "end": 17}]
            and r["contiguous"] is False
            and (r["start_line"], r["end_line"]) == (14, 17),
        )
        for mark in ("...", "…", "/* ... */", "# ...", "<!-- ... -->", "[...]"):
            rc, r = _case(tmp, "t3b", f"log(r);\n{mark}\n}}\n")
            check("omission line form " + mark, rc == 0 and len(r["chunks"]) == 2)
        # leading/trailing omission lines are ignored; ... inside a line is not an omission line
        rc, r = _case(tmp, "t3c", "...\nlog(r);\n// ...\n")
        check("leading/trailing omission lines", rc == 0 and r["chunks"] == [{"start": 16, "end": 16}])
        rc, r = _case(tmp, "t3d", "f(...args);\n")
        check("... inside a line is code", rc == 1 and r["matched"] is False)
        # 4. several matches: choose the one nearer the hint; without a hint the narrowest range (on a tie, nearest the start)
        code = "if (x) {\nreturn 1;\n}\n"
        rc, r = _case(tmp, "t4a", code, hint=21)
        check(
            "several matches, hint after",
            rc == 0 and r["start_line"] == 21 and r["candidates"] == 2,
        )
        rc, r = _case(tmp, "t4b", code, hint=1)
        check("several matches, hint before", rc == 0 and r["start_line"] == 4)
        rc, r = _case(tmp, "t4c", code)
        check("several matches, no hint", rc == 0 and r["start_line"] == 4)
        # 4d. prefer the range containing the hint (choosing by distance of the start alone picks the neighbor)
        with open(os.path.join(tmp, "r.txt"), "w", encoding="utf-8") as f:
            f.write("a\nb\nc\n" * 3)
        rc, r = _case(tmp, "t4d", "a\nb\nc\n", hint=6, rel="r.txt")
        check(
            "range containing the hint",
            rc == 0 and r["start_line"] == 4 and r["candidates"] == 3,
        )
        # 5. no match (summarizing rewrite, only some chunks match, wrong order)
        rc, r = _case(tmp, "t5a", "const result = database.lookup(q.name);\n")
        check("no match", rc == 1 and r["matched"] is False and r["chunks"] == [])
        rc, r = _case(tmp, "t5b", "log(r);\n...\nnot in file();\n")
        check(
            "only some chunks match",
            rc == 1
            and r.get("unmatched_chunks") == [2]
            and r["partial_chunks"][0]["start"] == 16,
        )
        d = r.get("unmatched_detail", [{}])[0]
        check("t5b detail", d.get("present") == 0 and d.get("longest_run") is None)
        rc, r = _case(tmp, "t5d", "log(r);\nreturn r;\n// Red's note\n")
        d = r.get("unmatched_detail", [{}])[0]
        check(
            "note mixed in",
            rc == 1
            and (d.get("lines"), d.get("present")) == (3, 2)
            and d.get("longest_run") == {"lines": 2, "start": 16, "end": 17},
        )
        rc, r = _case(tmp, "t5c", "return r;\n...\nlog(r);\n")
        check("wrong order", rc == 1 and "order" in r["reason"])
        # 6. blank lines are ignored on both sides (consecutive across blank lines)
        rc, r = _case(tmp, "t6", "}\nfunction b(q) {\n")
        check("across blank lines", rc == 0 and r["chunks"] == [{"start": 8, "end": 10}])
        # 7. invalid input
        rc, r = _case(tmp, "t7a", "log(r);\n", rel="none.js")
        check("no file", rc == 2 and "error" in r)
        rc, r = _case(tmp, "t7b", "// ...\n\n")
        check("empty fragment", rc == 2 and "no lines to compare" in r["error"])
        outside = tempfile.mkdtemp(prefix="locate-out-")
        try:
            with open(os.path.join(outside, "o.js"), "w", encoding="utf-8") as f:
                f.write("log(r);\n")
            up = os.path.join("..", os.path.basename(outside), "o.js")
            rc, r = _case(tmp, "t7c", "log(r);\n", rel=up)
            check("outside the repo (..)", rc == 2 and "outside the repo" in r["error"])
            try:
                os.symlink(os.path.join(outside, "o.js"), os.path.join(tmp, "ln.js"))
                rc, r = _case(tmp, "t7d", "log(r);\n", rel="ln.js")
                check("outside the repo (symlink)", rc == 2 and "outside the repo" in r["error"])
            except OSError:
                pass  # skipped where symbolic links cannot be created
            rc, r = _case(tmp, "t7e", "log(r);\n", rel=os.path.join(outside, "o.js"))
            check("outside the repo (absolute path)", rc == 2 and "outside the repo" in r["error"])
        finally:
            for name in os.listdir(outside):
                os.remove(os.path.join(outside, name))
            os.rmdir(outside)
        # 8. CLI (exit code and JSON on standard output)
        cf = os.path.join(tmp, "cli.txt")
        with open(cf, "w", encoding="utf-8") as f:
            f.write("log(r);\n")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(
                [
                    "--repo",
                    tmp,
                    "--file",
                    "s.js",
                    "--code-file",
                    cf,
                    "--hint-start",
                    "5",
                ]
            )
        try:
            j = json.loads(buf.getvalue())
        except ValueError:
            j = {}
        check(
            "CLI match",
            rc == 0 and j.get("start_line") == 16 and j.get("hint_start") == 5,
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = main(["--repo", tmp, "--file", "s.js"])
        try:
            j = json.loads(buf.getvalue())
        except ValueError:
            j = {}
        check("CLI missing arguments", rc == 2 and j.get("matched") is False and "error" in j)

        # 9. line splitting and BOM (no split at separators other than newline)
        def put(name, data):
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)

        put("bom.js", b"\xef\xbb\xbflog(r);\nnext();\n")
        rc, r = _case(tmp, "t9a", "log(r);\n", rel="bom.js")
        check("first line with BOM", rc == 0 and r["start_line"] == 1)
        put("ff1.js", b"a\n\x0c\nb\nc\nd")
        rc, r = _case(tmp, "t9b", "c\n", rel="ff1.js")
        check("lone \\f line", rc == 0 and r["start_line"] == 4)
        put("ff2.js", b"a\nx\x0cy\nc\nd")
        rc, r = _case(tmp, "t9c", "c\n", rel="ff2.js")
        check("\\f inside a line", rc == 0 and r["start_line"] == 3)
        put("ls.js", "a\nx\u2028y\nc\n".encode("utf-8"))
        rc, r = _case(tmp, "t9d", "c\n", rel="ls.js")
        check("U+2028 inside a line", rc == 0 and r["start_line"] == 3)
        put("fs.js", b"a\nx\x1cy\x85z\nc\n")
        rc, r = _case(tmp, "t9e", "c\n", rel="fs.js")
        check("\\x1c and \\x85 inside a line", rc == 0 and r["start_line"] == 3)
        put("crlf.js", b"a\r\nb\r\nc\r\n")
        rc, r = _case(tmp, "t9f", "b\r\nc\r\n", rel="crlf.js")
        check("CRLF", rc == 0 and r["chunks"] == [{"start": 2, "end": 3}])
        # 10. mutation detection: without a hint, the set with the smallest range (not the first candidate)
        put("sp.js", b"a\nx\nx\nx\nb\na\nb\n")
        rc, r = _case(tmp, "t10a", "a\n...\nb\n", rel="sp.js")
        check("smallest-range set", rc == 0 and r["start_line"] == 6 and r["candidates"] == 2)
        # chunks do not overlap (the same line is not used for two chunks)
        put("ov.js", b"a\nb\n")
        rc, r = _case(tmp, "t10b", "a\n...\na\n", rel="ov.js")
        check("chunk overlap", rc == 1 and r["matched"] is False)
        # size limit and candidate limit (module values made small temporarily)
        g = globals()
        old = (g["MAX_BYTES"], g["MAX_CANDIDATES"])
        try:
            g["MAX_BYTES"] = 50
            rc, r = _case(tmp, "t10c", "log(r);\n")
            check("size limit", rc == 2 and "too large" in r["error"])
            g["MAX_BYTES"] = old[0]
            g["MAX_CANDIDATES"] = 2
            rc, r = _case(tmp, "t10d", "a\nb\nc\n", rel="r.txt")
            check("candidate limit", rc == 1 and "too many" in r["reason"])
        finally:
            g["MAX_BYTES"], g["MAX_CANDIDATES"] = old
    if fails:
        print("self-test NG: " + ", ".join(fails))
        return 1
    print("self-test OK (normal cases + omission lines, several matches, no match, indentation, invalid input)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Find Red's fragment in the actual file and return the actual line numbers as JSON"
    )
    ap.add_argument("--repo", help="target directory")
    ap.add_argument("--file", help="path relative to the repo")
    ap.add_argument("--code-file", help="text file with the fragment")
    ap.add_argument(
        "--hint-start", type=int, help="line number used to choose the nearest of several matches"
    )
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not (a.repo and a.file and a.code_file):
        msg = "--repo, --file and --code-file are required"
        print(msg, file=sys.stderr)
        print(
            json.dumps(
                {"matched": False, "chunks": [], "error": msg}, ensure_ascii=False
            )
        )
        return 2
    rc, out = run(a.repo, a.file, a.code_file, a.hint_start)
    print(json.dumps(out, ensure_ascii=False))
    return rc


if __name__ == "__main__":
    sys.exit(main())
