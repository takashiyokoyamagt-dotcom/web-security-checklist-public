#!/usr/bin/env python3
"""Mechanical parts of 5c supplement 3 (finding-arbiter.md): selecting the groups to pass to SYNTH, their input packets,
and re-applying the group diffs.

Usage:
  python3 synth_groups.py prepare --work WORK --target TARGET --mask-file FILE [--force]
  python3 synth_groups.py finish  --work WORK --target TARGET --wid WORK_ID [--out DIR]
  python3 synth_groups.py apply   --work WORK --target TARGET [--force]
  python3 synth_groups.py --self-test

prepare: from `members.json`, `findings-log.jsonl`, `out/red-NN.jsonl` and `out/blue-NN.jsonl`:
- A single item (one member ID) whose final diff applies to the target, with no needs-decision (`needs-decision`,
  "needs decision" or the legacy `要検討`) in any field, and whose JS/JSON is not broken after applying (`node --check`,
  when node and git are available) is not passed to SYNTH.
  Each hunk of the diff is applied to the lines of the target with the same content (a diff with omitted context lines
  also applies when the sequence of old lines matches; if there are several matches, the one nearer the header line
  number), a strict diff with `a/`/`b/` prefixes is rebuilt and saved to `synth/auto/<work_id>/group.diff`, and a row
  with the same keys as SYNTH's return value is written to `synth-auto.jsonl`.
- Everything else (groups, needs-decision, single items without a diff or whose diff does not apply) gets
  `synth-in/<work_id>.json` (SYNTH's input packet: `members`, `base` [the representative member ID], `tree`,
  `pre_applied`, `finish` [the command SYNTH runs], `return` [the path where SYNTH writes its return value], `items`).
  Secret values become `<masked>` (the same as `make_packets.py`; if BLUE's `fix_suggestion_check.diff` equals the final
  diff, it is replaced by the omission marker).
  For each group a SYNTH work tree `synth-work/<work_id>/` (a git repository with a copy of the target committed as the
  base) is created, and the representative's final diff is applied uncommitted if it applies (`pre_applied` = the
  representative member ID; null if it does not apply).
finish: run after SYNTH has edited the work tree. Write the difference from the base commit as `group.diff` with `a/`/`b/`
  prefixes (default `synth/<work_id>/`), and check `git apply --check`, applying, `node --check` and JSON loading on a
  fresh copy of the target. rc1 if there is no change or a check fails.
Finally print the number of automatically made items and the list of groups passed to SYNTH (with the files they change).
apply: for every item's `group.diff` (`<work_id>/group.diff` under `synth/`; SYNTH saves in this form too), run
`git apply --check` and apply it on a fresh copy of the target (excluding `.git` and `node_modules`), run `node --check`
on changed JavaScript, and check JSON by loading it. A group for which SYNTH made no diff as needs-decision is not counted
as missing when a reason (containing needs-decision; "needs decision" or the legacy `要検討` are accepted) is placed in
`no-diff.txt` instead of `group.diff` (NODIFF). The SYNTH/SCA-SYNTH return value (one JSON line, UTF-8) is read from
`return.json` in the same directory as `group.diff` (JSON, `work_id` and keys are checked; missing or invalid is
RETURN_NG), combined with the rows of `synth-auto.jsonl`, and written to `synth-out.jsonl` in `members.json` order (do not
concatenate by hand). If the returned `fix_suggestion` is `@group.diff`, it is filled with the content of `group.diff` in
the same directory (secret values from prepare's `--mask-file` and the target's configuration files become `<masked>`;
if the return value has `fix_note`, that text is put before the diff and the `fix_note` key is removed), so SYNTH does
not have to copy the diff.
The representative diff in the work tree is applied to files without a final newline without adding one (the conditions
for automating single items are unchanged).
Masked diffs (the handoff files are masked on ingest): a mask token (`<masked>`, legacy `<マスク>`) in a context or
removed line matches any text there, context lines keep the target's text, and a token in an added line gets the value
it stood for when the hunk's matched lines held exactly one. apply masks every return row, as `@group.diff` is, and
masks `return.json` in place (`group.diff` and the trees stay byte-exact: check_secret_leak.WORK_EXEMPT).
The results are written to `synth-apply/apply-log.txt`; rc1 if anything is missing or fails.
No judgement involved. If outputs already exist, rc2 unless `--force`. Stdlib only, Python 3.9+ (apply uses git).
"""
import argparse
import difflib
import glob
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_5c_components as c5c  # noqa: E402
import check_secret_leak as csl  # noqa: E402
import make_packets as mp  # noqa: E402
from enums import contains_value  # noqa: E402

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
REVIEW = "needs-decision"  # canonical value (enums.py); the legacy "要検討" and the prose "needs decision" are accepted
NODIFF = "no-diff.txt"  # reason of a group for which SYNTH made no diff as needs-decision (placed instead of group.diff)
RETURN = "return.json"  # SYNTH/SCA-SYNTH return value, one JSON line (UTF-8; same directory as group.diff); apply joins it into synth-out.jsonl
FILL = "@group.diff"  # with this value as the returned fix_suggestion, apply fills in the content of group.diff (masked)
PREP = "_prepare.json"  # prepare settings (path of the mask file, report_lang); placed in synth/auto/
_COMMON_K = ("fix_suggestion", "intent", "design_refs", "behavior_change", "compat_class", "design_conflict",
             "alternatives", "unmerged_notes", "open_points")
SYNTH_RET_K = ("work_id", "members", "fold_log") + _COMMON_K + ("applied_files", "checks")  # agent-roles.md SYNTH
SCA_RET_K = ("work_id", "category", "file_line", "severity_prov", "summary", "vulnerable_code", "root_cause",
             "failure_scenario") + _COMMON_K + ("reach", "pkg_table", "checks")  # ditto, SCA-SYNTH
AUTO_NOTE = ("single item. BLUE's final diff was applied to the target and rebuilt as a strict diff (synth_groups.py; "
             "not passed to SYNTH)")


def has_review(text):
    """True when text contains needs-decision in any accepted form (needs-decision / needs decision / 要検討)"""
    t = str(text or "")
    return contains_value(t, REVIEW) or contains_value(t.lower(), REVIEW)
SKIP_DIRS = {".git", "node_modules"}


def rmtree(p):
    """Also remove read-only files (git objects on Windows, etc.)"""
    def onexc(func, path, _exc):
        os.chmod(path, stat.S_IWRITE)
        func(path)
    if os.path.lexists(p):
        if os.path.isdir(p) and not os.path.islink(p):
            if sys.version_info >= (3, 12):
                shutil.rmtree(p, onexc=onexc)
            else:
                shutil.rmtree(p, onerror=onexc)
        else:
            os.remove(p)


class NoApply(Exception):
    pass


def parse_diff(text):
    """[(old_path|None, new_path|None, [(old_start, [hunk lines])])]. Empty for a diff without file headers"""
    files, cur, hunk = [], None, None
    lines = c5c.strip_fence(text.replace("\r\n", "\n"))
    while lines and not lines[-1].strip():
        lines.pop()  # trailing empty lines cannot be told from empty context lines, so drop them
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            old, new = ln[4:].strip(), lines[i + 1][4:].strip()
            cur = [None if old == "/dev/null" else c5c.clean_path(old),
                   None if new == "/dev/null" else c5c.clean_path(new), []]
            files.append(cur)
            hunk = None
            i += 2
            continue
        m = HUNK.match(ln)
        if m and cur is not None:
            hunk = (int(m.group(1)), [])
            cur[2].append(hunk)
        elif hunk is not None and (ln[:1] in (" ", "+", "-") or ln == ""):
            hunk[1].append(ln if ln else " ")
        elif hunk is not None and ln.startswith("\\"):
            pass
        elif ln.startswith(("diff --git", "index ", "new file mode", "deleted file mode", "similarity", "rename ")):
            hunk = None
        else:
            hunk = None
        i += 1
    return files


def _same(real, line, strip=False):
    """A target line equals a diff line (the diff line may hold mask tokens that stand for any text)"""
    if strip:
        real, line = real.rstrip(), line.rstrip()
    if real == line:
        return True
    p = csl.mask_pattern(line)
    return bool(p and p.fullmatch(real))


def apply_hunks(cur, hunks, path):
    """Apply the hunks in order to a list of lines (without newlines). NoApply if one does not apply"""
    out, pos, offset = list(cur), 0, 0
    for start, body in hunks:
        old = [l[1:] for l in body if l[:1] in (" ", "-")]
        want = max(start - 1 + offset, 0)
        if not old:
            at = min(want, len(out)) if start else 0
        else:
            hits = [i for i in range(pos, len(out) - len(old) + 1)
                    if all(_same(a, b) for a, b in zip(out[i:i + len(old)], old))]
            if not hits:
                hits = [i for i in range(pos, len(out) - len(old) + 1)
                        if all(_same(a, b, True) for a, b in zip(out[i:i + len(old)], old))]
            if not hits:
                raise NoApply("%s: no lines match hunk @@ -%d" % (path, start))
            at = min(hits, key=lambda i: (abs(i - want), i))
        real = out[at:at + len(old)]
        vals = set()  # the values the masked context/removed lines stood for
        for r, o in zip(real, old):
            p = csl.mask_pattern(o)
            m = p and (p.fullmatch(r) or csl.mask_pattern(o.rstrip()).fullmatch(r.rstrip()))
            if m:
                vals.update(m.groups())
        new, k = [], 0
        for l in body:
            if l[:1] in (" ", "-"):
                if l[:1] == " ":
                    new.append(real[k] if csl.mask_pattern(l[1:]) else l[1:])  # masked context: the target's text
                k += 1
            elif l[:1] == "+":
                t = l[1:]
                if len(vals) == 1:
                    for tok in csl.MASK_TOKENS:
                        t = t.replace(tok, next(iter(vals)))
                new.append(t)
        out[at:at + len(old)] = new
        pos = at + len(new)
        offset += len(new) - len(old)
    return out


def read_text(target, rel):
    """(list of lines [without newlines], whether the final newline is missing)"""
    root = os.path.realpath(target)
    p = os.path.realpath(os.path.join(root, rel))
    if os.path.commonpath([root, p]) != root:
        raise NoApply("%s: outside the target" % rel)
    with open(p, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8")
    if text.startswith("﻿"):
        raise NoApply("%s: has a BOM" % rel)
    if "\r\n" in text:
        raise NoApply("%s: CRLF" % rel)
    noeol = bool(text) and not text.endswith("\n")  # keep the presence/absence of the final newline
    return (text + "\n" if noeol else text).split("\n")[:-1] if text else [], noeol


def with_eol(lines, noeol):
    """Add newlines to the lines; with noeol, not to the last line"""
    out = [s + "\n" for s in lines]
    if noeol and out:
        out[-1] = out[-1][:-1]
    return out


def strict_diff(target, diff):
    """(strict diff, changed files). NoApply if it does not apply"""
    files = parse_diff(diff)
    if not files or not any(h for _, _, h in files):
        raise NoApply("no diff")
    chunks, touched = [], []
    for old, new, hunks in files:
        if new is None or (old is not None and old != new):
            raise NoApply("deletion/rename diff")
        if old is None:
            if os.path.exists(os.path.join(target, new)):
                raise NoApply("%s: diff creates the file but it already exists" % new)
            a = []
        else:
            a, noeol = read_text(target, old)
            if noeol:  # even a single item is not automated but sent to SYNTH (as before; the work tree gets it without the newline)
                raise NoApply("%s: no newline at end of file" % old)
        b = apply_hunks(a, hunks, new)
        if a == b:
            continue
        al, bl = [s + "\n" for s in a], [s + "\n" for s in b]
        body = list(difflib.unified_diff(al, bl, "/dev/null" if old is None else "a/" + new, "b/" + new, n=3))
        head = "diff --git a/%s b/%s\n" % (new, new) + ("new file mode 100644\n" if old is None else "")
        chunks.append(head + "".join(body))
        touched.append(new)
    if not chunks:
        raise NoApply("no change")
    return "".join(chunks), touched


def load_inputs(work):
    members = json.load(open(os.path.join(work, "members.json"), encoding="utf-8"))
    log = {r["tmp_id"]: r for r in mp.load_jsonl(os.path.join(work, "findings-log.jsonl"))}
    red, blue = mp.load_outputs(work)
    return members, log, red, blue


def item_of(t, log, red, blue):
    r, b, g = red.get(t, {}), blue.get(t, {}), log[t]
    it = {"tmp_id": t, "file_line": b.get("corrected_file_line") or r.get("file_line") or g.get("file_line"),
          "category": r.get("category", g.get("category")), "severity_prov": r.get("severity", g.get("severity")),
          "summary": r.get("summary", g.get("summary")), "root_cause": r.get("root_cause"),
          "failure_scenario": r.get("failure_scenario"), "verdict": g.get("verdict"), "fix_final": g.get("diff"),
          "fix_source": g.get("diff_source")}
    for k in mp.DESIGN_K:
        it[k] = b.get(k, r.get(k))
    it["blue"] = {k: b.get(k) for k in ("verdict", "evidence", "vulnerable_code_check", "fix_suggestion_check",
                                        "needs_repro")}
    it["blue"]["fix_suggestion_check"] = mp.drop_same_diff(it["blue"]["fix_suggestion_check"], it["fix_final"])
    return it


def syntax_ng(target, diff):
    """Apply an automatically made diff to a copy of the target; if JS/JSON breaks, return the reason (send to SYNTH).
    Not checked without node and git"""
    node = shutil.which("node")
    if not node or not shutil.which("git"):
        return None
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "g.diff")
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(diff)
        status, note, bad = check_one(target, p, os.path.join(td, "t"), node)
    return None if status == "APPLIED" and not bad else "syntax NG (%s)" % note


def prepare(work, target, mask_file, force=False):
    outs = [os.path.join(work, p) for p in ("synth-auto.jsonl", "synth-in", os.path.join("synth", "auto"),
                                            "synth-work")]
    if not force and any(os.path.exists(p) for p in outs):
        print("NG: output already exists (overwrite with --force): " + ", ".join(p for p in outs if os.path.exists(p)))
        return 2
    members, log, red, blue = load_inputs(work)
    lang = mp.work_lang(work)
    mask = mp.Masker(target, mask_file, lang)
    for p in outs[1:]:
        rmtree(p)
    os.makedirs(outs[1], exist_ok=True)
    auto, packets, why, tree_fail = [], [], {}, 0
    for wid, ids in members.items():
        items = [item_of(t, log, red, blue) for t in ids]
        reason = None
        if len(ids) > 1:
            reason = "group"
        elif has_review(json.dumps(items, ensure_ascii=False)):
            reason = REVIEW
        else:
            try:
                diff, touched = strict_diff(target, items[0]["fix_final"] or "")
            except NoApply as e:
                reason = "does not apply (%s)" % e
            except (OSError, UnicodeDecodeError) as e:
                reason = "does not apply (%s)" % type(e).__name__
            else:
                reason = syntax_ng(target, diff)
        if reason is None:
            d = os.path.join(outs[2], wid)
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "group.diff"), "w", encoding="utf-8", newline="\n") as f:
                f.write(diff)
            it = items[0]
            row = {"work_id": wid, "members": ids, "fix_suggestion": diff, "fold_log": AUTO_NOTE}
            row.update({k: it.get(k) for k in mp.DESIGN_K})
            row.update({"unmerged_notes": [], "open_points": [], "applied_files": touched,
                        "checks": "strict diff generated (application is checked by synth_groups.py apply)"})
            auto.append(mask(row))
            continue
        why[wid] = reason
        base = mp.representative(list(ids), {t: {"verdict": log[t]["verdict"],
                                                 "severity": red.get(t, {}).get("severity", log[t].get("severity"))}
                                             for t in ids})
        tree = os.path.join(outs[3], wid)
        try:
            pre = make_tree(target, tree, next(it["fix_final"] for it in items if it["tmp_id"] == base))
        except OSError as e:  # no git, etc.
            print("NG: cannot create the work tree of %s: %s" % (wid, e))
            rmtree(tree)
            tree_fail += 1
            pre = False
        fwd = lambda x: os.path.abspath(x).replace(os.sep, "/")
        fin = "python3 %s finish --work %s --target %s --wid %s" % (fwd(__file__), fwd(work), fwd(target), wid)
        pk = mask({"work_id": wid, "members": ids, "base": base, "tree": fwd(tree),
                   "pre_applied": base if pre else None, "finish": fin,
                   "return": fwd(os.path.join(work, "synth", wid, RETURN)), "items": items})
        with open(os.path.join(outs[1], wid + ".json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(pk, f, ensure_ascii=False, indent=1)
        fs = sorted({p for it in items for _, p, _ in parse_diff(it["fix_final"] or "") if p})
        packets.append((wid, len(ids), reason, ",".join(fs)))
    with open(outs[0], "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in auto))
    os.makedirs(outs[2], exist_ok=True)
    with open(os.path.join(outs[2], PREP), "w", encoding="utf-8", newline="\n") as f:  # for masking diffs filled in by apply
        json.dump({"mask_file": os.path.abspath(mask_file), "lang": lang}, f, ensure_ascii=False)
    kinds = {}
    for _, _, r, _ in packets:
        k = r.split(" (")[0]
        kinds[k] = kinds.get(k, 0) + 1
    print("prepare: %d item(s): auto %d (synth/auto/, synth-auto.jsonl) / SYNTH %d (synth-in/: %s)"
          % (len(members), len(auto), len(packets), ", ".join("%s %d" % kv for kv in kinds.items()) or "-"))
    for wid, n, r, fs in packets:
        print("SYNTH\t%s\t%d\t%s\t%s" % (wid, n, r, fs))
    return 1 if tree_fail else 0


def copy_target(target, dst):
    def ignore(d, names):
        return [n for n in names if n in SKIP_DIRS] if os.path.realpath(d) == os.path.realpath(target) else []
    shutil.copytree(target, dst, ignore=ignore)


def check_one(target, diff, dst, node):
    """Run `git apply --check` and then apply the diff to a fresh copy dst of the target, and check the changed JS/JSON.
    (status APPLIED|CHECK_FAIL, note, number of problems)"""
    copy_target(target, dst)
    diff = os.path.abspath(diff)
    git = ["git", "-c", "core.autocrlf=false", "apply"]
    r = subprocess.run(git + ["--check", diff], cwd=dst, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if r.returncode == 0:
        r = subprocess.run(git + [diff], cwd=dst, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode:
        return "CHECK_FAIL", (r.stderr.strip().splitlines() or ["?"])[0], 1
    notes, bad = [], 0
    with open(diff, encoding="utf-8") as f:
        touched = sorted({p for _, p, _ in parse_diff(f.read()) if p})
    for p in touched:
        fp = os.path.join(dst, p)
        if p.endswith((".js", ".mjs", ".cjs")):
            if not node:
                notes.append(p + ":no node")
                continue
            c = subprocess.run([node, "--check", fp], capture_output=True, text=True, encoding="utf-8",
                               errors="replace")
            notes.append(p + (":ok" if c.returncode == 0 else ":NG"))
            bad += c.returncode != 0
        elif p.endswith(".json"):
            try:
                with open(fp, encoding="utf-8") as f:
                    json.load(f)
                notes.append(p + ":json ok")
            except (OSError, ValueError):
                notes.append(p + ":json NG")
                bad += 1
    return "APPLIED", " ".join(notes), bad


GIT_ID = ["-c", "user.name=synth", "-c", "user.email=synth@localhost", "-c", "commit.gpgsign=false",
          "-c", "core.autocrlf=false"]


def git(tree, *args):
    return subprocess.run(["git"] + GIT_ID + list(args), cwd=tree, capture_output=True)


def make_tree(target, tree, base_diff):
    """SYNTH's work tree: commit a copy of the target as the base, and apply the representative's final diff uncommitted
    if it applies. True if applied"""
    copy_target(target, tree)
    for a in (("init", "-q"), ("add", "-A"), ("commit", "-q", "--allow-empty", "-m", "base")):
        r = git(tree, *a)
        if r.returncode:
            raise OSError("git %s: %s" % (a[0], r.stderr.decode("utf-8", "replace").strip()))
    try:
        files = parse_diff(base_diff or "")
        if not files:
            return False
        new_text, noeol = {}, {}
        for old, new, hunks in files:
            if new is None or (old is not None and old != new):
                return False
            if old is None and os.path.exists(os.path.join(tree, new)):
                return False
            if new not in new_text:
                new_text[new], noeol[new] = ([], False) if old is None else read_text(tree, old)
            new_text[new] = apply_hunks(new_text[new], hunks, new)
    except (NoApply, OSError, UnicodeDecodeError):
        return False
    for rel, lines in new_text.items():
        p = os.path.join(tree, rel)
        os.makedirs(os.path.dirname(p) or tree, exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write("".join(with_eol(lines, noeol[rel])))
    return True


def finish(work, target, wid, out_dir):
    """Write the work tree changes as a strict `group.diff` to out_dir and check it on a fresh copy of the target"""
    tree = os.path.join(work, "synth-work", wid)
    if not os.path.isdir(os.path.join(tree, ".git")):
        print("NG: no work tree (created by prepare): " + tree)
        return 2
    git(tree, "add", "-A")
    r = git(tree, "diff", "--cached", "--no-color", "--no-ext-diff", "--no-renames", "--src-prefix=a/",
            "--dst-prefix=b/", "HEAD")
    if r.returncode or not r.stdout.strip():
        print("NG: %s no change (if this is needs-decision without a diff, write the reason to %s)" % (wid, NODIFF))
        return 1
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "group.diff")
    with open(path, "wb") as f:  # git's output as is (keeps the line endings of CRLF files too)
        f.write(r.stdout)
    with tempfile.TemporaryDirectory() as td:
        status, note, bad = check_one(target, path, os.path.join(td, "t"), shutil.which("node"))
    print("finish: %s %s %s -> %s" % (wid, status, note, path))
    return 1 if bad else 0


def read_return(wid, paths):
    """Read `return.json` written by SYNTH/SCA-SYNTH (the return value, one JSON line, UTF-8); return (row, problem)"""
    if len(paths) != 1:
        return None, ("%s is missing" % RETURN) if not paths else ("multiple %s: %s" % (RETURN, ", ".join(paths)))
    try:
        with open(paths[0], "rb") as f:
            obj = json.loads(f.read().decode("utf-8-sig"))
    except UnicodeDecodeError:
        return None, "%s is not UTF-8 (rewrite it with Write)" % RETURN
    except ValueError as e:
        return None, "%s is not JSON (%s)" % (RETURN, e)
    if not isinstance(obj, dict) or obj.get("work_id") != wid:
        return None, "%s is not a JSON object, or its work_id is not %s" % (RETURN, wid)
    miss = [k for k in (SCA_RET_K if "pkg_table" in obj else SYNTH_RET_K) if k not in obj]
    return obj, ("%s is missing keys: %s" % (RETURN, ",".join(miss))) if miss else None


def load_masker(work, target, masker):
    """Fill the list masker with the Masker of prepare's settings (once). Problem text, or None"""
    if not masker:
        try:
            with open(os.path.join(work, "synth", "auto", PREP), encoding="utf-8") as f:
                prep = json.load(f)
            masker.append(mp.Masker(target, prep["mask_file"], prep.get("lang") or mp.work_lang(work)))
        except (OSError, ValueError, KeyError) as e:
            return "cannot read the mask settings (prepare's %s): %s" % (PREP, e)
    return None


def fill_diff(work, target, row, paths, masker):
    """If the returned `fix_suggestion` is `@group.diff`, replace it with the content of group.diff (secret values become
    <masked>; `fix_note`, if any, goes in front). (row, problem)"""
    if len(paths) != 1:
        return None, "fix_suggestion is %s but group.diff is missing or there are several" % FILL
    why = load_masker(work, target, masker)
    if why:
        return None, why
    with open(paths[0], encoding="utf-8", newline="") as f:
        diff = f.read()
    row = dict(row)
    note = str(row.pop("fix_note", "") or "").rstrip("\n")
    row["fix_suggestion"] = masker[0]((note + "\n" if note else "") + diff)
    return row, None


def apply(work, target, force=False):
    out = os.path.join(work, "synth-apply")
    if os.path.exists(out):
        if not force:
            print("NG: output already exists (overwrite with --force): " + out)
            return 2
        rmtree(out)
    os.makedirs(out)
    members = json.load(open(os.path.join(work, "members.json"), encoding="utf-8"))
    found, nodiff, rets = {}, {}, {}
    for name, d in (("group.diff", found), (NODIFF, nodiff), (RETURN, rets)):
        for p in glob.glob(os.path.join(work, "synth", "**", name), recursive=True):
            d.setdefault(os.path.basename(os.path.dirname(p)), []).append(p)
    ap = os.path.join(work, "synth-auto.jsonl")
    autos = {r.get("work_id"): r for r in (mp.load_jsonl(ap) if os.path.isfile(ap) else [])}
    node = shutil.which("node")
    log, bad, rows, masker = [], 0, [], []
    for wid in members:
        row, why = autos.get(wid), None
        if row is None:
            msk = not load_masker(work, target, masker)  # prepare's mask settings (absent: nothing to mask with)
            for p in rets.get(wid, []) if msk else ():  # SYNTH output is masked on ingest (only diffs and trees stay)
                csl.mask_file(p, masker[0].vals)
            row, why = read_return(wid, rets.get(wid, []))
            if not why and row.get("fix_suggestion") == FILL:
                row, why = fill_diff(work, target, row, found.get(wid, []), masker)
            if not why and msk:
                row = masker[0](row)
        if why:
            log.append("%s\tRETURN_NG\t%s" % (wid, why))
            bad += 1
        else:
            rows.append(row)
    with open(os.path.join(work, "synth-out.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    for wid in members:
        ps = found.get(wid, [])
        nd = nodiff.get(wid, [])
        if not ps and len(nd) == 1:
            with open(nd[0], encoding="utf-8") as f:
                why = " ".join(f.read().split())
            if has_review(why):  # a group for which SYNTH made no diff as needs-decision; not missing
                log.append("%s\tNODIFF\t%s" % (wid, why[:120]))
                continue
        if len(ps) != 1 or nd:
            if nd and ps:
                why = "both group.diff and %s exist" % NODIFF
            elif nd:
                why = "%s has no \"%s\" (or 要検討), or there are several" % (NODIFF, REVIEW)
            else:
                why = "group.diff is missing" if not ps else "multiple group.diff: " + ", ".join(ps)
            log.append("%s\tMISSING\t%s" % (wid, why))
            bad += 1
            continue
        status, note, b = check_one(target, ps[0], os.path.join(out, wid), node)
        log.append("%s\t%s\t%s" % (wid, status, note))
        bad += b
    with open(os.path.join(out, "apply-log.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(log) + "\n")
    ok = sum("\tAPPLIED\t" in l and ":NG" not in l and "json NG" not in l for l in log)
    nds = sum("\tNODIFF\t" in l for l in log)
    print("apply: %d of %d group(s) applied and checked; %s without diff %d; problems %d (synth-apply/apply-log.txt);"
          " %d return(s) -> synth-out.jsonl" % (ok, len(members), REVIEW, nds, bad, len(rows)))
    for l in log:
        if "\tNODIFF\t" in l:
            print("INFO\t" + l)
        elif "\tAPPLIED\t" not in l or ":NG" in l or "json NG" in l:
            print("NG\t" + l)
    return 1 if bad else 0


def self_test():
    # masked diffs (the handoff files are masked on ingest) apply to the target's lines
    cur = ["a", "  secret: 'kb cat',", "b"]
    got = apply_hunks(cur, [(1, [" a", "-  secret: '<masked>',", "+  secret: process.env.S || '<masked>',", " b"])], "x")
    assert got == ["a", "  secret: process.env.S || 'kb cat',", "b"], got
    got = apply_hunks(cur, [(2, ["   secret: '<マスク>',", "+c"])], "x")
    assert got == ["a", "  secret: 'kb cat',", "c", "b"], got  # a masked context line keeps the target's text
    try:
        apply_hunks(cur, [(2, ["-  secret: '<masked>';"])], "x")
        raise AssertionError("the rest of a masked line is still compared")
    except NoApply:
        pass
    with tempfile.TemporaryDirectory() as d:
        tgt, work = os.path.join(d, "app"), os.path.join(d, "work")
        os.makedirs(os.path.join(tgt, "routes"))
        os.makedirs(os.path.join(tgt, ".git"))
        os.makedirs(os.path.join(work, "out"))
        src = "".join("l%d\n" % i for i in range(1, 31))
        with open(os.path.join(tgt, "routes", "a.js"), "w", encoding="utf-8", newline="\n") as f:
            f.write(src.replace("l1\n", "const secret = 'Sup3rS3cretValue';\n", 1))
        mf = os.path.join(d, "mask.txt")
        with open(mf, "w", encoding="utf-8") as f:
            f.write("Sup3rS3cretValue\n")
        # a diff without trailing context lines (git would not apply it); the header line numbers are off too
        loose = "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -9,3 +9,4 @@\n l10\n-l11\n+L11\n+L11b\n"
        far = "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -20,2 +20,2 @@\n-nothing\n+x\n"
        rows = [("R0101", loose, "CONFIRMED"), ("R0102", "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -20,1 +20,1 @@\n-l20\n+L20\n", "CONFIRMED"),
                ("R0103", "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -21,1 +21,1 @@\n-l21\n+L21\n", "PLAUSIBLE"),
                ("R0104", far, "CONFIRMED"), ("R0105", loose.replace("L11b", "needs decision: provisional"), "CONFIRMED"),
                ("R0106", "--- /dev/null\n+++ b/.gitignore\n@@ -0,0 +1,1 @@\n+node_modules/\n", "CONFIRMED"),
                ("R0107", "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -25,1 +25,1 @@\n-l25\n+function x( {\n", "CONFIRMED")]
        with open(os.path.join(work, "findings-log.jsonl"), "w", encoding="utf-8") as f:
            for t, dfx, v in rows:
                f.write(json.dumps({"tmp_id": t, "file_line": "routes/a.js:1", "severity": "High", "summary": "s",
                                    "verdict": v, "diff": dfx, "diff_source": "blue"}, ensure_ascii=False) + "\n")
        with open(os.path.join(work, "out", "red-01.jsonl"), "w", encoding="utf-8") as f:
            for t, _, _ in rows:
                f.write(json.dumps({"id": "R01-" + t[-2:], "file_line": "routes/a.js:1", "category": "x CWE-1",
                                    "severity": "High", "summary": "s Sup3rS3cretValue", "root_cause": "r",
                                    "failure_scenario": "f", "intent": "i"}, ensure_ascii=False) + "\n")
        with open(os.path.join(work, "out", "blue-01.jsonl"), "w", encoding="utf-8") as f:
            for t, _, v in rows:
                f.write(json.dumps({"n": "R01-" + t[-2:], "verdict": v, "evidence": "e"}, ensure_ascii=False) + "\n")
        mem = {"F1": ["R0102", "R0103"], "F2": ["R0101"], "F3": ["R0104"], "F4": ["R0105"], "F5": ["R0106"],
               "F6": ["R0107"]}
        chk = bool(shutil.which("node") and shutil.which("git"))  # F6 is a diff with broken syntax (sent to SYNTH when it can be checked)
        with open(os.path.join(work, "members.json"), "w", encoding="utf-8") as f:
            json.dump(mem, f)
        buf = io.StringIO()
        old, sys.stdout = sys.stdout, buf
        try:
            rc = prepare(work, tgt, mf)
            rc2 = prepare(work, tgt, mf)
        finally:
            sys.stdout = old
        out = buf.getvalue()
        assert rc == 0 and rc2 == 2, out
        assert ("auto 2" if chk else "auto 3") in out and ("SYNTH 4" if chk else "SYNTH 3") in out, out
        assert "group 1" in out and "needs-decision 1" in out and (not chk or "syntax NG 1" in out), out
        g = open(os.path.join(work, "synth", "auto", "F2", "group.diff"), encoding="utf-8").read()
        assert g.startswith("diff --git a/routes/a.js b/routes/a.js\n--- a/routes/a.js\n+++ b/routes/a.js\n@@ -8,7 +8,8 @@"), g
        assert "+L11b\n l12\n" in g, g
        assert os.path.exists(os.path.join(work, "synth", "auto", "F5", "group.diff"))
        autos = mp.load_jsonl(os.path.join(work, "synth-auto.jsonl"))
        assert [r["work_id"] for r in autos] == ["F2", "F5"] + ([] if chk else ["F6"]) and autos[0]["intent"] == "i", autos
        assert set(autos[0]) == set(SYNTH_RET_K), set(autos[0]) ^ set(SYNTH_RET_K)  # same keys as SYNTH's return value
        pk = json.load(open(os.path.join(work, "synth-in", "F1.json"), encoding="utf-8"))
        assert pk["base"] == "R0102" and len(pk["items"]) == 2, pk
        assert "Sup3rS3cretValue" not in json.dumps(pk, ensure_ascii=False) and "<masked>" in json.dumps(pk, ensure_ascii=False)
        assert sorted(os.listdir(os.path.join(work, "synth-in"))) == ["F1.json", "F3.json", "F4.json"] + (["F6.json"] if chk else [])
        assert pk["tree"].endswith("/synth-work/F1") and pk["finish"].endswith(" --wid F1"), pk
        assert pk["return"].endswith("/synth/F1/return.json"), pk
        if shutil.which("git"):
            # work tree: base committed; the representative's (R0102) diff is applied uncommitted; null for groups where it does not apply
            t1 = os.path.join(work, "synth-work", "F1")
            assert pk["pre_applied"] == "R0102" and os.path.isdir(os.path.join(t1, ".git")), pk
            a1 = os.path.join(t1, "routes", "a.js")
            assert "L20\n" in open(a1, encoding="utf-8").read()
            pk3 = json.load(open(os.path.join(work, "synth-in", "F3.json"), encoding="utf-8"))
            assert pk3["pre_applied"] is None, pk3
            # finish: after SYNTH adds the remaining member (R0103), write and check the strict diff
            with open(a1, encoding="utf-8") as f:
                s1 = f.read().replace("l21\n", "L21\n")
            with open(a1, "w", encoding="utf-8", newline="\n") as f:
                f.write(s1)
            fo = os.path.join(d, "fin", "F1")
            sys.stdout = io.StringIO()
            try:
                rc_f = finish(work, tgt, "F1", fo)
                rc_n = finish(work, tgt, "F3", os.path.join(d, "fin", "F3"))
                rc_m = finish(work, tgt, "F9", os.path.join(d, "fin", "F9"))
                out = sys.stdout.getvalue()
            finally:
                sys.stdout = old
            gd = open(os.path.join(fo, "group.diff"), encoding="utf-8").read()
            assert rc_f == 0 and "finish: F1 APPLIED routes/a.js:" in out, out
            assert gd.startswith("diff --git a/routes/a.js b/routes/a.js") and "+L20\n" in gd and "+L21\n" in gd, gd
            assert rc_n == 1 and "F3 no change" in out and rc_m == 2, out
            assert not os.path.exists(os.path.join(d, "fin", "F3")), "nothing is written when there is no change"
            # --force: can rebuild even with git's read-only objects
            sys.stdout = io.StringIO()
            try:
                rc_r = prepare(work, tgt, mf, force=True)
                out = sys.stdout.getvalue()
            finally:
                sys.stdout = old
            assert rc_r == 0 and "WARN" not in out and "L21\n" not in open(a1, encoding="utf-8").read(), out
            # in place of SYNTH's return, put group.diff for F1, F3 and F4 (F4 is a broken diff)
            for wid, dfx in (("F1", "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -19,3 +19,3 @@\n l19\n-l20\n+L20\n l21\n"),
                             ("F3", None), ("F4", "--- a/routes/a.js\n+++ b/routes/a.js\n@@ -1,1 +1,1 @@\n-nope\n+x\n")):
                p = os.path.join(work, "synth", "K1", wid)
                os.makedirs(p)
                if dfx:
                    with open(os.path.join(p, "group.diff"), "w", encoding="utf-8", newline="\n") as f:
                        f.write(dfx)
            if chk:  # F6 as fixed by SYNTH
                p = os.path.join(work, "synth", "K1", "F6")
                os.makedirs(p)
                with open(os.path.join(p, "group.diff"), "w", encoding="utf-8", newline="\n") as f:
                    f.write("--- a/routes/a.js\n+++ b/routes/a.js\n@@ -24,3 +24,3 @@\n l24\n-l25\n+L25\n l26\n")

            def ret(wid, enc="utf-8", **kw):  # SYNTH's return value (return.json)
                row = {k: [] for k in SYNTH_RET_K}
                row.update(work_id=wid, fold_log="folded in: 説明")  # non-ASCII, so cp932 differs from UTF-8
                row.update(kw)
                with open(os.path.join(work, "synth", "K1", wid, RETURN), "wb") as f:
                    f.write(json.dumps(row, ensure_ascii=False).encode(enc))

            ret("F1")
            ret("F3", enc="cp932")  # as written via Windows standard output
            ret("F4", work_id="F9")
            if chk:
                ret("F6")
            buf = io.StringIO()
            sys.stdout = buf
            try:
                rc = apply(work, tgt)
            finally:
                sys.stdout = old
            out = buf.getvalue()
            lg = open(os.path.join(work, "synth-apply", "apply-log.txt"), encoding="utf-8").read()
            assert rc == 1, out
            assert "F1\tAPPLIED" in lg and "F2\tAPPLIED" in lg and "F5\tAPPLIED" in lg, lg
            assert "F3\tMISSING" in lg and "F4\tCHECK_FAIL" in lg, lg
            assert not os.path.exists(os.path.join(work, "synth-apply", "F2", ".git"))
            assert "L11b" in open(os.path.join(work, "synth-apply", "F2", "routes", "a.js"), encoding="utf-8").read()
            # return.json: non-UTF-8 or a wrong work_id is RETURN_NG; correct ones and the automatic rows are joined in members order
            assert "F3\tRETURN_NG\treturn.json is not UTF-8" in lg and "F4\tRETURN_NG\t" in lg, lg
            so = os.path.join(work, "synth-out.jsonl")
            assert [r["work_id"] for r in mp.load_jsonl(so)] == ["F1", "F2", "F5", "F6"], open(so, encoding="utf-8").read()
            ret("F3")
            os.remove(os.path.join(work, "synth", "K1", "F4", RETURN))
            os.makedirs(os.path.join(work, "synth", "K2", "F4"))
            with open(os.path.join(work, "synth", "K2", "F4", RETURN), "w", encoding="utf-8") as f:
                f.write('{"work_id": "F4"}\n')
            # no-diff.txt: not missing when it gives a needs-decision reason; missing when the reason lacks needs-decision or
            # group.diff also exists
            ndp = os.path.join(work, "synth", "K1", "F3", NODIFF)
            f4 = os.path.join(work, "synth", "K1", "F4", "group.diff")
            os.remove(f4)

            def run_apply():
                sys.stdout = io.StringIO()
                try:
                    r = apply(work, tgt, force=True)
                    o = sys.stdout.getvalue()
                finally:
                    sys.stdout = old
                return r, o, open(os.path.join(work, "synth-apply", "apply-log.txt"), encoding="utf-8").read()

            with open(ndp, "w", encoding="utf-8") as f:
                f.write("an approach decision is required\n")
            with open(os.path.join(work, "synth", "K1", "F4", NODIFF), "w", encoding="utf-8") as f:
                f.write("要検討（運用判断）\n")  # legacy Japanese value is still accepted
            rc, out, lg = run_apply()
            assert rc == 1 and "F3\tMISSING" in lg and "F4\tNODIFF\t要検討（運用判断）" in lg, (out, lg)
            assert "F4\tRETURN_NG\treturn.json is missing keys: members,fold_log" in lg, lg  # needs-decision groups need a return too
            ret("F4")
            os.remove(os.path.join(work, "synth", "K2", "F4", RETURN))
            with open(ndp, "w", encoding="utf-8") as f:
                f.write("Needs decision (reason: an approach decision is required)\n")
            rc, out, lg = run_apply()
            assert rc == 0 and "F3\tNODIFF" in lg and "without diff 2; problems 0" in out, (out, lg)
            assert "6 return(s) -> synth-out.jsonl" in out and len(mp.load_jsonl(so)) == 6, out
            with open(os.path.join(os.path.dirname(ndp), "group.diff"), "w", encoding="utf-8", newline="\n") as f:
                f.write("--- a/routes/a.js\n+++ b/routes/a.js\n@@ -19,3 +19,3 @@\n l19\n-l20\n+L20\n l21\n")
            rc, out, lg = run_apply()
            assert rc == 1 and "F3\tMISSING\tboth group.diff and no-diff.txt exist" in lg, (out, lg)
            # fix_suggestion is @group.diff: apply fills in the content of group.diff (masked; fix_note in front)
            os.remove(os.path.join(os.path.dirname(ndp), "group.diff"))
            with open(os.path.join(work, "synth", "K1", "F1", "group.diff"), "a", encoding="utf-8", newline="\n") as f:
                f.write("+// Sup3rS3cretValue\n")
            ret("F1", fix_suggestion=FILL, fix_note="Needs decision (provisional diff).")
            rc, out, lg = run_apply()
            r1 = [r for r in mp.load_jsonl(so) if r["work_id"] == "F1"][0]
            assert r1["fix_suggestion"].startswith("Needs decision (provisional diff).\n--- a/routes/a.js\n") and "fix_note" not in r1, r1
            assert "<masked>" in r1["fix_suggestion"] and "Sup3rS3cretValue" not in r1["fix_suggestion"], r1
            # a return row written out in full is masked too, in synth-out.jsonl and in return.json
            ret("F1", open_points=["key Sup3rS3cretValue"])
            rc, out, lg = run_apply()
            r1 = [r for r in mp.load_jsonl(so) if r["work_id"] == "F1"][0]
            with open(os.path.join(work, "synth", "K1", "F1", RETURN), encoding="utf-8") as f:
                rj = f.read()
            assert r1["open_points"] == ["key <masked>"] and "Sup3rS3cretValue" not in rj and "<masked>" in rj, (r1, rj)
            ret("F1", fix_suggestion=FILL)
            os.rename(os.path.join(work, "synth", "K1", "F1", "group.diff"), os.path.join(d, "g1.diff"))
            rc, out, lg = run_apply()
            assert rc == 1 and "F1\tRETURN_NG\tfix_suggestion is @group.diff but group.diff is missing" in lg, lg
    with tempfile.TemporaryDirectory() as d:  # a file without a final newline
        tgt = os.path.join(d, "app")
        os.makedirs(tgt)
        with open(os.path.join(tgt, "b.js"), "w", encoding="utf-8", newline="\n") as f:
            f.write("b1\nb2\nb3")
        dfx = "--- a/b.js\n+++ b/b.js\n@@ -2,2 +2,2 @@\n b2\n-b3\n+B3\n"
        try:
            strict_diff(tgt, dfx)
            raise AssertionError("single-item automation conditions unchanged (a file without a final newline goes to SYNTH)")
        except NoApply as e:
            assert str(e) == "b.js: no newline at end of file", e
        if shutil.which("git"):
            tree = os.path.join(d, "tree")
            assert make_tree(tgt, tree, dfx + "@@ -1,1 +1,2 @@\n b1\n+b1x\n") is False  # hunks in an order that does not apply
            rmtree(tree)
            assert make_tree(tgt, tree, dfx) is True
            assert open(os.path.join(tree, "b.js"), encoding="utf-8", newline="").read() == "b1\nb2\nB3"
            r = git(tree, "diff", "--no-color")
            assert r.stdout.decode().count("\\ No newline at end of file") == 2, r.stdout
    print("self-test OK")
    return 0


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["--self-test"]:
        return self_test()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=("prepare", "finish", "apply"))
    ap.add_argument("--work", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--mask-file")
    ap.add_argument("--wid", help="finish: work_id of the group")
    ap.add_argument("--out", help="finish: output directory of group.diff (default: WORK/synth/<work_id>)")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)
    if a.step == "prepare":
        if not a.mask_file:
            ap.error("prepare requires --mask-file")
        return prepare(a.work, a.target, a.mask_file, a.force)
    if a.step == "finish":
        if not a.wid:
            ap.error("finish requires --wid")
        return finish(a.work, a.target, a.wid, a.out or os.path.join(a.work, "synth", a.wid))
    return apply(a.work, a.target, a.force)


if __name__ == "__main__":
    sys.exit(main())
