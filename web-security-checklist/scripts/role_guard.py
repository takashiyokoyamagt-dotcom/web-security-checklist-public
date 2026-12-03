#!/usr/bin/env python3
"""PreToolUse hook for the role agents of mode 3 (standard library only, Python 3.9+).

Usage (from the hooks of the agent definitions made by install_role_agents.py; the hook input JSON is read from
stdin): python3 role_guard.py --role red|blue|judge|writer
       python3 role_guard.py --self-test

Turns the execution constraints of references/core/agent-roles.md into a mechanical block for the tools that can
change something or run something. Exit 0 = allow, exit 2 = block (the reason on stderr is shown to the agent so it
can continue another way, e.g. with the Read tool). Any error while deciding also blocks (fail closed).

- Bash (red, blue, judge): every command of a pipeline / list must be a read-only viewer: cat head tail wc cut sort
  uniq nl od xxd file stat ls pwd cd echo printf tr grep egrep fgrep rg diff basename dirname realpath, find (without
  -exec/-delete/-fprint...), sed (without -i and without the w/W/e commands), awk (without system(), getline and
  redirection to a quoted file or command), git with a read-only subcommand (log show diff blame ls-files ls-tree
  cat-file grep rev-parse rev-list status shortlog describe). judge may also run `python3 .../calculate_cvss.py ...`
  (and `export PATH=...`). Output redirection is allowed only to /dev/null or between streams; command substitution
  ($( ), backquotes, <( ), >( )), subshells and background jobs are blocked. Shell variables (`B=...`), `for NAME in
  WORDS`, `while`/`until`/`if` and the viewers test, [, read, seq, expr are allowed; the commands inside a loop or
  condition are checked like any other. writer has no shell.
- Write: only the role's own output file `out/<role>-N.jsonl` (rewriting it after an NG is allowed).
- Edit, MultiEdit, NotebookEdit: always blocked (the output is written once with Write).
- Read: blocked for answer keys (`*answer-key*`), `~/.ssh/` and `.env` files (`.env.example`/`.sample`/`.template`
  are allowed).
Other tools are allowed; which tools an agent has at all is set by the `tools` list of its definition (no Agent,
SendMessage, WebFetch or WebSearch).
"""
import json
import os
import re
import shlex
import sys

ROLES = ("red", "blue", "judge", "writer")
VIEWERS = {
    "cat", "head", "tail", "wc", "cut", "sort", "uniq", "nl", "od", "xxd", "file", "stat", "ls", "pwd", "cd", "echo",
    "printf", "tr", "grep", "egrep", "fgrep", "rg", "diff", "basename", "dirname", "realpath", "true", "false",
    "test", "[", "read", "seq", "expr",
}
KEYWORDS = {"for", "do", "done", "while", "until", "if", "then", "else", "elif", "fi", "!"}
GIT_READ = {"log", "show", "diff", "blame", "ls-files", "ls-tree", "cat-file", "grep", "rev-parse", "rev-list",
            "status", "shortlog", "describe"}
FIND_BAD = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
SEP = {";", "&&", "||", "|", "\n"}
REDIR = {">", ">>", ">&", "&>", ">|", "<", "<<", "<<<", "<&"}
OUT_NAME = {r: re.compile(r"^%s-\d+\.jsonl$" % r) for r in ROLES}
SED_WRITE = re.compile(r"(^|[;}\n])\s*(\d+|/[^/]*/|\$)?\s*[wWe](\s|$)|/[gpIiMm0-9]*w\s")
AWK_BAD = re.compile(r"system\s*\(|getline|>>?\s*\"|\|\s*\"|\|&")


class Blocked(Exception):
    pass


def tokens(cmd):
    if re.search(r"`|\$\(|<\(|>\(", cmd):
        raise Blocked("command substitution and process substitution are not allowed")
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>()\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError as e:
        raise Blocked("the command could not be parsed (%s)" % e)


def segments(toks):
    seg, out = [], []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in SEP:
            out.append(seg)
            seg = []
        elif t in ("(", ")"):
            raise Blocked("subshells are not allowed")
        elif t == "&":
            raise Blocked("background jobs are not allowed")
        elif t in REDIR or (t and set(t) <= set("<>&|") and t not in SEP):
            if t.startswith("<"):
                if t != "<":
                    raise Blocked("here-documents are not allowed")
                i += 1  # input redirection from a file is reading
            else:
                nxt = toks[i + 1] if i + 1 < len(toks) else ""
                if nxt not in ("/dev/null", "1", "2", "&1", "&2"):
                    raise Blocked("output redirection is allowed only to /dev/null")
                i += 1
            if seg and seg[-1] in ("1", "2"):  # 2>/dev/null: the stream number is not an argument
                seg.pop()
        else:
            seg.append(t)
        i += 1
    out.append(seg)
    return [s for s in out if s]


def check_segment(seg, role):
    # shell variables and simple loops/conditions are not commands (DVNA run 7: `B=...; cat $B/x` and
    # `for f in ...; do ...; done` were blocked 19 times although they only viewed files). The commands inside
    # them are checked as usual; command substitution stays blocked (tokens()).
    while seg and seg[0] in KEYWORDS:
        if seg[0] == "for":
            if len(seg) < 2 or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", seg[1]) or (len(seg) > 2 and seg[2] != "in"):
                raise Blocked("only `for NAME in WORDS` loops are allowed")
            return
        seg = seg[1:]
    while seg and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[0]):
        seg = seg[1:]
    if not seg:
        return
    prog = os.path.basename(seg[0]).lower()
    if prog.endswith(".exe"):
        prog = prog[:-4]
    args = seg[1:]
    if prog in VIEWERS:
        return
    if prog == "find":
        bad = [a for a in args if a in FIND_BAD]
        if bad:
            raise Blocked("find %s is not allowed" % bad[0])
        return
    if prog == "sed":
        if any(a == "-i" or a.startswith("-i") and not a.startswith("-in") or a.startswith("--in-place") for a in args):
            raise Blocked("sed -i is not allowed")
        if any(not a.startswith("-") and SED_WRITE.search(a) for a in args):
            raise Blocked("the sed w/W/e commands are not allowed")
        return
    if prog in ("awk", "gawk", "mawk"):
        if any(AWK_BAD.search(a) for a in args):
            raise Blocked("awk system(), getline and redirection are not allowed")
        return
    if prog == "git":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] == "-C":
                i += 2
            elif args[i] in ("--no-pager", "-P") or args[i].startswith("--git-dir=") or args[i].startswith("--work-tree="):
                i += 1
            else:
                raise Blocked("git option %s is not allowed" % args[i])
        sub = args[i] if i < len(args) else ""
        if sub not in GIT_READ:
            raise Blocked("git %s is not allowed (read-only subcommands only)" % (sub or "(none)"))
        if any(a.startswith("--output") or a == "--ext-diff" for a in args[i + 1:]):
            raise Blocked("git --output / --ext-diff is not allowed")
        return
    if role == "judge":
        if prog == "export" and args and all(re.match(r"^PATH=", a) for a in args):
            return
        if prog in ("python3", "python", "py"):
            script = next((a for a in args if not a.startswith("-")), "")
            if os.path.basename(script) == "calculate_cvss.py":
                return
            raise Blocked("judge may run only scripts/calculate_cvss.py with python")
    raise Blocked("%s is not allowed for %s (read-only viewers only; use the Read tool to view files)" % (prog, role))


def check_bash(cmd, role):
    if role == "writer":
        raise Blocked("writer has no shell")
    for seg in segments(tokens(cmd)):
        check_segment(seg, role)


def check_write(path, role):
    p = os.path.normpath(str(path or ""))
    if not OUT_NAME[role].match(os.path.basename(p)) or os.path.basename(os.path.dirname(p)) != "out":
        raise Blocked("%s may write only its own output file out/%s-N.jsonl" % (role, role))


def check_read(path):
    p = str(path or "").replace("\\", "/")
    base = p.rsplit("/", 1)[-1].lower()
    if "answer-key" in p.lower():
        raise Blocked("answer keys must not be read")
    if "/.ssh/" in "/" + p:
        raise Blocked("~/.ssh must not be read")
    if re.match(r"^\.env(\..+)?$", base) and not re.search(r"\.(example|sample|template|dist)$", base):
        raise Blocked(".env files must not be read (secrets); .env.example is fine")


def decide(event, role):
    tool = event.get("tool_name", "")
    ti = event.get("tool_input") or {}
    if tool == "Bash":
        check_bash(str(ti.get("command", "")), role)
    elif tool == "Write":
        check_write(ti.get("file_path"), role)
    elif tool in ("Edit", "MultiEdit", "NotebookEdit"):
        raise Blocked("%s is not allowed; write the output file once with Write" % tool)
    elif tool == "Read":
        check_read(ti.get("file_path"))


def main(argv):
    if argv[1:] == ["--self-test"]:
        return self_test()
    if len(argv) != 3 or argv[1] != "--role" or argv[2] not in ROLES:
        print("usage: role_guard.py --role red|blue|judge|writer | --self-test", file=sys.stderr)
        return 2
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8", "replace") or "{}")
        decide(event, argv[2])
        return 0
    except Blocked as e:
        print("role_guard (%s): blocked: %s" % (argv[2], e), file=sys.stderr)
        return 2
    except Exception as e:  # fail closed
        print("role_guard (%s): blocked (error while checking: %s)" % (argv[2], e), file=sys.stderr)
        return 2


def self_test():
    ok_cases = [
        ("red", "cd /b/app-d && cat -n core/appHandler.js | sed -n '30,60p'"),
        ("red", "grep -rn 'md5' core routes 2>/dev/null | head -20"),
        ("red", "git -C app-d log --oneline -5 && git -C app-d show HEAD:server.js | head"),
        ("blue", "wc -l server.js; awk 'NR>=20 && NR<=30 {print NR\": \"$0}' server.js"),
        ("blue", "find . -name '*.js' -not -path './node_modules/*' | sort"),
        ("blue", "grep -n secret config.js | sed -E 's/([:=][[:space:]]*).*/\\1<masked>/'"),
        ("red", "od -c f | head -3 2>&1"),
        ("judge", "export PATH=/x/pybin:$PATH && python3 scripts/calculate_cvss.py --v3-vector 'CVSS:3.1/AV:N'"),
        ("judge", "cat judge-in/batch-1.md | head -50"),
        ("judge", "B=/x/work; S=$B/.claude; cat $B/judge-in/batch-1.md | head"),
        ("judge", "for v in a b; do python3 scripts/calculate_cvss.py --v3-vector \"$v\"; done"),
        ("blue", "for f in a.js b.js; do echo == $f; sed -n '1,5p' $f; done"),
        ("blue", "while read l; do grep -n \"$l\" x; done < list.txt"),
        ("red", "if [ -f a ]; then cat a; else ls; fi"),
        ("red", "LC_ALL=C sort a | uniq -c"),
    ]
    bad_cases = [
        ("red", "rm -rf /tmp/x"), ("red", "echo x > out.txt"), ("red", "cat a >> b"), ("red", "sed -i 's/a/b/' f"),
        ("red", "sed -n 's/a/b/w x' f"), ("red", "awk '{print > \"x\"}' f"), ("red", "awk 'BEGIN{system(\"id\")}'"),
        ("red", "find . -name x -delete"), ("red", "find . -exec rm {} ;"), ("red", "git checkout ."),
        ("red", "git -c core.pager=x log"), ("red", "git diff --output=x"), ("red", "npm install"),
        ("red", "curl https://example.com"), ("red", "node server.js"), ("red", "cat $(echo /etc/passwd)"),
        ("red", "cat `id`"), ("red", "(cd x && ls)"), ("red", "sleep 9 &"), ("red", "cat a\nrm b"),
        ("red", "python3 scripts/calculate_cvss.py"), ("red", "X=1 rm a"),
        ("red", "for f in a; do rm $f; done"), ("red", "for f in $(ls); do cat $f; done"), ("red", "if true; then rm a; fi"),
        ("blue", "while true; do curl x; done"), ("red", "for; do ls; done"), ("red", "cat <<EOF\nx\nEOF"),
        ("blue", "xargs rm < list"), ("blue", "tee x < a"), ("judge", "python3 -c 'import os'"),
        ("judge", "python3 other.py"), ("writer", "cat a"), ("red", "cat a | sh"), ("red", "'unterminated"),
    ]
    fails = []
    for role, cmd in ok_cases:
        try:
            check_bash(cmd, role)
        except Blocked as e:
            fails.append("should allow (%s): %r: %s" % (role, cmd, e))
    for role, cmd in bad_cases:
        try:
            check_bash(cmd, role)
            fails.append("should block (%s): %r" % (role, cmd))
        except Blocked:
            pass
    w_ok = [("red", "/b/work/out/red-03.jsonl"), ("writer", "C:\\b\\work\\out\\writer-2.jsonl"), ("judge", "out/judge-11.jsonl")]
    w_bad = [("red", "/b/work/out/blue-03.jsonl"), ("red", "/b/work/red-03.jsonl"), ("writer", "/tmp/v.py"),
             ("blue", "/b/app-d/server.js"), ("judge", "/b/work/out/judge-1.jsonl.bak")]
    for role, p in w_ok:
        try:
            check_write(p, role)
        except Blocked as e:
            fails.append("should allow write (%s): %s: %s" % (role, p, e))
    for role, p in w_bad:
        try:
            check_write(p, role)
            fails.append("should block write (%s): %s" % (role, p))
        except Blocked:
            pass
    r_bad = ["/x/evals/sample-vulnerable-app-answer-key.md", "/home/u/.ssh/id_rsa", "/b/app-d/.env", "C:\\b\\.env.production"]
    r_ok = ["/b/app-d/.env.example", "/b/app-d/server.js", "/b/app-d/vars.env"]
    for p in r_bad:
        try:
            check_read(p)
            fails.append("should block read: %s" % p)
        except Blocked:
            pass
    for p in r_ok:
        try:
            check_read(p)
        except Blocked as e:
            fails.append("should allow read: %s: %s" % (p, e))
    for tool in ("Edit", "MultiEdit", "NotebookEdit"):
        try:
            decide({"tool_name": tool, "tool_input": {}}, "writer")
            fails.append("should block %s" % tool)
        except Blocked:
            pass
    decide({"tool_name": "Grep", "tool_input": {"pattern": "x"}}, "red")  # other tools pass
    import subprocess
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--role", "red"], input=json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": "rm x"}}).encode(), capture_output=True)
    if r.returncode != 2 or b"blocked" not in r.stderr:
        fails.append("hook process: rm not blocked with exit 2 (rc %d)" % r.returncode)
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--role", "red"], input=json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": "ls"}}).encode(), capture_output=True)
    if r.returncode != 0:
        fails.append("hook process: ls not allowed (rc %d)" % r.returncode)
    r = subprocess.run([sys.executable, os.path.abspath(__file__), "--role", "red"], input=b"not json",
                       capture_output=True)
    if r.returncode != 2:
        fails.append("hook process: bad input should fail closed (rc %d)" % r.returncode)
    for f in fails:
        print("NG:", f)
    n = len(ok_cases) + len(bad_cases) + len(w_ok) + len(w_bad) + len(r_bad) + len(r_ok) + 6
    print("self-test %s (%d cases)" % ("OK" if not fails else "NG (%d)" % len(fails), n))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
