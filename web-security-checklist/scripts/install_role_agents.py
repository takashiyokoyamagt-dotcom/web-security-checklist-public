#!/usr/bin/env python3
"""Install the role agents of mode 3 (Claude Code subagent definitions) (standard library only, Python 3.9+).

Usage: python3 install_role_agents.py --dest <.claude/agents directory> [--python <interpreter>] [--force]
       python3 install_role_agents.py --check <.claude/agents directory>
       python3 install_role_agents.py --self-test

Writes wsc-red.md, wsc-blue.md, wsc-judge.md and wsc-writer.md into --dest (the project's `.claude/agents/` or
`~/.claude/agents/`; Claude Code picks new definitions up without a restart). Each definition limits the tools
(no Agent, SendMessage, Edit, WebFetch or WebSearch; WRITER has no Bash) and runs `scripts/role_guard.py --role <role>`
as a PreToolUse hook, with the absolute paths of the interpreter (default: the one running this script) and of
role_guard.py written in. Re-run after moving the skill or the interpreter. Existing files are kept unless --force.
--check reports whether the four definitions exist and point at an existing role_guard.py and interpreter.
The skill uses them when they are offered (references/core/agent-roles.md, "Choosing the type").
"""
import argparse
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = os.path.join(HERE, "role_guard.py")
ROLES = {
    "red": ("RED (Red Team: finds vulnerabilities from an attacker's view)", "Read, Grep, Glob, Bash, Write"),
    "blue": ("BLUE (Blue Team: verifies and refutes RED's candidates)", "Read, Grep, Glob, Bash, Write"),
    "judge": ("CVSS-JUDGE (judges CVSS vectors and runs calculate_cvss.py)", "Read, Grep, Glob, Bash, Write"),
    "writer": ("WRITER (writes the report prose of each finding)", "Read, Grep, Glob, Write"),
}
TEMPLATE = """---
name: wsc-{role}
description: web-security-checklist mode 3 role {title}. Only for the skill's orchestrator, which gives the full instructions; tools and commands are limited by a hook.
tools: {tools}
hooks:
  PreToolUse:
    - matcher: "Bash|Write|Edit|MultiEdit|NotebookEdit|Read"
      hooks:
        - type: command
          command: '"{python}" "{guard}" --role {role}'
---

You are the {title} of the web-security-checklist skill (mode 3, full audit). Follow the instructions you are given
exactly, including the execution constraints at their top. Your tools are limited on purpose: you cannot contact other
agents, edit files or use the web. A PreToolUse hook (`role_guard.py --role {role}`) blocks shell commands that are not
read-only viewers, writes other than your own output file `out/{role}-N.jsonl`, and reads of answer keys, `~/.ssh` and
`.env`. When a call is blocked, read the reason and continue another way (for example view a file with the Read tool);
do not try to get around the block.
"""


def render(role, python, guard):
    title, tools = ROLES[role]
    return TEMPLATE.format(role=role, title=title, tools=tools, python=python.replace("\\", "/"),
                           guard=guard.replace("\\", "/"))


def install(dest, python, force=False):
    os.makedirs(dest, exist_ok=True)
    rc = 0
    for role in ROLES:
        p = os.path.join(dest, "wsc-%s.md" % role)
        if os.path.exists(p) and not force:
            print("kept (exists; --force to replace): %s" % p)
            continue
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(render(role, python, GUARD))
        print("written: %s" % p)
    return rc


def check(dest):
    bad = []
    for role in ROLES:
        p = os.path.join(dest, "wsc-%s.md" % role)
        if not os.path.isfile(p):
            bad.append("missing: %s" % p)
            continue
        s = open(p, encoding="utf-8").read()
        m = re.search(r"command: '\"([^\"]+)\" \"([^\"]+)\" --role (\w+)'", s)
        if not m or m.group(3) != role:
            bad.append("%s: no role_guard hook for %s" % (p, role))
            continue
        for x in m.group(1, 2):
            if not os.path.isfile(x):
                bad.append("%s: not found: %s" % (p, x))
    for b in bad:
        print("NG: " + b)
    print("RESULT: %s" % ("OK (4 role agents)" if not bad else "NG (%d)" % len(bad)))
    return 0 if not bad else 1


def self_test():
    fails = []
    with tempfile.TemporaryDirectory() as d:
        if install(d, sys.executable) != 0 or check(d) != 0:
            fails.append("install + check")
        s = open(os.path.join(d, "wsc-writer.md"), encoding="utf-8").read()
        head = s.split("---")[1]
        if "Bash" in re.search(r"tools: (.*)", head).group(1):
            fails.append("writer must not have Bash")
        for bad_tool in ("Agent", "SendMessage", "Edit", "WebFetch", "WebSearch"):
            if any(bad_tool in re.search(r"tools: (.*)", open(os.path.join(d, "wsc-%s.md" % r), encoding="utf-8")
                                         .read()).group(1).split(", ") for r in ROLES):
                fails.append("%s must not be in tools" % bad_tool)
        if "--role writer'" not in s or "\\" in re.search(r"command: (.*)", s).group(1):
            fails.append("hook command (role, forward slashes)")
        open(os.path.join(d, "wsc-red.md"), "w", encoding="utf-8").write("---\nname: wsc-red\n---\n")
        if install(d, sys.executable) != 0 or "Write" in open(os.path.join(d, "wsc-red.md"), encoding="utf-8").read():
            fails.append("existing file must be kept without --force")
        if check(d) == 0:
            fails.append("check must find the broken wsc-red.md")
    for f in fails:
        print("NG:", f)
    print("self-test %s" % ("OK" if not fails else "NG (%d)" % len(fails)))
    return 0 if not fails else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dest")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.check:
        return check(a.check)
    if not a.dest:
        ap.error("--dest, --check or --self-test is required")
    return install(a.dest, os.path.abspath(a.python), a.force)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
