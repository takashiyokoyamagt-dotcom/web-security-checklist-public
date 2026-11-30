#!/usr/bin/env python3
"""Run the dependency vulnerability scan (SCA) that fits the detected stack (stdlib only).
Usage: run_sca_scan.py [target directory]
Same output and exit codes as run_sca_scan.sh (the bash version; console messages are now English). The .sh is a
thin wrapper that calls this file.
If a tool is missing or cannot run, the error is not swallowed; the script says so.
Finally, in the "== EPSS/KEV ==" section, fetch_epss_kev.py fetches EPSS and KEV for the vulnerability IDs in the
scan's standard output (failing to fetch does not change the scan's exit code). Environment variables:
SCA_EPSS_KEV=0 skips it, SCA_EPSS_KEV_OUT=where to save the result JSON (default: a temporary directory; never
inside the target directory), SCA_REPORT_LANG=ja|en the report language of the "EPSS/KEV:" skip line.
The "EPSS/KEV:" status line and its reasons are report text: the skip line written here is in SCA_REPORT_LANG, else
"report_lang" in run-config.json next to SCA_EPSS_KEV_OUT, else in work/run-config.json under the caller's current
directory (mode 3 runs it from the directory that holds work/), else en. fetch_epss_kev.py gets the same language
with --lang, except when it comes from run-config.json next to SCA_EPSS_KEV_OUT (it resolves that one itself from
the directory of its --out).
For the lookup, tool standard output is received through a pipe, shown and also kept in a temporary file. Because
standard output is no longer a terminal, tool colouring and table widths may differ from a direct run in a
terminal. The order of standard output and standard error lines may also change.
External commands are started with shell=False list arguments; executables are looked up on PATH as absolute
paths (before chdir; entries inside the target, relative entries and "." are excluded)
(npm.cmd etc. on Windows; started by absolute path only). The target path is never concatenated into a shell
string (the working directory is passed with cwd=).
fetch_epss_kev.py is looked up in this script's directory and started with sys.executable -I.
Exit codes 0=at least one SCA ran / 1=cannot change to the target, or no runnable SCA tool. Python 3.9+."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile

MSG_AUDIT_FAIL = "npm audit exited non-zero (vulnerabilities found or an execution error). Check the output above."


class _Out:
    """Standard output. Shows tool output (bytes) and, if needed, also keeps it in a temporary file"""

    def __init__(self):
        self.capture = None  # open temporary file (binary); None means no capture

    def line(self, text):
        # Headings and notes take the same path as tool output (via a FIFO in the bash version) and are captured too
        if self.capture is None:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
        else:
            self.raw((text + "\n").encode("utf-8"))

    def raw(self, data):
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        if self.capture is not None:
            self.capture.write(data)
            self.capture.flush()


def _run(out, argv, cwd=None):
    """Run argv with shell=False and stream standard output to out. Returns the exit code (127 if it cannot start)"""
    try:
        if out.capture is None:
            sys.stdout.flush()
            return subprocess.run(argv, cwd=cwd).returncode
        p = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE)
        while True:
            chunk = p.stdout.read1(65536)
            if not chunk:
                break
            out.raw(chunk)
        p.stdout.close()
        return p.wait()
    except OSError:
        return 127


def _under(path, base):
    """Whether path is inside base (base itself included)"""
    a = os.path.normcase(os.path.realpath(path)).rstrip("\\/") + os.sep
    b = os.path.normcase(os.path.realpath(base)).rstrip("\\/") + os.sep
    return a.startswith(b)


def _resolve_tools(target_abs):
    """Resolve the tools' absolute paths from a cleaned PATH, before chdir.
    On Windows the search puts the working directory first, so to avoid running a pip-audit.CMD etc. placed in the
    target, drop empty, ".", relative and in-target entries from PATH, and discard results inside the target.
    From then on tools are started by absolute path only"""
    entries = []
    for e in os.environ.get("PATH", "").split(os.pathsep):
        if e and e != "." and os.path.isabs(e) and not _under(e, target_abs):
            entries.append(e)
    if os.name == "nt":
        allowed = {".com", ".exe", ".bat", ".cmd"}
        exts = [x for x in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if x.lower() in allowed]
    else:
        exts = [""]
    tools = {}
    for name in ("npm", "pip-audit", "mvn", "osv-scanner"):
        tools[name] = None
        for d in entries:
            for x in exts:
                p = os.path.join(d, name + x)
                if os.path.isfile(p) and (os.name == "nt" or os.access(p, os.X_OK)) and not _under(p, target_abs):
                    tools[name] = os.path.abspath(p)
                    break
            if tools[name]:
                break
    return tools


def _scan_npm(out, state):
    out.line("== npm audit ==")
    npm = state["tools"]["npm"]
    if not npm:
        out.line("npm was not found. Install it and run the audit manually.")
        return
    audit = [npm, "audit", "--audit-level=high"]
    if os.path.isfile("package-lock.json") or os.path.isfile("npm-shrinkwrap.json"):
        if _run(out, audit) != 0:
            out.line(MSG_AUDIT_FAIL)
        state["ran_any"] = True
        return
    # Without a lockfile npm audit fails with ENOLOCK. The target is not changed: copy only package.json to a temporary directory, generate a lockfile there and audit it.
    out.line(
        "Note: there is no lockfile, so a lockfile is generated from package.json in a temporary directory and audited "
        "(the target is not changed). Ranges (^/~) resolve to the latest matching versions, which may differ from the "
        "versions actually installed. "
        "State in the report that there was no lockfile and the audit used a temporarily generated lockfile."
    )
    try:
        state["sca_tmp"] = tmp = tempfile.mkdtemp()
    except OSError:
        tmp = ""
    if not tmp or not os.path.isdir(tmp):
        out.line("Cannot create a temporary directory. Report npm audit as not performed.")
        return
    # Like cp, failures go to standard error (processing continues)
    for name in ("package.json", ".npmrc"):
        if name == ".npmrc" and not os.path.isfile(name):
            continue
        try:
            shutil.copy(name, tmp)
        except OSError as e:
            print(f"cp: cannot copy '{name}': {e.strerror or e}", file=sys.stderr)
    err_log = os.path.join(tmp, "err.log")
    with open(err_log, "wb") as ef:
        cmd = [npm, "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]
        try:
            rc = subprocess.run(cmd, cwd=tmp, stdout=subprocess.DEVNULL, stderr=ef).returncode
        except OSError:
            rc = 127
    if rc == 0:
        if _run(out, audit, cwd=tmp) != 0:
            out.line(MSG_AUDIT_FAIL)
        state["ran_any"] = True
    else:
        out.line("Generating a temporary lockfile failed (no network etc.). Report npm audit as not performed.")
        with open(err_log, "rb") as f:  # head -5
            head = b"".join(f.read().splitlines(keepends=True)[:5])
        if head and not head.endswith(b"\n"):
            head += b"\n"
        out.raw(head)


def _scan(out, state):
    isf = os.path.isfile
    if isf("package.json"):
        _scan_npm(out, state)

    if isf("requirements.txt") or isf("pyproject.toml"):
        out.line("== pip-audit ==")
        exe = state["tools"]["pip-audit"]
        if exe:
            if _run(out, [exe]) != 0:
                out.line("pip-audit exited non-zero (vulnerabilities found or an execution error). Check the output above.")
            state["ran_any"] = True
        else:
            out.line("pip-audit was not found. Install it with 'pip install pip-audit' and run it.")

    if isf("pom.xml") or isf("build.gradle") or isf("build.gradle.kts"):
        out.line("== OWASP Dependency-Check (Maven) ==")
        exe = state["tools"]["mvn"]
        if exe:
            if _run(out, [exe, "-q", "org.owasp:dependency-check-maven:check"]) != 0:
                out.line("dependency-check exited non-zero. Check the output above.")
            state["ran_any"] = True
        else:
            out.line("mvn was not found. Run OWASP Dependency-Check manually.")

    exe = state["tools"]["osv-scanner"]
    if exe:
        out.line("== osv-scanner (generic) ==")
        if _run(out, [exe, "-r", "."]) != 0:
            out.line("osv-scanner exited non-zero. Check the output above.")
        state["ran_any"] = True


# The "EPSS/KEV:" skip line is report text, per report language. "line" must stay the same wording as
# fetch_epss_kev.py STATUS_TEXT[lang]["none"] (test_portable_scripts.py checks this).
SKIP_TEXT = {
    "ja": {"line": "EPSS/KEV: 未取得（理由: {why}）", "off": "SCA_EPSS_KEV=0 で省略", "no_sca": "SCA未実施",
           "no_fetch": "fetch_epss_kev.py が見つからない", "out_inside": "SCA_EPSS_KEV_OUT が対象ディレクトリの中",
           "failed": "fetch_epss_kev.py が失敗（終了コード{rc}）", "tmp_inside": "作業用一時ディレクトリが対象の中",
           "no_tmp": "一時ファイルを作成できない"},
    "en": {"line": "EPSS/KEV: not retrieved (reason: {why})", "off": "skipped with SCA_EPSS_KEV=0",
           "no_sca": "SCA not performed", "no_fetch": "fetch_epss_kev.py not found",
           "out_inside": "SCA_EPSS_KEV_OUT is inside the target directory",
           "failed": "fetch_epss_kev.py failed (exit code {rc})",
           "tmp_inside": "the temporary work directory is inside the target", "no_tmp": "cannot create a temporary file"},
}


def _config_lang(path):
    try:
        with open(path, encoding="utf-8") as f:
            v = json.load(f).get("report_lang")
    except (OSError, ValueError, AttributeError):
        return None
    return v if v in SKIP_TEXT else None


def report_lang(epss_out, call_cwd=""):
    """(lang, pass_to_fetch): SCA_REPORT_LANG, else "report_lang" in run-config.json next to SCA_EPSS_KEV_OUT, else
    in <call_cwd>/work/run-config.json (the caller's current directory before cd to the target), else en.
    pass_to_fetch: fetch_epss_kev.py needs --lang (it can only find run-config.json next to its --out itself).
    An invalid value falls back to en (the scan itself must not fail over the report language)"""
    v = os.environ.get("SCA_REPORT_LANG") or ""
    if v in SKIP_TEXT:
        return v, True
    if epss_out:
        v = _config_lang(os.path.join(os.path.dirname(epss_out.rstrip("/\\") or epss_out), "run-config.json"))
        if v:
            return v, False
    if call_cwd:
        v = _config_lang(os.path.join(call_cwd, "work", "run-config.json"))
        if v:
            return v, True
    return "en", False


def _epss(out, state, script_dir, epss_kev, epss_out, epss_skip, epss_work):
    """epss_skip: a SKIP_TEXT key (or "")"""
    out.line("== EPSS/KEV ==")
    lang, explicit = report_lang(epss_out, state.get("call_cwd", ""))
    st = SKIP_TEXT[lang]
    why = st[epss_skip] if epss_skip else ""
    fetch = os.path.join(script_dir, "fetch_epss_kev.py")
    if epss_kev == "0":
        why = st["off"]
    elif why:
        pass
    elif not state["ran_any"]:
        why = st["no_sca"]
    elif not os.path.isfile(fetch):
        why = st["no_fetch"]
    elif epss_out:
        out_dir = os.path.dirname(epss_out.rstrip("/\\") or epss_out)  # like dirname(1), a trailing separator is ignored
        if os.path.isdir(out_dir) and _under(out_dir, os.getcwd()):
            why = st["out_inside"]
    if not why:
        epss_json = epss_out or os.path.join(epss_work, "epss-kev.json")
        # -I: do not load modules from the target (current) directory or PYTHON* variables. -X utf8 makes output UTF-8
        cmd = [sys.executable, "-I", "-X", "utf8", fetch, "--from-text", os.path.join(epss_work, "sca-output.txt"),
               "--out", epss_json, "--timeout", "10", "--max-seconds", "45", "--status-line"] + (["--lang", lang] if explicit else [])
        sys.stdout.flush()
        try:
            rc = subprocess.run(cmd).returncode
        except OSError:
            rc = 127
        if rc == 0:
            out.line(f"JSON: {epss_json} (copy it to where the report is saved)")
        else:
            why = st["failed"].format(rc=rc)
    if why:
        out.line(st["line"].format(why=why))


def main(argv):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", newline="\n")
        except (AttributeError, ValueError):
            pass
    # Before cd, make the script location and the output destination absolute (relative ones are relative to the caller's current directory)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    epss_kev = os.environ.get("SCA_EPSS_KEV") or "1"
    epss_out = os.environ.get("SCA_EPSS_KEV_OUT") or ""
    if epss_out and not os.path.isabs(epss_out):
        epss_out = os.path.join(os.getcwd(), epss_out)

    call_cwd = os.getcwd()  # work/run-config.json is looked up here (report language)
    target = argv[0] if argv and argv[0] else "."
    tools = None
    try:
        if target.startswith("-"):  # bash's cd "-x" treats it as an option and fails
            raise OSError("option-like target")
        target_abs = os.path.abspath(target)
        if not os.path.isdir(target_abs):
            raise OSError("not a directory")
        tools = _resolve_tools(target_abs)  # resolved before chdir
        os.chdir(target)
    except OSError:
        print(f"Cannot change to the target directory: {target} (check that it exists and is accessible)", file=sys.stderr)
        return 1

    out = _Out()
    state = {"ran_any": False, "sca_tmp": "", "tools": tools, "call_cwd": call_cwd}
    epss_work = ""
    epss_skip = ""
    # Run the cleanup (finally) on SIGTERM too
    try:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    except (ValueError, OSError):
        pass
    try:
        if epss_kev != "0":
            if _under(tempfile.gettempdir(), os.getcwd()):
                epss_skip = "tmp_inside"
            else:
                try:
                    epss_work = tempfile.mkdtemp(prefix="sca-epss-kev.")
                    out.capture = open(os.path.join(epss_work, "sca-output.txt"), "wb")
                except OSError:
                    epss_skip = "no_tmp"
        _scan(out, state)
        if out.capture is not None:
            out.capture.close()
            out.capture = None
        _epss(out, state, script_dir, epss_kev, epss_out, epss_skip, epss_work)
        if not state["ran_any"]:
            print("No runnable SCA tool was found. Report the SCA scan as not performed.", file=sys.stderr)
            return 1
        return 0
    except KeyboardInterrupt:
        return 130
    finally:
        if out.capture is not None:
            out.capture.close()
        if state["sca_tmp"]:
            shutil.rmtree(state["sca_tmp"], ignore_errors=True)
        if epss_work:
            try:
                os.remove(os.path.join(epss_work, "sca-output.txt"))
            except OSError:
                pass
            try:
                os.rmdir(epss_work)  # stays when the result JSON was put there
            except OSError:
                pass
        sys.stdout.flush()
        sys.stderr.flush()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
