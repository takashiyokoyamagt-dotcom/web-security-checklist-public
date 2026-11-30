#!/usr/bin/env python3
"""Tests for detect_stack.py / run_sca_scan.py (ports of the bash versions) (unittest, stdlib only).
Run: python test_portable_scripts.py
[1] Fixed expectations: temporary fixtures per stack and per DB detection, the standard error of unknown_stack.
[2] Equivalence: run the original bash version, taken with `git show <commit before the port>:web-security-checklist/scripts/<name>.sh`,
    with bash in an OS temporary directory and compare standard output, standard error and exit code for the same input
    (skipped without bash). The original's Japanese console messages are translated with ORIG_EN before the comparison.
    With WSC_REQUIRE_ORIG=1, failing to get the original bash version is a failure instead of a skip (for CI).
    SCA uses fake tools on PATH (.cmd on Windows, plus shell shims for the bash version) and a fake fetch_epss_kev.py;
    no real scan and no EPSS/KEV network access.
[3] A target path containing spaces, Japanese, `;`, `$(...)` or backquotes is never executed as a command.
Python 3.9+."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
IS_WIN = os.name == "nt"
# Last commit before the port (bash version). After the merge main has the port, so pin a commit, not a branch name.
ORIG_REF = "a4c5fc37fc0619f958bcab621a5d4d01c35f4558"
REQUIRE_ORIG = os.environ.get("WSC_REQUIRE_ORIG") == "1"

BASH = shutil.which("bash")
if BASH:
    try:  # do not use a bash that does not work, such as WSL's bash.exe
        _r = subprocess.run([BASH, "-c", "echo ok"], capture_output=True, timeout=30)
        if _r.stdout.strip() != b"ok":
            BASH = None
    except (OSError, subprocess.SubprocessError):
        BASH = None
CYGPATH = shutil.which("cygpath")
SKIP_BASH = "no bash, so equivalence with the original shell version was not checked"

# The console messages of the ported scripts are English since the English edition; the original bash versions
# print them in Japanese. Before comparing, the original's output (and the capture the stub fetch hashes) is
# translated with this table. The "EPSS/KEV:" skip line is report text: the port prints it in the report language
# (default en; SKIP_TEXT of run_sca_scan.py), the original in Japanese, so its lines are in the table too.
ORIG_EN = [
    ("対象ディレクトリに移動できません: ", "Cannot change to the target directory: "),
    (" (存在とアクセス権を確認してください)", " (check that it exists and is accessible)"),
    ("npm audit が非ゼロ終了しました(脆弱性検出 or 実行エラー)。上記出力を確認してください。",
     "npm audit exited non-zero (vulnerabilities found or an execution error). Check the output above."),
    ("注意: lockfileが無いため、package.jsonから一時ディレクトリでlockfileを生成して監査します(対象は変更しません)。"
     "範囲指定(^/~)は最新の該当版に解決されるため、実際に導入される版と異なる可能性があります。"
     "報告書には「lockfile無し・一時生成lockfileで監査」と明記してください。",
     "Note: there is no lockfile, so a lockfile is generated from package.json in a temporary directory and audited "
     "(the target is not changed). Ranges (^/~) resolve to the latest matching versions, which may differ from the "
     "versions actually installed. "
     "State in the report that there was no lockfile and the audit used a temporarily generated lockfile."),
    ("一時ディレクトリを作成できません。npm auditは未実施として報告してください。",
     "Cannot create a temporary directory. Report npm audit as not performed."),
    ("lockfileの一時生成に失敗しました(ネットワーク不可等)。npm auditは未実施として報告してください。",
     "Generating a temporary lockfile failed (no network etc.). Report npm audit as not performed."),
    ("npm が見つかりません。手動でインストールして実行してください。", "npm was not found. Install it and run the audit manually."),
    ("pip-audit が非ゼロ終了しました(脆弱性検出 or 実行エラー)。上記出力を確認してください。",
     "pip-audit exited non-zero (vulnerabilities found or an execution error). Check the output above."),
    ("pip-audit が見つかりません。'pip install pip-audit' でインストールしてから実行してください。",
     "pip-audit was not found. Install it with 'pip install pip-audit' and run it."),
    ("dependency-check が非ゼロ終了しました。上記出力を確認してください。", "dependency-check exited non-zero. Check the output above."),
    ("mvn が見つかりません。手動でOWASP Dependency-Checkを実行してください。", "mvn was not found. Run OWASP Dependency-Check manually."),
    ("== osv-scanner (汎用) ==", "== osv-scanner (generic) =="),
    ("osv-scanner が非ゼロ終了しました。上記出力を確認してください。", "osv-scanner exited non-zero. Check the output above."),
    ("（報告書と同じ保存先へ複製する）", " (copy it to where the report is saved)"),
    ("実行可能なSCAツールが見つかりませんでした。SCAスキャンは未実施として報告してください。",
     "No runnable SCA tool was found. Report the SCA scan as not performed."),
    ("unknown_stack: 該当する言語別referenceが見つかりませんでした。"
     "references/checklists/principles.md の原則ベースで判断してください。",
     "unknown_stack: no matching language-specific reference was found. "
     "Decide based on the principles in references/checklists/principles.md."),
    ("EPSS/KEV: 未取得（理由: SCA_EPSS_KEV=0 で省略）", "EPSS/KEV: not retrieved (reason: skipped with SCA_EPSS_KEV=0)"),
    ("EPSS/KEV: 未取得（理由: SCA未実施）", "EPSS/KEV: not retrieved (reason: SCA not performed)"),
    ("EPSS/KEV: 未取得（理由: fetch_epss_kev.py が見つからない）", "EPSS/KEV: not retrieved (reason: fetch_epss_kev.py not found)"),
    ("EPSS/KEV: 未取得（理由: SCA_EPSS_KEV_OUT が対象ディレクトリの中）",
     "EPSS/KEV: not retrieved (reason: SCA_EPSS_KEV_OUT is inside the target directory)"),
    ("EPSS/KEV: 未取得（理由: 作業用一時ディレクトリが対象の中）",
     "EPSS/KEV: not retrieved (reason: the temporary work directory is inside the target)"),
    ("EPSS/KEV: 未取得（理由: 一時ファイルを作成できない）", "EPSS/KEV: not retrieved (reason: cannot create a temporary file)"),
] + [("EPSS/KEV: 未取得（理由: fetch_epss_kev.py が失敗（終了コード%d））" % n,
       "EPSS/KEV: not retrieved (reason: fetch_epss_kev.py failed (exit code %d))" % n) for n in (1, 2, 3, 127)]


def to_en(text):
    """Translate the original bash version's Japanese console messages (ORIG_EN)"""
    for ja, en in ORIG_EN:
        text = text.replace(ja, en)
    return text


def benv(extra=None):
    env = dict(os.environ)
    env["LANG"] = env["LC_ALL"] = "C.UTF-8"  # make file names UTF-8 for cygwin-style bash
    env.update(extra or {})
    return env


def to_bash(path):
    """Path in the form passed to bash (/c/... for cygwin-style bash)"""
    if CYGPATH:
        r = subprocess.run([CYGPATH, "-u", path], capture_output=True, env=benv())
        if r.returncode == 0:
            return r.stdout.decode("utf-8", "replace").strip()
    return path.replace("\\", "/") if IS_WIN else path


def fwd(p):
    return p.replace("\\", "/")


def git_show(name):
    r = subprocess.run(
        ["git", "-C", REPO, "show", f"{ORIG_REF}:web-security-checklist/scripts/{name}"],
        capture_output=True,
    )
    if r.returncode != 0:
        msg = f"git show {ORIG_REF}:{name} failed: {r.stderr.decode('utf-8', 'replace')[:200]}"
        if REQUIRE_ORIG:
            raise AssertionError(msg)
        raise unittest.SkipTest(msg)
    return r.stdout


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def _rb(p):
    with open(p, "rb") as f:
        return f.read()


def norm(b):
    return b.decode("utf-8", "replace").replace("\r\n", "\n")


# ---------------------------------------------------------------- detect_stack
class DetectBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wsc-detect-")
        cls.fx = os.path.join(cls.tmp, "fx")
        os.makedirs(cls.fx)
        cls.orig = None
        if BASH:
            try:
                d = os.path.join(cls.tmp, "orig", "scripts")
                write(os.path.join(d, "detect_stack.sh"), git_show("detect_stack.sh"))
                cls.orig = os.path.join(d, "detect_stack.sh")
            except unittest.SkipTest:
                cls.orig = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def tree(self, name, files):
        d = os.path.join(self.fx, name)
        os.makedirs(d)
        for rel, data in files.items():
            write(os.path.join(d, rel), data)
        return d

    @staticmethod
    def _n(res):
        out = re.sub(r"(?m)^(\S+): .*?/\.\./references/", r"\1: <S>/../references/", norm(res.stdout))
        return out, norm(res.stderr), res.returncode

    def new(self, *args, cwd=None):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "detect_stack.py"), *args],
                           capture_output=True, cwd=cwd)
        return self._n(r)

    def old(self, *args, cwd=None):
        r = subprocess.run([BASH, to_bash(self.orig), *args], capture_output=True, cwd=cwd, env=benv())
        out = self._n(r)
        # The P3 restructuring moved the references (the original shell prints the old paths)
        mv = lambda s: s.replace("references/principles.md", "references/checklists/principles.md").replace(
            "references/database.md", "references/checklists/database/_index.md")
        return tuple(to_en(mv(x)) if isinstance(x, str) else x for x in out)


# name -> (files, expected kinds of lines, whether standard error is written)
CASES = {
    "node_pkg": ({"package.json": "{}"}, ["nodejs-typescript"], False),
    "node_tsconfig": ({"tsconfig.json": "{}"}, ["nodejs-typescript"], False),
    "py_req": ({"requirements.txt": "flask"}, ["python"], False),
    "py_pyproject": ({"pyproject.toml": "[x]"}, ["python"], False),
    "py_pipfile": ({"Pipfile": "x"}, ["python"], False),
    "java_pom": ({"pom.xml": "<p/>"}, ["java"], False),
    "java_gradle": ({"build.gradle": "x"}, ["java"], False),
    "java_kts": ({"build.gradle.kts": "x"}, ["java"], False),
    "multi": ({"package.json": "{}", "requirements.txt": "x", "pom.xml": "x"},
              ["nodejs-typescript", "python", "java"], False),
    "unknown_empty": ({}, [], True),
    "unknown_readme": ({"README.md": "pg prisma"}, [], True),
    "db_pg": ({"package.json": '{"dependencies":{"pg":"8"}}'}, ["nodejs-typescript", "database"], False),
    "db_mysql2": ({"package.json": '{"mysql2":"1"}'}, ["nodejs-typescript", "database"], False),
    "db_prisma_upper": ({"requirements.txt": "PRISMA\n"}, ["python", "database"], False),
    "db_django": ({"requirements.txt": "Django==5"}, ["python", "database"], False),
    "db_pyproject": ({"pyproject.toml": "sqlalchemy"}, ["python", "database"], False),
    "db_hibernate": ({"pom.xml": "<a>hibernate</a>"}, ["java", "database"], False),
    "db_gradle": ({"build.gradle": "jdbc"}, ["java", "database"], False),
    # Changed from the old .sh in P4 (P4_CHANGED is left out of the equivalence comparison with the old shell)
    "db_kts": ({"build.gradle.kts": "prisma"}, ["java", "database"], False),
    "db_pipfile": ({"Pipfile": "django"}, ["python", "database"], False),
    "db_substring_pg": ({"package.json": '{"scripts":{"upgrade":"x"}}'}, ["nodejs-typescript"], False),
    "db_substring_others": ({"requirements.txt": "jpackage\ndjangoish\nmypgtool\n"}, ["python"], False),
    "db_pg_promise": ({"package.json": '{"dependencies":{"pg-promise":"11"}}'}, ["nodejs-typescript", "database"], False),
    "db_sqlite3": ({"package.json": '{"dependencies":{"better-sqlite3":"9","sqlite3":"5"}}'},
                   ["nodejs-typescript", "database"], False),
    "db_mongodb": ({"package.json": '{"dependencies":{"mongodb":"6"}}'}, ["nodejs-typescript", "database"], False),
    "db_prisma_scoped": ({"package.json": '{"dependencies":{"@prisma/client":"5"}}'}, ["nodejs-typescript", "database"], False),
    "db_psycopg2": ({"requirements.txt": "psycopg2-binary==2.9\n"}, ["python", "database"], False),
    "db_spring_jpa": ({"pom.xml": "<artifactId>spring-boot-starter-data-jpa</artifactId>"}, ["java", "database"], False),
    "db_only_no_stack": ({"requirements.txt": ""}, ["python"], False),
    "db_binary": ({"requirements.txt": b"\xff\xfe\x00 psycopg \x80"}, ["python", "database"], False),
    "no_db": ({"package.json": '{"name":"x","dependencies":{"express":"4"}}'}, ["nodejs-typescript"], False),
    "dir_named_like_file": ({"package.json/x": "y"}, [], True),  # package.json is a directory
    "space_jp_path": ({"package.json": "{}", "requirements.txt": "x"}, ["nodejs-typescript", "python"], False),
}


P4_CHANGED = {"db_kts", "db_pipfile", "db_substring_pg", "db_substring_others", "db_pg_promise", "db_sqlite3",
              "db_mongodb", "db_prisma_scoped", "db_psycopg2", "db_spring_jpa"}


class TestDetectFixed(DetectBase):
    def test_cases(self):
        for name, (files, kinds, has_err) in CASES.items():
            with self.subTest(name):
                dname = "空白 日本語 " + name if name == "space_jp_path" else name
                d = self.tree(dname, files)
                out, err, rc = self.new(d)
                self.assertEqual(rc, 0)
                self.assertEqual([l.split(":")[0] for l in out.splitlines()], kinds)
                self.assertEqual(bool(err), has_err)
                if has_err:
                    self.assertTrue(err.startswith("unknown_stack: "))

    def test_default_and_empty_arg_use_cwd(self):
        d = self.tree("cwd_case", {"pom.xml": "x"})
        for args in ((), ("",)):
            out, err, rc = self.new(*args, cwd=d)
            self.assertEqual((out.split(":")[0], err, rc), ("java", "", 0))

    def test_missing_target(self):
        out, err, rc = self.new(os.path.join(self.fx, "no_such_dir"))
        self.assertEqual((out, rc), ("", 0))
        self.assertTrue(err.startswith("unknown_stack: "))


class TestDetectEquivalence(DetectBase):
    def test_same_as_original_shell(self):
        if not BASH or not self.orig:
            self.skipTest(SKIP_BASH)
        n = 0
        for name, (files, _k, _e) in CASES.items():
            if name in P4_CHANGED:
                continue
            with self.subTest(name):
                d = self.tree("eq_" + name, files)
                self.assertEqual(self.new(d), self.old(d))
                n += 1
        d = self.tree("eq_cwd", {"package.json": "{}", "pg": ""})
        self.assertEqual(self.new(cwd=d), self.old(cwd=d))
        self.assertEqual(self.new("", cwd=d), self.old("", cwd=d))
        missing = os.path.join(self.fx, "nope")
        self.assertEqual(self.new(missing), self.old(missing))
        print(f"\n[detect_stack equivalence] compared {n + 3} cases", file=sys.stderr)

    def test_sh_wrapper(self):
        if not BASH:
            self.skipTest(SKIP_BASH)
        d = self.tree("wrap", {"package.json": '{"pg":1}'})
        r = subprocess.run([BASH, to_bash(os.path.join(HERE, "detect_stack.sh")), d],
                           capture_output=True, env=benv())
        self.assertEqual(self._n(r), self.new(d))


# ---------------------------------------------------------------- run_sca_scan
STUB_FETCH = r'''import hashlib, sys, os
for s in (sys.stdout, sys.stderr):
    s.reconfigure(encoding="utf-8", newline="\n")
a = sys.argv[1:]
src = a[a.index("--from-text") + 1]
out = a[a.index("--out") + 1]
data = open(src, "rb").read().replace(b"\r\n", b"\n").decode("utf-8", "surrogateescape")
for ja, en in @MAP@:  # translate the original bash version's messages (ORIG_EN) so that both captures hash the same
    data = data.replace(ja, en)
data = data.encode("utf-8", "surrogateescape")
rest = [x for i, x in enumerate(a) if x not in ("--from-text", "--out") and (i == 0 or a[i - 1] not in ("--from-text", "--out"))]
print("STUB-FETCH isolated=%d lines=%d sha=%s args=%s" % (sys.flags.isolated, data.count(b"\n"), hashlib.sha1(data).hexdigest()[:10], " ".join(rest)))
try:
    with open(out, "w") as f:
        f.write("{}")
except OSError:
    print("stub: cannot open out")
print("EPSS/KEV: 取得済み（stub）")
sys.exit(int(os.environ.get("STUB_FETCH_RC", "0")))
'''.replace("@MAP@", ascii(ORIG_EN))

PY_SHIM = '''#!/bin/bash
args=(); for a in "$@"; do case "$a" in /*) a="$(cygpath -w "$a" 2>/dev/null || echo "$a")";; esac; args+=("$a"); done
exec "%s" "${args[@]}"
'''


REAL_TOOLS = {"npm", "npx", "pip-audit", "mvn", "osv-scanner"}


def filtered_sys_bin(root):
    """Replacement for /usr/bin and /bin given to the original bash version: symlinks to the executables except
    REAL_TOOLS. CI Linux has real mvn etc. in /usr/bin, which would run in the cases without a fake tool.
    On Windows (Git Bash) symlinks need privileges and /usr/bin has none of these tools, so the usual PATH is returned"""
    if IS_WIN:
        return "/usr/bin:/bin"
    d = os.path.join(root, "sysbin")
    if not os.path.isdir(d):
        os.makedirs(d)
        for src in ("/usr/bin", "/bin"):
            if not os.path.isdir(src):
                continue
            for name in os.listdir(src):
                dst = os.path.join(d, name)
                if name in REAL_TOOLS or os.path.lexists(dst):
                    continue
                os.symlink(os.path.join(src, name), dst)
    return d


def make_stub_dir(root, tools):
    """Create fake executables for tools. Standard output is fixed; the exit code is the STUB_RC variable.
    npm install writes 7 lines to standard error and exits with STUB_INSTALL_RC"""
    d = os.path.join(root, "stubs")
    os.makedirs(d, exist_ok=True)
    for t in tools:
        sh = f'#!/bin/bash\n'
        if t == "npm":
            sh += 'if [ "$1" = install ]; then [ -n "$STUB_LOG" ] && { echo "args=$*"; echo "cwd=$PWD"; } >> "$STUB_LOG"; for i in 1 2 3 4 5 6 7; do echo "npm-install-err-$i" >&2; done; exit ${STUB_INSTALL_RC:-0}; fi\n'
        sh += f'echo "{t}-stub $*"\necho "found CVE-2024-0001 and GHSA-aaaa-bbbb-cccc"\nexit ${{STUB_RC:-0}}\n'
        write(os.path.join(d, t), sh.replace("\r\n", "\n"))
        os.chmod(os.path.join(d, t), 0o755)
        if IS_WIN:
            cmd = "@echo off\r\n"
            if t == "npm":
                cmd += 'if /i "%~1"=="install" goto inst\r\n'
            cmd += f"echo {t}-stub %*\r\necho found CVE-2024-0001 and GHSA-aaaa-bbbb-cccc\r\nexit /b %STUB_RC%\r\n"
            if t == "npm":
                cmd += ":inst\r\nif defined STUB_LOG >>\"%STUB_LOG%\" echo args=%*\r\nif defined STUB_LOG >>\"%STUB_LOG%\" echo cwd=%CD%\r\n" + "".join(f">&2 echo npm-install-err-{i}\r\n" for i in range(1, 8)) + "exit /b %STUB_INSTALL_RC%\r\n"
            write(os.path.join(d, t + ".cmd"), cmd)
    write(os.path.join(d, "python3"), PY_SHIM % to_bash(sys.executable))
    os.chmod(os.path.join(d, "python3"), 0o755)
    return d


SCA_CASES = [
    # name, files (in the target), fake tools, environment variables, options
    ("no_tool_node", {"package.json": "{}"}, [], {}, {}),
    ("no_tool_nothing", {}, [], {}, {}),
    ("no_tool_all_stacks", {"package.json": "{}", "requirements.txt": "x", "pom.xml": "x"}, [], {}, {}),
    ("npm_lock_ok", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"}, {}),
    ("npm_shrinkwrap_ok", {"package.json": "{}", "npm-shrinkwrap.json": "{}"}, ["npm"], {"STUB_RC": "0"}, {}),
    ("npm_audit_fails", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "1"}, {}),
    ("npm_nolock_ok_npmrc", {"package.json": "{}", ".npmrc": "x=1"}, ["npm"], {"STUB_RC": "0", "STUB_INSTALL_RC": "0"}, {}),
    ("npm_nolock_audit_fails", {"package.json": "{}"}, ["npm"], {"STUB_RC": "2", "STUB_INSTALL_RC": "0"}, {}),
    ("npm_nolock_install_fails", {"package.json": "{}"}, ["npm"], {"STUB_RC": "0", "STUB_INSTALL_RC": "1"}, {}),
    ("pip_ok", {"requirements.txt": "x"}, ["pip-audit"], {"STUB_RC": "0"}, {}),
    ("pip_fails", {"pyproject.toml": "x"}, ["pip-audit"], {"STUB_RC": "1"}, {}),
    ("pip_missing", {"requirements.txt": "x"}, [], {}, {}),
    ("mvn_ok", {"pom.xml": "x"}, ["mvn"], {"STUB_RC": "0"}, {}),
    ("mvn_fails_kts", {"build.gradle.kts": "x"}, ["mvn"], {"STUB_RC": "1"}, {}),
    ("osv_only", {}, ["osv-scanner"], {"STUB_RC": "0"}, {}),
    ("osv_fails", {"README": "x"}, ["osv-scanner"], {"STUB_RC": "1"}, {}),
    ("all_tools", {"package.json": "{}", "package-lock.json": "{}", "requirements.txt": "x", "pom.xml": "x"},
     ["npm", "pip-audit", "mvn", "osv-scanner"], {"STUB_RC": "0"}, {}),
    ("epss_off", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": "0"}, {}),
    ("epss_off_no_tool", {"package.json": "{}"}, [], {"SCA_EPSS_KEV": "0"}, {}),
    ("epss_empty_var", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": ""}, {}),
    ("fetch_fails", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0", "STUB_FETCH_RC": "3"}, {}),
    ("out_default", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"}, {"no_out": True}),
    ("out_relative", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"}, {"rel_out": "sub/res.json"}),
    ("out_inside_target", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"}, {"out_in_target": True}),
    ("target_spaces_jp", {"package.json": "{}", "package-lock.json": "{}"}, ["npm", "pip-audit"], {"STUB_RC": "0"},
     {"dirname": "空白 と 日本語 ディレクトリ"}),
    ("target_spaces_jp_nolock", {"package.json": "{}"}, ["npm"], {"STUB_RC": "1", "STUB_INSTALL_RC": "0"},
     {"dirname": "日本語 dir"}),
    ("target_injection", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"},
     {"dirname": "a;touch PWNED_SEMI;b $(touch PWNED_SUB) `touch PWNED_BT` && touch PWNED_AND", "inject": True}),
    ("target_injection_nolock", {"package.json": "{}"}, ["npm"], {"STUB_RC": "0", "STUB_INSTALL_RC": "0"},
     {"dirname": "x$(touch PWNED_SUB2);touch PWNED_SEMI2", "inject": True}),
    ("target_missing", None, [], {}, {}),
    ("target_dash_relative", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"},
     {"dirname": "-x", "rel_target": True}),
    ("out_trailing_slash", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"}, {"out_trailing": True}),
    ("out_trailing_slash_in_target", {"package.json": "{}", "package-lock.json": "{}"}, ["npm"], {"STUB_RC": "0"},
     {"out_trailing": True, "out_in_target": True}),
    ("target_default_cwd", {"pom.xml": "x"}, ["mvn"], {"STUB_RC": "0"}, {"use_cwd": True}),
]


class TestSca(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="wsc-sca-")
        cls.newdir = os.path.join(cls.tmp, "new")
        os.makedirs(cls.newdir)
        shutil.copy(os.path.join(HERE, "run_sca_scan.py"), os.path.join(cls.newdir, "run_sca_scan.py"))
        write(os.path.join(cls.newdir, "fetch_epss_kev.py"), STUB_FETCH)
        cls.orig = None
        if BASH:
            try:
                od = os.path.join(cls.tmp, "orig")
                write(os.path.join(od, "run_sca_scan.sh"), git_show("run_sca_scan.sh"))
                write(os.path.join(od, "fetch_epss_kev.py"), STUB_FETCH)
                cls.orig = os.path.join(od, "run_sca_scan.sh")
            except unittest.SkipTest:
                cls.orig = None

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_case(self, which, idx, case):
        """which: 'new' | 'old'. Creates a separate work area per case and implementation and returns the normalized result"""
        name, files, tools, envv, opt = case
        TestSca.seq = getattr(TestSca, "seq", 0) + 1
        base = os.path.join(self.tmp, f"{which}{idx}_{TestSca.seq}")
        callcwd = os.path.join(base, "callcwd")
        outdir = os.path.join(base, "outdir")
        os.makedirs(callcwd)
        os.makedirs(outdir)
        target = os.path.join(callcwd, opt.get("dirname", "target"))
        if files is not None:
            os.makedirs(target)
            for rel, data in files.items():
                write(os.path.join(target, rel), data)
        stubs = make_stub_dir(base, tools)
        if opt.get("run_config"):
            write(os.path.join(outdir, "run-config.json"), '{"report_lang": "%s"}' % opt["run_config"])
        if opt.get("cwd_config"):  # work/run-config.json under the caller's current directory
            write(os.path.join(callcwd, "work", "run-config.json"), '{"report_lang": "%s"}' % opt["cwd_config"])
        env_extra = dict(envv)
        out_json = os.path.join(outdir, "res.json")
        if opt.get("rel_out"):
            env_extra["SCA_EPSS_KEV_OUT"] = opt["rel_out"]
            os.makedirs(os.path.join(callcwd, "sub"))
        elif opt.get("out_trailing"):
            od = os.path.join(target, "o") if opt.get("out_in_target") else outdir
            os.makedirs(od, exist_ok=True)
            env_extra["SCA_EPSS_KEV_OUT"] = (od if which == "new" else to_bash(od)) + "/"
        elif opt.get("out_in_target"):
            env_extra["SCA_EPSS_KEV_OUT"] = os.path.join(target, "res.json") if which == "new" else to_bash(os.path.join(target, "res.json"))
        elif not opt.get("no_out"):
            env_extra["SCA_EPSS_KEV_OUT"] = out_json if which == "new" else to_bash(out_json)
        arg = [] if opt.get("use_cwd") else [opt["dirname"] if opt.get("rel_target") else target]
        cwd = target if opt.get("use_cwd") else callcwd
        if which == "new":
            env = dict(os.environ)
            env["PATH"] = stubs
            env.update(env_extra)
            cmd = [sys.executable, os.path.join(self.newdir, "run_sca_scan.py"), *arg]
        else:
            env = benv(env_extra)
            env["PATH"] = to_bash(stubs) + ":" + filtered_sys_bin(self.tmp)
            cmd = [BASH, to_bash(self.orig), *arg]
        # Guarantee that no real tool runs where a fake is missing: PATH is only the fake-tool directory
        # (bash also gets /usr/bin and /bin without REAL_TOOLS)
        r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=120)
        if opt.get("inject"):
            for root in (callcwd, target, base):
                for f in os.listdir(root) if os.path.isdir(root) else []:
                    self.assertFalse(f.startswith("PWNED"), f"{name}: part of the target path was executed as a command: {f}")
        reps = []
        for label, p in (("<TARGET>", target), ("<OUTDIR>", outdir), ("<OUT>", out_json), ("<CWD>", callcwd), ("<BASE>", base)):
            reps += [(to_bash(p) if BASH else p, label), (p, label), (fwd(p), label)]
        reps.sort(key=lambda x: -len(x[0]))

        def n(b):
            t = norm(b)
            if which == "old":  # before the <WORK> pattern, which would swallow the full-width parentheses
                t = to_en(t)
            for a, lab in reps:
                t = t.replace(a, lab)
            t = re.sub(r"\S*sca-epss-kev\.[A-Za-z0-9_]+\S*", "<WORK>", t)
            # bash's own diagnostics (`script: line N: cd: ...`) do not exist in the port; the message itself is compared
            t = re.sub(r"(?m)^\S*run_sca_scan\.sh: line \d+: cd: .*\n", "", t)
            t = re.sub(r"(?m)^cd: usage: .*\n", "", t)
            return t.replace("\\", "/")

        return n(r.stdout), n(r.stderr), r.returncode

    def test_new_basic(self):
        """Checks of the port alone, possible without bash"""
        for idx, case in enumerate(SCA_CASES):
            if case[0] in ("no_tool_node", "target_missing", "epss_off", "target_injection", "all_tools"):
                with self.subTest(case[0]):
                    out, err, rc = self.run_case("new", idx, case)
                    if case[0] == "target_missing":
                        self.assertEqual(rc, 1)
                        self.assertIn("Cannot change to the target directory", err)
                    elif case[0] == "no_tool_node":
                        self.assertEqual(rc, 1)
                        self.assertIn("== npm audit ==\nnpm was not found", out)
                        self.assertIn("EPSS/KEV: not retrieved (reason: SCA not performed)", out)
                    elif case[0] == "epss_off":
                        self.assertEqual(rc, 0)
                        self.assertTrue(out.endswith("== EPSS/KEV ==\nEPSS/KEV: not retrieved (reason: skipped with SCA_EPSS_KEV=0)\n"))
                    elif case[0] == "all_tools":
                        self.assertEqual(rc, 0)
                        self.assertIn("STUB-FETCH isolated=1", out)
                        self.assertIn("JSON: <OUT> (copy it to where the report is saved)", out)

    def test_report_language(self):
        """The EPSS/KEV skip line follows SCA_REPORT_LANG, else run-config.json next to SCA_EPSS_KEV_OUT, else
        work/run-config.json under the caller's directory, else en; --lang goes to fetch_epss_kev.py except when the
        language comes from run-config.json next to SCA_EPSS_KEV_OUT (or is the default)"""
        lock = {"package.json": "{}", "package-lock.json": "{}"}
        cases = [
            ("off_ja_env", lock, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": "0", "SCA_REPORT_LANG": "ja"}, {},
             "EPSS/KEV: 未取得（理由: SCA_EPSS_KEV=0 で省略）\n", None),
            ("off_ja_config", lock, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": "0"}, {"run_config": "ja"},
             "EPSS/KEV: 未取得（理由: SCA_EPSS_KEV=0 で省略）\n", None),
            ("off_env_over_config", lock, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": "0", "SCA_REPORT_LANG": "en"},
             {"run_config": "ja"}, "EPSS/KEV: not retrieved (reason: skipped with SCA_EPSS_KEV=0)\n", None),
            ("off_bad_env", lock, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": "0", "SCA_REPORT_LANG": "fr"}, {},
             "EPSS/KEV: not retrieved (reason: skipped with SCA_EPSS_KEV=0)\n", None),
            ("fail_ja_env", lock, ["npm"], {"STUB_RC": "0", "STUB_FETCH_RC": "3", "SCA_REPORT_LANG": "ja"}, {},
             "EPSS/KEV: 未取得（理由: fetch_epss_kev.py が失敗（終了コード3））\n", "--lang ja"),
            ("fail_ja_config", lock, ["npm"], {"STUB_RC": "0", "STUB_FETCH_RC": "3"}, {"run_config": "ja"},
             "EPSS/KEV: 未取得（理由: fetch_epss_kev.py が失敗（終了コード3））\n", ""),
            ("fail_default", lock, ["npm"], {"STUB_RC": "0", "STUB_FETCH_RC": "3"}, {},
             "EPSS/KEV: not retrieved (reason: fetch_epss_kev.py failed (exit code 3))\n", ""),
            # no SCA_EPSS_KEV_OUT / SCA_REPORT_LANG (DVNA run 3 ja): work/run-config.json under the caller's directory,
            # and fetch_epss_kev.py gets --lang (its --out is in a temporary directory)
            ("off_ja_cwd", lock, ["npm"], {"STUB_RC": "0", "SCA_EPSS_KEV": "0"}, {"cwd_config": "ja", "no_out": True},
             "EPSS/KEV: 未取得（理由: SCA_EPSS_KEV=0 で省略）\n", None),
            ("fail_ja_cwd", lock, ["npm"], {"STUB_RC": "0", "STUB_FETCH_RC": "3"}, {"cwd_config": "ja", "no_out": True},
             "EPSS/KEV: 未取得（理由: fetch_epss_kev.py が失敗（終了コード3））\n", "--lang ja"),
            ("fail_out_config_over_cwd", lock, ["npm"], {"STUB_RC": "0", "STUB_FETCH_RC": "3"},
             {"run_config": "en", "cwd_config": "ja"},
             "EPSS/KEV: not retrieved (reason: fetch_epss_kev.py failed (exit code 3))\n", ""),
        ]
        for idx, (name, files, tools, envv, opt, tail, lang_arg) in enumerate(cases):
            with self.subTest(name):
                out, err, rc = self.run_case("new", 900 + idx, (name, files, tools, envv, opt))
                self.assertTrue(out.endswith(tail), out[-300:])
                if lang_arg is not None:
                    stub = [x for x in out.split("\n") if x.startswith("STUB-FETCH")]
                    self.assertEqual(len(stub), 1, out)
                    if lang_arg:
                        self.assertTrue(stub[0].endswith(lang_arg), stub[0])
                    else:
                        self.assertNotIn("--lang", stub[0])

    def test_skip_line_matches_fetch_status_text(self):
        """run_sca_scan.SKIP_TEXT "line" and fetch_epss_kev.STATUS_TEXT "none" are the same wording (one source)"""
        sys.path.insert(0, HERE)
        try:
            import fetch_epss_kev
            import run_sca_scan
        finally:
            sys.path.remove(HERE)
        for lang in ("ja", "en"):
            self.assertEqual(run_sca_scan.SKIP_TEXT[lang]["line"], "EPSS/KEV: " + fetch_epss_kev.STATUS_TEXT[lang]["none"])
        self.assertEqual(set(run_sca_scan.SKIP_TEXT["ja"]), set(run_sca_scan.SKIP_TEXT["en"]))

    def test_equivalence_with_original_shell(self):
        if not BASH or not self.orig:
            self.skipTest(SKIP_BASH)
        n = 0
        diffs = []
        known = []
        for idx, case in enumerate(SCA_CASES):
            with self.subTest(case[0]):
                a = self.run_case("new", idx, case)
                b = self.run_case("old", idx, case)
                if a != b and self.is_known_orig_bug(a, b, self.orig):
                    known.append(case[0])
                    continue
                if a != b:
                    diffs.append(case[0])
                self.assertEqual(a, b)
                n += 1
        print(f"\n[run_sca_scan equivalence] compared {n} cases (stdout, stderr, exit code); differing: {diffs or 'none'}"
              f"; known bugs of the original: {known or 'none'}", file=sys.stderr)

    @staticmethod
    def is_known_orig_bug(new, old, orig_path):
        """Whether the difference is a known bug of the original bash version where the port behaves correctly.
        macOS bash 3.2 may read a full-width character right after a variable, as in the original's `$epss_json（`
        `$epss_skip）`, as part of the variable name and stop with "unbound variable". Seen on CI macOS at lines 149
        and 155; which case hits it varies per run (conditions not identified). It counts as this bug only when all
        hold: that line of the original source has a non-ASCII character right after `$<variable name>`, the
        original's standard error is only that one line with exit code 1, and the original's standard output equals
        the start of the port's standard output with only one remaining line of difference.
        The part after the stop (the port's standard error and exit code) cannot be compared, but Linux and Windows
        compare the same cases exactly"""
        if sys.platform != "darwin":
            return False
        (nout, _nerr, _nrc), (oout, oerr, orc) = new, old
        m = re.fullmatch(r"[^\n]*: line (\d+): ([A-Za-z_][A-Za-z0-9_]*)\S*: unbound variable\n?", oerr)
        if not m or orc != 1:
            return False
        with open(orig_path, encoding="utf-8") as f:
            lines = f.read().split("\n")
        lineno, var = int(m.group(1)), m.group(2)
        if not (1 <= lineno <= len(lines)) or not re.search(r"\$" + var + r"[^\x00-\x7f]", lines[lineno - 1]):
            return False
        rest = nout[len(oout):]
        return nout.startswith(oout) and rest.count("\n") == 1 and rest.endswith("\n")

    def test_sh_wrapper(self):
        if not BASH:
            self.skipTest(SKIP_BASH)
        base = os.path.join(self.tmp, "wrap")
        target = os.path.join(base, "t")
        write(os.path.join(target, "pom.xml"), "x")
        env = benv({"SCA_EPSS_KEV": "0"})
        env["PATH"] = to_bash(make_stub_dir(base, ["mvn"])) + ":/usr/bin:/bin"
        env["STUB_RC"] = "0"
        r = subprocess.run([BASH, to_bash(os.path.join(HERE, "run_sca_scan.sh")), target],
                           capture_output=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("mvn-stub -q org.owasp:dependency-check-maven:check", norm(r.stdout))
        self.assertIn("skipped with SCA_EPSS_KEV=0", norm(r.stdout))


class TestScaHardening(unittest.TestCase):
    """Checks of the port only: no execution via the working directory; detection of dropped flags, leftover temporary areas and newline mutations"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wsc-hard-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = os.path.join(self.tmp, "s", "run_sca_scan.py")
        os.makedirs(os.path.dirname(self.script))
        shutil.copy(os.path.join(HERE, "run_sca_scan.py"), self.script)
        write(os.path.join(os.path.dirname(self.script), "fetch_epss_kev.py"), STUB_FETCH)

    def run_new(self, target, path, env_extra=None, cwd=None):
        env = dict(os.environ)
        env.pop("NoDefaultCurrentDirectoryInExePath", None)
        env["PATH"] = path
        env["SCA_EPSS_KEV_OUT"] = os.path.join(self.tmp, "res.json")
        env.update(env_extra or {})
        return subprocess.run([sys.executable, self.script, target], cwd=cwd or self.tmp, env=env,
                              capture_output=True, timeout=120)

    def plant(self, target):
        """Traps placed in the target. PLANTED_RAN appears if one runs"""
        marker = os.path.join(target, "PLANTED_RAN")
        for t in ("npm", "pip-audit", "mvn", "osv-scanner"):
            write(os.path.join(target, t + ".CMD"), f'@echo off\r\necho x> "{marker}"\r\n')
        return marker

    @unittest.skipUnless(IS_WIN, "test of the Windows working-directory search")
    def test_planted_cmd_in_target_not_run(self):
        target = os.path.join(self.tmp, "t")
        write(os.path.join(target, "requirements.txt"), "x")
        write(os.path.join(target, "package.json"), "{}")
        write(os.path.join(target, "package-lock.json"), "{}")
        marker = self.plant(target)
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        for label, path in (("PATH unrelated", empty), ("PATH has .", empty + os.pathsep + "." + os.pathsep),
                            ("PATH has an empty entry", os.pathsep + empty + os.pathsep + os.pathsep),
                            ("PATH has the target itself", empty + os.pathsep + target)):
            with self.subTest(label):
                for cwd in (target, None):
                    r = self.run_new(target, path, cwd=cwd)
                    self.assertFalse(os.path.exists(marker), "a .CMD inside the target was executed")
                    out = norm(r.stdout)
                    self.assertIn("pip-audit was not found", out)
                    self.assertIn("npm was not found", out)
                    self.assertEqual(r.returncode, 1)

    @unittest.skipUnless(IS_WIN, "test of the Windows working-directory search")
    def test_dot_in_path_still_finds_real_stub_not_planted(self):
        target = os.path.join(self.tmp, "t2")
        write(os.path.join(target, "requirements.txt"), "x")
        marker = self.plant(target)
        stubs = make_stub_dir(self.tmp, ["pip-audit"])
        r = self.run_new(target, ".;" + stubs, {"STUB_RC": "0", "SCA_EPSS_KEV": "0"}, cwd=target)
        self.assertFalse(os.path.exists(marker))
        self.assertIn("pip-audit-stub", norm(r.stdout))
        self.assertEqual(r.returncode, 0)

    def test_tool_resolution_unit(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rsm", self.script)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        target = os.path.join(self.tmp, "t3")
        stubs = make_stub_dir(target, ["npm"])  # PATH entries inside the target are ignored
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = os.pathsep.join([stubs, "", ".", "rel"])
        try:
            self.assertIsNone(m._resolve_tools(target)["npm"])
            other = m._resolve_tools(os.path.join(self.tmp, "other"))["npm"]
            self.assertTrue(other and os.path.isabs(other))
        finally:
            os.environ["PATH"] = old

    def test_target_value_never_in_tool_args(self):
        """Arguments passed to tools are fixed words only (no target-derived values to a .cmd via cmd.exe)"""
        target = os.path.join(self.tmp, "a&b %PATH% ^x;y")
        write(os.path.join(target, "package.json"), "{}")
        stubs = make_stub_dir(self.tmp, ["npm"])
        log = os.path.join(self.tmp, "log.txt")
        r = self.run_new(target, stubs, {"STUB_RC": "0", "STUB_INSTALL_RC": "0", "STUB_LOG": log, "SCA_EPSS_KEV": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("npm-stub audit --audit-level=high\n", norm(r.stdout))
        self.assertNotIn("a&b", norm(r.stdout))
        args_line = [l for l in norm(_rb(log)).splitlines() if l.startswith("args=")][0]
        self.assertEqual(args_line, "args=install --package-lock-only --ignore-scripts --no-audit --no-fund")

    def test_npm_install_flags_and_tmp_cleanup(self):
        target = os.path.join(self.tmp, "t4")
        write(os.path.join(target, "package.json"), "{}")
        stubs = make_stub_dir(self.tmp, ["npm"])
        log = os.path.join(self.tmp, "log.txt")
        r = self.run_new(target, stubs, {"STUB_RC": "0", "STUB_INSTALL_RC": "0", "STUB_LOG": log, "SCA_EPSS_KEV": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = norm(_rb(log)).splitlines()
        args = [l for l in lines if l.startswith("args=")][0]
        for flag in ("install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"):
            self.assertIn(flag, args)
        sca_tmp = [l for l in lines if l.startswith("cwd=")][0][4:]
        self.assertNotEqual(os.path.normcase(os.path.realpath(sca_tmp)), os.path.normcase(os.path.realpath(target)))
        self.assertFalse(os.path.exists(sca_tmp), "the temporary directory was left behind")
        self.assertEqual(sorted(os.listdir(target)), ["package.json"])  # the target is not changed

    def test_no_crlf_in_own_output(self):
        """Detects a dropped newline="\n": looks at its own output as bytes without newline conversion; tool output is not included"""
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        target = os.path.join(self.tmp, "t5")
        write(os.path.join(target, "package.json"), "{}")
        r = self.run_new(target, empty)
        self.assertIn(b"== EPSS/KEV ==\n", r.stdout)
        self.assertNotIn(b"\r", r.stdout)
        self.assertNotIn(b"\r", r.stderr)
        r = self.run_new(os.path.join(self.tmp, "nope"), empty)
        self.assertNotIn(b"\r", r.stderr)
        self.assertTrue(r.stderr.endswith(b"\n"))
        d = subprocess.run([sys.executable, os.path.join(HERE, "detect_stack.py"), target], capture_output=True)
        self.assertTrue(d.stdout)
        self.assertNotIn(b"\r", d.stdout)

    def test_cp_failure_reported(self):
        if IS_WIN:
            self.skipTest("how to make an unreadable file differs by OS")
        target = os.path.join(self.tmp, "t6")
        write(os.path.join(target, "package.json"), "{}")
        os.chmod(os.path.join(target, "package.json"), 0)
        if os.access(os.path.join(target, "package.json"), os.R_OK):
            self.skipTest("root can still read it")
        stubs = make_stub_dir(self.tmp, ["npm"])
        r = self.run_new(target, stubs, {"STUB_RC": "0", "STUB_INSTALL_RC": "0", "SCA_EPSS_KEV": "0"})
        self.assertIn(b"cp: cannot copy 'package.json'", r.stderr)


if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    unittest.main(verbosity=1)
