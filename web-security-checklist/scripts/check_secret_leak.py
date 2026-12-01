#!/usr/bin/env python3
"""Check artifacts for leaked secret values (standard library only, Python 3.9+).
Collects secret-value candidates from the configuration/secret files and the source code of the audited
target repository (--source) and checks whether any candidate appears as a substring, as is (or in its JSON/HTML escaped
form), in the text files of the artifact locations (--outputs; scanned recursively; may be given several
times to scan both the working directory and the save location).
Secret values must not appear anywhere in the report, the by-source reports, the HTML, the files passed
to the Artifact, the saved decision records (jsonl) or the delegation instructions (mask, do not quote).
Candidate collection: from files whose name contains config / settings / secret / credential /
application, starts with .env or contains .env., docker-compose*.yml / .yaml (also compose*.yml / .yaml),
or whose parent directory name (any level below --source) is config / conf / settings / secrets / env
(excluding node_modules, .git, vendor, lockfiles, and --outputs inside --source), the values (--min-len or
longer) of "key: value" / "key = value" where the key name is secret / key / token / pass / password /
passwd / pwd / credential / private / auth / jwt / salt / cert / signing. A key name qualifies only when
one of its words split at word boundaries (camelCase, snake_case, kebab-case, dot boundaries) matches a
key word (or its plural etc.) (author, passport_strategy, keyboard_layout do not).
Source-code files (CODE_EXT: .js, .ts, .py, .rb, .php, .java, .go etc.; not .min.*; lines over MAX_CODE_LINE
characters skipped) are read too, with the same key rule and quoted values only (e.g. express-session
`secret: '...'` in server.js); string arguments of require( / import( are not values. They are not counted
as configuration files.
In JS / JSON / Python and other code only quoted strings are values (the default-value string after a
reference expression is taken too; arguments of environment/config references -- environment variable
names, key paths such as config.get('a.b') -- are not); in .env / YAML / ini etc. unquoted values (to the
end of the line) are taken too. A quoted value runs to the closing quote even if it contains spaces or
"word:". Passwords embedded in URLs as "://user:password@" are taken too.
Excluded are only reference expressions (process.env.X, os.environ etc.), placeholders (<...>, ${...},
{{...}}, changeme, values of only x or *, your-...-here etc.) and values like true/false/null (sample
values such as in .env.example are candidates if they look real). The configuration files read and the code
files the candidates came from (realpath) are not scanned (even when --outputs and --source are the same
or contain each other, those files themselves are not hits).
--extra-file holds additional secret values, one literal per line (keep it outside the artifact
locations; if it is inside, it is not scanned).
Values are never printed or logged (a hit shows only "file:line" and "***(length)", not a single
character of the value).
--work (the save location of findings-log.jsonl; may be given several times) is scanned like --outputs, except the
files in WORK_EXEMPT, which must stay byte-exact for patches to apply (copies of the target and the diffs applied to
them): they are counted as known exceptions, not hits. Every other work file is masked when it is ingested
(check_handoff.py, aggregate_findings.py, synth_groups.py apply, build_findings.py), so a hit there is NG.
The ingest scripts use mask_values / mask_text / mask_file from here (canonical mask MASK = "<masked>").
Limitations: values spanning lines and partly transformed values (split, Base64 etc.) are not detected.
Secret values outside the file-name / directory-name / key-name rules above (e.g. lowercase key names
without separators such as dbpassword or apikey, values hard-coded in non-configuration code) and values
shorter than --min-len are not detected (add them with --extra-file). Non-secret values whose key name
contains a key word (e.g. the name of an authentication method) can become candidates (check them with
the source "file:line").
Exit codes 0=no hit (0 candidates is a WARN with 0) 1=hits 2=input error.
The last line is RESULT: OK / RESULT: NG (N) / RESULT: ERROR."""

from __future__ import annotations

import argparse
import contextlib
import html
import io
import json
import os
import re
import sys
import tempfile

SKIP_DIRS = {"node_modules", ".git", "vendor"}
SCAN_SKIP_DIRS = {".git", "node_modules"}
LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "composer.lock", "gemfile.lock", "poetry.lock", "pipfile.lock", "cargo.lock",
    "go.sum", "mix.lock", "pubspec.lock", "packages.lock.json", "bun.lockb",
}
NAME_WORDS = ("config", "settings", "secret", "credential", "application")
CONFIG_DIRS = {"config", "conf", "settings", "secrets", "env"}
COMPOSE_RE = re.compile(r"^(?:docker-)?compose[\w.\-]*\.ya?ml$")
# a candidate only when a word of the key name, split at word boundaries, matches one of these
KEY_TOKENS = {
    "secret", "secrets", "key", "keys", "token", "tokens", "pass", "password", "passwords",
    "passphrase", "passwd", "pwd", "credential", "credentials", "creds", "private", "auth",
    "authorization", "jwt", "salt", "cert", "certs", "signing",
}
# formats whose unquoted values are taken too (extensions; .env files and no extension too)
PLAIN_EXT = {".env", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties", ".toml", ""}
MAX_SOURCE_BYTES = 2 * 1024 * 1024
# source-code files: quoted literals assigned to a secret key name are candidates too (e.g. express-session
# `secret: '...'` in server.js). Added after DVNA run 6, where a hard-coded session secret outside any config file
# reached the reports because nobody listed it in the extra file (dev/p9/dvna-run6-20261201.md)
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".rb", ".php", ".java", ".kt", ".kts",
            ".go", ".cs", ".scala", ".groovy", ".rs", ".ex", ".exs", ".swift", ".dart"}
MAX_CODE_LINE = 1000

KEY_RE = re.compile(
    r"""(?:^|(?<=[\s{,(\[;]))(?:export\s+)?["']?([A-Za-z_$][\w$.\-]*)["']?\s*(?::(?!//)|=(?![=>~]))"""
)
LIT_RE = re.compile(r"""(["'`])((?:\\.|(?!\1).)*)\1""")
URL_CRED_RE = re.compile(r"""[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@'"`]+:([^\s@/'"`]+)@""")
# what directly precedes the argument of an environment/config reference (variable name, key path)
ENV_CALL_RE = re.compile(
    r"(?:environ(?:\.get)?|getenv|process\.env|\benv|\bENV(?:\.fetch)?|\bconfig|\bConfig\.get|"
    r"\.(?:get\w*|fetch|require|has|value)|\brequire|\bimport)\s*[\(\[]\s*$"
)
REF_RE = re.compile(
    r"^(?:process\.env|os\.environ|os\.getenv|getenv\s*\(|System\.getenv|ENV\[|ENV\.fetch|env\s*\(|"
    r"import\.meta\.env|Deno\.env|config\s*\(|require\s*\()"
)
NOT_SECRET = {
    "true", "false", "null", "none", "nil", "undefined", "yes", "no", "on", "off",
    "changeme", "change_me", "change-me", "password", "secret", "example", "placeholder",
    "dummy", "sample", "default", "required", "optional",
}
PLACEHOLDER_RE = re.compile(
    r"^(?:<[^<>]*>|\$\{[^{}]*\}|\{\{.*\}\}|%[^%]*%|[xX*.\-_]+|"
    r"(?:your|enter|insert)[-_ ].*|.*[-_ ]here)$",
    re.IGNORECASE,
)
WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")

SHOW_CANDS = 5  # max candidates listed even on success (the first line gives the full count)

MASK = "<masked>"  # canonical mask token (enums.py); "<マスク>" is its legacy Japanese form
MASK_TOKENS = (MASK, "<マスク>")
# Work files exempt from masking (relative to the work directory; "*" = one path segment, "**" = any depth). Keep this
# set explicit and small: SYNTH work trees and applied copies (synth_groups.py), BUILDER's before/after trees, and the
# diffs that are applied to them byte-exact.
WORK_EXEMPT = ("synth-work/*/**", "synth-apply/*/**", "integrated/before/**", "integrated/after/**",
               "synth/**/group.diff", "integrated/*.diff")


def _glob_match(parts: list[str], pat: list[str]) -> bool:
    if not pat:
        return not parts
    if pat[0] == "**":
        return any(_glob_match(parts[i:], pat[1:]) for i in range(len(parts) + 1))
    if not parts:
        return False
    head = re.escape(pat[0]).replace(r"\*", "[^/]*")
    return bool(re.fullmatch(head, parts[0])) and _glob_match(parts[1:], pat[1:])


def work_exempt(rel: str) -> bool:
    """Whether a path relative to the work directory is in WORK_EXEMPT ("x/**" needs at least one file below x)"""
    parts = rel.replace(os.sep, "/").split("/")
    return any(_glob_match(parts, p.split("/")) and (not p.endswith("/**") or len(parts) > p.count("/"))
               for p in WORK_EXEMPT)


def mask_values(target: str | None, extra_file: str | None = None, min_len: int = 8) -> list[str]:
    """Secret values to mask: the candidates of the target's configuration files and source code and every non-empty line of
    extra_file (the same values as make_packets.Masker), longest first"""
    vals = set(collect(target, min_len)[0]) if target and os.path.isdir(target) else set()
    if extra_file:
        with open(extra_file, encoding="utf-8") as f:
            vals |= {ln.rstrip("\r\n") for ln in f if ln.strip()}
    return sorted(vals, key=len, reverse=True)


def mask_text(text: str, vals: list[str]) -> str:
    """Replace every value (as is and in its JSON/HTML escaped forms) with MASK"""
    for v in vals:
        for b in variants(v):
            text = text.replace(b.decode("utf-8"), MASK)
    return text


def mask_file(path: str, vals: list[str]) -> int:
    """Mask a text file in place (only the matched bytes change; binaries are left alone). Number of lines changed"""
    with open(path, "rb") as f:
        raw = f.read()
    if not vals or b"\0" in raw[:8192]:
        return 0
    text = raw.decode("utf-8", "surrogateescape")
    new = mask_text(text, vals)
    if new == text:
        return 0
    with open(path, "wb") as f:
        f.write(new.encode("utf-8", "surrogateescape"))
    return sum(a != b for a, b in zip(text.split("\n"), new.split("\n")))


def mask_pattern(line: str):
    """A regex in which each mask token of line matches any text (for comparing masked quotes and diffs with the
    target's lines); None when line has no mask token"""
    parts = re.split("|".join(map(re.escape, MASK_TOKENS)), line)
    if len(parts) == 1:
        return None
    return re.compile("(.+?)".join(re.escape(p) for p in parts), re.S)  # use .fullmatch


def is_config_file(rel: str) -> bool:
    """Decide from the path relative to --source whether it is a configuration/secret file"""
    parts = rel.replace(os.sep, "/").split("/")
    low = parts[-1].lower()
    if low in LOCKFILES or low.endswith(".lock"):
        return False
    if low.startswith(".env") or ".env." in low or COMPOSE_RE.match(low):
        return True
    if any(w in low for w in NAME_WORDS):
        return True
    return any(d.lower() in CONFIG_DIRS for d in parts[:-1])


def is_secret_key(key: str) -> bool:
    """Split the key name at word boundaries (camel, snake, kebab, dot); whether a word matches a key word"""
    words: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]+", key):
        words += WORD_RE.findall(part)
    return any(w.lower() in KEY_TOKENS for w in words)


def plain_style(name: str) -> bool:
    low = name.lower()
    if low.startswith(".env") or ".env." in low or low.endswith(".env"):
        return True
    return os.path.splitext(low)[1] in PLAIN_EXT


def acceptable(val: str, min_len: int) -> bool:
    v = val.strip()
    if len(v) < min_len:
        return False
    if v.lower() in NOT_SECRET or PLACEHOLDER_RE.match(v) or REF_RE.match(v):
        return False
    return True


def clean_plain(seg: str) -> str:
    """Unquoted value: strip a trailing comment and trailing separators"""
    s = seg.strip()
    s = re.split(r"\s+[#;]", s, maxsplit=1)[0]
    return s.rstrip(",;").strip()


def extract_line(line: str, plain: bool, min_len: int) -> list[tuple[str, str]]:
    """Return the (key name, value) candidates of one line"""
    out: list[tuple[str, str]] = []
    st = line.lstrip()
    if st.startswith(("#", "//", ";", "*", "/*")):
        return out
    spans = [(lm.start(), lm.end()) for lm in LIT_RE.finditer(line)]
    # keys starting inside quotes (e.g. "space + word + :" inside a value) are not keys
    keys = [m for m in KEY_RE.finditer(line) if not any(s < m.start() < e for s, e in spans)]
    consumed = 0
    for i, m in enumerate(keys):
        if m.start() < consumed:
            continue
        nxt = next((k.start() for k in keys[i + 1:] if k.start() >= m.end()), len(line))
        seg = line[m.end():nxt]
        lits = list(LIT_RE.finditer(seg))
        secret_key = is_secret_key(m.group(1))
        if lits:
            if not secret_key:
                continue
            for lm in lits:
                if ENV_CALL_RE.search(seg[: lm.start()]):
                    continue  # argument of an environment/config reference (variable name, key path)
                if acceptable(lm.group(2), min_len):
                    out.append((m.group(1), lm.group(2)))
        elif plain:
            v = clean_plain(line[m.end():])
            if not v or v[0] in "|>{[&*!":
                continue
            consumed = len(line)  # an unquoted value runs to the end of the line ("word:" inside it is not the next key)
            if secret_key and acceptable(v, min_len):
                out.append((m.group(1), v))
    for um in URL_CRED_RE.finditer(line):
        if acceptable(um.group(1), min_len):
            out.append(("(URL)", um.group(1)))
    return out


def _real(p: str) -> str:
    return os.path.realpath(os.path.abspath(p))


def collect(source: str, min_len: int, exclude_dirs: set[str] | None = None):
    """Candidates {value: [(relative path, line, key name)]}, number of config files, set of realpaths of the source
    files (config files read, and code files that gave a candidate); those are not scanned for hits"""
    cands: dict[str, list[tuple[str, int, str]]] = {}
    files: set[str] = set()
    srcs: set[str] = set()
    excl = exclude_dirs or set()
    for dp, dns, fns in os.walk(source):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS and _real(os.path.join(dp, d)) not in excl)
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, source)
            config = is_config_file(rel)
            if not config and (os.path.splitext(fn.lower())[1] not in CODE_EXT or ".min." in fn.lower()):
                continue
            try:
                if os.path.getsize(p) > MAX_SOURCE_BYTES:
                    continue
                with open(p, "rb") as f:
                    raw = f.read()
            except OSError:
                continue
            if b"\0" in raw[:8192]:
                continue
            if config:
                files.add(_real(p))
                srcs.add(_real(p))
            plain = config and plain_style(fn)
            for ln, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                if not config and len(line) > MAX_CODE_LINE:
                    continue  # minified or generated code (the line scan is quadratic in the line length)
                for key, val in extract_line(line, plain, min_len):
                    cands.setdefault(val, []).append((rel, ln, key))
                    srcs.add(_real(p))
    return cands, len(files), srcs


def variants(val: str) -> list[bytes]:
    """As is, JSON and HTML escaped forms (duplicates removed)"""
    forms = [
        val,
        json.dumps(val)[1:-1],
        json.dumps(val, ensure_ascii=False)[1:-1],
        html.escape(val, quote=True),
        html.escape(val, quote=False),
        val.replace("/", "\\/"),
    ]
    seen: list[bytes] = []
    for s in forms:
        b = s.encode("utf-8")
        if b and b not in seen:
            seen.append(b)
    return seen


def mask(val: str) -> str:
    """Show only the length, not a single character of the value"""
    return f"***({len(val)} chars)"


def scan(outputs: list[str], cands: dict, skip: set[str]):
    """Hits [(shown path, line, value)], number of text files, number of binaries (files of overlapping locations are scanned once)"""
    hits: list[tuple[str, int, str]] = []
    ntext = nbin = 0
    pats = {v: variants(v) for v in cands}
    seen: set[str] = set()
    for root in outputs:
        for dp, dns, fns in os.walk(root):
            dns[:] = sorted(d for d in dns if d not in SCAN_SKIP_DIRS)
            for fn in sorted(fns):
                p = os.path.join(dp, fn)
                rp = _real(p)
                if rp in skip or rp in seen:
                    continue
                seen.add(rp)
                try:
                    with open(p, "rb") as f:
                        raw = f.read()
                except OSError:
                    continue
                if b"\0" in raw[:8192]:
                    nbin += 1
                    continue
                ntext += 1
                rel = os.path.relpath(p, root)
                shown = rel if len(outputs) == 1 else os.path.join(root, rel)
                for v, forms in pats.items():
                    lines: set[int] = set()
                    for b in forms:
                        i = raw.find(b)
                        while i != -1:
                            lines.add(raw.count(b"\n", 0, i) + 1)
                            i = raw.find(b, i + 1)
                    for ln in sorted(lines):
                        hits.append((shown, ln, v))
    return hits, ntext, nbin


def run(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Check artifacts for leaked secret values")
    ap.add_argument("--source", help="the audited target repository")
    ap.add_argument("--outputs", action="append",
                    help="artifact location (scanned recursively; may be given several times: working directory and save location)")
    ap.add_argument("--work", action="append",
                    help="work directory (save location of findings-log.jsonl); scanned like --outputs except the "
                         "byte-exact files of WORK_EXEMPT (known exceptions)")
    ap.add_argument("--min-len", type=int, default=8, help="minimum length of a candidate value (default 8)")
    ap.add_argument("--extra-file", help="additional secret values (one literal per line)")
    ap.add_argument("--self-test", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        if e.code == 0:  # --help
            return 0
        print("RESULT: ERROR")
        return 2
    if a.self_test:
        return self_test()
    err = []
    if not a.source or not os.path.isdir(a.source):
        err.append(f"--source is not a directory: {a.source}")
    if not a.outputs and not a.work:
        err.append("--outputs is missing")
    for o in (a.outputs or []) + (a.work or []):
        if not os.path.isdir(o):
            err.append(f"--outputs is not a directory: {o}")
    if a.min_len < 1:
        err.append(f"--min-len must be 1 or more: {a.min_len}")
    extra: list[str] = []
    if a.extra_file:
        try:
            with open(a.extra_file, encoding="utf-8") as f:
                extra = [ln.rstrip("\r\n") for ln in f if ln.strip()]
        except (OSError, UnicodeDecodeError) as e:
            err.append(f"cannot read --extra-file: {a.extra_file} ({type(e).__name__})")
    if err:
        for e in err:
            print(f"ERROR: {e}")
        print("RESULT: ERROR")
        return 2
    src_real = _real(a.source)
    roots = (a.outputs or []) + (a.work or [])
    # locations inside --source are excluded from candidate collection (artifacts are not config files)
    excl = {_real(o) for o in roots if _real(o) != src_real}
    cands, nconf, conf_files = collect(a.source, a.min_len, excl)
    for i, v in enumerate(extra, 1):
        if len(v) >= a.min_len:
            cands.setdefault(v, []).append(("--extra-file", i, "-"))
        else:
            print(f"WARN: --extra-file line {i} is not used (shorter than {a.min_len} characters)")
    # the source files the candidates came from and --extra-file are not scanned (when locations coincide or contain each other)
    skip = set(conf_files)
    if a.extra_file:
        skip.add(_real(a.extra_file))
    exempt = set()
    for w in a.work or []:
        for dp, dns, fns in os.walk(w):
            dns[:] = sorted(d for d in dns if d not in SCAN_SKIP_DIRS)
            exempt |= {_real(os.path.join(dp, fn)) for fn in fns
                       if work_exempt(os.path.relpath(os.path.join(dp, fn), w))}
    exempt -= skip
    hits, ntext, nbin = scan(roots, cands, skip | exempt)
    print(f"config/secret files {nconf} / candidates {len(cands)} / scanned {ntext} (binaries excluded {nbin})"
          + (f" / work exceptions {len(exempt)} (byte-exact copies and diffs: WORK_EXEMPT)" if a.work else ""))
    for v, locs in list(cands.items())[:SHOW_CANDS]:  # only the first ones are listed (P6: shorter output; NG lines are all shown)
        where = ", ".join(f"{r}:{ln} (key {k})" for r, ln, k in locs[:3])
        more = f" and {len(locs) - 3} more place(s)" if len(locs) > 3 else ""
        print(f"  candidate {len(v)} chars: {where}{more}")
    if len(cands) > SHOW_CANDS:
        print(f"  {len(cands) - SHOW_CANDS} more candidate(s) (list omitted)")
    if not cands:
        print("WARN: 0 candidates (no configuration file found, or no matching key name)")
    if hits:
        for rel, ln, v in hits:
            r, sl, k = cands[v][0]
            print(f"NG: {rel}:{ln} contains secret value {mask(v)} (source {r}:{sl} key {k})")
        print(f"RESULT: NG ({len(hits)})")
        return 1
    print("RESULT: OK")
    return 0


def _write(path: str, text: str | bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(text, bytes) else "w"
    with open(path, mode, **({} if isinstance(text, bytes) else {"encoding": "utf-8"})) as f:
        f.write(text)


def _call(args: list[str]) -> tuple[int, str]:
    """Capture stdout, stderr and exception messages together"""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            rc = run(args)
        except Exception as e:  # noqa: BLE001  exception messages are also checked for exposed values
            print(f"EXCEPTION: {type(e).__name__}: {e}")
            rc = 99
    return rc, buf.getvalue()


def self_test() -> int:
    # Fake values. No English words, and the first 2 characters (upper + lower case) must not appear in other output words
    s_js, s_fb, s_env, s_envq, s_json, s_yml, s_py, s_url, s_extra = (
        "Qz7mR2-vK9p-0x41", "Vx3nL8-fq2W", "Wq5tB7yH2cN9", "Zj!4pR8sD1m",
        "Kq2&Hm6Lr9", "Yx#8dN3kV5", "Jq9-wT4zM7", "Xz6gF1hQ3", "Qv2-eY8uP5",
    )
    s_sp, s_dir, s_dc, s_jwt, s_salt = (
        "Zw7 rJ def:Gh4-pL9", "Kv9cX2bN6m", "Yq8hT5jW3", "Jx6sD9fG2k", "Xq5vB8nM1",
    )
    s_code = "Hk4-cW8xR2qe"  # source code (not a config file): express-session `secret: '...'`
    noise = ["NOT_A_SECRET_ENVNAME", "SECRET_KEY_NAME"]
    fp = ["Wz4tauthorx-91", "Vq3pport-x8", "Zk2kblay-US7", "auth.jwtSecret"]
    all_secrets = [s_js, s_fb, s_env, s_envq, s_json, s_yml, s_py, s_url, s_extra,
                   s_sp, s_dir, s_dc, s_jwt, s_salt, s_code]
    fails: list[str] = []

    def check(name: str, cond: bool) -> None:
        print(f"  {'ok ' if cond else 'NG '} {name}")
        if not cond:
            fails.append(name)

    def leaked(o: str) -> bool:
        """True if part of a value (first 2 chars, last 3 chars, any 4 consecutive chars) is in the output"""
        for s in all_secrets:
            if s[:2] in o or s[-3:] in o or any(s[i:i + 4] in o for i in range(len(s) - 3)):
                return True
        return False

    with tempfile.TemporaryDirectory() as td:
        src, out = os.path.join(td, "src"), os.path.join(td, "out")
        _write(os.path.join(src, "config.js"), (
            "// apiKey: 'commentedOut-123456'\n"
            "module.exports = {\n"
            f"  jwtSecret: '{s_js}',\n"
            f"  apiKey: process.env.API_KEY || '{s_fb}',\n"
            "  sessionSecret: process.env.SESSION_SECRET,\n"
            "  authMode: tokenVar,\n"
            "  dbPassword: '<your-password>',\n"
            "  privateKey: 'xxxxxxxxxxxx',\n"
            "  port: 3000, name: 'not-a-secret-value',\n"
            f"  author: '{fp[0]}', passport_strategy: '{fp[1]}', keyboard_layout: '{fp[2]}',\n"
            f"  jwtSecretRef: config.get('{fp[3]}'),\n"
            f"  sessionKey: '{s_sp}',\n"
            "};\n"
        ))
        _write(os.path.join(src, ".env.example"), (
            f"API_TOKEN={s_env}\n"
            f"export DB_PASSWORD=\"{s_envq}\"\n"
            "SECRET_KEY=${SECRET_FROM_VAULT}\n"
            "AUTH_PASS=changeme\n"
            "ENABLE_AUTH=true\n"
            "SHORT_KEY=abc\n"
            f"DATABASE_URL=postgres://app:{s_url}@db:5432/app\n"
        ))
        _write(os.path.join(src, "settings.json"), (
            "{\n"
            f'  "apiKey": "{s_json}",\n'
            '  "refreshToken": null,\n'
            '  "secretPath": "${HOME_SECRET_PATH}"\n'
            "}\n"
        ))
        _write(os.path.join(src, "conf", "application.yml"), (
            "db:\n"
            f"  password: {s_yml}  # 本番では差し替え\n"
            "  admin_pass: <admin-password>\n"
            "  auth_enabled: false\n"
            "  token_cert: |\n"
        ))
        _write(os.path.join(src, "app", "settings.py"), (
            f"SECRET_KEY = os.environ.get('{noise[1]}', '{s_py}')\n"
            f"API_KEY = os.getenv('{noise[0]}')\n"
        ))
        _write(os.path.join(src, "config", "env", "development.js"), (
            "module.exports = {\n"
            f"  cookieSecret: '{s_dir}',\n"
            f"  jwtKey: '{s_jwt}',\n"
            f"  salt: \"{s_salt}\",\n"
            "};\n"
        ))
        _write(os.path.join(src, "docker-compose.yml"), (
            "services:\n  db:\n    environment:\n"
            f"      POSTGRES_PASSWORD: {s_dc}\n"
            "      POSTGRES_USER: app\n"
        ))
        _write(os.path.join(src, "node_modules", "pkg", "config.js"), "secret: 'nodeModulesSecret99'\n")
        _write(os.path.join(src, "package-lock.json"), '{"integrity": "lockfileSecretToken1"}\n')
        _write(os.path.join(src, "server.js"), (
            "const authHandler = require('../core/authHandler');\n"
            "import authKeys from './auth-keys-module';\n"
            f"app.use(session({{ secret: '{s_code}', resave: true }}));\n"
        ))
        _write(os.path.join(src, "public", "vendor.min.js"), "var a={secret:'minifiedSecret-123'};\n")
        _write(os.path.join(src, "gen.js"), "var b={token:'longLineSecret-456'};" + " " * 1000 + "\n")

        cands, nconf, _ = collect(src, 8)
        expect = {s_js, s_fb, s_env, s_envq, s_json, s_yml, s_py, s_url, s_sp, s_dir, s_dc, s_jwt, s_salt, s_code}
        check("candidate extraction (JS, .env, JSON, YAML, Python, URL, under config/env, docker-compose, jwtKey, salt)",
              set(cands) == expect)
        check("reference expressions, placeholders, true/false/null and env variable names are excluded", not (set(cands) - expect))
        check("key-name word split (author, passport_strategy, keyboard_layout) and config.get('...') key paths are excluded",
              not any(f in cands for f in fp))
        check("spaces and colons inside a value ('... def:...') are one value up to the closing quote", s_sp in cands)
        check("node_modules and lockfiles are excluded; code files add candidates but are not counted as config", nconf == 7)
        check("source code: quoted secret literal taken; require/import paths, .min.* and long lines skipped",
              s_code in cands and not {"minifiedSecret-123", "longLineSecret-456", "../core/authHandler",
                                       "./auth-keys-module"} & set(cands))

        extra = os.path.join(td, "extra.txt")
        _write(extra, f"{s_extra}\nshort\n")
        _write(os.path.join(out, "report.md"), f"# 報告\n\n鍵は `{s_js}` です\n")
        _write(os.path.join(out, "report.html"), "<p>" + html.escape(f'k="{s_yml}"') + "</p>\n<p>"
               + html.escape(s_json) + "</p>\n")
        _write(os.path.join(out, "sub", "findings.jsonl"), json.dumps({"code": f'p="{s_url}"/{s_extra}'}) + "\n")
        _write(os.path.join(out, "bin.dat"), b"\0\0" + s_env.encode())
        _write(os.path.join(out, "clean.txt"), f"{noise[0]} {noise[1]} マスク済み\n")
        rc, o = _call(["--source", src, "--outputs", out, "--extra-file", extra])
        check("hits (md, html incl. escaped form, jsonl, --extra-file) give rc=1", rc == 1 and o.rstrip().endswith("RESULT: NG (5)"))
        check("file:line of the hits", all(x in o for x in ("report.md:3", "report.html:1", "report.html:2", os.path.join("sub", "findings.jsonl") + ":1")))
        check("binaries are not scanned", "bin.dat" not in o)
        check("no part of a value (incl. the first 2 chars) in the output (stdout, stderr)", not leaked(o))
        check("masked display (*** and the length only)", f"secret value ***({len(s_js)} chars)" in o)

        out2 = os.path.join(td, "out2")
        _write(os.path.join(out2, "report.md"), "秘密値は `***` とマスクした\n")
        _write(os.path.join(out2, "extra.txt"), s_extra + "\n")
        rc, o = _call(["--source", src, "--outputs", out2, "--extra-file", os.path.join(out2, "extra.txt")])
        check("no hit gives rc=0 (an --extra-file inside the location is not scanned)", rc == 0 and o.rstrip().endswith("RESULT: OK"))
        check("no part of a value in the output without hits either", not leaked(o))

        # several --outputs (working directory and save location); overlapping ones do not count a file twice
        rc, o = _call(["--source", src, "--outputs", out2, "--outputs", out, "--outputs", os.path.join(out, "sub")])
        check("several --outputs are all scanned (rc=1, 4 hits, shown with the location)",
              rc == 1 and o.rstrip().endswith("RESULT: NG (4)") and os.path.join(out, "report.md") + ":3" in o)
        check("no part of a value in the output with several --outputs", not leaked(o))

        # --source and --outputs the same or containing each other: the config files themselves are not hits
        rc, o = _call(["--source", src, "--outputs", src])
        check("same --source and --outputs give rc=0 (config files themselves are not hits)",
              rc == 0 and o.rstrip().endswith("RESULT: OK"))
        rc, o = _call(["--source", src, "--outputs", td])
        ng = [ln for ln in o.splitlines() if ln.startswith("NG: ")]
        check("when --outputs contains --source the config files are not hits (only location hits, 4)",
              rc == 1 and o.rstrip().endswith("RESULT: NG (4)")
              and not any(ln.startswith("NG: " + "src" + os.sep) for ln in ng))
        inner = os.path.join(src, "audit-out")
        _write(os.path.join(inner, "config-summary.md"), f"鍵 {s_dc} を含む\n")
        _write(os.path.join(inner, "report.md"), "apiKey: 'Kx1notInConfigList-77'\n")
        rc, o = _call(["--source", src, "--outputs", inner])
        check("--outputs inside --source is scanned but not used for candidates (rc=1, 1 hit)",
              rc == 1 and o.rstrip().endswith("RESULT: NG (1)") and "config-summary.md:1" in o
              and "candidates 14" in o)
        rc, o = _call(["--source", src, "--outputs", src, "--outputs", inner])
        check("same/containing locations given together are scanned once (rc=1, 1 hit)",
              rc == 1 and o.rstrip().endswith("RESULT: NG (1)"))
        check("no part of a value in the output in the same/containing cases", not leaked(o))

        empty = os.path.join(td, "empty")
        _write(os.path.join(empty, "main.js"), "const port = 3000;\n")
        rc, o = _call(["--source", empty, "--outputs", out2])
        check("0 candidates is WARN with rc=0", rc == 0 and "WARN: 0 candidates" in o and o.rstrip().endswith("RESULT: OK"))

        rc, o = _call(["--source", os.path.join(td, "nope"), "--outputs", out2])
        check("missing --source gives rc=2", rc == 2 and o.rstrip().endswith("RESULT: ERROR"))
        rc, o = _call(["--source", src, "--outputs", out2, "--outputs", os.path.join(td, "nope")])
        check("missing --outputs (one of several) gives rc=2", rc == 2 and o.rstrip().endswith("RESULT: ERROR"))
        rc, o = _call(["--source", src])
        check("no --outputs gives rc=2", rc == 2 and o.rstrip().endswith("RESULT: ERROR"))
        rc, o = _call(["--source", src, "--outputs", out2, "--extra-file", os.path.join(td, "nope.txt")])
        check("unreadable --extra-file gives rc=2", rc == 2 and o.rstrip().endswith("RESULT: ERROR"))
        rc, o = _call(["--source", src, "--outputs", out2, "--min-len", "0"])
        check("--min-len 0 gives rc=2", rc == 2 and o.rstrip().endswith("RESULT: ERROR"))
        rc, o = _call(["--source", src, "--unknown"])
        check("unknown argument gives rc=2", rc == 2 and o.rstrip().endswith("RESULT: ERROR"))

        # work directory: masking on ingest and the byte-exact exceptions (WORK_EXEMPT)
        check("WORK_EXEMPT: target copies and applied diffs only",
              all(work_exempt(p) for p in ("synth-work/F1/config.js", "synth-apply/F2/a/b.js", "integrated/after/x.js",
                                           "integrated/before/x.js", "synth/F3/group.diff", "synth/auto/F4/group.diff",
                                           "integrated/integrated.diff"))
              and not any(work_exempt(p) for p in ("synth-apply/apply-log.txt", "synth/F3/return.json", "synth-work",
                                                   "integrated/NOTES.md", "out/red-01.jsonl", "findings.jsonl",
                                                   "integrated/after", "synth-out.jsonl")))
        vals = mask_values(src, extra)
        check("mask_values: config candidates and every --extra-file line (short ones too), longest first",
              set(vals) == set(cands) | {s_extra, "short"} and len(vals[0]) >= len(vals[-1]))
        check("mask_text: plain and JSON-escaped forms",
              mask_text(json.dumps({"c": f'x "{s_envq}" {s_json}'}), vals) == json.dumps({"c": f'x "{MASK}" {MASK}'}))
        pat = mask_pattern(f"  secret: '{MASK}',")
        check("mask_pattern: a token matches the value, the rest is literal",
              pat.fullmatch(f"  secret: '{s_js}',") and not pat.fullmatch(f"  secret: '{s_js}';")
              and mask_pattern("no token") is None and mask_pattern("a <マスク> b").fullmatch("a x b"))
        wk = os.path.join(td, "work")
        leak = json.dumps({"vulnerable_code": f"secret: '{s_js}'"}) + "\n"
        for rel in ("out/red-01.jsonl", "synth-apply/apply-log.txt", "integrated/NOTES.md", "synth-work/F1/config.js",
                    "synth/F1/group.diff", "integrated/after/config.js", "integrated/integrated.diff"):
            _write(os.path.join(wk, *rel.split("/")), leak)
        rc, o = _call(["--source", src, "--work", wk, "--extra-file", extra])
        check("--work: hits outside WORK_EXEMPT are NG (3), the 4 exempt files are counted",
              rc == 1 and o.rstrip().endswith("RESULT: NG (3)") and "work exceptions 4" in o and not leaked(o))
        n = sum(mask_file(os.path.join(wk, *r.split("/")), vals)
                for r in ("out/red-01.jsonl", "synth-apply/apply-log.txt", "integrated/NOTES.md"))
        rc, o = _call(["--source", src, "--work", wk, "--extra-file", extra])
        check("mask_file on the non-exempt files makes --work OK", n == 3 and rc == 0 and o.rstrip().endswith("RESULT: OK"))
        with open(os.path.join(wk, "out", "red-01.jsonl"), encoding="utf-8") as f:
            check("mask_file keeps JSON valid", json.loads(f.read())["vulnerable_code"] == f"secret: '{MASK}'")

    if fails:
        print(f"self-test: NG ({len(fails)})")
        print(f"RESULT: NG ({len(fails)})")
        return 1
    print("self-test: OK")
    print("RESULT: OK")
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
