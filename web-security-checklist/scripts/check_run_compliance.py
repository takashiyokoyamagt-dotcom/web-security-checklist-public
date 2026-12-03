#!/usr/bin/env python3
"""Check, from the saved files of a mode 3 run, the procedure points that the other checkers do not cover
(standard library only, Python 3.9+).

Usage: python3 check_run_compliance.py --work <save location of findings-log.jsonl> [--sca-raw <saved SCA output>]
       python3 check_run_compliance.py --self-test

Checks (NG unless stated):
1. `run-config.json` exists and `report_lang` is `en` or `ja`.
2. `delegation-log.jsonl`: every line is JSON with `role`, `type`, `model`, `fb`, `n` (n an integer >= 0; fb made of
   none / type / model / retry).
3. Every output file in `out/` was launched: for red-NN, blue-NN, judge-K and writer-K the sum of `n` of the RED,
   BLUE, CVSS-JUDGE and WRITER lines is at least the number of files.
4. Role agents (agent-roles.md "Choosing the type"): if any RED/BLUE/CVSS-JUDGE/WRITER launch used a `wsc-*` type,
   every launch of those roles (n > 0) used its own type (`wsc-red`, `wsc-blue`, `wsc-judge`, `wsc-writer`); a mixed
   run is NG. The types used are printed.
5. Packet views: every `judge-in/batch-K.jsonl` and `writer-in/batch-K.jsonl` has its `batch-K.md`
   (make_packets.py; the agents read the view).
6. With --sca-raw: the `JSON:` path of the "== EPSS/KEV ==" section is inside --work (set `SCA_EPSS_KEV_OUT`
   (dependency-sca.md) instead of copying the file from a temporary directory).
7. WARN: `run-log.txt` is missing although agents were launched (the deviations of the agents are copied there).
Prints `RESULT: OK` / `RESULT: NG (n)`; rc 0 / 1 (rc 2 for usage errors).
"""
import argparse
import glob
import json
import os
import re
import sys
import tempfile

ROLE_FILES = {"RED": "red", "BLUE": "blue", "CVSS-JUDGE": "judge", "WRITER": "writer"}
FB = {"none", "type", "model", "retry"}


def _real(p):
    return os.path.normcase(os.path.realpath(p))


def run(work, sca_raw=None):
    ng, warn, info = [], [], []
    cfg = os.path.join(work, "run-config.json")
    try:
        lang = json.load(open(cfg, encoding="utf-8")).get("report_lang")
        if lang not in ("en", "ja"):
            ng.append("run-config.json: report_lang is %r (en or ja)" % (lang,))
    except (OSError, ValueError) as e:
        ng.append("run-config.json: %s" % e)
    log = []
    lp = os.path.join(work, "delegation-log.jsonl")
    try:
        for i, ln in enumerate(open(lp, encoding="utf-8"), 1):
            if not ln.strip():
                continue
            try:
                r = json.loads(ln)
            except ValueError:
                ng.append("delegation-log.jsonl:%d: not JSON" % i)
                continue
            miss = [k for k in ("role", "type", "model", "fb", "n") if k not in r]
            if miss:
                ng.append("delegation-log.jsonl:%d: missing %s" % (i, ", ".join(miss)))
                continue
            if not isinstance(r["n"], int) or isinstance(r["n"], bool) or r["n"] < 0:
                ng.append("delegation-log.jsonl:%d: n must be an integer >= 0" % i)
                continue
            if not set(str(r["fb"]).replace(" ", "").split(",")) <= FB:
                ng.append("delegation-log.jsonl:%d: fb %r (none/type/model/retry)" % (i, r["fb"]))
            log.append(r)
    except OSError as e:
        ng.append("delegation-log.jsonl: %s" % e)
    launched = {}
    for r in log:
        launched[r["role"]] = launched.get(r["role"], 0) + r["n"]
    for role, stem in ROLE_FILES.items():
        n_files = len([p for p in glob.glob(os.path.join(work, "out", "%s-*.jsonl" % stem))
                       if re.match(r"^%s-\d+\.jsonl$" % stem, os.path.basename(p))])
        if n_files > launched.get(role, 0):
            ng.append("out/%s-*.jsonl: %d file(s) but %d %s launch(es) in delegation-log.jsonl"
                      % (stem, n_files, launched.get(role, 0), role))
    used = sorted({(r["role"], r["type"]) for r in log if r["role"] in ROLE_FILES and r["n"] > 0})
    info.append("types: " + (", ".join("%s=%s" % u for u in used) or "(no RED/BLUE/CVSS-JUDGE/WRITER launch)"))
    if any(str(t).startswith("wsc-") for _, t in used):
        bad = ["%s=%s" % (role, t) for role, t in used if t != "wsc-" + ROLE_FILES[role]]
        if bad:
            ng.append("role agents used for some launches only (or the wrong one): %s" % ", ".join(bad))
    for role in ("judge", "writer"):
        for p in sorted(glob.glob(os.path.join(work, "%s-in" % role, "batch-*.jsonl"))):
            if not os.path.isfile(p[:-len(".jsonl")] + ".md"):
                ng.append("%s-in/%s: no Read-friendly view %s (rerun make_packets.py)"
                          % (role, os.path.basename(p), os.path.basename(p)[:-len(".jsonl")] + ".md"))
    if sca_raw:
        try:
            text = open(sca_raw, encoding="utf-8", errors="replace").read()
            m = re.search(r"^JSON: (.+?)(?:\s+\(|\s*$)", text, re.M)
            if m:
                p = m.group(1).strip()
                if not _real(p).startswith(_real(work) + os.sep):
                    ng.append("EPSS/KEV JSON written outside --work (%s): set SCA_EPSS_KEV_OUT=<work>/epss-kev.json"
                              % p)
            else:
                info.append("sca-raw: no EPSS/KEV JSON line")
        except OSError as e:
            ng.append("--sca-raw: %s" % e)
    if launched and not os.path.isfile(os.path.join(work, "run-log.txt")):
        warn.append("run-log.txt is missing (copy the agents' deviations there)")
    for x in info:
        print(x)
    for x in warn:
        print("WARN: " + x)
    for x in ng:
        print("NG: " + x)
    print("RESULT: %s" % ("OK" if not ng else "NG (%d)" % len(ng)))
    return 0 if not ng else 1


def self_test():
    fails = []

    def put(d, rel, text):
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w", encoding="utf-8").write(text)

    def case(name, setup, want_rc, want=None, sca=False):
        with tempfile.TemporaryDirectory() as d:
            put(d, "run-config.json", '{"report_lang": "ja"}')
            put(d, "run-log.txt", "deviations RED-01: none\n")
            log = [{"role": "RED", "type": "wsc-red", "model": "opus", "fb": "none", "n": 2},
                   {"role": "BLUE", "type": "wsc-blue", "model": "opus", "fb": "none", "n": 2},
                   {"role": "WRITER", "type": "wsc-writer", "model": "not specified", "fb": "none", "n": 1}]
            for f in ("out/red-01.jsonl", "out/red-02.jsonl", "out/blue-01.jsonl", "out/writer-1.jsonl",
                      "writer-in/batch-1.jsonl", "writer-in/batch-1.md"):
                put(d, f, "{}\n")
            sca_p = os.path.join(d, "sca.txt")
            put(d, "sca.txt", "== EPSS/KEV ==\nEPSS/KEV: ok\nJSON: %s (copy it to where the report is saved)\n"
                % os.path.join(d, "epss-kev.json"))
            setup(d, log, sca_p)
            put(d, "delegation-log.jsonl", "".join(json.dumps(r) + "\n" for r in log))
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run(d, sca_p if sca else None)
            out = buf.getvalue()
            if rc != want_rc or (want and want not in out):
                fails.append("%s: rc %d (want %d)\n%s" % (name, rc, want_rc, out))

    nop = lambda d, log, s: None  # noqa: E731
    case("ok", nop, 0, "types: BLUE=wsc-blue, RED=wsc-red, WRITER=wsc-writer", sca=True)
    case("bad lang", lambda d, log, s: put(d, "run-config.json", '{"report_lang": "fr"}'), 1, "report_lang")
    case("no config", lambda d, log, s: os.remove(os.path.join(d, "run-config.json")), 1, "run-config.json")
    case("missing key", lambda d, log, s: log.append({"role": "RED", "n": 1}), 1, "missing type")
    case("bad n", lambda d, log, s: log.append({"role": "X", "type": "t", "model": "m", "fb": "none", "n": -1}),
         1, "n must be")
    case("bad fb", lambda d, log, s: log.append({"role": "X", "type": "t", "model": "m", "fb": "again", "n": 0}),
         1, "fb 'again'")
    case("unlaunched file", lambda d, log, s: put(d, "out/blue-02.jsonl", "{}\n") or put(d, "out/blue-03.jsonl", "{}"),
         1, "out/blue-*.jsonl: 3 file(s) but 2 BLUE")
    case("mixed types", lambda d, log, s: log.append(
        {"role": "BLUE", "type": "general-purpose", "model": "opus", "fb": "retry", "n": 1}), 1, "BLUE=general-purpose")
    case("all general-purpose", lambda d, log, s: [r.update(type="general-purpose") for r in log], 0,
         "RED=general-purpose")
    case("resume line n0 with other type", lambda d, log, s: log.append(
        {"role": "RED", "type": "general-purpose", "model": "opus", "fb": "none", "n": 0}), 0)
    case("no view", lambda d, log, s: os.remove(os.path.join(d, "writer-in", "batch-1.md")), 1, "batch-1.md")
    case("epss outside", lambda d, log, s: put(d, "sca.txt", "JSON: /tmp/sca-epss-kev.x/epss-kev.json (copy it)\n"),
         1, "SCA_EPSS_KEV_OUT", sca=True)
    case("no run-log", lambda d, log, s: os.remove(os.path.join(d, "run-log.txt")), 0, "WARN: run-log.txt")
    for f in fails:
        print("NG:", f)
    print("self-test %s (13 cases)" % ("OK" if not fails else "NG (%d)" % len(fails)))
    return 0 if not fails else 1


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work")
    ap.add_argument("--sca-raw")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.work or not os.path.isdir(a.work):
        print("error: --work <directory> is required")
        print("RESULT: ERROR")
        return 2
    return run(os.path.abspath(a.work), os.path.abspath(a.sca_raw) if a.sca_raw else None)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
