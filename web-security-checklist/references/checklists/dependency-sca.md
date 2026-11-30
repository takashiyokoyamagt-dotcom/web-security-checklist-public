# Dependency vulnerability check (SCA: Software Composition Analysis)

This is the procedure for checking dependency packages for known vulnerabilities (CVEs). `scripts/run_sca_scan.sh`
detects the stack and runs the matching command. To do it by hand, use the commands below.

## Commands by language

| Stack | Detection file | Command |
| --- | --- | --- |
| Node.js | `package.json` / `package-lock.json` | `npm audit --audit-level=high` (`yarn audit` for yarn, `pnpm audit` for pnpm) |
| Python | `requirements.txt` / `pyproject.toml` | `pip-audit` (if not installed, `pip install pip-audit`) |
| Java | `pom.xml` / `build.gradle` | `mvn org.owasp:dependency-check-maven:check` or the OWASP Dependency-Check CLI |
| Generic (multi-language) | - | [OSV-Scanner](https://github.com/google/osv-scanner) `osv-scanner -r .` |

## When it cannot run / the tool is missing
- When a Node.js project has no lockfile, `scripts/run_sca_scan.sh` does not modify the target; it generates a lockfile from `package.json` in a temporary directory and audits that (the versions may differ from the versions actually installed, so state "no lockfile; audited with a temporarily generated lockfile" in the report). By hand, run `npm install --package-lock-only` in a temporary directory.
- In an environment where network access or tool installation is not possible, inspect the versions in `package-lock.json`/`requirements.txt`, etc.
  by eye and check whether they are major versions with known serious vulnerabilities reported (from the user's memory, CHANGELOGs, etc.).
- If it could not be run, report honestly as the audit result "SCA scan not performed (reason: ...)" and
  ask the user to run it by hand. Do not invent results that do not exist.

## Evaluation criteria
- For SCA findings, as for findings in other categories, the Arbiter does not decide the severity on its own; the quantitative band of the CVSS v3.1 score
  calculated with `scripts/calculate_cvss.py` according to the "Computing the score" section (criteria and score calculation) of `references/cvss/cvss-scoring.md`
  is authoritative (v4.0 is shown alongside). The severity of the CVE itself reported by the scanning tool (Critical/High, etc.) is
  reference information for deciding the CVSS vector (if a published CVSS vector exists, you may use it as the starting point)
  and is not copied over as the finding's severity.
- Report vulnerabilities detected not only in direct dependencies but also in indirect (transitive) dependencies,
  but state "direct or indirect" and add how to update (whether upgrading the direct dependency resolves it, etc.).
- Treat vulnerabilities with a publicly available exploit with the highest priority.

## EPSS and KEV (supplementary information)

- `scripts/run_sca_scan.sh` retrieves them automatically. After the scan it passes the vulnerability IDs in the output to `scripts/fetch_epss_kev.py` and prints a summary, a one-line retrieval status and the location of the result JSON in the "== EPSS/KEV ==" section at the end (`SCA_EPSS_KEV=0` skips it. `SCA_EPSS_KEV_OUT` sets the output location; an absolute path is recommended. It must not be inside the target directory). Set `SCA_EPSS_KEV_OUT=<work directory>/epss-kev.json` (the directory of `work/run-config.json`), so that the status line is written in `report_lang`; `SCA_REPORT_LANG=<report_lang>` sets the language explicitly.
- Only IDs (CVE, GHSA, etc.) are sent, never the target's code. The endpoints are api.osv.dev (GHSA etc. → CVE), api.first.org (EPSS) and www.cisa.gov (KEV catalog). In an offline environment, or when you do not want to query outside services about the audit target, set `SCA_EPSS_KEV=0`.
- Only advisories that have a CVE are covered. For those without a CVE (`entries[].status` in the JSON is `no_cve`), write "no CVE (out of scope)".
- "No vulnerability IDs in the scan output" states only the fact that there were no IDs in standard output. When the scan failed, or the tool does not print vulnerability IDs to standard output (Dependency-Check, etc.), write "not retrieved (reason)"; if you can identify the IDs, retrieve them with `python3 -I scripts/fetch_epss_kev.py --id <ID> --out <JSON>` (put the output outside the target directory).
- This is supplementary information that does not change the CVSS severity. You may use it to decide priority (a KEV listing means priority handling), but it does not change the severity band.
- Always write the values together with the retrieval time (`retrieved_at`), the EPSS score date (`epss_date` / `sources.epss.score_date`), the KEV catalog version (`sources.kev.catalog_version`) and the reference URLs (`urls`) (EPSS changes daily).
- When retrieval failed ("EPSS/KEV: not retrieved (reason: …)", `entries[].status` is `error` (CVE unknown because OSV failed; different from `no_cve`), `epss_status` is `error`, `sources.kev.error` is present, the run was cut off by a timeout or connection failure, or IDs were excluded by the count limit `sources.id_limit`) and when SCA was not performed, write "not retrieved (reason)" and do not fill in by guessing. For "partially not retrieved", write only the values that were retrieved and mark the rest as not retrieved. If the reason is "CA certificate", configure Python's CA certificates and run it again (for the python.org build on macOS, run `Install Certificates.command`).
- When one finding has multiple advisories, write the "maximum EPSS" and the "number of KEV listings" in the finding, and put the per-advisory list in section 8 of the report. In section 8, add the EPSS attribution `EPSS data from FIRST`.
- Copy the result JSON to the same location where the report is saved.

## Reachability (conditions for lowering the score)

When you lower the score because the vulnerability "does not meet the exploitation conditions in this usage" (not reachable / does not reproduce) (AC:H, AT:P in v4, A:L, impact N, etc.), meet the following.

- Basis for reachability: show the path by which the application calls the vulnerable function or feature as `file:line`. If you say it is not called, write the grep expression and its 0 hits, and state that you also checked implicit calls by the framework and dynamic loading.
- When non-reproduction is the basis, meet all three conditions of "Lowering a rating on the grounds of non-reproduction" in `references/core/agent-roles.md` (send to input the application actually reads / confirm reachability with a positive control or code evidence / keep a reproduction record). Parser vulnerabilities can be reached from any route when the framework parses the input on every request (Express 4 query strings, etc.). However, reachability (parsed on every route) and observing the impact are different things, and non-reproduction not checked on a path where the impact can be observed does not count as verification. Take a positive control (changing the content or size of the input on the same path changes the response or processing time), and also try on a route where the application reads and processes the value.
- If these are not met, treat it as "unverified" and keep the advisory's vector (`references/cvss/cvss-scoring.md` criteria table, "Vulnerable dependency package").

<!--split:add-->
## Finding units by root cause
Dependency findings that point to the same manifest (`package.json`, etc.) are one finding per root cause. The root causes are three: (i) an individual known vulnerability (a version with an advisory / CVE; multiple advisories of the same package may be combined into one finding), (ii) old or end-of-life dependencies (age without an advisory, EOL, unused dependencies), and (iii) supply chain (mutable references [git, URL, `latest`, wide version ranges], missing lockfile or integrity, automatic installation of undeclared dependencies). Do not split one root cause into multiple findings, and do not count the same problem of the same package in two findings (a version with an advisory is handled under (i), and (ii) keeps only age without an advisory). Align this unit at the point where the Red Team of the dependency category produces findings (include it in the instructions to the Red Team). Merging in steps 4 and 5 is done, as before, only by the mechanical decisions of 5b and 5c; do not merge findings by hand under this rule. If there is a shared CWE, decide it in 5b (following 5b supplement and 5b supplement 2); findings with different viewpoints that remain unmerged and point to the same line (example: (i) and (iii) point to the same line of the same `package.json`) become "same location" cross-references under 5b supplement 4 of `references/pipeline/finding-arbiter.md` (record them in the reference table, and in the "Explanation of the fix" of both findings write the other's final number and, in one sentence, the defect specific to this finding). Check the CVSS preconditions (development dependency only, existing defenses such as a lockfile) with "Checking preconditions" in `references/cvss/cvss-scoring.md`.
<!--split:end-->

## Supply chain attack countermeasures
- Always commit the lockfile (`package-lock.json`/`yarn.lock`/`pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, etc.)
  to the repository so that unintended version changes and tampering can be detected in review and CI.
- When adding a new dependency, check that it is not typosquatting with a name very similar to a well-known package (example: `reqeusts`,
  `python3-dateutil` look-alikes, etc.), and check the publisher, download count and that the GitHub repository exists.
- If possible, generate an SBOM (Software Bill of Materials, CycloneDX or SPDX format) for the build artifacts
  so that the full picture of the dependencies can be tracked.

## Handling exclusions and acceptance
- When a vulnerability has no fixed version, or cannot be handled immediately because of large business impact,
  you may state in the report that there is the option to "record it as an accepted risk and keep monitoring it".
  However, never exclude it silently; always include it in the report.
