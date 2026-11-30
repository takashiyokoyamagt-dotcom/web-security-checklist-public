# Sources and where to check when updating

The purpose of this document is to let an agent (or a person) who updates this skill in the future understand "what each file under
`references/` is based on" and "what to check to bring it up to date" without researching it from scratch
every time. It does not contain inaccurate guesses or version numbers that do not exist, and it clearly distinguishes
facts that could be confirmed from facts that could not be confirmed.

**Date this overview was made**: August 30, 2026 (network checks with WebSearch/WebFetch were actually possible, so
what follows is based on actual search results, not speculation).

---

## 0. Overall policy: versions are not pinned

None of the files under `references/` is **strictly tied to a specific version number of an external standard**.
`ipa-secure-website.md`, `owasp-cheatsheets.md` and `cwe-top25.md` all include guidance such as "refer to the latest
published edition" and "if the content is suspected to be outdated, you may check with WebSearch, etc.",
and this is an intentional design (reason: these external documents are revised and updated at different frequencies, and writing
fixed version numbers into the skill makes the error of "referring to an old edition" more likely as time passes).

Below, for each reference file, the external standards it is based on, the current pinning status and the concrete
next actions are summarized.

**[Added 2026-10-12] Adopted editions are now managed in `references/sources/VERSIONS.json`.** "Not pinned" above describes
the situation at the time of writing (2026-08-30). Now `VERSIONS.json` holds, for each source, the adopted edition (ASVS = v5.0.0, CWE Top 25 = 2025 edition,
IPA = 7th revised edition (改訂第7版), Cheat Sheets = the sheet list at the time of checking), the confirmation date, the check location, and the references files and categories
affected. `scripts/check_sources.py` retrieves the latest editions at the end of mode 3 (just before the report is finalized) and compares them with the adopted editions (A), and also
warns about sources whose confirmation date is more than 6 months old (B. B also runs, without network access, at the start of modes 3 and 2). The procedure is in `references/sources/source-versions.md`, and the history of the design is in
section 46 of `docs/HISTORY.md`. The "concrete actions for the next agent to update" in this document are kept as the procedure for
checking by hand. The confirmation dates of IPA and the Cheat Sheets are the introduction date of `VERSIONS.json` (2026-10-12), not dates the user confirmed.

**[Added 2026-11-27] OWASP Top 10:2025 was added as a source for the English edition** (section 8), and OWASP API Security Top 10:2023 (section 9) and NIST SP 800-63B-4 (section 10) were added after it. ISM (Guidelines for Database Systems) is also managed in
`VERSIONS.json` (entry `ism`).

---

## 1. `references/checklists/principles.md`

### External standards it is based on
This file reorganizes, as a list of check items in 11 categories, the structure of the countermeasures for the 11 types of vulnerabilities in IPA "How to Secure Your Website",
the category structure equivalent to V1–V14 of OWASP ASVS (Application Security Verification Standard), the individual Cheat Sheets of the OWASP Cheat Sheet Series,
and the representative CWE numbers of the CWE Top 25. Unlike the other `references/*.md`, the substance of the criteria itself is
centralized here.

### Version pinning status
**Not pinned.** The references inside the categories use only chapter numbers (V1–V14) such as "OWASP ASVS V5" and "OWASP ASVS V2/V6",
and the major version number of ASVS (whether 4.0 series or 5.0 series, etc.) is not stated.

### Facts found (checked with WebSearch/WebFetch on 2026-08-30)
- OWASP ASVS **v5.0.0 was officially released on May 30, 2025 at Global AppSec EU Barcelona 2025** and
  is the latest stable version at present (August 2026). v5.0 was overhauled to about 350 items and a **17-chapter structure**,
  so its chapters differ from the former v4.0 series (released 2019, 14 categories V1–V14, minor update v4.0.3 in 2021).
  (Sources: https://github.com/OWASP/ASVS/releases, https://owasp.org/blog/2025/04/09/asvs-rc1-review )
- Judging from the chapter structure, the chapter number notation `V1`–`V14` in `principles.md` **very likely corresponds to the
  structure of the former v4.0 series of ASVS** (v5.0 has 17 chapters, so the mapping may not be simple).
  However, for this document we did not go as far as a detailed verification that matches the official name and number of each of the 17 chapters
  of ASVS v5.0, one by one, against the 11 categories of `principles.md`.

### Concrete actions for the next agent to update
- [x] Check the actual chapter structure (17 chapters) of OWASP ASVS v5.0 (or a later edition), and check whether the
      `V1`–`V14` references written in each category of `principles.md` still map meaningfully to the current edition.
      If they are off, update the "References" lines of `principles.md` to the chapter numbers and names of v5.0
      (but change the body of `references/` only after obtaining explicit permission from the requester. Writing
      this SOURCES.md itself did not change anything under `references/`).
      **[Done 2026-08-31]** Handled after obtaining explicit permission from the requester. We actually fetched the official GitHub repository
      (`https://api.github.com/repos/OWASP/ASVS/contents/5.0/en?ref=v5.0.0` and the body of each chapter file
      `https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x*.md`)
      and confirmed the official chapter numbers and names of the 17 chapters of v5.0.0 (V1: Encoding and Sanitization to V17: WebRTC).
      Then, of the 11 categories of `principles.md`, the "References:" lines of the 7 categories that contained the old `V1`–`V14` notation
      (1. Input Validation, 2. Authentication, 3. Session Management, 4. Access Control / Authorization,
      6. Cryptography & Secrets Management, 7. Error Handling & Logging, 8. Transport & Configuration) were rewritten to the corresponding v5.0
      chapter numbers and names, after checking down to the actual contents of the items in each chapter (for example: V11.4.2 has the password hashing requirement, V13.3 is
      Secret Management, the requirements related to security headers / CORS / CSRF were reorganized in v5.0 into the new
      V3: Web Frontend Security, etc.). Where several chapters correspond to one category, they are all listed, and the chapter numbers of the former v4.0 series
      were kept in brackets as reference information. The classification of the categories itself (11 categories) was not changed. A sentence
      stating the reference version and confirmation date was also added at the top of `principles.md`.
      **Areas left unhandled (no new categories were added, so they are only recorded here)**:
      `V4: API and Web Service`, whose chapter structure was reorganized in v5.0 (there is room to add an explicit ASVS reference to the existing category
      "11. Business Logic & API"), and `V5: File Handling` (similar room exists for the existing category "9. File
      Handling") were not changed, because the "References:" lines of those two categories currently have no ASVS notation at all,
      and this is outside the scope of this request (only fixing the existing ASVS edition notation).
      Whether to add them should be considered separately after obtaining the requester's agreement.
- [x] **[Done 2026-09-02]** Took stock of the ASVS chapters not referenced, as pointed out in an adversarial review.
      The 2026-08-31 entry above recorded only V4 and V5 as "unhandled", but in fact there were other ASVS v5.0 chapters
      that `principles.md` never referenced. What was done this time:
      - `V9: Self-contained Tokens` (the requirement to fix the algorithm when verifying tokens such as JWTs) and
        `V10: OAuth and OIDC` (redirect_uri validation, state/PKCE requirements) were newly added, with the requester's agreement, to the
        "References:" line and the check items of the "2. Authentication" category (`principles.md` was fixed at the same time as this
        SOURCES.md update). With this, V9 and V10 changed from "not referenced" to "referenced".
      - Apart from V9 and V10 above (**V4 is still unhandled this time**, see below), the ASVS v5.0 chapters still not referenced from any
        category of `principles.md` are these 5:
        `V4: API and Web Service` (still not referenced since 2026-08-31. Room to add it to "11. Business Logic & API",
        as already noted),
        `V5: File Handling` (likewise still not referenced since 2026-08-31. Room to add it to "9. File
        Handling"),
        `V14: Data Protection` (protection requirements for storing, transferring and disposing of data. Some content overlaps the existing
        "5. Database" and "6. Cryptography & Secrets Management", but there is no explicit reference),
        `V15: Secure Coding and Architecture` (design- and architecture-level requirements. Hard to map one-to-one to a specific
        category), `V17: WebRTC` (general web applications often do not use WebRTC, so treating it as out of scope can be judged
        reasonable, but it needs a decision for applications with real-time communication features).
      - Handling V4, V5, V14, V15 and V17 (adding items) was outside the scope this time and was deferred. The next agent to update
        should, after obtaining the requester's agreement, consider V4 for "11. Business Logic & API", V5 for "9. File
        Handling", V14 for "5. Database" or "6. Cryptography & Secrets Management", and
        V15 in relation to the design policy of the whole skill (the structure of the principles file itself).
- [ ] Check on the official IPA site
      (https://www.ipa.go.jp/security/vuln/websecurity/about.html) whether a new revised edition of IPA "How to Secure Your Website" has been published.
- [ ] Check that the CWE number mapping does not conflict with the ranks and newly added entries of the latest CWE Top 25 (see below).

---

## 2. `references/sources/ipa-secure-website.md`

### External standards it is based on
Information-technology Promotion Agency, Japan (IPA), "How to Secure Your Website" (安全なウェブサイトの作り方).

### Version pinning status
**Partially pinned.** The file says "refer to the latest published edition, such as the 7th revised edition",
which is an instruction to "check the latest edition" rather than to fix a specific edition.

### Facts found (checked with WebFetch on 2026-08-30, source: https://www.ipa.go.jp/security/vuln/websecurity/about.html )
- **The latest edition on the official IPA site at present (August 2026) is the "7th revised edition" (改訂第7版)**, which
  matches what `ipa-secure-website.md` says.
- The first printing of the 7th revised edition was published on March 12, 2015, followed by January 27, 2016 (typo corrections, 3rd printing)
  and July 22, 2020 (publication of an excerpt on web application security implementation), and it was
  **last updated on March 31, 2021 as the 4th printing** (an overall review of links, etc.).
  In other words, the 7th revised edition itself has not had a major revision (8th edition, etc.) for about 10 years.

### Concrete actions for the next agent to update
- [ ] Check on the official IPA site whether an edition newer than the 7th, such as an "8th revised edition", has been published
      (not published as of August 2026).
- [ ] If it has been published, check whether the new edition keeps the same chapter structure as `ipa-secure-website.md` (chapter 1: individual explanations of the 11 types of vulnerabilities,
      chapter 2: operational security measures, chapter 3: code explanations through failure examples), and
      also review the mapping to the corresponding categories of `principles.md`.

---

## 3. `references/sources/owasp-cheatsheets.md`

### External standards it is based on
OWASP Cheat Sheet Series (https://cheatsheetseries.owasp.org/). A set of documents officially maintained by OWASP that summarize
implementation-level recommendations for each security topic.

### Version pinning status
**Not pinned (by nature, a rolling document that has no version number in the first place).**
The file also states "Cheat Sheets are updated frequently. If the content is suspected to be outdated, check the latest version with WebSearch, etc.".

### Nature of the document
Unlike the CWE Top 25 with its yearly editions or ASVS with its major versions, the OWASP Cheat Sheet Series is a rolling (continuously updated) document
that is continuously added to and corrected on GitHub. The very concept of the "latest edition" means "the content reflected in the repository
at that time", so pinning it to a specific version number does not fit at all.
The design of `owasp-cheatsheets.md` (holding only a category → Cheat Sheet name mapping table and not copying the content) is a sound design
that takes this nature into account.

### Concrete actions for the next agent to update
- [ ] Check whether the Cheat Sheet names in the mapping table of `owasp-cheatsheets.md` (example: "Input Validation",
      "SQL Injection Prevention") still exist under the same names in the current OWASP Cheat Sheet Series index
      (https://cheatsheetseries.owasp.org/Glossary.html, etc.) (whether any Cheat Sheet has been renamed or merged).
- [ ] Check whether new Cheat Sheets have been added (example: new areas not included in the 11 categories of `principles.md`,
      such as LLM/AI security), and if needed, consider adding a new category
      (but adding a category changes the body of `principles.md`, so do it after obtaining the requester's agreement).

---

## 4. `references/sources/cwe-top25.md`

### External standards it is based on
CWE (Common Weakness Enumeration) Top 25 Most Dangerous Software Weaknesses
(https://cwe.mitre.org/top25/). A "top 25 most dangerous types of weaknesses of the year", published jointly by MITRE/CISA every year
on the basis of an aggregation of actual CVEs (known vulnerability information).

### Version pinning status
**The year is not pinned.** The file states "the ranks change by year, so you may check the latest Top 25 with WebSearch, etc.",
and it is intentionally not fixed to a specific year.

### Facts found (checked with WebFetch on 2026-08-30, source: https://cwe.mitre.org/top25/ )
- The page was last updated on January 29, 2026, and **the latest edition still published is the "2025 edition"
  (2025 CWE Top 25)**. The 2026 edition was not published at the time of this check.
- In the 2025 edition the ranks are 1: cross-site scripting (XSS), 2: SQL injection,
  3: cross-site request forgery (CSRF); changes reported include use-after-free (8th) and code injection (10th) rising from the previous year,
  and out-of-bounds write (5th), path traversal (6th), out-of-bounds read (8th) and OS command injection (9th)
  falling from the previous year.
- Because the CWE Top 25 is by nature **a yearly ranking published once a year**, unlike a rolling document such as
  `owasp-cheatsheets.md`, it suits a practice of regularly checking "whether it has been updated to this year's edition".

### Concrete actions for the next agent to update
- [ ] Check at https://cwe.mitre.org/top25/ whether an edition newer than 2025 (the 2026 edition, etc.) has been
      published.
- [ ] If it has been published, update the CWE numbers and ranks in the mapping table of `cwe-top25.md` to the latest edition, and
      check that no CWE newly entering the Top 25 lacks a mapping to some category of `principles.md`.

---

## 5. `references/checklists/database.md`

### External standards it is based on
It is not directly tied to a single specific external document; it details the "5. Database" category of `principles.md`.
In content, it is an original structure (items 5-1 to 5-9) that combines the ideas of the SQL injection countermeasures of IPA "How to Secure Your Website",
"SQL Injection Prevention"/"Database Security" of the OWASP Cheat Sheet Series, CWE-89 (SQL Injection) /
CWE-798 (Hard-coded Credentials), etc.

### Version pinning status
Not applicable (there is no statement tied to an edition of an external document, so the distinction pinned / not pinned does not apply).

### Concrete actions for the next agent to update
- [ ] When category 5 of `principles.md` or the IPA / OWASP Cheat Sheet / CWE statements above are updated, check that
      consistency has not broken (no missing items, no contradictions).
- [ ] Check (by web search) whether the major DBs (PostgreSQL, MySQL, MongoDB, etc.) or ORMs / drivers have had large changes that affect
      the content, such as making TLS mandatory or changing default authentication.

---

## 6. `references/checklists/dependency-sca.md`

### External standards it is based on
General methods of SCA (Software Composition Analysis, checking dependency packages for known vulnerabilities).
Rather than a specific standard document, it summarizes how to use real tools such as `npm audit`/`pip-audit`/OWASP Dependency-Check/OSV-Scanner.

### Version pinning status
The versions of the tools themselves are not pinned (only command names such as `npm audit` are given, and the text does not depend on
specific version numbers of npm/pip-audit).

### Concrete actions for the next agent to update
- [ ] Check that each listed tool (`npm audit`, `pip-audit`, OWASP Dependency-Check, OSV-Scanner)
      still exists and that its command structure (option names, etc.) has not changed.
- [ ] Check whether new SCA tools have come into wide use (per language and ecosystem), and
      consider adding them to the table.
- [ ] Check that the stack detection logic of `scripts/run_sca_scan.sh` and the "Commands by language" table of this file
      still correspond.

---

## 7. Summary of the update frequency and nature of each document

The 4 external standards this skill refers to differ greatly in update frequency and nature.
We recommend that the updating agent adjust its checking frequency with these differences in mind.

| Document | Nature of updates | Indicative check frequency |
| --- | --- | --- |
| IPA "How to Secure Your Website" | Irregular major revisions (the current 7th revised edition has had no major revision for about 10 years, though there are errata and minor updates) | About once a year is enough. Checking with WebFetch about every six months is not excessive |
| OWASP ASVS | Major versions are revised every few years (v4.0: 2019, v5.0: 2025). Minor updates come in between | About once a year. When the major version changes, the category mapping of `principles.md` needs review |
| OWASP Cheat Sheet Series | Rolling document. Has no version number and is added to and corrected at any time | Rather than following a specific edition, a practice of lightly checking each time "whether the referenced Cheat Sheet names still exist" fits |
| CWE Top 25 | **Yearly updates** (published by CISA/MITRE each year) | Once a year, check whether a new year's edition has been published |

For these reasons, the `references/` of this skill intentionally adopts a design that does not "fix to a specific edition and feel safe" but
"states the references explicitly and embeds the act of actually checking into the skill's own instructions (the 'you may check the latest edition' wording in
`principles.md`, `owasp-cheatsheets.md` and `cwe-top25.md`)".
This document (SOURCES.md) records the check locations and the most recent check results (as of August 30, 2026) so that this "act of checking"
does not have to be researched from scratch every time.

---

## 8. `references/sources/owasp-top10-2025.md` (added 2026-11-27)

### External standards it is based on
OWASP Top 10:2025 (https://owasp.org/Top10/2025/, which redirects to https://top10.owasp.org/2025/). The table holds the 10 categories A01–A10
with their official names and the official "List of Mapped CWEs" of each category page.

### Version pinning status
**Pinned to the 2025 edition** (`VERSIONS.json` entry `owasp_top10`, adopted `2025`, `confirmed_basis: introduced`, check method `manual`).
The by-source report assigns the `OWASP_TOP10` tag by script from each finding's CWEs using this table; in English reports it takes the place of IPA.

### Facts found (checked with WebFetch on 2026-11-27, source: each category page of https://top10.owasp.org/2025/ )
- The per-category CWE counts match the "CWEs Mapped" value of each page (A01 40, A02 16, A03 6, A04 32, A05 37, A06 39, A07 36, A08 14, A09 5, A10 24).
- A03's official list gives CWE-447 "Use of Obsolete Function", while the page's background text names CWE-477. The table follows the official list
  (recorded in `known_issues` of `VERSIONS.json`).

### Concrete actions for the next agent to update
- [ ] Check at https://owasp.org/Top10/ whether an edition newer than 2025 has been published (recent editions: 2017, 2021, 2025).
- [ ] If it has been published, re-read each category page's "List of Mapped CWEs", update the table of `owasp-top10-2025.md` (or add a file for the new edition)
      and the `owasp_top10` entry of `VERSIONS.json`, and check whether A03's CWE-447/CWE-477 discrepancy has been corrected.

---

## 9. `references/sources/owasp-api-top10-2023.md` (added 2026-11-27)

### External standards it is based on
OWASP API Security Top 10, edition 2023 (https://owasp.org/API-Security/editions/2023/en/0x11-t10/, which redirects to
https://api-security.owasp.org/editions/2023/en/0x11-t10). The table holds the 10 risks API1–API10 with their official names and the CWE
references listed under "External" on each official risk page.

### Version pinning status
**Pinned to the 2023 edition** (`VERSIONS.json` entry `owasp_api_top10`, adopted `2023`, `confirmed_basis: introduced`, check method `manual`).
The by-source report assigns the `OWASP_API` tag by script from each finding's CWEs using this table, **only when the target exposes an HTTP
API**. The pipeline has no route detection (`detect_stack.sh` reports languages and DB use only), so the rule is: at least one final finding is
in the Business Logic & API category. Both en and ja reports include it.

### Facts found (checked with WebFetch on 2026-11-27, source: each risk page under https://owasp.org/API-Security/editions/2023/en/ )
- API1 CWE-285, CWE-639; API2 CWE-204, CWE-307; API3 CWE-213, CWE-915; API4 CWE-770, CWE-400, CWE-799; API5 CWE-285; API7 CWE-918;
  API8 CWE-2, CWE-16, CWE-209, CWE-319, CWE-388, CWE-444, CWE-942; API9 CWE-1059; API10 CWE-20, CWE-200, CWE-319.
- API6 (Unrestricted Access to Sensitive Business Flows) lists no CWE (recorded in `known_issues` of `VERSIONS.json`).

### Concrete actions for the next agent to update
- [ ] Check at https://owasp.org/API-Security/ whether an edition newer than 2023 has been published (editions so far: 2019, 2023).
- [ ] If it has been published, re-read the CWE references of each risk page, update the table of `owasp-api-top10-2023.md` (or add a file for the
      new edition) and the `owasp_api_top10` entry of `VERSIONS.json`.

---

## 10. `references/sources/nist-sp800-63b-4.md` (added 2026-11-27)

### External standards it is based on
NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management, final, July 2025
(https://csrc.nist.gov/pubs/sp/800/63/b/4/final; HTML edition https://pages.nist.gov/800-63-4/sp800-63b.html). It supersedes SP 800-63B.
The file lists the sections the checklist cites (password verifiers, rate limiting, multi-factor authentication, reauthentication, session
bindings, browser cookies, account recovery) and the CWE-to-section table behind the `NIST_800_63B` tag.

### Version pinning status
**Pinned to revision 4** (`VERSIONS.json` entry `nist_800_63b`, adopted `800-63B-4`, `confirmed_basis: introduced`, check method `manual`).
`principles.md` categories 2 (Authentication) and 3 (Session Management) cite the section numbers. The by-source report assigns the tag by
script to findings of those two categories whose CWEs are in the table, grouped by section. Both en and ja reports include it.

### Facts found (checked with WebFetch on 2026-11-27, source: https://csrc.nist.gov/pubs/sp/800/63/b/4/final and the HTML edition)
- Status final, published July 2025 (finalized 2025-07-31), DOI https://doi.org/10.6028/NIST.SP.800-63b-4.
- §3.1.1.2 Password Verifiers: minimum 15 characters when the password is the only factor, 8 when used in multi-factor authentication; at least 64
  characters allowed; no composition rules; no periodic change; blocklist check; salted and hashed storage.
- §3.2.2 Rate Limiting (Throttling): no more than 100 consecutive failed attempts per authenticator.
- §2.1.3 / §2.2.3 / §2.3.3 Reauthentication: AAL1 30 days; AAL2 24 hours overall and 1 hour inactivity; AAL3 12 hours overall and 15 minutes
  inactivity (SHOULD).
- §5.1 Session Bindings (session secret from an approved random bit generator, at least 64 bits, invalidated at logout), §5.1.1 Browser Cookies,
  §5.2 Reauthentication (overall and inactivity timeouts).
- The HTML edition shows the body headings without numbers; the numbers were checked against the document's own "Sec. N" cross-references
  (recorded in `known_issues`).

### Concrete actions for the next agent to update
- [ ] Check at https://csrc.nist.gov/publications/sp800 whether a revision newer than 800-63B-4 (or an errata update) has been published.
- [ ] If so, re-check every section number and value in `nist-sp800-63b-4.md` and in the References lines of `principles.md` (categories 2 and 3)
      against the PDF edition, and update the `nist_800_63b` entry of `VERSIONS.json`.
