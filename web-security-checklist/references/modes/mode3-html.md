<!--split:add-->
# Mode 3 step 6 (HTML Artifact)
This file is a part moved out of SKILL.md. For the files that references in the text such as "mode 2 step N", "5a-5f", "mode 3 step N" and "section ..." point to, look them up in the required-reading lists of mode 2 and mode 3 and in the gate list (which file is responsible for what) in SKILL.md.
GATE-TOKEN:G6-a54483
This file is the file to `Read` at gate G6. If you had gone ahead with step 6 without passing the gate, stop, read it again and inspect the existing deliverables (only this stop sentence applies to mode 3; the rules in the body are also valid in mode 2)
Notes on filling in: the items of section 2 also include the delegation results (copied per role from `delegation-log.jsonl`; agent-roles.md).
Report language: the HTML is in `report_lang`, like the Markdown report (`render_html.py --lang <report_lang>`; the shell is `assets/templates/<report_lang>/report_shell.html`, with `<html lang="en">` or `<html lang="ja">`). The presentation conventions of the report language are in the style file read in step 5 (`references/modes/report-style-<report_lang>.md`).
<!--split:end-->
6. Create an HTML Artifact with the same content as well. In mode 3, create it with `scripts/render_html.py` (`references/core/handoff-files.md` section 5; the shell `assets/templates/<report_lang>/report_shell.html` already implements the following); do not write it by hand. **Before publishing with the Artifact tool, always load the `artifact-design` skill
   and follow its conventions (theme support, favicon, etc.)**. Do not convert `report_template.md` into HTML as it is;
   rebuild it so that the summary by severity, the dashboard by category, the list of findings and the risk analysis are easy to read.
   **Do not copy by hand the counts of the summary by severity as the same numbers as the Markdown report;
   calculate them dynamically at run time from the embedded array of finding data (`FINDINGS` etc.), as in `.filter(f=>f.cvssV3Severity==='Critical').length`**
   (this prevents a correction made after recounting on the Markdown side from failing to reach the HTML side because of a copying omission. Because the severity follows the CVSS v3.1 rating,
   name the severity field of each finding object something like `cvssV3Severity`,
   so that it is not confused, under a generic name such as `severity`, with a value of a different meaning
   (such as the provisional Red/Blue Team judgement)).

   **Presentation policy (a rigorous audit report)**: The presentation conventions for the report language are in `references/modes/report-style-<report_lang>.md`. Do not use flashy SaaS-dashboard
   decoration (strong purple or indigo accent colors, cards lifted with `box-shadow`,
   large rounded corners, emoji). Instead, follow these thoroughly:
   - **Colors**: The accent color for branding and headings (`--accent`) is a single navy family only.
     For the status colors that show severity and verdict (Critical/High/Medium/Low/PLAUSIBLE/CONFIRMED), the conventional
     color coding (red, orange, ochre, dark blue, gray and green families) is allowed for readability, but **strong purple or indigo colors
     are never used, not even for status colors** (this is why verdict colors such as PLAUSIBLE are a near-achromatic gray).
     Example values are in `:root` of `assets/templates/<report_lang>/report_shell.html` (both light and dark are defined; they may be used as they are).
     Do not distinguish severity by color alone; always show the wording (Critical/High/Medium/Low) on the badge as well.
     For unused findings (`unused` of `cvss-decisions.jsonl`), show next to the verdict an achromatic wording badge "unused; no practical impact" (ja: 「未使用・実質問題なし」), and give the finding data `unused` too. The order is the same as the Markdown (within the same band, unused findings last).
   - **Undecorated layout**: Do not lift cards with `box-shadow`; use a flat layout divided by `1px solid var(--line-soft)`
     rules. Keep rounded corners, if used, to about 2-4px.
   - **Make the structure agree with the Markdown version (`report_template.md`)**: At the top, place the cover information (target system /
     report number / date of issue / audit organization / classification, "Confidential" in en and 「社外秘」 in ja, shown in a ruled table), the revision history table and the table of contents (in-page links to each
     section), and after that use the same section numbering as the Markdown version (1. Executive Summary,
     2. Audit Metadata, 3. Status by Category, 4. Findings Summary, 5. Finding Details, 6. Risk Analysis,
     7. Items Requiring Confirmation, ...). Do not omit "2. Audit Metadata" (analysis date and time, model used, agent
     launches, strictness of the audit review of proposed fixes, whether CVSS environmental metrics are applied, etc.) or "4. Findings Summary"
     (a list table of severity, CVSS v3.1/v4.0 scores, file and summary; clicking scrolls to the finding in section 5).
   - **Display of finding details**: For each finding, show without omission the four fields generated in 5d (plain-language explanation / technical details /
     problems in the affected code / explanation of the fix), the audit review result of 5e and the CVSS scores of 5f,
     with the same subheadings as section 5 of `report_template_details.md` (summary / plain-language explanation / technical details / affected code /
     problems in the affected code / attack scenario / recommended fix / explanation of the fix / residual risk and other paths after the fix (if any) / audit review of the proposed fix),
     plus badges with the CVSS v3.1/v4.0 scores next to the severity badge (e.g. "CVSS3.1: 9.8", "CVSS4.0: 9.3").
     Because there are many fields and the page gets long, decisions such as expanding up to the "plain-language explanation" by default with a `<details>` element etc.
     and collapsing the rest may follow the conventions of the `artifact-design` skill, but **even when collapsing, the summary and the plain-language explanation must always be visible in the initial state**
     (so that non-technical readers can grasp the main points without opening anything).
   - **New design-intent blocks**: For each finding in section 5, after the explanation of the fix, show the heading "Intent of the original code and behavior change caused by the fix" and, if there are alternatives, then "Alternatives when the design policy cannot be followed" (with the table), with the same words as `report_template_details.md`. If there is "Residual risk and other paths after the fix", show it with the same heading right after the explanation of the fix (before "Intent of the original code and behavior change caused by the fix").
   - **Display of the CVSS consistency check**: Show `cvss_consistency_note` (CVSS consistency check) at the start of section 6.
   - **Display of the risk analysis (section 6)**: Show for each finding the same content as section 6 of `report_template_details.md` (the rationale per metric of CVSS v3.1/v4.0,
     the vector strings, and the breakdown when environmental metrics are applied).
     As in section 6 of `report_template_details.md`, **provide in-page links in both directions, 5→6 and 6→5**: on each finding card of section 5
     a link to the corresponding place in section 6 (e.g. "See the risk analysis"), and on each risk analysis block of section 6
     a link back to the corresponding finding of section 5 (e.g. "Back to finding 5.{{n}}"). The section 6 side
     may be collapsed in the initial state with a `<details>` element etc. (the per-metric details are information that only readers who became interested after
     looking at the score and severity need to open. The CVSS score badges on the section 5 side are not collapsed and are always
     shown).
   - **Display of EPSS and KEV**: On the cards of findings from SCA that have a CVE and in section 8, show the same EPSS, KEV, retrieval date and evidence URLs as `report_template_details.md` and `report_template_appendix.md`. Show KEV listing as a badge with wording, "KEV-listed" (ja: 「KEV掲載」), and do not distinguish it by color alone (reuse the variables of the existing status colors (the `--critical` family etc.) for the color; no purple or indigo). Make the evidence URLs links that open in a new tab (`target="_blank" rel="noopener noreferrer"`). The values are embedded from `epss-kev.json` (not subject to dynamic calculation), and the page does not communicate with anything other than the CDN allow list (`artifact-design` skill).

   In the list of findings, provide **tabs or filter buttons that switch between "All / OWASP Top 10 / OWASP API / OWASP ASVS / OWASP Cheat Sheet / NIST SP 800-63B / CWE / ISM / SCA"**
   (ja reports: 「統合 / IPA / OWASP Top 10 / OWASP API / OWASP ASVS / OWASP Cheat Sheet / NIST SP 800-63B / CWE / ISM / SCA」; en reports have no IPA tab), and show only the findings that have the `sources` tag of the selected source
   (no new Artifact needs to be published). The `OWASP_TOP10`, `OWASP_API` and `NIST_800_63B` tags are assigned by the script from each finding's CWEs (`references/sources/owasp-top10-2025.md`, `owasp-api-top10-2023.md`, `nist-sp800-63b-4.md`; see mode3-by-source.md for when the last two apply). Implement showing and hiding by toggling `element.hidden`
   (the reset CSS of the Artifact platform forces `[hidden]{display:none!important}`, so
   avoid manipulating `style.display` directly). Hide the tab of a source with 0 findings, or show "none" (ja: 「該当なし」)
   (whether there are 0 is decided by whether, among the CONFIRMED and PLAUSIBLE findings aggregated in step 3, there is at least one `sources` entry with the `type`
   of that source).
   If the Artifact tool is not available or is refused, finish with the Markdown report of step 5 (`references/modes/mode3-report.md`) (if it could be saved)
   or with the text response only, and tell the user so in a sentence.

   **Character encoding of HTML saved locally**: HTML saved to disk (including the location of the deliverables) starts with `<!doctype html>` and `<meta charset="utf-8">`. Without them, Japanese text (in ja reports, and quoted Japanese in any report) is garbled in Safari etc. Do not add them for publishing as an Artifact (the Artifact side adds the base).

   **Check of secret values before publishing and saving**: After writing the HTML (for local saving and for publishing as an Artifact) and the files passed to the Artifact to the working directory, and before publishing the Artifact, run `scripts/check_secret_leak.py` of step 5 (`references/modes/mode3-report-checks.md` "Check for leaked secret values") with `--outputs <working directory> --outputs <save location of the deliverables>` specified twice (files before copying to the save location are scanned in the working directory, files after copying in the save location. The HTML before saving is also placed in the working directory and scanned), confirm `RESULT: OK` and then publish. Run the same check again after step 7. Build the embedded finding data (`FINDINGS` etc.) from the masked values.

   **Colored diff display of the "Recommended fix"**: Because `fix_suggestion` is assumed to be written in unified diff format (`-`/`+` lines),
   do not show it as it is in an uncolored `<pre>`; parse the leading `-`/`+` of each line and color removed lines and
   added lines. Do not add new CSS variables; reuse the existing `--confirmed-bg`/`--confirmed-text`
   (added lines) and `--critical-bg`/`--critical` (removed lines). Implementation example:
   ```js
   function diffHTML(text){
     return text.split('\n').map(line=>{
       if(line.startsWith('+') && !line.startsWith('+++')) return `<div class="diff-add">${esc(line)}</div>`;
       if(line.startsWith('-') && !line.startsWith('---')) return `<div class="diff-del">${esc(line)}</div>`;
       return `<div class="diff-ctx">${esc(line)}</div>`;
     }).join('');
   }
   // Caller side: <pre class="fix">${diffHTML(f.fix)}</pre> (replacing the former ${esc(f.fix)})
   ```
   ```css
   .diff-add{background:var(--confirmed-bg); color:var(--confirmed-text);}
   .diff-del{background:var(--critical-bg); color:var(--critical); text-decoration:line-through; opacity:.85;}
   .diff-ctx{opacity:.75;}
   ```
   (Class names and visual details may be adjusted following the conventions of the `artifact-design` skill, but the policy of reusing the existing
   CSS variables and the function of coloring diff lines itself must always be implemented)

   **Escaping `</script>` (a countermeasure for a known defect)**: When embedding real code or attack payload examples, such as `vulnerable_code`, `fix_suggestion` and
   `failure_scenario`, as JS strings in a `<script>`
   block of the Artifact, if a string contains the sequence `</script` (e.g. when `<script>...</script>` is quoted as it is
   as an XSS attack example), **always escape it by putting a backslash before the slash, as in `<\/script`**.
   The browser's HTML parser ends the script block as soon as it finds the character sequence `</script>`, regardless of
   whether it is inside a JS string, so if the escape is omitted the subsequent scripts (the remaining finding data, the filter function, etc.) do not run
   and are shown on the page as text; this defect actually occurred (see `docs/HISTORY.md`).
