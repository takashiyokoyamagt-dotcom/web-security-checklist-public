<!--split:add-->
# CVSS scoring (overview and environmental metrics)
This file holds text moved out of SKILL.md. For references in the text such as "mode 2 step N", "5a–5f", "mode 3 step N" or "the ... section", look up the target file in SKILL.md's required-reading list and gate list (which file owns what) for mode 2 and mode 3.
- From the judgement criteria onward: references/cvss/cvss-scoring.md
<!--split:end-->
## CVSS scoring (common to modes 2 and 3)

For every adopted finding (CONFIRMED/PLAUSIBLE), compute a score in both CVSS (Common Vulnerability Scoring System)
v3.1 and v4.0 (step 5f). **Severity (Critical/High/Medium/Low) is taken from the CVSS v3.1
qualitative severity rating scale** (one objective standard, not the Arbiter's subjective view).
Always show the CVSS v4.0 score alongside it, but base severity, the order of findings and the counts in the summary table on v3.1
(when v3.1 and v4.0 fall into different severity ratings, show both as they are; do not hide the difference).

### Confirming environmental metrics

In mode 2 step 2 and mode 3 step 0, include the following question in the same AskUserQuestion that confirms
the strictness of the proposed-fix audit review (if the user gives no particular answer, proceed with the default "Do not apply"):

- **Do not apply (Base metrics only; default)**: do not use any information about how critical the target system is.
- **Especially critical**: the target system is in production and confidentiality, integrity and availability all matter
  (e.g. a production service handling personal data or payment data). Treat the CVSS environmental metrics
  Confidentiality/Integrity/Availability Requirement (CR/IR/AR) all as `H`.
- **Typical business system**: an ordinary business system with no particular skew in criticality. Treat CR/IR/AR all as
  `M`.
- **Other (free text)**: if none of the above fits, the Arbiter judges each of the confidentiality, integrity and availability
  requirements as H/M/L from the user's free text (e.g. "confidentiality matters more than availability", "internal-only tool,
  low availability requirement"). Record the reason for the judgement in a few words and use it as-is in the risk analysis chapter (`references/cvss/cvss-scoring.md`, section "Reflecting in the risk analysis chapter").

When environmental metrics are applied, add the same CR/IR/AR values to both the CVSS v3.1 and the v4.0 vector
(v3.1: `CR`/`IR`/`AR`, plus Modified Base such as `MAV` if needed; v4.0 also uses the same notation `CR`/`IR`/`AR`).
Add Modified Base metrics (such as v3.1 `MAV`) only when there is clear evidence that the information obtained from the user changes
"the attack conditions themselves"; normally it is fine to carry over the same values as Base (the main purpose of environmental metrics is
weighting by CR/IR/AR; refining Modified Base is not required).

