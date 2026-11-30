#!/usr/bin/env python3
"""CVSS v3.1 / v4.0 score calculator.

Used by the Arbiter of the web-security-checklist skill to compute exact numeric scores mechanically
from the CVSS vector string judged for each finding. The CVSS formulas (especially the v4.0 macro-vector
interpolation) are error-prone when done by hand, so the calculation is delegated to the Python package
`cvss` (PyPI, by Red Hat, verified against the official CVSS v4.0 reference vectors), whose implementation
is public. The Arbiter's role is limited to judging which metric values apply (the part that needs
technical grounds); deriving the score from the values is left to this script, so the skill's
"evidence over guesswork" policy also applies to the calculated results.

Usage:
    python3 scripts/calculate_cvss.py --v3-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    python3 scripts/calculate_cvss.py --v4-vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    python3 scripts/calculate_cvss.py --v3-vector "..." --v4-vector "..."

    To include environmental metrics (CR/IR/AR etc.), embed them in the vector string itself
    (e.g. ".../S:U/C:H/I:H/A:H/CR:H/IR:M/AR:L/MAV:N/MAC:L/MPR:N/MUI:N/MS:U/MC:H/MI:H/MA:H").
    For v3.1, a vector with Base metrics only returns base_score only; if Environmental metrics are
    included, environmental_score is returned as well. v4.0 returns a single score regardless of
    Base/Threat/Environmental, so the metrics in the given vector are reflected as they are.

Output: one JSON line on stdout. On a parse failure the object for that version contains an `"error"`
field and no score is fabricated (copy this output as is into the run metadata and the finding text).

Prerequisite: `pip3 install -r scripts/requirements-cvss.txt` (pins the verified version. If it is not
installed, report that through the error message and do not fill in scores by guesswork, per the
"honest reporting" principle in `references/core/common-principles.md`).
"""

import argparse
import json
import sys

try:
    from cvss import CVSS3, CVSS4
    from cvss.exceptions import CVSS3Error, CVSS4Error
except ImportError:
    print(
        json.dumps(
            {
                "error": "Python package 'cvss' not found. "
                "Run `pip3 install -r scripts/requirements-cvss.txt` and try again. "
                "If this error cannot be resolved, do not fill in CVSS scores by guesswork; "
                "report honestly that the score was not calculated because the CVSS calculator is unavailable."
            }
        )
    )
    sys.exit(1)


def score_v3(vector: str) -> dict:
    try:
        c = CVSS3(vector)
    except CVSS3Error as e:
        return {"vector": vector, "error": f"invalid CVSS v3.1 vector: {e}"}
    except Exception as e:
        return {"vector": vector, "error": f"CVSS v3.1 calculation failed: {e}"}

    result = {
        "vector": vector,
        "base_score": c.base_score,
        "base_severity": c.severities()[0],
    }
    # Add environmental_score only when Environmental metrics (CR/IR/AR/MAV etc.) are explicitly in the
    # vector string (`c.metrics` is already filled with Base values for unspecified metrics, so decide by
    # `c.original_metrics`, which holds only the metrics actually written in the input. If none are
    # specified, environmental_score equals base_score and is omitted as redundant).
    env_metrics = {"CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}
    specified = set(c.original_metrics.keys())
    if specified & env_metrics:
        result["environmental_score"] = c.environmental_score
        result["environmental_severity"] = c.severities()[2]
    return result


def score_v4(vector: str) -> dict:
    try:
        c = CVSS4(vector)
    except CVSS4Error as e:
        return {"vector": vector, "error": f"invalid CVSS v4.0 vector: {e}"}
    except Exception as e:
        return {"vector": vector, "error": f"CVSS v4.0 calculation failed: {e}"}

    return {
        "vector": vector,
        "score": c.base_score,
        "severity": c.severity,
    }


# Known vectors for the self-test (every expected value was checked against a primary source).
# v3.1: published scores of real CVEs (Log4Shell/CVE-2021-44228, EternalBlue family, Heartbleed/CVE-2014-0160);
# v4.0: FIRST.org's official CVSS v4.0 reference vectors
# (vectorFiles/reference-vectors and reference-scores under https://github.com/FIRSTdotorg/cvss-resources;
# representative examples out of all 66,331 confirmed to match with Base metrics only).
# A regression test that the results do not change with a newer version of the `cvss` package.
_SELF_TEST_CASES = [
    (
        "v3",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "base_score",
        10.0,
    ),  # Log4Shell
    (
        "v3",
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "base_score",
        8.8,
    ),  # EternalBlue/CVE-2017-0144 (NVD published value)
    (
        "v3",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "base_score",
        7.5,
    ),  # Heartbleed
    ("v3", "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "base_score", 1.6),
    (
        "v4",
        "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:L/E:X",
        "score",
        9.1,
    ),
    (
        "v4",
        "CVSS:4.0/AV:A/AC:H/AT:P/PR:N/UI:P/VC:N/VI:H/VA:H/SC:N/SI:L/SA:H/E:X",
        "score",
        7.1,
    ),
    (
        "v4",
        "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N/E:X",
        "score",
        6.8,
    ),
    (
        "v4",
        "CVSS:4.0/AV:P/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:H/SA:N/E:X",
        "score",
        1.8,
    ),
]


def run_self_test() -> int:
    failures = []
    for version, vector, field, expected in _SELF_TEST_CASES:
        result = score_v3(vector) if version == "v3" else score_v4(vector)
        got = result.get(field)
        if got is None or abs(float(got) - expected) > 0.05:
            failures.append((version, vector, field, expected, result))
    if failures:
        print(
            f"self-test failed: {len(failures)}/{len(_SELF_TEST_CASES)} case(s) do not match. "
            "The `cvss` package version may differ from the expected one.",
            file=sys.stderr,
        )
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    print(
        f"self-test passed: {len(_SELF_TEST_CASES)}/{len(_SELF_TEST_CASES)} case(s) match."
    )
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="Calculate scores from CVSS v3.1 / v4.0 vector strings (for the web-security-checklist skill)"
    )
    parser.add_argument(
        "--v3-vector",
        help="CVSS v3.1 vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
    )
    parser.add_argument(
        "--v4-vector",
        help="CVSS v4.0 vector string (e.g. CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="verify the results with known vectors (to check dependency updates; run in CI / after installation)",
    )
    args = parser.parse_args()

    if args.self_test:
        sys.exit(run_self_test())

    if not args.v3_vector and not args.v4_vector:
        parser.error(
            "specify at least one of --v3-vector and --v4-vector."
        )

    output = {}
    if args.v3_vector:
        output["v3"] = score_v3(args.v3_vector)
    if args.v4_vector:
        output["v4"] = score_v4(args.v4_vector)

    print(json.dumps(output, ensure_ascii=False, default=float))


if __name__ == "__main__":
    main()
