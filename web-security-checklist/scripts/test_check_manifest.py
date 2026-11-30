import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import check_manifest as crb  # noqa: E402


def copy_tree():
    d = tempfile.mkdtemp(prefix="crb_")
    for sub in ("references", "assets", "scripts"):
        shutil.copytree(os.path.join(ROOT, sub), os.path.join(d, sub), ignore=shutil.ignore_patterns("__pycache__"))
    for f in ("SKILL.md", "manifest.json"):
        shutil.copy(os.path.join(ROOT, f), os.path.join(d, f))
    return d


class Fixture(unittest.TestCase):
    def setUp(self):
        self.d = copy_tree()
        self.addCleanup(shutil.rmtree, self.d, True)

    def manifest(self):
        with open(os.path.join(self.d, "manifest.json"), encoding="utf-8") as f:
            return json.load(f)

    def run_check(self, m=None):
        m = m or self.manifest()
        ng, _, rows, _ = crb.check(self.d, m)
        return ng, rows

    def edit(self, rel, old, new):
        p = os.path.join(self.d, rel)
        with open(p, "rb") as f:
            t = f.read().decode("utf-8")
        self.assertIn(old, t)
        with open(p, "wb") as f:
            f.write(t.replace(old, new, 1).encode("utf-8"))

    def has(self, ng, code):
        self.assertTrue(any(x.startswith("[" + code + "]") for x in ng), (code, ng))

    def step(self, m, mode, name):
        return next(s for s in m["modes"][mode]["steps"] if s["name"] == name)

    def test_real_manifest_passes(self):
        r = subprocess.run([sys.executable, os.path.join(HERE, "check_manifest.py"), "--json"], capture_output=True)
        out = json.loads(r.stdout.decode("utf-8"))
        self.assertEqual(r.returncode, 0, out["problems"])
        self.assertEqual(out["problems"], [])
        by = {x["reader"]: x["bytes"] for x in out["readers"]}
        self.assertEqual(by["mode3:R1"] - by["mode3:G0"], 0)
        self.assertTrue(all("budget" not in x for x in out["readers"]))

    def test_budgets_rejected(self):
        m = self.manifest()
        m["budgets"] = {"orchestrator": {}, "roles": {}}
        self.has(self.run_check(m)[0], "structure")

    def test_file_in_skill_md_missing_from_manifest(self):
        m = self.manifest()
        self.step(m, "2", "required6")["required"].remove("references/cvss/cvss.md")
        self.has(self.run_check(m)[0], "mode2-list")

    def test_extra_file_in_manifest(self):
        m = self.manifest()
        self.step(m, "2", "required6")["required"].append("references/checklists/database/sqli.md")
        self.has(self.run_check(m)[0], "mode2-list")
        m = self.manifest()
        self.step(m, "3", "G6")["required"].append("references/checklists/database/sqli.md")
        self.has(self.run_check(m)[0], "gate-files-checker")

    def test_mode2_gate_m4_mismatch(self):
        m = self.manifest()
        self.step(m, "2", "M4")["required"].pop()
        ng = self.run_check(m)[0]
        self.has(ng, "mode2-gate")
        self.has(ng, "mode2-gate-token")
        self.edit("SKILL.md", "and `references/cvss/cvss-checks.md` (preconditions", "and (preconditions")
        self.has(self.run_check()[0], "mode2-gate")
        m = self.manifest()
        self.step(m, "2", "M4")["gate_token"][0]["value"] = "G3A-000000"
        self.has(self.run_check(m)[0], "mode2-gate-token")

    def test_missing_file(self):
        os.remove(os.path.join(self.d, "references", "sources", "cwe-top25.md"))
        self.has(self.run_check()[0], "missing-file")

    def test_gate_token_mismatch(self):
        m = self.manifest()
        self.step(m, "3", "G1")["gate_token"][0]["id"] = "G9"
        self.has(self.run_check(m)[0], "gate-token")
        m = self.manifest()
        self.step(m, "3", "G3")["gate_token"].pop()
        self.has(self.run_check(m)[0], "gate-token")

    def test_gate_order_mismatch(self):
        m = self.manifest()
        st = m["modes"]["3"]["steps"]
        i = [s["name"] for s in st].index("G5")
        st[i], st[i + 1] = st[i + 1], st[i]
        ng, _ = self.run_check(m)
        self.has(ng, "gate-order")
        self.has(ng, "gate-marker-order")

    def test_gate_marker_changed_in_doc(self):
        self.edit("references/modes/mode3-full-audit.md", "<!--gate:G6 mode3-only files=references/modes/mode3-html.md-->", "<!--gate:G6 mode3-only files=references/modes/mode3-report.md-->")
        self.has(self.run_check()[0], "gate-files-marker")

    def test_unknown_role(self):
        m = self.manifest()
        m["roles"]["GHOST"] = {"reads": [], "source": "x"}
        self.has(self.run_check(m)[0], "role")
        m = self.manifest()
        del m["roles"]["MECH"]
        self.has(self.run_check(m)[0], "role")

    def test_structure_errors(self):
        m = self.manifest()
        del m["environments"]
        self.has(self.run_check(m)[0], "structure")
        m = self.manifest()
        m["roles"]["RED"]["unverified"] = True
        m["roles"]["RED"].pop("reason", None)
        self.has(self.run_check(m)[0], "structure")

    def test_skill_md_list_change_detected(self):
        self.edit("SKILL.md", "- G6 (before step 6): `references/modes/mode3-html.md`", "- G6 (before step 6): `references/modes/mode3-html.md`, `references/checklists/database/sqli.md`")
        self.has(self.run_check()[0], "gate-files-skill")

    def test_gate_token_value_mismatch(self):
        m = self.manifest()
        tk = self.step(m, "3", "G5")["gate_token"][0]
        tk["value"] = tk["id"] + "-000000"
        self.has(self.run_check(m)[0], "gate-token")

    def test_lang_class_counts_largest(self):
        _, rows = self.run_check()
        by = {r["reader"]: r for r in rows}
        self.assertEqual(by["mode1"]["bytes"], os.path.getsize(os.path.join(ROOT, "SKILL.md")) + os.path.getsize(os.path.join(ROOT, "references", "checklists", "principles.md")))
        n, note = crb.size_of(ROOT, "references/lang/*.md")
        self.assertEqual(n, max(os.path.getsize(p) for p in [os.path.join(ROOT, "references", "lang", x) for x in os.listdir(os.path.join(ROOT, "references", "lang"))]))
        self.assertIn("largest", note)

    def test_report_lang_entry_counts_larger_language(self):
        rel = "assets/templates/<report_lang>/report_template.md"
        n, note = crb.size_of(ROOT, rel)
        sizes = [os.path.getsize(os.path.join(ROOT, "assets", "templates", lg, "report_template.md")) for lg in ("en", "ja")]
        self.assertEqual(n, max(sizes))
        self.assertIn("larger of en/ja", note)
        os.remove(os.path.join(self.d, "references", "modes", "report-style-ja.md"))  # both languages must exist
        self.has(self.run_check()[0], "missing-file")

    def test_skill_md_g5_report_style_detected(self):
        self.edit("SKILL.md", ", `references/modes/report-style-<report_lang>.md`\n", "\n")
        self.has(self.run_check()[0], "gate-files-skill")

    def test_determinism(self):
        outs = []
        for _ in range(2):
            r = subprocess.run([sys.executable, os.path.join(HERE, "check_manifest.py")], capture_output=True)
            outs.append(hashlib.sha256(r.stdout).hexdigest())
        self.assertEqual(outs[0], outs[1])


if __name__ == "__main__":
    unittest.main()
