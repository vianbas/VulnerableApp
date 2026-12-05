import os
import tempfile
import unittest
from pathlib import Path

from convert_pmd_to_benchmark import (
    RULE_MAP,
    Rule,
    _CWE_RE,
    check_pmd_version,
    convert,
    load_report,
    load_rules,
    normalise_path,
    ruleset_refs,
)


class ConverterTest(unittest.TestCase):
    SRC = "src/main/java/org/sasanlabs/service/Foo.java"

    def _report(self, violations, name=None):
        return {"files": [{"filename": name or self.SRC, "violations": violations}]}

    @staticmethod
    def _v(rule="HardCodedCryptoKey", line=10):
        return {"beginline": line, "rule": rule}

    def _write_tmp(self, text, suffix=".json"):
        fh = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
        fh.write(text)
        fh.close()
        self.addCleanup(os.remove, fh.name)
        return Path(fh.name)

    def test_envelope(self):
        self.assertEqual(convert({}), {"tool": "PMD", "scanType": "SAST", "findings": []})

    def test_known_rule_gets_cwe_and_type(self):
        out = convert(self._report([self._v("HardCodedCryptoKey", 42)]))
        self.assertEqual(out["findings"], [{"filePath": self.SRC, "line": 42,
                         "cwe": "CWE-321", "type": "Hard-coded Cryptographic Key"}])

    def test_unknown_rule_uses_rule_name_without_cwe(self):
        out = convert(self._report([self._v("SomeNewRule", 7)]))
        self.assertEqual(out["findings"], [{"filePath": self.SRC, "line": 7, "type": "SomeNewRule"}])

    def test_duplicates_removed_but_distinct_rules_kept(self):
        v = self._v("HardCodedCryptoKey", 5)
        self.assertEqual(len(convert(self._report([v, dict(v)]))["findings"]), 1)
        self.assertEqual(len(convert(self._report([v, self._v("InsecureCryptoIv", 5)]))["findings"]), 2)

    def test_invalid_violations_skipped(self):
        bad = [{"rule": "X"}, {"beginline": 0, "rule": "X"}, {"beginline": 3, "rule": ""}]
        self.assertEqual(convert(self._report(bad))["findings"], [])

    def test_paths_made_relative(self):
        out = convert(self._report([self._v()], "/w/repo/" + self.SRC), root="/w/repo")
        self.assertEqual(out["findings"][0]["filePath"], self.SRC)
        self.assertEqual(normalise_path(".\\src\\Foo.java"), "src/Foo.java")
        self.assertEqual(normalise_path("C:\\r\\src\\Foo.java", root="C:\\r"), "src/Foo.java")

    def test_load_report_rejects_malformed_json(self):
        with self.assertRaises(ValueError):
            load_report(self._write_tmp('{"files": ['))  # truncated report

    def test_load_report_rejects_non_object(self):
        with self.assertRaises(ValueError):
            load_report(self._write_tmp("[]"))
        self.assertEqual(load_report(self._write_tmp('{"files": []}')), {"files": []})

    def test_mapping_csv_well_formed(self):
        rules = load_rules()
        self.assertEqual(RULE_MAP, {r.name: (r.cwe, r.type) for r in rules})
        for r in rules:
            self.assertRegex(r.cwe, _CWE_RE, r.name)
            self.assertTrue(r.type, r.name)

    def test_load_rules_rejects_bad_rows(self):
        header = "category,rule,cwe,type\n"
        for body in ("security,HardCodedCryptoKey,321,Key\n",          # CWE missing prefix
                     "security,Bad Rule,CWE-1,X\n",                     # invalid rule name
                     "security,A,CWE-1,X\nsecurity,A,CWE-2,Y\n",        # duplicate rule
                     ""):                                               # no rules
            with self.assertRaises(ValueError, msg=body):
                load_rules(self._write_tmp(header + body, suffix=".csv"))

    def test_check_pmd_version_accepts_supported(self):
        for version in ("7.3.0", "7.3.1", "7.10.0", "7.29.0", "8.0.0"):
            check_pmd_version(version)  # must not raise

    def test_check_pmd_version_rejects_old_or_invalid(self):
        for version in ("7.2.0", "7.2.9", "7.0.0", "6.55.0", "7.3", "latest", "7.3.0-rc1", ""):
            with self.assertRaises(ValueError, msg=version):
                check_pmd_version(version)

    def test_ruleset_refs(self):
        rules = [Rule("security", "HardCodedCryptoKey", "CWE-321", "Key"),
                 Rule("errorprone", "CloseResource", "CWE-772", "Leak")]
        self.assertEqual(ruleset_refs(rules),
                         "category/java/security.xml/HardCodedCryptoKey,"
                         "category/java/errorprone.xml/CloseResource")


if __name__ == "__main__":
    unittest.main()
