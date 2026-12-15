#!/usr/bin/env python3
"""Automated functional and security verification suite for CorpOps AppSec Lab."""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "exploits"))

from exploit_cmdi import run_cmdi_exploit
from exploit_path_traversal import run_path_traversal_exploit
from exploit_sqli import run_sqli_exploit
from http_helper import http_get, http_post_json


class TestScenario1SQLInjection(unittest.TestCase):
    """Verify functional baseline and CWE-89 exploit/patch behavior."""

    VULN = "http://localhost:8101"
    PATCHED = "http://localhost:8102"

    def test_legitimate_functionality_works_on_both(self) -> None:
        for url in (self.VULN, self.PATCHED):
            health = http_get(url, "/health")
            self.assertEqual(health.status, 200)

            good_login = http_post_json(url, "/api/login", {"username": "egor", "password": "EgorPass2026!"})
            self.assertEqual(good_login.status, 200)
            self.assertTrue(json.loads(good_login.body)["authenticated"])

            bad_login = http_post_json(url, "/api/login", {"username": "egor", "password": "WrongPassword"})
            self.assertEqual(bad_login.status, 401)

            search = http_get(url, "/api/employees?q=Aminat")
            self.assertEqual(search.status, 200)
            self.assertIn("Aminat Dzhamalova", search.body)

    def test_exploit_succeeds_on_vuln_and_blocked_on_patched(self) -> None:
        vuln_res = run_sqli_exploit(self.VULN, "VULN-TEST")
        self.assertTrue(all(vuln_res.values()), f"Expected all SQLi checks to succeed on vuln: {vuln_res}")

        patched_res = run_sqli_exploit(self.PATCHED, "PATCHED-TEST")
        self.assertFalse(any(patched_res.values()), f"Expected all SQLi checks to fail on patched: {patched_res}")


class TestScenario2PathTraversal(unittest.TestCase):
    """Verify functional baseline and CWE-22 exploit/patch behavior."""

    VULN = "http://localhost:8201"
    PATCHED = "http://localhost:8202"

    def test_legitimate_functionality_works_on_both(self) -> None:
        for url in (self.VULN, self.PATCHED):
            health = http_get(url, "/health")
            self.assertEqual(health.status, 200)

            static_doc = http_get(url, "/public/handbook.txt")
            self.assertEqual(static_doc.status, 200)
            self.assertIn("CorpOps Public Employee Handbook", static_doc.body)

            api_doc = http_get(url, "/api/download?file=release_notes.txt")
            self.assertEqual(api_doc.status, 200)
            self.assertIn("CorpOps Release Notes", api_doc.body)

    def test_exploit_succeeds_on_vuln_and_blocked_on_patched(self) -> None:
        vuln_res = run_path_traversal_exploit(self.VULN, "VULN-TEST")
        self.assertTrue(all(vuln_res.values()), f"Expected all Path Traversal checks to succeed on vuln: {vuln_res}")

        patched_res = run_path_traversal_exploit(self.PATCHED, "PATCHED-TEST")
        self.assertFalse(any(patched_res.values()), f"Expected all Path Traversal checks to fail on patched: {patched_res}")


class TestScenario3CommandInjection(unittest.TestCase):
    """Verify functional baseline and CWE-78 exploit/patch behavior."""

    VULN = "http://localhost:8301"
    PATCHED = "http://localhost:8302"

    def test_legitimate_functionality_works_on_both(self) -> None:
        for url in (self.VULN, self.PATCHED):
            health = http_get(url, "/health")
            self.assertEqual(health.status, 200)

            diag = http_get(url, "/api/diagnose?host=localhost")
            self.assertEqual(diag.status, 200)
            self.assertIn("localhost", diag.body)

    def test_exploit_succeeds_on_vuln_and_blocked_on_patched(self) -> None:
        vuln_res = run_cmdi_exploit(self.VULN, "VULN-TEST")
        self.assertTrue(all(vuln_res.values()), f"Expected all Command Injection checks to succeed on vuln: {vuln_res}")

        patched_res = run_cmdi_exploit(self.PATCHED, "PATCHED-TEST")
        self.assertFalse(any(patched_res.values()), f"Expected all Command Injection checks to fail on patched: {patched_res}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
