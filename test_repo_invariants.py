import tempfile
from pathlib import Path
import unittest

import check_repo_invariants as policy


class PublicTreeTests(unittest.TestCase):
    def test_public_tree(self):
        self.assertEqual(policy.check(), [])

    def test_documentation_addresses(self):
        sample = "192.0.2.10 198.51.100.20 203.0.113.30 2001:db8::1 192.168.10.99 100.64.0.10"
        self.assertFalse(list(policy.scan_text("settings", sample)))
        for value in (".".join(["192", "168", "42", "25"]), "fd00" + "::" + "a"):
            errors = list(policy.scan_text("settings", value))
            self.assertTrue(errors)
            self.assertNotIn(value, str(errors))

    def test_ssh_and_site_templates(self):
        self.assertFalse(list(policy.scan_text("demo.template", "server_name a.example.com;\nssh -p 2222 host")))
        for line in ("server_name prod.invalid;", "SSH_PORT=" + "45678"):
            self.assertTrue(list(policy.scan_text("demo.template", line)))

    def test_secret_files_and_links(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / ".env").touch()
            (path / "access.key").touch()
            (path / "link").symlink_to(path / ".env")
            self.assertEqual(len(list(policy.scan_files(path))), 3)
            self.assertGreater(len(policy.check(path)), 3)

    def test_reports_do_not_echo_secrets(self):
        for value in ("ghp_" + "X" * 32, "-----BEGIN " + "PRIVATE KEY-----"):
            issues = list(policy.scan_text("config", value))
            self.assertTrue(issues)
            self.assertNotIn(value, str(issues))
