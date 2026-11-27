import os
import unittest
from unittest import mock

import get_todo_tickets as todo


def adf(*lines):
    return {"content": [{"type": "paragraph", "content": [{"type": "text", "text": t}]} for t in lines]}


class ParsingTests(unittest.TestCase):
    def test_description_fields(self):
        d = todo.parse_description_fields(adf("Ecosystem: pypi", "Package Name: foo", "Vulnerable Version: 1.0"))
        self.assertEqual(todo.package_name(d), "foo")
        self.assertEqual(todo.vulnerable_version(d), "1.0")

    def test_os_ticket_fields(self):
        d = todo.parse_description_fields(adf("Package Source Name: openssl", "OS Distro release: debian 12"))
        self.assertEqual((todo.package_name(d), todo.vulnerable_version(d)), ("openssl", "debian 12"))

    def test_vuln_id(self):
        self.assertEqual(todo.extract_vulnerability_id("CVE-ID: CVE-2025-1 foo"), "CVE-2025-1")
        self.assertEqual(todo.extract_vulnerability_id("GHSA-ID: GHSA-x"), "GHSA-x")
        self.assertEqual(todo.extract_vulnerability_id("random"), "random")

    def test_mr_link_ignores_na(self):
        def table(v):
            cell = lambda t: {"content": [{"content": [{"type": "text", "text": t}]}]}
            return {"content": [{"type": "table", "content": [{"content": [cell("MR Link"), cell(v)]}]}]}
        issue = {"fields": {"comment": {"comments": [{"body": table("N/A")}, {"body": table("https://gl/x/-/merge_requests/1")}]}}}
        self.assertEqual(todo.extract_mr_link(issue), "https://gl/x/-/merge_requests/1")

    def test_missing_jira_section_gives_friendly_exit(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".cfg", delete=False) as f:
            f.write("[gitlab]\nurl=x\ntoken=y\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("JIRA_")}
        with mock.patch.object(todo, "CONFIG_PATH", f.name), mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as cm:
                todo.load_credentials()
        self.assertIn("Missing credential", str(cm.exception))
        os.unlink(f.name)

    def test_complete_comments_fetches_when_truncated(self):
        issue = {"key": "TP-1", "fields": {"comment": {"comments": [{"id": 1}], "total": 2}}}
        resp = mock.Mock(json=lambda: {"comments": [{"id": 1}, {"id": 2}], "total": 2})
        with mock.patch.object(todo.requests, "get", return_value=resp):
            todo.complete_comments("https://j", ("e", "t"), issue)
        self.assertEqual(len(issue["fields"]["comment"]["comments"]), 2)


if __name__ == "__main__":
    unittest.main()
