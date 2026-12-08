import json
import os
import shutil
import tempfile
import unittest

import patch_library as pl

META = {"key": "TP-1", "url": "https://x/browse/TP-1", "ecosystem": "maven", "package": "com.google.guava:guava", "version": "32.1.2-jre",
        "vuln_id": "CVE-2026-1", "attachment_id": 11, "filename": "patches_CVE-2026-1.patch", "mr": "https://gl/mr/1"}


class SafeNameTests(unittest.TestCase):
    def test_separators_and_colons(self):
        self.assertEqual(pl.safe_part("com.google.guava:guava"), "com.google.guava__guava")
        self.assertEqual(pl.safe_part("@scope/pkg"), "@scope__pkg")
        self.assertEqual(pl.safe_part("github.com/a/b"), "github.com__a__b")

    def test_traversal_and_junk(self):
        for bad in ("..", "../..", "/etc/passwd", "", None, "  ", ".hidden", "a\x00b"):
            part = pl.safe_part(bad)
            self.assertNotIn("/", part); self.assertNotIn("\x00", part); self.assertFalse(part.startswith("."))
        self.assertEqual(pl.safe_part(".."), "unknown")
        self.assertLessEqual(len(pl.safe_part("x" * 500)), 120)


class LibraryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = os.path.join(self.tmp.name, "Patches")
    def tearDown(self):
        self.tmp.cleanup()

    def test_save_layout_and_statuses(self):
        r = pl.save_patch(self.root, META, b"--- a\n+++ b\n")
        self.assertEqual(r["status"], "saved")
        self.assertTrue(r["path"].endswith(os.path.join("maven", "com.google.guava__guava", "32.1.2-jre", "CVE-2026-1", "CVE-2026-1.patch")))
        self.assertEqual(open(r["path"], "rb").read(), b"--- a\n+++ b\n")
        self.assertEqual(pl.save_patch(self.root, META, b"--- a\n+++ b\n")["status"], "unchanged")
        r2 = pl.save_patch(self.root, META, b"changed\n")
        self.assertEqual(r2["status"], "updated")
        info = json.load(open(os.path.join(os.path.dirname(r2["path"]), "info.json")))
        self.assertEqual(info["ticket"], "TP-1"); self.assertIn("previous_sha256", info)
        self.assertEqual(oct(os.stat(r2["path"]).st_mode & 0o777), "0o600")

    def test_hostile_names_stay_inside_the_root(self):
        evil = {**META, "package": "../../../etc", "version": "/abs/path", "vuln_id": "..", "ecosystem": "../x", "key": "../../TP-9"}
        r = pl.save_patch(self.root, evil, b"x")
        self.assertTrue(os.path.realpath(r["path"]).startswith(os.path.realpath(self.root) + os.sep))

    def test_index_and_find(self):
        pl.save_patch(self.root, META, b"a")
        pl.save_patch(self.root, {**META, "key": "TP-2", "package": "other", "version": "1.0", "attachment_id": 12}, b"b")
        idx = pl.rebuild_index(self.root)
        self.assertEqual(idx["count"], 2)
        self.assertEqual(len(pl.find(idx, cve="CVE-2026-1")), 2)
        self.assertEqual([e["ticket"] for e in pl.find(idx, cve="CVE-2026-1", package="other")], ["TP-2"])
        self.assertEqual(pl.find(idx, cve="CVE-0"), [])
        self.assertTrue(os.path.isabs(idx["by_ticket"]["TP-1"]["absolute_path"]))
        for name in ("AGENTS.md", "CLAUDE.md", "patches.json"):
            self.assertTrue(os.path.exists(os.path.join(self.root, name)))
        self.assertEqual(pl.load_index(self.root)["count"], 2)

    def test_ticket_that_moved_leaves_no_stale_copy(self):
        pl.save_patch(self.root, META, b"a")
        pl.save_patch(self.root, {**META, "version": "33.0"}, b"a")
        idx = pl.rebuild_index(self.root)
        self.assertEqual(idx["count"], 1)
        self.assertEqual(idx["by_ticket"]["TP-1"]["version"], "33.0")
        self.assertFalse(os.path.exists(os.path.join(self.root, "maven", "com.google.guava__guava", "32.1.2-jre")))

    def test_remove(self):
        pl.save_patch(self.root, META, b"a"); pl.rebuild_index(self.root)
        self.assertTrue(pl.remove_ticket(self.root, "TP-1"))
        self.assertEqual(pl.load_index(self.root)["count"], 0)
        self.assertFalse(pl.remove_ticket(self.root, "TP-1"))

    def test_docs_are_not_rewritten_when_current(self):
        pl.rebuild_index(self.root)
        p = os.path.join(self.root, "AGENTS.md"); open(p, "a").write("my note\n")
        pl.rebuild_index(self.root)
        self.assertIn("my note", open(p).read())


class SafetyRules(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_missing_fields_refused(self):
        for field in ("package", "version", "ecosystem", "vuln_id"):
            r = pl.save_patch(self.root, {**META, field: "unknown"}, b"x")
            self.assertEqual(r["status"], "failed"); self.assertIn("Fix the ticket", r["error"])
        self.assertEqual(pl.save_patch(self.root, {**META, "version": ""}, b"x")["status"], "failed")
        self.assertEqual(os.listdir(self.root), [])

    def test_case_never_splits_folders(self):
        a = pl.save_patch(self.root, {**META, "package": "Django", "ecosystem": "PyPI"}, b"x")
        b = pl.save_patch(self.root, {**META, "package": "django", "ecosystem": "pypi"}, b"x")
        self.assertEqual(os.path.dirname(a["path"]), os.path.dirname(b["path"]))

    def test_other_ticket_different_patch_is_a_conflict(self):
        pl.save_patch(self.root, META, b"one")
        r = pl.save_patch(self.root, {**META, "key": "TP-2"}, b"two")
        self.assertEqual((r["status"], r.get("conflict"), r["other_ticket"]), ("failed", True, "TP-1"))
        with open(pl.save_patch(self.root, META, b"one")["path"], "rb") as f:
            self.assertEqual(f.read(), b"one")                         # nothing was overwritten

    def test_overwrite_keeps_the_trail(self):
        pl.save_patch(self.root, META, b"one")
        r = pl.save_patch(self.root, {**META, "key": "TP-2"}, b"two", overwrite=True)
        self.assertEqual(r["status"], "updated")
        idx = pl.rebuild_index(self.root)
        self.assertEqual(idx["by_cve"]["CVE-2026-1"][0]["ticket"], "TP-2")
        self.assertEqual(idx["by_cve"]["CVE-2026-1"][0]["also_tickets"], ["TP-1"])

    def test_pipeline_block_is_saved(self):
        pl.save_patch(self.root, {**META, "outcome": {"status": "PATCH_GENERATED", "ready": False, "severity": "HIGH", "fix_version": "1.2", "junk": "x"}}, b"x")
        idx = pl.rebuild_index(self.root)
        info = json.load(open(os.path.join(os.path.dirname(idx["by_ticket"]["TP-1"]["absolute_path"]), "info.json")))
        self.assertEqual(info["pipeline"], {"status": "PATCH_GENERATED", "ready": False, "severity": "HIGH", "fix_version": "1.2"})
        self.assertEqual(idx["by_ticket"]["TP-1"]["pipeline"]["severity"], "HIGH")

    def test_same_patch_second_ticket_is_shared(self):
        pl.save_patch(self.root, META, b"same")
        r = pl.save_patch(self.root, {**META, "key": "TP-2"}, b"same")
        self.assertEqual((r["status"], r["same_as"]), ("unchanged", "TP-1"))
        idx = pl.rebuild_index(self.root)
        self.assertEqual(idx["by_ticket"]["TP-2"]["absolute_path"], idx["by_ticket"]["TP-1"]["absolute_path"])
        self.assertEqual(idx["by_ticket"]["TP-2"]["shared_with"], "TP-1")


if __name__ == "__main__":
    unittest.main()
