import unittest

import json

from cve_check import alpine_verdict, debian_entries, debian_release_name, debian_verdict, referenced_closed_ticket

ALPINE = [{"pkg": {"name": "nginx", "secfixes": {"0": ["CVE-2022-3638"], "1.20.1-r0": ["CVE-2021-23017"], "1.20.2-r2": ["CVE-2023-44487"]}}},
          {"pkg": {"name": "curl", "secfixes": {"8.0.0-r0": ["CVE-2023-1"]}}}]


def adf(*lines):
    return {"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": t}]} for t in lines]}


class ReferenceTests(unittest.TestCase):
    def test_finds_the_closed_ticket(self):
        d = adf("Ecosystem: alpine", "This ticket is opened for higher version than the closed ticket TP-180957")
        self.assertEqual(referenced_closed_ticket(d), "TP-180957")

    def test_case_and_plain_text(self):
        self.assertEqual(referenced_closed_ticket("opened for HIGHER VERSION than the closed ticket tp-5"), "TP-5")

    def test_absent_or_odd_input(self):
        for bad in (None, {}, [], 7, adf("nothing here"), {"type": "doc", "content": "x"}):
            self.assertIsNone(referenced_closed_ticket(bad))


class AlpineTests(unittest.TestCase):
    def test_fixed(self):
        r = alpine_verdict(ALPINE, "nginx", "CVE-2021-23017")
        self.assertEqual((r["verdict"], r["fixed_in"]), ("fixed", "1.20.1-r0"))

    def test_zero_means_never_affected(self):
        self.assertEqual(alpine_verdict(ALPINE, "nginx", "CVE-2022-3638")["verdict"], "not_affected")

    def test_not_listed_vs_unknown_package(self):
        self.assertEqual(alpine_verdict(ALPINE, "nginx", "CVE-2099-1")["verdict"], "not_listed")
        r = alpine_verdict(ALPINE, "nosuch", "CVE-2021-23017")
        self.assertEqual(r["verdict"], "not_listed")
        self.assertIn("not found", r["detail"])

    def test_odd_data_does_not_raise(self):
        for bad in (None, {}, "x", [None, 5, {"pkg": None}, {"pkg": {"name": "nginx", "secfixes": None}}]):
            self.assertEqual(alpine_verdict(bad, "nginx", "CVE-1")["verdict"], "not_listed")


class DebianTests(unittest.TestCase):
    ENTRY = {"CVE-1": {"releases": {"trixie": {"status": "resolved", "fixed_version": "1.2-3"}, "bookworm": {"status": "open", "urgency": "low"}}},
             "CVE-2": {"releases": {"trixie": {"status": "resolved", "fixed_version": "0"}, "bullseye": {"status": "undetermined"}}}}

    def test_each_status(self):
        self.assertEqual(debian_verdict(self.ENTRY, "trixie", "p", "CVE-1")["fixed_in"], "1.2-3")
        self.assertEqual(debian_verdict(self.ENTRY, "bookworm", "p", "CVE-1")["verdict"], "vulnerable")
        self.assertEqual(debian_verdict(self.ENTRY, "trixie", "p", "CVE-2")["verdict"], "not_affected")
        self.assertEqual(debian_verdict(self.ENTRY, "bullseye", "p", "CVE-2")["verdict"], "not_listed")

    def test_fixed_only_in_a_newer_release(self):
        entry = {"CVE-3": {"releases": {"bookworm": {"status": "open"}, "trixie": {"status": "resolved", "fixed_version": "2.0-1"}}}}
        r = debian_verdict(entry, "bullseye", "p", "CVE-3")
        self.assertEqual((r["verdict"], r["fixed_release"], r["fixed_in"]), ("fixed_newer", "trixie", "2.0-1"))

    def test_missing_pieces(self):
        for entry, rel, cve in ((None, "trixie", "CVE-1"), ({}, "trixie", "CVE-1"), (self.ENTRY, "sid", "CVE-1"), (self.ENTRY, "trixie", "CVE-9")):
            self.assertEqual(debian_verdict(entry, rel, "p", cve)["verdict"], "not_listed")

    def test_release_names(self):
        self.assertEqual(debian_release_name("13"), "trixie")
        self.assertEqual(debian_release_name("Bookworm"), "bookworm")
        self.assertIsNone(debian_release_name("99"))


class DebianExtractTests(unittest.TestCase):
    def test_pulls_one_package_out_of_a_big_file(self):
        data = {"aaa": {"CVE-1": {"description": 'tricky } { "quoted" \\ text', "releases": {}}},
                "libvorbis": {"CVE-2": {"description": "x", "releases": {"trixie": {"status": "resolved", "fixed_version": "1.3.7-3"}}},
                              "TEMP-3": {"releases": {}}},
                "zzz": {"CVE-4": {"releases": {}}}}
        blob = json.dumps(data, separators=(",", ":")).encode()
        got = debian_entries(blob, {"libvorbis", "nosuch", "zzz"})
        self.assertEqual(got["libvorbis"], data["libvorbis"])
        self.assertEqual(got["zzz"], data["zzz"])
        self.assertNotIn("nosuch", got)
        self.assertEqual(debian_verdict(got["libvorbis"], "trixie", "libvorbis", "CVE-2")["fixed_in"], "1.3.7-3")

    def test_a_name_inside_text_is_not_mistaken_for_a_package(self):
        blob = json.dumps({"p": {"CVE-1": {"description": '"libvorbis":{"CVE-9":{}}', "releases": {}}}}, separators=(",", ":")).encode()
        self.assertEqual(debian_entries(blob, {"libvorbis"}), {})

    def test_garbage_does_not_raise(self):
        for blob in (b"", b"{", b'{"libvorbis":{"CVE-1":{', b"not json"):
            debian_entries(blob, {"libvorbis"})


if __name__ == "__main__":
    unittest.main()
