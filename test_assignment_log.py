import unittest

import assignment_log as al

ME = "acc-me"


def hist(at, frm, to, author="acc-bob", name="Bob", frm_s=None, to_s=None):
    return {"created": at, "author": {"accountId": author, "displayName": name},
            "items": [{"field": "assignee", "from": frm, "to": to, "fromString": frm_s, "toString": to_s}]}


class History(unittest.TestCase):
    def test_assigned_to_me_by_a_teammate(self):
        e = al.history([hist("2026-12-08T14:21:00.000+0000", "acc-al", ME, frm_s="Alice", to_s="Subeesh")], ME)
        self.assertEqual(len(e), 1)
        self.assertEqual((e[0]["kind"], e[0]["by"], e[0]["by_you"], e[0]["previous"], e[0]["to"], e[0]["to_me"]), ("reassigned", "Bob", False, "Alice", "You", True))

    def test_whole_journey_including_changes_between_other_people(self):
        hs = [hist("2026-12-08T10:00:00.000+0000", None, "acc-al", to_s="Alice"),
              hist("2026-12-08T11:00:00.000+0000", "acc-al", None, frm_s="Alice", name="Carl", author="acc-c"),
              hist("2026-12-08T12:00:00.000+0000", None, ME, to_s="Subeesh"),
              hist("2026-12-08T13:00:00.000+0000", ME, None, frm_s="Subeesh", author=ME, name="Subeesh")]
        e = al.history(hs, ME)
        self.assertEqual([x["kind"] for x in e], ["assigned", "unassigned", "assigned", "unassigned"])
        self.assertEqual([x["by"] for x in e], ["Bob", "Carl", "Bob", "You"])
        self.assertEqual([x["previous"] for x in e], [None, "Alice", None, "You"])
        self.assertTrue(e[3]["from_me"] and not e[3]["to_me"])

    def test_i_take_it_over_from_someone_who_assigned_it_to_themselves(self):
        hs = [hist("2026-12-07T10:00:00.000+0000", None, "acc-jj", to_s="Jemin James", author="acc-jj", name="Jemin James"),
              hist("2026-12-15T10:00:00.000+0000", "acc-jj", ME, frm_s="Jemin James", to_s="Subeesh", author=ME, name="Subeesh")]
        e = al.history(hs, ME)
        self.assertEqual((e[0]["kind"], e[0]["by"], e[0]["to"]), ("assigned", "Jemin James", "Jemin James"))
        self.assertEqual((e[1]["kind"], e[1]["by"], e[1]["by_you"], e[1]["previous"], e[1]["to"], e[1]["to_me"]), ("reassigned", "You", True, "Jemin James", "You", True))
        self.assertEqual(al.last_assigned_to_me(e)["previous"], "Jemin James")

    def test_oldest_first_even_if_input_is_not(self):
        hs = [hist("2026-12-08T12:00:00.000+0000", None, ME), hist("2026-12-08T10:00:00.000+0000", None, "acc-al", to_s="Alice")]
        self.assertEqual([x["to"] for x in al.history(hs, ME)], ["Alice", "You"])

    def test_last_assigned_to_me(self):
        hs = [hist("2026-12-08T10:00:00.000+0000", None, ME, name="Bob"), hist("2026-12-08T11:00:00.000+0000", ME, None),
              hist("2026-12-09T09:00:00.000+0000", None, ME, name="Dana")]
        self.assertEqual(al.last_assigned_to_me(al.history(hs, ME))["by"], "Dana")
        self.assertIsNone(al.last_assigned_to_me([]))

    def test_my_own_actions_are_marked(self):
        e = al.history([hist("2026-12-08T10:00:00.000+0000", None, ME, author=ME, name="Subeesh")], ME)
        self.assertEqual((e[0]["by"], e[0]["by_you"]), ("You", True))

    def test_times_are_normalised_to_utc(self):
        self.assertEqual(al.history([hist("2026-12-08T14:21:00.000+0530", None, ME)], ME)[0]["at"], "2026-12-08T08:51:00+00:00")

    def test_other_fields_and_garbage_are_ignored(self):
        h = {"created": "x", "author": {}, "items": [{"field": "status", "from": "1", "to": "2"}, "junk", None]}
        self.assertEqual(al.history([h, "x", None, {"items": 5}], ME), [])
        self.assertEqual(al.history(None, ME), [])
        self.assertEqual(al.history([hist("2026-12-08T10:00:00.000+0000", "a", "a")], ME), [])      # no real change

    def test_missing_author_name(self):
        h = {"created": "2026-12-08T10:00:00.000+0000", "items": [{"field": "assignee", "from": None, "to": ME}]}
        self.assertEqual(al.history([h], ME)[0]["by"], "Unknown")


if __name__ == "__main__":
    unittest.main()
