"""A ticket's assignment history, read from its Jira change history: who assigned it, who unassigned it, who moved it.

Pure functions, no network. `history(histories, account_id)` returns every assignee change on the ticket, oldest first,
including changes between other people (a ticket that went Unassigned -> Alice -> you shows all three). Each one:

    kind      "assigned"    it had no assignee and now has one
              "unassigned"  it had an assignee and now has none
              "reassigned"  it moved from one person to another
    at        UTC ISO time
    by        who made the change (display name, "You" for you), by_you whether that was you
    previous  the assignee before, to  the assignee after (display names, "You" for you, None = unassigned)
    to_me / from_me   whether it became yours / stopped being yours
"""

from __future__ import annotations

import datetime as dt


def _name(value) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def parse_time(iso: str) -> dt.datetime | None:
    """Jira's times look like 2026-12-08T14:21:00.000+0000."""
    try:
        d = dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


def _utc(iso) -> str:
    t = parse_time(iso)
    return t.astimezone(dt.timezone.utc).isoformat() if t else str(iso or "")


def history(histories, account_id: str) -> list[dict]:
    out = []
    for h in histories if isinstance(histories, list) else []:
        if not isinstance(h, dict):
            continue
        author = h.get("author") if isinstance(h.get("author"), dict) else {}
        by_you = bool(account_id) and author.get("accountId") == account_id
        items = h.get("items")
        for item in items if isinstance(items, list) else []:
            if not isinstance(item, dict) or item.get("field") != "assignee":
                continue
            frm, to = item.get("from") or None, item.get("to") or None
            if frm == to:
                continue
            who = lambda acc, text: ("You" if acc == account_id else _name(text)) if acc else None
            out.append({
                "kind": "unassigned" if to is None else "assigned" if frm is None else "reassigned",
                "at": _utc(h.get("created")),
                "by": "You" if by_you else (_name(author.get("displayName")) or "Unknown"),
                "by_you": by_you,
                "previous": who(frm, item.get("fromString")) or (None if frm is None else "Unknown"),
                "to": who(to, item.get("toString")) or (None if to is None else "Unknown"),
                "to_me": bool(account_id) and to == account_id,
                "from_me": bool(account_id) and frm == account_id,
            })
    out.sort(key=lambda e: e["at"])
    return out


def last_assigned_to_me(events: list[dict]) -> dict | None:
    """The most recent change that made the ticket yours, or None (it may have been yours from creation)."""
    return next((e for e in reversed(events) if e.get("to_me")), None)
