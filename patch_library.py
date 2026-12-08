"""A local library of patch files, laid out so a person or an AI assistant can find the right one without Jira.

    <root>/
      AGENTS.md, CLAUDE.md          how to use this folder (for Claude Code, Cursor and friends)
      patches.json                  index of everything saved: by CVE and by ticket
      <ecosystem>/<package>/<version>/<CVE>/
          <CVE>.patch               the patch, byte for byte as attached to the Jira ticket
          info.json                 ticket, CVE, package, version, MR, sha256, when it was saved

One CVE + package + version has one folder and one patch. Look things up with patches.json, or:

    python3 patch_library.py find CVE-2025-55163 [--package P] [--version V]
    python3 patch_library.py list
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import sys

DEFAULT_ROOT = os.path.join(os.path.expanduser("~"), "Documents", "Patches")
SCHEMA = 1
DOCS_VERSION = 1
FILE_MODE, DIR_MODE = stat.S_IRUSR | stat.S_IWUSR, stat.S_IRWXU


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def safe_part(value, fallback: str = "unknown") -> str:
    """One path component. Separators and colons become "__" (com.google.guava:guava -> com.google.guava__guava)."""
    s = re.sub(r"[\\/:]+", "__", str(value or "").strip())
    s = re.sub(r"[^A-Za-z0-9._@+=~-]", "_", s).lstrip(".-")[:120]
    return s or fallback


def patch_dir(root: str, ecosystem, package, version, cve) -> str:
    # ecosystem and package are lower-cased so Django/django can never split (or, on a Mac, silently merge) folders
    path = os.path.join(root, safe_part(ecosystem).lower(), safe_part(package).lower(), safe_part(version), safe_part(cve))
    real_root = os.path.realpath(root)
    if os.path.commonpath([os.path.realpath(path), real_root]) != real_root:
        raise ValueError("refusing to write outside the patch library")
    return path


def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), mode=DIR_MODE, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, FILE_MODE)
    os.replace(tmp, path)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Saving
# ---------------------------------------------------------------------------

REQUIRED = (("vuln_id", "CVE id"), ("ecosystem", "ecosystem"), ("package", "package"), ("version", "version"))


def _read_info(folder: str) -> dict:
    try:
        with open(os.path.join(folder, "info.json")) as f:
            info = json.load(f)
        return info if isinstance(info, dict) else {}
    except (OSError, ValueError):
        return {}


def save_patch(root: str, meta: dict, data: bytes, overwrite: bool = False) -> dict:
    """Write one patch and its info.json. meta: key, url, ecosystem, package, version, vuln_id, attachment_id, ...
    Returns {"status": saved|updated|unchanged|failed, "path", "sha256"}; a failure has "error" (and "conflict": True when
    another ticket already saved a different patch for the same CVE, package and version; pass overwrite=True to replace it).
    Call rebuild_index() afterwards."""
    missing = [label for field, label in REQUIRED if not str(meta.get(field) or "").strip() or str(meta.get(field)).strip().lower() in ("unknown", "n/a", "-")]
    if missing:
        return {"status": "failed", "error": f"the ticket has no {', '.join(missing)}, so there is no right folder for it. Fix the ticket first."}
    name = safe_part(meta.get("vuln_id"), "patch")
    folder = patch_dir(root, meta.get("ecosystem"), meta.get("package"), meta.get("version"), meta.get("vuln_id"))
    target = os.path.join(folder, f"{name}.patch")
    sha = hashlib.sha256(data).hexdigest()
    ticket = meta.get("key")

    existing = _read_info(folder)
    other = existing.get("ticket") if existing.get("ticket") and existing.get("ticket") != ticket else None
    also = list(existing.get("also_tickets") or [])
    previous = None
    try:
        with open(target, "rb") as f:
            previous = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        pass
    if other and previous is not None and previous != sha and not overwrite:
        return {"status": "failed", "conflict": True, "other_ticket": other, "path": target, "sha256": sha,
                "error": f"{other} already saved a different patch for this CVE, package and version"}
    if other and previous == sha:                                    # same patch from a second ticket: keep the first, just remember this one
        existing["also_tickets"] = sorted(set(also) | {ticket})
        _write(os.path.join(folder, "info.json"), (json.dumps(existing, indent=2) + "\n").encode())
        return {"status": "unchanged", "path": target, "sha256": sha, "same_as": other}
    also = [t for t in also if t != ticket] + ([other] if other else [])   # replaced on purpose: keep the trail

    _remove_other_copies(root, ticket, keep=folder)          # the ticket moved (package/version edited): do not leave a stale twin

    status = "saved" if previous is None else "unchanged" if previous == sha else "updated"
    if status != "unchanged":
        _write(target, data)
    info = {
        "schema": SCHEMA, "ticket": meta.get("key"), "ticket_url": meta.get("url"), "cve": meta.get("vuln_id"),
        "ecosystem": meta.get("ecosystem"), "package": meta.get("package"), "version": meta.get("version"),
        "patch_file": f"{name}.patch", "source_attachment": meta.get("filename"), "attachment_id": str(meta.get("attachment_id") or ""),
        "attachment_created": meta.get("attachment_created"), "merge_request": meta.get("mr") or None,
        "sha256": sha, "size": len(data), "saved_at": _now(), **({"previous_sha256": previous} if status == "updated" else {}),
        **({"also_tickets": sorted(set(also))} if also else {}),
        **({"pipeline": _pipeline(meta.get("outcome"))} if meta.get("outcome") else {}),
    }
    _write(os.path.join(folder, "info.json"), (json.dumps(info, indent=2) + "\n").encode())
    return {"status": status, "path": target, "sha256": sha}


def _pipeline(o) -> dict:
    """What the pipeline concluded (from the final report), so an assistant can tell whether the patch is safe to apply."""
    o = o if isinstance(o, dict) else {}
    keys = ("status", "overall", "ready", "quality", "severity", "cvss", "fix_version", "patch_source", "complexity", "confidence", "recommendation")
    return {k: o.get(k) for k in keys if o.get(k) is not None}


def _prune_empty(root: str, start: str) -> None:
    real_root = os.path.realpath(root)
    d = os.path.realpath(start)
    while d != real_root and d.startswith(real_root + os.sep):
        try:
            os.rmdir(d)
        except OSError:
            return
        d = os.path.dirname(d)


def _remove_other_copies(root: str, ticket_key, keep: str) -> None:
    keep_real = os.path.realpath(keep)
    for folder, info in _info_files(root):
        if os.path.realpath(folder) == keep_real or not ticket_key or info.get("ticket") != ticket_key:
            continue
        for name in (str(info.get("patch_file") or ""), "info.json"):
            try:
                os.remove(os.path.join(folder, name))
            except OSError:
                pass
        _prune_empty(root, folder)


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------

def _info_files(root: str):
    """(folder, info dict) for every saved patch: <root>/<eco>/<pkg>/<ver>/<cve>/info.json."""
    for eco in _dirs(root):
        for pkg in _dirs(eco):
            for ver in _dirs(pkg):
                for cve in _dirs(ver):
                    try:
                        with open(os.path.join(cve, "info.json")) as f:
                            info = json.load(f)
                    except (OSError, ValueError):
                        continue
                    if isinstance(info, dict):
                        yield cve, info


def _dirs(path: str) -> list[str]:
    try:
        return sorted(e.path for e in os.scandir(path) if e.is_dir(follow_symlinks=False))
    except OSError:
        return []


def rebuild_index(root: str) -> dict:
    entries = []
    for folder, info in _info_files(root):
        patch = os.path.join(folder, str(info.get("patch_file") or ""))
        if not os.path.isfile(patch):
            continue
        entries.append({**{k: info.get(k) for k in ("ticket", "ticket_url", "cve", "ecosystem", "package", "version", "sha256", "size", "saved_at", "attachment_id", "merge_request", "also_tickets", "pipeline")},
                        "path": os.path.relpath(patch, root), "absolute_path": os.path.realpath(patch)})
    entries.sort(key=lambda e: (e["ecosystem"] or "", e["package"] or "", e["version"] or "", e["cve"] or "", e["ticket"] or ""))
    by_cve: dict[str, list] = {}
    for e in entries:
        by_cve.setdefault(e["cve"] or "unknown", []).append(e)
    by_ticket = {e["ticket"]: e for e in entries if e["ticket"]}
    for e in entries:                                    # tickets that share this exact patch point at the same file
        for t in e.get("also_tickets") or []:
            by_ticket.setdefault(t, {**e, "ticket": t, "shared_with": e["ticket"]})
    index = {"schema": SCHEMA, "generated_at": _now(), "root": os.path.realpath(root), "count": len(entries),
             "by_cve": by_cve, "by_ticket": by_ticket}
    _write(os.path.join(root, "patches.json"), (json.dumps(index, indent=2) + "\n").encode())
    ensure_docs(root)
    return index


def load_index(root: str) -> dict:
    try:
        with open(os.path.join(root, "patches.json")) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def find(index: dict, cve: str | None = None, ticket: str | None = None, package: str | None = None, version: str | None = None) -> list[dict]:
    pool = (index.get("by_cve", {}).get(cve, []) if cve else list((index.get("by_ticket") or {}).values()))
    return [e for e in pool if (not ticket or e.get("ticket") == ticket) and (not package or e.get("package") == package) and (not version or e.get("version") == version)]


def remove_ticket(root: str, ticket: str) -> bool:
    """Delete a saved patch (and prune empty folders). Returns whether anything was removed."""
    removed = False
    for folder, info in _info_files(root):
        if info.get("ticket") == ticket:
            for name in (str(info.get("patch_file") or ""), "info.json"):
                try:
                    os.remove(os.path.join(folder, name))
                    removed = True
                except OSError:
                    pass
            _prune_empty(root, folder)
    if removed:
        rebuild_index(root)
    return removed


# ---------------------------------------------------------------------------
# Instructions for AI assistants
# ---------------------------------------------------------------------------

DOCS = f"""<!-- patch-library docs v{DOCS_VERSION} (written by the Ticket Console; edits are kept only until the version changes) -->
# Patch library

This folder holds the vulnerability patches that were attached to Jira tickets, already downloaded.

**When asked to apply a patch for a CVE, use the files here. Do not download anything from Jira.**

## Find a patch

1. Open `patches.json` in this folder.
   - `by_cve["CVE-2025-1234"]` lists every saved patch for that CVE.
   - `by_ticket["TP-123456"]` gives the patch for one ticket.
2. Each entry has `package`, `version`, `ecosystem`, `ticket`, `sha256` and `absolute_path` (the patch file).
3. If a CVE has several entries, pick the one whose `package` **and** `version` match what you were asked to fix. Ask if it is still unclear.
4. From a terminal: `python3 <ticket-console>/patch_library.py find CVE-2025-1234 --package <name> --version <version>`

## Layout

`<ecosystem>/<package>/<version>/<CVE>/<CVE>.patch` plus `info.json` next to it.
Characters that are not allowed in folder names are replaced with `_` (`com.google.guava:guava` becomes `com.google.guava__guava`).
For OS packages (alpine, debian) the "version" folder is the distro release, for example `alpine/nginx/3.15/`.

## Rules

- The `.patch` files are exact copies of the Jira attachments. Never edit them; apply them with `git apply` or `patch -p1`.
- If a patch is missing, say so. The Ticket Console app saves patches here (View a ticket's patch, then "Save to library").
- `info.json` has a `pipeline` block (status, ready, severity, fix version, recommendation) when the ticket's final report was loaded. `ready: false` means the pipeline wants a careful human review before merging. Also the ticket link, the merge request, a SHA-256 and when it was saved, if you need to trace a patch back.
"""


def ensure_docs(root: str) -> None:
    for name in ("AGENTS.md", "CLAUDE.md"):
        path = os.path.join(root, name)
        try:
            with open(path) as f:
                if f"patch-library docs v{DOCS_VERSION}" in f.readline():
                    continue
        except OSError:
            pass
        text = DOCS if name == "AGENTS.md" else f"<!-- patch-library docs v{DOCS_VERSION} -->\nSee AGENTS.md in this folder: it explains how to find and apply the patches stored here.\n"
        _write(path, text.encode())


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Look things up in the local patch library.")
    p.add_argument("--root", default=os.environ.get("PATCH_LIBRARY", DEFAULT_ROOT))
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("find", help="print the saved patch(es) for a CVE or ticket")
    f.add_argument("cve", nargs="?")
    f.add_argument("--ticket"); f.add_argument("--package"); f.add_argument("--version")
    sub.add_parser("list", help="print every saved patch")
    a = p.parse_args(argv)
    index = load_index(a.root)
    if not index:
        print(f"No patch library at {a.root} (nothing saved yet).", file=sys.stderr)
        return 1
    hits = find(index, a.cve, a.ticket, a.package, a.version) if a.cmd == "find" else find(index)
    if not hits:
        print("No matching patch saved.", file=sys.stderr)
        return 1
    for e in hits:
        print(f"{e['absolute_path']}\n    {e['cve']}  {e['ecosystem']}/{e['package']} {e['version']}  ({e['ticket']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
