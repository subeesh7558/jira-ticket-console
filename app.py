#!/usr/bin/env python3
"""Local web UI for the Jira To Do / Done ticket views, plus a "Close MR" button.

    python3 app.py --setup-gitlab     # once: save GitLab URL + token (needed for Close MR)
    python3 app.py                    # then open http://127.0.0.1:8765

Jira credentials come from the same config as the CLI scripts. The server only
listens on localhost, and tokens never reach the browser.
"""

import argparse
import configparser
import datetime as dt
import getpass
import json
import os
import re
import stat
import sys
import threading
import time
import subprocess
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

import get_done_tickets as done
import assignment_log
import cve_check
import patch_library
import get_todo_tickets as todo
from report_summary import VERSION as SUMMARY_VERSION, summarize

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = todo.CONFIG_PATH
MR_RE = re.compile(r"^https?://([^/]+)/(.+?)/-/merge_requests/(\d+)")

STATE = {"project": "TP", "port": 8765}
MAX_BODY = 8192  # bytes accepted on POST


# ---------------------------------------------------------------------------
# GitLab config + MR closing
# ---------------------------------------------------------------------------

def setup_gitlab() -> None:
    url = input("GitLab URL (e.g. https://gitlab.com): ").strip().rstrip("/")
    token = getpass.getpass("GitLab personal access token, scope 'api' (hidden): ").strip()
    config = configparser.ConfigParser()
    config.read(CONFIG_PATH)
    config["gitlab"] = {"url": url, "token": token}
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with open(CONFIG_PATH, "w") as f:
        config.write(f)
    os.chmod(CONFIG_PATH, stat.S_IRUSR | stat.S_IWUSR)
    print("Saved GitLab settings to", CONFIG_PATH)


def gitlab_settings() -> tuple[str, str]:
    url = os.environ.get("GITLAB_URL", "")
    token = os.environ.get("GITLAB_TOKEN", "")
    if not (url and token) and os.path.exists(CONFIG_PATH):
        config = configparser.ConfigParser()
        config.read(CONFIG_PATH)
        if config.has_section("gitlab"):
            url = url or config["gitlab"].get("url", "")
            token = token or config["gitlab"].get("token", "")
    return url.rstrip("/"), token


def mr_api_url(mr_url: str, gl_url: str) -> str:
    m = MR_RE.match(mr_url)
    if not m:
        raise ValueError("Not a GitLab merge request URL.")
    host, project_path, iid = m.groups()
    # The URL comes from a Jira comment: never send the token to any other host.
    if host.lower() != urllib.parse.urlparse(gl_url).netloc.lower():
        raise ValueError(f"MR host {host} does not match configured GitLab host.")
    return f"{gl_url}/api/v4/projects/{urllib.parse.quote(project_path, safe='')}/merge_requests/{iid}"


def close_mr(mr_url: str) -> str:
    gl_url, token = gitlab_settings()
    if not (gl_url and token):
        raise ValueError("GitLab is not configured. Run `python3 app.py --setup-gitlab`.")
    r = requests.put(mr_api_url(mr_url, gl_url), headers={"PRIVATE-TOKEN": token}, json={"state_event": "close"}, timeout=30)
    if r.status_code >= 400:
        raise ValueError(f"GitLab returned {r.status_code}: {r.text[:200]}")
    state = r.json().get("state", "closed")
    cache_put(mr_url, state)
    return state


CACHE_PATH = os.path.join(os.path.dirname(CONFIG_PATH), "mr_state_cache.json")
# Merged MRs can never reopen, so they are cached forever (and saved to disk).
# Closed MRs rarely reopen: 1 hour. Open ones can change any time: 60 seconds.
MR_TTL = {"merged": None, "closed": 3600}
MR_TTL_DEFAULT = 60
MR_STATE_CACHE: dict[str, tuple[str, float]] = {}
_cache_lock = threading.Lock()


def _load_merged_cache() -> None:
    try:
        with open(CACHE_PATH) as f:
            for url in json.load(f):
                MR_STATE_CACHE[url] = ("merged", 0.0)
    except (OSError, ValueError):
        pass


def _save_merged_cache() -> None:
    try:
        merged = [u for u, (st, _) in MR_STATE_CACHE.items() if st == "merged"]
        os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
        with open(CACHE_PATH, "w") as f:
            json.dump(merged, f)
    except OSError:
        pass


def cache_get(mr_url: str) -> str | None:
    with _cache_lock:
        entry = MR_STATE_CACHE.get(mr_url)
    if not entry:
        return None
    state, ts = entry
    ttl = MR_TTL.get(state, MR_TTL_DEFAULT)
    return state if ttl is None or time.time() - ts < ttl else None


def cache_put(mr_url: str, state: str) -> None:
    with _cache_lock:
        MR_STATE_CACHE[mr_url] = (state, time.time())
        if state == "merged":
            _save_merged_cache()


def fetch_mr_state(mr_url: str, gl_url: str, token: str) -> str:
    cached = cache_get(mr_url)
    if cached:
        return cached
    try:
        r = requests.get(mr_api_url(mr_url, gl_url), headers={"PRIVATE-TOKEN": token}, timeout=20)
        state = r.json().get("state", "unknown") if r.status_code == 200 else "unknown"
    except (ValueError, requests.RequestException):
        state = "unknown"
    if state != "unknown":
        cache_put(mr_url, state)
    return state


def add_mr_states(rows: list[dict]) -> None:
    """Annotate each row with the live GitLab state of its MR (opened/merged/closed/unknown)."""
    gl_url, token = gitlab_settings()
    urls = {r["mr"] for r in rows if r["mr"]}
    if not (gl_url and token and urls):
        for r in rows:
            r["mr_state"] = ""
        return
    with ThreadPoolExecutor(max_workers=10) as ex:
        states = dict(zip(urls, ex.map(lambda u: fetch_mr_state(u, gl_url, token), urls)))
    for r in rows:
        r["mr_state"] = states.get(r["mr"], "")


# ---------------------------------------------------------------------------
# Test reports (parsed from Jira attachments)
# ---------------------------------------------------------------------------

REPORT_FILES = {
    "val": "reports_json_validation_summary.json",
    "merge": "reports_json_auto_merge_decision.json",
    "unit": "reports_json_unit_before_result.json",
    "integ": "reports_json_integration_before_result.json",
    "final": "reports_json_final_report.json",
}
MAX_REPORT_BYTES = 1_000_000
TESTS_CACHE_PATH = os.path.join(os.path.dirname(CONFIG_PATH), "test_reports_cache.json")
LAST_OUTCOMES: dict[str, dict] = {}      # tab -> ticket key -> pipeline outcome, for the patch library's info.json
TODO_ATTACHMENTS: dict[str, dict] = {}   # ticket key -> {tag: attachment}, from the latest To Do load
PATCH_FILES: dict[str, dict] = {}         # ticket key -> its patch attachment, from the latest To Do load (only these can be fetched)
PATCH_META: dict[str, dict[str, dict]] = {"todo": {}, "done": {}}   # ticket key -> what the library needs to know about it
PATCH_ROOT = patch_library.DEFAULT_ROOT
_library_lock = threading.Lock()
MAX_PATCH_SAVE_BYTES = 20_000_000
CVE_ROWS: dict[str, list[dict]] = {"todo": [], "done": []}   # tickets that mention a closed ticket, from the latest load
CVE_CACHE_DIR = os.path.join(os.path.dirname(CONFIG_PATH), "cve_sources")
DONE_PATCH_FILES: dict[str, dict] = {}    # same, from the latest Done load
DONE_ATTACHMENTS: dict[str, dict] = {}   # same, from the latest Done load
TESTS_CACHE: dict[str, dict] = {}        # "<key>|<attachment ids>" -> summary (attachments never change, so this never expires)
_tests_lock = threading.Lock()


def latest_report_attachments(attachments) -> dict:
    """Newest attachment for each report file we care about (reruns re-upload the same file name)."""
    found: dict[str, dict] = {}
    for a in attachments or []:
        for tag, name in REPORT_FILES.items():
            if a.get("filename") == name and (tag not in found or a.get("created", "") > found[tag].get("created", "")):
                found[tag] = {"id": str(a.get("id", "")), "content": a.get("content", ""), "created": a.get("created", "")}
    return found


def _load_tests_cache() -> None:
    try:
        with open(TESTS_CACHE_PATH) as f:
            data = json.load(f)
        if isinstance(data, dict):
            TESTS_CACHE.update({k: v for k, v in data.items() if isinstance(v, dict)})
    except (OSError, ValueError):
        pass


def _save_tests_cache() -> None:
    try:
        os.makedirs(os.path.dirname(TESTS_CACHE_PATH), exist_ok=True)
        tmp = TESTS_CACHE_PATH + ".tmp"
        with _tests_lock:
            snapshot = {k: v for k, v in TESTS_CACHE.items() if k.startswith(f"v{SUMMARY_VERSION}|")}   # drop entries from older rules
        with open(tmp, "w") as f:
            json.dump(snapshot, f)
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, TESTS_CACHE_PATH)
    except OSError:
        pass


def _download_json(att: dict, jira_url: str, auth: tuple[str, str]):
    """Fetch one attachment as JSON. Only ever sends credentials to the Jira host."""
    url = att.get("content", "")
    if urllib.parse.urlparse(url).netloc.lower() != urllib.parse.urlparse(jira_url).netloc.lower():
        return None
    r = requests.get(url, auth=auth, timeout=60, stream=True)
    try:
        r.raise_for_status()
        if int(r.headers.get("Content-Length") or 0) > MAX_REPORT_BYTES:
            return None
        body = r.raw.read(MAX_REPORT_BYTES + 1, decode_content=True)
    finally:
        r.close()
    if len(body) > MAX_REPORT_BYTES:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


def patch_attachment(attachments, vuln_id: str) -> dict | None:
    """Newest attachment named patches_<vuln id>.patch."""
    expected = f"patches_{vuln_id}.patch"
    found = [a for a in attachments or [] if isinstance(a, dict) and a.get("filename") == expected]
    return max(found, key=lambda a: str(a.get("created") or "")) if found else None


def fetch_patch(key: str) -> dict | None:
    """Text of the patch attached to a ticket from the latest To Do load. None if that ticket has no patch."""
    with _tests_lock:
        att = PATCH_FILES.get(key) or DONE_PATCH_FILES.get(key)
    if not att:
        return None
    jira_url, email, token = todo.load_credentials()
    url = att.get("content", "")
    if urllib.parse.urlparse(url).netloc.lower() != urllib.parse.urlparse(jira_url).netloc.lower():
        return None                                           # never send credentials anywhere but Jira
    r = requests.get(url, auth=(email, token), timeout=60, stream=True)
    try:
        r.raise_for_status()
        body = r.raw.read(MAX_REPORT_BYTES + 1, decode_content=True)
    finally:
        r.close()
    return {"filename": att.get("filename", ""), "size": att.get("size"), "truncated": len(body) > MAX_REPORT_BYTES,
            "text": body[:MAX_REPORT_BYTES].decode("utf-8", errors="replace")}


def _patch_for(key: str) -> tuple[dict, dict] | None:
    """(attachment, metadata) for a ticket of the latest To Do / Done load, or None."""
    with _tests_lock:
        att = PATCH_FILES.get(key) or DONE_PATCH_FILES.get(key)
        meta = PATCH_META["todo"].get(key) or PATCH_META["done"].get(key)
    return (att, meta) if att and meta else None


def _download_patch_bytes(att: dict) -> bytes | None:
    jira_url, email, token = todo.load_credentials()
    url = att.get("content", "")
    if urllib.parse.urlparse(url).netloc.lower() != urllib.parse.urlparse(jira_url).netloc.lower():
        return None                                           # never send credentials anywhere but Jira
    r = requests.get(url, auth=(email, token), timeout=60, stream=True)
    try:
        r.raise_for_status()
        body = r.raw.read(MAX_PATCH_SAVE_BYTES + 1, decode_content=True)
    finally:
        r.close()
    return body if len(body) <= MAX_PATCH_SAVE_BYTES else None


def save_to_library(keys: list[str], overwrite: bool = False) -> list[dict]:
    """Save the patch of each ticket into the patch library; one result per key."""
    results = []
    with _library_lock:
        for key in keys:
            found = _patch_for(key)
            if not found:
                results.append({"key": key, "status": "failed", "error": "no patch attached to this ticket"})
                continue
            att, meta = found
            try:
                data = _download_patch_bytes(att)
                if data is None:
                    results.append({"key": key, "status": "failed", "error": "patch is too large or not on the Jira host"})
                    continue
                with _tests_lock:
                    outcome = next((LAST_OUTCOMES.get(t, {}).get(key) for t in ("todo", "done") if LAST_OUTCOMES.get(t, {}).get(key)), None)
                res = patch_library.save_patch(PATCH_ROOT, {**meta, "outcome": outcome, "attachment_id": att.get("id"), "filename": att.get("filename"), "attachment_created": att.get("created")}, data, overwrite=overwrite)
                results.append({"key": key, **res})
            except (requests.RequestException, OSError, ValueError) as e:
                results.append({"key": key, "status": "failed", "error": str(e)})
        try:
            patch_library.rebuild_index(PATCH_ROOT)
        except OSError:
            pass
    return results


def library_state() -> dict:
    """What is saved, by ticket, so the page can mark tickets as Saved / Update available."""
    idx = patch_library.load_index(PATCH_ROOT)
    return {"root": PATCH_ROOT, "tickets": {k: {"attachment_id": e.get("attachment_id"), "path": e.get("absolute_path"), "cve": e.get("cve")}
                                            for k, e in (idx.get("by_ticket") or {}).items()}}


def reveal_in_file_manager(key: str) -> None:
    entry = (patch_library.load_index(PATCH_ROOT).get("by_ticket") or {}).get(key)
    path = os.path.realpath((entry or {}).get("absolute_path") or "")
    root = os.path.realpath(PATCH_ROOT)
    if not entry or not path.startswith(root + os.sep) or not os.path.exists(path):
        raise ValueError("that patch is not saved in the library yet")
    cmd = ["open", "-R", path] if sys.platform == "darwin" else ["xdg-open", os.path.dirname(path)] if sys.platform.startswith("linux") else None
    if not cmd:
        raise ValueError("opening the folder is only supported on macOS and Linux")
    subprocess.run(cmd, check=False, timeout=15)


def build_tests(tab: str = "todo") -> dict:
    """Summaries keyed by ticket for the tickets of the latest To Do (or Done) load. A ticket that fails maps to None."""
    jira_url, email, token = todo.load_credentials()
    auth = (email, token)
    with _tests_lock:
        tickets = {k: dict(v) for k, v in (DONE_ATTACHMENTS if tab == "done" else TODO_ATTACHMENTS).items()}

    def work(item):
        key, atts = item
        cache_key = f"v{SUMMARY_VERSION}|{key}|" + ",".join(f"{t}:{atts.get(t, {}).get('id', '-')}" for t in REPORT_FILES)
        with _tests_lock:
            hit = TESTS_CACHE.get(cache_key)
        if hit is not None:
            return key, hit, False
        try:
            get = lambda tag: _download_json(atts[tag], jira_url, auth) if tag in atts else None
            summary = summarize(get("val"), get("merge"), get("unit"), get("integ"), get("final"))
        except (requests.RequestException, OSError):
            return key, None, False
        with _tests_lock:
            TESTS_CACHE[cache_key] = summary
        return key, summary, True

    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(work, tickets.items()))
    if any(fresh for _, _, fresh in results):
        _save_tests_cache()
    out = {key: summary for key, summary, _ in results}
    with _tests_lock:
        LAST_OUTCOMES.setdefault(tab, {}).update({k: v.get("outcome") for k, v in out.items() if v})
    return out


# ---------------------------------------------------------------------------
# Data builders
# ---------------------------------------------------------------------------

def jql_base(project: str) -> list[str]:
    parts = ["assignee = currentUser()"]
    if project:
        parts.append('project = "%s"' % project.replace('"', ""))
    return parts


# ---------------------------------------------------------------------------
# Assignment history: who assigned a ticket, who unassigned it, who moved it (from its change history)
# ---------------------------------------------------------------------------

ASSIGN_CACHE_PATH = os.path.join(os.path.dirname(CONFIG_PATH), "assignment_cache.json")
_assign_lock = threading.Lock()


def _load_assign_cache() -> dict:
    try:
        with open(ASSIGN_CACHE_PATH) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_assign_cache(cache: dict) -> None:
    try:
        os.makedirs(os.path.dirname(ASSIGN_CACHE_PATH), exist_ok=True)
        tmp = ASSIGN_CACHE_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cache, f)
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, ASSIGN_CACHE_PATH)
    except OSError:
        pass


def assignment_history(jira_url: str, auth: tuple, issues: list[dict]) -> dict[str, dict]:
    """ticket key -> {"events": [...every assignee change, oldest first...], "ok": whether Jira could be read}.
    Cached on disk per ticket, keyed by the ticket's `updated` time."""
    try:
        me = requests.get(f"{jira_url}/rest/api/3/myself", auth=auth, headers={"Accept": "application/json"}, timeout=30)
        me.raise_for_status()
        account_id = me.json().get("accountId", "")
    except (requests.RequestException, ValueError):
        return {}
    cache = _load_assign_cache()

    def work(issue: dict):
        key, updated = issue["key"], issue["fields"].get("updated") or ""
        hit = cache.get(key)
        if isinstance(hit, dict) and updated and hit.get("updated") == updated and hit.get("account") == account_id:
            return key, {"events": hit.get("events") or [], "ok": True}, False
        for attempt in (1, 2):
            histories, url = [], f"{jira_url}/rest/api/3/issue/{key}/changelog"
            try:
                while url:
                    r = requests.get(url, auth=auth, headers={"Accept": "application/json"}, timeout=30)
                    r.raise_for_status()
                    page = r.json()
                    histories.extend(page.get("values", []))
                    url = page.get("nextPage")
                break
            except (requests.RequestException, ValueError):
                if attempt == 2:
                    stale = hit.get("events") if isinstance(hit, dict) and hit.get("account") == account_id else None
                    return key, {"events": stale or [], "ok": False}, False
        events = assignment_log.history(histories, account_id)
        with _assign_lock:
            cache[key] = {"updated": updated, "account": account_id, "events": events}
        return key, {"events": events, "ok": True}, True

    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(work, issues))
    if any(fresh for _, _, fresh in results):
        _save_assign_cache(cache)
    return {k: v for k, v, _ in results}


def assignment_fields(hist: dict | None, created: str = "") -> dict:
    """The row fields for one ticket: when and by whom it was last assigned to you, and the whole history."""
    if hist is None:
        return {"assigned_at": created, "assigned_by": None, "assigned_from": None, "assign_events": [], "assign_ok": False}
    events = hist["events"]
    last = assignment_log.last_assigned_to_me(events)
    return {"assigned_at": last["at"] if last else created, "assigned_by": last["by"] if last else None,
            "assigned_from": last["previous"] if last else None,          # who had it just before you (None if it was unassigned)
            "assign_events": events, "assign_ok": hist["ok"]}


def _library_meta(r: dict) -> dict:
    return {k: r.get(k) for k in ("key", "url", "ecosystem", "package", "version", "vuln_id", "mr")}


def build_todo(project: str) -> list[dict]:
    jira_url, email, token = todo.load_credentials()
    jql = " AND ".join(jql_base(project) + ['status = "To Do"']) + " ORDER BY key ASC"
    rows = []
    attachments: dict[str, dict] = {}
    patches: dict[str, dict] = {}
    issues = todo.get_todo_issues(jira_url, email, token, jql)
    hist = assignment_history(jira_url, (email, token), issues)
    for issue in issues:
        f = issue["fields"]
        attachments[issue["key"]] = latest_report_attachments(f.get("attachment"))
        desc = todo.parse_description_fields(f.get("description"))
        vuln = todo.extract_vulnerability_id(f["summary"])
        pa = patch_attachment(f.get("attachment"), vuln)
        if pa:
            patches[issue["key"]] = pa
        rows.append({
            "key": issue["key"],
            "url": f"{jira_url}/browse/{issue['key']}",
            "vuln_id": vuln,
            "ecosystem": desc.get("Ecosystem", ""),
            "package": todo.package_name(desc),
            "version": todo.vulnerable_version(desc),
            "patch": todo.has_patch_attachment(issue, vuln),
            "has_patch_file": issue["key"] in patches,
            "patch_att": str((patches.get(issue["key"]) or {}).get("id") or ""),
            "closed_ref": cve_check.referenced_closed_ticket(f.get("description")),
            "mr": todo.extract_mr_link(issue),
            **assignment_fields(hist.get(issue["key"]), f.get("created") or ""),
        })
    rows.sort(key=lambda r: (r["package"].lower(), r["version"], r["vuln_id"].lower(), todo.ticket_sort_key(r["url"])))
    add_mr_states(rows)
    with _tests_lock:
        TODO_ATTACHMENTS.clear()
        TODO_ATTACHMENTS.update(attachments)
        PATCH_FILES.clear()
        PATCH_FILES.update(patches)
        CVE_ROWS["todo"] = [r for r in rows if r["closed_ref"]]
        PATCH_META["todo"] = {r["key"]: _library_meta(r) for r in rows if r["has_patch_file"]}
    return rows


def build_done(project: str, days: int) -> list[dict]:
    jira_url, email, token = done.load_credentials()
    jql = " AND ".join(
        jql_base(project) + ["statusCategory = Done", f"status changed AFTER -{days + 1}d"]
    ) + " ORDER BY key DESC"
    cutoff = dt.date.today() - dt.timedelta(days=days - 1)
    rows = []
    attachments: dict[str, dict] = {}
    patches: dict[str, dict] = {}
    issues = done.get_done_issues(jira_url, email, token, jql)
    hist = assignment_history(jira_url, (email, token), issues)
    for issue in issues:
        raw = done.done_date(issue)
        try:
            when = dt.datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone()
        except ValueError:
            continue
        if when.date() < cutoff:
            continue
        attachments[issue["key"]] = latest_report_attachments(issue["fields"].get("attachment"))
        vuln = todo.extract_vulnerability_id(issue["fields"]["summary"])
        pa = patch_attachment(issue["fields"].get("attachment"), vuln)
        if pa:
            patches[issue["key"]] = pa
        desc = todo.parse_description_fields(issue["fields"].get("description"))
        rows.append({
            "key": issue["key"],
            "url": f"{jira_url}/browse/{issue['key']}",
            "resolved_by": done.resolved_by(issue, email),
            "mr": todo.extract_mr_link(issue),
            "vuln_id": vuln,
            "patch": "yes" if issue["key"] in patches else "no",
            "has_patch_file": issue["key"] in patches,
            "patch_att": str((patches.get(issue["key"]) or {}).get("id") or ""),
            "closed_ref": cve_check.referenced_closed_ticket(issue["fields"].get("description")),
            "ecosystem": desc.get("Ecosystem", ""),
            "package": todo.package_name(desc),
            "version": todo.vulnerable_version(desc),
            "status": (issue["fields"].get("status") or {}).get("name", ""),
            "done_at": when.isoformat(),
            **assignment_fields(hist.get(issue["key"]), issue["fields"].get("created") or ""),
            "date": str(when.date()),
        })
    rows.sort(key=lambda r: r["done_at"], reverse=True)
    add_mr_states(rows)
    with _tests_lock:
        DONE_ATTACHMENTS.clear()
        DONE_ATTACHMENTS.update(attachments)
        DONE_PATCH_FILES.clear()
        DONE_PATCH_FILES.update(patches)
        CVE_ROWS["done"] = [r for r in rows if r["closed_ref"]]
        PATCH_META["done"] = {r["key"]: _library_meta(r) for r in rows if r["has_patch_file"]}
    return rows


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("%s\n" % (fmt % args))

    def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode())

    def _host_ok(self) -> bool:
        # Blocks DNS-rebinding and cross-site requests against the localhost server.
        allowed = {f"127.0.0.1:{STATE['port']}", f"localhost:{STATE['port']}"}
        if self.headers.get("Host", "") not in allowed:
            return False
        origin = self.headers.get("Origin")
        return origin is None or urllib.parse.urlparse(origin).netloc in allowed

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden"})
        url = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(url.query)
        project = qs.get("project", [STATE["project"]])[0].strip()
        try:
            if url.path == "/":
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            if url.path.startswith("/fonts/"):
                name = os.path.basename(url.path)  # basename blocks path traversal
                path = os.path.join(HERE, "fonts", name)
                if name.endswith((".woff2", ".css")) and os.path.isfile(path):
                    ctype = "font/woff2" if name.endswith(".woff2") else "text/css"
                    with open(path, "rb") as f:
                        return self._send(200, f.read(), ctype)
                return self._json(404, {"error": "not found"})
            if url.path == "/api/config":
                return self._json(200, {"project": STATE["project"], "gitlab": all(gitlab_settings()), "patches_dir": PATCH_ROOT})
            if url.path == "/api/todo":
                return self._json(200, build_todo(project))
            if url.path == "/api/cvecheck":
                tab = "done" if qs.get("tab", ["todo"])[0] == "done" else "todo"
                with _tests_lock:
                    rows = list(CVE_ROWS[tab])
                return self._json(200, cve_check.check_rows(rows, CVE_CACHE_DIR))
            if url.path == "/api/patch-library":
                return self._json(200, library_state())
            if url.path == "/api/patch":
                result = fetch_patch(qs.get("key", [""])[0])
                return self._json(200, result) if result else self._json(404, {"error": "no patch attached to this ticket"})
            if url.path == "/api/tests":
                return self._json(200, build_tests(qs.get("tab", ["todo"])[0]))
            if url.path == "/api/done":
                days = max(1, min(int(qs.get("days", ["1"])[0]), 90))
                return self._json(200, build_done(project, days))
        except (requests.RequestException, ValueError, SystemExit) as e:
            return self._json(502, {"error": str(e)})
        except Exception as e:  # never leave the browser hanging on an unexpected error
            self.log_message("unexpected error: %r", e)
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden"})
        if self.path not in ("/api/close-mr", "/api/save-patches", "/api/reveal-patch"):
            return self._json(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                raise ValueError("Missing or oversized request body.")
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError("Expected a JSON object.")
            if self.path == "/api/close-mr":
                if not isinstance(body.get("url"), str):
                    raise ValueError('Expected JSON like {"url": "<merge request url>"}.')
                return self._json(200, {"state": close_mr(body["url"])})
            if self.path == "/api/save-patches":
                keys = body.get("keys")
                if not isinstance(keys, list) or not 0 < len(keys) <= 500 or not all(isinstance(k, str) for k in keys):
                    raise ValueError('Expected JSON like {"keys": ["TP-1", ...]} with 1 to 500 keys.')
                return self._json(200, {"root": PATCH_ROOT, "results": save_to_library(list(dict.fromkeys(keys)), body.get("overwrite") is True)})
            if not isinstance(body.get("key"), str):
                raise ValueError('Expected JSON like {"key": "TP-1"}.')
            reveal_in_file_manager(body["key"])
            self._json(200, {"ok": True})
        except (ValueError, requests.RequestException, SystemExit) as e:
            self._json(400, {"error": str(e)})
        except Exception as e:
            self.log_message("unexpected error: %r", e)
            self._json(500, {"error": f"{type(e).__name__}: {e}"})


def main() -> None:
    p = argparse.ArgumentParser(description="Local web UI for Jira To Do / Done tickets.")
    p.add_argument("--project", default="TP", help="Default project key (default: TP)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--patches-dir", default=os.environ.get("PATCH_LIBRARY", patch_library.DEFAULT_ROOT), help="Folder for the local patch library (default: ~/Documents/Patches)")
    p.add_argument("--setup-gitlab", action="store_true", help="Save GitLab URL + token and exit")
    args = p.parse_args()
    if args.setup_gitlab:
        return setup_gitlab()
    _load_merged_cache()
    _load_tests_cache()
    global PATCH_ROOT
    PATCH_ROOT = os.path.abspath(os.path.expanduser(args.patches_dir))
    STATE.update(project=args.project, port=args.port)
    print(f"Serving on http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
