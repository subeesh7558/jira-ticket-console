"""Is the CVE of a "higher version than the closed ticket TP-123" ticket already fixed in that distro release?

The answer comes from the distro's own public security data, downloaded as a whole file, so nothing
about your tickets is sent anywhere (only the release name appears in the URL):

    Alpine  https://secdb.alpinelinux.org/v<release>/{main,community}.json
    Debian  https://security-tracker.debian.org/tracker/data/json

A verdict is one of:
    fixed        the distro lists a fix for the CVE (``fixed_in`` is the package version)
    not_affected the distro says this release was never affected
    fixed_newer  not fixed in this release, but fixed in a newer one (``fixed_release``, ``fixed_in``)
    vulnerable   the distro knows the CVE and has not fixed it yet
    not_listed   the distro data does not mention this CVE for this package (not the same as safe)
    unsupported  no data source for this ecosystem
"""

from __future__ import annotations

import gzip
import json
import os
import re
import stat
import threading
import time

import requests

PHRASE = re.compile(r"higher version than the closed ticket\s+([A-Za-z][A-Za-z0-9]*-\d+)", re.I)
SOURCE_TTL = 6 * 3600                      # distro data is re-downloaded after 6 hours
MAX_SOURCE_BYTES = 80_000_000               # downloaded size (Debian's tracker is ~17 MB compressed)
MAX_UNPACKED_BYTES = 600_000_000
DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
DEBIAN_RELEASES = {"9": "stretch", "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky"}
DEBIAN_NAMES = set(DEBIAN_RELEASES.values()) | {"sid"}

_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Reading the ticket
# ---------------------------------------------------------------------------

def adf_text(node) -> str:
    """Plain text of a Jira ADF document (tolerant of any shape)."""
    if not isinstance(node, dict):
        return ""
    own = node.get("text", "") if node.get("type") == "text" and isinstance(node.get("text"), str) else ""
    kids = node.get("content")
    inner = "".join(adf_text(c) for c in kids) if isinstance(kids, list) else ""
    return own + inner + ("\n" if node.get("type") in ("paragraph", "heading", "listItem") else "")


def referenced_closed_ticket(description) -> str | None:
    """Key of the closed ticket named in "opened for higher version than the closed ticket TP-123", else None."""
    m = PHRASE.search(adf_text(description) if isinstance(description, dict) else str(description or ""))
    return m.group(1).upper() if m else None


# ---------------------------------------------------------------------------
# Verdicts from already-downloaded data (pure functions, unit tested)
# ---------------------------------------------------------------------------

def alpine_verdict(packages: list, pkg: str, cve: str) -> dict:
    """`packages` is the "packages" list of one or more Alpine secdb files."""
    fixed, seen = [], False
    for entry in packages if isinstance(packages, list) else []:
        p = entry.get("pkg") if isinstance(entry, dict) else None
        if not isinstance(p, dict) or p.get("name") != pkg:
            continue
        seen = True
        for ver, cves in (p.get("secfixes") or {}).items():
            if isinstance(cves, list) and cve in cves:
                if ver == "0":
                    return {"verdict": "not_affected", "detail": "Alpine lists this release as never affected"}
                fixed.append(ver)
    if fixed:
        return {"verdict": "fixed", "fixed_in": fixed[0], "detail": f"Fixed in {pkg} {fixed[0]}"}
    return {"verdict": "not_listed", "detail": "Alpine's data does not list this CVE for the package" if seen else "Package not found in Alpine's data for this release"}


def debian_verdict(entry, release: str, pkg: str, cve: str) -> dict:
    """`entry` is the tracker data for one source package (``data[pkg]``), or None."""
    info = entry.get(cve) if isinstance(entry, dict) else None
    rel = ((info or {}).get("releases") or {}).get(release) if isinstance(info, dict) else None
    if not isinstance(rel, dict):
        order = list(DEBIAN_RELEASES.values()) + ["sid"]
        later = order[order.index(release) + 1:] if release in order else []
        for name in later:
            r2 = ((info or {}).get("releases") or {}).get(name) if isinstance(info, dict) else None
            if isinstance(r2, dict) and r2.get("status") == "resolved" and str(r2.get("fixed_version") or "0") != "0":
                return {"verdict": "fixed_newer", "fixed_release": name, "fixed_in": str(r2["fixed_version"]),
                        "detail": f"Not listed for Debian {release}. Fixed in newer Debian {name} ({pkg} {r2['fixed_version']})."}
        return {"verdict": "not_listed", "detail": "Debian's tracker does not list this CVE for the package in this release"}
    status, fixed = rel.get("status"), str(rel.get("fixed_version") or "")
    if status == "resolved":
        if fixed in ("", "0"):
            return {"verdict": "not_affected", "detail": "Debian says this release is not affected"}
        return {"verdict": "fixed", "fixed_in": fixed, "detail": f"Fixed in {pkg} {fixed}"}
    if status == "open":
        return {"verdict": "vulnerable", "detail": "Debian lists it as open (not fixed yet)" + (f", urgency {rel['urgency']}" if rel.get("urgency") else "")}
    return {"verdict": "not_listed", "detail": f"Debian status: {status or 'undetermined'}"}


def source_link(ecosystem: str, cve: str) -> str:
    return {"alpine": f"https://security.alpinelinux.org/vuln/{cve}", "debian": f"https://security-tracker.debian.org/tracker/{cve}"}.get(ecosystem, "")


# ---------------------------------------------------------------------------
# Downloading the data (cached on disk)
# ---------------------------------------------------------------------------

def _fresh(path: str) -> bool:
    try:
        return time.time() - os.path.getmtime(path) < SOURCE_TTL
    except OSError:
        return False


def _read_meta(path: str) -> str | None:
    try:
        with open(path + ".meta") as f:
            return json.load(f).get("last_modified")
    except (OSError, ValueError, AttributeError):
        return None


def _download(url: str, path: str) -> tuple[bytes | None, str | None]:
    """(body, Last-Modified header). Reuses the file if recent; a stale copy is used if the network fails."""
    def cached():
        try:
            with open(path, "rb") as f:
                return f.read(), _read_meta(path)
        except OSError:
            return None, None
    if _fresh(path) and os.path.exists(path + ".meta"):     # a copy saved without its date is downloaded again
        return cached()
    try:
        r = requests.get(url, timeout=120, stream=True)
        r.raise_for_status()
        body = r.raw.read(MAX_SOURCE_BYTES + 1, decode_content=True)
        modified = r.headers.get("Last-Modified")
        r.close()
        if len(body) > MAX_SOURCE_BYTES:
            return None, None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        for target, data, mode in ((path, body, "wb"), (path + ".meta", json.dumps({"last_modified": modified}).encode(), "wb")):
            tmp = target + ".tmp"
            with open(tmp, mode) as f:
                f.write(data)
            os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
            os.replace(tmp, target)
        return body, modified
    except (requests.RequestException, OSError):
        return cached()


def alpine_packages(release: str, cache_dir: str) -> tuple[list | None, str | None]:
    """(packages of main+community, Last-Modified of the newest file) for one Alpine release such as "3.15" or "edge"."""
    if not re.fullmatch(r"\d+\.\d+|edge", release):
        return None, None                                      # anything unexpected: no data source
    out, modified = [], None
    for repo in ("main", "community"):
        body, mod = _download(f"https://secdb.alpinelinux.org/v{release}/{repo}.json" if release != "edge" else f"https://secdb.alpinelinux.org/edge/{repo}.json",
                              os.path.join(cache_dir, f"alpine-{release}-{repo}.json"))
        try:
            if body:
                out.extend(json.loads(body).get("packages", []))
                modified = max(filter(None, [modified, mod]), default=None, key=_http_time)
        except (ValueError, AttributeError):
            pass
    return (out or None), modified


def _http_time(value: str) -> float:
    from email.utils import parsedate_to_datetime
    try:
        return parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError):
        return 0.0


def alpine_releases(cache_dir: str) -> list[str]:
    """Release numbers Alpine publishes security data for, oldest first (plus "edge" last)."""
    body, _ = _download("https://secdb.alpinelinux.org/", os.path.join(cache_dir, "alpine-index.html"))
    text = body.decode("utf-8", "replace") if body else ""
    nums = sorted({m for m in re.findall(r'href="v(\d+\.\d+)/"', text)}, key=lambda v: tuple(int(x) for x in v.split(".")))
    return nums + (["edge"] if 'href="edge/"' in text else [])


def debian_release_name(release: str) -> str | None:
    r = str(release).strip().lower()
    return DEBIAN_RELEASES.get(r) or (r if r in DEBIAN_NAMES else None)


def debian_blob(cache_dir: str) -> bytes | None:
    """The whole tracker file (about 100 MB of JSON once unpacked). It is never parsed in full, see debian_entries."""
    path = os.path.join(cache_dir, "debian-tracker.json.gz")
    if _fresh(path) and os.path.exists(path + ".meta"):
        body = open(path, "rb").read()
    else:
        try:
            r = requests.get(DEBIAN_URL, timeout=180, stream=True, headers={"Accept-Encoding": "gzip"})
            r.raise_for_status()
            body = r.raw.read(MAX_SOURCE_BYTES + 1, decode_content=False)
            gz = (r.headers.get("Content-Encoding") or "").lower() == "gzip"
            r.close()
            if len(body) > MAX_SOURCE_BYTES:
                return None
            if not gz:
                body = gzip.compress(body)                    # always store it compressed
            os.makedirs(cache_dir, exist_ok=True)
            for target, data in ((path, body), (path + ".meta", b"{}")):
                tmp = target + ".tmp"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
                os.replace(tmp, target)
        except (requests.RequestException, OSError):
            try:
                body = open(path, "rb").read()
            except OSError:
                return None
    try:
        with gzip.GzipFile(fileobj=__import__("io").BytesIO(body)) as g:
            blob = g.read(MAX_UNPACKED_BYTES + 1)
        return blob if len(blob) <= MAX_UNPACKED_BYTES else None
    except (OSError, EOFError):
        return None


_TOKENS = re.compile(rb'"|\\.|[{}]', re.S)     # a quote, an escaped pair such as \" or \\, or a brace


def _object_end(blob: bytes, start: int) -> int:
    """Index just past the JSON object that opens at blob[start] == b"{", or -1."""
    depth, in_str = 0, False
    for m in _TOKENS.finditer(blob, start):
        c = m.group()
        if c == b'"':
            in_str = not in_str
        elif in_str or len(c) == 2:
            continue                                          # text inside a string, or an escape outside one
        elif c == b"{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return m.end()
    return -1


def debian_entries(blob: bytes, names: set[str]) -> dict[str, dict]:
    """data[name] for each wanted source package, found inside the raw JSON without parsing the rest of it."""
    out: dict[str, dict] = {}
    for name in names:
        needle = json.dumps(name).encode() + b":{"
        pos = blob.find(needle)
        while pos != -1:
            before = blob[pos - 1:pos]
            after = blob[pos + len(needle):pos + len(needle) + 5]
            if before in (b"{", b",") and after[:1] == b'"' and (after[1:5] in (b"CVE-", b"TEMP")):
                end = _object_end(blob, pos + len(needle) - 1)
                if end != -1:
                    try:
                        out[name] = json.loads(blob[pos + len(needle) - 1:end])
                    except ValueError:
                        pass
                break
            pos = blob.find(needle, pos + 1)
    return out


# ---------------------------------------------------------------------------
# Batch check
# ---------------------------------------------------------------------------

def _updated(modified: str | None) -> str:
    from email.utils import parsedate_to_datetime
    try:
        return parsedate_to_datetime(modified).strftime("%b %Y")
    except (TypeError, ValueError):
        return ""


def _alpine_newer(res: dict, rel: str, modified: str | None, pkg: str, cve: str, cache_dir: str, loaded: dict) -> dict:
    """The CVE is not in this release's data: say when that data was last updated, and look for a fix in newer releases."""
    when = _updated(modified)
    note = f"Alpine {rel}'s security data" + (f" was last updated {when} and" if when else "") + " does not list this CVE"
    try:
        mine = tuple(int(x) for x in rel.split("."))
    except ValueError:
        return res
    for newer in alpine_releases(cache_dir):
        if newer == "edge" or tuple(int(x) for x in newer.split(".")) <= mine:
            continue
        with _lock:
            if newer not in loaded:
                loaded[newer] = alpine_packages(newer, cache_dir)
        pk, _ = loaded[newer]
        hit = alpine_verdict(pk, pkg, cve) if pk else None
        if hit and hit["verdict"] == "fixed":
            return {"verdict": "fixed_newer", "fixed_release": newer, "fixed_in": hit["fixed_in"],
                    "detail": f"{note}. Fixed in newer Alpine {newer} ({pkg} {hit['fixed_in']})."}
    return {**res, "detail": note + "." + (" The package is not in this release's data." if "not found" in res["detail"] else "")}


def check_rows(rows: list[dict], cache_dir: str) -> dict[str, dict]:
    """rows need key, ecosystem, package, version (distro release), vuln_id. Returns key -> verdict dict."""
    out: dict[str, dict] = {}
    alpine: dict[str, list | None] = {}
    wanted = {str(r.get("package")) for r in rows if str(r.get("ecosystem") or "").lower() == "debian" and r.get("package")}
    debian: dict[str, dict] | None = None
    if wanted:
        blob = debian_blob(cache_dir)
        debian = debian_entries(blob, wanted) if blob else None
        del blob
    for r in rows:
        eco, pkg, rel, cve = (str(r.get(k) or "") for k in ("ecosystem", "package", "version", "vuln_id"))
        eco = eco.lower()
        if not cve.upper().startswith("CVE-") or not pkg:
            out[r["key"]] = {"verdict": "unsupported", "detail": "No CVE id to look up"}
            continue
        if eco == "alpine":
            with _lock:
                if rel not in alpine:
                    alpine[rel] = alpine_packages(rel, cache_dir)
            pk, modified = alpine[rel]
            if pk is None:
                res = {"verdict": "unsupported", "detail": f"No Alpine data for release {rel or '?'}"}
            else:
                res = alpine_verdict(pk, pkg, cve)
                if res["verdict"] == "not_listed":
                    res = _alpine_newer(res, rel, modified, pkg, cve, cache_dir, alpine)
        elif eco == "debian":
            name = debian_release_name(rel)
            if not name:
                res = {"verdict": "unsupported", "detail": f"Unknown Debian release {rel or '?'}"}
            elif debian is None:
                res = {"verdict": "unsupported", "detail": "Couldn't download Debian's security data"}
            else:
                res = debian_verdict(debian.get(pkg), name, pkg, cve)
        else:
            res = {"verdict": "unsupported", "detail": f"No data source for {eco or 'this ecosystem'}"}
        out[r["key"]] = {**res, "cve": cve, "link": source_link(eco, cve), "source": eco}
    return out
