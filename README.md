# Jira Ticket Console

A small local website for your Jira vulnerability tickets.

- **To Do tab:** your open tickets with vulnerability ID, ecosystem, package, version, patch status and MR link.
- **Done tab:** recently resolved tickets, grouped by day, with who resolved them and the ticket status.
- **Test reports (To Do):** a Tests column that reads each ticket's report attachments and shows unit, integration, security and build results at a glance. Click it to expand the details.
- **Assignment history:** the Assigned column shows when a ticket was last assigned to you and **who** assigned it. Click it to see the whole history: every assignment, unassignment and move, by whom and when, including changes between other people. Takeovers are spelled out ("You took it over from Jemin James", "Cyril took it over from Jemin James"), and the cell shows "took over from …" when you took the ticket from someone. A badge on the cell counts the changes. It is on both the To Do and Done tabs.
- **Close MR button:** closes a GitLab merge request from the page. It only shows for MRs that are still open.
- **How it works button:** a built-in guide in the top bar. It shows a ticket's journey step by step, what each Outcome chip means and what to do (with your live counts), how the patch library works, and what happens behind the scenes. See also [ARCHITECTURE.md](ARCHITECTURE.md) for developers.
- **Filters and export:** filter by ecosystem or search text, and export the current view to a `.txt` file.

It runs on your own machine and only listens on `localhost`. Your tokens stay on the server and are never sent to the browser.

## 1. Prerequisites

- Python 3.10 or newer (`python3 --version`)
- A Jira Cloud account with access to the project
- (Optional, only for **Close MR**) a GitLab account with Developer role or higher on the MR projects

## 2. Install

```bash
git clone https://github.com/subeesh7558/jira-ticket-console.git
cd jira-ticket-console
python3 -m pip install -r requirements.txt
```

## 3. One-time setup

### Jira credentials

Create an API token at <https://id.atlassian.com/manage-profile/security/api-tokens>, then run:

```bash
python3 get_todo_tickets.py --setup
```

It asks for your Jira URL (for example `https://yourcompany.atlassian.net`), your Jira email and the API token.

### GitLab token (only needed for Close MR)

1. In GitLab, go to **Preferences → Access tokens → Add new token**.
2. Give it the **`api`** scope and an expiry date.
3. Run:

```bash
python3 app.py --setup-gitlab
```

Enter your GitLab URL (for example `https://gitlab.com`) and paste the token. The input is hidden.

Both are saved to `~/.config/jira-pull-script/config`, readable only by you. Nothing is stored in the project folder. Without the GitLab token, the site still works and the Close MR button is hidden.

You can also use environment variables instead of the config file: `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `GITLAB_URL`, `GITLAB_TOKEN`.

## 4. Run

```bash
python3 app.py
```

Open <http://127.0.0.1:8765>.

Options:

| Option | Default | Meaning |
|--------|---------|---------|
| `--project` | `TP` | Jira project key to load |
| `--port` | `8765` | Port to listen on |

Stop it with `Ctrl+C`. After you change any `.py` file, stop and start it again.

## 5. Using the page

- **Tabs:** switch between To Do and Done. The Done tab has a **Days** box for how far back to look (1 = today only).
- **Project:** change the project key in the top bar and the page reloads.
- **Ecosystem and search:** narrow down the table. The export uses whatever you are currently looking at.
- **Export TXT:** downloads the visible rows (without the MR link) as a text file.
- **Close MR:** asks you to confirm, then closes the merge request in GitLab without merging it. It does not change the Jira ticket. A closed MR can be reopened in GitLab.

MR states (open, merged, closed) are looked up in GitLab and cached. Merged MRs are remembered in `~/.config/jira-pull-script/mr_state_cache.json`. Delete that file to clear it.

## Test reports

The To Do tab reads the report files that the patch pipeline attaches to each ticket (`reports_json_validation_summary.json`, `reports_json_auto_merge_decision.json` and the "before" unit and integration results) and summarises them. Nothing is sent anywhere. The files are parsed locally.

The Tests column shows `Unit`, `Integ` (before → after the patch), `Sec` and `Build`, each as:

| Symbol | Meaning |
|--------|---------|
| ✓ | passed |
| ✗ | failed |
| ! | could not run (infrastructure error or inconclusive) |
| – | not run, or not applicable (for example integration tests disabled for that package) |

Click a ticket's chips to see test counts, regression status, the other checks and the auto-merge decision. Use the **Tests** and **Blocked by** filters to narrow the list.

The first load downloads the report files in the background (about 40 seconds for 40 tickets). The table appears straight away and the Tests column fills in. Results are cached in `~/.config/jira-pull-script/test_reports_cache.json`, so later loads are instant. Reports that change (a rerun uploads new files) are picked up automatically.

## "Higher version" tickets: is the CVE already fixed?

Some tickets say *"This ticket is opened for higher version than the closed ticket TP-123"*. For those, the Vulnerability cell (To Do) or Ticket cell (Done) shows a link to the closed ticket and a small verdict chip:

| Chip | Meaning |
|------|---------|
| ✓ Fixed in 1.2-3 / ✓ Not affected | The distro already fixed it (or was never affected) in this release |
| Fixed only in newer Alpine 3.21 | Not fixed in this release, but fixed in a newer one. Old releases are often end-of-life and never get the backport. |
| ✗ Not fixed yet | The distro knows the CVE and lists it as open |
| Not listed / No data | The distro data does not mention it, or there is no data source for that ecosystem. This is **not** the same as safe. |

Click a chip to open the distro's own page for that CVE; hover it for the details. In **Show** you can pick *Higher-version tickets* or *CVE already fixed*.

The answer comes from the distro's public security data (Alpine's `secdb.alpinelinux.org` and Debian's security tracker), downloaded as whole files and cached for 6 hours in `~/.config/jira-pull-script/cve_sources/`. Nothing about your tickets is sent anywhere. Only Alpine and Debian tickets are covered for now.

## Outcome column (the pipeline's final report)

Each ticket's `reports_json_final_report.json` is the pipeline's own conclusion, so the **Outcome** column (To Do and Done) turns it into "what do I do next". Click the chip for the recommendation, severity and CVSS, the fixed-in version, patch source, complexity and backport notes, retries and what evidence is missing.

| Chip | Meaning |
|------|---------|
| Review & merge | The report says ready for deployment and an MR is open. A person still reviews the MR before merging. |
| MR open · review carefully | An MR exists, but the report says it is **not** ready (usually: no unit or integration proof after the patch, or the security or drop-in gate failed) |
| Patch generated · no MR yet | A patch exists but no MR is linked on the ticket |
| No action · already fixed | The version or distro already has the fix. Nothing to merge. |
| Blocked / Patching failed / No fix available / No new insight | Nothing to merge yet. Click for the reason. |
| Merged | The MR is already merged |

A small badge shows the severity. Use the **Outcome** filter, or **Show → Ready to merge**, to narrow the list. Free-text failure messages in the report are never displayed, because they can quote credentials.

## Patch library (for Claude, Cursor and you)

Instead of downloading a patch from Jira every time, save it once into a folder on your computer with a fixed layout. By default that folder is `~/Documents/Patches` (change it with `python3 app.py --patches-dir /some/folder`).

```
~/Documents/Patches/
  AGENTS.md, CLAUDE.md      tell an AI assistant how to use the folder
  patches.json              index of everything saved, by CVE and by ticket
  maven/com.google.guava__guava/32.1.2-jre/CVE-2026-102554/
      CVE-2026-102554.patch the patch, byte for byte as attached to the ticket
      info.json             ticket link, merge request, SHA-256, when it was saved
```

- **Save one:** click **View** on a ticket, then **Save to library**. A green ✓ appears next to View. A yellow ↻ means Jira has a newer patch than your saved copy.
- **Save many:** the **Save patches** button in the top bar saves every patch in the current view (filter to a package and version first).
- **Copy prompt:** in the patch viewer. It saves the patch if needed and copies a ready-made instruction with the full path, for example *"Apply the patch at /Users/you/Documents/Patches/.../CVE-2026-102554.patch to com.google.guava:guava 32.1.2-jre (CVE-2026-102554)... do not download anything from Jira"*. Paste it into Claude or Cursor.
- **Show in folder:** reveals the saved file in Finder.
- **Find from a terminal:** `python3 patch_library.py find CVE-2026-102554 --package guava --version 32.1.2-jre`.

Folder names replace `/` and `:` with `__` (`com.google.guava:guava` becomes `com.google.guava__guava`). For OS packages the version folder is the distro release (`alpine/nginx/3.15/`). If a ticket's package or version changes, the old copy is removed so there is never a stale twin. Patches are internal files: keep this folder out of any public repository.

## 6. Command-line scripts

The original scripts still work and write text files:

```bash
python3 get_todo_tickets.py --project TP        # writes issues.txt
python3 get_done_tickets.py --project TP 3      # last 3 days, writes done_issues.txt
```

## 7. Troubleshooting

| Problem | What to check |
|---------|---------------|
| `Missing credential(s)` | Run `python3 get_todo_tickets.py --setup` |
| Page shows an error loading tickets | Wrong Jira URL, email or token, or no access to the project |
| No **Close MR** buttons | Run `python3 app.py --setup-gitlab`, then restart the app |
| Close MR fails with 401 or 403 | Token expired, missing the `api` scope, or your role on that project is too low |
| Page looks unchanged after an update | Restart the app and hard-refresh the browser (Cmd+Shift+R) |
| Done tab is slow | Use fewer days. Each ticket needs its own Jira history lookup |
| `Address already in use` | Another copy is running. Stop it, or use `--port 8766` |

## 8. Files

| File | Purpose |
|------|---------|
| `app.py` | Local server and API (Jira, GitLab) |
| `cve_check.py` | Looks a CVE up in Alpine / Debian security data (with unit tests in `test_cve_check.py`) |
| `patch_library.py` | The local patch library: folder layout, index and lookup (with unit tests in `test_patch_library.py`) |
| `report_summary.py` | Turns the report attachments into a test summary (with unit tests in `test_report_summary.py`) |
| `index.html` | The web page |
| `fonts/` | Self-hosted fonts, so the page works offline |
| `get_todo_tickets.py`, `get_done_tickets.py` | Fetch and parse code, also usable as command-line scripts |
| `requirements.txt` | Python dependencies |

## Security notes

- Never commit tokens. They live in `~/.config/jira-pull-script/`, outside this folder.
- The server rejects requests whose `Host` or `Origin` is not localhost.
- The GitLab token is only ever sent to the GitLab host you configured, never to a host taken from a Jira comment.
