# Jira Ticket Console

A small local website for your Jira vulnerability tickets.

- **To Do tab:** your open tickets with vulnerability ID, ecosystem, package, version, patch status and MR link.
- **Done tab:** recently resolved tickets, grouped by day, with who resolved them and the ticket status.
- **Test reports (To Do):** a Tests column that reads each ticket's report attachments and shows unit, integration, security and build results at a glance. Click it to expand the details.
- **Close MR button:** closes a GitLab merge request from the page. It only shows for MRs that are still open.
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
| `report_summary.py` | Turns the report attachments into a test summary (with unit tests in `test_report_summary.py`) |
| `index.html` | The web page |
| `fonts/` | Self-hosted fonts, so the page works offline |
| `get_todo_tickets.py`, `get_done_tickets.py` | Fetch and parse code, also usable as command-line scripts |
| `requirements.txt` | Python dependencies |

## Security notes

- Never commit tokens. They live in `~/.config/jira-pull-script/`, outside this folder.
- The server rejects requests whose `Host` or `Origin` is not localhost.
- The GitLab token is only ever sent to the GitLab host you configured, never to a host taken from a Jira comment.
