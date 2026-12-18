# How the Ticket Console works

One page. For what the app does, see [README.md](README.md).

## The big picture

```
 Browser (index.html)  ──►  app.py (localhost only)  ──►  Jira        tickets, attachments, history
   one file, plain JS        stdlib HTTP server    ──►  GitLab      MR state, Close MR
                                    │               ──►  Alpine / Debian security data (CVE check)
                                    ▼
                       ~/.config/jira-pull-script/   credentials + caches
                       ~/Documents/Patches/          the patch library
```

The browser never sees a token. It asks `app.py`, which calls Jira and GitLab. Requests whose `Host` or `Origin` is not localhost get a 403.

## Files

| File | Job | Depends on |
|---|---|---|
| `app.py` | HTTP server, routes, building the To Do and Done rows, MR state, caches | all modules below |
| `get_todo_tickets.py`, `get_done_tickets.py` | Jira search, comments, change history, credentials, parsing a ticket's text. Also command-line scripts. | `requests` |
| `assignment_log.py` | Pure function: a ticket's change history in, every assignment, unassignment and move out. No network. | nothing |
| `report_summary.py` | Pure function: the report JSON files in, one small summary out (tests, checks, pipeline outcome). No network. | nothing |
| `cve_check.py` | "Is this CVE already fixed in that distro release?" from Alpine and Debian data | `requests` |
| `patch_library.py` | Folder layout, saving, index, lookup, notes for AI assistants. No network. | nothing |
| `index.html` | The whole page: markup, CSS, JavaScript | `/api/*` |

`report_summary.py` and `patch_library.py` are deliberately free of network and Jira code, so they are easy to test (`python3 -m unittest`).

## Routes (all on 127.0.0.1)

| Route | Does |
|---|---|
| `GET /api/config` | Project key, whether GitLab is set up, the patch library folder |
| `GET /api/todo`, `/api/done` | The ticket rows for each tab |
| `GET /api/tests?tab=` | Test and outcome summaries, loaded in the background after the table |
| `GET /api/cvecheck?tab=` | CVE-already-fixed verdicts for "higher version" tickets |
| `GET /api/patch?key=` | A patch's text for the viewer (1 MB cap) |
| `GET /api/patch-library` | What is saved, so rows can show Saved ✓ or Update ↻ |
| `POST /api/save-patches` | Download patches from Jira into the library |
| `POST /api/reveal-patch` | Show a saved patch in Finder |
| `POST /api/close-mr` | Close a GitLab MR (never merges) |

## What happens on a page load

1. `/api/todo` searches Jira, reads each ticket's text for CVE, package, version and MR link, and fills in MR states (cached).
2. The table appears straight away.
3. In the background, `/api/tests` downloads each ticket's report files, runs `report_summary.summarize()`, and the Tests and Outcome columns fill in.
4. `/api/patch-library` and `/api/cvecheck` add the Saved marks and the CVE chips.

## The report files

| Attachment | Used for |
|---|---|
| `reports_json_final_report.json` | **Outcome** column: verdict, severity, fix version, recommendation. Also the unit-test fallback. |
| `reports_json_validation_summary.json`, `reports_json_auto_merge_decision.json` | Tests column and the merge decision |
| `reports_json_unit_before_result.json`, `reports_json_integration_before_result.json` | Before-patch test results |
| `patches_<CVE>.patch` | The patch viewer and the library |

Every lookup tolerates missing fields. Free-text failure messages are never shown, and key-like text is blanked.

## Caches (in `~/.config/jira-pull-script/`)

| File | Holds | Lifetime |
|---|---|---|
| `mr_state_cache.json` | MR states | merged forever, closed 1 hour, open 60 seconds |
| `test_reports_cache.json` | Report summaries | until the attachment changes (and until `report_summary.VERSION` is bumped) |
| `changelog_cache.json` | Last status change per Done ticket | until the ticket is updated |
| `assignment_cache.json` | Each ticket's assignment history | until the ticket is updated |
| `cve_sources/` | Alpine and Debian data files | 6 hours |

Deleting any of them is safe. They are rebuilt.

## The patch library

`<root>/<ecosystem>/<package>/<version>/<CVE>/<CVE>.patch` plus `info.json`, with `patches.json` and `AGENTS.md` at the top. Rules that keep it unambiguous:

- One CVE, package and version has one folder and one patch.
- Ecosystem and package names are lower-cased, and `/` and `:` become `__`.
- A ticket with no CVE, ecosystem, package or version is not saved.
- A different ticket with a different patch for the same folder is a conflict: nothing is overwritten until you confirm.
- If a ticket's package or version changes, the old copy is removed.

## Where to change things

| To change... | Look at |
|---|---|
| How a report is read, a new check or a new outcome field | `report_summary.py` (bump `VERSION`), then `outcomeOf()` in `index.html` |
| What the Outcome chip says | `outcomeOf()` in `index.html` |
| A new column or filter | `renderTodo()` and `renderDone()`, the filter markup, `SELECTS` |
| A new distro for the CVE check | `cve_check.py` |
| Where or how patches are stored | `patch_library.py` |
| A new Jira field | `FIELDS` in the two `get_*_tickets.py` files, then `build_todo()` or `build_done()` in `app.py` |

## Known weak spots

- `index.html` is one large file. The sections inside it are marked with `/* ---------- name ---------- */` comments.
- The report file formats are owned by the pipeline, not by this app. When they change, `report_summary.py` is the part to update.
- Only Alpine and Debian are covered by the CVE check.
