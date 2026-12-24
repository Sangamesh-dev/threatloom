# Architecture

ThreatLoom turns raw honeypot logs into a static website that shows which attack scripts and artefacts are shared, and why each link was made. The diagram is in the [README](../README.md#how-it-works). The reasons behind the main choices are in [docs/adr](adr/0001-rules-instead-of-machine-learning.md).

## The trust boundary

There are two sides, and one file crosses between them.

| Side | What it holds | Where it lives |
|---|---|---|
| Hostile | Raw logs and two DuckDB files. These still hold real hosts, keys and file hashes. | The owner's computer only. Git ignores all of `data/`. |
| Public | A static website built from one approved export | GitHub Pages |

Two things must happen before the export crosses:

1. **It passes two leak checks.** The first allows only fixed texts, counts, made-up IDs and words the owner approved one by one. The second looks for every real artefact value, and for anything shaped like one (9 patterns). One hit stops the export.
2. **The owner approves that exact file.** The approval is its SHA-256. If one byte changes, the site won't build until it is approved again.

The website is scanned again after it is built.

## The parts

| Step | Code | What it does |
|---|---|---|
| Read | `threatloom/events.py` | Checks every log line against a strict format and size limits. A rejected line is recorded as a file name, line number and reason, never as text. |
| Join | `threatloom/sessions.py` | Turns each session's commands into one script. Sessions cut in two at midnight are joined. |
| Mask | `threatloom/masking.py` | Replaces addresses, links, file names, keys and common ways of passing a password with labels, and lists the artefacts it found. It has [known gaps](#known-masking-gaps). |
| Store | `threatloom/store.py` | Writes one DuckDB file. Source IPs, sensors and sessions become keyed hashes. |
| Compare scripts | `threatloom/tooling.py` | Scripts at least 80% alike share a tooling cluster. A chain of steps, each at least 70% alike, makes a script family. |
| Find shared evidence | `threatloom/evidence.py` | Keeps hosts, files and SSH keys used by two or more IPs. Anything used by more than 1% of all IPs is common and never links. |
| Group evidence | `threatloom/groups.py` | Joins two pieces only if they are different kinds, at least 2 IPs used both, and those IPs are at least half of the ones that used the rarer piece. |
| Evaluate | `tools/evaluate.py` | Scores the locked review answers and writes [EVALUATION.md](EVALUATION.md). |
| Export | `tools/export.py` | Writes the public file and runs both leak checks. |
| Build the site | `tools/build_site.py` | Turns the approved file into plain HTML. |

Script families and artefact groups never touch each other. Similar scripts can't join two artefact groups, and a shared file can't join two families.

## The data

One public dataset: 160 Cowrie sensors, 52 daily files, 27 Jun to 17 Aug 2025.

| Measure | Count |
|---|---|
| Log events | 211,706,969 |
| Lines rejected | 0 |
| Sessions with commands | 3,335,572 |
| Script templates, after masking | 1,514 |
| Source IPs that typed commands | 21,747 |
| Source IPs that ran a script another IP also ran | 21,614 |
| Rare pieces of shared evidence | 295: 189 hosts, 104 files and 2 SSH keys |

## What it costs to run

Reading the full dataset took 14.8 minutes with four workers. Peak memory was 2.25 GB, and the database is 142.4 MB.

| Step | Time | Peak memory | Database |
|---|---|---|---|
| Linking | 5.4 seconds | 1.38 GB | 30.4 MB |

## Threats, and what stops them

Everything in a log was typed by an attacker, so it is treated as data and never as instructions.

| Threat | What stops it | Tests |
|---|---|---|
| Huge or broken input | 1 MB per line, 65,536 characters per command, and a stop after 100,000 rejected lines in one file | `tests/test_events.py` |
| A zip that writes outside its folder | Zips are read in place and never extracted | `tests/test_events.py` |
| Text built to stall the masking rules | Each rule is timed against hostile text | `tests/test_masking.py` |
| Raw values in errors or test output | Messages carry a type and a place, never the content | `tests/test_cli.py` |
| False sessions planted to join two groups | The three rules under "Group evidence", plus a check for groups held together by a single link | `tests/test_false_links.py` |
| A real value in the public file | The two leak checks and the approval above | `tests/test_export.py` |
| Attacker text running in a visitor's browser | Every value is escaped, and a strict content security policy allows only the site's own files | `tests/test_site.py`, `tests/test_browser.py` |

Someone with enough IPs can still make two groups merge, or split one by flooding the logs. The [known limits](EVALUATION.md#known-limits) say so.

IDs in the databases need care too. The ones for shared artefacts are plain hashes, so an IP address could be worked out from them. They count as raw data, and the export uses made-up IDs such as G003 instead.

## Known masking gaps

Common ways of passing a password are masked, but not all. I searched every original command in this data for the known gaps, and found no readable password in any of them.

| Not masked | In this data |
|---|---|
| A plain password after `useradd -p` | 25,661 sessions use `useradd -p`, but always with a masked password or a variable |
| `mysql -p` and `wget --password` | None |
| `printf` piped into `chpasswd`, and `echo` piped into it through `sudo` or a full path | None |
| A password written in two parts and piped into `sudo -S` | None |

There can be others I don't know about. That is why the export also hides every unusual word I haven't approved.

A download host written without `http://` or similar isn't counted as evidence, unless it is an IP address. In this data, 8 sessions name one after `tftp` or `ftpget`. Each also has it in a full link, so it was counted.

## Not done yet

- A third, stronger kind of claim. It returns only if new data gives 20 or more independent groups. This data has 18.
- A live honeypot. It is planned, not deployed. It would have no outbound access, and would be patched by rebuilding it.
- Keeping the good lines of a flooded log. Today a file with more than 100,000 bad lines stops the run, which on a live sensor would let an attacker hide activity.
- The [known masking gaps](#known-masking-gaps), including a password written in two parts and piped into `sudo -S`.
- Two ideas for the Explore page, neither approved: a Timeline view, and PNG and SVG export of a graph.
