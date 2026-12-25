

https://github.com/user-attachments/assets/aec21669-4417-4af3-a466-aa8c4cc70fa3

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/threatloom-logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/threatloom-logo-light.svg">
  <img src="docs/brand/threatloom-logo-light.svg" alt="ThreatLoom" width="420">
</picture>

**Finds attack scripts shared by different machines in SSH honeypot logs. Every link shows its evidence.**

[![Licence: MIT](https://img.shields.io/badge/license-MIT-3A404B)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3A404B)](requirements.txt)
[![CI](https://github.com/Sangamesh-dev/threatloom/actions/workflows/ci.yml/badge.svg)](https://github.com/Sangamesh-dev/threatloom/actions/workflows/ci.yml)
[![Pages](https://github.com/Sangamesh-dev/threatloom/actions/workflows/pages.yml/badge.svg)](https://github.com/Sangamesh-dev/threatloom/actions/workflows/pages.yml)

[Live demo][live] ·
[Results](#results) ·
[How it works](#how-it-works) ·
[Quickstart](#quickstart) ·
[Evaluation](docs/EVALUATION.md) ·
[Security](#security)

</div>

ThreatLoom reads the logs of Cowrie honeypots, which are fake SSH servers set up to be attacked. It groups similar scripts, finds the rare hosts, files and SSH keys that sessions share, and tells you why each link was made.

## Demo

<a href="https://sangamesh-dev.github.io/threatloom/explore.html#G003">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/explore-g003-dark.png">
    <img src="docs/assets/explore-g003-light.png" alt="The Explore page on group G003: 83 source IPs, 3 files and 1 host. The link between File 1 and Host 1 is selected, and the panel says that 80 IPs used both, how rare each piece is, how strong the claim is and what could make it wrong." width="100%">
  </picture>
</a>

[Explore the evidence in your browser →](https://sangamesh-dev.github.io/threatloom/explore.html) It is a fixed snapshot of one public dataset, not a live feed.



https://github.com/user-attachments/assets/09426136-580d-4833-b0e2-d14bea5af42c


## The problem

In 52 days, 160 honeypots recorded 3.3 million sessions with commands, from 21,747 IP addresses. After masking, every one of those sessions ran one of 1,514 scripts, and 99% of the IPs ran at least one script that another IP ran too. A tool can group them easily enough, but if it doesn't show its evidence, you can't tell a real link from two strangers who downloaded from the same ordinary website.

## What's different

Every link answers the same four questions. This is a real one, the link selected in the screenshot:

> **Why linked? G003: File 1 and Host 1**
>
> **Shared evidence:** 80 IPs used both. That is every IP that used File 1.
>
> **How rare it is:** File 1 was seen from 80 of 21,747 IPs (0.37%), and Host 1 from 83 (0.38%). Anything above 1% is too common to count.
>
> **How strong the claim is:** Potentially related: shared artefact. This is the stronger of the two tiers.
>
> **What could make it wrong:** The host could be an ordinary website that the attacker doesn't control. The file could be ordinary output. Unrelated people can use the same server, file or kit.

There are only two kinds of claim. "Similar tooling" means the scripts are alike. "Shared artefact" means the sessions used the same rare host, file or SSH key. ThreatLoom never says that sessions share a person or a threat actor.

## Results

**47 of 50 shared pieces of evidence were judged justified (94%).** The target was at least 48, so it missed by one. The 95% range is 84% to 98%.

| Evidence | Justified | Share | 95% range |
|---|---|---|---|
| **Overall** | 47 of 50 | 94% | 84% to 98% |
| Weak: seen in one script | 16 of 17 | 94% | 73% to 99% |
| Stronger: seen in two or more scripts | 31 of 33 | 94% | 80% to 98% |

Human review by the project owner. The owner reviewed all 50 pieces and made every decision. An LLM was used only to tidy the wording of the written reasons.

What the linker found in the data:

- 42 script families seen from two or more IPs, holding 121 tooling clusters. Family totals also include scripts that were each seen from only one IP, but the 121 clusters leave them out: 73 scripts in 7 families. The biggest is a large mixed family, and scripts at its opposite ends may not be alike.
- 218 groups of rare shared evidence. 199 of them hold a single piece.

> [!NOTE]
> The 47 of 50 covers shared evidence only. The script families were checked by AI only (AI review, not human review). Every check and every known limit is in [docs/EVALUATION.md](docs/EVALUATION.md).

## How it works

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 260}}}%%
flowchart TB
    subgraph hostile["Hostile data"]
        dataset["Public dataset"] --> validate["Validate"] --> mask["Mask"] --> duckdb["DuckDB"] --> link["Link"] --> evaluate["Evaluate"] --> export["Export with leak scan"] --> approval["Owner approval"]
    end
    subgraph public["Public-safe data"]
        site["Static site"]
    end
    approval ==>|"Trust boundary"| public
    honeypot["Live honeypot<br/>Planned, not deployed"]
    style honeypot stroke-dasharray: 6 5
```

1. **Read and mask.** Each session's commands become one script. IPs turn into keyed hashes. Addresses, file names, keys and common ways of passing a password become labels, but not all ways. Known gaps are `useradd -p`, `mysql -p`, `wget --password`, and some `echo` or `printf` piped into `chpasswd`. [What this data holds](docs/ARCHITECTURE.md#known-masking-gaps).
2. **Compare scripts.** Scripts at least 80% alike share a cluster. A chain of steps, each at least 70% alike, makes a family.
3. **Find rare evidence.** A host, file or SSH key counts if two or more IPs used it, but not more than 1% of all IPs. A download host written without `http://` isn't counted, unless it is an IP address.
4. **Publish one approved file.** Everything on the hostile side stays on my computer. Only an export that passes the leak scan and gets my approval reaches the website.

The links come from fixed rules, with no machine learning. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the full design.

Six decisions, each with its reason and its cost:

- [Rules instead of machine learning](docs/adr/0001-rules-instead-of-machine-learning.md)
- [Store evidence, not session pairs](docs/adr/0002-store-evidence-not-session-pairs.md)
- [Mask before comparing](docs/adr/0003-mask-before-comparing.md)
- [Two kinds of evidence to merge groups](docs/adr/0004-two-kinds-of-evidence-to-merge-groups.md)
- [Static site, no backend](docs/adr/0005-static-site-no-backend.md)
- [Publish a missed target](docs/adr/0006-publish-a-missed-target.md)

## Quickstart

You need Python 3.12. The tests pass on GitHub's Windows and Linux machines. I have only run the full dataset on Windows, so the commands are for PowerShell.

```powershell
git clone https://github.com/Sangamesh-dev/threatloom
cd threatloom
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pytest
```

The tests use made-up logs, so they need no download. Some of them drive the Chrome or Edge on your computer, and are skipped if you have neither.

### With the full dataset

Everything below needs `data_all.zip` (19.4 GB) from the [dataset page](https://zenodo.org/records/21260400). It isn't in this repository, because it holds real addresses, keys and passwords.

> [!WARNING]
> Do not download `transferred_files.zip` from the same page. It holds real malware, and ThreatLoom never needs it.

```powershell
mkdir data
# put data_all.zip in the new data folder, then:
$env:THREATLOOM_HASH_KEY = .venv\Scripts\python -c "import secrets; print(secrets.token_hex(32))"
.venv\Scripts\python -m threatloom ingest data\data_all.zip
.venv\Scripts\python -m threatloom link
```

Reading took about 15 minutes and 2.25 GB of memory on my computer, and linking took about 5 seconds. Both databases land in `data/`, which git ignores, because they hold raw attacker data.

### Rebuild the website

```powershell
.venv\Scripts\python tools\build_public.py
```

This needs only the approved export, which is in `export/`. The site lands in `_site/`. If the export isn't the exact file I approved, nothing is built.

You can't score the evaluation again or remake the export from a fresh clone. Both need files that hold raw attacker data, so those aren't published.

## Limitations

> [!IMPORTANT]
> An IP is a machine or a shared address, not a person. Nothing here shows that two sessions share a person.

- The review is small: 50 pieces, judged by one person who also built the tool.
- Nobody knows how many real links are missed, because this data has no known right answer.
- All of it comes from one public dataset, SSH only, 27 Jun to 17 Aug 2025.
- 119 of the 295 rare pieces were seen in one script only, so they add little beyond "similar tooling".
- Someone with enough IPs can make two groups merge, or split one by flooding the logs.
- The review sample had no SSH keys, so the result says nothing about them.

The [full list](docs/EVALUATION.md#known-limits) has the rest.

## How AI was used

- **Linking:** not used. Links come from fixed rules.
- **Code:** the code, tests and website were written with Claude Code, an AI coding tool. I set the rules, made the decisions and approved each stage.
- **Script pairs:** AI review, not human review.
- **The export:** human review by me before release, plus a separate AI read.

## Security

All log content is treated as hostile. ThreatLoom never runs, decodes or fetches anything it finds in a log, and the website shows attacker text only as plain text. A live honeypot is planned, not deployed. To report a problem privately, see [SECURITY.md](SECURITY.md).

> [!WARNING]
> Never attach raw logs, malware, or real addresses, keys or passwords to an issue.

## Credit and licences

Based on "Deployment of 160 Cowrie SSH honeypot instances across four distinct configurations" by Matúš Mikuláš, Patrik Krajčík, Pavol Helebrandt
and Ivan Kotuliak (2026), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
[Dataset](https://zenodo.org/records/21260400). [Article in Scientific Data](https://doi.org/10.1038/s41597-026-08668-0).
Changed: filtered, masked, grouped and summarised by ThreatLoom. The data comes with no warranty. The authors do not endorse this project.

ThreatLoom's own code is under the [MIT licence](LICENSE). The data keeps CC BY 4.0.

To cite ThreatLoom, use [CITATION.cff](CITATION.cff). Please cite the dataset too.

Built by Sangamesh Dandin: [GitHub](https://github.com/Sangamesh-dev), [portfolio](https://sangamesh-dev.github.io), [LinkedIn](https://www.linkedin.com/in/sangamesh-girish-dandin-553b45247/).

[live]: https://sangamesh-dev.github.io/threatloom/
