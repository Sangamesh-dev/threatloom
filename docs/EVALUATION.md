# Evaluation: are the shared-artefact links justified?

**Target missed:** 47 of 50 (94%). The target was at least 48. 95% range 84% to 98%.

**Human review by the project owner. The owner reviewed all 50 pieces and made every decision. An LLM was used only to tidy the wording of the written reasons.** It covers shared-artefact links only.

| Evidence | Justified | Share | 95% range |
| --- | --- | --- | --- |
| **Overall** | 47 of 50 | 94% | 84% to 98% |
| Weak: seen in one script | 16 of 17 | 94% | 73% to 99% |
| Stronger: seen in two or more scripts | 31 of 33 | 94% | 80% to 98% |

Corrected by the owner on 24 Dec 2026. Two earlier versions described the LLM's part differently: the first said none, the second said more than this. No answer and no score changed.

Only the overall result is measured against the target, which was fixed at 48 of 50 before any piece was judged.
Weak and stronger evidence have smaller samples, so their ranges are wider.

You have to take the owner's word for that order. The target and the list were fixed first in a private working copy, and readers can't check that from the public history.

## What was judged

- 50 distinct pieces of rare shared evidence, from 295. They are the first 50 of a random list of 100 that was locked beforehand.
  The other 50 were not judged and were never swapped in.
- Each piece came with one pair of sessions from two source IPs.
- The 50 pieces come from 40 artefact groups.
- The review screen showed the raw commands. It did not show scores, IP counts, or whether a piece was weak or stronger.
- 0 answers were changed during the review. The last answer counts.
- The 2 rare SSH keys have not been reviewed.

A piece is justified only if all three hold. Anything uncertain counts as not justified.

1. Both sessions really contain the shared value.
2. The attacker controls it. Public services, system files and tool defaults don't count.
3. Nothing in the two sessions clearly contradicts the link.

## Results by kind

| Kind | Justified | Share | 95% range |
| --- | --- | --- | --- |
| host | 31 of 33 | 94% | 80% to 98% |
| file | 16 of 17 | 94% | 73% to 99% |

## Why some were not justified

The written reasons, grouped into general causes. Each answer is counted once.

| Cause | Pieces |
| --- | --- |
| The shared host looks like an ordinary website, with no sign that it belongs to the attacker | 2 |
| The shared file could be ordinary output, not something the attacker brought | 1 |

No rule, cut-off or masking was changed because of this result.

## Script families

Script families are groups of similar scripts. This review does not test them.

| Seen from two or more IPs | Script families | Tooling clusters |
| --- | --- | --- |
| All | 42 | 121 |
| Without the biggest | 41 | 58 |

The biggest is a large mixed family. Scripts at its opposite ends may not be alike.

## Script checks: AI review, not human review

Three small checks of script pairs, each by two sessions of the same AI model. No person checked these pairs.

| Check | Pairs | What both sessions said |
| --- | --- | --- |
| First | 30 | All 30 were the same tooling, 19 of them under the 80% cut-off. All came from one script family. |
| Fair | 40 | 0 of 20 joined pairs were wrong. All 20 kept-apart pairs were the same tooling, so the cut-off splits copies. |
| Final | 30 | 10 of 10 easy controls were different. 8 of 10 chain ends were the same, exactly the pass mark. 10 of 10 near misses were the same. |

## False-link test

8 kinds of attempt and 1 extra tried to join two known groups by adding false sessions. On made-up data and on a copy of the real data, no two groups were merged. In one attempt on the real copy, flooding made at least one group lose a piece.

## Known limits

- **One reviewer.** One person, who also built the tool, made every final decision. The answers were saved over about 26 minutes.
- **Small sample.** 50 pieces were judged, so the range is wide. Weak and stronger evidence have smaller samples and wider ranges.
- **One pair each.** Each piece was judged on one pair of sessions. Other sessions that share it were not checked.
- **Pieces, not sessions.** The result is a share of distinct pieces of evidence. It is not the share of session pairs that are linked correctly.
- **No SSH keys.** Neither of the 2 rare SSH keys was in the sample, and they have not been reviewed separately. The result says nothing about keys.
- **Unsure counts against.** The reviewer had one answer for both "not justified" and "unsure", so the two can't be told apart.
- **Missed links.** How many real links are missed is not measured, because nobody knows the true answer for this data.
- **One dataset.** All data is from one public dataset, SSH only, 27 Jun to 17 Aug 2025. Other places and times may look different.
- **Weak evidence.** 119 of the 295 rare pieces were seen in one script only, so they add little beyond "similar tooling".
- **Few IPs.** 134 of the 295 rare pieces were seen from exactly two IPs.
- **Few independent groups.** Only 18 independent groups were found, under the bar of 20. That is why the project was narrowed.
- **A count under a rule.** 42 script families is a count under a fixed rule, not a number of different programs. It could be off in either direction.
- **The biggest family is mixed.** The biggest is a large mixed family. Scripts at its opposite ends may not be alike.
- **Split copies.** Some copies of one script end up in different clusters, and some in different families.
- **Chosen cut-offs.** The 70% step for families and the 80% cut-off for clusters are choices, not facts. At a 60% step there are 40 families, at 80% there are 59.
- **Short scripts.** Short scripts are left out of the headline, because they match by chance too easily. Most sessions ran one.
- **Order matters.** 26% to 37% of scripts change cluster when the scripts are read in another order. Script families don't change.
- **Script checks.** The script pairs were only checked by AI (AI review, not human review). No person has checked them.
- **Same model twice.** Each script check (AI review, not human review) used the same model twice, so both sessions can make the same mistakes. Agreement is not independent proof.
- **Small, easy AI checks.** Each script check (AI review, not human review) used 30 or 40 pairs. The controls were easy, so they only show that obvious differences are spotted.
- **First AI check.** The first script check (AI review, not human review) was not fully blind. A message that named the 80% cut-off was passed on to both sessions.
- **Mostly single artefacts.** 199 of the 218 artefact groups hold one artefact, so "group" says little more than "shared artefact" for them.
- **Overlapping groups.** Groups can share IPs, so they are not 218 separate things.
- **Flooding.** Someone can split a group by flooding the logs with one of its artefacts.
- **Faked links.** Someone with enough IPs can fake a merge by using everything from two groups together.
- **An IP is not a person.** An IP is a machine or a shared address. Nothing here shows that sessions share a person.
- **Masking.** Masking hides the kinds of private value we know about. It can miss ones we haven't thought of.

## How to run it again

`.venv\Scripts\python tools\evaluate.py report`

It needs the local files in `data/`, which are not published. It stops if either review file is different from these:

- Review list, SHA-256 `d587611117cd02d43280b629223c186ce36d1fb85731bda0e4a8275efda2dc3f`
- Answers, SHA-256 `955235096732d9de741e8d1faf37052df59df459da29dd8263fd8ab6d0ee8d53`
