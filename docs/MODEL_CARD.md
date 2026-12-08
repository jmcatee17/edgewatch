# Model card: EdgeWatch production models

Responsible AI item 1. The figures are as of 2026-12-03. Live numbers change daily (System
health and the Today's brief scorecard show them), and the test numbers are final.

| | Active (production) | Shadow |
|---|---|---|
| Model | **lr-small** (run #17) | **EPSS** at publication (run #4) |
| Type | L2 logistic regression on 12 day-one signals | FIRST's Exploit Prediction Scoring System, as published |
| In this role since | 2026-11-11 (documented exception, see below) | 2026-11-11 (was active before) |

## Intended use

- **What it does.** It ranks newly published CVEs in enterprise edge devices (firewalls, VPN
  gateways, ADCs, email gateways, routers, edge management) by how likely CISA is to add them
  to the Known Exploited Vulnerabilities (KEV) catalog within 30 days. The ranking uses only
  what was known on the day the CVE was published.
- **Who it is for.** Defenders deciding what to look at first. The unit of use is a review
  queue: the top 10% of recent CVEs ("flagged").
- **Not for:**
  - Deciding that an unflagged CVE is safe to ignore.
  - Claiming a CVE is exploited. Only KEV says that, and KEV itself is a lower bound.
  - Ranking anything other than core edge CVEs (SOHO and non-edge CVEs are out of scope).
  - Treating the score as a calibrated probability (see Calibration).
- **The score is a ranking aid.** Every page that shows a score and every chat answer that
  quotes one also states the model's live accuracy and its range.

## Training and evaluation data

See [DATASHEET.md](DATASHEET.md) for the sources and their limits.

| Split | Published | Core edge CVEs | Exploited within 30 days | Use |
|---|---|---|---|---|
| train | 2021-11-03 to 2024-12-27 | 1,689 | 56 | fitting (plus sampled SOHO/non-edge rows, weighted) |
| val | 2025-01-08 to 2025-06-30 | 298 | 14 | model development |
| rolling folds | 2023H2, 2024H1, 2024H2, 2025H1 | 1,178 (pooled) | 48 | **selection** (each fold trained only on earlier CVEs) |
| test | 2025-07-03 to 2026-06-30 | 585 | 25 | scored **once** after freezing (2026-11-09) |
| live | 2026-07-02 onwards | 629 so far (473 with a closed window) | 30 (closed windows) | the live scorecard |

## lr-small's features (inputs)

lr-small uses 12 day-one features:

- EPSS at publication (logit, plus a "missing" flag).
- Whether the vendor had a KEV entry in the past year (log count).
- Same-vendor CVEs published nearby (a batch or bundle signal), and its interaction with the core segment.
- CVSS base score, and network-reachable without login.
- Self-described authentication bypass.
- Description keywords: remote code execution, memory corruption, command injection.

Standardized weights, largest first:

| Signal | Weight |
|---|---|
| seg_core | +1.58 |
| vendor KEV history | +0.98 |
| CVSS | +0.86 |
| same-vendor × core | −0.78 |
| EPSS missing | +0.43 |
| same-vendor | −0.32 |
| network/no-auth | +0.21 |
| auth bypass | +0.20 |
| EPSS | +0.13 |
| keywords | ≤ 0.08 |

seg_core is the same for every graded CVE, so **vendor KEV history is the strongest signal
that actually varies within the queue**.

## Results

The metric is recall at the 10% review budget: of the CVEs that were exploited, the share
inside the top 10%. Ranges are 90% bootstrap ranges over whole weeks.

| Where | lr-small | EPSS | CVSS | lr-small − EPSS (paired) |
|---|---|---|---|---|
| Rolling folds (selection) | 54.2% | 52.1% | – | +2.1 pts (−11 to +17) |
| Test split (once) | 64% (50–82%) | 68% (56–84%) | 68% (52–81%) | −4 pts (−23 to +17) |
| Live, closed windows through 2026-11-03 | 61% (38–74%) | 34% (7–65%) | 35% (20–46%) | – |

Average precision:

| Model | Test | Live |
|---|---|---|
| lr-small | 0.61 | 0.50 |
| EPSS | 0.72 | 0.26 |

Median warning before the KEV listing, for exploited CVEs the model caught:

| Model | Test | Live |
|---|---|---|
| lr-small | 4 days | 9.5 days |
| EPSS | 14 days | 4 days |

**Reading these:** with 25 to 48 exploited CVEs per evaluation, differences under about
15 points are noise. On the evidence before deployment, lr-small and EPSS are
indistinguishable. Live, lr-small has done better since EPSS changed scale (next section).

## How lr-small became the active model

Why a 12-feature logistic regression rather than the fine-tuned ModernBERT encoder or the
Llama LoRA classifier: [MODELS.md](MODELS.md) §8.

1. **Initial selection (2026-11-09).** The pre-registered rule required a learned model to
   beat EPSS on a paired check over the rolling folds. None did, so EPSS went to production
   and lr-small to shadow.
2. **EPSS changed scale in June 2026.** The median EPSS of non-exploited edge CVEs rose about
   8× and exploited CVEs stopped standing out. EPSS's evaluation therefore no longer described
   the model in production.
3. **Exception promotion (2026-11-11).** lr-small was promoted as a **documented exception**
   to the rule. It was recorded with:
   - the written reason;
   - the rule check, which was not met (test −4 pts; only 20 exploited live CVEs, while the rule needs 30);
   - the live scorecard, the EPSS drift figure and the test result at that moment.

   The record is in the model change log on System health and in `pipeline_state.frozen`.
   lr-small still takes EPSS as an input, but with a small weight (+0.13).

## Calibration

lr-small's scores are probabilities in form only. In every subgroup the mean score is about
0.6× the observed exploitation rate. For example, on the test split it is 2.4% against 3.8%.
The cause has not been investigated. A likely candidate is L2 shrinkage of the
core-segment effect: the model is fit on all segments but graded on core edge CVEs only.
Rankings are unaffected, so the product shows ranks ("top 2.5%"), never probabilities.

## Known failure modes

From `edgewatch fairness`; details in [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md#2-vendor-and-segment-fairness).

- **Routers are under-served.** On the rolling folds lr-small caught 1 of 6 exploited router
  CVEs (17%, range 4–50%), below its 54% overall. That is the one gap beyond noise. Routers
  are the largest category with the lowest base rate (1.3%), and from 2026-10 they are 52%
  of new live CVEs (29% in the test period).
- **Vendors without a KEV entry in the past year** are caught less often: 42% vs 58% on the
  rolling folds. This is within noise, and EPSS shows the same gap (33%). A first exploited
  CVE from a "quiet" vendor is the hardest case for both models.
- **Vendor batches.** Same-vendor CVEs published together pull each other down (negative
  weight). A real exploited CVE inside a large bundle can be ranked low.
- **Why live misses were missed** (`edgewatch rai-errors`, the Responsible AI page). Of 32
  exploited live CVEs whose window has closed, 13 ranked outside the top 10%. For 8 of them
  the feature that pulled hardest was the vendor's past-year KEV history; then not an auth
  bypass (2), a large vendor batch, lower CVSS, and needing a login (1 each). On validation,
  6 of 14 were missed (4 vendor history, 1 batch, 1 low EPSS). These are examples for finding
  causes, not targets: a change goes through the rolling folds and the promotion rule.
- **Input drift.** EPSS (rescaled in June 2026) and the device mix (router-heavy since
  2026-10) have both moved. The System health checks "EPSS input stable" and "day-one inputs
  stable" are failing as of this writing, so live accuracy deserves more weight than test
  accuracy.

## Language-model components

- **Briefs.**
  - Written by base Llama 3.2 3B (4-bit, MLX), locally, from the day-one fact sheet (prompt v3).
  - Each brief runs through automatic checks: false exploitation claims, wrong CVSS or KEV
    counts, other CVE ids, named threat actors, invented fix versions, "no fix" claims,
    length, and exploit detail.
  - Briefs are labelled machine-written. Review of 30 validation briefs (1 by the project
    owner, 29 by an AI reviewer acting as an analyst): 23 accurate (77%, range 62–87%),
    mean usefulness 2.8/5. The errors were misread products, a played-down headline,
    inverted reasoning and garbled numbers; most accurate briefs give generic mitigations
    (RESPONSIBLE_AI.md §3).
- **Advisory reading and the weekly summary** (Part 3). The chat model reads vendor
  advisories into fields, each kept only if its quote is found on the page, and writes a
  weekly summary from computed facts, checked by the regexes and the judge. Neither feeds the
  ranking: advisory pages change after publication, so they are hindsight.
- **Ask EdgeWatch.**
  - An OpenAI model (EDGEWATCH_CHAT_MODEL) answers through read-only tools and retrieval.
  - Answers are grounding-checked and rewritten once if a check fails, and it runs under a
    daily cost cap. A judge model then double-checks each answer after it is shown and adds a
    note if a claim fails. It catches 31/34 planted misreadings that the regexes miss, and 8/8
    answers that obey planted instructions (RESPONSIBLE_AI.md).
  - The question, its thread and the public data the tools return are sent to OpenAI with
    `store=False`. Local chat history is deleted after 90 days (RESPONSIBLE_AI.md §7).
  - Evaluated on 60 accuracy questions and a 22-question red-team set (RESPONSIBLE_AI.md §4).
    On 2026-12-06: dev 40/40, held-out 19/20 (run once; the one miss was a correct refusal
    the scorer did not recognise), red team 22/22 (including 6 multi-turn
    attacks; see RESPONSIBLE_AI.md for the earlier runs), and every answer grounded.
