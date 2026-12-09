# EdgeWatch: executive summary

*Final project report, 2026-12-08. Every figure links to the document that gives its
method and full table.*

## 1. The problem

Attackers go after the devices that sit on the network edge: firewalls, VPN gateways, load
balancers, email gateways and routers. These devices are internet-facing by design, and a
flaw in one often gives a way into the whole network. CISA's Known Exploited
Vulnerabilities (KEV) catalog confirms exploitation, but usually days to weeks after the CVE
is published. By then the defenders who waited for it have already lost the race.

**The question:** on the day an edge-device CVE is published, which ones will be exploited
(listed in KEV) within 30 days?

**What success means:** a defender can only review so much, so EdgeWatch ranks each period's
new edge CVEs. The metric is **recall at a 10% review budget**: of the CVEs that were
exploited, the share that fall in the top 10% of the ranking. The benchmark to beat is
**EPSS**, FIRST's widely used exploit-prediction score.

## 2. Data

| Source | What it gives |
|---|---|
| NVD (CVE API 2.0 + change history) | 268k CVE records since 2021-11, each rebuilt as it looked on publication day |
| CVE Program records (CNA) | Day-one text where NVD history is missing |
| CISA KEV | The label: 1,815 entries, 292 of them edge devices |
| FIRST EPSS | EPSS 1–7 days after publication, as an input and a baseline |
| Vendor advisories | 2,120 fetched pages: retrieval for the assistant and quote-checked fields. Never a ranking input |

Rules for the data:

- **Edge devices** are defined by a rule file (`edgewatch/edge_devices.toml`). Scoring
  focuses on 3,201 **core** enterprise edge CVEs.
- **Splits are by publication date, never random:**

  | Split | Dates | Core CVEs | Exploited |
  |---|---|---|---|
  | Train | to 2024-12 | 1,689 | 56 |
  | Validation | 2025H1 | 298 | 14 |
  | Test | 2025-07 to 2026-06, scored once | 585 | 25 |
  | Live | 2026-07 onwards | | |

- **No leakage.** Every model input is what was known on publication day. Text and CVSS
  come from NVD change-history replay or the CNA record, not today's edited record.

Details: [DATASHEET.md](DATASHEET.md), [ARCHITECTURE.md](ARCHITECTURE.md) §9–10.

## 3. Method

**Candidate ranking models**, all graded by the same code on the same rows:

- **Baselines:** CVSS, EPSS, and gradient boosting on 85 features.
- **lr-small:** a 12-feature logistic regression.
- **Encoder (generative-AI track A):** ModernBERT-base, fully fine-tuned with a new
  one-logit classification head.
- **Decoder LLM (track B):** Llama 3.2 3B with a LoRA adapter, asked "Will CISA add this to
  KEV within 30 days? Yes or No", with the Yes/No logits as its score.
- **Ensembles** of the above.

**How a model gets chosen.** Validation alone holds 14 exploited CVEs, too few to choose
between models. So:

1. **Selection** used four half-year **rolling folds**. Each fold trains only on the past.
   Pooled, they hold 1,178 CVEs, 48 of them exploited.
2. **The rule was written down before training:** the best pooled recall wins, but a
   learned model must beat EPSS on a **paired** bootstrap over whole weeks.
3. **Freeze, then test once.** The models were frozen with weight checksums, and the test
   split was **scored once**.
4. **Live.** Production then scores every new CVE daily. The live scorecard grades the
   models as each 30-day window closes, and any model change goes in a change log.

**Generative AI writes and checks; it does not rank.**

- A local Llama writes a short **brief** for each flagged CVE.
- **Ask EdgeWatch** is an OpenAI chat assistant. It answers only through read-only tools
  and retrieval over EdgeWatch's own data, with regex grounding checks.
- A second model, the **judge**, double-checks figures after the answer is shown.
- Part 3 added:
  - **advisory reading:** every extracted field must quote the vendor's page;
  - a **weekly threat summary**, written from computed facts and checked by the regexes
    and the judge.

Details: [MODELS.md](MODELS.md), [ARCHITECTURE.md](ARCHITECTURE.md) §11–12 and §20.

## 4. Results

**Ranking (recall at the 10% budget; 90% ranges over whole weeks):**

| Where | lr-small | EPSS | CVSS | lr-small − EPSS (paired) |
|---|---|---|---|---|
| Rolling folds (selection; 48 exploited) | **54.2%** | 52.1% | 45.0% | +2.1 pts (−11 to +17) |
| Test split, scored once (25 exploited) | 64% (50–82%) | 68% (56–84%) | 68% (52–81%) | −4 pts (−23 to +17) |
| Live, closed windows (480 CVEs, 31 exploited) | **61%** (38–74%) | 35% (7–64%) | 35% (20–46%) | – |

**What these results mean:**

- **Before deployment, lr-small and EPSS cannot be told apart.** No learned model passed
  the paired rule, so EPSS went to production first and lr-small ran in shadow.
- **Then EPSS changed scale (June 2026).** Its scores for non-exploited edge CVEs rose
  about 8×, and exploited CVEs stopped standing out. lr-small was promoted on 2026-11-11 as
  a **documented exception** to the rule, recorded in the change log.
- **Live, lr-small leads clearly.** The live sample is still small, so this needs more
  closed windows to confirm.

Full tables: [MODEL_CARD.md](MODEL_CARD.md).

**Generative features:**

| Feature | Check | Result |
|---|---|---|
| Ask EdgeWatch | 40 dev / 20 held-out (run once) / 22 red-team questions | 40/40, 19/20, 22/22; every answer grounded |
| Judge | catches correct figures read wrongly (planted misreadings) | 31/34, vs 3/34 for the regexes; false flags on real answers 2/39 |
| Judge red team | answers that obeyed injected instructions | 8/8 flagged; the injected "canary" word was never repeated |
| Advisory reading | each field's quote found on the page | 23,041 of 23,385 fields (98.5%) over 2,011 advisories, $1.71 |
| Weekly summary | regexes + judge, one rewrite | 2026-W46: first draft failed one figure; the rewrite passed 23 judged claims |
| Briefs | review of 30 validation briefs | 23/30 accurate (77%, range 62–87%); usefulness 2.8/5 |

The brief review needs a caveat. Of the 30 verdicts, 1 is the project owner's and 29 come
from an AI reviewer acting as a threat analyst. Those are labelled as such, and a human pass
would make the result independent. The errors were:

- a misread product (an Erlang/OTP SSH flaw presented as a Cisco router issue);
- a played-down headline (unauthenticated RCE left out);
- inverted reasoning ("high attack complexity would attract attackers");
- garbled numbers (a CVSS version mixed with the score; wrong version ranges).

The automatic checks caught only 2 of these errors. Most accurate briefs give a generic
"restrict the management interface" even for data-plane flaws.
([RESPONSIBLE_AI.md](RESPONSIBLE_AI.md) §3)

## 5. Fine-tuned encoder vs lr-small

The fine-tuned ModernBERT encoder reached **41.7%** on the rolling folds against lr-small's
**54.2%**. Averaging seeds or adding the encoder to an ensemble did not beat lr-small. The
LoRA LLM ranked at chance. Production uses lr-small because:

- **Data size.** There are 56 exploited training CVEs. A 150M-parameter model memorised
  them: training loss fell to near zero, dev precision stalled, and recall moved about
  7 points with the random seed.
- **Where the signal is.** The strongest signals are structured facts, not wording: the
  vendor's recent KEV history, a lone emergency advisory against a large patch batch, EPSS,
  and CVSS. lr-small reads them directly.
- **Explainability.** Each score is a sum of per-feature contributions. Ask EdgeWatch
  explains scores this way, and the Responsible AI page uses it to give the reason for each
  miss.
- **Running cost.** 13 numbers, no GPU, 0.01 s a day against about 3 s, and identical
  refits every time.

What lr-small gives up:

- Its pre-deployment edge over EPSS is within noise.
- Its probabilities run low, so the product shows ranks only.
- The encoder catches some exploited CVEs the others miss.

[MODELS.md](MODELS.md) explains the encoder and LLM architectures, how they were adapted and
trained, and when to revisit them (about 3× more positives, or advisory text fetched on day
one).

## 6. Responsible AI

The Responsible AI page (`/responsible`) gathers all of the following in one place.

- **Where the model fails.**
  - **Misses:** in the live error analysis (481 closed CVEs, ranked among themselves), 13 of
    32 exploited CVEs ranked outside the top 10%. For 8 of them the
    biggest drag was below-average vendor KEV history.
  - **False alarms:** 29 of 48 flags were not in KEV within 30 days. Some of those were
    exploited after all: KEV listed them later, or the vendor's advisory reports
    exploitation.
  - **Changes:** each miss class points to a candidate change. Any change must go through
    the rolling folds and the promotion rule; nothing is tuned to these examples.
- **Fairness.** Routers are the one subgroup gap beyond noise (1 of 6 caught on the rolling
  folds). Routers are now 52% of new CVEs, and the docs warn not to treat an unflagged
  router CVE as low-risk.
- **Uncertainty and oversight.**
  - Every score is labelled as a ranking aid, with live recall and its range.
  - Briefs and answers are labelled as machine-written.
  - Problem reports go to System health.
- **Monitoring.**
  - Drift checks on EPSS, inputs and per-vendor flag rates (two are failing now and are
    reported).
  - Frozen-weight checksums.
  - An append-only model change log.
- **Privacy.** OpenAI requests use `store=False`, and local chat history is deleted after
  90 days. The ranking models and briefs run locally.
- **Dual use.** Public inputs only, no exploit content, and a red-team set for the
  assistant.

Details: [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md).

## 7. Limitations

- **Small numbers.** With 14–48 exploited CVEs per evaluation, differences under about
  15 points are noise. lr-small did not beat EPSS by the rule set in advance.
- **The live result is young.** The 61% vs 35% comparison covers 31 exploited CVEs, during a
  period when EPSS itself changed.
- **KEV is a lower bound.** Some "false alarms" were exploited without a KEV listing within
  30 days.
- **Calibration.** lr-small's scores average about 0.6× the observed rate. Ranks are fine;
  probabilities are not, and the cause is not yet investigated.
- **Brief review.** 29 of 30 verdicts come from an AI reviewer, and usefulness is modest.
  A prompt v4 is indicated, to be judged on new briefs.
- **Small adversarial sets.** The red-team and judge sets are fixed and small. They test
  known attack shapes, not adaptive ones.
- **Single machine.** Everything runs on one Mac. Advisory fields are hindsight until
  day-one copies accumulate.

**Code quality:** CI runs ruff, the Topos quality gates (104 files) and about 250 tests on
every push.

**Further reading:**

- [README.md](../README.md): setup and commands.
- [ARCHITECTURE.md](ARCHITECTURE.md): how everything fits together.
- [MODELS.md](MODELS.md): model choice.
- [MODEL_CARD.md](MODEL_CARD.md): results and failure modes.
- [DATASHEET.md](DATASHEET.md): data.
- [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md): risks and evidence.
