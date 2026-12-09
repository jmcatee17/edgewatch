# Choosing the ranking model: encoders, LLMs and lr-small

EdgeWatch ranks newly published edge-device CVEs by how likely they are to be exploited
(listed in CISA KEV) within 30 days. Two kinds of model were built for that job:

- generative-AI models with a prediction head;
- classical models: CVSS, EPSS, gradient boosting and a small logistic regression.

This document has five parts:

- how each kind of model works and how it was adapted and trained;
- the process every model went through;
- how they compared;
- why the production model is the small logistic regression (**lr-small**);
- what would make a neural model worth revisiting.

Code: `edgewatch/modeling/`. Details of every step: ARCHITECTURE.md §11–12. Results with
ranges: MODEL_CARD.md.

---

## 1. The task, and why it constrains the choice

| | Core edge CVEs | Exploited within 30 days |
|---|---|---|
| Train split (2021-11 to 2024-12) | 1,689 | 56 |
| Validation (2025H1) | 298 | 14 |
| Rolling folds, pooled (selection) | 1,178 | 48 |
| Test (scored once) | 585 | 25 |

Training also uses sampled SOHO and non-edge CVEs (10,469 rows, 278 exploited, weighted),
but the ranking is graded on core edge CVEs only. **The positive class is tiny.** A model
learns what "exploited" looks like from a few hundred examples at most, and is judged on a
few dozen. Two consequences follow:

- **Data size.** A model with hundreds of millions of parameters can memorise 56 positives
  long before it learns anything general.
- **Noise.** Differences under about 15 points of recall cannot be told apart from noise
  (90% ranges are bootstrapped over whole weeks). So the selection rule asks for a *paired*
  win over EPSS, not just a higher number.

The metric is **recall at a 10% review budget**: rank the period's core edge CVEs and
review the top 10%. The metric is the share of exploited CVEs inside that slice.

---

## 2. The models at a glance

| Model | Reads | Size | How it is trained | Output |
|---|---|---|---|---|
| `cvss` | CVSS base score from the day-one vector | 0 parameters | not trained | the score itself |
| `epss` | FIRST EPSS, 1–7 days after publication | external | FIRST's own model | probability |
| `tabular` | 85 engineered features | 300 boosted trees | gradient boosting, fixed settings | probability |
| **`lr-small`** | 12 day-one features (incl. EPSS) | **13 numbers** (12 weights + intercept) | L2 logistic regression | probability, shown as a rank |
| `encoder` | the day-one text | ~150M parameters | full fine-tune of ModernBERT-base + new 1-logit head | probability |
| `llm` | the day-one text in a chat prompt | 3B parameters (4-bit) + LoRA adapter (~20 MB) | LoRA fine-tune of Llama 3.2 3B Instruct to answer Yes/No | probability from the Yes/No logits |
| ensembles | stored scores of other models | 0 | rank averaging | rank |

Every model implements the same interface (`fit(train_df)`, `score(df)`; ARCHITECTURE.md
§11.2). They see the same rows and are graded by the same code. The two text models read
the same rendering of a CVE (`modeling/text.py`, `edgewatch show-text CVE-…`):

```
Vendor: Fortinet | Product: fortios | Device: firewall / VPN (enterprise edge)
CVSS 3.1 9.8 critical: network attack, low complexity, no privileges, no user interaction, ...
Weakness: CWE-787 out-of-bounds write
Vendor exploitation history: 27 earlier KEV entries, 6 in the past year
References: fortiguard.com
Description: A heap-based buffer overflow in FortiOS SSL-VPN may allow a remote ...
```

EPSS and the label never appear in the text. The description goes last, so truncation cuts
its tail rather than the structured facts.

---

## 3. Encoders with a classification head (Track A, `modeling/encoder.py`)

### 3.1 What an encoder is

A transformer **encoder** turns a piece of text into one vector per token, where each
vector describes that token *in the context of the whole input*:

1. **Tokenizer.** The text is split into sub-word tokens (about 4 characters each)
   and mapped to ids. A special `[CLS]` token is put first.
2. **Embeddings.** Each id becomes a 768-number vector.
3. **Transformer layers** (22 in ModernBERT-base). Each layer has two parts:
   - **Self-attention.** Every token looks at every other token and mixes in what is
     relevant. In an encoder the attention is **bidirectional**: a token sees both what
     comes before it and what comes after.
   - **Feed-forward block.** A small network applied to each token on its own.

   Residual connections and normalisation keep the training stable.
4. **Output.** The final layer's vectors. The `[CLS]` vector (or a pooled summary) stands
   for the whole input.

Encoders are pre-trained with **masked language modelling**: hide about 30% of the tokens
and predict them from both sides. That teaches general language, not anything about
exploitation. The task-specific part comes from fine-tuning.

**ModernBERT-base** (Answer.AI, 2024) is a recent encoder:

- **Size:** about 150M parameters, 22 layers, hidden size 768.
- **Context:** 8,192 tokens.
- **Attention:** alternates local attention (a sliding window) with global attention every
  third layer.
- **Other design choices:** rotary position embeddings and GeGLU feed-forward blocks.
- **Training data:** includes code and technical text, which suits CVE descriptions.

### 3.2 How it was altered: the classification head

The pre-training head (which predicts masked tokens over the whole vocabulary) is removed
and replaced with a prediction head for this task:

```mermaid
flowchart LR
    T[day-one text] --> TOK[tokenizer<br/>max 256 tokens] --> MB[ModernBERT-base<br/>22 layers, fine-tuned] --> POOL["[CLS] pooling +<br/>dense · GELU · LayerNorm"] --> H["NEW linear layer<br/>768 → 1 logit"] --> S[+ prior correction] --> P[sigmoid → probability]
```

- Loaded with `AutoModelForSequenceClassification.from_pretrained(base, num_labels=1)`.
- The pooling block (dense → GELU → LayerNorm) comes pretrained. The final linear layer,
  768 → 1, is new and starts random. That is the "newly initialized: classifier.weight"
  warning shown at load.
- **One logit, not two classes.** With `num_labels=1` the head outputs a single log-odds
  value, trained with binary cross-entropy. This fits a ranking task: higher means more
  likely exploited.
- **Every weight is fine-tuned,** not only the head. The encoder's internal
  representation moves toward what separates exploited CVEs from the rest.

### 3.3 How it was trained

| Step | Setting | Why |
|---|---|---|
| Rows | labelled train rows (or, in a rolling fold, rows published before the fold's embargo) | no look-ahead |
| Dev slice | last 3 months of the training rows | pick the best epoch without touching validation |
| Batches | drawn with replacement so about **20% are exploited**; within a class by `sample_weight` | 0.3% positives would give almost no positive signal per batch |
| Loss | `BCEWithLogitsLoss`, unweighted | the balance already comes from the sampling |
| Optimiser | AdamW, weight decay 0.01, linear warm-up over 10% of steps then decay, gradient clipping at 1.0 | standard, stable fine-tuning |
| Learning rate | 3e-5 first, then **1e-5** (the recipe used afterwards) | at 3e-5 the model memorised: training loss fell to 0.007 by epoch 3 |
| Epochs | 3; the best epoch by dev average precision is kept | early stopping on data the grader never sees |
| Length | 256 tokens | covers the structured facts and most descriptions |
| Hardware | Apple M4 Pro GPU (MPS), about 24 minutes a run | |

**Prior correction.** The batches are 20% positive, but the real rate is about 0.29%, so
the raw probabilities come out far too high. Only the class balance changed, not the
examples within a class, so one constant on the log-odds fixes it:

```
logit_shift = logit(0.0029) − logit(0.20) ≈ −4.45
```

Ranks are unchanged; the probabilities become realistic.

### 3.4 What happened

| Run | Validation recall @10% | Average precision |
|---|---|---|
| lr 3e-5 (first run) | 36% | 0.29 |
| lr 3e-5, on cleaned day-one data | 43% | 0.24 |
| lr 1e-5, seed 0 | 50% | 0.34 |
| lr 1e-5, seeds 1 and 2 | 43%, 43% | 0.30, 0.23 |
| lr 1e-5, 5 epochs | 43% | 0.34 |

- The 50% run was partly luck. Seed reruns gave 43%, so seed alone moved recall by
  about 7 points.
- On the **rolling folds**, each encoder seed reached **41.7%**, against EPSS at 52.1% and
  lr-small at 54.2%. Averaging the seeds did not help (38.3%).
- The encoder and EPSS caught largely *different* exploited CVEs (on validation: 3 both,
  3 each alone, 5 neither). Encoder + EPSS had the best average precision of any
  candidate (0.38), but still lower recall at 10% than EPSS alone.

---

## 4. A decoder LLM as a classifier (Track B, `modeling/llm.py`)

### 4.1 How a decoder LLM differs from an encoder

A chat LLM such as Llama 3.2 is a transformer **decoder**. It differs from an encoder in
two ways:

- **One-way attention.** Each token sees only the tokens before it (causal attention).
- **Different training.** It is trained to predict the next token, then instruction-tuned
  to follow chat prompts.

It has no classification head. Its output layer scores every vocabulary token as the
possible next word.

### 4.2 How it was altered: Yes/No logits as the head, plus LoRA

- **The prompt.** A system message ("You are a vulnerability intelligence analyst…"), the
  day-one text, and the question:

  > Will CISA add this vulnerability to its Known Exploited Vulnerabilities catalog
  > within 30 days of publication? Answer Yes or No.

- **The head.** No new layer was added. The score is the difference between the logit for
  "Yes" and the logit for "No" at the first answer position. That difference is a log-odds,
  and it gets the same prior correction as the encoder before the sigmoid.
- **LoRA.** Fully fine-tuning 3B parameters on a laptop is impractical, so the base weights
  stay **frozen** and in **4-bit**. Small low-rank matrices are trained beside them: a
  weight `W` becomes `W + B·A`, with rank 8, scale 20, on the top 16 layers. Only `A` and
  `B` learn (the adapter is about 20 MB).
- **Prompt masking.** Only the answer token ("Yes" or "No") counts toward the loss, so the
  model is not trained to reproduce the prompt.
- **Training.** Run with `mlx-lm` in its own process:
  - same 20%-positive sampling as the encoder;
  - AdamW, learning rate 1e-4 (2e-4 in the long run);
  - 600 or 2,000 iterations, saving checkpoints along the way;
  - the best checkpoint is the one with the best dev average precision.

### 4.3 What happened

Neither real run learned the task. Training loss settled at the level of always guessing
the base rate, and scores were nearly constant. Validation average precision was 0.05–0.06,
where random ranking gives about 0.047, and recall at 10% was 0–17%.

**Why:** each example gives one token of training signal, with about 250 positives in
total. A 3B model behind a low-rank adapter has little to latch on to. The encoder's
dedicated head and full fine-tune learn far more from the same data. This track was
dropped from selection.

---

## 5. The classical models

- **CVSS:** the day-one base score, recomputed from the vector. "Patch the criticals
  first." It has many ties at 9.8, which the metrics split fairly.
- **EPSS:** FIRST's exploit-prediction score, taken 1–7 days after publication. This is
  slightly generous to EPSS: it sees up to a week more than the other models.
- **Gradient boosting (`tabular`):** 300 trees on 85 engineered features (CVSS metrics,
  top CWEs, device class, vendor KEV history, references, description keywords). Fixed
  settings, not tuned on validation.
- **lr-small:** a logistic regression,
  `p = sigmoid(b + Σ wᵢ·zᵢ)`, where each `zᵢ` is a standardised feature. It uses 12
  features chosen from the error analysis before scoring:
  - EPSS at publication (logit, plus a "missing" flag);
  - the vendor's KEV entries in the past year (log count);
  - same-vendor CVEs published together, and that count crossed with the core segment;
  - CVSS score;
  - network attack with no login needed;
  - self-described authentication bypass;
  - three description keywords;
  - the core-segment flag.

  It uses L2 regularisation (`C = 0.3`), and a missing EPSS is filled with the training
  median plus a flag. Fitting takes milliseconds and is deterministic.

---

## 6. The process every model went through

1. **Same data, same day-one view.** Every input is as it was on publication day (NVD
   history replay or the CNA record; ARCHITECTURE.md §10). Nothing published later leaks in.
2. **Development on validation.** 298 core CVEs, 14 exploited. That is too few to choose
   between the top models, so it was used for development only.
3. **Rolling evaluation** (`modeling/rolling.py`). Four half-year folds (2023H2 to 2025H1).
   Each fold trains only on CVEs published before the fold minus a 30-day embargo, and
   grades the fold. The encoder ran two seeds per fold with the fixed recipe; nothing was
   tuned on the folds.
4. **The selection rule, fixed before training** (ARCHITECTURE.md §12.3):
   - the best pooled recall at 10% wins;
   - a learned model must beat EPSS on a *paired* bootstrap (its 90% range above zero);
   - otherwise production stays on the best baseline and the best learned model runs in
     shadow;
   - it must also be fast enough for the daily job.
5. **Freeze, then score test once** (`edgewatch final`), with weight checksums.
6. **Live.** Active and shadow models score every new CVE daily. The live scorecard grades
   them as 30-day windows close. Promotion follows a pre-registered rule, or a documented
   exception in the change log.

---

## 7. How they compared (rolling folds, 1,178 core CVEs, 48 exploited)

| Model | Recall @10% | Avg precision | vs EPSS, paired (90% range) | Daily scoring time |
|---|---|---|---|---|
| **lr-small** | **54.2%** | 0.27 | +2.1 (−11 to +17) | 0.01 s |
| EPSS | 52.1% | 0.41 | reference | – |
| encoder ens + lr-small | 52.1% | 0.27 | 0.0 (−14 to +14) | 5.6 s |
| encoder ens + EPSS | 47.9% | 0.38 | −4.2 (−9 to +3) | 5.6 s |
| CVSS | 45.0% | 0.14 | −7.1 (−24 to +6) | – |
| encoder, seed 0 / seed 1 | 41.7% / 41.7% | 0.15 / 0.18 | −10.4 (−26 to +6) | 2.8 s |
| tab-epss (boosting + EPSS) | 41.7% | 0.21 | −10.4 (−25 to +6) | 0.05 s |
| encoder ensemble | 38.3% | 0.18 | −13.8 (−30 to +4) | 5.6 s |
| tabular (boosting) | 35.4% | 0.18 | −16.7 (−33 to −2) | 0.06 s |
| Llama 3.2 3B + LoRA | (dropped: ~random on validation) | | | |

No learned model cleared the paired check, so the rule put EPSS in production and
lr-small in shadow (2026-11-09). EPSS changed scale in June 2026, and lr-small was then
promoted as a documented exception (2026-11-11; MODEL_CARD.md). Live, on closed windows,
lr-small reaches 61% recall at 10% against EPSS's 34%.

---

## 8. Why lr-small and not the encoder

1. **It ranked best where it counts.**
   - lr-small had the best pooled recall on the rolling folds, the evidence chosen before
     training.
   - The encoder was 12 points lower.
   - Every ensemble that added the encoder did not beat lr-small alone.
2. **The data cannot support 150M parameters.**
   - With 56 exploited core CVEs in training, the encoder memorised: training loss went
     near zero while dev precision stalled.
   - Its result moved about 7 points with the random seed.
   - lr-small has 13 numbers to estimate, so it is stable and refits identically every time.
3. **Most of the signal is not in the wording.** The strongest signals that vary within
   the queue are:
   - the vendor's recent KEV history;
   - whether the CVE came out alone or in a large batch;
   - EPSS;
   - CVSS.

   All four are structured facts. lr-small gets them directly; the encoder has to rediscover
   them from text (the history is in the text as a sentence). The few useful word-level
   signals (code execution, command injection, auth bypass) fit in a handful of keyword
   features.
4. **Every score can be explained.**
   - Each lr-small score is a sum of per-feature contributions, as in this live miss:

     > vendor KEV history below average: −0.72

   - `explain_score` in Ask EdgeWatch shows these contributions.
   - The Responsible AI page uses them to class *why* each exploited CVE was missed, and
     the fairness report reads them as weights.
   - An encoder needs approximate attribution methods (attention maps or SHAP over tokens),
     which are much harder to check.
5. **It is cheap and easy to operate.**
   - No GPU and no 600 MB weight files.
   - Scores a day's CVEs in 0.01 s against about 3 s for an encoder, and refits in seconds.
   - The frozen-weight checksum guards 13 numbers instead of a model directory.
   - It runs anywhere the pipeline runs (CI runs on Linux CPUs).
6. **Its failures can be fixed visibly.** Each candidate change is to a named feature, such
   as a longer, shrunk vendor history. It can be written down before the run and tested on
   the rolling folds. A change to a fine-tuned encoder (new data, new seed, new recipe)
   moves everything at once.

**What lr-small gives up.**

- Its edge over EPSS before deployment was within noise (+2.1, range −11 to +17). On the
  one-time test it was 4 points behind EPSS (also within noise).
- Its scores run low as probabilities (mean 0.018 against an observed 0.041), so the
  product shows ranks.
- The encoder catches some exploited CVEs that neither EPSS nor lr-small ranks highly. That
  is a real, complementary signal; there is not yet enough data to use it reliably.

---

## 9. When to revisit a neural model

Re-run the encoder under the same rolling procedure and promotion rule when any of these
hold:

- **More positives.** Roughly 150 or more exploited core edge CVEs for training, about
  three times today's count. The live split adds roughly 5 a month.
- **Day-one advisory text.** The daily job now fetches advisories for new CVEs (Part 3).
  Pages fetched within a few days of publication could give a text model information that
  structured features lack.
- **A complementary role.** For example, an encoder used only as one input to lr-small, or
  only for CVEs without an EPSS score. The goal is to catch the misses on the Responsible AI
  page without losing what lr-small already catches.

Write the change down first. Evaluate it on the rolling folds, never the test split. Run it
in shadow on live data before any promotion, and log it in the model change log.

---

## 10. Where generative models *are* used

Generative AI in EdgeWatch writes and checks. It does not rank.

| Feature | Model | Role |
|---|---|---|
| Briefs for flagged CVEs | base Llama 3.2 3B Instruct (4-bit, local, not fine-tuned) | writes 3–4 sentences from the day-one fact sheet; automatic checks and an analyst review (23/30 accurate) |
| Ask EdgeWatch | OpenAI chat model through read-only tools and retrieval | answers questions from EdgeWatch's own data; grounding checks |
| Judge | OpenAI chat model | double-checks figures in answers and the weekly summary against tool output |
| Advisory reading | OpenAI chat model | extracts quote-checked fields from vendor pages (hindsight, never a ranking input) |
| Weekly summary | OpenAI chat model | writes from computed facts; checked by regexes and the judge |

A generative model is good at reading and writing text. Turning text into a reliable
probability from a few dozen examples is not its strength. That split of roles came out of
the Track A and Track B results above.
