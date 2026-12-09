# EdgeWatch: 5-minute demo

Written for an audience with little security background. Every term is explained the first
time it's spoken. The focus is on the **generative AI**: where it is used, and how each use
is checked.

One example runs through the whole demo: a security flaw in Check Point firewalls,
**CVE-2026-123039**. EdgeWatch put it near the top of its list on day one. The government
confirmed attackers were using it the next day.

Numbers checked against the live dashboard on 2026-12-08. They can shift a little as new
flaws arrive.

---

## Words to know

Say these in plain words when they first come up.

| Term | Say it as |
|---|---|
| **Vulnerability** | "a security flaw in a product" |
| **CVE** (e.g. CVE-2026-123039) | "the ID number every publicly known flaw gets" |
| **Edge device** | "the boxes that connect a company to the internet: firewalls, VPNs, routers" |
| **Exploited** | "attackers actually used it" |
| **KEV** | "the government's list of flaws attackers are known to be using" (CISA's Known Exploited Vulnerabilities list) |
| **Patch** | "the vendor's fix" |
| **Vendor advisory** | "the vendor's web page announcing the flaw and the fix" |
| **CVSS** | "a severity score from 0 to 10: how bad it *could* be" |
| **EPSS** | "the industry's standard model that guesses how likely a flaw is to be used" |
| **Recall** | "of the flaws attackers really used, how many we had near the top" |

---

## Before you start

1. Start the dashboard. Use Anaconda's Python, which has the chat packages. Ask EdgeWatch
   needs `OPENAI_API_KEY` in `.env`.

   ```bash
   cd ~/Desktop/generative_ai/edgewatch && PYTHONPATH=$PWD /opt/anaconda3/bin/python -m edgewatch.cli serve
   ```

2. Ask EdgeWatch one throwaway question. The first answer after a restart is slow.
3. Open five tabs:
   - `http://127.0.0.1:8000/brief`
   - `http://127.0.0.1:8000/cve/CVE-2026-123039`
   - `http://127.0.0.1:8000/ask`
   - `http://127.0.0.1:8000/weekly`
   - `http://127.0.0.1:8000/responsible`
4. On the brief tab, click **30D**. The default 14 days shows almost nothing.
5. Take a screenshot of each page as a backup.

---

## The script

The demo shows generative AI doing **five jobs**, and how each one is checked:

1. writes a short brief for each flagged flaw;
2. reads vendor web pages and pulls out the fix;
3. answers questions in a chat assistant;
4. double-checks those answers as a second AI;
5. writes a weekly summary.

### 0. Why this matters, 20 s

**Click:** nothing. Stay on the brief tab.

> "Thousands of security flaws are published every year. Nobody can fix them all at once,
> so the real question is: which ones first?
>
> Get it wrong and it's costly. The Salt Typhoon hackers got into major phone companies
> mostly through *old, already-fixed* flaws in internet-facing equipment. The fix existed.
> It just wasn't applied in time.
>
> And AI is now on the attacking side too. This July, Hugging Face said an autonomous AI
> agent broke into its systems. So defenders need AI as well, and that AI has to be
> checked."

### 1. Today's list, 35 s

**Click:** the brief tab, on **30D**. Point at the four numbers at the top, then the first
row.

> "EdgeWatch watches one kind of product: edge devices. Those are the firewalls, VPNs and
> routers that connect a company to the internet. They're attackers' favorite way in.
>
> Every day it ranks the new flaws from most to least worrying. A machine-learning model
> does the ranking, and the top 10% get flagged. In the last 30 days: 149 new flaws, 4
> flagged.
>
> Top row: a Check Point firewall flaw. Flagged on day one. See this tag? The government
> added it to its 'attackers are using this' list the very next day."

### 2. One flaw up close, 65 s (generative AI jobs 1 and 2)

**Click:** **CVE-2026-123039** in the first row. Point at **Scores**, then **Brief**, then
scroll to **Vendor advisory** and hover over a **Fixed in** value.

> "**Scores.** Our model put this flaw in the top 3%. The industry's standard model, EPSS,
> put it at 9%. The plain severity score put it around the middle. Going by severity alone,
> you'd have missed it.
>
> **Brief.** This paragraph was written by generative AI: Llama 3.2, a small open model
> running on this laptop. It explains the flaw in plain English for an analyst. It's
> labeled 'machine-written' on purpose. We reviewed 30 of these briefs: 23 were accurate.
> The most common problem is generic advice, like this one's.
>
> **Vendor advisory.** Here a second language model read Check Point's own web page. It
> pulled out which versions fix the flaw, a workaround, and that Check Point says it's
> being attacked.
>
> Language models can make things up, so every value must come with a word-for-word quote
> from the page. [hover] Here's the quote. If we can't find the quote on the page, we throw
> the value away. Across 2,000 vendor pages, 98.5% of values passed."

### 3. Ask EdgeWatch, 75 s (generative AI jobs 3 and 4)

**Click:** **Ask about it** (top right). The question sends itself. The answer takes about
15 seconds; keep talking while it appears. Then point at **"Double-checking the figures"**.

> "This is Ask EdgeWatch, a chat assistant built on an OpenAI model. You can ask it
> anything about the data.
>
> The important part is how it answers. It isn't allowed to answer from memory. It's an
> *agent*: it has tools to look things up in our database and search our documents, and it
> has to use them. Here it looked up the flaw, the model's accuracy, and *why* the model
> scored it high.
>
> So the answer gives real reasons: published on its own as an emergency fix, a login
> bypass, and it needs local access, which counts against it. And it ends with how accurate
> the model is, so no one treats a ranking as proof.
>
> Then two checks. First, simple code checks that every number and ID in the answer
> matches what the tools returned. Second, a *different* AI acts as a judge. It reads each
> claim against the same data. That's this 'double-checking' line."

**If a "Second check" note appears**, point at it:

> "And it caught one. The judge says this sentence isn't backed by the data. In testing,
> we planted 34 subtle mistakes. The judge caught 31. The simple checks caught only 3."

**If no note appears:**

> "No note means every claim passed. When something's wrong, a note appears right here. In
> testing, we planted 34 subtle mistakes. The judge caught 31. The simple checks caught only
> 3."

### 4. Weekly summary, 40 s (generative AI job 5)

**Click:** the calendar icon in the left bar. It opens on week **2026-W46**.

> "Every week, generative AI writes a summary of what changed. Notice the two halves. On
> the right are facts our code computed. On the left is the AI's write-up. The AI may only
> use those facts.
>
> It's honest both ways. Our Check Point flaw is a hit. This Barracuda flaw is a miss: we
> didn't flag it.
>
> The same judge checks this text. The first draft used a number that wasn't in the facts.
> It was sent back, rewritten once, and passed. That's what this label says."

### 5. Responsible AI, 45 s

**Click:** the shield icon. Point at the numbers at the top, then **Why exploited CVEs were
missed**, then scroll to **Language-model checks** at the bottom.

> "This page is about where EdgeWatch is wrong.
>
> Of 32 flaws attackers really used, we missed 13. For each miss we show why. The biggest
> reason: the model trusts a vendor's track record, so rarely attacked vendors get ranked
> too low.
>
> And at the bottom, every generative AI job in one table, with how it's checked and its
> score."

### 6. Close, 20 s

> "One last finding. We also tried using generative AI to make the prediction itself. We
> fine-tuned two language models to rank flaws. Both lost to a simple model with 12
> inputs. With so few real attacks to learn from, they memorized the examples.
>
> So the lesson: use generative AI where it shines, reading and writing, and check every
> output before anyone relies on it."

---

## Timing

| Section | Time | Running total |
|---|---|---|
| Why this matters | 0:20 | 0:20 |
| Today's list | 0:35 | 0:55 |
| One flaw up close | 1:05 | 2:00 |
| Ask EdgeWatch | 1:15 | 3:15 |
| Weekly summary | 0:40 | 3:55 |
| Responsible AI | 0:45 | 4:40 |
| Close | 0:20 | 5:00 |

Running long? Shorten the Responsible AI section to the miss count and the bottom table.

---

## If someone asks

- **"Which AI models?"**
  - Briefs: Llama 3.2 3B, running locally.
  - Chat, advisory reading, weekly summary and the judge: OpenAI models.
  - The ranking itself: a logistic regression, which is plain statistics, not generative AI.
- **"What did you fine-tune?"**
  - ModernBERT, a text-reading language model, with a new prediction layer on top. It
    reached 42% recall against the simple model's 54%.
  - Llama 3.2 3B with LoRA, a cheap way to fine-tune by training small add-on weights. It
    was no better than random and was dropped.
  - Details: [MODELS.md](MODELS.md).
- **"How much does the AI cost?"**
  - About a tenth of a cent per chat question.
  - $1.71 to read 2,000 vendor pages.
- **"Is your model better than EPSS?"** Since it went live, it caught 61% of the attacked
  flaws in its top 10%, against EPSS's 35%. That's on only 31 attacked flaws, so the margin
  is uncertain.
- **"Who reviewed the briefs?"**
  - One verdict is the project owner's.
  - The other 29 are an AI acting as a security analyst, labeled as such.
- **"What data leaves the laptop?"** Chat questions and public flaw data go to OpenAI,
  which is told not to store them. The ranking model and the briefs run locally.
- **"Sources for Salt Typhoon and Hugging Face?"**
  - Salt Typhoon: the
    [joint CISA/NSA advisory, as summarized by the Australian Cyber Security Centre](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/countering-chinese-state-sponsored-actors-compromise-of-networks-worldwide-to-feed-global-espionage-system),
    and [TechTarget](https://www.techtarget.com/cybersecurity/news/366619108/Salt-Typhoon-compromises-telecom-providers-Cisco-devices).
  - Hugging Face: [its own disclosure](https://huggingface.co/blog/security-incident-july-2026)
    and [TechCrunch](https://techcrunch.com/2026/07/20/hugging-face-confirms-breach-affected-internal-datasets-and-credentials-urges-users-to-take-action/).
    Don't name who ran the AI agent: that hasn't been confirmed.
