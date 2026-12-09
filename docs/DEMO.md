# EdgeWatch: 5-minute demo

One story runs through the whole demo: **CVE-2026-123039**, a Check Point Gaia OS flaw.
EdgeWatch flagged it in the top 3% on its first day, CISA listed it in KEV the next day,
and the vendor's advisory reports active exploitation.

Checked against the live dashboard on 2026-12-08. Figures can move a little as new CVEs
arrive; the numbers below are what the pages showed that day.

---

## Before you start (5 minutes beforehand)

1. Start the dashboard:

   ```bash
   cd ~/Desktop/generative_ai/edgewatch && PYTHONPATH=$PWD /opt/anaconda3/bin/python -m edgewatch.cli serve
   ```

   Use the Anaconda Python: it has the chat extras, which `.venv` does not. Ask EdgeWatch and
   the judge need `OPENAI_API_KEY` in `.env`.
2. **Warm up Ask EdgeWatch.** Ask it one throwaway question. The first answer after a
   restart loads the embedding model and takes longer.
3. Open these five tabs, in order:
   - `http://127.0.0.1:8000/brief`
   - `http://127.0.0.1:8000/cve/CVE-2026-123039`
   - `http://127.0.0.1:8000/ask`
   - `http://127.0.0.1:8000/weekly`
   - `http://127.0.0.1:8000/responsible`
4. On the brief tab, click **30D** beforehand. The default 14-day window holds almost
   nothing today.
5. Set the browser zoom so the whole first screen of each page fits. Keep screenshots of
   each page as a backup in case the network fails.

---

## Click path and voice track

### 0. Why EdgeWatch, about 20 s

**Click:** nothing yet. Start on the **Today's brief** tab.

> "Why build this? Look at Salt Typhoon, the China-linked campaign inside major telecom
> networks. It got in mostly through *known*, already-patched flaws in internet-facing
> routers and VPN gear, including Cisco IOS XE bugs from 2023. The flaws were public; the
> problem was knowing which ones to patch first. And AI is now on both sides. In July 2026
> Hugging Face disclosed a breach of its production systems that it attributes to an
> autonomous AI agent. So AI has to help defenders keep up, and it has to be checked like
> any other component. EdgeWatch is built on both ideas."

### 1. Today's brief, about 40 s

**Click:** the **Today's brief** tab, already on **30D**. Point at the four stat tiles, then
the first queue row.

> "EdgeWatch watches newly published vulnerabilities in edge devices: firewalls, VPN
> gateways, routers. CISA's Known Exploited list usually confirms exploitation days or weeks
> too late.
>
> Every day it ranks the new edge CVEs so an analyst knows what to look at first. In the last
> 30 days, 149 core edge CVEs came in. The model flags the top 10%, which is 4 here. Its live
> recall is 61%: of the CVEs actually exploited, 61% landed in that top slice.
>
> The top row is a Check Point Gaia OS flaw. It was ranked top 3% on day one, and see the KEV
> tag: CISA listed it one day later. Each flagged CVE also gets a short brief, labelled
> machine-written. One brief below even carries a 'check: claims_exploited' tag, which means
> our automatic checks caught the model overclaiming."

### 2. CVE page: scores, explanation, vendor advisory, about 60 s

**Click:** the **CVE-2026-123039** link in the first row (or the second tab). Move from the
**Day one** panel to **Scores**, then **Brief**, then **Hindsight**, then **Vendor
advisory**. Hover over one **Fixed in** value.

> "This page separates what was known on publication day from what we learned afterwards.
>
> **Day one:** a root daemon listening on a world-writable local socket. CVSS 7.8, EPSS only
> 1.3%, and it was published alone, as an out-of-band advisory. That last fact matters a lot
> to the model.
>
> **Scores:** our production model, lr-small, puts it in the top 2.6%. EPSS, the industry
> benchmark, puts it at 8.8%, and plain CVSS at 38%. So CVSS alone would have buried it.
>
> **Brief:** written by a local Llama 3.2. It's accurate, but notice the advice to 'restrict
> the management interface'. For a local socket flaw that's generic. Our review of 30 briefs
> found exactly this pattern, and I'll come back to it on the Responsible AI page.
>
> **Hindsight**, kept apart: KEV added it the next day.
>
> **Vendor advisory:** a language model read Check Point's page and pulled out the fixed
> versions, the workaround (stop the dynamic_server process) and that the vendor reports
> active exploitation. Every value must quote the page. Hover and you see the exact sentence
> it came from. If the quote isn't found, the value is dropped. Across 2,000 advisories,
> 98.5% of the extracted fields passed that check."

### 3. Ask EdgeWatch with a second check, about 65 s

**Click:** **Ask about it** (top right of the CVE page). The Ask page opens and sends
*"Why is CVE-2026-123039 ranked where it is?"* on its own. The answer takes about 15 s;
talk while it streams. Then point at **"Double-checking the figures"** under it.

> "Ask EdgeWatch is a chat assistant. It can't make things up from memory: it has to look
> things up with read-only tools. Here it pulled the CVE record, the scorecard and the
> model's own explanation.
>
> So it says *why*: published alone raised the score, being an authentication-type flaw
> raised it, and local access lowered it. Those are the actual weights of the logistic
> regression, not a story. And it ends with the model's live recall, so nobody reads a rank
> as a verdict.
>
> Before an answer is shown, regex checks verify every CVE id, figure and KEV claim against
> what the tools returned. Then a second model, the judge, re-reads each claim against the
> same data. That's the 'Double-checking the figures' line."

- **If a "Second check" note appears under the answer:**

  > "And here it caught something. The note says one sentence isn't supported by the
  > data. In a rehearsal it caught the answer saying EPSS lowered the score, when the
  > explanation shows EPSS raised it. On a test set of planted misreadings like that, the
  > judge caught 31 of 34; the regex checks alone caught 3."

- **If no note appears:**

  > "No note means every claim it checked matched the lookups. This one checked 14. When
  > it does find a problem, a note appears right here. On planted misreadings it caught
  > 31 of 34, where the regexes alone caught 3."

**Optional follow-up**, only if time allows. Type *"Is there a fix, and has the vendor seen
exploitation?"*. It answers from the advisory fields: the fixed Jumbo Hotfix takes, the
workaround, and "vendor reports exploitation", all with the fetch date.

### 4. Weekly summary, about 40 s

**Click:** the **Weekly summary** icon in the left rail (calendar icon). It opens on
**2026-W46**.

> "Every week EdgeWatch writes a 'what changed for edge devices' summary. The language model
> writes only from facts EdgeWatch computes, shown on the right: new KEV entries and whether
> we flagged each on day one, what we flagged, which vendors are trending.
>
> Same Check Point CVE: listed in KEV, and we flagged it. There's also a miss, a Barracuda
> CVE we ranked outside the top 10%. We show both.
>
> The text goes through the same checks as the chat. The first draft quoted a '90%' that
> wasn't in the facts. It was rewritten once and then passed all 23 claims the judge
> checked. That's what 'checked · rewritten once' at the top means."

### 5. Responsible AI page, about 55 s

**Click:** the **Responsible AI** icon (shield). It opens on **Live**. Move from the stat
strip to **Why exploited CVEs were missed**, then **Missed**, then **False alarms** (point
at the "Vendor says exploited" column), then **How the model could change**, then scroll
down to **Language-model checks**.

> "This page is about where EdgeWatch is wrong.
>
> Live, 13 of 32 exploited CVEs were missed. For each one we show which feature pulled the
> score down. The biggest reason, 8 of 13, is that the vendor had less KEV history than
> average. The model leans on a vendor's track record, so rare vendors get under-ranked.
> Our fairness check flags the same thing for routers.
>
> On the other side, 29 of 48 flags weren't in KEV within 30 days. But look at this column:
> for some of them the vendor's own advisory says they were exploited. KEV is a lower bound.
>
> Each miss type comes with a candidate fix, and with the rule that any change goes through
> walk-forward evaluation and a promotion rule fixed in advance. We don't tune to these
> examples.
>
> And at the bottom, every language-model check in one place: the brief review at 23 of 30
> accurate, the chat evaluation, the judge, and the advisory quote check."

### 6. Close, about 20 s

> "So: a ranking model that's simple on purpose. A 12-feature logistic regression beat a
> fine-tuned ModernBERT encoder on our data and can explain every score. Around it,
> generative AI reads, writes and answers, and every one of those outputs is checked before
> anyone relies on it."

---

## Timing

| Section | Time | Running total |
|---|---|---|
| Why EdgeWatch | 0:20 | 0:20 |
| Today's brief | 0:40 | 1:00 |
| CVE page | 1:00 | 2:00 |
| Ask EdgeWatch | 1:05 | 3:05 |
| Weekly summary | 0:40 | 3:45 |
| Responsible AI | 0:55 | 4:40 |
| Close | 0:20 | 5:00 |

If you run long, cut the optional chat follow-up and shorten the false-alarm point.

## Likely questions

- **"Where do the Salt Typhoon and Hugging Face facts come from?"**
  - Salt Typhoon: the joint advisory led by CISA and NSA
    ([summary by the Australian Cyber Security Centre](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/countering-chinese-state-sponsored-actors-compromise-of-networks-worldwide-to-feed-global-espionage-system)),
    and Recorded Future's analysis of CVE-2023-20198 and CVE-2023-20273
    ([TechTarget](https://www.techtarget.com/cybersecurity/news/366619108/Salt-Typhoon-compromises-telecom-providers-Cisco-devices)).
  - Hugging Face: the company's own [disclosure](https://huggingface.co/blog/security-incident-july-2026)
    and [TechCrunch](https://techcrunch.com/2026/07/20/hugging-face-confirms-breach-affected-internal-datasets-and-credentials-urges-users-to-take-action/).
    Who ran the agent has not been publicly confirmed, so don't name one.

- **"Why is the rank 2.1% on the weekly page and 2.6% on the CVE page?"** Ranks are among
  the live CVEs scored in the trailing 180 days *as of a date*. The weekly facts were fixed
  at the end of that week; the CVE page uses today.
- **"Does it beat EPSS?"** Before deployment it couldn't be told apart: +2 points on the
  rolling folds, −4 on test, both within noise. EPSS then changed scale in June 2026. Since
  then lr-small leads live, 61% against 35%, on 31 exploited CVEs. It was promoted as a
  documented exception, recorded in the change log. (docs/MODEL_CARD.md)
- **"Why not the transformer?"** The encoder scored 41.7% against lr-small's 54.2% on the
  rolling folds. With 56 exploited training examples, it memorised them. (docs/MODELS.md)
- **"Who reviewed the briefs?"** 1 verdict is the project owner's; 29 are an AI reviewer
  acting as an analyst, labelled as such. (docs/RESPONSIBLE_AI.md §3)
- **"What leaves the machine?"** Questions, thread history and public data go to OpenAI
  with `store=False`. The ranking model and the briefs run locally.
