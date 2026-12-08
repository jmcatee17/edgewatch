# Data sheet: EdgeWatch's CVE, KEV, EPSS and advisory data

Responsible AI item 1. This describes the data behind the ranking models and Ask EdgeWatch,
as of 2026-12-03. How the data is stored and joined is in [ARCHITECTURE.md](ARCHITECTURE.md)
§§5–10.

## Why it was collected

To predict, from what is public on the day a CVE is published, whether CISA will list it
in KEV within 30 days. Only edge devices are covered, and the purpose is to help defenders
order their review queue.

## Sources and terms

All inputs are public. Nothing about the user or any organisation is collected.

| Source | What | How | Terms (check before redistributing) |
|---|---|---|---|
| NVD (NIST) | CVE records, CVSS, CPE configurations, change history (for day-one snapshots) | NVD API 2.0, daily | Public. NVD asks for the notice "uses data from the NVD API but is not endorsed or certified by the NVD". |
| CVE Program (cvelistV5) | CNA records: the text and affected products as the vendor filed them | GitHub release archive | CVE Program terms of use (attribution to the CVE Program). |
| CISA KEV | Known Exploited Vulnerabilities catalog: the labels | JSON feed, daily | US government work, public. |
| FIRST EPSS | Exploit Prediction Scoring System score on (or up to 7 days after) publication | EPSS API, daily | Free to use; FIRST asks for citation. |
| Vendor advisories | Pages linked from core edge CVEs' references (2,120 fetched from 46 domains as of 2026-12-08; up to 60 more a day) | One fetch per URL, robots.txt honoured, rate-limited | Vendor copyright. Used for retrieval (Ask EdgeWatch quotes short passages with a link to the source) and for the Part 3 advisory fields, each stored with a short quote and the fetch date. Never a ranking feature. |

## Composition

| | Count |
|---|---|
| CVEs loaded (published from 2021-11-01) | 245,411 |
| Tagged edge | 8,170 |
| Core edge CVEs graded (train / val / test / live) | 1,689 / 298 / 585 / 629 |
| Exploited within 30 days (train / val / test / live closed) | 56 / 14 / 25 / 30 |

- **Edge tagging.** A CVE is edge when a vendor and a product pattern in
  `edgewatch/edge_devices.toml` match. Evidence is tried strongest first: NVD CPE pairs,
  then the CNA's affected products, then KEV text, then the description.
- **Segments.** `core` is enterprise edge, which is what is graded. `soho` (consumer
  routers) and `non_edge` CVEs are used only as down-sampled training negatives, with
  sample weight 1/0.09.
- **Device categories** among graded core CVEs in the test period:

  | Category | Share |
  |---|---|
  | firewall/VPN | 34% |
  | router | 29% |
  | ADC | 22% |
  | edge management | 9% |
  | remote access | 4% |
  | email gateway | 2% |

## Labels

**label_30** is 1 when CISA added the CVE to KEV within 30 days of publication. It is null
until the 30 days have passed.

**KEV is a lower bound.** CVEs that were exploited but never listed count as negatives, so
some "false positives" are true. KEV also lists only what CISA could confirm, with a US
federal focus.

## Day-one facts and leakage

Each CVE's features come from a **day-one snapshot**:

- NVD's change history as of publication (`nvd_history`).
- Before November 2023, when NVD history is thin, the CNA's original record (`cna_record`).

Today's NVD record is never used for a graded row. Leakage controls are in ARCHITECTURE.md §10.

## Known issues

- **Two text sources.** Training mixes CNA records (before 2023-11) and NVD history (after),
  while validation and test are all NVD history. The fairness check finds no recall gap
  between them on the rolling folds: CNA 50% vs NVD 56%, within noise.
- **EPSS changed scale in June 2026.** The median EPSS of non-exploited edge CVEs rose about
  8×. Models using EPSS were evaluated on the old scale. A health check watches for this.
- **The device mix moves.** From 2026-10, routers are 52% of new core CVEs, driven by large
  Juniper batches, against 29% in the test period. A health check watches the mix.
- **CNA records can be edited** after publication. There is a small residual leakage risk for
  CNA-text training rows.
- **Small positive counts.** 14 to 48 exploited CVEs per evaluation, so differences under
  about 15 points are noise.

## Personal data

None is collected. Advisories and CVE records can name the researchers who reported a flaw,
as published by the vendor. EdgeWatch does not extract, index or display those names
separately.

## Maintenance

A launchd job runs daily: KEV, NVD updates, gap-fill, snapshots, EPSS, labels, live scoring
and briefs. System health shows the last run of each job and whether the data is fresh.
