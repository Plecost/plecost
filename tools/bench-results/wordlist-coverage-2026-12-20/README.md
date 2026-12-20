# Deep-mode wordlist size: coverage vs requests (2026-12-20)

Measure-only, no product code changed. Raw data in `raw/`: `wporg-popular-plugins.json` (79,539 plugins) and `wporg-popular-themes.json` (8,950 themes) = every `popular` page of the wordpress.org API (250 per page, one request at a time, 1 s apart; `fetch.py`), `coverage.json` (all numbers below, from `analyze_coverage.py`), `mock-paths-{fast,deep}.json` (every request path of a measured scan).

Inputs: CVE rows = `plecost-db` release `full.json` dated 2026-12-21 (`backfill3/release/full.json`; the older `backfill3/rel1/full.json` is 2026-12-20, the task path `backfill3/full.json` does not exist): 36,597 plugin rows (14,282 slugs), 1,918 theme rows (1,419 slugs). Rank = installs descending, ties (same bucket) in API order.

Caveats
- wp.org rounds `active_installs` to buckets (10+, 100+, ..., 10M+). "Share of installs" uses the bucket floor as the value, so it is a lower bound and the totals are approximate. Ties are large: "top 150" really means "about the 150 plugins with at least 400k installs"; the install threshold is the stable way to read a cutoff (second table).
- The installs share is plugin-installs (an install on a site counts once per plugin), i.e. the odds that a plugin found on a random site is in the list. Closed/removed plugins are not in the API, yet 7,558 of the 14,282 vulnerable plugin slugs (and 1,088 of 1,419 themes) are exactly that, so no wordlist can reach them: the CVE share tops out at 68.6% plugins / 24.8% themes even with the full 79,539 / 8,950.
- Our deep wordlist (the plecost-db DB used here) has 4,998 plugins (floor 1,000 installs) and 997 themes. Beyond it: 1,785 more plugins with 1,000+ installs are not in it (6,783 on the API at 1,000+ vs 4,998), and the long tail below 1,000 installs (72,756 plugins) holds 1.14% of installs.

## 1. Install coverage and CVE relevance, plugins

| Top N | Installs at rank N | Share of installs | CVE rows in top N | Distinct CVEs | Vulnerable slugs | High CVSS (>=7) rows |
|---|---|---|---|---|---|---|
| 150 (fast) | 400k+ | 65.68% | 4.84% | 4.86% | 0.94% | 495 |
| 500 | 80k+ | 82.06% | 11.89% | 11.94% | 2.86% | 1,302 |
| 1,000 | 30k+ | 89.77% | 20.56% | 20.65% | 5.33% | 2,239 |
| 2,000 | 10k+ | 94.23% | 30.28% | 30.37% | 9.85% | 3,409 |
| 3,000 | 5k+ | 96.50% | 37.29% | 37.37% | 13.63% | 4,348 |
| 5,000 (deep today) | 1k+ | 98.30% | 46.81% | 46.89% | 20.46% | 5,599 |
| all 79,539 | 0+ | 100% | 68.63% | 68.74% | 47.08% | 8,397 |

Of 36,597 rows (36,389 CVEs, 14,282 slugs, 13,245 high CVSS): ranks 2,001-5,000 hold 6,050 CVE rows (6,022 CVEs), 1,515 vulnerable slugs, 2,190 high-CVSS rows. KEV/exploit flag: 3 rows in total, 0 in ranks 2,001-5,000.

By install threshold (no tie ambiguity), plugins:

| Installs >= | Plugins | Share of installs | CVE rows | Vulnerable slugs |
|---|---|---|---|---|
| 1M | 65 | 50.31% | 1.99% | 59 |
| 100k | 456 | 80.84% | 10.42% | 375 |
| 10k | 2,106 | 94.56% | 31.18% | 1,462 |
| 5k | 3,144 | 96.72% | 38.16% | 2,027 |
| 1k | 6,783 | 98.86% | 53.04% | 3,638 |
| 100 | 16,628 | 99.77% | 64.17% | 5,573 |

## 2. Themes

| Top N | Installs at rank N | Share of installs | CVE rows | Distinct CVEs | Vulnerable slugs |
|---|---|---|---|---|---|
| 50 (fast) | 10k+ | 79.23% | 3.23% | 3.46% | 1.48% |
| 200 | 2k+ | 86.88% | 7.66% | 7.71% | 5.43% |
| 500 | 900+ | 90.40% | 12.20% | 11.90% | 10.22% |
| 1,000 (deep today, 997 in list) | 400+ | 93.28% | 16.21% | 15.53% | 14.24% |
| all 8,950 | 0+ | 100% | 24.82% | 22.01% | 23.33% |

Themes ranks 501-1,000: 77 CVE rows, 57 slugs, 27 high CVSS. Themes are cheap (999 requests in deep).

## 3. Requests per module (measured)

Original access logs are gone (the DVWP/clean/WAF containers were removed; the raw dirs of competitors-2 and final-validation-2 only keep per-run counts, no paths). So I re-measured: `plecost scan --force` fast and `--deep` against a local mock that answers 404 to everything and logs every path (the same 4,998/997 wordlists). A real WordPress adds the probes of what it has (readme fetches, hits), so treat as the floor; the 404 target is in directory mode (1 request per slug; a server that cannot use directory mode falls back to up to 3 readme probes per slug, i.e. up to ~15k plugin requests in deep).

| Path prefix | Fast | Deep | Deep share |
|---|---|---|---|
| /wp-content/plugins/ | 172 | 5,020 | 58.9% |
| /wp-content/uploads/ | 324 | 1,905 | 22.3% |
| /wp-content/themes/ | 52 | 999 | 11.7% |
| /wp-content/mu-plugins/ | 53 | 121 | 1.4% |
| other under /wp-content/ | 41 | 50 | 0.6% |
| /wp-includes/ + /wp-admin/ | 96 | 180 | 2.1% |
| root, wp-json, xmlrpc, others | 149 | 254 | 3.0% |
| Total | 887 | 8,529 | 100% |

Reference from the real targets (`final-validation-2`, after the request fix): deep = 8,093 requests / 54 s on DVWP, 10,939 / 76 s on the clean site; fast 661 / 1,028. So the whole deep scan is about 150 req/s, and 3,000 requests are about 20 s.

## 4. Trade-off and recommendation

| Option (plugins / themes) | Plugin+theme requests | Saved vs today (of ~8.5k) | Installs covered (plugins) | CVE rows lost (plugins) |
|---|---|---|---|---|
| Today: 5,000 / 1,000 | 6,019 | 0 | 98.30% | 0 |
| 3,000 / 1,000 | 4,019 | 2,000 (23%) | 96.50% | 9.5 points (3,482 rows) |
| 2,000 / 500 | 2,520 | 3,500 (41%) | 94.23% | 16.5 points (6,050 rows) |
| 1,000 / 200 | 1,220 | 4,800 (56%) | 89.77% | 26.3 points (9,605 rows) |

Recommendation: keep deep as it is (5,000 / 1,000). Going to 2,000 / 500 saves 3,500 requests (about 25 s of a 54-76 s scan) and loses only 4.1 points of installs, but 6,050 CVE rows (1,515 vulnerable slugs, 2,190 high CVSS) that deep exists to find; the rows are concentrated in many small plugins, which is where an exhaustive mode earns its name. The scanner already costs little time, so the saving is mostly noise toward the target/WAF, not speed. If a middle tier is wanted, the best break is the 10k-installs threshold (2,106 plugins, 94.6% of installs, 31% of CVE rows) rather than a rank number, because rank cuts fall inside a bucket.
The sharper finding is on the fast side: top 150 covers 65.7% of installs but only 4.8% of CVE rows; top 500 (+350 requests, ~2 s) gives 82.1% of installs and 11.9% of CVE rows.

Not checked: the real-WordPress per-prefix split (no logs), directory-mode fallback cost on a live site, and whether the rank-by-installs order inside a bucket matches the DB wordlist order.
