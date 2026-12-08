# Threat Intelligence Aggregator (Non-AI)

Python toolkit that collects IOC feeds, parses/normalizes them, correlates repeated
indicators across feeds, generates blocklists and exports a TI report. No AI/ML used.

## Run
```
python generate_sample_feeds.py      # creates demo feeds in ./sample_feeds (fake/reserved indicators)
python ti_aggregator.py              # runs the full pipeline, writes to ./output
python ti_aggregator.py feeds/ https://example.org/feed.txt --out results --min-severity medium --no-test-nets
```
Requires Python 3.8+. `requests` is optional (used to fetch feed URLs).

## Modules (all in ti_aggregator.py)
| Project module | Function(s) |
|---|---|
| IOC Feed Parser | `load_feeds`, `parse_feed`, `extract_indicators` (CSV/TXT/JSON/STIX, defang handling) |
| Normalization Engine | `normalize`, `build_database` (validation, dedup, metadata: source/timestamp/category) |
| IOC Correlation Engine | `correlate` (feeds per indicator -> Low/Medium/High + risk score) |
| Blocklist Generator | `generate_blocklists` (IP, domain, URL, hash, email; TXT/CSV/JSON) |
| Reporting Module | `export_datasets`, `write_report` (Markdown + JSON) |

## Severity logic
1 feed = Low (25) | 2 feeds = Medium (55) | 3+ feeds = High (85-100). Change with `--high-threshold`.

## Notes
- Private, loopback and reserved IPs are dropped. RFC 5737 documentation ranges are kept for the demo;
  use `--no-test-nets` with real feeds.
- Demo data is synthetic: documentation IPs, `.example` domains, hashes of dummy strings.
