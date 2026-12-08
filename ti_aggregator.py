#!/usr/bin/env python3
"""
Threat Intelligence Aggregator (Non-AI)
=======================================
Collects IOC feeds (CSV / TXT / JSON / STIX, local files or URLs), parses and
validates indicators, normalizes them into one structure, correlates repeated
indicators across feeds, generates blocklists and exports a final TI report.

Pipeline (matches the project flowchart):
    1. Load feeds  ->  2. Parse indicators  ->  3. Normalize & validate
    4. Correlation engine  ->  5. Blocklist generation  ->  6. Final report

Usage:
    python ti_aggregator.py                              # uses ./sample_feeds
    python ti_aggregator.py feeds_dir feed.csv https://example.org/feed.txt
    python ti_aggregator.py --out results --min-severity medium

Only the standard library is required (requests is used if installed).
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import requests  # optional, used for fetching feed URLs
except ImportError:  # pragma: no cover
    requests = None

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
IOC_TYPES = ["ip", "domain", "url", "hash", "email"]
SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}

# hashlib is used to derive the valid hex-digest lengths (md5=32, sha1=40, sha256=64)
HASH_LENGTHS = {
    len(hashlib.md5(b"").hexdigest()): "md5",
    len(hashlib.sha1(b"").hexdigest()): "sha1",
    len(hashlib.sha256(b"").hexdigest()): "sha256",
}

# Reserved documentation ranges - allowed so the bundled demo data works.
TEST_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

# "domains" that are really file names
NOT_TLDS = {"txt", "csv", "json", "xml", "exe", "dll", "html", "htm", "php",
            "js", "png", "jpg", "gif", "pdf", "doc", "docx", "log", "bat",
            "tmp", "dat", "bin"}

CATEGORY_KEYS = {"category", "threat_type", "threat", "label", "tag"}

CATEGORY_GUESS = [  # filename keyword -> category
    ("phish", "phishing"), ("ransom", "ransomware"), ("botnet", "botnet"),
    ("c2", "c2"), ("malware", "malware"), ("scan", "scanner"), ("spam", "spam"),
]

# --------------------------------------------------------------------------
# Regular expressions (module: IOC Feed Parser)
# --------------------------------------------------------------------------
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>,;]+", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def refang(text):
    """Undo common 'defanging' (hxxp, [.], (.), [at], [:])."""
    text = re.sub(r"hxxp", "http", text, flags=re.I)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"),
                 ("[at]", "@"), ("(at)", "@")):
        text = text.replace(a, b)
    return text


def extract_indicators(text):
    """Return a list of (ioc_type, raw_value) found in free text."""
    text = refang(text)
    found = []
    for ioc_type, regex in (("url", URL_RE), ("email", EMAIL_RE),
                            ("hash", HASH_RE), ("ip", IPV4_RE),
                            ("domain", DOMAIN_RE)):
        for m in regex.findall(text):
            found.append((ioc_type, m))
        text = regex.sub(" ", text)  # avoid double counting (e.g. host inside URL)
    return found


# --------------------------------------------------------------------------
# STEP 1 - Load feeds
# --------------------------------------------------------------------------
class Feed:
    def __init__(self, name, kind, text):
        self.name, self.kind, self.text = name, kind, text
        self.category = guess_category(name)
        self.stats = Counter()


def guess_category(name):
    low = name.lower()
    for key, cat in CATEGORY_GUESS:
        if key in low:
            return cat
    return "unknown"


def sniff_kind(name, text):
    ext = os.path.splitext(urlparse(name).path)[1].lower().lstrip(".")
    if ext in ("csv", "txt", "json"):
        return ext
    if ext == "stix":
        return "json"
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        return "json"
    first = next((l for l in text.splitlines() if l.strip() and not l.startswith("#")), "")
    return "csv" if "," in first else "txt"


def fetch_url(url):
    if requests is not None:
        r = requests.get(url, timeout=20)
        r.raise_for_status()
        return r.text
    with urllib.request.urlopen(url, timeout=20) as r:  # pragma: no cover
        return r.read().decode("utf-8", errors="replace")


def load_feeds(sources):
    feeds = []
    for src in sources:
        try:
            if src.lower().startswith(("http://", "https://")):
                text = fetch_url(src)
                name = urlparse(src).netloc + urlparse(src).path
                feeds.append(Feed(name, sniff_kind(src, text), text))
            elif os.path.isdir(src):
                for fn in sorted(os.listdir(src)):
                    if fn.lower().endswith((".csv", ".txt", ".json", ".stix")):
                        feeds.extend(load_feeds([os.path.join(src, fn)]))
            elif os.path.isfile(src):
                with open(src, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                feeds.append(Feed(os.path.basename(src), sniff_kind(src, text), text))
            else:
                print(f"  [!] Skipping (not found): {src}")
        except Exception as exc:  # network errors, permissions, etc.
            print(f"  [!] Could not load {src}: {exc}")
    return feeds


# --------------------------------------------------------------------------
# STEP 2 - Parse indicators (module: IOC Feed Parser)
# --------------------------------------------------------------------------
def _walk_json(node, category, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if k.lower() in CATEGORY_KEYS and isinstance(v, str):
                category = v
        for v in node.values():
            _walk_json(v, category, out)
    elif isinstance(node, list):
        for v in node:
            _walk_json(v, category, out)
    elif isinstance(node, str):
        for t, v in extract_indicators(node):
            out.append((t, v, category))


def parse_feed(feed):
    """Return raw indicators as (type, raw_value, category) tuples."""
    raw = []
    if feed.kind == "json":
        try:
            data = json.loads(feed.text)
        except json.JSONDecodeError as exc:
            print(f"  [!] {feed.name}: invalid JSON ({exc})")
            return raw
        if isinstance(data, dict) and data.get("type") == "bundle":      # STIX 2.x
            feed.stats["format_stix"] = 1
            for obj in data.get("objects", []):
                if obj.get("type") == "indicator":
                    labels = obj.get("labels") or []
                    cat = labels[0] if labels else feed.category
                    for t, v in extract_indicators(obj.get("pattern", "")):
                        raw.append((t, v, cat))
        else:
            _walk_json(data, feed.category, raw)
    elif feed.kind == "csv":
        lines = [l for l in feed.text.splitlines() if l.strip() and not l.startswith("#")]
        rows = list(csv.reader(lines))
        cat_idx = None
        if rows:
            for i, col in enumerate(rows[0]):
                if col.strip().lower() in CATEGORY_KEYS:
                    cat_idx = i
        for row in rows:
            cat = row[cat_idx].strip() if cat_idx is not None and cat_idx < len(row) else feed.category
            cells = [c for i, c in enumerate(row) if i != cat_idx]
            for t, v in extract_indicators(" ".join(cells)):
                raw.append((t, v, cat or feed.category))
    else:  # txt
        for line in feed.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            for t, v in extract_indicators(line):
                raw.append((t, v, feed.category))
    return raw


# --------------------------------------------------------------------------
# STEP 3 - Normalization engine
# --------------------------------------------------------------------------
def normalize(ioc_type, value, allow_test_nets=True):
    """Return (canonical_value, extra) or (None, reason)."""
    value = value.strip().strip("'\"")
    if ioc_type == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None, "invalid"
        in_test = any(ip in n for n in TEST_NETS) if ip.version == 4 else False
        if not (ip.is_global or (allow_test_nets and in_test)):
            return None, "non_routable"
        return str(ip), None
    if ioc_type == "domain":
        d = value.lower().rstrip(".")
        if len(d) > 253 or d.rsplit(".", 1)[-1] in NOT_TLDS:
            return None, "invalid"
        return d, None
    if ioc_type == "url":
        u = value.rstrip(".,)];'\"")
        p = urlparse(u)
        if p.scheme.lower() not in ("http", "https", "ftp") or not p.netloc:
            return None, "invalid"
        return p._replace(scheme=p.scheme.lower(), netloc=p.netloc.lower()).geturl(), None
    if ioc_type == "hash":
        h = value.lower()
        if len(h) not in HASH_LENGTHS:
            return None, "invalid"
        return h, HASH_LENGTHS[len(h)]
    if ioc_type == "email":
        return value.lower(), None
    return None, "invalid"


def build_database(feeds, allow_test_nets=True):
    """Normalize every feed into a single {(type,value): record} database."""
    db = {}
    for feed in feeds:
        seen_in_feed = set()
        raw = parse_feed(feed)
        feed.stats["raw"] = len(raw)
        for t, v, cat in raw:
            canon, extra = normalize(t, v, allow_test_nets)
            if canon is None:
                feed.stats["invalid" if extra == "invalid" else "non_routable"] += 1
                continue
            key = (t, canon)
            if key in seen_in_feed:
                feed.stats["duplicates"] += 1
                continue
            seen_in_feed.add(key)
            feed.stats["valid_unique"] += 1
            rec = db.setdefault(key, {
                "type": t, "value": canon,
                "hash_type": extra if t == "hash" else "",
                "sources": set(), "categories": set(), "first_seen": now_iso(),
            })
            rec["sources"].add(feed.name)
            rec["categories"].add((cat or "unknown").strip().lower())
    return db


# --------------------------------------------------------------------------
# STEP 4 - IOC correlation engine
# --------------------------------------------------------------------------
def correlate(db, high_threshold=3, medium_threshold=2):
    """Score each indicator by how many *different feeds* report it."""
    results = []
    for rec in db.values():
        n = len(rec["sources"])
        if n >= high_threshold:
            sev = "High"
        elif n >= medium_threshold:
            sev = "Medium"
        else:
            sev = "Low"
        score = min(100, 25 + 30 * (n - 1))   # 1 feed=25, 2=55, 3=85, 4+=100
        results.append({
            "type": rec["type"], "value": rec["value"],
            "hash_type": rec["hash_type"],
            "feed_count": n, "severity": sev, "risk_score": score,
            "sources": sorted(rec["sources"]),
            "categories": sorted(rec["categories"]),
            "first_seen": rec["first_seen"],
        })
    results.sort(key=lambda r: (-r["feed_count"], r["type"], r["value"]))
    return results


# --------------------------------------------------------------------------
# STEP 5 - Blocklist generator
# --------------------------------------------------------------------------
BLOCKLIST_TARGETS = {
    "ip": "Firewalls / IDS-IPS (IP set)",
    "domain": "Web filters / DNS sinkhole (domains)",
    "url": "Web filters / proxy (malicious URLs)",
    "hash": "EDR / AV (hash-based blocking)",
    "email": "Mail gateway (sender block)",
}


def generate_blocklists(results, out_dir, min_severity="Low"):
    bl_dir = os.path.join(out_dir, "blocklists")
    os.makedirs(bl_dir, exist_ok=True)
    floor = SEVERITY_RANK[min_severity]
    written, counts = [], {}
    for t in IOC_TYPES:
        items = [r for r in results
                 if r["type"] == t and SEVERITY_RANK[r["severity"]] >= floor]
        counts[t] = len(items)
        if not items:
            continue
        names = {"ip": "ips", "domain": "domains", "url": "urls", "hash": "hashes", "email": "emails"}
        base = os.path.join(bl_dir, f"blocklist_{names[t]}")
        header = [f"# Threat Intelligence Aggregator - {BLOCKLIST_TARGETS[t]}",
                  f"# Generated: {now_iso()}  |  Min severity: {min_severity}  |  Entries: {len(items)}"]
        with open(base + ".txt", "w", encoding="utf-8") as fh:
            fh.write("\n".join(header) + "\n")
            fh.write("\n".join(sorted(r["value"] for r in items)) + "\n")
        with open(base + ".csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["value", "hash_type", "severity", "risk_score", "feed_count", "categories"])
            for r in items:
                w.writerow([r["value"], r["hash_type"], r["severity"], r["risk_score"],
                            r["feed_count"], "|".join(r["categories"])])
        with open(base + ".json", "w", encoding="utf-8") as fh:
            json.dump({"target": BLOCKLIST_TARGETS[t], "generated": now_iso(),
                       "min_severity": min_severity, "entries": items}, fh, indent=2)
        written += [base + ext for ext in (".txt", ".csv", ".json")]
    return written, counts


# --------------------------------------------------------------------------
# STEP 6 - Reporting module
# --------------------------------------------------------------------------
def export_datasets(results, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    paths = {}
    paths["db_csv"] = os.path.join(out_dir, "ioc_database.csv")
    with open(paths["db_csv"], "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "hash_type", "feed_count", "severity",
                    "risk_score", "categories", "sources", "first_seen"])
        for r in results:
            w.writerow([r["type"], r["value"], r["hash_type"], r["feed_count"],
                        r["severity"], r["risk_score"], "|".join(r["categories"]),
                        "|".join(r["sources"]), r["first_seen"]])
    paths["db_json"] = os.path.join(out_dir, "ioc_database.json")
    with open(paths["db_json"], "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    repeated = [r for r in results if r["feed_count"] > 1]
    paths["corr_csv"] = os.path.join(out_dir, "correlation_results.csv")
    with open(paths["corr_csv"], "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "feed_count", "severity", "risk_score", "sources"])
        for r in repeated:
            w.writerow([r["type"], r["value"], r["feed_count"], r["severity"],
                        r["risk_score"], "|".join(r["sources"])])
    return paths


def write_report(feeds, results, blocklist_counts, out_dir, min_severity):
    by_type = Counter(r["type"] for r in results)
    by_sev = Counter(r["severity"] for r in results)
    by_cat = Counter(c for r in results for c in r["categories"])
    repeated = [r for r in results if r["feed_count"] > 1]
    high = [r for r in results if r["severity"] == "High"]

    summary = {
        "generated": now_iso(),
        "feeds_processed": len(feeds),
        "total_unique_indicators": len(results),
        "indicators_by_type": dict(by_type),
        "severity_distribution": {s: by_sev.get(s, 0) for s in ("High", "Medium", "Low")},
        "repeated_indicators": len(repeated),
        "categories": dict(by_cat),
        "blocklist_entries": blocklist_counts,
        "feeds": [{"name": f.name, "format": f.kind, "raw_extracted": f.stats["raw"],
                   "valid_unique": f.stats["valid_unique"], "invalid": f.stats["invalid"],
                   "non_routable_dropped": f.stats["non_routable"],
                   "duplicates_removed": f.stats["duplicates"]} for f in feeds],
        "high_priority": high,
    }
    with open(os.path.join(out_dir, "threat_report.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    L = []
    L.append("# Threat Intelligence Aggregator - Final TI Report\n")
    L.append(f"Generated: {summary['generated']}  \nBlocklist minimum severity: **{min_severity}**\n")
    L.append("## 1. Summary of feeds processed\n")
    L.append("| Feed | Format | Raw | Valid unique | Invalid | Non-routable | Duplicates |")
    L.append("|---|---|---|---|---|---|---|")
    for f in summary["feeds"]:
        L.append(f"| {f['name']} | {f['format']} | {f['raw_extracted']} | {f['valid_unique']} | "
                 f"{f['invalid']} | {f['non_routable_dropped']} | {f['duplicates_removed']} |")
    L.append("\n## 2. Total unique indicators\n")
    L.append(f"**{len(results)}** unique indicators from **{len(feeds)}** feeds.\n")
    L.append("| Type | Count |\n|---|---|")
    for t in IOC_TYPES:
        L.append(f"| {t} | {by_type.get(t, 0)} |")
    L.append("\n## 3. Severity distribution\n")
    L.append("| Severity | Count | Meaning |\n|---|---|---|")
    L.append(f"| High | {by_sev.get('High', 0)} | reported by 3+ feeds |")
    L.append(f"| Medium | {by_sev.get('Medium', 0)} | reported by 2 feeds |")
    L.append(f"| Low | {by_sev.get('Low', 0)} | reported by 1 feed |")
    L.append("\n## 4. High-priority repeated indicators\n")
    if high:
        L.append("| Type | Indicator | Feeds | Risk score | Categories |\n|---|---|---|---|---|")
        for r in high:
            L.append(f"| {r['type']} | `{r['value']}` | {r['feed_count']} | "
                     f"{r['risk_score']} | {', '.join(r['categories'])} |")
    else:
        L.append("_No indicators reached High severity._")
    L.append("\n## 5. Threat categories\n")
    L.append("| Category | Indicators |\n|---|---|")
    for c, n in by_cat.most_common():
        L.append(f"| {c} | {n} |")
    L.append("\n## 6. Blocklists generated\n")
    L.append("| Type | Deployment target | Entries |\n|---|---|---|")
    for t in IOC_TYPES:
        L.append(f"| {t} | {BLOCKLIST_TARGETS[t]} | {blocklist_counts.get(t, 0)} |")
    L.append("\n## 7. Recommendations\n")
    L.append("- Deploy the IP blocklist to perimeter firewalls and IDS/IPS.")
    L.append("- Load domain/URL lists into the web proxy or DNS filter.")
    L.append("- Import hash lists into EDR/AV; investigate any endpoint hit on a High indicator first.")
    L.append("- Re-run the aggregator regularly; indicators that stay in many feeds deserve permanent rules.")
    with open(os.path.join(out_dir, "threat_report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")
    return summary


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def banner(step, title):
    print(f"\n[{step}/6] {title}\n" + "-" * 60)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Threat Intelligence Aggregator (Non-AI)")
    ap.add_argument("sources", nargs="*", default=["sample_feeds"],
                    help="feed files, directories or URLs (default: sample_feeds)")
    ap.add_argument("--out", default="output", help="output directory")
    ap.add_argument("--min-severity", default="low", choices=["low", "medium", "high"],
                    help="minimum severity included in blocklists")
    ap.add_argument("--high-threshold", type=int, default=3,
                    help="feeds needed for High severity (default 3)")
    ap.add_argument("--no-test-nets", action="store_true",
                    help="drop RFC 5737 documentation IP ranges (use for real feeds)")
    args = ap.parse_args(argv)
    min_sev = args.min_severity.capitalize()

    print("=" * 60 + "\n  THREAT INTELLIGENCE AGGREGATOR (Non-AI)\n" + "=" * 60)

    banner(1, "Load feeds")
    feeds = load_feeds(args.sources)
    if not feeds:
        print("No feeds loaded - nothing to do.")
        return 1
    for f in feeds:
        print(f"  loaded {f.name:<32} format={f.kind:<5} default_category={f.category}")

    banner(2, "Parse indicators (IOC Feed Parser)")
    db = build_database(feeds, allow_test_nets=not args.no_test_nets)
    for f in feeds:
        print(f"  {f.name:<32} raw={f.stats['raw']:<3} valid_unique={f.stats['valid_unique']:<3} "
              f"invalid={f.stats['invalid']:<2} non_routable={f.stats['non_routable']:<2} "
              f"duplicates={f.stats['duplicates']}")

    banner(3, "Normalize & validate (Normalization Engine)")
    print(f"  unified database: {len(db)} unique indicators "
          f"(metadata: source, timestamp, category)")
    for t, n in sorted(Counter(k[0] for k in db).items()):
        print(f"    {t:<7} {n}")

    banner(4, "Correlation engine (cross-feed matching)")
    results = correlate(db, high_threshold=args.high_threshold)
    sev = Counter(r["severity"] for r in results)
    print(f"  High={sev['High']}  Medium={sev['Medium']}  Low={sev['Low']}")
    print("  Top repeated indicators:")
    for r in results[:8]:
        if r["feed_count"] > 1:
            print(f"    [{r['severity']:<6}] {r['type']:<6} {r['value']:<45} feeds={r['feed_count']}")

    banner(5, "Generate blocklists (Blocklist Generator)")
    os.makedirs(args.out, exist_ok=True)
    files, counts = generate_blocklists(results, args.out, min_sev)
    for t in IOC_TYPES:
        print(f"  {t:<7} {counts.get(t, 0):<4} entries -> {BLOCKLIST_TARGETS[t]}")

    banner(6, "Final reporting (Reporting Module)")
    export_datasets(results, args.out)
    write_report(feeds, results, counts, args.out, min_sev)
    print(f"  Report + datasets written to: {os.path.abspath(args.out)}")
    print("    threat_report.md / threat_report.json")
    print("    ioc_database.csv / ioc_database.json / correlation_results.csv")
    print("    blocklists/*.txt|csv|json")
    print("\nDone.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
