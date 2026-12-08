"""Creates demo feeds using reserved/fake indicators (RFC 5737 IPs, .example domains,
hashes of dummy strings) so nothing in the demo points at real systems."""
import hashlib, json, os
os.makedirs("sample_feeds", exist_ok=True)
h = lambda s, a="sha256": getattr(hashlib, a)(s.encode()).hexdigest()

IP = ["203.0.113.10","203.0.113.25","198.51.100.7","198.51.100.44","192.0.2.99","203.0.113.77","198.51.100.200","192.0.2.150"]
DOM = ["login-secure-verify.example","update-flashplayer.example","cdn-static-delivery.example","free-gift-claim.example","invoice-portal-check.example","c2-relay-node.example"]
URL = ["http://login-secure-verify.example/signin.php","http://update-flashplayer.example/setup.exe","http://free-gift-claim.example/win","http://cdn-static-delivery.example/payload.bin"]
HS = [h("dummy-sample-1"),h("dummy-sample-2"),h("dummy-sample-3","md5"),h("dummy-sample-4","sha1"),h("dummy-sample-5")]
MAIL = ["billing@invoice-alerts.example","support@login-secure-verify.example"]

# 1. phishing CSV with category column
rows = ["indicator,type,category,first_seen"]
for v,t in [(DOM[0],"domain"),(URL[0],"url"),(DOM[4],"domain"),(MAIL[0],"email"),(IP[0],"ip"),(DOM[3],"domain"),(URL[2],"url")]:
    rows.append(f"{v},{t},phishing,2026-12-01")
rows.append(f"{DOM[0].upper()},domain,phishing,2026-12-02")   # duplicate (case)
open("sample_feeds/phishing_feed.csv","w").write("\n".join(rows)+"\n")

# 2. malware TXT with comments + defanged entries
open("sample_feeds/malware_urls.txt","w").write(f"""# Malware distribution feed (demo)
# Source: community-demo
{URL[1].replace('http','hxxp').replace('.example','[.]example')}
{URL[0]}
{URL[3]}
{IP[1]}
{IP[0]}
{HS[0]}
{HS[1]}
{HS[2]}
not-an-indicator-line
{IP[1]}
""")

# 3. CERT advisory JSON (generic structure)
json.dump({"advisory":"CERT-DEMO-2026-044","indicators":[
 {"indicator":IP[0],"threat_type":"botnet"},{"indicator":IP[2],"threat_type":"c2"},
 {"indicator":DOM[0],"threat_type":"phishing"},{"indicator":DOM[1],"threat_type":"malware"},
 {"indicator":HS[0],"threat_type":"malware"},{"indicator":HS[3],"threat_type":"ransomware"},
 {"indicator":"999.12.1.4","threat_type":"botnet"}]},
 open("sample_feeds/cert_advisory.json","w"),indent=2)

# 4. botnet / C2 tracker TXT incl. invalid + private entries
open("sample_feeds/botnet_c2_tracker.txt","w").write(f"""# Botnet C2 tracker (demo)
{IP[0]}
{IP[1]}
{IP[2]}
{IP[3]}
{IP[5]}
{DOM[5]}
{DOM[1]}
10.0.0.5
127.0.0.1
300.300.300.300
{HS[1]}
""")

# 5. STIX 2.1 bundle
objs=[]
def ind(i,pattern,label):
    objs.append({"type":"indicator","spec_version":"2.1","id":f"indicator--{i:08d}-0000-4000-8000-000000000000",
      "created":"2026-12-03T00:00:00Z","valid_from":"2026-12-03T00:00:00Z","pattern_type":"stix",
      "pattern":pattern,"labels":[label]})
ind(1,f"[ipv4-addr:value = '{IP[0]}']","malicious-activity")
ind(2,f"[ipv4-addr:value = '{IP[1]}']","botnet")
ind(3,f"[domain-name:value = '{DOM[0]}']","phishing")
ind(4,f"[url:value = '{URL[3]}']","malware")
ind(5,f"[file:hashes.'SHA-256' = '{HS[0]}']","malware")
ind(6,f"[file:hashes.'SHA-256' = '{HS[4]}']","ransomware")
ind(7,f"[ipv4-addr:value = '{IP[4]}']","scanner")
json.dump({"type":"bundle","id":"bundle--00000000-0000-4000-8000-000000000000","objects":objs},
          open("sample_feeds/osint_stix_bundle.json","w"),indent=2)

# 6. Internal SIEM export CSV
open("sample_feeds/internal_siem_export.csv","w").write(f"""value,category
{IP[0]},malware
{IP[6]},scanner
{DOM[0]},phishing
{DOM[2]},malware
{HS[0]},malware
{MAIL[1]},phishing
""")
print("sample feeds created")
