
import json, random, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

def rdap_age(domain):
    url = "https://rdap.org/domain/" + domain
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode())
        for e in data.get("events", []):
            if e.get("eventAction") == "registration":
                days = (time.time() - time.mktime(time.strptime(e["eventDate"][:10], "%Y-%m-%d"))) / 86400
                return days
        return None
    except Exception:
        return None

# sample real phishing domains from the feeds and real safe domains
phish = []
with open("data/raw/phishing_army.txt", encoding="utf-8", errors="ignore") as f:
    for line in f:
        h = line.strip().lower()
        if h and not h.startswith("#"):
            phish.append(h)
        if len(phish) > 300:
            break

import zipfile
safe = []
with zipfile.ZipFile("data/raw/tranco.csv.zip") as z:
    with z.open(z.namelist()[0]) as f:
        text = f.read().decode("utf-8", "ignore")
    for line in text.splitlines()[1:301]:
        parts = line.split(",")
        if len(parts) > 1:
            safe.append(parts[1].strip().lower())

for name, hosts in [("phishing", phish), ("safe", safe)]:
    t = time.time()
    with ThreadPoolExecutor(max_workers=20) as pool:
        ages = list(pool.map(rdap_age, hosts))
    ok = [a for a in ages if a is not None]
    print(f"{name:9s} {len(hosts):4d} hosts, {len(ok):4d} got an age, {round(time.time()-t,1)}s")
    if ok:
        ok.sort()
        print(f"          median age {ok[len(ok)//2]:.0f} days, youngest {ok[0]:.0f}, oldest {ok[-1]:.0f}")
