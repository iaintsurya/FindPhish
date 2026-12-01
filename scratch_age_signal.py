
import json, sys
import pandas as pd
sys.path.insert(0, "src")
from features import get_host, registrable_domain

cache = json.load(open("data/raw/domain_ages.json"))
fresh = pd.read_csv("data/test_fresh.csv")

SHARED = ('pages.dev','vercel.app','blogspot.com','netlify.app','workers.dev','web.app',
          'firebaseapp.com','weebly.com','github.io','herokuapp.com','wixsite.com','square.site')

def domain_of(url):
    h = get_host(url)
    if not h or any(h == s or h.endswith("." + s) for s in SHARED):
        return None
    return registrable_domain(h)

for label in (1, 0):
    rows = fresh[fresh["label"] == label]
    ages = []
    unknown = 0
    for u in rows["url"]:
        d = domain_of(u)
        if d is None:
            continue
        a = cache.get(d)
        if isinstance(a, int):
            ages.append(a)
        else:
            unknown += 1
    if ages:
        ages.sort()
        n = len(ages)
        print(f"label {label}: {n} domains with a known age, {unknown} without")
        print(f"   median {ages[n//2]} days, under 180 days: {sum(1 for a in ages if a < 180)}/{n}")
    else:
        print(f"label {label}: no ages yet ({unknown} unknown)")
