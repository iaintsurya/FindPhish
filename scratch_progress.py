
import json
cache = json.load(open("data/raw/domain_ages.json"))
ages = [v for v in cache.values() if isinstance(v, int)]
print(f"looked up {len(cache)}, known age {len(ages)}, "
      f"under 30 days {sum(1 for a in ages if a < 30)}")
