"""Look up the age of every domain in the dataset and save the answers.

This takes a while, because every domain needs one request to the RDAP
service. The answers are written to data/raw/domain_ages.json, so it only
has to be done once. After that the training run and the scanner both read
the saved file.

Run from the project root:
    python src/fetch_domain_ages.py
"""
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from domain_age import load_cache, lookup, save_cache  # noqa: E402
from findphish.core.features import get_host, registrable_domain  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Shared platforms have no single owner, so there is no age to look up.
# Skipping them saves a lot of pointless requests.
SHARED = ('pages.dev', 'vercel.app', 'blogspot.com', 'netlify.app',
          'workers.dev', 'web.app', 'firebaseapp.com', 'weebly.com',
          'github.io', 'herokuapp.com', 'wixsite.com', 'square.site',
          'glitch.me', 'azurewebsites.net', '000webhostapp.com', 'app.dev',
          's3.amazonaws.com', 'cloudfront.net', 'gitbook.io', 'myshopify.com')


def registrable_host(url):
    """The domain to look up, ignoring shared hosting platforms."""
    host = get_host(url)
    if not host:
        return None
    if any(host == p or host.endswith('.' + p) for p in SHARED):
        return None
    return registrable_domain(host)


def main(limit=None):
    files = [os.path.join(ROOT, 'data', 'test_fresh.csv'),
             os.path.join(ROOT, 'data', 'urls.csv')]
    urls = []
    for path in files:
        if os.path.exists(path):
            frame = pd.read_csv(path)
            urls.extend(frame['url'].tolist())

    hosts = set()
    for url in urls:
        host = registrable_host(url)
        if host:
            hosts.add(host)

    cache = load_cache()
    todo = sorted(h for h in hosts if h not in cache)
    if limit:
        todo = todo[:limit]
    print(f'{len(hosts)} domains to look up, {len(todo)} of them are new', flush=True)

    start = time.time()
    done = 0
    lock = threading.Lock()

    def work(host):
        try:
            answer = lookup(host)
        except Exception:
            # a busy server is not an answer, so it is not saved
            return 'retry'
        with lock:
            cache[host] = answer
        return answer

    # Each top level domain has its own registry, so the requests go to many
    # different servers. That keeps the rate reasonable everywhere.
    with ThreadPoolExecutor(max_workers=16) as pool:
        for _answer in pool.map(work, todo):
            done += 1
            if done % 500 == 0:
                save_cache()
                elapsed = max(0.001, time.time() - start)
                rate = done / elapsed
                print(f'  {done}/{len(todo)} looked up, {rate:.1f} a second', flush=True)

    save_cache()
    known = [a for a in cache.values() if isinstance(a, int)]
    print(f'\nfinished in {round(time.time() - start)} seconds')
    print(f'{len(known)} domains have a known age out of {len(cache)} looked up')
    print(f'{len(cache) - len(known)} domains do not exist any more')
    if known:
        known.sort()
        print(f'median age {known[len(known) // 2]} days')
        print(f'newer than 30 days: {sum(1 for a in known if a < 30)}')
        print(f'newer than 180 days: {sum(1 for a in known if a < 180)}')


if __name__ == '__main__':
    limit = None
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        limit = int(sys.argv[1])
    main(limit)
