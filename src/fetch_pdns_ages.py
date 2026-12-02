"""Look up the passive DNS age of every host in the test set.

The answers are saved so that the evaluation can be repeated without asking
the service again.

Run from the project root:
    python src/fetch_pdns_ages.py
"""
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from findphish.services.passive_dns import fetch, load_cache, save_cache  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, 'data', 'raw')


def host_of(url):
    """The host name of a link, the same way the rest of the project works it out."""
    from findphish.core.features import get_host

    return get_host(url)


def main(limit=None, workers=4):
    # The test set comes first, because it is the one that shows whether
    # the passive DNS signal is worth anything.
    frames = []
    for name in ('test_fresh.csv', 'urls.csv'):
        path = os.path.join(ROOT, 'data', name)
        if os.path.exists(path):
            frames.append(pd.read_csv(path))
    if not frames:
        print('no dataset found, run build_dataset.py first')
        return
    frame = pd.concat(frames, ignore_index=True)

    # keep the hosts of the test set apart, so they are looked up first
    test_path = os.path.join(ROOT, 'data', 'test_fresh.csv')
    test_hosts = set()
    if os.path.exists(test_path):
        test = pd.read_csv(test_path)
        test_hosts = {host_of(url) for url in test['url']}
    hosts = sorted({host_of(url) for url in frame['url']})
    hosts = ([h for h in hosts if h in test_hosts]
             + [h for h in hosts if h not in test_hosts])
    cache = load_cache(CACHE)
    todo = [host for host in hosts if host not in cache]
    if limit:
        todo = todo[:limit]
    print(f'{len(hosts)} hosts, {len(todo)} of them are new', flush=True)

    start = time.time()
    done = 0

    def work(host):
        result = fetch(host)
        if result.state in ('found', 'not_found'):
            cache[host] = {'stored_at': time.time(), 'state': result.state,
                            'reason': result.reason, 'first_seen': result.first_seen,
                            'last_seen': result.last_seen,
                            'addresses': result.addresses,
                            'observation_count': result.observation_count,
                            'age_days': result.age_days,
                            'recently_seen': result.recently_seen}
            return 1
        return 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for _answer in pool.map(work, todo):
            done += 1
            if done % 100 == 0:
                save_cache(CACHE, cache)
                rate = done / max(0.001, time.time() - start)
                print(f'  {done}/{len(todo)}, {rate:.1f} a second', flush=True)

    save_cache(CACHE, cache)
    found = [v for v in cache.values() if v.get('age_days') is not None]
    print(f'\nfinished in {round(time.time() - start)} seconds')
    print(f'{len(found)} hosts have an age out of {len(cache)} looked up')
    if found:
        ages = sorted(v['age_days'] for v in found)
        print(f'median {ages[len(ages) // 2]} days')
        print(f'newer than 30 days: {sum(1 for a in ages if a < 30)}')


if __name__ == '__main__':
    limit = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else None
    main(limit)
