"""Collect real legitimate URLs from the Common Crawl index.

Why this exists
---------------
Phishing blocklists are full of pages hosted on shared platforms
(pages.dev, vercel.app, firebaseapp.com, weebly.com ...). If the legitimate
side of the dataset only contains top-1M domains, the model learns the
shortcut "shared hosting means phishing" and then misses modern campaigns
that hide on exactly those platforms.

The Common Crawl index gives us genuine URLs, with real paths and query
strings, from both popular sites and shared hosting platforms. That fixes the
blind spot and makes the reported score honest.

Usage:
    python src/fetch_legit_urls.py            # default set of sources
    python src/fetch_legit_urls.py --domains 50
"""
import argparse
import json
import os
import random
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

INDEX = 'https://index.commoncrawl.org/CC-MAIN-2026-47-index'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'data', 'raw', 'legit_commoncrawl.txt')

HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; FindPhish research project)'}

# Platforms where both honest sites and phishing pages live.
SHARED_HOSTING = [
    'vercel.app', 'pages.dev', 'blogspot.com', 'netlify.app', 'workers.dev',
    'web.app', 'firebaseapp.com', 'weebly.com', 'github.io', 'herokuapp.com',
    'wixsite.com', 'square.site', 'glitch.me', 'azurewebsites.net',
    '000webhostapp.com', 's3.amazonaws.com', 'cloudfront.net', 'app.dev',
    'myshopify.com', 'wordpress.com', 'tumblr.com', 'sites.google.com',
    'notion.site', 'carrd.co', 'bio.link', 'linktr.ee', 'beacons.ai',
]

# Well known sites, so the legitimate set contains ordinary paths too.
POPULAR = [
    'wikipedia.org', 'github.com', 'amazon.com', 'youtube.com', 'facebook.com',
    'twitter.com', 'instagram.com', 'linkedin.com', 'reddit.com', 'netflix.com',
    'stackoverflow.com', 'medium.com', 'nytimes.com', 'bbc.com', 'cnn.com',
    'wordpress.com', 'blogger.com', 'tumblr.com', 'pinterest.com', 'tiktok.com',
    'google.com', 'bing.com', 'yahoo.com', 'microsoft.com', 'apple.com',
    'paypal.com', 'spotify.com', 'adobe.com', 'cloudflare.com', 'mozilla.org',
    'python.org', 'npmjs.com', 'docker.com', 'kubernetes.io', 'tensorflow.org',
    'pytorch.org', 'openai.com', 'arxiv.org', 'mit.edu', 'stanford.edu',
    'coursera.org', 'udemy.com', 'khanacademy.org', 'edx.org', 'github.io',
    'dev.to', 'hashnode.dev', 'substack.com', 'notion.site', 'figma.com',
    'canva.com', 'discord.com', 'twitch.tv', 'steamcommunity.com',
    'epicgames.com', 'chess.com', 'duolingo.com', 'quizlet.com',
    'sciencedirect.com', 'jstor.org', 'springer.com', 'ieee.org', 'acm.org',
    'w3schools.com', 'geeksforgeeks.org', 'leetcode.com', 'codechef.com',
    'ikea.com', 'nike.com', 'zara.com', 'hm.com', 'uniqlo.com',
]

_print_lock = threading.Lock()
_results = []
_results_lock = threading.Lock()


def save_partial():
    """Write what we have so far, so a slow run never loses finished work."""
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    seen = set()
    unique = []
    for url in _results:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    with open(OUT, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(unique))


def save_partial():
    """Write what we have so far, so a slow run never loses finished work."""
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    seen = set()
    unique = []
    for url in _results:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    with open(OUT, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(unique))


def query_index(domain, limit=40, retries=4):
    """Ask the Common Crawl index for URLs under a domain.

    The index often times out on big domains, so every request is retried
    with a growing pause and a smaller limit before giving up.
    """
    for attempt in range(retries):
        current_limit = limit if attempt < 2 else max(10, limit // (attempt + 1))
        params = urllib.parse.urlencode({
            'url': domain,
            'matchType': 'domain',
            'output': 'json',
            'limit': current_limit,
            'collapse': 'urlkey',
        })
        url = f'{INDEX}?{params}'
        try:
            request = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(request, timeout=60) as response:
                payload = response.read().decode('utf-8', 'ignore')
            rows = []
            for line in payload.splitlines():
                line = line.strip()
                if line.startswith('{'):
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
            if rows:
                return rows
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
            pass
        time.sleep(2 + attempt * 3)
    return []


def collect(domain, limit, shared):
    rows = query_index(domain, limit=limit)
    urls = []
    for row in rows:
        url = row.get('url', '')
        if not url.startswith('http'):
            continue
        if row.get('status') and row['status'] not in ('200', '301', '302'):
            continue
        if 'robots.txt' in url or 'sitemap' in url:
            continue
        if any(url.lower().endswith(ext) for ext in
               ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.css', '.js', '.zip', '.pdf')):
            continue
        urls.append(url)
    with _results_lock:
        _results.extend(urls)
        save_partial()
        save_partial()
    with _print_lock:
        print(f'  {domain:26s} {len(urls):4d} urls', flush=True)
    return urls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--limit', type=int, default=60,
                        help='how many URLs to pull per popular domain')
    parser.add_argument('--domains', type=int, default=45,
                        help='how many popular domains to sample')
    args = parser.parse_args()

    random.seed(7)
    popular = POPULAR[:]
    random.shuffle(popular)
    popular = popular[:args.domains]
    targets = [(d, args.limit, False) for d in popular] + \
              [(d, max(args.limit * 3, 200), True) for d in SHARED_HOSTING]

    print('pulling legitimate URLs from the Common Crawl index', flush=True)
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(lambda t: collect(*t), targets))

    seen = set()
    unique = []
    for url in _results:
        if url not in seen:
            seen.add(url)
            unique.append(url)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(unique))
    print(f'\nwrote {len(unique)} legitimate URLs to {OUT}', flush=True)


if __name__ == '__main__':
    main()
