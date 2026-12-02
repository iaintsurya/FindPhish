"""Find out how old a domain is.

The age of a domain is the strongest single hint about phishing. Honest
sites have been registered for years. A domain that was registered last
Tuesday is almost always an attack, and no amount of careful wording can
hide that.

The age comes from RDAP, which is the machine readable version of the
public WHOIS service. Every answer is saved in a local cache file, so the
same domain is only looked up once and the tool still works when it is
offline.

Use it directly:
    python src/domain_age.py example.com
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

from findphish.core.config import default_cache_dir

CACHE_FILENAME = 'domain_ages.json'

# The IANA bootstrap file says which RDAP server is responsible for which
# top level domain. Asking the registry directly is much faster and far
# kinder than going through rdap.org, which redirects every request and
# rate limits hard once you send a few hundred.
BOOTSTRAP = 'https://data.iana.org/rdap/dns.json'
HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; FindPhish research project)'}

# How long to wait for one answer before giving up on it.
TIMEOUT = 8

_cache = None
_servers = None
_cache_dir: str | None = None

# The lookup runs in several threads, and they all add to the same cache.
# Without this lock the file can be written while it is being changed.
_lock = threading.Lock()


def rdap_servers():
    """Which RDAP server looks after which top level domain."""
    global _servers
    if _servers is not None:
        return _servers
    _servers = {}
    try:
        request = urllib.request.Request(BOOTSTRAP, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode('utf-8', 'ignore'))
        for tlds, urls in data.get('services', []):
            for tld in tlds:
                _servers[tld.lower()] = urls[0]
    except Exception:
        _servers = {}
    return _servers


def load_cache(cache_dir: str | None = None) -> dict:
    """Read the saved answers, if there are any."""
    global _cache
    with _lock:
        if _cache is not None:
            return _cache
    path = cache_path(cache_dir)
    data = {}
    if os.path.exists(path):
        try:
            with open(path, encoding='utf-8') as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            # a damaged cache is not worth keeping, it is rebuilt as needed
            data = {}
    if not isinstance(data, dict):
        data = {}
    with _lock:
        _cache = data
    return _cache


def cache_path(cache_dir: str | None = None) -> str:
    """Where the saved answers are kept."""
    directory = cache_dir or default_cache_dir()
    os.makedirs(directory, exist_ok=True)
    return os.path.join(directory, CACHE_FILENAME)


def save_cache(cache_dir: str | None = None):
    """Write the cache safely.

    The file is written to a temporary name first and then moved into place.
    If the program is stopped halfway through, the old file is still intact
    instead of a half written one.
    """
    path = cache_path(cache_dir)
    temporary = path + '.tmp'
    with _lock:
        with open(temporary, 'w', encoding='utf-8') as handle:
            json.dump(_cache, handle)
        os.replace(temporary, path)


def lookup(domain):
    """Ask RDAP how many days ago a domain was registered.

    Returns the number of days, or None when the domain does not exist.
    Raises nothing for a failed request, so a temporary problem can be
    told apart from a real answer and tried again later.
    """
    domain = (domain or '').strip().lower()
    if not domain:
        return None

    servers = rdap_servers()
    top_level = domain.rsplit('.', 1)[-1].lower()
    base = servers.get(top_level)
    if not base:
        # no RDAP service for this top level domain
        return None

    url = base.rstrip('/') + '/domain/' + domain
    request = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            data = json.loads(response.read().decode('utf-8', 'ignore'))
    except urllib.error.HTTPError as error:
        if error.code in (404, 400):
            # the domain is not there, or has no single owner
            return None
        raise
    except (urllib.error.URLError, TimeoutError, OSError):
        raise

    for event in data.get('events', []):
        if event.get('eventAction') == 'registration':
            stamp = event.get('eventDate', '')[:10]
            try:
                registered = time.mktime(time.strptime(stamp, '%Y-%m-%d'))
            except ValueError:
                return None
            return max(0, int((time.time() - registered) / 86400))
    return None


def age_in_days(age_log):
    """Turn the stored log value back into a number of days."""
    if age_log is None or age_log < 0:
        return None
    import math
    return int(round(math.exp(age_log) - 1))


# A domain registered this recently is almost never a real site.
RECENT_DAYS = 30

# Platforms with no single owner, so there is no registration date to find.
SHARED_HOSTING = (
    'vercel.app', 'pages.dev', 'blogspot.com', 'netlify.app', 'workers.dev',
    'web.app', 'firebaseapp.com', 'weebly.com', 'github.io', 'herokuapp.com',
    'wixsite.com', 'square.site', 'glitch.me', 'azurewebsites.net',
    '000webhostapp.com', 'app.dev', 's3.amazonaws.com', 'cloudfront.net',
    'gitbook.io', 'myshopify.com',
)


def domain_to_check(url_or_host):
    """The domain whose age should be looked up, or None.

    IP addresses have no registration date, and shared hosting platforms
    have no single owner, so neither is worth asking about.
    """
    import re
    host = (url_or_host or '').strip().lower()
    if '://' in host:
        host = host.split('://', 1)[1]
    host = host.split('/')[0].split('?')[0].split('#')[0].split(':')[0]
    if not host or re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host):
        return None
    if any(host == p or host.endswith('.' + p) for p in SHARED_HOSTING):
        return None
    parts = host.split('.')
    if len(parts) < 2:
        return None
    if '.'.join(parts[-2:]) in ('co.uk', 'org.uk', 'ac.uk', 'gov.in', 'co.in',
                                 'com.au', 'com.br', 'co.jp', 'co.nz', 'com.sg'):
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def age_rule(url_or_host, days=RECENT_DAYS, refresh=False, cached_only=False,
             cache_dir: str | None = None):
    """Is this domain too new to be an honest site?

    Returns a dictionary so the tool can explain itself:
      looked_up  - was an age found
      age        - how many days ago it was registered
      too_new    - is it younger than the limit
      source     - where the answer came from
      reason     - a sentence for the user

    The source matters. An age taken from the saved answers is an old
    answer, and saying so is more honest than letting it look like a
    fresh lookup.
    """
    domain = domain_to_check(url_or_host)
    if not domain:
        return {'looked_up': False, 'age': None, 'too_new': False,
                'source': 'none',
                'reason': 'no domain to look up'}

    if cached_only:
        age = get_cached_age(domain, cache_dir)
        source = 'cache'
    else:
        age = get_age(domain, refresh=refresh, cache_dir=cache_dir)
        source = 'rdap'

    if age is None:
        return {'looked_up': False, 'age': None, 'too_new': False,
                'source': source,
                'reason': 'the age of this domain is not known'}

    too_new = age < days
    reason = f'this domain was registered {age} days ago'
    if source == 'cache':
        reason += ' (from the saved answers)'
    return {'looked_up': True, 'age': age, 'too_new': too_new,
            'source': source, 'reason': reason}


def was_checked(urls, cache_dir: str | None = None):
    """Which of these links have had their domain age looked up.

    A domain that sits on shared hosting is never looked up, because there
    is no single owner to ask. Those links are left out, so that the
    training set and the tool see the same thing.
    """
    cache = load_cache(cache_dir)
    checked = []
    for url in urls:
        domain = domain_to_check(url)
        if not domain:
            checked.append(False)
            continue
        checked.append(domain in cache)
    return checked


def get_cached_age(domain, cache_dir: str | None = None):
    """Return a saved age if there is one, without touching the network.

    The scanner uses this so a link is judged straight away. If the domain
    has never been looked up, the age is simply unknown.
    """
    cache = load_cache(cache_dir)
    return cache.get((domain or '').strip().lower())


def get_age(domain, refresh=False, cache_dir: str | None = None):
    """Return the age of a domain in days, using the cache when possible."""
    cache = load_cache(cache_dir)
    domain = (domain or '').strip().lower()
    if not refresh and domain in cache:
        return cache[domain]
    try:
        age = lookup(domain)
    except Exception:
        # the service is busy or we are offline: try again next time
        return None
    with _lock:
        cache[domain] = age
    save_cache(cache_dir)
    return age


def main():
    args = sys.argv[1:]
    refresh = '--refresh' in args
    targets = [a for a in args if not a.startswith('--')]
    if not targets:
        print('usage: python src/domain_age.py <domain> [--refresh]')
        return

    for domain in targets:
        age = get_age(domain, refresh=refresh)
        if age is None:
            print(f'{domain:45s} age unknown')
        else:
            print(f'{domain:45s} registered {age} days ago')


if __name__ == '__main__':
    main()
