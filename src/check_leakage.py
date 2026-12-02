"""Check that the training set and the test set do not overlap.

A score only means something when the model was asked about links it had
never seen. This script measures the ways the two sides can overlap and
prints the counts, so a bad number shows up as a bad number rather than as
a good score on a test set that was really a copy of the training set.

There are three kinds of overlap, and they are not equally bad:

  the same link on both sides
      The same address, twice. This is always wrong.

  the same host name on both sides
      Two links on the same site. This is always wrong.

  the same owned domain on both sides
      Two links under the same domain. This is usually wrong, because the
      domain belongs to one person and the model may simply have learnt
      the name. The exception is a hosting platform, where every
      subdomain belongs to somebody different, so two links under
      pages.dev are two unrelated sites. Those are counted separately and
      are not treated as leakage, because they are not.

Run from the project root:
    python src/check_leakage.py
"""
import json
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from findphish.core.domains import is_shared_platform, registrable_domain  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def host_of(url):
    """The host name of a link."""
    without_scheme = url.split('://', 1)[-1]
    return without_scheme.split('/')[0].split('?')[0].split('#')[0].lower()


def report():
    train = pd.read_csv(os.path.join(ROOT, 'data', 'urls.csv'))
    fresh = pd.read_csv(os.path.join(ROOT, 'data', 'test_fresh.csv'))

    findings = {}

    # ---- the same link on both sides
    train_urls = set(train['url'])
    fresh_urls = set(fresh['url'])
    same_url = train_urls & fresh_urls
    findings['the_same_link_on_both_sides'] = len(same_url)

    # ---- the same host on both sides
    train_hosts = {host_of(url) for url in train['url']}
    fresh_hosts = {host_of(url) for url in fresh['url']}
    same_host = train_hosts & fresh_hosts
    findings['the_same_host_on_both_sides'] = len(same_host)

    # ---- the same owned domain on both sides
    # This is the subtle one. A training link to example.com and a test
    # link to login.example.com share a domain, so the model may have
    # seen the shape of the name before. On a hosting platform the two
    # are unrelated sites, so those are counted apart.
    train_domains = {}
    for url in train['url']:
        domain = registrable_domain(host_of(url))
        if domain:
            train_domains.setdefault(domain, set()).add(host_of(url))
    fresh_domains = {}
    for url in fresh['url']:
        domain = registrable_domain(host_of(url))
        if domain:
            fresh_domains.setdefault(domain, set()).add(host_of(url))

    shared = sorted(set(train_domains) & set(fresh_domains))
    genuine = []
    accepted = []
    for domain in shared:
        item = {
            'domain': domain,
            'training_hosts': len(train_domains[domain]),
            'test_hosts': len(fresh_domains[domain]),
        }
        if is_shared_platform(domain):
            accepted.append(item)
        else:
            genuine.append(item)

    findings['the_same_owned_domain_on_both_sides'] = len(shared)
    findings['the_same_owned_domain_that_is_real_leakage'] = len(genuine)
    findings['the_same_hosting_platform_on_both_sides'] = len(accepted)
    findings['the_leaking_domains'] = genuine
    findings['the_shared_platforms_that_overlap'] = accepted
    findings['how_many_test_links_are_affected_by_real_leakage'] = sum(
        item['test_hosts'] for item in genuine)

    # ---- how much the training set repeats itself
    findings['training_links'] = int(len(train))
    findings['training_distinct_links'] = int(len(train_urls))
    findings['training_repeated_links'] = int(len(train) - len(train_urls))

    # ---- the same feed on both sides
    train_sources = set(train['source'])
    fresh_sources = set(fresh['source'])
    findings['sources_used_on_both_sides'] = sorted(
        train_sources & fresh_sources)

    # ---- the balance of the classes
    findings['training_class_balance'] = {
        str(key): int(value)
        for key, value in train['label'].value_counts().items()}
    findings['test_class_balance'] = {
        str(key): int(value)
        for key, value in fresh['label'].value_counts().items()}

    # ---- how much of each shared hosting platform is in the training set
    platforms = ('pages.dev', 'vercel.app', 'blogspot.com', 'netlify.app',
                 'workers.dev', 'web.app', 'weebly.com', 'github.io',
                 'herokuapp.com', 'wixsite.com', 'glitch.me', 's3.amazonaws.com')
    counts = {}
    for platform in platforms:
        phish = sum(1 for url, label in zip(train['url'], train['label'], strict=False)
                    if label == 1 and host_of(url).endswith(platform))
        safe = sum(1 for url, label in zip(train['url'], train['label'], strict=False)
                   if label == 0 and host_of(url).endswith(platform))
        counts[platform] = {'phishing': phish, 'safe': safe}
    findings['shared_hosting_in_training'] = counts

    return findings


def main():
    findings = report()
    print(json.dumps(findings, indent=2))

    path = os.path.join(ROOT, 'leakage_report.json')
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(findings, handle, indent=2, sort_keys=True)
        handle.write('\n')
    print(f'\nwrote {path}')

    # ---- the checks that have to pass
    problems = []
    if findings['the_same_link_on_both_sides']:
        problems.append('the same link is in both the training and the test set')
    if findings['the_same_host_on_both_sides']:
        problems.append('the same host name is in both sets')
    if findings['the_same_owned_domain_that_is_real_leakage']:
        problems.append(
            f"{findings['the_same_owned_domain_that_is_real_leakage']} owned "
            'domains appear on both sides, affecting '
            f"{findings['how_many_test_links_are_affected_by_real_leakage']} "
            'test links')
    if findings['sources_used_on_both_sides']:
        problems.append('the same feed is used on both sides')

    accepted = findings['the_same_hosting_platform_on_both_sides']
    if accepted:
        print(f'\n{accepted} hosting platforms appear on both sides. That is '
              'expected and is not leakage: every subdomain on one of '
              'those belongs to a different person, so the two sides hold '
              'unrelated sites. The performance on that slice is measured '
              'on its own by src/evaluate.py.')

    if problems:
        print('\nPROBLEMS FOUND')
        for problem in problems:
            print(f'  - {problem}')
        return 1
    print('\nno leakage found between the training and the test set')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
