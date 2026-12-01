"""FindPhish, the way it worked before the command line tool was built.

This script is kept so that anything written against the old interface
keeps working:

    python findphish.py https://example.com/login
    python findphish.py --qr photo.png
    python findphish.py --file links.txt
    python findphish.py --url https://example.com --explain
    python findphish.py --json

The checking itself now happens in the findphish package, so this script
and the `findphish` command always give the same answer.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from findphish.core.config import build_settings  # noqa: E402
from findphish.core.inference import Scanner  # noqa: E402


def read_qr_image(path):
    """Pull a link out of a QR code picture."""
    from findphish.services.qr import read_qr

    result = read_qr(path)
    if not result.ok:
        raise SystemExit(result.error)
    return result.content


def explain_url(url, settings):
    """Show the reasons behind a verdict."""
    from findphish.core.features import FEATURE_NAMES
    from findphish.core.inference import feature_frame
    from findphish.services.explanations import explain as make_explanation

    scanner = Scanner(settings)
    frame = feature_frame([url])
    chart = os.path.join(ROOT, 'last_scan_explanation.png')
    explanation = make_explanation(scanner.model, frame, FEATURE_NAMES,
                                   output_path=chart)
    if explanation.error:
        print(explanation.error)
        return
    for item in explanation.contributions:
        direction = 'towards phishing' if item.contribution > 0 else 'towards safe'
        print(f'    {item.feature:26s} = {item.value:<10} '
              f'{item.contribution:+.3f}  ({direction})')
    print(f'\n  Chart saved to {chart}')


def print_result(result, explain=False, settings=None):
    bar_length = 30
    score = result.model_score or 0.0
    filled = int(round(score * bar_length))
    bar = '#' * filled + '.' * (bar_length - filled)
    print()
    print(f'  URL        {result.display_url or result.url}')
    if result.model_score is not None:
        print(f'  Risk       [{bar}] {result.model_score:.1%}')
    print(f'  Verdict    {result.verdict.value.upper()} - {result.advice}')
    print(f'  Live list  {result.feed_state.value.replace("_", " ")}')
    if result.domain_age_days is not None:
        print(f'  Domain age {result.domain_age_days} days')
    if result.pdns_age_days is not None:
        print(f'  Passive DNS first seen {result.pdns_age_days} days ago')
    if explain and settings is not None:
        explain_url(result.url, settings)


def main():
    parser = argparse.ArgumentParser(
        description='Check whether a link is a phishing page before you open it.')
    parser.add_argument('url', nargs='?', help='the link to check')
    parser.add_argument('--url', dest='url_flag', help='the link to check')
    parser.add_argument('--qr', help='path to a picture of a QR code')
    parser.add_argument('--file', help='text file with one link per line')
    parser.add_argument('--explain', action='store_true',
                        help='show the reasons behind the verdict')
    parser.add_argument('--json', action='store_true', help='print results as JSON')
    parser.add_argument('--offline', action='store_true',
                        help='do not use the network at all')
    parser.add_argument('--no-live', action='store_true',
                        help='do not use the live phishing lists')
    args = parser.parse_args()

    settings = build_settings(offline=True if args.offline else None,
                              use_live_feeds=False if args.no_live else None)

    url = args.url or args.url_flag
    results = []

    if args.qr:
        url = read_qr_image(args.qr)
        print(f'QR code contains: {url}')
        results.append(Scanner(settings).scan(url))
    elif args.file:
        with open(args.file, encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith('#'):
                    results.append(Scanner(settings).scan(line))
    elif url:
        results.append(Scanner(settings).scan(url))
    else:
        parser.print_help()
        return

    if args.json:
        print(json.dumps([result.to_dict() for result in results], indent=2))
        return

    for result in results:
        print_result(result, explain=args.explain, settings=settings)


if __name__ == '__main__':
    main()
