"""Temporary probe: compare CERT.PL list with the other feeds."""
import urllib.request

HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; FindPhish research project)'}


def fetch(url):
    request = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=60) as response:
        chunks = []
        while True:
            try:
                chunk = response.read(65536)
            except Exception:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b''.join(chunks).decode('utf-8', 'ignore')


certpl = {line.strip().lower() for line in fetch('https://hole.cert.pl/domains/domains.txt').splitlines() if line.strip()}
army = {line.strip().lower() for line in open('data/raw/phishing_army.txt', encoding='utf-8', errors='ignore')
        if line.strip() and not line.startswith('#')}
pdb = {line.strip().lower() for line in open('data/raw/phishing_database_active.txt', encoding='utf-8', errors='ignore')
       if line.strip() and not line.startswith('#')}
openphish = {line.strip().lower().split('/')[2] for line in open('data/raw/openphish.txt', encoding='utf-8', errors='ignore')
             if line.strip().startswith('http')}

print('certpl  ', len(certpl))
print('army    ', len(army))
print('pdb     ', len(pdb))
print('openphish hosts', len(openphish))
print('certpl not in army:', len(certpl - army))
print('certpl not in pdb :', len(certpl - pdb))
print('certpl not in openphish:', len(certpl - openphish))

shared = ['pages.dev', 'vercel.app', 'blogspot.com', 'netlify.app', 'workers.dev',
          'web.app', 'firebaseapp.com', 'weebly.com', 'github.io', 'herokuapp.com',
          'wixsite.com', 'square.site', 'glitch.me', 'azurewebsites.net']
counts = {s: 0 for s in shared}
for host in certpl:
    for s in shared:
        if host.endswith(s):
            counts[s] += 1
            break
print('certpl on shared hosting:', sorted(counts.items(), key=lambda kv: -kv[1])[:12])
print('samples:', sorted(certpl)[:6])
