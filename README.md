# FindPhish

[![Tests](https://github.com/iaintsurya/FindPhish/actions/workflows/tests.yml/badge.svg)](https://github.com/iaintsurya/FindPhish/actions/workflows/tests.yml)

**Check a link before you click it.** FindPhish reads the text of a URL, works
out how much it looks like a phishing page, and explains what made it decide
that. It also reads QR codes, so it can check the "quishing" links that show
up in posters, restaurant menus and text messages.

It works in two ways: a command line tool for quick checks, and a small web
app for people who do not want to use a terminal.

```
$ python findphish.py http://paypal-security.com/verify/login

  URL        http://paypal-security.com/verify/login
  Risk       [############################..] 92.3%
  Verdict    PHISHING - very likely a phishing link, do not open it
  Live list  not on any live phishing list
  Domain age this domain was registered 5941 days ago

  Why this verdict:
    uses_https                 = 0          +4.370  (towards phishing)
    hyphen_count_in_host       = 1          +1.178  (towards phishing)
    brand_impostor             = 1          +1.125  (towards phishing)
    subdomain_entropy          = 0.0        -0.646  (towards safe)
    is_shared_hosting          = 0          -0.616  (towards safe)
```

---

## The problem

Phishing pages are cheap to make and easy to send. A page that copies the
login screen of a bank can be online in minutes, and the link reaches people
through email, social media, SMS and QR codes. Most people check a link by
glancing at it, which is exactly what the attacker is counting on.

The usual answer is a browser warning or a reputation service. Those work
well, but they only know about links that have already been reported. A link
that was created ten minutes ago has never been reported by anyone, so a
pure reputation check says nothing about it.

FindPhish takes the other side of the problem. It looks at **how the link is
written** rather than whether anyone has complained about it yet. Certain
things give a phishing link away in its text: a famous brand name that does
not belong to the domain, a project name that a machine generated instead of
a person, a path that asks you to log in.

---

## How it works

FindPhish has two stages. They are deliberately different, because they fail
in different ways.

### Stage 1: the model

A LightGBM model reads 41 features pulled out of the link text. There is no
network call, so it works offline and takes milliseconds. Some of the
features are obvious, some are less so:

| Feature | What it catches |
|---|---|
| `brand_impostor` | A brand name that the domain does not actually own, like `paypal-security.com` or `facebooklogin19.blogspot.com` |
| `brand_in_path_words` | A brand written in the path of somebody else's domain, like `evil-site.tk/paypal/login` |
| `left_label_word_ratio` | Whether the project name in front of the domain is made of real words. Honest projects are named by people (`my-portfolio`), automated ones by machines (`x7q2k9z`). The word list ships with the project so it works the same everywhere |
| `left_label_has_date` | A date dropped into a project name, which is a common campaign marker |
| `host_entropy` | How random the letters in the host are. Real brand domains are not random |
| `is_shared_hosting` | Whether the page sits on a platform like `pages.dev` or `vercel.app`. This one cuts both ways, and the dataset below is built to teach that |
| `tld_is_suspicious` | TLDs like `.zip`, `.mov` and `.xyz` that are far more common in attacks |
| `credential_word_hits` | Words like `login`, `verify`, `suspended`, `otp` that give away a credential page |
| `is_shortener` | Link shorteners, which hide the real destination |
| `domain_under_30_days` | The domain was registered less than a month ago, which almost no honest site is |

Every prediction comes with a SHAP explanation, so the tool can say *why* it
reached its verdict rather than just giving a number.

### Stage 2: the live list

Some attacks are too well made for a text model to catch. For those, FindPhish
checks the domain against two feeds that are updated continuously:

- **CERT.PL** — domains that are serving phishing at this moment
- **OpenPhish** — the exact addresses that are live right now

If the domain is on either list, the verdict is phishing regardless of what
the model thought. The lists are cached locally, so checking a link does not
hit anyone's server on every call.

The two stages cover different ground, which is the whole point. On the test
set below, the model catches 79% of attacks and the live list catches 151 of
today's 300 on its own. Together they reach 89.1% recall.

### Stage 3: the age of the domain

There is one more signal worth having: **how long ago the domain was
registered**. An honest site has usually been around for years. A domain
registered three days ago is an attack, no matter how nicely it is worded.

The age comes from RDAP, the machine readable version of the public WHOIS
service, and every answer is saved in `data/raw/domain_ages.json`, so the
same domain is only looked up once. The scanner looks up any domain it has
not seen before, which is the one call that waits for the network.

This one is a **rule** rather than something the model learned, and that
choice matters. A blocklist is full of domains that no longer exist, so if
the age were a model feature the model would learn the shortcut "the age is
unknown means phishing", which is an artefact of the data rather than a real
pattern. As a rule it stays honest: a domain registered in the last month is
suspicious, and nothing else is assumed.

It is worth being honest about how much this actually helps. Out of 16,420
domains looked up, **6,914 no longer exist at all** and 488 were registered in
the last month. On the test set the rule flags 111 links, and **107 of them
really are phishing**, so it is far more precise than the model. But it only
adds 7 attacks to the combined system, because it cannot see two whole groups
of attacks: pages hosted on shared platforms, where nobody owns the domain,
and phishing pages sitting on a legitimate site that was compromised. The
youngest phishing domains in the test set were one and two days old, while the
youngest legitimate domain was 27 days old, but most of the attacks are not
in that age group at all.

One practical note: the lookups go straight to the registry that owns each
top level domain, using the list of RDAP servers that IANA publishes. Going
through rdap.org instead works, but it redirects every request and starts
refusing them after a few hundred, which made the first version of this
about forty times slower.

---

## Results

Measured on 3,370 links that were **held out of training entirely**. The
numbers below come from `evaluation.json`, written by `src/evaluate.py`.

| | AUC | Precision | Recall | F1 |
|---|---|---|---|---|
| Model only | 0.948 | 0.885 | 0.787 | 0.833 |
| Model + live list | 0.948 | **0.897** | **0.891** | **0.894** |
| All three | 0.948 | 0.896 | **0.895** | **0.895** |

Broken down by where the links came from:

| Source | Links | Kind | Detection rate |
|---|---|---|---|
| CERT.PL, held out | 1,375 | phishing | 85.8% |
| OpenPhish, live today | 300 | phishing | 46.3% |
| Common Crawl, held out | 195 | safe | 3.6% flagged |
| Tranco top-1M, held out | 1,500 | safe | 10.9% flagged |

The three stages on their own:

| Stage | Links it flags | Of those, really phishing |
|---|---|---|
| Model | — | 79% of all attacks |
| Live list | 151 of today's 300 attacks | 100% |
| Domain age rule | 111 | **96.4%** |

The live list was measured with **half of every feed deliberately kept out of
it** before the test, so it was never being asked about a link it already had
in its pocket. Without that step the combined number would look much better
and would mean nothing.

### Being honest about the gap

The 86% detection rate on CERT.PL and the 46% on OpenPhish are very different
numbers, and the reason is worth stating plainly. CERT.PL domains are mostly
randomly named, newly registered and bare, which is exactly the shape the
model learned from the blocklists. OpenPhish carries the campaigns that are
running **right now**, and those are smarter: they hide on shared hosting
(`sp5ct12-lumkori-biz.pages.dev`), use paths that look normal (`/blog`,
`/help`), and borrow the look of a real brand without spelling it the obvious
way.

That is the honest state of URL-text phishing detection, and it is the reason
FindPhish has two more stages that do not rely on the text at all. A tool
that only did the first half would miss most of today's attacks.

---

## Getting it running

```bash
git clone https://github.com/iaintsurya/FindPhish.git
cd FindPhish

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# check a link right away, the trained model is in the repo
python findphish.py https://example.com/login

# check a QR code picture
python findphish.py --qr photo.png

# rebuild the dataset and train the model from scratch (a few minutes)
python src/build_dataset.py
python src/fetch_domain_ages.py
python src/train_model.py
python src/evaluate.py

# see why it decided what it decided
python findphish.py --url https://example.com --explain

# run the web app
streamlit run app/app.py
```

### The commands

| Command | What it does |
|---|---|
| `python findphish.py <link>` | Check one link |
| `python findphish.py --qr <image>` | Read a QR code and check the link inside it |
| `python findphish.py --file <list.txt>` | Check a file of links, one per line |
| `python findphish.py --explain` | Show the reasons behind the verdict |
| `python findphish.py --json` | Machine readable output, for scripting |
| `python findphish.py --no-live` | Skip the live list check and use the model alone |
| `python src/live_check.py <domain>` | Just check a domain against the live lists |
| `python src/domain_age.py <domain>` | Just find out how old a domain is |
| `python src/fetch_domain_ages.py` | Fill the saved file of domain ages |
| `python src/evaluate.py` | Recalculate every number in this file |

---

## The data

Real data from real public feeds, never made up:

| Source | Used for | Link |
|---|---|---|
| Phishing Army | training | [phishing.army](https://phishing.army/) |
| Phishing.Database | training | [github.com/Phishing-Database](https://github.com/Phishing-Database) |
| Tranco top-1M | safe domains | [tranco-list.eu](https://tranco-list.eu/) |
| Common Crawl index | real safe URLs | [index.commoncrawl.org](https://index.commoncrawl.org/) |
| CERT.PL | live list + held out test | [hole.cert.pl](https://hole.cert.pl/) |
| OpenPhish | live list + live test | [openphish.com](https://openphish.com/) |
| RDAP | domain registration dates | [data.iana.org/rdap](https://data.iana.org/rdap/dns.json) |

### Two traps that had to be fixed first

Both of these produced a model that scored beautifully and was worthless.

**The shared hosting trap.** Phishing blocklists contain tens of thousands of
`pages.dev`, `vercel.app` and `weebly.com` addresses, because that is where
attackers hide them. The safe side of the dataset had only top-1M domains, so
the model learned the shortcut "shared hosting means phishing" and then
treated every honest site on Vercel as an attack. The fix was to pull real
URLs from the Common Crawl index for those platforms, so the model had to
learn to tell them apart on their own merits.

**The bare domain trap.** Blocklists give bare domains, while real links
carry paths and query strings. A model trained that way learns that a missing
path means phishing. Both sides of the dataset now get the same treatment, so
the only difference between them is the part that actually matters.

---

## Project layout

```
FindPhish/
├── findphish.py              command line tool
├── app/app.py                web app
├── src/
│   ├── features.py           all the features, shared by training and scanning
│   ├── build_dataset.py      downloads the feeds and builds the dataset
│   ├── train_model.py        trains the model, writes model.pkl
│   ├── evaluate.py           calculates every number in this README
│   ├── live_check.py         checks a domain against the live lists
│   ├── domain_age.py         looks up how old a domain is
│   ├── fetch_domain_ages.py  fills the saved domain age file
│   └── fetch_legit_urls.py   pulls safe URLs from Common Crawl
├── tests/                    32 tests
├── data/
│   ├── wordlist.txt          English words, used to spot machine made names
│   ├── raw/                  downloaded feeds, not in git
├── model.pkl                 the trained model, committed so it works right away
│   (1.4 MB, so the tool is usable the moment you clone the repo)
├── metrics.json              scores from the training run
├── evaluation.json           the honest scores quoted above
├── shap_summary.png          which features matter most
└── ethics.txt                how to use this responsibly
```

## Tests

```bash
python -m pytest tests -q
```

32 tests covering the feature extraction, the model, and the command line
tool end to end. They also run on every push through GitHub Actions, which is
how the missing word list on non Linux machines was found and fixed.

---

## Privacy and safety

FindPhish never opens the page. It never runs any code from it, it never
sends your link anywhere, and it never asks for a username or password. The
only network calls are the redirect follow for a known URL shortener and the
refresh of the two public phishing lists.

See `ethics.txt` for the full note. The short version: only check links you
own or have been asked to check, and treat a warning as a reason to stop
rather than as proof.

## What I would do next

- Check the page content itself, behind a timeout and without executing
  anything, for password fields and brand logos.
- Use a passive DNS feed to catch the campaigns that sit on a legitimate
  domain that was compromised, which neither the text nor the age can see.
- Package the scanner as a browser extension so it runs before a link opens.
