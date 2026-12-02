# FindPhish

[![Tests](https://github.com/iaintsurya/FindPhish/actions/workflows/tests.yml/badge.svg)](https://github.com/iaintsurya/FindPhish/actions/workflows/tests.yml)

**Check a link before you click it.** FindPhish reads the text of a URL, works
out how much it looks like a phishing page, and explains what made it decide
that. It also reads QR codes, so it can check the "quishing" links that show
up in posters, restaurant menus and text messages, and it can look at a
whole message you were sent rather than one bare link.

It works in three ways: a command line tool for quick checks, a web app for
people who do not want to use a terminal, and a small Python package for
people who want to use it from their own code.

```
$ findphish check http://paypal-security.com/verify/login --offline

  http://paypal-security.com/verify/login
  host paypal-security.com
  model 99.0%
  live lists not checked
  domain age 5942 days

  PHISHING
  this link looks like a phishing page, do not open it

  ! do not open this link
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

But text is not the whole story either. A campaign that hijacks a real
website has perfectly ordinary text, because the text belongs to the real
website. That is where the other stages come in: how old the domain is, and
when the host name was first seen resolving.

---

## How it works

FindPhish has four stages. They are deliberately different, because they
fail in different ways, and each one is measured on its own so it is clear
what each is worth.

```
  input URL / QR code / message
            |
            v
  validation and normalisation
            |
            v
  canonical feature extraction          <- never touches the network
            |
            v
  LightGBM inference  -----------------> SHAP explanation
            |
            +---- live phishing lists (CERT.PL, OpenPhish)
            +---- RDAP domain age
            +---- passive DNS
            +---- safe redirect resolution
            |
            v
  evidence aggregation
            |
            v
  final verdict and explanation
            |
            +---- command line
            +---- web app
            +---- machine readable reports
```

### Stage 1: the model

A LightGBM model reads 41 features pulled out of the link text. There is no
network call, so it works offline and takes milliseconds. Some of the
features are the obvious ones, such as the length of the host and whether it
uses HTTPS. The useful ones are the subtler hints:

| Feature | What it catches |
|---|---|
| `brand_impostor` | A brand name that the domain does not actually own, like `paypal-security.com` or `facebooklogin19.blogspot.com` |
| `brand_in_path_words` | A brand written in the path of somebody else's domain, like `evil-site.tk/paypal/login` |
| `left_label_word_ratio` | Whether the project name in front of the domain is made of real words. Honest projects are named by people (`my-portfolio`), automated ones by machines (`x7q2k9z`). The word list ships with the package so it works the same everywhere |
| `left_label_has_date` | A date dropped into a project name, which is a common campaign marker |
| `host_entropy` | How random the letters in the host are. Real brand domains are not random |
| `is_shared_hosting` | Whether the page sits on a platform like `pages.dev` or `vercel.app`. This one cuts both ways, and the dataset below is built to teach that |
| `tld_is_suspicious` | TLDs like `.zip`, `.mov` and `.xyz` that are far more common in attacks |
| `credential_word_hits` | Words like `login`, `verify`, `suspended`, `otp` that give away a credential page |
| `is_shortener` | Link shorteners, which hide the real destination |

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

A live list has four clear states, and they are never mixed up:

| State | What it means |
| --- | --- |
| `listed` | the domain is on the list |
| `not_listed` | the list was checked and the domain was not on it |
| `unavailable` | the list could not be reached, so nothing was learned |
| `not_checked` | the list was not consulted at all |

A list that could not be reached is never shown as a clean result. That
distinction matters more than it sounds: a tool that says "not on any list"
when it simply could not reach the list is lying, and it is lying in the
direction that makes people click.

Matching uses the real public suffix list, so `sub.example.com` is caught by
`example.com` but `badexample.com` is not.

### Stage 3: the age of the domain

There is one more signal worth having: **how long ago the domain was
registered**. An honest site has usually been around for years.

The age comes from RDAP, the machine readable version of the public WHOIS
service, and it is asked of the registry that owns each top level domain
directly rather than through a middleman. Going through rdap.org instead
works, but it redirects every request and starts refusing them after a few
hundred, which made the first version of this about forty times slower.
Every answer is saved in a local cache file, so the same domain is only
looked up once.

This one is a **rule** rather than something the model learned, and that
choice matters. A blocklist is full of domains that no longer exist, so if
the age were a model feature the model would learn the shortcut "the age is
unknown means phishing", which is an artefact of the data rather than a real
pattern. As a rule it stays honest.

On the test set the rule flags 111 links, and **107 of them really are
phishing**, so it is far more precise than the model.

### Stage 4: passive DNS

This is the stage that catches the campaigns sitting on a legitimate site.
When a domain looks up its host name, someone is watching. Passive DNS
services keep a record of those lookups, so a host name that has only been
seen for a few days is usually a campaign, even when the text of the link is
perfectly ordinary and the domain is years old.

Measured on the test set, the passive DNS rule flagged 439 links and 437 of
them were phishing. It caught 35 of the 150 phishing links the model missed
from the OpenPhish feed, which is the hardest slice of the set.

Only the domain name is sent, never the whole link, and the answer says
where it came from and when.

### How the verdict is worked out

The evidence is not all of the same strength, and the tool says so.

- A match on a live list of domains serving phishing right now is enough on
  its own.
- A very high model score is enough on its own.
- A new domain, or a host name seen for the first time recently, is a
  **hint**. On its own it lifts the answer to suspicious, never to phishing.
  A newly registered domain can be a real business that just opened.

And a link is never called "safe". The wording is "likely safe based on the
checks that were available", and when a source could not be reached, the
output says which one.

---

## Results

Everything below is copied from `evaluation.json`, which is written by
`python src/evaluate.py`. There are 3,329 held out links in the test set.
The model never saw any of them during training, the training and the test
sides share no host name, and the split is reproducible.

### The model on its own, on links it never saw

| | AUC | Precision | Recall | F1 |
| --- | --- | --- | --- | --- |
| Model alone | 0.9428 | 0.8582 | 0.8354 | 0.8467 |

### What each source is worth

| Source | Links flagged | Of those, phishing | Of those, safe |
| --- | --- | --- | --- |
| Live lists | 142 of 284 | 142 | 0 of 1,500 safe links |
| Domain age rule | 111 | 107 | 4 |
| Passive DNS rule | 439 | 437 | 2 |

### The answer the tool actually gives

This is the number that matters, because it is what a user gets. It uses
the same rules as the scanner, so it cannot be more generous than the tool.

| | Precision | Recall | F1 |
| --- | --- | --- | --- |
| The final verdict | 0.9390 | 0.8813 | 0.9092 |

Confusion matrix: 1,575 safe links correctly cleared, 95 false alarms,
197 phishing links missed, 1,462 caught.

### Where the model does well and where it does not

| Source of the links | Kind | Links | Detection rate |
| --- | --- | --- | --- |
| CERT.PL, seen today | phishing | 1,375 | 0.9105 |
| OpenPhish, seen today | phishing | 284 | 0.4718 |
| Tranco, held back | safe | 1,500 | 0.1473 false alarms |
| Common Crawl, held back | safe | 170 | 0.0471 false alarms |

### Being honest about the gap

The OpenPhish number is much lower than the CERT.PL number, and the reason
is worth understanding.

CERT.PL lists domains that exist only to attack. Their names look like
attacks because they were built to. OpenPhish lists links that are live
right now, including ones that sit on a real, compromised website, where the
host name is an ordinary name belonging to somebody else. The text of those
links is the text of the real website, so no text model can catch them.

That is exactly the gap the passive DNS stage was added for, and it closes
part of it: 35 of the 150 OpenPhish links the model missed were caught by
passive DNS.

The 14.7% false alarm rate on ordinary Tranco sites is the other honest
number. It is measured on links with no path and no query string, which is
how Tranco gives them out, so it is a harder set than real browsing traffic.

---

## Getting it running

### Install it

```bash
pip install .
# or, to keep it out of the system Python
pipx install .
# or, to work on it
pip install -e ".[dev]"
```

The trained model ships inside the package, so there is nothing to train
before it works.

### Use it

```bash
findphish --help
findphish --version

findphish check https://example.com
findphish check https://example.com --no-live
findphish check https://example.com --offline
findphish check https://example.com --explain
findphish check https://example.com --format json

findphish inspect https://example.com          # take the link apart
findphish qr suspicious.png                    # read a QR code
findphish batch links.txt                      # check a file of links
findphish batch links.txt --format csv
findphish message pasted-message.txt           # look at a message

findphish explain https://example.com
findphish explain https://example.com --output explanation.png

findphish feeds status
findphish feeds refresh
findphish model info
findphish model status
findphish doctor
findphish config show
findphish config validate
findphish init
```

### The commands

| Command | What it does |
| --- | --- |
| `check` | Check one link and say how risky it looks. |
| `inspect` | Take a link apart: the anatomy, what looks odd, every source, and what the model weighed up. |
| `qr` | Read a link out of a QR code picture and check it. The picture is read, the link is never opened. |
| `batch` | Check every link in a file, in order, with a summary at the end. |
| `message` | Pull the links out of a message, check each one, and point at the wording that pushes people to act. |
| `explain` | Show the SHAP contributions behind one verdict, with an optional chart. |
| `feeds status` | Show what is known about the live lists. Nothing is downloaded. |
| `feeds refresh` | Download the live lists again. |
| `model info` | Show what the model is, its checksum, and the features it was trained on. |
| `model status` | Show whether the model can be used right now. |
| `doctor` | Check that everything is in order. Nothing is trained and nothing is downloaded. |
| `config show` / `config validate` | Show and check the settings. |
| `init` | Write a configuration file with the current settings. |

### Output formats

`--format text` is for people. `--format json` and `--format jsonl` are for
programs, and `--format csv` is for a spreadsheet. The machine readable
formats go to stdout and nothing else does, so they can be piped safely.
Warnings and errors go to stderr.

The JSON schema is versioned. Every result carries `"schema_version"`, and
the model score, the live list state and the final verdict are separate
fields, because they are separate things.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The link looks safe, or the command did what it was asked. |
| 1 | The link looks suspicious or is phishing. |
| 2 | The link could not be checked, or the command could not run. |

### Offline mode

`--offline` means nothing is sent anywhere at all. No live lists, no
registry, no passive DNS, no following of shortened links. The link is
still parsed, scored and explained, and answers that were saved earlier are
still used.

`--no-live` is the smaller switch. It only turns off the live phishing
lists, and the registry and passive DNS still work.

The difference matters, so it is tested: there is a test that makes every
attempt to open a socket fail and checks that the offline mode still gives
a verdict.

### The old interface still works

```bash
python findphish.py https://example.com
python findphish.py --qr image.png
python findphish.py --file links.txt
```

It now runs the same code as the package, so the two always agree.

### The web app

```bash
pip install ".[web]"
streamlit run app/app.py
```

It has the same four jobs as the command line: check a link, read a QR code,
look at a message, and take a link apart. It uses the same checking code,
so the answers are the same.

---

## The data

Real data from real public feeds, never made up:

| Source | Used for | Link |
|---|---|---|
| Phishing Army | training and testing | [phishing.army](https://phishing.army/) |
| Phishing.Database | training and testing | [github.com/Phishing-Database](https://github.com/Phishing-Database) |
| Tranco top-1M | safe domains | [tranco-list.eu](https://tranco-list.eu/) |
| urlscan.io | honest pages on shared hosting platforms | [urlscan.io](https://urlscan.io/) |
| Common Crawl index | real safe URLs | [index.commoncrawl.org](https://index.commoncrawl.org/) |
| CERT.PL | live list + held out test | [hole.cert.pl](https://hole.cert.pl/) |
| OpenPhish | live list + live test | [openphish.com](https://openphish.com/) |
| RDAP | domain registration dates | [data.iana.org/rdap](https://data.iana.org/rdap/dns.json) |

The raw downloads stay on the machine and are not committed. Only the
trained model is committed, so that a reviewer gets a working tool without
running a training job first.

### The traps that had to be fixed first

Three of them, and all three were found by measuring rather than by
thinking.

**Shared hosting looked like phishing.** The phishing lists are full of
`pages.dev`, `vercel.app` and `blogspot.com`, because that is where modern
campaigns go. The honest list was only the top million domains, which have
almost nothing on shared platforms. So the model learned the easy rule
"shared hosting means phishing" and missed most modern campaigns.

The fix was to collect real, honest pages from shared hosting platforms, so
the model has to judge them on their merits. The honest side now has
1,345 such links, and every platform in the training set has both phishing
and honest examples:

| Platform | Phishing | Safe |
| --- | --- | --- |
| pages.dev | 363 | 225 |
| web.app | 332 | 99 |
| vercel.app | 208 | 150 |
| weebly.com | 194 | 255 |
| blogspot.com | 91 | 198 |
| netlify.app | 74 | 210 |

**The shared examples were repeated twice.** The phishing side was given
extra copies of the shared hosted examples in two places, so they ended up
five times over while the honest side was only three times over. That is
the same shortcut coming back through the back door. The duplicate was
removed and the two sides are now weighted the same way.

**The live list was also the test set.** CERT.PL and OpenPhish are used at
runtime, so measuring against them without care means measuring a lookup of
something the tool already had. Half of every live feed is put aside before
anything is measured, and the live check is only asked about links it does
not contain.

There is a script that checks all of this, and it writes down what it found:

```bash
python src/check_leakage.py
```

It reports the number of shared links, shared host names and shared owned
domains on the two sides. Right now it reports zero, zero and 38.

---

## The architecture

```
findphish/
    core/
        features.py      the one copy of the feature extraction
        inference.py     the scanner, the model loading and the verdict rules
        validation.py    what a link is allowed to look like
        anatomy.py       taking a link apart
        inspection.py    the evidence ledger
        message.py       finding links and reading the wording in a message
        privacy.py       hiding the sensitive parts of a link
        domains.py       which part of a host name owns it
        results.py       the result objects and the output schema
        config.py        the settings and where they come from
        resources.py     finding the model and the word list
    cli/
        main.py          the command tree
        output.py        how the results are written out
        commands/        one file per group of commands
    services/
        live_intelligence.py   CERT.PL and OpenPhish
        domain_age.py           RDAP
        passive_dns.py          the passive DNS provider
        redirect.py             following a shortened link, carefully
        qr.py                   reading a QR code
        explanations.py         SHAP
    resources/
        model.pkl
        manifest.json
        wordlist.txt

app/app.py            the web app
src/                  the scripts that build the data, train and measure
tests/                the tests
```

The rules the code follows:

- The inference core knows nothing about Typer or Rich, so the command line
  and the web app cannot drift apart.
- Feature extraction never makes a network request, so the same link always
  gives the same features and an offline scan is really offline.
- There is one copy of the feature code. The old `src/features.py` is a
  wrapper around the package, not a second implementation.
- The model is checked against the manifest before it is opened. A file
  whose checksum does not match is refused, and so is a model whose feature
  list is not the one the code produces, even if the count is the same.

---

## Tests

```bash
python -m pytest tests -q
```

There are 237 tests. They do not use the network and they do not depend on a
domain still being on a public list, so they give the same answer every
time. The network is replaced with fixtures wherever a test needs it.

The checks that run in CI are the tests on Python 3.11, 3.12 and 3.13, the
linter, building the distributions and installing the wheel somewhere else,
and a dependency audit.

---

## Privacy and safety

- The link is never opened. No page is fetched, no script is run, no form is
  submitted.
- Only the domain name is ever sent to an outside service, and only for the
  domain age and the passive DNS checks.
- The whole link is never sent anywhere.
- Sensitive parts of a link, such as a token in the query string, are
  hidden in the output by default.
- A pasted message is read and then forgotten. Nothing is written down.
- There is no analytics and no telemetry of any kind.
- The live lists are downloaded into the application cache directory, not
  into the project.

Following a shortened link is the one place where something is fetched, and
it is deliberately careful. Only a fixed list of known shorteners is
followed. Every hop is checked before it is taken: the scheme has to be
http or https, the port has to be a web port, and the name has to resolve
to a public address. Every address a name resolves to is checked, because a
name that answers with one public address and one private address is the
shape of a rebinding attack. The connection is then made to the address that
was checked, so the name cannot be looked up again and mean something
different. A chain that is too long is reported as not followed, because
saying it was followed would be a lie.

See `ethics.txt` for the rules this project holds itself to.

---

## Known limitations and evaluation boundaries

FindPhish is a working link-analysis tool, not a guarantee that a link is
safe. Its limits are measured and should remain visible:

- **Compromised legitimate websites:** URL-text features can miss phishing
  pages hosted on genuine sites. Passive DNS and live intelligence help,
  but neither source is complete. The evaluation report breaks results
  down by source so this gap is not hidden inside one headline score.
- **URL-shape bias:** the false-positive rate measured on bare domains is
  not representative of links containing realistic paths and query strings.
  `python src/evaluate.py` now reports separate results for bare domains,
  path-only URLs, query-only URLs and URLs containing both.
- **Score calibration:** evaluation now reports Brier score, expected
  calibration error and reliability bins on the independent fresh test set.
  These are diagnostics, not a calibration transform. The displayed model
  score must not be interpreted as the real-world probability of phishing.
  A calibration transform should only be fitted with a dedicated calibration
  split and verified on a separate, representative test set.
- **Browser extension:** no extension is shipped. The open design proposal
  is intentionally separate because a local service needs a reviewed
  authentication and lifecycle model. Do not treat the proposal as an
  implemented or installable feature.
- **External intelligence availability:** RDAP, passive DNS and live feeds
  can be unavailable, rate-limited or stale. FindPhish reports unavailable
  checks rather than treating missing evidence as a clean result.

These boundaries are part of the product's security posture. Do not remove
them to make the project sound more capable than the evidence supports.
