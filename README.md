# FindPhish

[![Tests](https://github.com/iaintsurya/FindPhish/actions/workflows/tests.yml/badge.svg)](https://github.com/iaintsurya/FindPhish/actions/workflows/tests.yml)

**Analyse suspicious links before you open them.**

FindPhish is a phishing-link analysis tool that examines URL structure, checks available threat-intelligence sources, and explains the evidence behind its verdict. It can analyse individual URLs, links in messages, and QR-code images.

It is available as:
- a **command-line interface (CLI)** for quick checks and automation;
- a **Streamlit web app** for interactive use; and
- a **Python package** for integration into other projects.

> **Important:** FindPhish is a decision-support tool, not a guarantee of safety. A link reported as likely safe may still be malicious. Do not open a suspicious link just because one check did not flag it.

---

## Contents

- [Features](#features)
- [How detection works](#how-detection-works)
- [Installation](#installation)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Web application](#web-application)
- [Evaluation](#evaluation)
- [Data sources](#data-sources)
- [Architecture](#architecture)
- [Privacy and security](#privacy-and-security)
- [Known limitations](#known-limitations)
- [Development](#development)

## Features

| Feature | Description |
| --- | --- |
| URL analysis | Extracts structural and lexical signals from a URL without opening the destination page. |
| Machine-learning detection | Uses a LightGBM model trained on URL features. |
| Explainable results | Uses SHAP to show which features influenced a model prediction. |
| Threat-intelligence checks | Checks supported phishing feeds when online checks are enabled. |
| Domain-age analysis | Uses RDAP registration data as an additional risk signal. |
| Passive DNS analysis | Uses host-observation data as supporting evidence where configured. |
| QR-code scanning | Reads a URL from an image and analyses the extracted link. |
| Message analysis | Extracts URLs from pasted or saved message text and checks them individually. |
| Batch processing | Analyses multiple links and exports text, JSON, JSONL, or CSV results. |
| Offline mode | Performs local URL analysis without making network requests. |

## How detection works

FindPhish combines several independent sources of evidence. Each source has different strengths, so the final result is based on more than the model score alone.

1. **Validate and normalise the input.** The application checks the URL format and prepares it for analysis.
2. **Extract URL features.** It analyses 41 features, including host structure, suspicious words, brand impersonation patterns, entropy, URL length, and hosting characteristics. This stage does not access the network.
3. **Run model inference.** A packaged LightGBM model estimates how closely the URL resembles phishing examples. SHAP can explain the features that influenced the prediction.
4. **Collect supporting evidence.** When enabled, FindPhish checks phishing feeds, RDAP domain-registration information, passive DNS data, and supported URL shorteners.
5. **Aggregate the evidence.** The scanner produces a verdict and records which checks were completed, unavailable, or not requested.

### Evidence sources

| Source | Purpose | Important qualification |
| --- | --- | --- |
| LightGBM model | Detects suspicious patterns in URL text and structure. | Its score is not a calibrated real-world probability. |
| CERT.PL and OpenPhish | Check for known phishing domains or URLs. | A feed may be unavailable, stale, or not yet contain a new campaign. |
| RDAP | Provides domain registration information. | New or unknown registration data is a risk signal, not proof of phishing. |
| Passive DNS | Provides information about when a hostname has been observed. | Results depend on provider coverage and availability. |
| Redirect resolver | Inspects supported short links to identify their destination. | Only configured shorteners are followed, subject to network-safety checks. |

A feed result is represented explicitly as listed, not_listed, unavailable, or not_checked. An unavailable source is never silently treated as a clean result.

### Understanding the verdict

- A confirmed match in a supported phishing feed can produce a phishing verdict.
- A sufficiently high model score can produce a phishing verdict.
- Domain age and passive DNS are supporting signals. On their own, they can raise concern but are not treated as definitive proof.
- FindPhish does not promise that a link is safe. It reports the result based on the checks that were available.

---

## Installation

Python 3.11 or later is required.

### Install from the repository

~~~bash
git clone https://github.com/iaintsurya/FindPhish.git
cd FindPhish
pip install .
~~~

For an isolated command-line installation, use pipx:

~~~bash
pipx install .
~~~

For development:

~~~bash
pip install -e ".[dev]"
~~~

The trained model and required runtime resources are included with the package. You do not need to train a model before using the CLI.

## Quick start

Check a URL:

~~~bash
findphish check https://example.com
~~~

Run a local-only check:

~~~bash
findphish check https://example.com --offline
~~~

Inspect the URL and its evidence:

~~~bash
findphish inspect https://example.com
~~~

Check a QR-code image:

~~~bash
findphish qr suspicious.png
~~~

Analyse links in a message:

~~~bash
findphish message message.txt
~~~

Analyse a file containing multiple links:

~~~bash
findphish batch links.txt --format csv
~~~

Get help for any command:

~~~bash
findphish --help
findphish check --help
~~~

## CLI reference

| Command | Purpose |
| --- | --- |
| findphish check <url> | Analyse one URL and return a verdict. |
| findphish inspect <url> | Show URL anatomy, evidence, and model details. |
| findphish qr <image> | Read a URL from a QR-code image and analyse it. |
| findphish batch <file> | Analyse URLs from a file. |
| findphish message <file> | Extract and analyse URLs in a message. |
| findphish explain <url> | Display the model explanation; optionally save a chart. |
| findphish feeds status | Display the status of local threat-feed data. |
| findphish feeds refresh | Refresh supported threat feeds. |
| findphish model info | Display model metadata and feature information. |
| findphish model status | Check whether the packaged model is available. |
| findphish doctor | Check the local installation and configuration. |
| findphish config show | Display the current configuration. |
| findphish config validate | Validate the configuration. |
| findphish init | Create a configuration file using current defaults. |

### Output formats

The CLI supports:
- text — human-readable output;
- json — one machine-readable result;
- jsonl — newline-delimited JSON; and
- csv — tabular output for batch workflows.

Use the --format option to select a supported format. Machine-readable output is kept separate from diagnostic messages so it can be piped into other tools. JSON results include a schema_version field.

### Exit codes

| Exit code | Meaning |
| --- | --- |
| 0 | The command completed and the result was not classified as suspicious or phishing. |
| 1 | The result was classified as suspicious or phishing. |
| 2 | The check could not be completed or the command failed. |

### Offline and reduced-network modes

- --offline disables network access for the check. Local parsing, model inference, and cached information can still be used.
- --no-live disables live phishing-feed checks. Other configured network-based checks may still run.

Use --offline when you need a local-only analysis. Do not confuse it with --no-live.

---

## Web application

Install the web dependencies and start the Streamlit app:

~~~bash
pip install ".[web]"
streamlit run app/app.py
~~~

The web interface supports URL checks, QR-code scanning, message analysis, and URL inspection. It uses the same scanning core as the CLI so the detection logic is shared.

## Evaluation

The project includes an evaluation pipeline in src/evaluate.py. The committed evaluation report describes a held-out dataset of 3,329 URLs, with host names separated between training and test data. The reported metrics below are dataset-specific results, not a guarantee of performance on every source of live traffic.

### Reported results

| Evaluation | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| Model alone | 0.8582 | 0.8354 | 0.8467 |
| Final scanner verdict | 0.9390 | 0.8813 | 0.9092 |

The model-alone AUC was 0.9428.

The final-verdict confusion matrix contained:
- 1,575 safe URLs correctly classified;
- 95 safe URLs incorrectly flagged;
- 1,462 phishing URLs detected; and
- 197 phishing URLs missed.

### Results by source

| Dataset source | Class | URLs | Reported result |
| --- | --- | ---: | ---: |
| CERT.PL, held-out sample | Phishing | 1,375 | 91.05% detection |
| OpenPhish, held-out sample | Phishing | 284 | 47.18% detection |
| Tranco, held-out sample | Safe | 1,500 | 14.73% false-positive rate |
| Common Crawl, held-out sample | Safe | 170 | 4.71% false-positive rate |

These results show why one aggregate score is not enough. Performance varies by source. In particular, phishing links hosted on compromised legitimate websites can have ordinary-looking domains and are harder to identify from URL text alone.

### Evaluation diagnostics

Run the evaluation script with the required local datasets:

~~~bash
python src/evaluate.py
~~~

The report includes model and scanner metrics, calibration diagnostics (Brier score, expected calibration error, and reliability bins), and performance grouped by URL shape. Calibration diagnostics describe the current scores; they do **not** apply a calibration transform. A separate calibration dataset and independent validation are required before treating scores as calibrated probabilities.

Raw datasets are not included in the repository. Evaluation results depend on the exact data snapshot and configuration used.

---

## Data sources

The project uses public datasets and intelligence sources for training, evaluation, or runtime checks.

| Source | Use | Website |
| --- | --- | --- |
| Phishing Army | Phishing data | [phishing.army](https://phishing.army/) |
| Phishing.Database | Phishing data | [GitHub repository](https://github.com/Phishing-Database) |
| Tranco | Popular-domain data | [tranco-list.eu](https://tranco-list.eu/) |
| urlscan.io | Examples of legitimate hosted pages | [urlscan.io](https://urlscan.io/) |
| Common Crawl | Public web-crawl data | [Common Crawl index](https://index.commoncrawl.org/) |
| CERT.PL | Phishing intelligence | [hole.cert.pl](https://hole.cert.pl/) |
| OpenPhish | Phishing intelligence | [openphish.com](https://openphish.com/) |
| IANA RDAP bootstrap | RDAP service discovery | [IANA RDAP data](https://data.iana.org/rdap/dns.json) |

Dataset contents and feed coverage change over time. The raw training and evaluation downloads are kept outside the repository; the packaged trained model is included.

---

## Architecture

The project separates URL analysis, model inference, external intelligence, and user interfaces.

~~~text
findphish/
├── core/
│   ├── features.py       URL feature extraction
│   ├── inference.py      Model loading, scanning, and verdict aggregation
│   ├── validation.py     Input validation
│   ├── anatomy.py        URL structure analysis
│   ├── inspection.py     Evidence inspection
│   ├── message.py        Message and URL extraction
│   ├── privacy.py        Sensitive-data masking
│   ├── domains.py        Domain and public-suffix handling
│   ├── results.py        Result models and output schema
│   ├── config.py         Configuration
│   └── resources.py      Packaged-resource discovery
├── cli/
│   ├── main.py           CLI entry point
│   ├── output.py         Output formatting
│   └── commands/         CLI command implementations
├── services/
│   ├── live_intelligence.py
│   ├── domain_age.py
│   ├── passive_dns.py
│   ├── redirect.py
│   ├── qr.py
│   └── explanations.py
└── resources/
    ├── model.pkl
    ├── manifest.json
    └── wordlist.txt

app/app.py                Streamlit application
src/                      Data preparation, training, and evaluation scripts
tests/                    Automated tests
~~~

The CLI and web app share the same core scanner. Feature extraction is local and deterministic, and the packaged model is checked against its manifest before loading.

---

## Privacy and security

FindPhish is designed to minimise exposure of the URLs being analysed:

- It does not open the destination page, execute page scripts, or submit forms.
- URL feature extraction is performed locally.
- The full URL is not sent to RDAP or passive DNS; those checks use domain or hostname information as required by the provider.
- Sensitive URL components, such as query-string tokens, are masked in output by default.
- Offline mode disables network access for the check.
- The application does not include analytics or telemetry.

Redirect resolution is a sensitive operation. FindPhish follows only configured shorteners and validates each redirect target before connecting. It restricts schemes and ports, rejects non-public IP addresses, checks all resolved addresses, and limits redirect-chain length to reduce the risk of server-side request forgery (SSRF) and DNS-rebinding attacks.

See ethics.txt for the project's ethical-use guidelines.

## Known limitations

- **Compromised websites:** A phishing page hosted on a legitimate website may use an ordinary-looking URL. URL-text analysis cannot reliably detect every such case.
- **Uneven source performance:** The reported detection rate differs significantly between CERT.PL and OpenPhish. Evaluate the tool against the traffic and threat sources relevant to your use case.
- **False positives:** Some legitimate URLs may be flagged, particularly when evaluation data contains bare domains without realistic paths or query strings.
- **Uncalibrated model score:** The model score is not a real-world probability. Calibration diagnostics are provided, but no calibration transform is currently applied.
- **External service availability:** Threat feeds, RDAP, and passive DNS can be unavailable, rate-limited, or out of date.
- **Browser extension:** A browser extension is not currently shipped. The open design proposal is not an installable feature; authentication, local-service lifecycle, and cache isolation need further security review.

FindPhish should be used as one layer of a broader security process, not as the only control protecting users.

---

## Development

Clone the repository and install the development dependencies:

~~~bash
git clone https://github.com/iaintsurya/FindPhish.git
cd FindPhish
pip install -e ".[dev]"
~~~

Run the test suite:

~~~bash
python -m pytest tests -q
~~~

Run the linter:

~~~bash
ruff check .
~~~

Run the evaluation and leakage checks when the required local datasets are available:

~~~bash
python src/evaluate.py
python src/check_leakage.py
~~~

The CI workflow tests Python 3.11, 3.12, and 3.13, checks code style, builds and installs the package, and audits dependencies.

## Project status

The CLI, Python package, and Streamlit application are implemented. The browser extension remains a proposal and is not part of the released functionality.

Contributions, bug reports, and security feedback are welcome through the repository's GitHub issues and pull requests.
