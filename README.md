# Phishing URL Risk Analyzer

An offline, explainable command-line tool that scores suspicious URLs with
transparent heuristics — and shows exactly *why* each point was added.

Built by [Abdelkader Ahmed](https://github.com/abdelkader-ahmedd) as a
portfolio/lab project at the intersection of AI-assisted security tooling and
defensive cybersecurity. It is a learning and triage aid, not a production
phishing detector, and it makes no accuracy claims.

## The problem

When a suspicious link arrives in mail, chat, or logs, the first question is
"how risky does this look?" Opening it to find out is exactly what the sender
wants, and pasting it into a random online checker leaks the indicator (and
sometimes the token inside it) to a third party. A local, offline first pass
that explains its reasoning helps an analyst decide what to escalate —
without touching the destination.

## What it does

- Inspects the URL **as a string only**. It never fetches the URL, resolves
  DNS, follows redirects, or contacts any external service.
- Runs a set of named heuristics, each producing a finding with a weight, a
  plain-language explanation, and the evidence that triggered it.
- Sums the weights into a 0–100 score with a level
  (`low` < 20 ≤ `medium` < 50 ≤ `high` < 80 ≤ `critical`).
- Analyzes one URL, several URLs, or a batch from CSV/JSON/text files.
- Emits text, JSON, or Markdown reports (deterministic: no timestamps).
- Handles malformed input gracefully — bad URLs become findings, not crashes.

### Heuristics

| Area | Checks |
| --- | --- |
| Host identity | IP-address host (IPv4/IPv6), encoded-IP host (decimal/hex), URL-shortener host, higher-abuse TLD (weak signal) |
| Homograph / IDN | Punycode (`xn--`) labels with decoded form shown, non-ASCII host, Cyrillic/Greek confusable characters, mixed writing systems |
| Brand impersonation | Brand token in a subdomain or path of an unrelated registrable domain, brand name on an unofficial TLD, leetspeak lookalikes (`paypa1`, `micros0ft`), typosquats by Levenshtein edit distance against a small built-in brand list — with official domains allow-listed so `login.microsoft.com` is not flagged |
| URL structure | `@` userinfo confusion, deep subdomain nesting, long/hyphen-stuffed/digit-heavy hosts, non-standard ports, plain HTTP, dangerous schemes (`javascript:`, `data:`, …), missing scheme/host, invalid port, control characters, heavy percent-encoding, encoded separators (`%40`, `%2f`) |
| Lure content | Credential/urgency keywords (`verify`, `password`, `suspended`, …) in host/path/query |
| Redirects | Redirect-style parameters (`next`, `redirect`, `return_url`, …), weighted higher when the value points off-site |

## Architecture

```text
URLs (args / CSV / JSON / TXT)
        │
        ▼
  loaders.py ──► analyzer.py ──► models.py (Finding, AnalysisResult)
                      │                ▲
                 brands.py        report.py ──► text / JSON / Markdown
                 (brand list,          ▲
                  TLDs, keywords)  cli.py (argparse, --fail-on exit codes)
```

- `src/phishing_url_risk_analyzer/analyzer.py` — parsing and all heuristics.
- `src/phishing_url_risk_analyzer/brands.py` — the small built-in brand,
  TLD, shortener, keyword, and redirect-parameter lists.
- `src/phishing_url_risk_analyzer/loaders.py` — batch CSV/JSON/text input.
- `src/phishing_url_risk_analyzer/report.py` — deterministic report rendering.
- `src/phishing_url_risk_analyzer/cli.py` — command-line interface.
- `tests/` — `unittest` suite (standard library only, like the tool itself).

Python 3.11+, standard library only, zero runtime dependencies.

## Quick start

No installation is required:

```bash
git clone https://github.com/abdelkader-ahmedd/phishing-url-risk-analyzer.git
cd phishing-url-risk-analyzer
PYTHONPATH=src python3 -m phishing_url_risk_analyzer --help
```

Or install it locally with `pip install .` to get the
`phishing-url-risk-analyzer` command.

## Example

```bash
PYTHONPATH=src python3 -m phishing_url_risk_analyzer \
  "https://paypa1-secure-login.xyz/verify?redirect=https://evil.example/" \
  "https://www.paypal.com/account"
```

```text
 95/100 [critical] https://paypa1-secure-login.xyz/verify?redirect=https://evil.example/
      +40  Leetspeak brand lookalike: 'paypa1' reads as 'paypal' with digit/symbol substitutions.
      +25  Redirect parameter to another site: Parameter 'redirect' carries an off-site destination; open-redirect and phishing kits use this to bounce victims.
      +18  Credential/urgency lure keywords: Words commonly used on credential-harvesting pages were found. Context matters: real login pages use them too.
      +12  Higher-abuse TLD: '.xyz' appears often in abuse reports; weak signal on its own.
  6/100 [low     ] https://www.paypal.com/account
      +6   Credential/urgency lure keywords: Words commonly used on credential-harvesting pages were found. Context matters: real login pages use them too.
```

Batch analysis with a Markdown report, and a CI-friendly exit code:

```bash
PYTHONPATH=src python3 -m phishing_url_risk_analyzer \
  --input examples/urls.csv --format markdown --output report.md

PYTHONPATH=src python3 -m phishing_url_risk_analyzer \
  --input examples/urls.json --format json --fail-on high   # exit 1 if any URL is high+
```

Sample inputs live in [`examples/`](examples/) (`urls.csv`, `urls.json`).
All example hosts are illustrative (`example.com`-style or well-known brand
domains used to demonstrate allow-listing); nothing in this repo points at a
live phishing site.

## Features

- Explainable scoring: every point is a named finding with evidence.
- Fully offline and deterministic — same input, same report, no network.
- Batch CSV (with a `url` column), JSON (list of strings/objects or
  `{"urls": [...]}`), and plain-text input.
- Text, JSON, and Markdown output; `--output` to write a report file.
- `--fail-on {low,medium,high,critical}` for use as a CI/triage gate
  (exit 1 when the threshold is reached, exit 2 on input errors).
- Importable API: `from phishing_url_risk_analyzer import analyze_url, analyze_many`.

## Security model / threat model

- **Defensive, authorized use only.** This tool is for triaging links you
  received or are authorized to investigate (mail review, log analysis,
  security awareness, lab exercises). It contains no exploitation,
  credential-harvesting, or evasion functionality.
- **No network, ever.** The analyzer parses strings with `urllib.parse` and
  makes no requests, DNS lookups, or subprocess calls, so running it on a
  hostile URL cannot alert or contact the attacker, and indicators never
  leave the machine.
- **Untrusted input is data.** URLs from batch files are treated as opaque
  strings; Markdown output escapes `|` so a crafted URL cannot break the
  report table. Reports still contain the raw URLs — handle them like the
  sensitive indicators they may be, and do not click links in a report.
- **No secrets, no telemetry.** The tool reads only the input you give it
  and writes only the report you ask for.
- **Trust boundary:** the score is a heuristic opinion about a string, not
  a verdict about a site. See Limitations.

## Limitations

- Heuristics only: no page content, TLS certificate, domain age, reputation
  feed, or redirect-chain analysis. A clean-looking URL can still be
  malicious (e.g. a compromised legitimate site), and a flagged URL can be
  legitimate (real login pages use lure keywords; plenty of honest sites
  use `.xyz`).
- The brand list is deliberately small (16 brands) and illustrative;
  impersonation of any other brand is only caught by the generic checks.
- Registrable-domain detection is approximate (last two labels) because the
  standard library has no public-suffix list; official-brand matching uses
  suffix checks to compensate, but multi-part suffixes such as `co.uk` can
  still skew subdomain-depth and second-level-domain checks.
- Weights are hand-tuned judgement calls, not calibrated probabilities, and
  have not been validated against a labelled corpus. No detection-rate or
  false-positive-rate claim is made.
- Homograph detection covers common Cyrillic/Greek confusables and mixed
  scripts, not the full Unicode confusables table.

## Roadmap

- Optional public-suffix-list support for exact registrable domains.
- User-supplied brand/allow lists via a config file.
- More confusable coverage from the Unicode confusables data set.
- A labelled sample corpus with per-heuristic precision notes, so weights
  can be tuned against evidence instead of intuition.
- Optional (explicitly opt-in, off by default) enrichment such as domain-age
  lookup — kept separate so the core stays offline.

## Running the tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) © 2026 Abdelkader Ahmed
