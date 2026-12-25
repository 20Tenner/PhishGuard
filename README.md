# PhishGuard

A small Flask application that checks suspicious URLs using the OpenPhish community feed (and optionally Google Safe Browsing) and assesses emails using phishing heuristics.

## Run locally

Use Python 3.12 in a virtual environment.

```sh
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. Set the optional `GOOGLE_API_KEY` environment variable only if you want Google Safe Browsing lookups.

The app never opens a submitted URL. It downloads the OpenPhish feed and compares URLs locally. When Google Safe Browsing is configured, URLs, including extracted email links, are sent to Google. Do not submit sensitive or confidential links. A low-risk result is not a guarantee of safety.

## Security checks

```sh
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m pip_audit -r requirements.txt
python fuzz_inputs.py -max_total_time=45 -max_len=4096
```

The CI workflows run regression tests, dependency auditing, Atheris coverage-guided fuzzing and CodeQL analysis. OpenSSF Scorecard checks the repository's supply-chain practices. See [SECURITY.md](SECURITY.md) to report a security issue.

For a public deployment, use HTTPS and application-level or reverse-proxy rate limiting; the Flask development server is for local use only.
