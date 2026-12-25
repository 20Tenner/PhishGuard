# PhishGuard
## https://phishguard-vcj5.onrender.com
A small Flask application that checks suspicious URLs using the OpenPhish community feed (and optionally Google Safe Browsing) and assesses emails using phishing heuristics.

## Run locally

Use Python 3.12 in a virtual environment. The checked-in SHA-256 lockfiles are generated for Linux (the CI and deployment target). For a different platform or interpreter, regenerate them with pip-tools before installing.

```sh
python -m pip install --require-hashes -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. Set the optional `GOOGLE_API_KEY` environment variable only if you want Google Safe Browsing lookups.

The app never opens a submitted URL. It downloads the OpenPhish feed and compares URLs locally. When Google Safe Browsing is configured, URLs, including extracted email links, are sent to Google. Do not submit sensitive or confidential links. A low-risk result is not a guarantee of safety.

## Security checks

```sh
python -m pip install --require-hashes -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m pip_audit --require-hashes -r requirements.txt
python -m pip_audit --require-hashes -r requirements-dev.txt
python fuzz_inputs.py -max_total_time=45 -max_len=4096
```

The CI workflows run regression tests, dependency auditing, Atheris coverage-guided fuzzing and CodeQL analysis. OpenSSF Scorecard checks the repository's supply-chain practices. See [SECURITY.md](SECURITY.md) to report a security issue.

## Updating dependencies

Edit `requirements.in` or `requirements-dev.in`, then regenerate the lockfiles in the intended Python environment with pip-tools 7.7.0:

```sh
pip-compile --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url --no-emit-trusted-host -o requirements.txt requirements.in
pip-compile --generate-hashes --strip-extras --allow-unsafe --no-emit-index-url --no-emit-trusted-host -o requirements-dev.txt requirements-dev.in
```

Commit both the input and corresponding generated lockfile. CI verifies package hashes and audits both dependency sets.

For a public deployment, use HTTPS and application-level or reverse-proxy rate limiting; the Flask development server is for local use only.
