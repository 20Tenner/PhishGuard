import ipaddress
import os
import re
import time
from functools import lru_cache
from urllib.parse import urlsplit
import requests
from flask import Flask, render_template_string, request

app = Flask(__name__)
# Bound untrusted form input before parsing or performing reputation lookups.
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024
MAX_URL_LENGTH = 4096
MAX_EMAIL_LINKS = 5
LOOKUP_TIMEOUT = (3.05, 5)

@app.after_request
def security_headers(response):
    # Results can include sensitive email content and URLs.
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

# Reads your key securely from Environment Variables (optional for local testing)
GOOGLE_API_KEY = os.environ.get("GOOGLE_API_KEY", "")
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"

HTML_PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PhishGuard — URL & Email Checker</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f172a;
      color: #f8fafc;
      min-height: 100vh;
      display: flex;
      justify-content: center;
      padding: 40px 16px;
    }
    .container { width: 100%; max-width: 640px; }
    header { text-align: center; margin-bottom: 28px; }
    header h1 { font-size: 28px; font-weight: 700; letter-spacing: -0.5px; }
    header p { color: #94a3b8; margin-top: 6px; font-size: 14px; }

    .tabs {
      display: flex;
      background: #1e293b;
      border-radius: 10px;
      padding: 4px;
      margin-bottom: 20px;
    }
    .tab-btn {
      flex: 1;
      padding: 10px;
      border: none;
      background: transparent;
      color: #94a3b8;
      font-size: 15px;
      font-weight: 600;
      border-radius: 8px;
      cursor: pointer;
      transition: all 0.2s;
    }
    .tab-btn.active {
      background: #3b82f6;
      color: #ffffff;
    }

    .card {
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 12px;
      padding: 24px;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.3);
    }
    .panel { display: none; }
    .panel.active { display: block; }

    label {
      display: block;
      font-size: 13px;
      font-weight: 600;
      color: #cbd5e1;
      margin-bottom: 6px;
    }
    input[type=text], textarea {
      width: 100%;
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 8px;
      padding: 12px;
      color: #f8fafc;
      font-size: 14px;
      margin-bottom: 16px;
      font-family: inherit;
      transition: border-color 0.2s;
    }
    input[type=text]:focus, textarea:focus {
      outline: none;
      border-color: #3b82f6;
    }
    textarea { min-height: 140px; resize: vertical; line-height: 1.5; }

    .submit-btn {
      width: 100%;
      background: #3b82f6;
      color: #ffffff;
      border: none;
      border-radius: 8px;
      padding: 12px;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.2s;
    }
    .submit-btn:hover { background: #2563eb; }

    .result {
      margin-top: 20px;
      padding: 16px;
      border-radius: 10px;
      background: #0f172a;
      border: 1px solid #334155;
    }
    .result-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 10px;
    }
    .badge {
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.5px;
    }
    .HIGH .badge { background: rgba(239, 68, 68, 0.2); color: #f87171; }
    .MED .badge  { background: rgba(245, 158, 11, 0.2); color: #fbbf24; }
    .LOW .badge  { background: rgba(34, 197, 94, 0.2); color: #4ade80; }
    .result.HIGH { border-color: #ef4444; }
    .result.MED  { border-color: #f59e0b; }
    .result.LOW  { border-color: #22c55e; }

    .score-bar {
      width: 100%;
      height: 8px;
      background: #1e293b;
      border-radius: 999px;
      overflow: hidden;
      margin-bottom: 12px;
    }
    .score-fill { height: 100%; border-radius: 999px; }
    .HIGH .score-fill { background: #ef4444; }
    .MED .score-fill  { background: #f59e0b; }
    .LOW .score-fill  { background: #22c55e; }

    .result p { font-size: 14px; color: #cbd5e1; }
    .result ul { margin-top: 8px; padding-left: 18px; color: #cbd5e1; font-size: 14px; }
    .result li { margin-bottom: 4px; }
    footer { text-align: center; margin-top: 20px; font-size: 12px; color: #64748b; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>🛡️ PhishGuard</h1>
      <p>Fast, free phishing checker for suspicious links and emails</p>
    </header>

    <div class="tabs">
      <button type="button" class="tab-btn {% if active_tab == 'url' %}active{% endif %}" onclick="switchTab('url')">Check URL</button>
      <button type="button" class="tab-btn {% if active_tab == 'email' %}active{% endif %}" onclick="switchTab('email')">Check Email</button>
    </div>

    <div class="card">
      <!-- URL Panel -->
      <div id="panel-url" class="panel {% if active_tab == 'url' %}active{% endif %}">
        <form method="post">
          <input type="hidden" name="mode" value="url">
          <label for="url">Suspicious URL</label>
          <input type="text" id="url" name="url" placeholder="https://example.com" required>
          <button type="submit" class="submit-btn">Scan URL</button>
        </form>

        {% if url_result %}
          <div class="result {{ url_result.risk }}">
            <div class="result-header">
              <strong>Scan Result</strong>
              <span class="badge">{{ url_result.risk }} RISK</span>
            </div>
            <p>{{ url_result.source }}</p>
          </div>
        {% endif %}
      </div>

      <!-- Email Panel -->
      <div id="panel-email" class="panel {% if active_tab == 'email' %}active{% endif %}">
        <form method="post">
          <input type="hidden" name="mode" value="email">
          <label for="sender">Sender Email (optional)</label>
          <input type="text" id="sender" name="sender" placeholder="support@paypa1.com">
          <label for="subject">Subject Line (optional)</label>
          <input type="text" id="subject" name="subject" placeholder="Urgent: Account Suspended">
          <label for="body">Email Body</label>
          <textarea id="body" name="body" placeholder="Paste the full email text here..." required></textarea>
          <button type="submit" class="submit-btn">Scan Email</button>
        </form>

        {% if email_result %}
          <div class="result {{ email_result.risk }}">
            <div class="result-header">
              <strong>Risk Score: {{ email_result.score }}/100</strong>
              <span class="badge">{{ email_result.risk }} RISK</span>
            </div>
            <div class="score-bar">
              <div class="score-fill" style="width: {{ email_result.score }}%;"></div>
            </div>
            {% if email_result.reasons %}
              <ul>
                {% for reason in email_result.reasons %}
                  <li>{{ reason }}</li>
                {% endfor %}
              </ul>
            {% else %}
              <p>No obvious phishing signals detected. This does not guarantee the email is safe.</p>
            {% endif %}
          </div>
        {% endif %}
      </div>
    </div>

    <footer>Uses the OpenPhish feed and rule-based checks. If Google Safe Browsing is configured, submitted URLs (including links from emails) are sent to Google. Avoid submitting confidential links. A low risk result is not proof of safety.</footer>
  </div>

  <script>
    function switchTab(tab) {
      document.querySelectorAll('.tab-btn').forEach((btn, idx) => {
        btn.classList.toggle('active', (tab === 'url' && idx === 0) || (tab === 'email' && idx === 1));
      });
      document.getElementById('panel-url').classList.toggle('active', tab === 'url');
      document.getElementById('panel-email').classList.toggle('active', tab === 'email');
    }
  </script>
</body>
</html>
"""

URGENCY_WORDS = ["urgent", "immediately", "act now", "24 hours", "suspended", "locked", "expires today", "final warning"]
CREDENTIAL_WORDS = ["verify your account", "confirm your password", "reset your password", "update payment", "billing info", "social security", "bank account", "login now", "click here"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"]


def parse_http_url(url):
    """Validate the scheme and authority without requesting the submitted URL."""
    if not url or len(url) > MAX_URL_LENGTH:
        return None
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            return None
        # Accessing port validates malformed or out-of-range port numbers.
        _ = parsed.port
        return parsed
    except ValueError:
        return None


@lru_cache(maxsize=1)
def openphish_feed(cache_period):
    """Cache a successful feed for up to five minutes, per process."""
    response = requests.get(
        OPENPHISH_FEED_URL, timeout=LOOKUP_TIMEOUT, allow_redirects=False
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise ValueError("Unexpected feed status")
    feed = frozenset(
        line.strip() for line in response.text.splitlines()
        if parse_http_url(line.strip())
    )
    if not feed:
        raise ValueError("Empty or invalid OpenPhish feed")
    return feed


def check_url(url):
    normalized = url.strip()
    parsed = parse_http_url(normalized)
    if parsed is None:
        return {"risk": "MED", "source": "Invalid HTTP(S) URL; reputation scan not performed."}
    if parsed.username is not None or parsed.password is not None:
        return {"risk": "MED", "source": "URL contains user information; scan not performed to avoid disclosing credentials."}

    unavailable = []
    try:
        feed = openphish_feed(int(time.monotonic() // 300))
        if normalized in feed:
            return {"risk": "HIGH", "source": "Matched in OpenPhish Community Feed"}
    except (requests.RequestException, ValueError):
        unavailable.append("OpenPhish")

    if GOOGLE_API_KEY:
        endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {"clientId": "phishingcheckerweb", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": normalized}],
            },
        }
        try:
            response = requests.post(
                endpoint, params={"key": GOOGLE_API_KEY}, json=payload,
                timeout=LOOKUP_TIMEOUT, allow_redirects=False
            )
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("Unexpected Safe Browsing status")
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("Invalid Safe Browsing response")
            matches = data.get("matches", [])
            if not isinstance(matches, list):
                raise ValueError("Invalid Safe Browsing matches")
            if matches:
                return {"risk": "HIGH", "source": "Matched in Google Safe Browsing"}
        except (requests.RequestException, ValueError):
            unavailable.append("Google Safe Browsing")

    if unavailable:
        return {"risk": "MED", "source": "Scan incomplete: " + ", ".join(unavailable) + " unavailable."}
    return {"risk": "LOW", "source": "No threat match found. This does not guarantee the URL is safe."}


def check_email(sender, subject, body):
    score = 0
    reasons = []
    combined_text = f"{subject} {body}".lower()

    found_urgency = [w for w in URGENCY_WORDS if w in combined_text]
    if found_urgency:
        score += 25
        reasons.append(f"Urgency/threat wording detected: {', '.join(found_urgency[:3])}")

    found_creds = [w for w in CREDENTIAL_WORDS if w in combined_text]
    if found_creds:
        score += 30
        reasons.append(f"Requests sensitive info or login: {', '.join(found_creds[:3])}")

    if sender:
        sender_lower = sender.lower()
        if any(char.isdigit() for char in sender_lower.split("@")[-1]):
            score += 20
            reasons.append(f"Sender domain contains numbers (possible look-alike): {sender}")

    if re.search(r"\b(dear customer|dear user|dear account holder|valued customer)\b", combined_text):
        score += 10
        reasons.append("Uses a generic greeting instead of your name")

    # Deduplicate in input order, so the same message is assessed consistently.
    urls = list(dict.fromkeys(re.findall(r"https?://[^\s<>\"']+", body, flags=re.IGNORECASE)))
    incomplete = len(urls) > MAX_EMAIL_LINKS
    if incomplete:
        reasons.append("Some links were not scanned (maximum five per email).")

    for url in urls[:MAX_EMAIL_LINKS]:
        parsed = parse_http_url(url)
        if parsed:
            host = parsed.hostname.lower().rstrip(".")
            try:
                ipaddress.ip_address(host)
                score += 35
                reasons.append(f"Contains a link using a raw IP address: {url}")
            except ValueError:
                if any(host == short or host.endswith("." + short) for short in SHORTENERS):
                    score += 15
                    reasons.append(f"Contains a shortened link (hides real destination): {url}")

        url_check = check_url(url)
        if url_check["risk"] == "HIGH":
            score += 60
            reasons.append(f"Flagged malicious link ({url_check['source']}): {url}")
        elif url_check["risk"] == "MED":
            incomplete = True
            reasons.append(f"Link reputation not fully checked: {url_check['source']}")

    if incomplete:
        score = max(score, 25)

    score = min(score, 100)
    risk = "HIGH" if score >= 50 else "MED" if score >= 25 else "LOW"
    return {"risk": risk, "score": score, "reasons": reasons}


@app.route("/", methods=["GET", "POST"])
def home():
    url_result = None
    email_result = None
    active_tab = "url"

    if request.method == "POST":
        mode = request.form.get("mode", "url")
        if mode not in ("url", "email"):
            return "Invalid scan mode", 400
        active_tab = mode
        if mode == "url":
            user_url = request.form.get("url", "")
            if user_url:
                url_result = check_url(user_url)
        elif mode == "email":
            sender = request.form.get("sender", "")
            subject = request.form.get("subject", "")
            body = request.form.get("body", "")
            if body:
                email_result = check_email(sender, subject, body)

    return render_template_string(
        HTML_PAGE,
        url_result=url_result,
        email_result=email_result,
        active_tab=active_tab,
    )


@app.route("/health")
def health():
    return {"status": "ok"}, 200


if __name__ == "__main__":
    app.run(debug=False)
