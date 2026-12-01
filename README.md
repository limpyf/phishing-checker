# 🛡️ Basic URL Phishing Indicator Checker

A passive analysis tool designed to detect potential phishing URLs by analyzing string patterns and domain metadata without visiting the site. This project focuses on **InfoSec awareness** and **heuristic analysis**.

This is the simple, rule-based version: a handful of transparent heuristics with fixed point values, easy to read and reason about. For a machine-learning approach to the same problem, see [phishing-url-detector](https://github.com/limpyf/phishing-url-detector).

## 🔍 Key Concepts
- **Phishing Awareness:** Understanding how attackers manipulate URLs.
- **URL Structure:** Analyzing schemes, netloc, and paths.
- **OSINT (Open Source Intelligence):** Gathering public data (WHOIS) to assess risk.
- **Risk Scoring:** Assigning a numerical value to threat levels.

## 🚀 Features & Heuristics
This tool checks URLs against the following rules:

| Rule | Condition | Points |
|------|-----------|--------|
| **IP address** | Hostname is a raw IPv4 address (legitimate sites rarely use one) | +30 |
| **'@' symbol** | URL contains userinfo before the host, e.g. `http://google.com@evil.com` — the browser ignores everything before `@` | +20 |
| **URL length** | Full URL is longer than 75 characters (often used to hide malicious paths or subdomains) | +10 |
| **Suspicious TLD** | Hostname ends in `.xyz`, `.top`, `.work`, `.click`, `.link`, `.gq`, `.ml`, `.cf`, `.tk` or `.ga` | +15 |
| **Domain age (WHOIS)** | Registered less than 30 days ago | +30 |
| | Registered less than 90 days ago | +20 |

The domain age check is *optional*: it runs only when `python-whois` is installed and the lookup succeeds.

The total is capped at 100 and mapped to an assessment:

| Score | Assessment |
|-------|------------|
| 0–19 | LOW |
| 20–49 | MEDIUM |
| 50–100 | HIGH |

## 📸 Demo
### Assessment: LOW
![LOW](assets/low.png)

###  Assessment: MEDIUM
![MEDIUM](assets/medium.png)

### Assessment: HIGH
![HIGH](assets/high.png)

## 🛠️ Tech Stack
- **Language:** Python 3
- **Libraries:**
  - `urllib.parse` (Standard Library)
  - `python-whois` (External library for domain age checks)

## 📦 Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/limpyf/phishing-checker.git
   cd phishing-checker
   ```
2. Install the dependency (optional — without it the domain age check is skipped):
   ```bash
   pip install -r requirements.txt
   ```

## ▶️ Usage

```bash
python phishing_checker.py <url>
```

Examples:
```bash
python phishing_checker.py https://google.com
python phishing_checker.py "http://google.com@192.168.0.1/login"
```

If the URL has no scheme, `http://` is added automatically.

## 📄 License

[MIT](LICENSE)