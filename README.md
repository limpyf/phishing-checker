# 🛡️ Basic URL Phishing Indicator Checker

A passive analysis tool designed to detect potential phishing URLs by analyzing string patterns and domain metadata without visiting the site. This project focuses on **InfoSec awareness** and **heuristic analysis**.

## 🔍 Key Concepts
- **Phishing Awareness:** Understanding how attackers manipulate URLs.
- **URL Structure:** Analyzing schemes, netloc, and paths.
- **OSINT (Open Source Intelligence):** Gathering public data (WHOIS) to assess risk.
- **Risk Scoring:** Assigning a numerical value to threat levels.

## 🚀 Features & Heuristics
This tool checks URLs against the following rules:

1.  **IP Address Usage:** Legitimate sites rarely use raw IP addresses.
2.  **The '@' Symbol:** Often used to trick browsers into ignoring everything before the `@` (e.g., `http://google.com@evil.com`).
3.  **URL Length:** Excessively long URLs are often used to hide malicious parameters or subdomains.
4.  **Suspicious TLDs:** Flags domains ending in high-risk extensions like `.xyz`, `.tk`, `.ga`, etc.
5.  **Domain Age (WHOIS):** *Optional.* Checks if a domain was registered recently (e.g., < 30 days), which is a strong indicator of a phishing campaign.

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
  - `json` (Standard Library)
  - `python-whois` (External library for domain age checks)

## 📦 Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/limpyf/phishing-checker.git
   cd phishing-checker