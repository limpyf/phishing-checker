import urllib.parse
import ipaddress
import sys
from datetime import datetime, timezone

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False
    print("Warning: 'python-whois' library not found. Domain age check will be skipped.")

class URLPhishingChecker:
    def __init__(self, url):
        self.url = url
        self.parsed_url = urllib.parse.urlparse(url)
        self.hostname = self.parsed_url.hostname or ""
        self.risk_score = 0
        self.findings = []
        self.risk_level = "Low"

    def is_ip_host(self):
        try:
            ipaddress.ip_address(self.hostname)
            return True
        except ValueError:
            return False

    def check_ip_address(self):
        if self.is_ip_host():
            self.risk_score += 30
            self.findings.append("CRITICAL: URL uses an IP address instead of a domain name.")

    def check_at_symbol(self):
        if self.parsed_url.username is not None:
            self.risk_score += 20
            self.findings.append("HIGH: '@' symbol detected. This often hides the actual destination domain.")

    def check_url_length(self):
        if len(self.url) > 75:
            self.risk_score += 10
            self.findings.append("MEDIUM: URL is unusually long (>75 chars), often used to hide malicious paths.")

    def check_suspicious_tld(self):
        suspicious_tlds = ['.xyz', '.top', '.work', '.click', '.link', '.gq', '.ml', '.cf', '.tk', '.ga']
        for tld in suspicious_tlds:
            if self.hostname.endswith(tld):
                self.risk_score += 15
                self.findings.append(f"MEDIUM: Suspicious TLD detected ({tld}).")
                break

    def check_domain_age(self):
        if not HAS_WHOIS:
            return

        if self.is_ip_host():
            return

        try:
            domain = self.hostname
            if domain.startswith("www."):
                domain = domain[4:]

            w = whois.whois(domain)
            creation_date = w.creation_date

            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                if creation_date.tzinfo is None:
                    creation_date = creation_date.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - creation_date).days

                if age_days < 30:
                    self.risk_score += 30
                    self.findings.append(f"CRITICAL: Domain is very new ({age_days} days old). High phishing risk.")
                elif age_days < 90:
                    self.risk_score += 20
                    self.findings.append(f"MEDIUM: Domain is relatively new ({age_days} days old).")
            else:
                self.findings.append("INFO: Could not retrieve creation date.")

        except Exception as e:
            self.findings.append(f"INFO: WHOIS lookup failed ({type(e).__name__}).")

    def calculate_risk_level(self):
        self.risk_score = min(self.risk_score, 100)
        if self.risk_score >= 50:
            self.risk_level = "HIGH"
        elif self.risk_score >= 20:
            self.risk_level = "MEDIUM"
        else:
            self.risk_level = "LOW"

    def analyze(self):
        self.check_ip_address()
        self.check_at_symbol()
        self.check_url_length()
        self.check_suspicious_tld()
        self.check_domain_age()
        self.calculate_risk_level()

    def print_report(self):
        print("\n" + "="*50)
        print(f"  PHISHING INDICATOR REPORT")
        print("=" * 50)
        print(f"  Target URL: {self.url}")
        print("-" * 50)

        bar_length = 20
        filled_length = int(bar_length * self.risk_score / 100)
        bar = '█' * filled_length + '-' * (bar_length - filled_length)

        print(f"  Risk Score: {self.risk_score}/100")
        print(f"  [{bar}]")
        print(f"  Assessment: {self.risk_level}")
        print("-" * 50)

        if self.findings:
            print("  Findings:")
            for finding in self.findings:
                print(f"    - {finding}")
        else:
            print("  No findings found.")

def main():
    if len(sys.argv) < 2:
        print("Usage: python phishing_checker.py <url>")
        print("Example: python phishing_checker.py http://google.com")
        sys.exit(1)

    target_url = sys.argv[1]

    if not target_url.startswith(('http://', 'https://')):
        target_url = 'http://' + target_url
        print(f"Note: Added 'http://' prefix to your input: {target_url}")

    checker = URLPhishingChecker(target_url)
    checker.analyze()
    checker.print_report()

if __name__ == "__main__":
    main()