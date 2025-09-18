import re
import csv
from urllib.parse import urlparse

url_pattern = re.compile(
    r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
)

def normalize_url(url):
    parsed = urlparse(url)

    return f"{parsed.scheme}://{parsed.netloc}"

def extract_urls_from_lines(lines):
    urls = []
    for line in lines:
        found = url_pattern.findall(line)
        urls.extend(found)
    return urls


def load_phishtank_data(csv_path='verified_online.csv'):
    phishing_urls = set()
    try:
        with open(csv_path, newline='', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                url = row.get('url', '').strip()
                if url:
                    phishing_urls.add(url)
    except Exception as e:
        print(f"[PhishTank] Failed to load CSV: {e}")
    return phishing_urls

def check_urls_against_phishtank(found_urls, phishing_urls):
    normalized_phish = {normalize_url(u) for u in phishing_urls}  
    flagged = []
    
    print(f"[DEBUG] Normalized Phishing URLs: {normalized_phish}")
    

    for url in found_urls:
        base = normalize_url(url)
        print(f"[DEBUG] Checking URL: {url} | Base URL: {base}")
        
        if base in normalized_phish:
            flagged.append(url)

    return list(set(flagged))

log_lines = [
    "[INFO] 2025-04-14 08:23:45 Visited: http://example.com",
    "[INFO] 2025-04-14 09:10:01 Visited: http://phishing-example.com",
    "[ERROR] 2025-04-14 09:30:23 Attempted login to: http://malicious-url.com"
]

phishing_urls = load_phishtank_data("verified_online.csv")


urls_found = extract_urls_from_lines(log_lines)


flagged_urls = check_urls_against_phishtank(urls_found, phishing_urls)

if flagged_urls:
    print("Phishing URLs detected:")
    for url in flagged_urls:
        print(f" - {url}")
else:
    print("No phishing URLs detected.")
