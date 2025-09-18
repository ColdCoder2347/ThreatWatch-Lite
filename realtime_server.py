from urllib.parse import urlparse
from flask import Flask
from flask_socketio import SocketIO
import random
import time
import threading
import csv

# Flask setup
app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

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

sample_ips = [
    "8.8.8.8", "192.168.1.100", "103.11.20.0", "1.10.10.0",
    "150.80.54.42", "198.51.100.23", "203.0.113.4", "192.0.2.12"
]

def normalize_url(url):
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"

def simulate_threats(phishing_urls):
    while True:
        time.sleep(random.randint(1, 5))

        num_ips = random.randint(1, 3)
        num_urls = random.randint(0, 2)

        ips = random.sample(sample_ips, num_ips)
        urls = random.sample(list(phishing_urls), num_urls) if num_urls else []

        print(f"Emitting threat -> IPs: {ips}, URLs: {urls}")
        socketio.emit("detected_threat", {"ips": ips, "urls": urls})

@app.route("/")
def index():
    return "Real-time Threat Server Running..."

# Background thread to emit fake threats
def start_emission(phishing_urls):
    thread = threading.Thread(target=simulate_threats, args=(phishing_urls,))
    thread.daemon = True
    thread.start()

if __name__ == "__main__":
    phishing_urls = load_phishtank_data("verified_online.csv")
    start_emission(phishing_urls)
    socketio.run(app, host="0.0.0.0", port=5000)
