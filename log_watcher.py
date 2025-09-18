import time
import requests

LOG_FILE = "/var/log/syslog"  # or your app's log file path
BACKEND_URL = "http://localhost:5000/api/log"  # Flask endpoint

def follow(file):
    file.seek(0, 2)  # go to end of file
    while True:
        line = file.readline()
        if not line:
            time.sleep(0.5)
            continue
        yield line

def send_to_backend(log_line):
    try:
        res = requests.post(BACKEND_URL, json={"log": log_line})
        if res.status_code != 204:
            print(f"[!] Error from server: {res.text}")
    except Exception as e:
        print(f"[!] Could not send log: {e}")

if __name__ == "__main__":
    print("[*] Watching log file...")
    with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as logfile:
        for line in follow(logfile):
            send_to_backend(line)
