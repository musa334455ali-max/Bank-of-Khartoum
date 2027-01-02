#!/usr/bin/env python3
"""
test_liveness.py — probe /liveness-check/ on bok-sd ports 18443 and 20443.
"""

from flask import Flask, Response, request
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASES = [
    "https://onlineaccount.bok-sd.com:18443",
    "https://onlineaccount.bok-sd.com:20443",
]
ORIGIN = "https://onlineaccount.bok-sd.com"
HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
    ),
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "ar-EG,ar;q=0.8",
    "Content-Type": "application/json",
    "Origin": ORIGIN,
    "Referer": ORIGIN + "/",
}

app = Flask(__name__)


@app.route("/test", methods=["GET", "POST"])
def test():
    results = []
    for base in BASES:
        url = base + "/liveness-check/"
        try:
            if request.method == "POST":
                r = requests.post(url, data=b'{}', headers=HEADERS, timeout=30, verify=False)
            else:
                r = requests.get(url, headers=HEADERS, timeout=30, verify=False)
            results.append({
                "base": base,
                "status": r.status_code,
                "content_type": r.headers.get("Content-Type"),
                "body_preview": r.text[:400],
            })
        except requests.RequestException as e:
            results.append({"base": base, "error": str(e)})
    return {"results": results}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)