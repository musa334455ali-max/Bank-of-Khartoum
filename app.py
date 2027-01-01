# lang: Python, file: app.py
# target: Python 3.10+
# build: pip install flask flask-session requests && python app.py
# *BOK 18443 single-file portal: captcha → register → OTP → NID → liveness → face-match → upload → create-account*
from __future__ import annotations

import base64
import os
from flask import Flask, Response, jsonify, request, session
from flask_session import Session
import requests

# ═══════════════════════════════════════════════════════════════════════
# config
# ═══════════════════════════════════════════════════════════════════════
BANK = "https://onlineaccount.bok-sd.com:18443"
UA = (
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
)
LANGUAGE = "Arabic"
PORT = int(os.environ.get("PORT", "3000"))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SESSION_SECRET", "dev-only-change-me")
app.config["SESSION_TYPE"] = "filesystem"
app.config["SESSION_PERMANENT"] = False
app.config["SESSION_FILE_DIR"] = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".flask_session")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
Session(app)

# ═══════════════════════════════════════════════════════════════════════
# per-user bank session
# ═══════════════════════════════════════════════════════════════════════
def get_bank_cookies() -> str:
    return session.get("bank_cookies", "")

def absorb_cookies(resp: requests.Response) -> None:
    set_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw, "headers") else []
    if not set_cookies:
        sc = resp.headers.get("Set-Cookie")
        set_cookies = [sc] if sc else []
    if not set_cookies:
        return

    jar: dict[str, str] = {}
    for chunk in get_bank_cookies().split("; "):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            jar[k] = v
    for c in set_cookies:
        pair = c.split(";")[0]
        if "=" in pair:
            k, v = pair.split("=", 1)
            jar[k] = v
    session["bank_cookies"] = "; ".join(f"{k}={v}" for k, v in jar.items())

def bank_headers(extra: dict | None = None) -> dict:
    h = {
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "ar-EG,ar;q=0.5",
        "User-Agent": UA,
        "Origin": "https://onlineaccount.bok-sd.com",
        "Referer": "https://onlineaccount.bok-sd.com/",
        "sec-ch-ua": '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
        "sec-ch-ua-mobile": "?1",
        "sec-ch-ua-platform": '"Android"',
        "Sec-Fetch-Site": "same-site",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
    }
    c = get_bank_cookies()
    if c:
        h["Cookie"] = c
    if request.headers.get("Authorization"):
        h["Authorization"] = request.headers["Authorization"]
    if extra:
        h.update(extra)
    return h

def json_data(resp: requests.Response) -> dict:
    ct = (resp.headers.get("Content-Type") or "").lower()
    if "application/json" in ct:
        try:
            return resp.json()
        except ValueError:
            pass
    return {"raw": (resp.text or "")[:400]}

def bank_call(method: str, path: str, *, json_body=None, extra_headers=None, timeout=30) -> requests.Response:
    resp = requests.request(
        method,
        BANK + path,
        headers=bank_headers(extra_headers),
        json=json_body,
        timeout=timeout,
        verify=True,
    )
    absorb_cookies(resp)
    return resp

def _s(d: dict, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k):
            return d[k]
    return None

# ═══════════════════════════════════════════════════════════════════════
# API routes
# ═══════════════════════════════════════════════════════════════════════
@app.get("/api/health")
def api_health():
    return jsonify(ok=True, hasBankSession=bool(get_bank_cookies()))

@app.get("/api/captcha")
def api_captcha():
    try:
        r = requests.get(BANK + "/generate_captcha_img/", headers=bank_headers(), timeout=15)
        absorb_cookies(r)
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502

    if r.status_code != 200:
        return jsonify(ok=False, error=f"bank returned {r.status_code}"), r.status_code

    token = r.headers.get("X-Token") or r.headers.get("Authorization") or r.headers.get("Token") or ""
    ct = r.headers.get("Content-Type") or "image/png"
    b64 = base64.b64encode(r.content).decode("ascii")
    return jsonify(ok=True, token=token, contentType=ct, dataUrl=f"data:{ct};base64,{b64}")

@app.post("/api/register")
def api_register():
    body = request.get_json(silent=True) or {}
    MobileNumber = body.get("MobileNumber")
    email = body.get("email")
    captcha = body.get("captcha")
    token = body.get("token")
    language = body.get("language") or LANGUAGE
    if not (MobileNumber and email and captcha and token):
        return jsonify(ok=False, error="missing MobileNumber/email/captcha/token"), 400

    try:
        r = bank_call(
            "POST", "/new-user-details/",
            json_body={
                "MobileNumber": MobileNumber, "email": email,
                "captcha": captcha, "language": language, "token": token,
            },
            extra_headers={"Content-Type": "application/json"},
            timeout=20,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502

    data = json_data(r)
    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    userId = _s(data, "UserID", "userId", "user_id", "id") or _s(inner, "UserID", "userId", "id")
    return jsonify(ok=200 <= r.status_code < 300, status=r.status_code, userId=userId, response=data), r.status_code

@app.post("/api/validate-otp")
def api_validate_otp():
    body = request.get_json(silent=True) or {}
    OTPNumber = body.get("OTPNumber")
    UserID = body.get("UserID")
    if not (OTPNumber and UserID):
        return jsonify(ok=False, error="missing OTPNumber/UserID"), 400

    try:
        r = bank_call(
            "POST", "/ValidateOTP/",
            json_body={
                "MailToAddress": body.get("MailToAddress") or "",
                "OTPNumber": OTPNumber,
                "SMSToAddress": body.get("SMSToAddress") or "",
                "UserID": UserID,
                "language": body.get("language") or LANGUAGE,
            },
            extra_headers={"Content-Type": "application/json"},
            timeout=20,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502

    data = json_data(r)
    auth_token = (
        r.headers.get("Authorization")
        or r.headers.get("X-Token")
        or _s(data, "token", "access_token", "accessToken", "jwt")
    )
    return jsonify(ok=200 <= r.status_code < 300, status=r.status_code, authToken=auth_token, response=data), r.status_code

@app.post("/api/fetch-nid")
def api_fetch_nid():
    body = request.get_json(silent=True) or {}
    NationalID = body.get("NationalID")
    UserID = body.get("UserID")
    if not (NationalID and UserID):
        return jsonify(ok=False, error="missing NationalID/UserID"), 400

    try:
        r = bank_call(
            "POST", "/FetchNID_data/",
            json_body={
                "UserID": UserID,
                "UserName": "",
                "UserFirstName": "",
                "UserSecondName": "",
                "UserThirdName": "",
                "UserFourthName": "",
                "NationalID": NationalID,
                "UserMobile": body.get("UserMobile") or "",
                "UserEmail": body.get("UserEmail") or "",
                "RequestSource": "OCREngine",
                "language": body.get("language") or LANGUAGE,
            },
            extra_headers={"Content-Type": "application/json"},
            timeout=20,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502
    return jsonify(ok=200 <= r.status_code < 300, status=r.status_code, response=json_data(r)), r.status_code

@app.post("/api/liveness-check")
def api_liveness_check():
    body = request.get_json(silent=True) or {}
    UserID = body.get("UserID")
    livevideo = body.get("livevideo")
    if not (UserID and livevideo):
        return jsonify(ok=False, error="missing UserID/livevideo"), 400

    video_len = len(livevideo) if isinstance(livevideo, str) else 0
    try:
        r = bank_call(
            "POST", "/liveness-check/",
            json_body={
                "UserID": UserID,
                "isios": str(body.get("isios") if body.get("isios") is not None else "false"),
                "livevideo": livevideo,
                "scrutinydoctype": body.get("scrutinydoctype") or "SudanNationalIdFront",
                "language": body.get("language") or LANGUAGE,
            },
            extra_headers={"Content-Type": "application/json"},
            timeout=120,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502

    data = json_data(r)
    rm = data.get("ResultMessage") if isinstance(data.get("ResultMessage"), dict) else {}
    liveness_status = rm.get("status") or data.get("status") or None
    passed = str(liveness_status) == "00"
    app.logger.info(f"[liveness-check] UserID={UserID} videoLen={video_len} status={liveness_status}")
    return jsonify(
        ok=200 <= r.status_code < 300, status=r.status_code,
        livenessStatus=liveness_status, passed=passed, response=data,
    ), r.status_code

@app.post("/api/face-match")
def api_face_match():
    body = request.get_json(silent=True) or {}
    UserID = body.get("UserID")
    if not UserID:
        return jsonify(ok=False, error="missing UserID"), 400

    try:
        r = bank_call(
            "POST", "/face-match/",
            json_body={
                "UserID": UserID,
                "scrutinydoctype": body.get("scrutinydoctype") or "SudanNationalIdFront",
                "language": body.get("language") or LANGUAGE,
            },
            extra_headers={"Content-Type": "application/json"},
            timeout=60,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502

    data = json_data(r)
    rm = data.get("ResultMessage") if isinstance(data.get("ResultMessage"), dict) else {}
    fm_status = rm.get("status") or data.get("status") or None
    passed = str(fm_status) == "00"
    result = rm.get("result") if isinstance(rm.get("result"), dict) else {}
    fvconfidence = result.get("fvconfidence")
    fvstatus = result.get("fvstatus")
    app.logger.info(f"[face-match] UserID={UserID} status={fm_status} fvconfidence={fvconfidence} fvstatus={fvstatus}")
    return jsonify(
        ok=200 <= r.status_code < 300, status=r.status_code,
        faceMatchStatus=fm_status, passed=passed,
        fvconfidence=fvconfidence, fvstatus=fvstatus, response=data,
    ), r.status_code

@app.post("/api/upload-multiple")
def api_upload_multiple():
    body = request.get_json(silent=True) or {}
    UserID = body.get("UserID")
    data_obj = body.get("data")
    if not (UserID and data_obj):
        return jsonify(ok=False, error="missing UserID/data"), 400

    keys = list(data_obj.keys())
    sizes = {k: len(str(data_obj[k] or "")) for k in keys}
    app.logger.info(f"[upload-multiple] UserID={UserID} keys={keys} sizes={sizes}")

    try:
        r = bank_call(
            "POST", "/upload-multiple/",
            json_body={"UserID": UserID, "language": body.get("language") or LANGUAGE, "data": data_obj},
            extra_headers={"Content-Type": "application/json"},
            timeout=120,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502
    return jsonify(ok=200 <= r.status_code < 300, status=r.status_code, response=json_data(r)), r.status_code

@app.post("/api/create-account")
def api_create_account():
    body = request.get_json(silent=True) or {}
    UserID = body.get("UserID")
    formjson = body.get("formjson")
    if not (UserID and formjson):
        return jsonify(ok=False, error="missing UserID/formjson"), 400

    try:
        r = bank_call(
            "POST", "/create-customer-account/",
            json_body={"UserID": UserID, "language": body.get("language") or LANGUAGE, "formjson": formjson},
            extra_headers={"Content-Type": "application/json"},
            timeout=60,
        )
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502
    return jsonify(ok=200 <= r.status_code < 300, status=r.status_code, response=json_data(r)), r.status_code

@app.get("/api/uqudo-token")
def api_uqudo_token():
    try:
        r = bank_call("GET", "/uqudo_auth_token/", timeout=15)
    except requests.RequestException as e:
        return jsonify(ok=False, error=str(e)), 502
    return jsonify(ok=200 <= r.status_code < 300, status=r.status_code, response=json_data(r)), r.status_code

# ═══════════════════════════════════════════════════════════════════════
# pages (inline)
# ═══════════════════════════════════════════════════════════════════════
STYLE = r"""
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: "Cairo", "Tajawal", system-ui, sans-serif; background: #f5f5f0; color: #333; direction: rtl; min-height: 100vh; display: flex; flex-direction: column; }
.header { background: #fff; padding: 12px 20px; display: flex; align-items: center; gap: 14px; border-bottom: 4px solid #1e7a3c; }
.header .title { font-size: 1rem; font-weight: 700; color: #1e7a3c; line-height: 1.3; }
.header .title small { display: block; font-size: .65rem; font-weight: 400; color: #888; }
.main { flex: 1; padding: 20px; max-width: 900px; margin: 0 auto; width: 100%; }
.card { background: #fff; border-radius: 6px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,.06); }
.welcome { display: flex; align-items: center; gap: 14px; margin-bottom: 18px; }
.welcome h1 { font-size: 1.15rem; color: #333; line-height: 1.6; font-weight: 700; }
.flow { display: grid; grid-template-columns: 220px 1fr; gap: 20px; align-items: start; }
@media (max-width: 720px) { .flow { grid-template-columns: 1fr; } }
.steps { display: flex; flex-direction: column; gap: 14px; }
.step-item { display: flex; gap: 10px; align-items: flex-start; font-size: .8rem; color: #aaa; }
.step-item .num { width: 30px; height: 30px; border-radius: 50%; background: #b5b5b5; color: #fff; display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: .8rem; flex-shrink: 0; }
.step-item.active .num, .step-item.done .num { background: #c9a227; }
.step-item.active .title { color: #c9a227; }
.step-item .title { font-weight: 700; color: #666; margin-bottom: 2px; }
.step-item .desc { font-size: .7rem; color: #aaa; }
label.field { display: block; margin-top: 16px; font-size: .85rem; font-weight: 600; color: #555; }
label.field .req { color: #d9534f; margin-right: 4px; }
input, select, textarea { width: 100%; padding: 12px 14px; border: 1px solid #ddd; border-radius: 6px; font-size: 1rem; font-family: inherit; background: #fafaf5; color: #333; margin-top: 6px; }
input:focus, select:focus, textarea:focus { outline: none; border-color: #c9a227; }
.radio-group { display: flex; gap: 24px; margin-top: 8px; }
.radio-group label { display: flex; align-items: center; gap: 6px; font-size: .9rem; cursor: pointer; }
.radio-group input[type=radio] { width: auto; margin: 0; accent-color: #c9a227; }
.captcha-row { display: flex; gap: 10px; align-items: center; }
.captcha-row img { height: 48px; border-radius: 4px; background: #fff; border: 1px solid #ddd; }
.captcha-row input { flex: 1; margin-top: 0; }
.btn { padding: 12px 32px; border: none; border-radius: 6px; font-size: .95rem; font-weight: 700; cursor: pointer; font-family: inherit; }
.btn-gold { background: #c9a227; color: #fff; }
.btn-gold:hover { background: #b8921f; }
.btn-gold:disabled { opacity: .5; cursor: wait; }
.btn-gray { background: #b5b5b5; color: #fff; }
.btn-gray:disabled { opacity: .7; cursor: wait; }
.btn-green { background: #5cb85c; color: #fff; }
.actions { display: flex; justify-content: space-between; margin-top: 24px; gap: 12px; }
.otp-row { display: flex; gap: 8px; justify-content: center; direction: ltr; margin: 20px 0; }
.otp-row input { width: 48px; height: 56px; text-align: center; font-size: 1.4rem; font-family: monospace; letter-spacing: .1em; background: #fafaf5; }
.countdown { text-align: center; font-size: .85rem; color: #888; margin: 14px 0; }
.countdown b { color: #c9a227; }
.camera-wrap { position: relative; border-radius: 8px; overflow: hidden; background: #000; }
.camera-wrap video { width: 100%; display: block; }
.camera-overlay { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; pointer-events: none; }
.camera-frame { border: 4px solid #4caf50; border-radius: 16px; width: 70%; height: 70%; position: relative; }
.camera-hint { position: absolute; bottom: 20px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,.6); color: #fff; padding: 8px 16px; border-radius: 20px; font-size: .8rem; text-align: center; direction: rtl; }
.rec-btn { position: absolute; bottom: 25%; left: 50%; transform: translateX(-50%); width: 64px; height: 64px; border-radius: 50%; background: #fff; border: 4px solid #d9534f; cursor: pointer; pointer-events: auto; }
.rec-btn::after { content: ''; position: absolute; inset: 8px; border-radius: 50%; background: #d9534f; }
.selfie-prep { text-align: center; padding: 20px; }
.selfie-prep h2 { font-size: 1.6rem; font-weight: 800; margin-bottom: 18px; color: #333; }
.selfie-prep .tip { display: flex; gap: 10px; align-items: center; justify-content: flex-start; background: #f9f9f4; padding: 12px 16px; border-radius: 8px; margin: 8px 0; font-size: .85rem; }
.selfie-prep .tip .icon { font-size: 1.4rem; }
.selfie-prep .tip .ok { color: #4caf50; font-weight: 700; margin-right: auto; }
.loading-screen { display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 60vh; text-align: center; gap: 20px; padding: 40px 20px; }
.loading-screen h3 { font-size: 1.05rem; color: #c9a227; font-weight: 700; }
.loading-screen .dots { display: flex; gap: 8px; }
.loading-screen .dot { width: 10px; height: 10px; border-radius: 50%; background: #ddd; }
.loading-screen .dot.active { background: #4caf50; }
.upload-box { border: 2px dashed #ccc; border-radius: 8px; padding: 30px; text-align: center; margin: 12px 0; background: #fafaf5; cursor: pointer; }
.upload-box .icon { font-size: 3rem; color: #5cb85c; }
.upload-box small { display: block; color: #888; font-size: .75rem; margin-top: 8px; }
.upload-box input { display: none; }
.footer { background: #c9a227; color: #fff; padding: 10px 20px; display: flex; justify-content: space-between; font-size: .75rem; margin-top: auto; }
.footer a { color: #fff; text-decoration: none; margin-left: 16px; }
.status { margin-top: 14px; font-size: .85rem; color: #c9a227; font-weight: 600; }
.status.err { color: #d9534f; }
pre { background: #f0f0ea; padding: 10px; border-radius: 6px; font-size: .72rem; max-height: 200px; overflow: auto; direction: ltr; text-align: left; margin-top: 10px; }
.match-badge { background: #e8f5e9; color: #2e7d32; padding: 6px 12px; border-radius: 6px; font-size: .8rem; font-weight: 700; display: inline-block; margin-bottom: 10px; }
"""

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>بنك الخرطوم — فتح حساب إلكتروني</title>
  <style>__STYLE__</style>
</head>
<body>
  <header class="header"><div class="title">بنك الخرطوم <small>Bank of Khartoum</small></div></header>
  <main class=