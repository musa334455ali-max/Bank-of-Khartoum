#!/usr/bin/env python3
# lang: Python, file: app.py
# target: Python 3.10+
# build: pip install -r requirements.txt && python app.py
# *BOK 18443 + Regula FaceLiveness: full 5-step onboarding with browser-side SDK*
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import time

import requests
import urllib3
from flask import Flask, Response, jsonify, request, session
from PIL import Image

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    from ecdsa import NIST256p, SigningKey
    _HAS_ECDSA = True
except Exception:
    _HAS_ECDSA = False

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "bok-regula-2026")
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024 * 1024
app.config["JSON_AS_ASCII"] = False
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

BASE = "https://onlineaccount.bok-sd.com"
UA_BASE = "https://onlineaccount.bok-sd.com:18443/"
LV_BASE = "https://onlineaccount.bok-sd.com:20443"
REGULA_BASE = "https://faceapi.regulaforensics.com"

_STATIC_HEADER = (
    '{"buffer":"BAhINMphybWPjFhUdgfrsZJ1GwHis/wa4ZRmfJDq+63orENErsr'
    '+vcZtNLYcRLfZbVZvo/shS3S9WkE1DZRS/ow=","curveType":"prime256v1",'
    '"keyType":"publicKey"}'
)

_SESSIONS: dict[str, requests.Session] = {}
_CLIENT_KEYS: dict[str, dict] = {}

def log(*a):
    print("[*]", *a, flush=True)

def normalize_mobile(m: str) -> str:
    m = (m or "").strip().replace(" ", "").replace("-", "").replace("+", "")
    if m.startswith("0"):
        m = "249" + m[1:]
    elif not m.startswith("249"):
        m = "249" + m
    return m

def get_session(uid: str | None = None) -> requests.Session:
    if uid and uid in _SESSIONS:
        return _SESSIONS[uid]
    s = requests.Session()
    s.verify = False
    s.headers.update({
        "User-Agent": (
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
        ),
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
        "Origin": BASE,
        "Referer": BASE + "/",
    })
    if uid:
        _SESSIONS[uid] = s
    return s

def decode_captcha(tok: str) -> str | None:
    try:
        p = tok.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get("captcha_text")
    except Exception:
        return None

def get_client_key(uid: str) -> tuple:
    if uid in _CLIENT_KEYS:
        return _CLIENT_KEYS[uid]["priv"], _CLIENT_KEYS[uid]["header"]
    if _HAS_ECDSA:
        sk = SigningKey.generate(curve=NIST256p)
        pub = b"\x04" + sk.verifying_key.to_string()
        header = json.dumps({
            "buffer": base64.b64encode(pub).decode(),
            "curveType": "prime256v1",
            "keyType": "publicKey",
        }, separators=(",", ":"))
    else:
        sk = None
        header = _STATIC_HEADER
    _CLIENT_KEYS[uid] = {"priv": sk, "header": header}
    return sk, header

def compress_image_b64(b64: str, max_side: int = 2048, q: int = 90) -> str:
    try:
        raw = base64.b64decode(b64)
        img = Image.open(io.BytesIO(raw))
        if img.mode in ("RGBA", "LA", "P"):
            img = img.convert("RGB")
        w, h = img.size
        if max(w, h) > max_side:
            r = max_side / max(w, h)
            img = img.resize((int(w * r), int(h * r)), Image.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=q, optimize=True)
        return base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return b64

# ═══════════════════════════════════════════════════════════════════════
# API: registration → OTP → KYC → liveness start → face-match → result
# ═══════════════════════════════════════════════════════════════════════
@app.route("/ping")
def ping():
    return "pong", 200

@app.route("/healthz")
def healthz():
    return jsonify({"ok": True, "ts": int(time.time())})

@app.route("/register", methods=["POST"])
def register():
    mobile = normalize_mobile(request.form.get("mobile", ""))
    email = request.form.get("email", "").strip()
    if not mobile or not email:
        return "mobile/email مطلوبين", 400
    s = get_session()
    cap = s.get(UA_BASE + "generate_captcha_img/", timeout=30).json()
    if cap.get("ResultMessage", {}).get("status") != "00":
        return "فشل الكابتشا", 400
    token = cap["ResultMessage"]["captcha_token"]
    r = s.post(UA_BASE + "new-user-details/", json={
        "MobileNumber": mobile, "email": email,
        "captcha": decode_captcha(token), "language": "Arabic", "token": token,
    }, timeout=30)
    j = r.json()
    if j.get("ResultMessage", {}).get("status") != "00":
        return "فشل التسجيل", 400
    uid = j["ResultMessage"]["UserId"]
    session.update(user_id=uid, mobile=mobile, email=email)
    _SESSIONS[uid] = s
    get_client_key(uid)
    return jsonify({"ok": True, "UserId": uid})

@app.route("/otp", methods=["POST"])
def otp():
    code = request.form.get("otp", "").strip()
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    s = get_session(uid)
    r = s.post(UA_BASE + "ValidateOTP/", json={
        "MailToAddress": session.get("email", ""),
        "OTPNumber": code,
        "SMSToAddress": session.get("mobile", ""),
        "UserID": uid, "language": "Arabic",
    }, timeout=30)
    j = r.json()
    ok = j.get("ResultMessage", {}).get("status") == "00"
    return json.dumps(j, ensure_ascii=False, indent=2), (200 if ok else 400)

@app.route("/kyc", methods=["POST"])
def kyc():
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    nid = request.form.get("national_id", "").strip()
    if not nid:
        return "الرقم الوطني مطلوب", 400
    session["kyc_method"] = "nid"
    s = get_session(uid)
    r = s.post(UA_BASE + "FetchNID_data/", json={
        "UserID": uid, "UserName": "", "UserFirstName": "",
        "UserSecondName": "", "UserThirdName": "", "UserFourthName": "",
        "NationalID": nid,
        "UserMobile": normalize_mobile(session.get("mobile", "")),
        "UserEmail": session.get("email", ""),
        "RequestSource": "OCREngine", "language": "Arabic",
    }, timeout=30)
    return r.text, r.status_code

# ═══════════════════════════════════════════════════════════════════════
# Regula FaceLiveness bridge
# ═══════════════════════════════════════════════════════════════════════
@app.route("/liveness-start", methods=["POST"])
def liveness_start():
    """Called by the browser Regula SDK before opening the camera."""
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    s = get_session(uid)

    front_id = hashlib.sha256(b"camera 1, facing front").hexdigest()
    back_id = hashlib.sha256(b"camera 0, facing back").hexdigest()
    front_gid = hashlib.sha256(os.urandom(32) + b"front").hexdigest()
    back_gid = hashlib.sha256(os.urandom(32) + b"back").hexdigest()
    cameras = [
        {"cameraID": front_id, "label": "camera 1, facing front", "groupId": front_gid, "facing": "front"},
        {"cameraID": back_id, "label": "camera 0, facing back", "groupId": back_gid, "facing": "back"},
    ]
    body = {
        "type": 1, "tag": "", "tenant": None, "env": None,
        "metadata": {
            "platform": "Web", "osVersion": "12.0.0", "sdkVersion": "8.5",
            "hostAppId": BASE, "userID": uid,
            "deviceModel": "Android/12.0.0 Chrome/159.0.0.0",
            "hostAppVersion": "Chrome/159.0.0.0",
            "rawCH": {
                "brands": [
                    {"brand": "Google Chrome", "version": "159"},
                    {"brand": "Not/A)Brand", "version": "8"},
                    {"brand": "Chromium", "version": "159"},
                ],
                "mobile": True, "platform": "Android", "platformVersion": "12.0.0",
            },
            "cameraState": cameras, "serviceUrl": LV_BASE,
            "currentCameraInfo": {"cameraID": front_id},
            "rawUA": s.headers["User-Agent"], "ramTotalGB": 8,
        },
    }
    r = s.post(LV_BASE + "/api/v2/liveness/start", json=body, timeout=30)
    j = r.json()
    tx = j.get("transactionId") or j.get("ResultMessage", {}).get("transactionId")
    pk = j.get("publicKey") or j.get("ResultMessage", {}).get("publicKey")
    sid = j.get("sessionId") or j.get("ResultMessage", {}).get("sessionId")
    if tx: session["liveness_tx"] = tx
    if sid: session["liveness_sid"] = sid
    if pk: session["liveness_pubkey"] = pk

    # Return the config Regula Web SDK expects to spin up its camera session
    return jsonify({
        "transactionId": tx,
        "publicKey": pk,
        "sessionId": sid,
        "tag": "liveness_default",
        "serviceUrl": LV_BASE,
        "regula": {
            "serviceUrl": REGULA_BASE,
            "transactionId": tx,
            "publicKey": pk,
        },
        "raw": j,
    }), (200 if r.ok else 400)

@app.route("/liveness-video", methods=["POST"])
def liveness_video():
    """The Regula SDK POSTs raw video bytes here after it finishes recording."""
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة liveness", 400
    raw = request.get_data()
    if not raw:
        vf = request.files.get("video")
        if vf:
            raw = vf.read()
    if not raw or len(raw) < 100:
        return "لا يوجد فيديو", 400
    s = get_session(uid)
    r = s.post(
        LV_BASE + "/api/v2/liveness/video",
        params={"transactionId": tx, "tag": "liveness_default"},
        data=raw,
        headers={"Content-Type": None},
        timeout=180,
    )
    return json.dumps({"status": r.status_code, "ok": r.ok}, ensure_ascii=False), (200 if r.ok else 400)

@app.route("/liveness-result", methods=["POST"])
def liveness_result():
    """Final liveness confirmation. The Regula SDK signs the transaction."""
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة liveness", 400
    body = request.get_data() or b""
    s = get_session(uid)
    _, header = get_client_key(uid)
    sig = hashlib.sha256(tx.encode() + body).hexdigest().upper()
    r = s.post(
        LV_BASE + "/api/v2/liveness",
        params={"sig": sig, "transactionId": tx},
        data=body,
        headers={"X-CLIENT-KEY": header, "Content-Type": None},
        timeout=180,
    )
    try:
        j = r.json() if r.text else {}
    except Exception:
        j = {"raw": r.text[:400]}
    return json.dumps(j, ensure_ascii=False, indent=2), (200 if r.ok else 400)

@app.route("/face-match", methods=["POST"])
def face_match():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة/transaction", 400
    s = get_session(uid)
    r = s.post(UA_BASE + "face_match_reg/", json={
        "UserID": uid,
        "scrutinydoctype": session.get("scrutinydoctype", ""),
        "language": "Arabic",
        "transactionId": tx,
    }, timeout=60)
    return r.text, r.status_code

@app.route("/fetch-result", methods=["POST"])
def fetch_result():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "no session"}), 400
    s = get_session(uid)
    r = s.post(UA_BASE + "fetch-result/", json={"UserID": uid, "language": "Arabic"}, timeout=30)
    j = r.json()
    res = j.get("ResultMessage", {}).get("result", {}) or {}
    session["fetch_result"] = res
    session["liveness_ok"] = res.get("SUDANPASSPORT - livenessStatus") == "True"
    session["fvstatus"] = bool(res.get("SUDANPASSPORT - fvstatus"))
    session["fvconfidence"] = res.get("SUDANPASSPORT - fvconfidence")
    return jsonify({
        "fvstatus": session["fvstatus"],
        "fvconfidence": session["fvconfidence"],
        "liveness_ok": session["liveness_ok"],
        "raw": res,
    })

# ═══════════════════════════════════════════════════════════════════════
# pages
# ═══════════════════════════════════════════════════════════════════════
@app.get("/")
def page_index():
    return Response(PAGE, mimetype="text/html")

PAGE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>بنك الخرطوم — فتح حساب إلكتروني</title>
  <script src="https://faceapi.regulaforensics.com/static/js/regula-faceliveness.min.js"></script>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: "Cairo", "Tajawal", system-ui, sans-serif; background: #f5f5f0; color: #333; direction: rtl; min-height: 100vh; display: flex; flex-direction: column; }
    .header { background: #fff; padding: 12px 20px; display: flex; align-items: center; gap: 14px; border-bottom: 4px solid #1e7a3c; }
    .header .title { font-size: 1rem; font-weight: 700; color: #1e7a3c; line-height: 1.3; }
    .header .title small { display: block; font-size: .65rem; font-weight: 400; color: #888; }
    .main { flex: 1; padding: 20px; max-width: 900px; margin: 0 auto; width: 100%; }
    .card { background: #fff; border-radius: 6px; padding: 24px; box-shadow: 0 2px 8px rgba(0,0,0,.06); }
    .flow { display: grid; grid-template-columns: 220px 1fr; gap: 20px; align-items: start; }
    @media (max-width: 720px) { .flow { grid-template-columns: 1fr; } }
    .steps { display: flex; flex-direction: column; gap: 14px; }
    .step-item { display: flex; gap: 10px; align-items: flex-start; font-size: .8rem; color: #aaa; }
    .step-item .num { width: 30px; height: 30px; border-radius: 50%; background: #b5b5b5; color: #fff; display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: .8rem; flex-shrink: 0; }
    .step-item.active .num, .step-item.done .num { background: #c9a227; }
    .step-item.active .title { color: #c9a227; }
    .step-item .title { font-weight: 700; color: #666; margin-bottom: 2px; }
    label.field { display: block; margin-top: 16px; font-size: .85rem; font-weight: 600; color: #555; }
    label.field .req { color: #d9534f; margin-right: 4px; }
    input, select { width: 100%; padding: 12px 14px; border: 1px solid #ddd; border-radius: 6px; font-size: 1rem; background: #fafaf5; color: #333; margin-top: 6px; }
    input:focus, select:focus { outline: none; border-color: #c9a227; }
    .btn { padding: 12px 32px; border: none; border-radius: 6px; font-size: .95rem; font-weight: 700; cursor: pointer; }
    .btn-gold { background: #c9a227; color: #fff; }
    .btn-gray { background: #b5b5b5; color: #fff; }
    .actions { display: flex; justify-content: space-between; margin-top: 24px; gap: 12px; }
    .status { margin-top: 14px; font-size: .85rem; color: #c9a227; font-weight: 600; }
    .status.err { color: #d9534f; }
    .otp-row { display: flex; gap: 8px; justify-content: center; direction: ltr; margin: 20px 0; }
    .otp-row input { width: 48px; height: 56px; text-align: center; font-size: 1.4rem; font-family: monospace; }
    #liveness-container { width: 100%; min-height: 400px; border-radius: 8px; overflow: hidden; margin-top: 14px; }
    .loading-screen { display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: 40vh; gap: 20px; }
    pre { background: #f0f0ea; padding: 10px; border-radius: 6px; font-size: .72rem; max-height: 200px; overflow: auto; direction: ltr; text-align: left; margin-top: 10px; }
    .footer { background: #c9a227; color: #fff; padding: 10px 20px; display: flex; justify-content: space-between; font-size: .75rem; margin-top: auto; }
  </style>
</head>
<body>
  <header class="header"><div class="title">بنك الخرطوم <small>Bank of Khartoum</small></div></header>
  <main class="main">
    <div class="card">
      <div class="flow">
        <aside class="steps" id="stepsList"></aside>
        <section id="stepContent"></section>
      </div>
    </div>
  </main>
  <footer class="footer"><div>© BOK 2024</div></footer>

  <script>
    const state = { step: 1, userId: '' };
    const $ = id => document.getElementById(id);
    function h(tag, attrs, ...kids) {
      const el = document.createElement(tag);
      if (attrs) Object.entries(attrs).forEach(([k,v]) => {
        if (k === 'class') el.className = v;
        else if (k === 'html') el.innerHTML = v;
        else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v);
      });
      kids.flat().forEach(k => el.append(k && k.nodeType ? k : document.createTextNode(k)));
      return el;
    }
    const STEPS = [
      { n:1, title:'تفاصيل أساسية' }, { n:2, title:'OTP' },
      { n:3, title:'إثبات الشخصية' }, { n:4, title:'فيديو مباشر' },
      { n:5, title:'استمارة البنك' }
    ];
    function renderSteps() {
      const list = $('stepsList'); list.innerHTML = '';
      STEPS.forEach(s => {
        const cls = s.n < state.step ? 'done' : s.n === state.step ? 'active' : '';
        list.append(h('div', { class:`step-item ${cls}` },
          h('div', { class:'num', html: s.n < state.step ? '✓' : s.n }),
          h('div', { class:'title' }, s.title)));
      });
    }
    function goStep(n) {
      state.step = n; renderSteps();
      const content = $('stepContent'); content.innerHTML = '';
      [step1, step2, step3, step4, step5][n-1](content);
    }

    // STEP 1
    function step1(root) {
      root.append(
        h('h3', { style:'color:#c9a227;margin-bottom:10px' }, 'تفاصيل أساسية'),
        h('label', { class:'field' }, h('span', { class:'req' }, '*'), 'رقم الموبايل'),
        h('input', { id:'mobile', type:'tel', placeholder:'249116043926' }),
        h('label', { class:'field' }, h('span', { class:'req' }, '*'), 'البريد الإلكتروني'),
        h('input', { id:'email', type:'email' }),
        h('div', { class:'actions' }, h('button', { class:'btn btn-gold', onclick:submitStep1, type:'button' }, 'التالي')),
        h('div', { id:'status1', class:'status' })
      );
    }
    async function submitStep1() {
      const mobile = $('mobile').value.trim(), email = $('email').value.trim();
      if (!mobile || !email) return setStatus1('املأ الحقول', true);
      setStatus1('جاري التسجيل...');
      const r = await fetch('/register', { method:'POST', headers:{ 'Content-Type':'application/x-www-form-urlencoded' }, body:`mobile=${encodeURIComponent(mobile)}&email=${encodeURIComponent(email)}` });
      const t = await r.text();
      if (!r.ok) return setStatus1('فشل: ' + t, true);
      try { state.userId = JSON.parse(t).UserId; } catch(e){}
      setStatus1('تم'); goStep(2);
    }
    function setStatus1(msg, err=false) { $('status1').textContent = msg; $('status1').className = 'status' + (err ? ' err' : ''); }

    // STEP 2
    function step2(root) {
      root.append(
        h('h3', { style:'color:#c9a227;margin-bottom:10px' }, 'OTP'),
        h('div', { class:'otp-row', id:'otpRow' }, [...Array(6)].map(()=>h('input', { type:'text', maxlength:'1' }))),
        h('div', { class:'actions' }, h('button', { class:'btn btn-gold', onclick:submitStep2, type:'button' }, 'التالي')),
        h('div', { id:'status2', class:'status' })
      );
    }
    async function submitStep2() {
      const otp = Array.from($('otpRow').querySelectorAll('input')).map(i=>i.value).join('');
      if (otp.length < 6) return setStatus2('أدخل 6 أرقام', true);
      const r = await fetch('/otp', { method:'POST', headers:{ 'Content-Type':'application/x-www-form-urlencoded' }, body:`otp=${otp}` });
      const t = await r.text();
      if (!r.ok) return setStatus2('فشل: ' + t.slice(0,200), true);
      setStatus2('تم'); goStep(3);
    }
    function setStatus2(msg, err=false) { $('status2').textContent = msg; $('status2').className = 'status' + (err ? ' err' : ''); }

    // STEP 3
    function step3(root) {
      root.append(
