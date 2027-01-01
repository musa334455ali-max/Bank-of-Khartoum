#!/usr/bin/env python3
# lang: Python, file: app.py
# target: Python 3.10+
# build: pip install -r requirements.txt && gunicorn --bind 0.0.0.0:$PORT app:app
# *BOK 18443 + Regula FaceLiveness: register → OTP → KYC → liveness → face-match → result → create-account*
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import threading
import time

import requests
import urllib3
from flask import Flask, Response, jsonify, request, session, send_from_directory
from PIL import Image

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import pillow_heif
    pillow_heif.register_heif_opener()
    _HAS_HEIF = True
except Exception:
    _HAS_HEIF = False

try:
    from ecdsa import NIST256p, SigningKey
    _HAS_ECDSA = True
except Exception:
    _HAS_ECDSA = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = Flask(__name__, template_folder="templates", static_folder="static")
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
_VIDEO_RAW: dict[str, bytes] = {}
_LOG_LOCK = threading.Lock()


def log(*a):
    with _LOG_LOCK:
        print("[*]", *a, flush=True)


def _err(status: int, stage: str, msg: str, extra: dict | None = None):
    body = {"stage": stage, "error": msg}
    if extra:
        body.update(extra)
    return Response(json.dumps(body, ensure_ascii=False, indent=2),
                    status=status, mimetype="application/json")


def _ok(data: dict, status: int = 200):
    return Response(json.dumps(data, ensure_ascii=False, indent=2),
                    status=status, mimetype="application/json")


@app.errorhandler(413)
def on_413(e):
    return _err(413, "flask-limit", f"الطلب تعدّى حد Flask. endpoint: {request.path}")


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
        "sec-ch-ua": '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
        "sec-ch-ua-platform": '"Android"',
        "sec-ch-ua-mobile": "?1",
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


def compress_image_b64(b64: str, max_side: int = 1280, q: int = 85) -> str:
    if "," in b64[:80] and b64.startswith("data:"):
        b64 = b64.split(",", 1)[1]
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception as e:
        raise ValueError("base64 غير صالح: " + str(e))
    try:
        img = Image.open(io.BytesIO(raw))
        img.load()
    except Exception as e:
        raise ValueError("صورة غير مدعومة/تالفة: " + str(e))
    if img.mode != "RGB":
        img = img.convert("RGB")
    w, h = img.size
    if max(w, h) > max_side:
        r = max_side / max(w, h)
        img = img.resize((int(w * r), int(h * r)), Image.LANCZOS)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=q, optimize=True)
    out = base64.b64encode(buf.getvalue()).decode("ascii")
    if len(out) > 3 * 1024 * 1024:
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=65, optimize=True)
        out = base64.b64encode(buf.getvalue()).decode("ascii")
    return out


# ═══════════════════════════════════════════════════════════════════════
# UI + health
# ═══════════════════════════════════════════════════════════════════════
@app.route("/")
@app.route("/ui")
def ui_page():
    path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.isfile(path):
        return Response(
            "static/index.html not found in repo. Add it alongside app.py.",
            status=404, mimetype="text/plain"
        )
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/ping")
def ping():
    return "pong", 200


@app.route("/healthz")
def healthz():
    return jsonify({
        "ok": True, "ts": int(time.time()),
        "heif": _HAS_HEIF, "ecdsa": _HAS_ECDSA,
        "ui": os.path.isfile(os.path.join(STATIC_DIR, "index.html")),
    })


# ═══════════════════════════════════════════════════════════════════════
# 1. register
# ═══════════════════════════════════════════════════════════════════════
@app.route("/register", methods=["POST"])
def register():
    mobile = normalize_mobile(request.form.get("mobile", ""))
    email = request.form.get("email", "").strip()
    if not mobile or not email:
        return _err(400, "register", "mobile/email مطلوبين")
    s = get_session()
    try:
        cap = s.get(UA_BASE + "generate_captcha_img/", timeout=30).json()
    except Exception as e:
        return _err(502, "register", f"فشل الاتصال بالكابتشا: {e}")
    if cap.get("ResultMessage", {}).get("status") != "00":
        return _err(400, "register", "فشل الكابتشا", {"raw": cap})
    token = cap["ResultMessage"]["captcha_token"]
    captcha_text = decode_captcha(token)
    if not captcha_text:
        return _err(400, "register", "فشل فك الكابتشا من التوكن")
    try:
        r = s.post(UA_BASE + "new-user-details/", json={
            "MobileNumber": mobile, "email": email,
            "captcha": captcha_text, "language": "Arabic", "token": token,
        }, timeout=30)
        j = r.json()
    except Exception as e:
        return _err(502, "register", f"فشل التسجيل: {e}")
    if j.get("ResultMessage", {}).get("status") != "00":
        return _err(400, "register", "فشل التسجيل", {"server": j.get("ResultMessage", {})})
    uid = j["ResultMessage"]["UserId"]
    session.update(user_id=uid, mobile=mobile, email=email)
    _SESSIONS[uid] = s
    get_client_key(uid)
    return jsonify({"ok": True, "UserId": uid})


# ═══════════════════════════════════════════════════════════════════════
# 2. otp
# ═══════════════════════════════════════════════════════════════════════
@app.route("/otp", methods=["POST"])
def otp():
    code = request.form.get("otp", "").strip()
    uid = session.get("user_id")
    if not uid:
        return _err(400, "otp", "لا توجد جلسة — سجّل أولاً")
    if not code:
        return _err(400, "otp", "كود OTP مطلوب")
    s = get_session(uid)
    try:
        r = s.post(UA_BASE + "ValidateOTP/", json={
            "MailToAddress": session.get("email", ""),
            "OTPNumber": code,
            "SMSToAddress": session.get("mobile", ""),
            "UserID": uid, "language": "Arabic",
        }, timeout=30)
        j = r.json()
    except Exception as e:
        return _err(502, "otp", f"فشل الاتصال: {e}")
    if j.get("ResultMessage", {}).get("status") != "00":
        return _err(400, "otp", "فشل التحقق", {"server": j.get("ResultMessage", {})})
    return jsonify({"ok": True, "server": j})


# ═══════════════════════════════════════════════════════════════════════
# 3a. KYC — national ID
# ═══════════════════════════════════════════════════════════════════════
@app.route("/kyc", methods=["POST"])
def kyc():
    uid = session.get("user_id")
    if not uid:
        return _err(400, "kyc-nid", "لا توجد جلسة")
    nid = request.form.get("national_id", "").strip()
    if len(nid) != 11 or not nid.isdigit():
        return _err(400, "kyc-nid", "الرقم الوطني لازم 11 رقم")
    session["kyc_method"] = "nid"
    session["scrutinydoctype"] = "SudanNationalIdFront"
    s = get_session(uid)
    try:
        r = s.post(UA_BASE + "FetchNID_data/", json={
            "UserID": uid, "UserName": "", "UserFirstName": "",
            "UserSecondName": "", "UserThirdName": "", "UserFourthName": "",
            "NationalID": nid,
            "UserMobile": normalize_mobile(session.get("mobile", "")),
            "UserEmail": session.get("email", ""),
            "RequestSource": "OCREngine", "language": "Arabic",
        }, timeout=30)
        j = r.json()
    except Exception as e:
        return _err(502, "kyc-nid", f"فشل الاتصال: {e}")
    if j.get("ResultMessage", {}).get("status") == "00":
        session["ocr"] = j.get("ResultMessage", {}).get("result", {})
    new_uid = j.get("ResultMessage", {}).get("UserId") or j.get("ResultMessage", {}).get("UserID")
    if new_uid and new_uid != uid:
        session["user_id"] = new_uid
        _SESSIONS[new_uid] = s
    return _ok(j)


# ═══════════════════════════════════════════════════════════════════════
# 3b. KYC — passport
# ═══════════════════════════════════════════════════════════════════════
@app.route("/kyc-passport-b64", methods=["POST"])
def kyc_passport_b64():
    uid = session.get("user_id")
    if not uid:
        return _err(400, "kyc-passport", "لا توجد جلسة")
    b64 = request.form.get("passport_b64", "").strip()
    if not b64:
        return _err(400, "kyc-passport", "لا توجد صورة")
    if len(b64) > 8 * 1024 * 1024:
        return _err(413, "kyc-passport/input",
                    f"الصورة كبيرة ({len(b64)//1024}KB base64) — الحد 8MB")
    try:
        b64 = compress_image_b64(b64, max_side=1280, q=85)
    except ValueError as e:
        return _err(400, "kyc-passport/compress", str(e))

    session["kyc_method"] = "passport"
    session["scrutinydoctype"] = "SudanPassport"
    s = get_session(uid)

    upload_shapes = [
        {"UserID": uid, "language": "Arabic", "data": {"SudanPassport": b64}},
        {"UserID": uid, "language": "Arabic", "SudanPassport": b64},
        {"UserID": uid, "language": "Arabic", "data": [{"Doctype": "SudanPassport", "File": b64}]},
        {"UserID": uid, "language": "Arabic", "Doctype": "SudanPassport", "File": b64},
    ]
    upload_ok = False; upload_resp = None; upload_attempts = []
    for i, shape in enumerate(upload_shapes):
        try:
            r = s.post(UA_BASE + "upload-multiple/", json=shape, timeout=90)
        except Exception as e:
            upload_attempts.append(f"shape[{i}] net: {e}"); continue
        if r.status_code == 413:
            return _err(413, "kyc-passport/upload",
                        "سيرفر البنك رفض الحجم (413) بعد الضغط",
                        {"b64_kb": len(b64)//1024})
        try:
            j = r.json()
        except Exception:
            upload_attempts.append(f"shape[{i}] non-json: {r.text[:200]}"); continue
        if j.get("ResultMessage", {}).get("status") == "00":
            upload_ok = True; upload_resp = j; break
        upload_attempts.append(
            f"shape[{i}] status={j.get('ResultMessage', {}).get('status')} "
            f"msg={j.get('ResultMessage', {}).get('message', '')}"
        )
    if not upload_ok:
        return _err(400, "kyc-passport/upload", "فشل الرفع بكل الأشكال",
                    {"attempts": upload_attempts})

    process_shapes = [
        {"UserID": uid, "Doctype": ["SudanPassport"], "language": "Arabic"},
        {"UserID": uid, "Doctype": "SudanPassport", "language": "Arabic"},
        {"UserID": uid, "language": "Arabic"},
        {"UserID": uid, "language": "Arabic", "FileType": "SudanPassport"},
        {"UserID": uid, "language": "Arabic", "Doctype": ["Passport"], "FileType": "SudanPassport"},
    ]
    process_ok = False; process_resp = None; process_attempts = []
    for i, shape in enumerate(process_shapes):
        try:
            r2 = s.post(UA_BASE + "process_files_reg/", json=shape, timeout=60)
        except Exception as e:
            process_attempts.append(f"shape[{i}] net: {e}"); continue
        try:
            j2 = r2.json()
        except Exception:
            process_attempts.append(f"shape[{i}] non-json: {r2.text[:200]}"); continue
        if j2.get("ResultMessage", {}).get("status") == "00":
            process_ok = True; process_resp = j2
            session["ocr"] = j2.get("ResultMessage", {}).get("result", {})
            break
        process_attempts.append(
            f"shape[{i}] status={j2.get('ResultMessage', {}).get('status')} "
            f"msg={j2.get('ResultMessage', {}).get('message', '')}"
        )
    if not process_ok:
        return _err(400, "kyc-passport/process", "فشل OCR بكل الأشكال",
                    {"upload": upload_resp, "attempts": process_attempts})

    return _ok({"upload": upload_resp, "ocr": process_resp})


# ═══════════════════════════════════════════════════════════════════════
# 4. Liveness
# ═══════════════════════════════════════════════════════════════════════
@app.route("/liveness-start", methods=["POST"])
def liveness_start():
    uid = session.get("user_id")
    if not uid:
        return _err(400, "liveness-start", "لا توجد جلسة")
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
    try:
        r = s.post(LV_BASE + "/api/v2/liveness/start", json=body, timeout=30)
        j = r.json()
    except Exception as e:
        return _err(502, "liveness-start", f"فشل الاتصال: {e}")
    tx = j.get("transactionId") or j.get("ResultMessage", {}).get("transactionId")
    pk = j.get("publicKey") or j.get("ResultMessage", {}).get("publicKey")
    sid = j.get("sessionId") or j.get("ResultMessage", {}).get("sessionId")
    pin = (j.get("config") or {}).get("pin") if isinstance(j.get("config"), dict) else None
    if tx: session["liveness_tx"] = tx
    if sid: session["liveness_sid"] = sid
    if pk: session["liveness_pubkey"] = pk
    if pin: session["liveness_pin"] = pin
    return _ok({
        "transactionId": tx, "publicKey": pk, "sessionId": sid,
        "tag": "liveness_default", "serviceUrl": REGULA_BASE, "raw": j,
    })


@app.route("/liveness-video", methods=["POST"])
def liveness_video():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return _err(400, "liveness-video", "لا توجد جلسة liveness")
    raw = request.get_data()
    if not raw:
        vf = request.files.get("video")
        if vf:
            raw = vf.read()
    if not raw or len(raw) < 100:
        return _err(400, "liveness-video", "لا يوجد فيديو")
    _VIDEO_RAW[uid] = raw
    s = get_session(uid)
    try:
        r = s.post(LV_BASE + "/api/v2/liveness/video",
                   params={"transactionId": tx, "tag": "liveness_default"},
                   data=raw, headers={"Content-Type": None}, timeout=180)
    except Exception as e:
        return _err(502, "liveness-video", f"فشل الرفع: {e}")
    return _ok({"status": r.status_code, "ok": r.ok, "size": len(raw)})


@app.route("/liveness-result", methods=["POST"])
def liveness_result():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return _err(400, "liveness-result", "لا توجد جلسة liveness")
    body = request.get_data() or _VIDEO_RAW.get(uid, b"")
    s = get_session(uid); _, header = get_client_key(uid)
    sig = hashlib.sha256(tx.encode() + (body or b"")).hexdigest().upper()
    try:
        r = s.post(LV_BASE + "/api/v2/liveness",
                   params={"sig": sig, "transactionId": tx},
                   data=body or b"",
                   headers={"X-CLIENT-KEY": header, "Content-Type": None},
                   timeout=180)
        j = r.json() if r.text else {}
    except Exception as e:
        return _err(502, "liveness-result", f"فشل: {e}")
    if isinstance(j, dict):
        if j.get("sessionId"): session["liveness_sid"] = j["sessionId"]
        if j.get("tag"): session["liveness_tag"] = j["tag"]
    return _ok(j)


@app.route("/face-match", methods=["POST"])
def face_match():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return _err(400, "face-match", "لا توجد جلسة/transaction")
    doctype = session.get("scrutinydoctype", "")
    if not doctype and session.get("kyc_method") == "passport":
        doctype = "SudanPassport"
    if not doctype:
        doctype = "SudanNationalIdFront"
    s = get_session(uid)
    try:
        r = s.post(UA_BASE + "face_match_reg/", json={
            "UserID": uid, "scrutinydoctype": doctype,
            "language": "Arabic", "transactionId": tx,
        }, timeout=60)
        j = r.json()
    except Exception as e:
        return _err(502, "face-match", f"فشل: {e}")
    return _ok(j, status=200 if r.ok else 400)


# ═══════════════════════════════════════════════════════════════════════
# 5. fetch-result
# ═══════════════════════════════════════════════════════════════════════
@app.route("/fetch-result", methods=["POST"])
def fetch_result():
    uid = session.get("user_id")
    if not uid:
        return _err(400, "fetch-result", "لا توجد جلسة")
    s = get_session(uid)
    try:
        r = s.post(UA_BASE + "fetch-result/", json={
            "UserID": uid, "language": "Arabic",
        }, timeout=30)
        j = r.json()
    except Exception as e:
        return _err(502, "fetch-result"