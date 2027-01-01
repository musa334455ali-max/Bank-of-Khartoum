#!/usr/bin/env python3
# app.py — Bank of Khartoum onboarding with Regula FaceLiveness

import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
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
app.secret_key = os.environ.get("SECRET_KEY", "bok-2026-change-this-secret-key")
app.config["MAX_CONTENT_LENGTH"] = 128 * 1024 * 1024
app.config["JSON_AS_ASCII"] = False
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "1") == "1"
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

_SESSIONS = {}
_CLIENT_KEYS = {}
_VIDEO_RAW = {}
_REGULA_TX = {}


def log(*a):
    print("[*]", *a, flush=True)


def normalize_mobile(m):
    m = (m or "").strip().replace(" ", "").replace("-", "").replace("+", "")
    if m.startswith("0"):
        m = "249" + m[1:]
    elif not m.startswith("249"):
        m = "249" + m
    return m


def get_session(uid=None):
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


def decode_captcha(tok):
    try:
        p = tok.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get("captcha_text")
    except Exception:
        return None


def get_client_key(uid):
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


def compress_image_b64(b64, max_side=2048, q=90):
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


def jresp(r, ok_status=True):
    try:
        j = r.json()
    except Exception:
        return json.dumps(
            {"error": "non-json", "status": r.status_code, "raw": r.text[:500]},
            ensure_ascii=False,
        ), 400
    if not ok_status:
        return json.dumps(j, ensure_ascii=False, indent=2), (200 if r.ok else 400)
    ok = j.get("ResultMessage", {}).get("status") == "00"
    return json.dumps(j, ensure_ascii=False, indent=2), (200 if ok else 400)


def empty_payload(uid):
    qs = [
        "FirstName in English", "SecondName in English",
        "ThirdName in English", "LastName in English",
        "FirstName in Arabic", "SecondName in Arabic",
        "ThirdName in Arabic", "LastName in Arabic",
        "National ID No", "Date of Birth", "Mother's FullName",
        "Customer's FullName", "Gender", "Area", "City", "District",
        "Details(Street, Block, House No etc)", "Country of Birth",
        "Nationality", "Country of Residence", "Educational Qualification",
        "Employment Status", "Primary Source of Income", "Marital Status",
        "Employer Name", "Currency(s)", "CIF Type", "Account Type",
        "Branch", "No of Spouse", "No of Children", "Language Preference",
    ]
    return {
        "UserID": uid,
        "language": "Arabic",
        "formjson": {
            "customerdetails": [{"Question": q, "Answer": ""} for q in qs]
        },
        "Signature": "",
    }


def server_form_values():
    ocr = session.get("fetch_result") or session.get("ocr") or {}
    d = session.get("details") or {}
    en_raw = (ocr.get("SUDANPASSPORT - EnglishName") or "").strip()
    en_parts = (en_raw.split() if en_raw else []) + [""] * 4

    def pick(*keys, default=""):
        for k in keys:
            v = ocr.get(k) or d.get(k)
            if v:
                return v
        return default

    values = {
        "en1": en_parts[0], "en2": en_parts[1],
        "en3": en_parts[2], "en4": en_parts[3],
        "doc_number": pick("SUDANPASSPORT - IDNumber", "doc_number"),
        "dob": pick("SUDANPASSPORT - DateOfBirth", "dob"),
        "issue_date": pick("SUDANPASSPORT - IssueDate", "issue_date"),
        "expiry_date": pick("SUDANPASSPORT - ExpiryDate", "expiry_date"),
        "issue_place": pick("SUDANPASSPORT - IssuePlace", "issue_place"),
        "birth_country": pick("SUDANPASSPORT - CountryOfBirth", "birth_country"),
        "nationality": pick("SUDANPASSPORT - Nationality", "nationality", default="السودان"),
        "marital": pick("SUDANPASSPORT - MaritalStatus", "marital"),
        "employer": d.get("employer", ""),
        "account_type": pick("SUDANPASSPORT - AccountType", "account_type", default="حساب توفير/ إدخاري"),
        "branch": pick("SUDANPASSPORT - Branch", "branch", default="الرميلة"),
    }
    locked = {k: bool(v) for k, v in values.items()}
    has_en = bool(en_raw)
    for i in range(1, 5):
        locked[f"en{i}"] = has_en and bool(en_parts[i - 1])
    return values, locked, ocr, d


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
        return "فشل التسجيل: " + json.dumps(j.get("ResultMessage", {}), ensure_ascii=False), 400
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
    return jresp(r)


@app.route("/kyc", methods=["POST"])
def kyc():
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    nid = request.form.get("national_id", "").strip()
    if not nid:
        return "الرقم الوطني مطلوب", 400
    session["kyc_method"] = "nid"
    session["scrutinydoctype"] = ""
    session.pop("ocr", None)
    s = get_session(uid)
    r = s.post(UA_BASE + "FetchNID_data/", json={
        "UserID": uid, "UserName": "", "UserFirstName": "",
        "UserSecondName": "", "UserThirdName": "", "UserFourthName": "",
        "NationalID": nid,
        "UserMobile": normalize_mobile(session.get("mobile", "")),
        "UserEmail": session.get("email", ""),
        "RequestSource": "OCREngine", "language": "Arabic",
    }, timeout=30)
    j = r.json()
    if j.get("ResultMessage", {}).get("status") == "00":
        session["ocr"] = j.get("ResultMessage", {}).get("result", {})
    new_uid = j.get("ResultMessage", {}).get("UserId") or j.get("ResultMessage", {}).get("UserID")
    if new_uid and new_uid != uid:
        session["user_id"] = new_uid
        _SESSIONS[new_uid] = s
    return jresp(r)


@app.route("/kyc-passport-b64", methods=["POST"])
def kyc_passport_b64():
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    b64 = request.form.get("passport_b64", "").strip()
    if not b64:
        return "لا توجد صورة", 400
    b64 = compress_image_b64(b64)
    session["kyc_method"] = "passport"
    session["scrutinydoctype"] = "جواز سفر"
    s = get_session(uid)
    r = s.post(UA_BASE + "upload-multiple/", json={
        "UserID": uid, "language": "Arabic", "data": {"SudanPassport": b64},
    }, timeout=60)
    if r.status_code == 413:
        return "الصورة كبيرة", 413
    j = r.json()
    if j.get("ResultMessage", {}).get("status") != "00":
        return "فشل الرفع: " + json.dumps(j, ensure_ascii=False), 400
    r2 = s.post(UA_BASE + "process_files_reg/", json={
        "UserID": uid, "Doctype": ["SudanPassport"], "language": "Arabic",
    }, timeout=30)
    try:
        j2 = r2.json()
    except Exception:
        return "رد OCR غير JSON: " + r2.text[:300], 400
    if j2.get("ResultMessage", {}).get("status") == "00":
        session["ocr"] = j2.get("ResultMessage", {}).get("result", {})
    ok = j2.get("ResultMessage", {}).get("status") == "00"
    return json.dumps({"upload": j, "ocr": j2}, ensure_ascii=False, indent=2), (200 if ok else 400)


@app.route("/liveness-start", methods=["POST"])
def liveness_start():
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
    pin = (j.get("config") or {}).get("pin") if isinstance(j.get("config"), dict) else None
    if tx: session["liveness_tx"] = tx
    if sid: session["liveness_sid"] = sid
    if pk: session["liveness_pubkey"] = pk
    if pin: session["liveness_pin"] = pin
    return jsonify({
        "transactionId": tx,
        "publicKey": pk,
        "sessionId": sid,
        "tag": "liveness_default",
        "serviceUrl": REGULA_BASE,
        "raw": j,
    }), (200 if r.ok else 400)


@app.route("/liveness-video", methods=["POST"])
def liveness_video():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة liveness", 400
    raw = request.get_data()
    if not raw:
        vf = request.files.get("video")
        if vf:
            raw = vf.read()
    if not raw:
        return "لا يوجد فيديو", 400
    if len(raw) < 100:
        return "البيانات فارغة", 400
    _VIDEO_RAW[uid] = raw
    s = get_session(uid)
    r = s.post(
        LV_BASE + "/api/v2/liveness/video",
        params={"transactionId": tx, "tag": "liveness_default"},
        data=raw,
        headers={"Content-Type": None},
        timeout=180,
    )
    return json.dumps({"status": r.status_code}, ensure_ascii=False), (200 if r.ok else 400)


@app.route("/liveness-result", methods=["POST"])
def liveness_result():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة liveness", 400
    body = request.get_data()
    if not body:
        body = _VIDEO_RAW.get(uid, b"")
    s = get_session(uid); _, header = get_client_key(uid)
    sig = hashlib.sha256(tx.encode() + (body or b"")).hexdigest().upper()
    r = s.post(
        LV_BASE + "/api/v2/liveness",
        params={"sig": sig, "transactionId": tx},
        data=body or b"",
        headers={"X-CLIENT-KEY": header, "Content-Type": None},
        timeout=180,
    )
    try:
        j = r.json() if r.text else {}
    except Exception:
        j = {"raw": r.text[:400]}
    if isinstance(j, dict):
        if j.get("sessionId"): session["liveness_sid"] = j["sessionId"]
        if j.get("tag"): session["liveness_tag"] = j["tag"]
    return json.dumps(j, ensure_ascii=False, indent=2), (200 if r.ok else 400)


@app.route("/face-match", methods=["POST"])
def face_match():
    uid = session.get("user_id"); tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة/transaction", 400
    doctype = session.get("scrutinydoctype", "")
    if not doctype and session.get("kyc_method") == "passport":
        doctype = "جواز سفر"
    s = get_session(uid)
    r = s.post(UA_BASE + "face_match_reg/", json={
        "UserID": uid,
        "scrutinydoctype": doctype,
        "language": "Arabic",
        "transactionId": tx,
    }, timeout=60)
    return jresp(r)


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


@app.route("/form-data", methods=["POST"])
def form_data():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "no session"}), 400
    values, locked, ocr, d = server_form_values()
    return jsonify({
        "values": values, "locked": locked,
        "en_from_doc": bool((ocr.get("SUDANPASSPORT - EnglishName") or "").strip()),
        "fvconfidence": session.get("fvconfidence"),
        "fvstatus": session.get("fvstatus"),
        "liveness_ok": session.get("liveness_ok"),
        "raw_ocr": ocr,
    })


@app.route("/submit-details", methods=["POST"])
def submit_details():
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    keys = [
        "birth_country", "nationality", "residence", "education", "employment",
        "income_source", "marital", "employer", "currency", "cif_type",
        "us_born", "us_address", "us_phone", "us_transfer", "us_poa",
        "account_type", "branch", "issue_date", "expiry_date",
        "doc_number", "issue_place", "en1", "en2", "en3", "en4",
    ]
    details = dict(session.get("details") or {})
    for k in keys:
        v = request.form.get(k, "")
        if v:
            details[k] = v
    session["details"] = details
    sig = request.files.get("signature")
    if sig:
        session["signature_b64"] = base64.b64encode(sig.read()).decode("ascii")
    return jsonify({"saved": details, "has_signature": bool(sig)})


@app.route("/create-customer-account", methods=["POST"])
def create_account():
    uid = session.get("user_id")
    if not uid:
        return "لا توجد جلسة", 400
    if not session.get("fvstatus"):
        return json.dumps({
            "error": "face verify failed",
            "fvconfidence": session.get("fvconfidence"),
            "hint": "لم يُقبل التحقق من الوجه. أعد تشغيل التحقق.",
        }, ensure_ascii=False, indent=2), 400
    s = get_session(uid)
    payload = empty_payload(uid)
    values, _, ocr, d = server_form_values()
    en = [values["en1"], values["en2"], values["en3"], values["en4"]]
    ar = (ocr.get("SUDANPASSPORT - CustomerFullNameAr") or "").split()
    ar += [""] * (4 - len(ar))
    FILL = {
        "FirstName in English": en[0], "SecondName in English": en[1],
        "ThirdName in English": en[2], "LastName in English": en[3],
        "FirstName in Arabic": ar[0], "SecondName in Arabic": ar[1],
        "ThirdName in Arabic": ar[2], "LastName in Arabic": ar[3],
        "National ID No": values["doc_number"],
        "Date of Birth": values["dob"],
        "Mother's FullName": ocr.get("SUDANPASSPORT - CustomerMotherFullNameAr", ""),
        "Customer's FullName": ocr.get("SUDANPASSPORT - CustomerFullNameAr", ""),
        "Gender": "ذكر" if ocr.get("SUDANPASSPORT - Gender") == "m" else "أنثى",
        "Area": "الخرطوم", "City": "الخرطوم", "District": "الشهداء وسوبا",
        "Details(Street, Block, House No etc)": ocr.get("SUDANPASSPORT - CustomerAddress", ""),
        "Country of Birth": values["birth_country"],
        "Nationality": values["nationality"],
        "Country of Residence": values["nationality"],
        "Educational Qualification": d.get("education", "بكالريوس"),
        "Employment Status": d.get("employment", "موظف"),
        "Primary Source of Income": d.get("income_source", "مرتب"),
        "Marital Status": values["marital"],
        "Employer Name": values["employer"] or d.get("employer", ""),
        "Currency(s)": d.get("currency", "SDG"),
        "CIF Type": d.get("cif_type", "Individual"),
        "Account Type": values["account_type"],
        "Branch": values["branch"],
        "No of Spouse": "0", "No of Children": "0", "Language Preference": "Arabic",
    }
    for row in payload["formjson"]["customerdetails"]:
        q = row.get("Question", "")
        if q in FILL and FILL[q]:
            row["Answer"] = FILL[q]
    if session.get("signature_b64"):
        payload["Signature"] = session["signature_b64"]
    r = s.post(UA_BASE + "create-customer-account/", json=payload, timeout=300)
    return jresp(r, ok_status=False)


@app.route("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1">
<title>فتح الحسابات الإلكترونية - بنك الخرطوم</title>
<script src="https://unpkg.com/@regulaforensics/vp-frontend-face-components@latest/dist/main.iife.js"></script>
<style>
*{box-sizing:border-box;font-family:"Segoe UI",Tahoma,Arial,sans-serif}
body{margin:0;background:#fff;color:#222}
.wrap{max-width:480px;margin:0 auto;min-height:100vh;display:flex;flex-direction:column;background:#fff;position:relative}
.topbar{display:flex;align-items:center;padding:8px 12px;border-bottom:1px solid #eee}
.topbar .logo-txt{font-size:12px;font-weight:800;color:#1a1a1a;line-height:1.05}
.topbar .logo-txt small{display:block;font-size:8px;font-weight:500;color:#555}
.topbar .logo-txt .sub{font-size:7px;color:#888;margin-top:1px;border-top:1px solid #ccc;padding-top:1px}
.greenbar{height:3px;background:#e5e5e5;width:100%}
.greenbar .fill{height:100%;background:#1e7a3c;width:12%;transition:width .4s}
.hero{display:flex;align-items:center;gap:14px;padding:18px 16px 10px}
.hero .art{width:70px;height:60px;flex:none;position:relative}
.hero .art .a1{position:absolute;bottom:0;left:8px;width:34px;height:22px;background:#b99537;border-radius:3px}
.hero .art .a2{position:absolute;bottom:6px;left:26px;width:28px;height:38px;background:#f3d99b;border-radius:3px}
.hero .art .a3{position:absolute;bottom:14px;left:2px;width:10px;height:10px;border:2px solid #1e7a3c;border-radius:50%}
.hero h1{font-size:17px;font-weight:800;margin:0 0 4px;line-height:1.35;text-align:right}
.hero p{font-size:10.5px;color:#888;margin:0;text-align:right}
.divider{height:1px;background:#e5e5e5;margin:12px 16px}
.steps{padding:0 16px 8px}
.step{display:flex;align-items:center;gap:10px;padding:8px 6px;border-radius:8px}
.step .txt{flex:1}
.step .txt b{display:block;font-size:12.5px;font-weight:700}
.step .txt span{display:block;font-size:10px;color:#888;margin-top:1px}
.step .num{width:30px;height:30px;border-radius:50%;background:#8a8a8a;color:#fff;display:flex;align-items:center;justify-content:center;font-size:13px;font-weight:700;flex:none}
.step.done .num{background:#b99537}
.step.done .txt b{color:#444}
.step.active{background:#f7f4ec}
.step.active .num{background:#fff;color:#b99537;border:2px solid #b99537}
.step.active .txt b{color:#b99537}
.panel{display:none;padding:0 16px 20px}
.panel.on{display:block}
.field{margin:14px 0}
.field label{display:block;font-size:12px;font-weight:700;margin-bottom:5px}
.field label .req{color:#d03b2a;margin-right:3px}
.inp-wrap{display:flex;align-items:center;background:#faf8f2;border-bottom:2px solid #c9b98a;border-radius:3px;padding:9px 10px}
.inp-wrap .prefix{font-size:13px;font-weight:700;color:#444;padding-left:8px;border-left:1px solid #ddd;margin-left:8px}
.inp-wrap input,.inp-wrap select{border:none;background:transparent;flex:1;font-size:13.5px;outline:none;padding:2px;width:100%}
.inp-wrap.locked{border-bottom-color:#b99537;background:#f5efe0}
.inp-wrap.locked input,.inp-wrap.locked select{color:#555;cursor:not-allowed}
input[disabled],select[disabled]{background:#f5efe0!important;color:#555!important;cursor:not-allowed}
.q{font-size:12.5px;font-weight:600;margin:14px 0 2px;line-height:1.5}
.q .req{color:#d03b2a}
.agree{display:flex;align-items:center;gap:8px;margin:16px 0;font-size:12px}
.agree input{width:18px;height:18px;accent-color:#1e7a3c}
.agree a{color:#b99537;text-decoration:underline;font-weight:700}
.btn{width:100%;padding:12px;border:none;border-radius:5px;font-size:13px;font-weight:800;cursor:pointer;margin-top:8px}
.btn.gold{background:#b99537;color:#fff}
.btn.grey{background:#d8d8d8;color:#888}
.btn.ghost{background:transparent;border:2px solid #b99537;color:#b99537}
.row{display:flex;gap:10px}
.row .btn{flex:1}
.otp{display:flex;gap:5px;direction:ltr;justify-content:center;margin:12px 0}
.otp input{width:42px;height:48px;text-align:center;font-size:18px;font-weight:700;border:none;border-bottom:2px solid #d8d8d8;background:#faf8f2;outline:none}
.otp input:focus{border-bottom-color:#b99537}
.otp-info{text-align:center;font-size:11.5px;color:#555;margin:10px 0}
.process{display:none;text-align:center;padding:60px 20px;position:fixed;inset:0;background:#fff;z-index:60;flex-direction:column;align-items:center;justify-content:center}
.process.on{display:flex}
.process .dots{display:flex;gap:8px;margin-bottom:14px}
.process .dots span{width:10px;height:10px;border-radius:50%;background:#5b9bd5;opacity:.35}
.process .dots span.on{opacity:1;background:#2e75b6}
.process .phone-art{width:78px;height:110px;border-radius:14px;border:2px solid #2e75b6;margin-bottom:18px;position:relative;background:#eaf2fb}
.process .phone-art:after{content:"";position:absolute;top:14px;left:50%;transform:translateX(-50%);width:40px;height:40px;border-radius:50%;background:#5b9bd5}
.process p{font-size:13.5px;color:#b99537;font-weight:700;margin:0}
.footer{margin-top:auto;background:#b99537;color:#fff;display:flex;justify-content:space-between;padding:7px 12px;font-size:10px}
.footer a{color:#fff;text-decoration:none;margin-left:10px}
.match-bar{display:flex;align-items:center;gap:8px;background:#f2f9f4;border-radius:8px;padding:8px 12px;margin:10px 0;font-size:12px;color:#1e7a3c;font-weight:700}
.match-bar .ok{width:20px;height:20px;border-radius:50%;background:#1e7a3c;color:#fff;display:flex;align-items:center;justify-content:center;font-size:11px}
.match-bar.err{background:#fdecea;color:#9d1c1c}
.match-bar.err .ok{background:#9d1c1c}
.section-title{font-size:13px;font-weight:700;margin:18px 0 8px;border-bottom:1px solid #ddd;padding-bottom:4px}
.row4{display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:6px}
.row4 input{padding:8px;border:none;border-bottom:1px solid #d8c9a5;background:#faf8f2;font-size:12px;text-align:center}
.row4 input:disabled{background:#f0ebe0}
.date-wrap{position:relative}
.date-wrap .cal{position:absolute;left:8px;top:50%;transform:translateY(-50%);width:22px;height:22px;border-radius:50%;background:#d8d8d8;display:flex;align-items:center;justify-content:center;font-size:11px}
.msg{padding:10px;border-radius:8px;margin:10px 0;font-size:12px;white-space:pre-wrap;display:none}
.msg.ok{display:block;background:#e8f7ee;color:#0a6b3a;border:1px solid #bfe6cd}
.msg.err{display:block;background:#fdecea;color:#9d1c1c;border:1px solid #f5c2bd}
face-liveness{display:block;width:100%;height:560px;margin:8px 0}
#regulaLog{font-family:monospace;font-size:10px;background:#f4f4f4;border:1px solid #ddd;border-radius:6px;padding:8px;margin:8px 0;max-height:180px;overflow:auto;white-space:pre-wrap;direction:ltr;text-align:left}
.qbadge{padding:2px 7px;border-radius:9px;background:#e5e7eb;color:#374151}
.qbadge.ok{background:#dcfce7;color:#15803d}
.qbadge.bad{background:#fdecea;color:#a11}
</style>
</head>
<body>
<div class="wrap">
<div class="topbar"><div class="logo-txt">بنك الخرطوم<small>Bank of Khartoum</small><div class="sub">— أنت أولاً —</div></div></div>
<div class="greenbar"><div class="fill" id="gfill"></div></div>
<div class="hero">
  <div class="art"><div class="a3"></div><div class="a2"></div><div class="a1"></div></div>
  <div><h1>مرحبًا بك في خدمة فتح الحسابات الالكترونية من بنك الخرطوم</h1><p>اتبع الخطوات الخمس لإكمال إنشاء الحساب</p></div>
</div>
<div class="divider"></div><div class="steps" id="steps"></div><div class="divider"></div>
<form id="f" method="post" enctype="multipart/form-data">

<div class="panel on" data-p="1">
  <div class="field"><label>رقم الموبايل <span class="req">*</span></label>
    <div class="inp-wrap"><span class="prefix">+249</span><input type="tel" name="mobile" placeholder="116043965" required></div></div>
  <div class="field"><label>البريد الألكتروني <span class="req">*</span></label>
    <div class="inp-wrap"><input type="email" name="email" placeholder="name@gmail.com" required></div></div>
  <div class="agree"><input type="checkbox" id="agree" checked required><label for="agree">أنا موافق <a href="#">شروط وقوانين الخدمة</a></label></div>
  <button type="button" class="btn gold" style="width:40%" onclick="doRegister()">التالي</button>
</div>

<div class="panel" data-p="2">
  <div class="otp-info">تم ارسال رسالة نصية قصيرة تحتوي على رمز التحقق OTP الى البريد الالكتروني ورقم الموبايل الخاص بك</div>
  <div class="q" style="text-align:right">أدخل كلمة المرور لمرة واحدة</div>
  <div class="otp" id="otpBox"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"></div>
  <input type="hidden" name="otp" id="otpVal">
  <div class="row">
    <button type="button" class="btn grey" style="width:40%" onclick="doOtp()" id="otpBtn" disabled>التالي</button>
    <button type="button" class="btn gold" style="width:40%;margin-right:auto" onclick="prev()">خطوة سابقة</button>
  </div>
</div>

<div class="panel" data-p="3">
  <div style="display:flex;justify-content:space-between;align-items:center;margin:6px 0 14px">
    <button type="button" class="btn gold" style="width:40%" onclick="doKyc()">التالي</button>
    <div style="display:flex;gap:16px;font-size:12px;font-weight:700">
      <label style="display:flex;align-items:center;gap:5px"><input type="radio" name="kycType" value="nid" checked onchange="pickKyc('nid')"> رقم الهوية الوطنية</label>
      <label style="display:flex;align-items:center;gap:5px"><input type="radio" name="kycType" value="passport" onchange="pickKyc('passport')"> الجواز</label>
    </div>
  </div>
  <div id="kyc-nid">
    <div class="field"><label>رقم الهوية الوطنية <span class="req">*</span></label>
      <div style="display:flex;gap:8px;align-items:center">
        <button type="button" class="btn grey" style="width:30%;margin:0" onclick="doKyc()">إرسال</button>
        <div class="inp-wrap" style="flex:1"><input type="text" name="national_id" placeholder="رقم الهوية الوطنية"></div>
      </div>
    </div>
  </div>
  <div id="kyc-pass" style="display:none">
    <h3 style="font-size:13px;margin:6px 0">تصوير الجواز</h3>
    <div style="position:relative;border-radius:10px;overflow:hidden;background:#000">
      <video id="passportCam" autoplay playsinline muted style="width:100%;display:block"></video>
      <div style="position:absolute;inset:0;pointer-events:none">
        <div style="position:absolute;top:14%;bottom:14%;left:6%;right:6%;border:2px solid #22c55e;border-radius:10px"></div>
        <div style="position:absolute;bottom:16%;left:8%;right:8%;height:9%;border-top:1px dashed #22c55e"></div>
      </div>
      <div id="qbar" style="position:absolute;top:8px;right:8px;display:flex;gap:6px;font-size:11px">
        <span id="qLight" class="qbadge">إضاءة</span>
        <span id="qSharp" class="qbadge">وضوح</span>
        <span id="qMrz" class="qbadge">MRZ</span>
      </div>
    </div>
    <div id="camHint" style="font-size:11px;color:#6b7280;margin:6px 0">اضغط فتح الكاميرا</div>
    <canvas id="passportCanvas" style="display:none"></canvas>
    <img id="passportShot" style="width:100%;border-radius:8px;display:none;margin-top:6px">
    <div class="row">
      <button type="button" class="btn ghost" onclick="startPassportCam()">فتح الكاميرا</button>
      <button type="button" class="btn ghost" onclick="capturePassport()">التقاط</button>
      <button type="button" class="btn gold" onclick="upPassport()">إرسال</button>
    </div>
  </div>
  <button type="button" class="btn gold" style="width:40%;margin-right:auto;margin-top:14px" onclick="prev()">خطوة سابقة</button>
</div>

<div class="panel" data-p="4">
  <button type="button" class="btn gold" style="width:60%;margin-bottom:12px" onclick="openLiveness()">بدء التحقق من الوجه (Regula)</button>
  <div id="lv-out" class="msg"></div>
  <div id="regula-wrap" style="display:none">
    <face-liveness id="regula"></face-liveness>
  </div>
  <div id="regulaLog"></div>
  <button type="button" class="btn ghost" style="width:60%;margin-top:10px" onclick="manualContinue()">متابعة يدوية</button>
</div>

<div class="panel" data-p="5">
  <div class="match-bar" id="matchBar"><div class="ok">✓</div> مطابقة الوجه: <span id="fvConf">--</span> <span style="color:#d03b2a;margin-right:4px">*</span></div>
  <div class="field"><label>نوع الحساب <span class="req">*</span></label><div class="inp-wrap"><input type="text" name="account_type" id="f_account_type"></div></div>
  <div class="field"><label>الفرع <span class="req">*</span></label><div class="inp-wrap"><input type="text" name="branch" id="f_branch"></div></div>
  <div class="section-title">تفاصيل مستند إثبات الهوية</div>
  <div class="field"><label>تاريخ الاصدار <span class="req">*</span></label><div class="inp-wrap date-wrap"><span class="cal">📅</span><input type="text" name="issue_date" id="f_issue_date"></div></div>
  <div class="field"><label>تاريخ انتهاء الصلاحية <span class="req">*</span></label><div class="inp-wrap date-wrap"><span class="cal">📅</span><input type="text" name="expiry_date" id="f_expiry_date"></div></div>
  <div class="field"><label>رقم إثبات الهوية <span class="req">*</span></label><div class="inp-wrap"><input type="text" name="doc_number" id="f_doc_number"></div></div>
  <div class="field"><label>مكان الإصدار <span class="req">*</span></label><div class="inp-wrap"><input type="text" name="issue_place" id="f_issue_place"></div></div>
  <div class="section-title">تفاصيل العميل</div>
  <div class="field"><label>الاسم بالانجليزية (وفق مستند اثبات الشخصية) <span class="req">*</span></label>
    <div class="row4">
      <input type="text" name="en1" id="f_en1" placeholder="First">
      <input type="text" name="en2" id="f_en2" placeholder="Second">
      <input type="text" name="en3" id="f_en3" placeholder="Third">
      <input type="text" name="en4" id="f_en4" placeholder="Last">
    </div>
    <div id="en_hint" style="font-size:10px;margin-top:4px"></div>
  </div>
  <div class="section-title">تفاصيل الهوية</div>
  <div class="field"><label>بلد الميلاد <span class="req">*</span></label><div class="inp-wrap"><select name="birth_country" id="f_birth_country"><option value="">قم بالاختيار من القائمة</option><option>السودان</option><option>مصر</option><option>السعودية</option><option>الإمارات</option></select></div></div>
  <div class="field"><label>الجنسية <span class="req">*</span></label><div class="inp-wrap"><input type="text" name="nationality" id="f_nationality"></div></div>
  <div class="field"><label>الحالة الاجتماعية <span class="req">*</span></label><div class="inp-wrap"><select name="marital" id="f_marital"><option value="">قم بالاختيار من القائمة</option><option>أعزب</option><option>متزوج</option><option>مطلق</option><option>أرمل</option></select></div></div>
  <div class="section-title">تفاصيل العمل</div>
  <div class="field"><label>جهة العمل</label><div class="inp-wrap"><input type="text" name="employer" id="f_employer"></div></div>
  <div class="field"><label>التوقيع</label><input type="file" name="signature" accept="image/*" style="width:100%;padding:8px;border:1.5px dashed #bbb;border-radius:6px"></div>
  <button type="button" class="btn gold" onclick="finishForm()" id="createBtn">إنشاء الحساب</button>
</div>

</form>
</div>
<div class="footer"><div><a href="#">سياسة الخصوصية</a></div><div>BOK 2024 ©</div></div>

<div class="process" id="proc1">
  <div class="dots"><span class="on"></span><span class="on"></span><span class="on"></span><span></span></div>
  <div class="phone-art"></div>
  <p>جاري تحميل مستندات مقدم الطلب</p>
</div>
<div class="process" id="proc2">
  <div class="dots"><span class="on"></span><span class="on"></span><span></span><span></span></div>
  <div class="phone-art"></div>
  <p>جاري التأكد من وجود أي حالة احتيال في الفيديو</p>
</div>

<script>
const STEPS = [
  {n:1, t:"تفاصيل أساسية", d:"أدخل كافة التفاصيل الخاصة بك"},
  {n:2, t:"OTP", d:"التحقق من الهاتف/البريد الإلكتروني"},
  {n:3, t:"تحميل إثبات الشخصية", d:"إثبات الشخصية"},
  {n:4, t:"فيديو مباشر", d:"التحقق من الوجه"},
  {n:5, t:"استمارة البنك", d:"املأ بيانات الاستمارة المطلوبة"},
];
let cur = 1;
let faceVerified = false;
let livenessHandled = false;

function rlog(msg){
  const el = document.getElementById('regulaLog');
  if(!el) return;
  const t = new Date().toLocaleTimeString('en-GB');
  el.textContent += '[' + t + '] ' + msg + '\n';
  el.scrollTop = el.scrollHeight;
}

function renderSteps(){
  const box = document.getElementById('steps'); box.innerHTML = '';
  for (const s of STEPS) {
    const div = document.createElement('div');
    div.className = 'step' + (s.n < cur ? ' done' : '') + (s.n === cur ? ' active' : '');
    div.innerHTML = `<div class="txt"><b>${s.t}</b><span>${s.d}</span></div><div class="num">${s.n < cur ? '✓' : s.n}</div>`;
    box.appendChild(div);
  }
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('on', +p.dataset.p === cur));
  document.getElementById('gfill').style.width = (cur * 20) + '%';
  window.scrollTo({top:0, behavior:'smooth'});
}
function next(){ if(cur < 5){ cur++; renderSteps(); if(cur === 5) loadFormData(); } }
function prev(){ if(cur > 1){ cur--; renderSteps(); } }
function show(elId, txt, ok=true){
  const el = document.getElementById(elId); if(!el) return;
  el.className = 'msg ' + (ok ? 'ok' : 'err');
  el.textContent = typeof txt === 'string' ? txt : JSON.stringify(txt, null, 2);
}
function showProc(id, ms){
  const el = document.getElementById(id); el.classList.add('on');
  setTimeout(() => el.classList.remove('on'), ms);
}

async function doRegister(){
  try {
    const fd = new FormData(document.getElementById('f'));
    const r = await fetch('/register', {method:'POST', body:fd, credentials:'same-origin'});
    if(r.ok){ next(); } else alert('خطأ: ' + await r.text());
  } catch(e){ alert('شبكة: ' + e.message); }
}
async function doOtp(){
  try {
    const fd = new FormData(document.getElementById('f'));
    const r = await fetch('/otp', {method:'POST', body:fd, credentials:'same-origin'});
    if(r.ok){ next(); showProc('proc1', 1500); } else alert('خطأ: ' + await r.text());
  } catch(e){ alert('شبكة: ' + e.message); }
}
async function doKyc(){
  try {
    const fd = new FormData(document.getElementById('f'));
    const r = await fetch('/kyc', {method:'POST', body:fd, credentials:'same-origin'});
    if(r.ok){ next(); showProc('proc1', 1500); } else alert('خطأ: ' + await r.text());
  } catch(e){ alert('شبكة: ' + e.message); }
}

function pickKyc(k){
  document.getElementById('kyc-nid').style.display = k === 'nid' ? 'block' : 'none';
  document.getElementById('kyc-pass').style.display = k === 'passport' ? 'block' : 'none';
  if(k === 'passport' && !passportStream) startPassportCam();
}

const otpInputs = document.querySelectorAll('#otpBox input');
otpInputs.forEach((inp, i) => {
  inp.addEventListener('input', () => {
    if(inp.value.length === 1 && i < otpInputs.length - 1) otpInputs[i+1].focus();
    const code = [...otpInputs].map(x => x.value).join('');
    document.getElementById('otpVal').value = code;
    document.getElementById('otpBtn').disabled = code.length !== 6;
  });
  inp.addEventListener('keydown', e => { if(e.key === 'Backspace' && !inp.value && i > 0) otpInputs[i-1].focus(); });
});

/* ============ PASSPORT CAMERA ============ */
let passportStream=null, passportDataUrl=null, lastQuality={ok:false};
async function startPassportCam(){
  try{
    passportStream = await navigator.mediaDevices.getUserMedia({
      video:{facingMode:{ideal:'environment'},width:{ideal:1920},height:{ideal:1080}},
      audio:false
    });
    document.getElementById('passportCam').srcObject = passportStream;
    document.getElementById('camHint').textContent = 'ضع الجواز داخل الإطار الأخضر';
  }catch(e){ alert('فشل الكاميرا: '+e.message); }
}
function setQ(id,ok,label){
  const el = document.getElementById(id);
  el.textContent = label;
  el.className = 'qbadge ' + (ok ? 'ok' : 'bad');
}
function analyzeShot(canvas){
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height;
  const d = ctx.getImageData(0,0,w,h).data;
  let sum = 0, n = 0;
  for(let i=0;i<d.length;i+=160){ sum += d[i]*0.299 + d[i+1]*0.587 + d[i+2]*0.114; n++; }
  const bright = sum/n;
  const step = 4, cols = Math.floor(w/step), rows = Math.floor(h/step);
  const gray = new Float32Array(cols*rows);
  for(let y=0;y<rows;y++) for(let x=0;x<cols;x++){
    const p = ((y*step)*w + (x*step))*4;
    gray[y*cols+x] = d[p]*0.299 + d[p+1]*0.587 + d[p+2]*0.114;
  }
  let lapSum=0, lapN=0;
  for(let y=1;y<rows-1;y++) for(let x=1;x<cols-1;x++){
    const i=y*cols+x;
    const v = 4*gray[i]-gray[i-1]-gray[i+1]-gray[i-cols]-gray[i+cols];
    lapSum += v*v; lapN++;
  }
  const sharp = lapSum/lapN;
  const y0=Math.floor(h*0.85), y1=h;
  let mn=255, mx=0;
  for(let y=y0;y<y1;y+=2) for(let x=0;x<w;x+=2){
    const p=(y*w+x)*4;
    const v = d[p]*0.299 + d[p+1]*0.587 + d[p+2]*0.114;
    if(v<mn) mn=v; if(v>mx) mx=v;
  }
  const mrz = mx-mn;
  const lightOk = bright>80 && bright<220;
  const sharpOk = sharp>30;
  const mrzOk = mrz>60;
  setQ('qLight', lightOk, 'إضاءة '+Math.round(bright));
  setQ('qSharp', sharpOk, 'وضوح '+Math.round(sharp));
  setQ('qMrz', mrzOk, 'MRZ '+Math.round(mrz));
  return {ok: lightOk && sharpOk && mrzOk};
}
function cropToGuide(canvas){
  const w = canvas.width, h = canvas.height;
  const x = Math.floor(w*0.06), y = Math.floor(h*0.14);
  const cw = Math.floor(w*0.88), ch = Math.floor(h*0.72);
  const o = document.createElement('canvas');
  o.width = cw; o.height = ch;
  o.getContext('2d').drawImage(canvas, x, y, cw, ch, 0, 0, cw, ch);
  return o;
}
function capturePassport(){
  const v = document.getElementById('passportCam');
  if(!v.videoWidth) return alert('الكاميرا مش جاهزة');
  const c = document.getElementById('passportCanvas');
  c.width = v.videoWidth; c.height = v.videoHeight;
  c.getContext('2d').drawImage(v, 0, 0);
  const chk = analyzeShot(c);
  lastQuality = chk;
  passportDataUrl = cropToGuide(c).toDataURL('image/jpeg', 0.92);
  const img = document.getElementById('passportShot');
  img.src = passportDataUrl; img.style.display = 'block';
  document.getElementById('camHint').textContent = chk.ok ? '✓ جاهز للإرسال' : 'أعد الالتقاط — الإضاءة/الوضوح مش كفاية';
}
async function upPassport(){
  if(!passportDataUrl) return alert('التقط صورة أولاً');
  if(!lastQuality.ok) return alert('الصورة مش واضحة — أعد الالتقاط');
  const b64 = passportDataUrl.split(',')[1];
  if(passportStream){ passportStream.getTracks().forEach(t=>t.stop()); passportStream=null; }
  const fd = new FormData(); fd.append('passport_b64', b64);
  try{
    const r = await fetch('/kyc-passport-b64', {method:'POST', body:fd, credentials:'same-origin'});
    if(r.ok){ next(); showProc('proc1', 1500); }
    else alert('فشل رفع الجواز: ' + await r.text());
  }catch(e){ alert('شبكة: ' + e.message); }
}

/* ============ REGULA LIVENESS ============ */
let regulaBound = false;
async function openLiveness(){
  try {
    const r = await fetch('/liveness-start', {method:'POST', credentials:'same-origin'});
    const j = await r.json();
    if(!r.ok){ alert('فشل بدء الجلسة: ' + JSON.stringify(j)); return; }
    rlog('start: tx=' + (j.transactionId || '-') + ' sid=' + (j.sessionId || '-'));
    const el = document.getElementById('regula');
    el.setAttribute('serviceUrl', j.serviceUrl);
    el.setAttribute('publicKey', j.publicKey || '');
    el.setAttribute('transactionId', j.transactionId || '');
    el.setAttribute('tag', j.tag || 'liveness_default');
    el.setAttribute('language', 'ar');
    el.setAttribute('eventType', 'callback');
    document.getElementById('regula-wrap').style.display = 'block';
    bindRegula(el);
  } catch(e){ alert('شبكة: ' + e.message); }
}

function bindRegula(el){
  if(regulaBound) return;
  regulaBound = true;

  const names = ['face-liveness-event', 'face-liveness', 'faceLivenessEvent',
                 'regula-event', 'liveness-event', 'onEvent'];
  names.forEach(name => {
    el.addEventListener(name, onRegulaEvent, true);
    window.addEventListener(name, onRegulaEvent, true);
    document.addEventListener(name, onRegulaEvent, true);
  });

  const origDispatch = EventTarget.prototype.dispatchEvent;
  EventTarget.prototype.dispatchEvent = function(ev) {
    try {
      if (ev && ev.detail && typeof ev.detail === 'object') {
        const a = ev.detail.action || '';
        if (/liveness/i.test(ev.type) || a) {
          rlog('EVENT type=' + ev.type + ' action=' + a + ' status=' + (ev.detail.data && ev.detail.data.response && ev.detail.data.response.status));
          if (/liveness/i.test(ev.type) || a) onRegulaEvent(ev);
        }
      }
    } catch (e) {}
    return origDispatch.apply(this, arguments);
  };

  rlog('bind: listeners attached');
}

async function onRegulaEvent(e){
  const ev = (e && e.detail) ? e.detail : e;
  const action = ev && ev.action;
  const resp   = (ev && ev.data && ev.data.response) || {};
  const status = resp.status;

  const finished =
    action === 'PROCESS_FINISHED' ||
    action === 'processFinished' ||
    status === 0 ||
    (resp && resp.sessionId && resp.status !== undefined);

  if (!finished) return;
  if (livenessHandled) return;
  livenessHandled = true;

  rlog('finished action=' + action + ' status=' + status);

  if (status !== 0 && status !== undefined) {
    show('lv-out', 'فشل التحقق (status=' + status + ')', false);
    livenessHandled = false;
    return;
  }

  await afterLiveness();
}

async function afterLiveness(){
  const proc = document.getElementById('proc2');
  proc.classList.add('on');
  try {
    try {
      const lr = await fetch('/liveness-result', {method:'POST', credentials:'same-origin'});
      rlog('liveness-result: ' + lr.status + ' ' + (await lr.text()).slice(0,200));
    } catch(e){ rlog('liveness-result err ' + e.message); }

    const fm = await fetch('/face-match', {method:'POST', credentials:'same-origin'});
    const fmTxt = await fm.text();
    rlog('face-match: ' + fm.status + ' ' + fmTxt.slice(0,200));
    if (!fm.ok) {
      proc.classList.remove('on');
      show('lv-out', 'face-match فشل: ' + fmTxt, false);
      livenessHandled = false;
      return;
    }

    let fv = false, conf = null, tries = 0;
    while (tries < 30) {
      tries++;
      try {
        const r = await fetch('/fetch-result', {method:'POST', credentials:'same-origin'});
        if (r.ok) {
          const j = await r.json();
          fv = !!j.fvstatus;
          conf = j.fvconfidence;
          rlog('fetch-result #' + tries + ': fv=' + fv + ' conf=' + conf);
          if (fv) break;
        }
      } catch (e) { rlog('fetch-result err ' + e.message); }
      await new Promise(r => setTimeout(r, 2000));
    }
    proc.classList.remove('on');

    if (fv) {
      faceVerified = true;
      show('lv-out', '✅ تم التحقق من الوجه (الثقة: ' + conf + ')', true);
      next();
    } else {
      show('lv-out', '❌ البنك لم يقبل التحقق', false);
      livenessHandled = false;
    }
  } catch (err) {
    rlog('afterLiveness err ' + err.message);
    proc.classList.remove('on');
    livenessHandled = false;
  }
}

async function manualContinue(){
  if (!confirm('متابعة يدوية؟')) return;
  faceVerified = true;
  next();
}

/* ============ FORM DATA ============ */
async function loadFormData(){
  try {
    const r = await fetch('/form-data', {method:'POST', credentials:'same-origin'});
    if(!r.ok) return;
    const d = await r.json();
    const V = d.values || {}, L = d.locked || {};
    document.getElementById('fvConf').textContent = d.fvconfidence != null ? d.fvconfidence : '--';
    const mb = document.getElementById('matchBar');
    if(d.fvstatus){ mb.classList.remove('err'); } else { mb.classList.add('err'); }
    const setField = (id, val, locked) => {
      const el = document.getElementById(id); if(!el) return;
      if(el.tagName === 'SELECT'){
        el.value = val || '';
        if(!el.value && val){
          const opt = document.createElement('option');
          opt.textContent = val; opt.value = val; el.appendChild(opt); el.value = val;
        }
      } else el.value = val || '';
      if(locked){
        el.disabled = true;
        const wrap = el.closest('.inp-wrap'); if(wrap) wrap.classList.add('locked');
      }
    };
    setField('f_account_type', V.account_type, L.account_type);
    setField('f_branch', V.branch, L.branch);
    setField('f_issue_date', V.issue_date, L.issue_date);
    setField('f_expiry_date', V.expiry_date, L.expiry_date);
    setField('f_doc_number', V.doc_number, L.doc_number);
    setField('f_issue_place', V.issue_place, L.issue_place);
    setField('f_en1', V.en1, L.en1); setField('f_en2', V.en2, L.en2);
    setField('f_en3', V.en3, L.en3); setField('f_en4', V.en4, L.en4);
    setField('f_birth_country', V.birth_country, L.birth_country);
    setField('f_nationality', V.nationality, L.nationality);
    setField('f_marital', V.marital, L.marital);
    setField('f_employer', V.employer, L.employer);
    const hint = document.getElementById('en_hint');
    if(d.en_from_doc){ hint.textContent = '✓ الاسم مستخرج من الوثيقة'; hint.style.color = '#1e7a3c'; }
    else { hint.textContent = '⚠ أدخل الاسم يدوياً'; hint.style.color = '#b99537'; }
  } catch(e){ rlog('form-data err ' + e.message); }
}

async function finishForm(){
  if(!faceVerified){
    alert('لا يمكن إنشاء الحساب قبل اجتياز التحقق من الوجه.');
    cur = 4; renderSteps(); return;
  }
  try {
    const fd = new FormData(document.getElementById('f'));
    await fetch('/submit-details', {method:'POST', body:fd, credentials:'same-origin'});
    const r = await fetch('/create-customer-account', {method:'POST', credentials:'same-origin'});
    alert(await r.text());
  } catch(e){ alert('شبكة: ' + e.message); }
}

renderSteps();
</script>
</body>
</html>"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)