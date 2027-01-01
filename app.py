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
        "No of Spouse": d.get("no_spouse", "0"),
        "No of Children": d.get("no_children", "0"),
        "Language Preference": "Arabic",
    }
    for item in payload["formjson"]["customerdetails"]:
        q = item["Question"]
        if q in FILL:
            item["Answer"] = FILL[q] or ""
    if session.get("signature_b64"):
        payload["Signature"] = session["signature_b64"]
    r = s.post(
        UA_BASE + "create-customer-account/",
        data=json.dumps(payload, ensure_ascii=False),
        headers={"Content-Type": "application/json"},
        timeout=300,
    )
    return jresp(r, ok_status=False)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "0.0.0.0")
    print(f"[*] BOK + Regula bridge on http://{host}:{port}", flush=True)
    print(f"[*] ecdsa={_HAS_ECDSA}", flush=True)
    app.run(host=host, port=port, debug=False, threaded=True)