#!/usr/bin/env python3
# app.py — Bank of Khartoum onboarding (server-driven step 5)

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

_STATIC_HEADER = (
    '{"buffer":"BAhINMphybWPjFhUdgfrsZJ1GwHis/wa4ZRmfJDq+63orENErsr'
    '+vcZtNLYcRLfZbVZvo/shS3S9WkE1DZRS/ow=","curveType":"prime256v1",'
    '"keyType":"publicKey"}'
)

_SESSIONS = {}
_CLIENT_KEYS = {}
_VIDEO_RAW = {}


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


def frames_to_video(frames):
    try:
        import imageio_ffmpeg
        ff = imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        ff = shutil.which("ffmpeg")
    if not ff:
        return frames[0] if frames else b""
    tmp = tempfile.mkdtemp(prefix="lv_")
    try:
        for i, fr in enumerate(frames):
            with open(os.path.join(tmp, f"f_{i:04d}.jpg"), "wb") as f:
                f.write(fr)
        out = os.path.join(tmp, "out.webm")
        subprocess.run(
            [ff, "-y", "-framerate", "30", "-i", os.path.join(tmp, "f_%04d.jpg"),
             "-c:v", "libvpx", "-b:v", "800k", out],
            check=True, capture_output=True, timeout=180,
        )
        with open(out, "rb") as f:
            return f.read()
    except Exception as e:
        log("ffmpeg failed:", e)
        return frames[0] if frames else b""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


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
    uid = session.get("user_id")
    ocr = session.get("fetch_result") or session.get("ocr") or {}
    d = session.get("details") or {}

    en_raw = (ocr.get("SUDANPASSPORT - EnglishName") or "").strip()
    en_parts = en_raw.split() if en_raw else []
    en_parts += [""] * (4 - len(en_parts))

    def pick(*keys, default=""):
        for k in keys:
            v = ocr.get(k) or d.get(k)
            if v:
                return v
        return default

    values = {
        "en1": en_parts[0],
        "en2": en_parts[1],
        "en3": en_parts[2],
        "en4": en_parts[3],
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
        "MobileNumber": mobile,
        "email": email,
        "captcha": decode_captcha(token),
        "language": "Arabic",
        "token": token,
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
        "UserID": uid,
        "language": "Arabic",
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
        "UserID": uid,
        "UserName": "",
        "UserFirstName": "",
        "UserSecondName": "",
        "UserThirdName": "",
        "UserFourthName": "",
        "NationalID": nid,
        "UserMobile": normalize_mobile(session.get("mobile", "")),
        "UserEmail": session.get("email", ""),
        "RequestSource": "OCREngine",
        "language": "Arabic",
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
        "UserID": uid,
        "language": "Arabic",
        "data": {"SudanPassport": b64},
    }, timeout=60)
    if r.status_code == 413:
        return "الصورة كبيرة", 413
    j = r.json()
    if j.get("ResultMessage", {}).get("status") != "00":
        return "فشل الرفع: " + json.dumps(j, ensure_ascii=False), 400
    r2 = s.post(UA_BASE + "process_files_reg/", json={
        "UserID": uid,
        "Doctype": ["SudanPassport"],
        "language": "Arabic",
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
    if tx:
        session["liveness_tx"] = tx
    if j.get("sessionId"):
        session["liveness_sid"] = j["sessionId"]
    if j.get("config", {}).get("pin"):
        session["liveness_pin"] = j["config"]["pin"]
    if j.get("publicKey"):
        session["liveness_pubkey"] = j["publicKey"]
    return json.dumps(j, ensure_ascii=False, indent=2), (200 if r.ok else 400)


@app.route("/liveness-video", methods=["POST"])
def liveness_video():
    uid = session.get("user_id")
    tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة liveness", 400
    vf = request.files.get("video")
    if vf:
        raw = vf.read()
    else:
        frames = [f.read() for f in request.files.getlist("frames") if f.filename]
        if not frames:
            return "لا يوجد فيديو/صور", 400
        raw = frames_to_video(frames)
    if len(raw) < 100:
        return "البيانات فارغة", 400
    _VIDEO_RAW[uid] = raw
    session["liveness_video_raw"] = raw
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
    uid = session.get("user_id")
    tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة liveness", 400
    body = request.get_data()
    if not body:
        vf = request.files.get("video")
        if vf:
            body = vf.read()
        else:
            frames = [f.read() for f in request.files.getlist("frames") if f.filename]
            if frames:
                body = frames_to_video(frames)
    if not body:
        body = _VIDEO_RAW.get(uid) or session.get("liveness_video_raw", b"")
    if not body:
        return "الـ body فارغ", 400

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
    j = r.json() if r.text else {}
    if j.get("sessionId"):
        session["liveness_sid"] = j["sessionId"]
    if j.get("tag"):
        session["liveness_tag"] = j["tag"]
    return json.dumps(j, ensure_ascii=False, indent=2), (200 if r.ok else 400)


@app.route("/face-match", methods=["POST"])
def face_match():
    uid = session.get("user_id")
    tx = session.get("liveness_tx")
    if not uid or not tx:
        return "لا توجد جلسة/transaction", 400
    s = get_session(uid)
    r = s.post(UA_BASE + "face_match_reg/", json={
        "UserID": uid,
        "scrutinydoctype": session.get("scrutinydoctype", ""),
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
        "values": values,
        "locked": locked,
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
            "hint": "لم يُقبل التحقق من الوجه. أعد تصوير الفيديو بجودة أوضح.",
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
.yn{display:flex;gap:34px;margin:6px 0 2px;justify-content:center}
.yn label{display:flex;align-items:center;gap:5px;font-size:12.5px;cursor:pointer}
.yn input{display:none}
.yn .dot{width:20px;height:20px;border-radius:50%;border:2px solid #999;position:relative;display:inline-block}
.yn input:checked + .dot{border-color:#b99537}
.yn input:checked + .dot:after{content:"";position:absolute;inset:3px;border-radius:50%;background:#b99537}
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
.otp-timer{text-align:center;font-size:11px;color:#888;margin-bottom:10px}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.35);display:none;align-items:center;justify-content:center;z-index:50;padding:20px}
.overlay.on{display:flex}
.modal{background:#fff;border-radius:16px;width:100%;max-width:340px;padding:20px;text-align:center;position:relative}
.modal .close{position:absolute;top:10px;left:12px;font-size:20px;color:#888;cursor:pointer}
.modal h2{font-size:20px;margin:6px 0 14px}
.modal .sub{font-size:14px;font-weight:700;margin:10px 0}
.prep-item{display:flex;align-items:center;gap:10px;margin:14px 0;font-size:12.5px;text-align:right}
.prep-item .ico{width:38px;height:38px;border-radius:50%;border:1px solid #ddd;display:flex;align-items:center;justify-content:center;flex:none;font-size:17px;position:relative}
.prep-item .ok{width:16px;height:16px;border-radius:50%;background:#1e7a3c;color:#fff;font-size:10px;display:flex;align-items:center;justify-content:center;position:absolute;top:-2px;left:-2px}
.circle-face{width:210px;height:210px;border-radius:50%;border:4px solid #7ac79a;margin:14px auto;overflow:hidden;background:#000}
.circle-face video,.circle-face img{width:100%;height:100%;object-fit:cover}
.still-btn{background:#eee;color:#333;font-size:12px;padding:7px 18px;border-radius:16px;border:none;cursor:pointer;margin-top:8px}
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
.fb-box{background:#111;color:#fff;padding:20px;text-align:center;border-radius:10px;font-size:12px}
.fb-box input{margin-top:10px;font-size:11px}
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
  <div class="q">هل تشغل حاليا أو أي وقت سابق أي منصب سياسي حيث أو كنت إليك أي مهام عامة في أي دولة <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="pol" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="pol" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل لديك أقارب من الدرجة الأولى يشغلون منصباً سياسياً(حاليا أو سابقاً) <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="rel" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="rel" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل أنت مواطن أمريكي أو هل تحمل بطاقة إقامة دائمة في الولايات المتحدة؟ <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="us_cit" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="us_cit" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل أنت مولود في الولايات المتحدة <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="us_born" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="us_born" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل لديك عنوان مراسلة/أو بواسطة عنوان/ أو صندوق بريد في الولايات المتحدة <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="us_address" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="us_address" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل لديك رقم هاتف في الولايات المتحدة الامريكية؟ <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="us_phone" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="us_phone" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل اصدرت أي تعليمات ثابتة لتحويل اموال من حسابك الى الولايات المتحدة <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="us_transfer" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="us_transfer" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="q">هل لديك توكيل رسمي او سلطة توقيع ممنوحة لشخص مقيم في الولايات المتحدة الامريكية؟ <span class="req">*</span></div>
  <div class="yn"><label><input type="radio" name="us_poa" value="no" checked><span class="dot"></span>لا</label><label><input type="radio" name="us_poa" value="yes"><span class="dot"></span>نعم</label></div>
  <div class="agree"><input type="checkbox" id="agree" checked required><label for="agree">أنا موافق <a href="#">شروط وقوانين الخدمة</a></label></div>
  <button type="button" class="btn gold" style="width:40%" onclick="doRegister()">التالي</button>
</div>

<div class="panel" data-p="2">
  <div class="otp-info">تم ارسال رسالة نصية قصيرة تحتوي على رمز التحقق OTP الى البريد الالكتروني ورقم الموبايل الخاص بك</div>
  <div class="q" style="text-align:right">أدخل كلمة المرور لمرة واحدة</div>
  <div class="otp" id="otpBox"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"><input maxlength="1" inputmode="numeric"></div>
  <input type="hidden" name="otp" id="otpVal">
  <div class="otp-timer">إعادة ارسال الرمز السري (OTP) <span id="timer">59:57</span> ثواني متبقية</div>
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
    <div class="field"><label>صورة الجواز <span class="req">*</span></label><input type="file" name="passport" accept="image/*" capture="environment" style="width:100%;padding:8px;border:1.5px dashed #bbb;border-radius:6px"></div>
    <button type="button" class="btn gold" style="width:40%" onclick="upPassport()">إرسال</button>
  </div>
  <button type="button" class="btn gold" style="width:40%;margin-right:auto;margin-top:14px" onclick="prev()">خطوة سابقة</button>
</div>

<div class="panel" data-p="4">
  <button type="button" class="btn gold" style="width:40%;margin-bottom:14px" onclick="openLiveness()">بدء الفيديو المباشر</button>
  <div id="lv-out" class="msg"></div>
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
<div class="footer"><div><a href="#">سياسة الخصوصية</a><a href="#">سياسة الخصوصية</a></div><div>BOK 2024 ©</div></div>

<div class="overlay" id="modalPrep"><div class="modal">
  <span class="close" onclick="closeLiveness()">✕</span>
  <h2>وقت السيلفي!</h2>
  <div class="sub">استعد</div>
  <div class="prep-item"><div class="ico">☀<span class="ok">✓</span></div>إضاءة جيدة.</div>
  <div class="prep-item"><div class="ico">👓<span class="ok">✓</span></div>لا توجد زينات: نظارات، قناع، قبعة وما إلى ذلك</div>
  <div class="prep-item"><div class="ico">📱<span class="ok">✓</span></div>الكاميرا على مستوى العينين.</div>
  <button type="button" class="btn gold" onclick="startCam()">لنبدأ</button>
</div></div>

<div class="overlay" id="modalCam"><div class="modal">
  <span class="close" onclick="closeLiveness()">✕</span>
  <div class="circle-face" id="camWrap"><video id="cam" autoplay playsinline muted></video></div>
  <button type="button" class="still-btn" onclick="captureFrame()">ابق ثابتًا</button>
  <div style="text-align:right;margin-top:14px"><span style="font-size:20px;cursor:pointer" onclick="switchCam()">📷</span></div>
  <div class="row" style="margin-top:10px"><button type="button" class="btn grey" id="finBtn" onclick="finishLiveness()" disabled>إنهاء (<span id="capCount">0</span>)</button></div>
</div></div>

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

async function doRegister(){
  try {
    const fd = new FormData(document.getElementById('f'));
    const r = await fetch('/register', {method:'POST', body:fd, credentials:'same-origin'});
    if(r.ok){ next(); startTimer(); } else alert('خطأ: ' + await r.text());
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
let timerSec = 3597;
function startTimer(){
  setInterval(() => {
    if(timerSec > 0){ timerSec--; const m = Math.floor(timerSec / 60), s = timerSec % 60;
      document.getElementById('timer').textContent = `${m}:${String(s).padStart(2,'0')}`; }
  }, 1000);
}
function showProc(id, ms){
  const el = document.getElementById(id); el.classList.add('on');
  setTimeout(() => el.classList.remove('on'), ms);
}
async function upPassport(){
  try {
    const inp = document.querySelector('input[name=passport]').files[0];
    if(!inp){ alert('اختر صورة'); return; }
    const img = await new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = URL.createObjectURL(inp); });
    const c = document.createElement('canvas'); const m = 2048; let w = img.width, h = img.height;
    if(w > m){ h = h * m / w; w = m; } if(h > m){ w = w * m / h; h = m; }
    c.width = w; c.height = h; c.getContext('2d').drawImage(img, 0, 0, w, h);
    const b64 = c.toDataURL('image/jpeg', 0.9).split(',')[1];
    const fd = new FormData(); fd.append('passport_b64', b64);
    const r = await fetch('/kyc-passport-b64', {method:'POST', body:fd, credentials:'same-origin'});
    if(r.ok){ next(); showProc('proc1', 1500); } else alert('فشل رفع الجواز: ' + await r.text());
  } catch(e){ alert('شبكة: ' + e.message); }
}

let stream = null, caps = [], camFacing = 'user', fbMode = false;
async function openLiveness(){
  try {
    const r = await fetch('/liveness-start', {method:'POST', credentials:'same-origin'});
    if(!r.ok){ alert('فشل بدء الجلسة: ' + await r.text()); return; }
    document.getElementById('modalPrep').classList.add('on');
  } catch(e){ alert('شبكة: ' + e.message); }
}
function closeLiveness(){
  document.getElementById('modalPrep').classList.remove('on');
  document.getElementById('modalCam').classList.remove('on');
  if(stream){ stream.getTracks().forEach(t => t.stop()); stream = null; }
}
async function startCam(){
  document.getElementById('modalPrep').classList.remove('on');
  document.getElementById('modalCam').classList.add('on');
  if(!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia){
    fbMode = true;
    document.getElementById('camWrap').innerHTML =
      '<div class="fb-box"><p>الكاميرا غير متاحة (يتطلب HTTPS/localhost)</p>' +
      '<input type="file" id="videoFallback" accept="video/*" onchange="onFallbackPick()"></div>';
    return;
  }
  try {
    stream = await navigator.mediaDevices.getUserMedia({video: {facingMode: camFacing, width: 640, height: 640}, audio: false});
    document.getElementById('cam').srcObject = stream;
  } catch(e){ alert('الكاميرا غير متاحة: ' + e.message); }
}
function onFallbackPick(){
  const fb = document.getElementById('videoFallback');
  document.getElementById('finBtn').disabled = !(fb && fb.files && fb.files[0]);
}
function switchCam(){
  camFacing = camFacing === 'user' ? 'environment' : 'user';
  if(stream) stream.getTracks().forEach(t => t.stop());
  startCam();
}
function captureFrame(){
  const v = document.getElementById('cam'); const c = document.createElement('canvas');
  c.width = 512; c.height = 512; c.getContext('2d').drawImage(v, 0, 0, 512, 512);
  c.toBlob(blob => {
    caps.push(blob); document.getElementById('capCount').textContent = caps.length;
    if(caps.length >= 3) document.getElementById('finBtn').disabled = false;
  }, 'image/jpeg', 0.85);
}

async function finishLiveness(){
  if(stream){ stream.getTracks().forEach(t => t.stop()); stream = null; }
  document.getElementById('modalCam').classList.remove('on');
  const proc = document.getElementById('proc2');
  const out = document.getElementById('lv-out');
  proc.classList.add('on');
  try {
    const fd = new FormData();
    const fb = document.getElementById('videoFallback');
    if(fbMode){
      if(!fb || !fb.files[0]) throw new Error('اختر فيديو أولاً');
      fd.append('video', fb.files[0]);
    } else {
      if(caps.length < 3) throw new Error('التقط 3 صور على الأقل');
      caps.forEach((b, i) => fd.append('frames', b, 'f' + i + '.jpg'));
    }

    const r1 = await fetch('/liveness-video', {method:'POST', body:fd, credentials:'same-origin'});
    if(!r1.ok) throw new Error('liveness-video: ' + await r1.text());

    const fd2 = new FormData();
    if(fbMode && fb.files[0]) fd2.append('video', fb.files[0]);
    else caps.forEach((b, i) => fd2.append('frames', b, 'f' + i + '.jpg'));

    const r2 = await fetch('/liveness-result', {method:'POST', body:fd2, credentials:'same-origin'});
    if(!r2.ok && r2.status !== 204) throw new Error('liveness-result: ' + await r2.text());

    const r3 = await fetch('/face-match', {method:'POST', credentials:'same-origin'});
    const t3 = await r3.text();
    if(!r3.ok){
      proc.classList.remove('on');
      out.style.display = 'block';
      show('lv-out', '❌ التحقق من الوجه لم يُقبل: ' + t3 + ' — أعد تصوير الفيديو بجودة أوضح.', false);
      faceVerified = false;
      setTimeout(() => { cur = 4; renderSteps(); }, 4000);
      return;
    }

    let fv = false, conf = null, tries = 0;
    while(tries < 15){
      tries++;
      const r4 = await fetch('/fetch-result', {method:'POST', credentials:'same-origin'});
      if(r4.ok){
        const j4 = await r4.json();
        fv = !!j4.fvstatus; conf = j4.fvconfidence;
        if(fv) break;
      }
      await new Promise(r => setTimeout(r, 2000));
    }

    proc.classList.remove('on');
    out.style.display = 'block';
    if(fv){
      faceVerified = true;
      show('lv-out', '✅ تم التحقق من الوجه (الثقة: ' + conf + ')', true);
      next();
    } else {
      faceVerified = false;
      show('lv-out', '❌ لم يُقبل التحقق من الوجه (الثقة: ' + conf + '). أعد تصوير الفيديو بجودة أوضح.', false);
      setTimeout(() => { cur = 4; renderSteps(); }, 4000);
    }
  } catch(e) {
    proc.classList.remove('on');
    out.style.display = 'block';
    show('lv-out', 'خطأ: ' + e.message, false);
  }
}

async function loadFormData(){
  try {
    const r = await fetch('/form-data', {method:'POST', credentials:'same-origin'});
    if(!r.ok) return;
    const d = await r.json();
    const V = d.values || {}, L = d.locked || {};
    document.getElementById('fvConf').textContent = d.fvconfidence != null ? d.fvconfidence : '--';
    const mb = document.getElementById('matchBar');
    if(d.fvstatus){ mb.classList.remove('err'); }
    else { mb.classList.add('err'); }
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
    if(d.en_from_doc){ hint.textContent = '✓ الاسم مستخرج من الوثيقة — غير قابل للتعديل'; hint.style.color = '#1e7a3c'; }
    else { hint.textContent = '⚠ لم يظهر الاسم الإنجليزي في الوثيقة — يرجى إدخاله يدوياً'; hint.style.color = '#b99537'; }
  } catch(e){ console.log('form-data err', e); }
}

async function finishForm(){
  if(!faceVerified){
    alert('لا يمكن إنشاء الحساب قبل اجتياز التحقق من الوجه. أعد تصوير الفيديو.');
    cur = 4; renderSteps();
    return;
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
