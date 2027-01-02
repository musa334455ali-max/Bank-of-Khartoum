#!/usr/bin/env python3
"""
app.py — Bank of Khartoum onboarding web app (single-file).

Flow:
  1. phone + email -> captcha JWT -> new-user-details -> UserId
  2. OTP -> ValidateOTP
  3. passport -> upload-multiple -> process_files_reg -> fetch-result
  4. liveness on :20443 (start -> video -> wait -> liveness final)
     -> face_match_reg on :18443 (with sessionId)
     -> fetch-result on :18443
  5. bank form -> create-customer-account on :18443
"""

from flask import Flask, Response, request
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UPSTREAM = "https://onlineaccount.bok-sd.com:18443"
UPSTREAM_LIVENESS = "https://onlineaccount.bok-sd.com:20443"
ORIGIN = "https://onlineaccount.bok-sd.com"
TIMEOUT = 180

UPSTREAM_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
    ),
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "ar-EG,ar;q=0.8",
    "Content-Type": "application/json",
    "Origin": ORIGIN,
    "Referer": ORIGIN + "/",
    "Sec-Fetch-Site": "same-site",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
    "sec-ch-ua": '"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"',
    "sec-ch-ua-mobile": "?1",
    "sec-ch-ua-platform": '"Android"',
    "Sec-GPC": "1",
}

DEFAULT_CLIENT_KEY = (
    '{"buffer":"BGVG2vVWN51ZPV0tcGBkij/LVSioUwBQ4bAuCWg747C5FN1dvWMQSBK6OfSPEgy86SOOnLkm7TDICinjYtA7ff0=",'
    '"curveType":"prime256v1","keyType":"publicKey"}'
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
app.url_map.strict_slashes = False
session = requests.Session()
session.verify = False


@app.before_request
def proxy_all_api():
    if not request.path.startswith("/api/"):
        return None

    raw_path = request.path
    if raw_path.startswith("/api/v2/liveness"):
        upstream_path = raw_path
    else:
        upstream_path = raw_path[len("/api"):]
        if not upstream_path.startswith("/"):
            upstream_path = "/" + upstream_path

    qs = request.query_string.decode("utf-8")
    if qs:
        upstream_path = f"{upstream_path}?{qs}"

    is_liveness = upstream_path.startswith("/api/v2/liveness")
    base = UPSTREAM_LIVENESS if is_liveness else UPSTREAM
    url = base + upstream_path

    method = request.method
    body = request.get_data() if method == "POST" else None

    headers = dict(UPSTREAM_HEADERS)
    if upstream_path.startswith("/api/v2/liveness"):
        headers["X-CLIENT-KEY"] = request.headers.get("X-CLIENT-KEY") or DEFAULT_CLIENT_KEY
    if upstream_path.startswith("/api/v2/liveness/video"):
        headers["Content-Type"] = "application/octet-stream"
        headers.pop("Accept", None)

    if method == "POST":
        try:
            session.options(
                url,
                headers={
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type, x-client-key",
                    "Accept": "*/*",
                    "Origin": ORIGIN,
                    "Referer": ORIGIN + "/",
                },
                timeout=30,
                verify=False,
            )
        except requests.RequestException:
            pass

    try:
        r = session.request(
            method, url, data=body, headers=headers,
            timeout=TIMEOUT, verify=False,
        )
        print(f"[proxy] {method} {base}{upstream_path} -> HTTP {r.status_code} ({len(r.content)} bytes)")
        return Response(
            r.content, status=r.status_code,
            content_type=r.headers.get("Content-Type", "application/json"),
        )
    except requests.RequestException as e:
        print(f"[proxy] ERROR {method} {url}: {e}")
        return Response(
            f'{{"error":"{e}"}}',
            status=502,
            content_type="application/json",
        )


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>بنك الخرطوم — فتح الحساب الإلكتروني</title>
<style>
  :root {
    --gold: #b8973c; --gold-dark: #9c7d2c; --green: #3d8b3d;
    --bg: #f7f8fa; --card: #ffffff; --text: #1f2328;
    --muted: #6b7280; --border: #e5e7eb; --radius: 12px;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: "Segoe UI", Tahoma, sans-serif;
    background: var(--bg); color: var(--text); direction: rtl; min-height: 100vh;
  }
  header {
    background: #fff; border-bottom: 2px solid var(--green);
    padding: 14px 20px; display: flex; align-items: center; gap: 12px;
  }
  .logo {
    width: 38px; height: 38px; border-radius: 50%;
    background: radial-gradient(circle at 30% 30%, #5ab05a, #2d6e2d);
    flex-shrink: 0;
  }
  .brand { line-height: 1.2; }
  .brand strong { font-size: 15px; color: #1a3c1a; }
  .brand span { display: block; font-size: 11px; color: var(--muted); }

  .progress { background: #fff; padding: 18px 20px; border-bottom: 1px solid var(--border); }
  .progress-track { height: 4px; background: #e5e7eb; border-radius: 2px; overflow: hidden; margin-bottom: 18px; }
  .progress-fill { height: 100%; background: var(--green); width: 20%; transition: width .35s ease; }
  .steps { display: flex; flex-direction: column; gap: 14px; }
  .step { display: flex; align-items: flex-start; gap: 12px; opacity: .45; transition: opacity .25s; }
  .step.active { opacity: 1; }
  .step.done { opacity: .85; }
  .step-dot {
    width: 26px; height: 26px; border-radius: 50%;
    border: 2px solid #cbd5e1; display: grid; place-items: center;
    font-size: 12px; font-weight: 700; color: #94a3b8; flex-shrink: 0; background: #fff;
  }
  .step.active .step-dot { border-color: var(--gold); color: var(--gold); }
  .step.done .step-dot { background: var(--gold); border-color: var(--gold); color: #fff; }
  .step-info { line-height: 1.3; }
  .step-title { font-size: 13px; font-weight: 600; }
  .step-sub { font-size: 11px; color: var(--muted); }

  main { max-width: 520px; margin: 0 auto; padding: 20px 16px 60px; }
  .card {
    background: var(--card); border-radius: var(--radius);
    padding: 24px 20px; box-shadow: 0 1px 3px rgba(0,0,0,.06);
    border: 1px solid var(--border);
  }
  h1 { font-size: 20px; margin-bottom: 6px; }
  .lead { color: var(--muted); font-size: 13px; margin-bottom: 20px; }

  .field { margin-bottom: 16px; }
  .field label { display: block; font-size: 13px; margin-bottom: 6px; color: #374151; }
  .field input[type="text"],
  .field input[type="email"],
  .field input[type="tel"] {
    width: 100%; padding: 12px 14px; border: 1px solid #d1d5db;
    border-radius: 8px; font-size: 15px; background: #f9fafb;
    direction: ltr; text-align: right;
  }
  .field input:focus { outline: none; border-color: var(--gold); background: #fff; }

  .radio-row {
    display: flex; justify-content: space-between; align-items: center;
    padding: 10px 0; border-bottom: 1px solid #f1f5f9; font-size: 13px; gap: 10px;
  }
  .radio-row:last-child { border-bottom: none; }
  .radio-group { display: flex; gap: 16px; flex-shrink: 0; }
  .radio-opt { display: flex; align-items: center; gap: 6px; cursor: pointer; }
  .radio-opt input { accent-color: var(--gold); width: 16px; height: 16px; }

  .checkbox-row { display: flex; align-items: center; gap: 8px; margin: 16px 0; font-size: 13px; }
  .checkbox-row input { accent-color: var(--green); width: 18px; height: 18px; }
  .checkbox-row a { color: var(--gold); text-decoration: none; }

  .btn-row { display: flex; gap: 10px; margin-top: 20px; }
  .btn {
    flex: 1; padding: 13px; border-radius: 8px; border: none;
    font-size: 14px; font-weight: 600; cursor: pointer; transition: background .2s;
  }
  .btn-primary { background: var(--gold); color: #fff; }
  .btn-primary:hover { background: var(--gold-dark); }
  .btn-primary:disabled { opacity: .45; cursor: not-allowed; }
  .btn-secondary { background: #e5e7eb; color: #374151; }
  .btn-secondary:hover { background: #d1d5db; }

  .otp-boxes { display: flex; gap: 8px; direction: ltr; justify-content: center; margin: 20px 0; }
  .otp-boxes input {
    width: 44px; height: 52px; text-align: center;
    font-size: 20px; font-weight: 700; border: 1px solid #d1d5db;
    border-radius: 8px; background: #f9fafb;
  }
  .otp-boxes input:focus { outline: none; border-color: var(--gold); background: #fff; }
  .otp-timer { text-align: center; color: var(--muted); font-size: 12px; margin-bottom: 8px; }

  .upload-box {
    border: 2px dashed #cbd5e1; border-radius: var(--radius);
    padding: 32px 16px; text-align: center; color: var(--muted);
    cursor: pointer; transition: border-color .2s, background .2s;
  }
  .upload-box:hover { border-color: var(--gold); background: #fdfbf5; }
  .upload-box.has-file {
    border-style: solid; border-color: var(--green);
    background: #f0f9f0; color: #2d6e2d;
  }
  .upload-box svg { width: 36px; height: 36px; margin-bottom: 10px; stroke: currentColor; }
  .upload-box p { font-size: 13px; }
  .upload-box .sub { font-size: 11px; margin-top: 4px; }

  .selfie-list { list-style: none; margin: 16px 0; }
  .selfie-list li { display: flex; align-items: center; gap: 10px; padding: 8px 0; font-size: 13px; }
  .selfie-list .check {
    width: 20px; height: 20px; border-radius: 50%;
    background: var(--green); color: #fff;
    display: grid; place-items: center; font-size: 12px; flex-shrink: 0;
  }
  .video-frame {
    background: #111; border-radius: var(--radius);
    aspect-ratio: 4/5; display: grid; place-items: center;
    overflow: hidden; position: relative;
  }
  .video-frame video { width: 100%; height: 100%; object-fit: cover; }
  .video-placeholder { color: #666; font-size: 13px; text-align: center; padding: 20px; }
  .capture-btn {
    display: block; margin: 16px auto 0; width: 64px; height: 64px;
    border-radius: 50%; border: 4px solid #fff; background: #e53935;
    cursor: pointer; box-shadow: 0 2px 8px rgba(0,0,0,.25);
  }
  .capture-btn:active { transform: scale(.95); }

  footer {
    background: var(--gold); color: #fff; padding: 14px 20px;
    text-align: center; font-size: 12px;
    display: flex; justify-content: space-between; gap: 12px;
  }

  .hidden { display: none !important; }
  .status-msg {
    padding: 12px; border-radius: 8px; font-size: 13px;
    margin-top: 12px; white-space: pre-wrap; word-break: break-all;
  }
  .status-ok { background: #ecfdf5; color: #065f46; border: 1px solid #a7f3d0; }
  .status-err { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
  .status-info { background: #eff6ff; color: #1e40af; border: 1px solid #bfdbfe; }
  .spinner {
    display: inline-block; width: 14px; height: 14px;
    border: 2px solid rgba(255,255,255,.4); border-top-color: #fff;
    border-radius: 50%; animation: spin .7s linear infinite;
    vertical-align: middle; margin-inline-end: 6px;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
</style>
</head>
<body>

<header>
  <div class="logo"></div>
  <div class="brand"><strong>بنك الخرطوم</strong><span>Bank of Khartoum</span></div>
</header>

<div class="progress">
  <div class="progress-track"><div class="progress-fill" id="progressFill"></div></div>
  <div class="steps" id="stepsList">
    <div class="step active" data-step="1"><div class="step-dot">✓</div><div class="step-info"><div class="step-title">تفاصيل أساسية</div><div class="step-sub">أدخل كافة التفاصيل الخاصة بك</div></div></div>
    <div class="step" data-step="2"><div class="step-dot">2</div><div class="step-info"><div class="step-title">OTP</div><div class="step-sub">التحقق من الهاتف/البريد الإلكتروني</div></div></div>
    <div class="step" data-step="3"><div class="step-dot">3</div><div class="step-info"><div class="step-title">تحميل إثبات الشخصية</div><div class="step-sub">إثباتات الشخصية</div></div></div>
    <div class="step" data-step="4"><div class="step-dot">4</div><div class="step-info"><div class="step-title">فيديو مباشر</div><div class="step-sub">التحقق من الوجه</div></div></div>
    <div class="step" data-step="5"><div class="step-dot">5</div><div class="step-info"><div class="step-title">استمارة البنك</div><div class="step-sub">إملاء بيانات الاستمارة المطلوبة</div></div></div>
  </div>
</div>

<main>
  <section class="card" id="panel1">
    <h1>مرحباً بك في خدمة فتح الحسابات الإلكترونية من بنك الخرطوم</h1>
    <p class="lead">اتبع الخطوات الخمس لإكمال إنشاء الحساب.</p>
    <div class="field">
      <label>رقم الموبايل *</label>
      <input type="tel" id="phone" placeholder="+249 116 043 965" value="+249 116043960">
    </div>
    <div class="field">
      <label>البريد الإلكتروني *</label>
      <input type="email" id="email" placeholder="name@example.com" value="bnkk86687@gmail.com">
    </div>
    <div id="fatcaQuestions"></div>
    <div class="checkbox-row">
      <input type="checkbox" id="agree" checked>
      <label for="agree">أنا موافق <a href="#">شروط وقوانين الخدمة</a> *</label>
    </div>
    <div class="btn-row"><button class="btn btn-primary" id="next1">التالي</button></div>
    <div class="status-msg hidden" id="msg1"></div>
  </section>

  <section class="card hidden" id="panel2">
    <h1>التحقق من OTP</h1>
    <p class="lead">تم إرسال رسالة نصية قصيرة تحتوي على رمز التحقق OTP إلى البريد الإلكتروني ورقم الموبايل الخاص بك.</p>
    <div class="otp-boxes" id="otpBoxes">
      <input type="text" maxlength="1" inputmode="numeric">
      <input type="text" maxlength="1" inputmode="numeric">
      <input type="text" maxlength="1" inputmode="numeric">
      <input type="text" maxlength="1" inputmode="numeric">
      <input type="text" maxlength="1" inputmode="numeric">
      <input type="text" maxlength="1" inputmode="numeric">
    </div>
    <div class="otp-timer">إعادة إرسال الرمز السري (OTP) <span id="timer">59:59</span> متبقية</div>
    <div class="btn-row">
      <button class="btn btn-secondary" id="back2">خطوة سابقة</button>
      <button class="btn btn-primary" id="next2" disabled>التالي</button>
    </div>
    <div class="status-msg hidden" id="msg2"></div>
  </section>

  <section class="card hidden" id="panel3">
    <h1>تحميل إثبات الشخصية</h1>
    <p class="lead">قم بتحميل صورة واضحة من جواز السفر أو البطاقة الوطنية.</p>
    <div class="upload-box" id="uploadBox">
      <svg viewBox="0 0 24 24" fill="none" stroke-width="1.5">
        <path d="M12 16V4m0 0L8 8m4-4l4 4M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2"/>
      </svg>
      <p>اضغط لاختيار صورة</p>
      <p class="sub">JPG / PNG — حتى 5 ميجابايت</p>
    </div>
    <input type="file" id="fileInput" accept="image/*" class="hidden">
    <div class="btn-row">
      <button class="btn btn-secondary" id="back3">خطوة سابقة</button>
      <button class="btn btn-primary" id="next3" disabled>التالي</button>
    </div>
    <div class="status-msg hidden" id="msg3"></div>
  </section>

  <section class="card hidden" id="panel4">
    <h1>وقت السيلفي!</h1>
    <p class="lead">استعد:</p>
    <ul class="selfie-list">
      <li><span class="check">✓</span> إضاءة جيدة.</li>
      <li><span class="check">✓</span> لا توجد زينات: نظارات، قناع، قبعة وما إلى ذلك.</li>
      <li><span class="check">✓</span> الكاميرا على مستوى العينين.</li>
    </ul>
    <div class="video-frame" id="videoFrame">
      <div class="video-placeholder" id="videoPlaceholder">اضغط "لبدء" لفتح الكاميرا</div>
      <video id="selfieVideo" class="hidden" autoplay playsinline muted></video>
    </div>
    <div class="btn-row">
      <button class="btn btn-secondary" id="back4">خطوة سابقة</button>
      <button class="btn btn-primary" id="startCamera">لبدء</button>
    </div>
    <button class="capture-btn hidden" id="captureBtn" title="تسجيل 10 ثوان"></button>
    <div class="status-msg hidden" id="msg4"></div>
  </section>

  <section class="card hidden" id="panel5">
    <h1>استمارة البنك</h1>
    <p class="lead">أكمل البيانات المطلوبة لإنشاء الحساب.</p>
    <div class="field"><label>الاسم الكامل *</label><input type="text" id="fullName" placeholder="الاسم كما في الهوية" value="MUSA ALI IBRAHIM AHMED"></div>
    <div class="field"><label>العنوان *</label><input type="text" id="address" placeholder="المدينة، الحي" value="KHARTOUM"></div>
    <div class="field"><label>المسمى الوظيفي *</label><input type="text" id="job" placeholder="موظف / طالب / ..." value="أعمال حرة"></div>
    <div class="field">
      <label>صورة التوقيع *</label>
      <input type="file" id="sigInput" accept="image/*" class="hidden">
      <div class="upload-box" id="sigBox" style="padding:16px;">
        <p>اضغط لاختيار صورة التوقيع</p>
      </div>
    </div>
    <div class="btn-row">
      <button class="btn btn-secondary" id="back5">خطوة سابقة</button>
      <button class="btn btn-primary" id="submit5">إرسال الطلب</button>
    </div>
    <div class="status-msg hidden" id="msg5"></div>
  </section>
</main>

<footer>
  <span>BOK 2024 ©</span>
  <span>سياسة الخصوصية | سياسة الخصوصية</span>
</footer>

<script>
const API_BASE = "/api";

const state = {
  phone: "", email: "", userId: null,
  captchaText: null, captchaToken: null,
  otp: "", docBase64: null,
  docType: "SudanPassport",
  docTypeArabic: "جواز سفر",
  videoBase64: null, transactionId: null, sig: null, sessionId: null,
  livenessStatus: "",
  signatureBase64: null,
  ocr: {
    Passport_Num: "P15977058",
    Expiry_DATE: "2036-11-01",
    BIRTH_DATE: "2008-05-14",
    Gender: "Male",
    POI: "KHARTOUM",
    ISSUE_DATE: "2026-11-02",
    NID_Num: "11218025952",
    FIRST: "MUSA",
    SECOND: "ALI",
    THIRD: "IBRAHIM",
    LAST: "AHMED",
    FULLNAME: "MUSA ALI IBRAHIM AHMED",
  }
};

const fatca = [
  "هل تشغل حالياً أو أي وقت سابق أي منصب سياسي حيث أو كنت إليك أي مهام عامة في أي دولة؟",
  "هل لديك أقارب من الدرجة الأولى يشغلون منصباً سياسياً (حالياً أو سابقاً)؟",
  "هل أنت مواطن أمريكي أو هل تحمل بطاقة إقامة دائمة في الولايات المتحدة؟",
  "هل أنت مولود في الولايات المتحدة؟",
  "هل لديك عنوان مراسلة/أو بواسطة عنوان/ أو صندوق بريد في الولايات المتحدة؟",
  "هل لديك رقم هاتف في الولايات المتحدة الأمريكية؟",
  "هل أصدرت أي تعليمات ثابتة لتحويل أموال من حسابك إلى الولايات المتحدة؟",
  "هل لديك توكيل رسمي أو سلطة توقيع ممنوحة لشخص مقيم في الولايات المتحدة الأمريكية؟"
];
const fatcaContainer = document.getElementById("fatcaQuestions");
fatca.forEach((q, i) => {
  const row = document.createElement("div");
  row.className = "radio-row";
  row.innerHTML = `
    <span>${q} <span style="color:#c0392b">*</span></span>
    <div class="radio-group">
      <label class="radio-opt"><input type="radio" name="q${i}" value="yes"> نعم</label>
      <label class="radio-opt"><input type="radio" name="q${i}" value="no" checked> لا</label>
    </div>`;
  fatcaContainer.appendChild(row);
});

const panels = [1,2,3,4,5].map(i => document.getElementById("panel" + i));
const steps = [...document.querySelectorAll(".step")];
let current = 1;

function goTo(n) {
  current = n;
  panels.forEach((p, idx) => p.classList.toggle("hidden", idx + 1 !== n));
  steps.forEach(s => {
    const sn = +s.dataset.step;
    s.classList.toggle("active", sn === n);
    s.classList.toggle("done", sn < n);
    const dot = s.querySelector(".step-dot");
    dot.textContent = sn < n ? "✓" : sn;
  });
  document.getElementById("progressFill").style.width = (n * 20) + "%";
  window.scrollTo({top: 0, behavior: "smooth"});
}

function showMsg(id, text, ok = true, info = false) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.className = "status-msg " + (ok ? (info ? "status-info" : "status-ok") : "status-err");
  el.classList.remove("hidden");
}
function hideMsg(id) { document.getElementById(id).classList.add("hidden"); }

function busy(btn, on) {
  if (!btn) return;
  if (on) {
    btn.dataset.orig = btn.textContent;
    btn.innerHTML = '<span class="spinner"></span>' + btn.dataset.orig;
    btn.disabled = true;
  } else {
    btn.textContent = btn.dataset.orig || btn.textContent;
    btn.disabled = false;
  }
}

function decodeCaptcha(tok) {
  try {
    const p = tok.split(".")[1];
    const pad = "=".repeat((4 - p.length % 4) % 4);
    const json = JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/") + pad));
    return json.captcha_text || null;
  } catch (e) { return null; }
}

async function apiFetch(path, opts = {}) {
  const url = API_BASE + path;
  const res = await fetch(url, opts);
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = { raw: text }; }
  return { ok: res.ok, status: res.status, data };
}

document.getElementById("next1").addEventListener("click", async () => {
  const btn = document.getElementById("next1");
  hideMsg("msg1");
  const phone = document.getElementById("phone").value.trim().replace(/[\s\-+]/g, "");
  const email = document.getElementById("email").value.trim();
  if (!phone || !email || !email.includes("@")) {
    showMsg("msg1", "أكمل رقم الهاتف والبريد الإلكتروني.", false); return;
  }
  if (!document.getElementById("agree").checked) {
    showMsg("msg1", "يجب الموافقة على شروط الخدمة.", false); return;
  }
  state.phone = phone; state.email = email;
  busy(btn, true);
  try {
    const cap = await apiFetch("/generate_captcha_img/", {
      method: "GET", headers: { "Accept": "application/json, text/plain, */*" }
    });
    const rm = cap.data?.ResultMessage || {};
    const token = rm.captcha_token || rm.token;
    if (!token) throw new Error("لم يرجع السيرفر توكن الكابتشا");
    const captchaText = decodeCaptcha(token);
    if (!captchaText) throw new Error("تعذر فك توكن الكابتشا");
    state.captchaToken = token; state.captchaText = captchaText;

    const sub = await apiFetch("/new-user-details/", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        MobileNumber: phone, email: email,
        captcha: captchaText, language: "Arabic", token: token
      })
    });
    const srm = sub.data?.ResultMessage || {};
    const userId = srm.UserId || srm.userID || srm.UserID || srm.userId;
    if (!userId) throw new Error(srm.message || "لم يرجع UserId من السيرفر");
    state.userId = userId;
    goTo(2);
  } catch (err) {
    showMsg("msg1", "فشل الإرسال: " + err.message, false);
  } finally { busy(btn, false); }
});

const otpInputs = [...document.querySelectorAll("#otpBoxes input")];
otpInputs.forEach((inp, i) => {
  inp.addEventListener("input", () => {
    inp.value = inp.value.replace(/\D/g, "").slice(0, 1);
    if (inp.value && i < otpInputs.length - 1) otpInputs[i + 1].focus();
    document.getElementById("next2").disabled = otpInputs.some(x => !x.value);
  });
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Backspace" && !inp.value && i > 0) otpInputs[i - 1].focus();
  });
});
document.getElementById("next2").addEventListener("click", async () => {
  const btn = document.getElementById("next2");
  hideMsg("msg2");
  const code = otpInputs.map(x => x.value).join("");
  if (code.length !== 6) {
    showMsg("msg2", "أدخل الرمز المكون من 6 أرقام.", false); return;
  }
  busy(btn, true);
  try {
    const res = await apiFetch("/ValidateOTP/", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        MailToAddress: state.email, OTPNumber: code,
        SMSToAddress: state.phone, UserID: state.userId, language: "Arabic"
      })
    });
    const rm = res.data?.ResultMessage || {};
    if (rm.status !== "00") throw new Error(rm.message || "رمز التحقق غير صحيح");
    goTo(3);
  } catch (err) {
    showMsg("msg2", "فشل التحقق: " + err.message, false);
  } finally { busy(btn, false); }
});
document.getElementById("back2").addEventListener("click", () => goTo(1));

let sec = 59 * 60 + 59;
const timerEl = document.getElementById("timer");
setInterval(() => {
  if (sec <= 0) return;
  sec--;
  const m = String(Math.floor(sec / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  timerEl.textContent = `${m}:${s}`;
}, 1000);

const fileInput = document.getElementById("fileInput");
const uploadBox = document.getElementById("uploadBox");
uploadBox.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
  const f = fileInput.files[0];
  if (!f) return;
  if (f.size > 5 * 1024 * 1024) {
    showMsg("msg3", "حجم الملف أكبر من 5 ميجابايت.", false); return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const dataUrl = reader.result;
    state.docBase64 = dataUrl.split(",")[1];
    uploadBox.classList.add("has-file");
    uploadBox.querySelector("p").textContent = "تم اختيار: " + f.name;
    document.getElementById("next3").disabled = false;
    hideMsg("msg3");
  };
  reader.readAsDataURL(f);
});
document.getElementById("next3").addEventListener("click", async () => {
  const btn = document.getElementById("next3");
  hideMsg("msg3");
  if (!state.docBase64) { showMsg("msg3", "اختر صورة أولاً.", false); return; }
  busy(btn, true);
  try {
    const res = await apiFetch("/upload-multiple/", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        UserID: state.userId, language: "Arabic",
        data: { [state.docType]: state.docBase64 }
      })
    });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const rm = res.data?.ResultMessage || {};
    if (rm.status !== "00") {
      showMsg("msg3", (rm.message || "المستند مرفوض") + " — العودة للخطوة الأولى", false);
      setTimeout(() => goTo(1), 2000); return;
    }

    showMsg("msg3", "جاري معالجة المستند (process_files_reg)...", true, true);
    const proc = await apiFetch("/process_files_reg/", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        UserID: state.userId,
        Doctype: [state.docType],
        language: "Arabic"
      })
    });
    const prm = proc.data?.ResultMessage || proc.data || {};
    showMsg("msg3", `process_files_reg (HTTP ${proc.status}): ${JSON.stringify(prm).slice(0, 500)}`, true, true);

    setTimeout(async () => {
      try {
        const fr = await apiFetch("/fetch-result/", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ UserID: state.userId, language: "Arabic" })
        });
        const frm = fr.data?.ResultMessage || fr.data || {};
        showMsg("msg3", `fetch-result (HTTP ${fr.status}): ${JSON.stringify(frm).slice(0, 500)}`, true, true);
        setTimeout(() => goTo(4), 2000);
      } catch (e) {
        showMsg("msg3", "فشل fetch-result: " + e.message, false);
      }
    }, 1500);
  } catch (err) {
    showMsg("msg3", "فشل الرفع: " + err.message, false);
  } finally { busy(btn, false); }
});
document.getElementById("back3").addEventListener("click", () => goTo(2));

const video = document.getElementById("selfieVideo");
const placeholder = document.getElementById("videoPlaceholder");
const startBtn = document.getElementById("startCamera");
const captureBtn = document.getElementById("captureBtn");
let stream = null;
let recorder = null;
let chunks = [];
let recording = false;

startBtn.addEventListener("click", async () => {
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "user" }, audio: false
    });
    video.srcObject = stream;
    video.classList.remove("hidden");
    placeholder.classList.add("hidden");
    startBtn.classList.add("hidden");
    captureBtn.classList.remove("hidden");
    hideMsg("msg4");
  } catch (err) {
    showMsg("msg4", "تعذر فتح الكاميرا: " + err.message, false);
  }
});

function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result.split(",")[1]);
    r.onerror = reject;
    r.readAsDataURL(blob);
  });
}

async function runLiveness(b64video) {
  showMsg("msg4", "1/4 بدء جلسة الحيوية (api/v2/liveness/start)...", true, true);
  const startPayload = {
    type: 1, tag: "", tenant: null, env: null,
    metadata: {
      platform: "Web", osVersion: "12.0.0", sdkVersion: "8.5",
      hostAppId: "https://onlineaccount.bok-sd.com",
      userID: state.userId,
      deviceModel: "Android/12.0.0 Brave/159.0.0.0",
      hostAppVersion: "Brave/159.0.0.0",
      rawCH: {
        brands: [
          { brand: "Brave", version: "159" },
          { brand: "Not/A)Brand", version: "8" },
          { brand: "Chromium", version: "159" }
        ],
        mobile: true, platform: "Android", platformVersion: "12.0.0"
      },
      cameraState: [],
      serviceUrl: "https://onlineaccount.bok-sd.com:20443",
      currentCameraInfo: {},
      rawUA: navigator.userAgent,
      ramTotalGB: 8
    }
  };

  const startRes = await apiFetch("/v2/liveness/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(startPayload)
  });
  showMsg("msg4", `start (HTTP ${startRes.status}): ${JSON.stringify(startRes.data).slice(0, 500)}`, true, true);

  const sd = startRes.data || {};
  const tid = sd.transactionId || sd.transaction_id
           || sd.data?.transactionId || sd.response?.transactionId
           || sd.result?.transactionId || sd.ResultMessage?.transactionId || "";
  if (!tid) throw new Error("no transactionId in start response");
  state.transactionId = tid;

  const bin = atob(b64video);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);

  showMsg("msg4", `2/4 إرسال الفيديو — tid=${tid} (${bytes.length} bytes)`, true, true);
  const vidRes = await apiFetch(`/v2/liveness/video?transactionId=${encodeURIComponent(tid)}&tag=liveness_default`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
    body: bytes
  });
  showMsg("msg4", `video (HTTP ${vidRes.status}): ${JSON.stringify(vidRes.data).slice(0, 400)}`, true, true);

  const vd = vidRes.data || {};
  const sig = vd.sig || vd.signature || vd.data?.sig || vd.data?.signature
           || vd.result?.sig || vd.ResultMessage?.sig || "";
  state.sig = sig;

  // انتظار معالجة الفيديو
  showMsg("msg4", "انتظار 3 ثوانٍ لمعالجة الفيديو...", true, true);
  await new Promise(r => setTimeout(r, 3000));

  showMsg("msg4", `3/4 التحقق النهائي (api/v2/liveness) — tid=${tid} sig=${sig.slice(0,20)}...`, true, true);
  const finRes = await apiFetch(`/v2/liveness?sig=${encodeURIComponent(sig)}&transactionId=${encodeURIComponent(tid)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ transactionId: tid, sig: sig })
  });
  showMsg("msg4", `liveness (HTTP ${finRes.status}): ${JSON.stringify(finRes.data).slice(0, 500)}`, true, true);

  // جلب النتيجة النهائية
  await new Promise(r => setTimeout(r, 2000));
  showMsg("msg4", `4/4 جلب النتيجة النهائية — tid=${tid}`, true, true);
  let finalRes = null;
  try {
    finalRes = await apiFetch(`/v2/liveness?transactionId=${encodeURIComponent(tid)}`, { method: "GET" });
    showMsg("msg4", `final (HTTP ${finalRes.status}): ${JSON.stringify(finalRes.data).slice(0, 500)}`, true, true);
  } catch (e) {
    showMsg("msg4", "GET final فشل: " + e.message, true, true);
  }

  const lv = (finalRes?.data) || (finRes.data) || {};
  const lvSession = lv.sessionId ?? lv.session_id ?? "";
  if (lvSession) state.sessionId = lvSession;
  state.livenessStatus = lv.status ?? lv.livenessStatus ?? lv.result ?? "";

  return { tid, sig, sessionId: lvSession, livenessStatus: state.livenessStatus };
}

async function sendFaceMatchReg(transactionId, sessionId) {
  showMsg("msg4", "جاري مطابقة الوجه (face_match_reg)...", true, true);
  const res = await apiFetch("/face_match_reg/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      UserID: state.userId,
      scrutinydoctype: state.docType,
      language: "Arabic",
      transactionId: transactionId || "",
      sessionId: sessionId || ""
    })
  });
  return res;
}

async function sendFetchResult() {
  showMsg("msg4", "جاري جلب نتيجة OCR (fetch-result)...", true, true);
  const res = await apiFetch("/fetch-result/", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ UserID: state.userId, language: "Arabic" })
  });
  return res;
}

captureBtn.addEventListener("click", async () => {
  if (recording) return;
  recording = true;
  captureBtn.style.background = "#999";
  hideMsg("msg4");

  try {
    const mime = MediaRecorder.isTypeSupported("video/webm;codecs=vp9")
      ? "video/webm;codecs=vp9"
      : (MediaRecorder.isTypeSupported("video/webm") ? "video/webm" : "video/mp4");
    recorder = new MediaRecorder(stream, { mimeType: mime, videoBitsPerSecond: 1500000 });
    chunks = [];
    recorder.ondataavailable = e => { if (e.data && e.data.size > 0) chunks.push(e.data); };
    recorder.onstop = async () => {
      if (stream) { stream.getTracks().forEach(t => t.stop()); stream = null; }
      video.classList.add("hidden");
      captureBtn.classList.add("hidden");
      recording = false;
      captureBtn.style.background = "#e53935";

      const blob = new Blob(chunks, { type: mime });
      const b64 = await blobToBase64(blob);
      state.videoBase64 = b64;

      try {
        const lv = await runLiveness(b64);
        const tid = lv.tid || "";
        const sessionId = lv.sessionId || "";

        showMsg("msg4", `liveness status=${lv.livenessStatus} — الانتقال إلى face_match_reg`, true, true);

        const fmReg = await sendFaceMatchReg(tid, sessionId);
        const rawFmReg = JSON.stringify(fmReg.data, null, 2);
        showMsg("msg4", `face_match_reg raw (HTTP ${fmReg.status}): ${rawFmReg}`, true, true);

        const fd = fmReg.data || {};
        const frm = fd.ResultMessage || fd.resultMessage || fd.result || fd || {};
        const rmStatus = String(frm.status ?? fd.status ?? "");
        const fvconfidence = frm.fvconfidence ?? frm.fvConfidence ?? frm.confidence
                           ?? fd.fvconfidence ?? fd.confidence
                           ?? frm.result?.fvconfidence ?? frm.result?.confidence
                           ?? fd.result?.fvconfidence ?? fd.result?.confidence
                           ?? "";
        const fmessage = frm.message ?? frm.Message ?? fd.message ?? "";

        if (rmStatus !== "00") {
          showMsg("msg4",
            `فشل face_match_reg\nResultMessage.status=${rmStatus}\nconfidence=${fvconfidence}\nmessage=${fmessage}\n\nraw:\n${rawFmReg.slice(0, 900)}`,
            false
          );
          return;
        }

        const fr = await sendFetchResult();
        const rawFr = JSON.stringify(fr.data, null, 2);
        showMsg("msg4", `fetch-result raw (HTTP ${fr.status}): ${rawFr.slice(0, 900)}`, true, true);

        setTimeout(() => {
          showMsg("msg4", `نجحت المطابقة (confidence=${fvconfidence}). الانتقال للاستمارة...`, true);
          goTo(5);
        }, 5000);
      } catch (err) {
        showMsg("msg4", "فشل الإرسال: " + err.message, false);
      }
    };

    recorder.start();
    setTimeout(() => { if (recorder && recorder.state !== "inactive") recorder.stop(); }, 10000);

  } catch (err) {
    showMsg("msg4", "تعذر بدء التسجيل: " + err.message, false);
    recording = false;
    captureBtn.style.background = "#e53935";
  }
});

document.getElementById("back4").addEventListener("click", () => {
  if (stream) stream.getTracks().forEach(t => t.stop());
  goTo(3);
});

const sigInput = document.getElementById("sigInput");
const sigBox = document.getElementById("sigBox");
sigBox.addEventListener("click", () => sigInput.click());
sigInput.addEventListener("change", () => {
  const f = sigInput.files[0];
  if (!f) return;
  const reader = new FileReader();
  reader.onload = () => {
    state.signatureBase64 = reader.result.split(",")[1];
    sigBox.classList.add("has-file");
    sigBox.querySelector("p").textContent = "تم اختيار التوقيع: " + f.name;
    hideMsg("msg5");
  };
  reader.readAsDataURL(f);
});

document.getElementById("submit5").addEventListener("click", async () => {
  const btn = document.getElementById("submit5");
  hideMsg("msg5");
  const name = document.getElementById("fullName").value.trim();
  const addr = document.getElementById("address").value.trim();
  const job = document.getElementById("job").value.trim();
  if (!name || !addr || !job) {
    showMsg("msg5", "أكمل جميع الحقول المطلوبة.", false); return;
  }
  if (!state.signatureBase64) {
    showMsg("msg5", "اختر صورة التوقيع.", false); return;
  }
  busy(btn, true);
  try {
    const parts = name.split(/\s+/);
    const first = parts[0] || "";
    const second = parts[1] || "";
    const third = parts[2] || "";
    const last = parts.slice(3).join(" ") || parts[parts.length - 1] || "";

    const formjson = {
      customerdetails: [
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "1", Question: "Account Type", QuestionType: "input", Answer: "حساب توفير/ إدخاري" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "2", Question: "Branch", QuestionType: "input", Answer: "الرميلة" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "3", Question: "Issuance Date", QuestionType: "date", Answer: state.ocr.ISSUE_DATE },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "4", Question: "Expiry Date", QuestionType: "date", Answer: state.ocr.Expiry_DATE },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "5", Question: "ID Number", QuestionType: "input", Answer: state.ocr.Passport_Num },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "6", Question: "Place of Issuance", QuestionType: "input", Answer: state.ocr.POI },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "7", Question: "FirstName in English", QuestionType: "input", Answer: first },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "8", Question: "SecondName in English", QuestionType: "input", Answer: second },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "9", Question: "ThirdName in English", QuestionType: "input", Answer: third },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "10", Question: "LastName in English", QuestionType: "input", Answer: last },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "11", Question: "FirstName in Arabic", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "12", Question: "SecondName in Arabic", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "13", Question: "ThirdName in Arabic", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "14", Question: "LastName in Arabic", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "15", Question: "Mother's FullName", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "16", Question: "Customer's FullName", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "31", Question: "Area", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "32", Question: "City", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "33", Question: "District", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "34", Question: "Details(Street, Block, House No etc)", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "17", Question: "Country of Birth", QuestionType: "select", Answer: "السودان" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "18", Question: "Nationality", QuestionType: "input", Answer: "السودان" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "19", Question: "Marital Status", QuestionType: "select", Answer: "أعزب" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "20", Question: "No of Spouse", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "21", Question: "No of Children", QuestionType: "input", Answer: "" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "22", Question: "Date of Birth", QuestionType: "date", Answer: state.ocr.BIRTH_DATE },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "23", Question: "Country of Residence", QuestionType: "input", Answer: "السودان" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "24", Question: "Educational Qualification", QuestionType: "select", Answer: "ثانوى" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "25", Question: "Employment Status", QuestionType: "select", Answer: "أعمال حرة" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "27", Question: "Primary Source of Income", QuestionType: "select", Answer: "مرتب" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "28", Question: "Additional Source of Income", QuestionType: "input", Answer: "لا يوجد " },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "29", Question: "Monthly Income Range(SDG)", QuestionType: "input", Answer: "50000000" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "26", Question: "Employer Name", QuestionType: "input", Answer: "الخرطوم " },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "35", Question: "Currency(s)", QuestionType: "input", Answer: "SDG" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "36", Question: "CIF Type", QuestionType: "input", Answer: "Individual" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "37", Question: "Personal Mobile Number", QuestionType: "input", Answer: state.phone },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "38", Question: "Email Id", QuestionType: "input", Answer: state.email },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "39", Question: "Language Preference", QuestionType: "input", Answer: "Arabic" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "40", Question: "Gender", QuestionType: "input", Answer: state.ocr.Gender },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "41", Question: "National ID No", QuestionType: "input", Answer: state.ocr.NID_Num },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "42", Question: "ID Type", QuestionType: "input", Answer: "جواز سفر" },
        { SurveyID: "1", SurveyName: "Savings Account", SectionId: "1", QuestionID: "43", Question: "Signature", QuestionType: "image", Answer: state.signatureBase64 }
      ]
    };

    const payload = {
      UserID: state.userId,
      language: "Arabic",
      formjson: formjson
    };

    showMsg("msg5", "جاري إرسال الطلب (create-customer-account)...", true, true);
    const res = await apiFetch("/create-customer-account/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const raw = JSON.stringify(res.data);
    showMsg("msg5", `create-customer-account (HTTP ${res.status}): ${raw.slice(0, 800)}`, res.ok, res.ok);
  } catch (err) {
    showMsg("msg5", "فشل الإرسال: " + err.message, false);
  } finally { busy(btn, false); }
});
document.getElementById("back5").addEventListener("click", () => goTo(4));

goTo(1);
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)