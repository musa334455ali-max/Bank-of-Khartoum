_INDEX_HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BOK Flow — بنك الخرطوم</title>
<style>
:root{--g:#b4932f;--gd:#9a7c25;--gr:#4e9f3d;--bg:#fbfaf6;--tx:#2b2b2b;--mu:#7b7b7b;--bd:#e7e2d4;--rd:#c0392b;--fd:#fdfbf3}
*{box-sizing:border-box}html,body{margin:0;padding:0;background:var(--bg);color:var(--tx);font-family:"Segoe UI",Tahoma,Arial,sans-serif;font-size:15px}
body{display:flex;flex-direction:column;min-height:100vh;max-width:480px;margin:0 auto}
.top{background:#fff;padding:10px 14px;display:flex;align-items:center;gap:10px;border-bottom:1px solid #eee}
.logo{width:44px;height:44px;border-radius:50%;background:linear-gradient(135deg,#4e9f3d,#2f7c1f);color:#fff;font-weight:800;font-size:11px;display:flex;align-items:center;justify-content:center}
.brand .a{font-size:15px;font-weight:700;color:#1f2d16}.brand .e{font-size:10.5px;color:#5c6b50}.brand .t{font-size:9.5px;color:#8a8a8a}
.bar{height:4px;background:#eceae2}.bar>i{display:block;height:100%;background:var(--g);width:0%;transition:width .3s}
.greet{padding:16px 18px 8px}.greet h1{margin:0 0 3px;font-size:15px;font-weight:700;color:#1f2d16}.greet p{margin:0;font-size:11.5px;color:var(--mu)}
.step{padding:14px 18px 6px;display:flex;flex-direction:column;gap:10px}
.row{display:flex;gap:10px;align-items:flex-start}
.dot{flex:0 0 30px;height:30px;border-radius:50%;background:#c9c2ae;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px}
.row.active .dot{background:#c9a227;box-shadow:0 0 0 3px rgba(201,162,39,.18)}
.row.done .dot{background:var(--g)}
.row .t{font-size:13.5px;font-weight:700}.row .s{font-size:11px;color:var(--mu)}
.panel{margin:8px 14px 16px;background:#fff;border:1px solid var(--bd);border-radius:12px;padding:16px}
.panel h2{font-size:15px;margin:0 0 10px;color:#1f2d16}
.f{margin-bottom:12px}.f label{display:block;font-size:12.5px;font-weight:700;margin-bottom:4px}
.f input,.f select{width:100%;padding:11px 12px;border:1px solid var(--bd);border-radius:4px;font-size:14.5px;background:var(--fd);direction:rtl;font-family:inherit}
.f input:focus,.f select:focus{border-color:var(--g);background:#fff;outline:none}
.btn{padding:10px 18px;border-radius:5px;border:none;font-size:13.5px;font-weight:700;cursor:pointer;font-family:inherit;min-width:100px}
.bg{background:var(--g);color:#fff}.bg:hover{background:var(--gd)}
.bgh{background:#fff;border:1px solid #dcd6c4;color:#6b6b6b}
.bgr{background:var(--gr);color:#fff}
.btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
.msg{padding:10px 12px;border-radius:6px;font-size:12.5px;margin:10px 0}
.ok{background:#eaf5e7;color:#2f7c1f;border:1px solid #c9e2c1}
.err{background:#fdecea;color:#a11;border:1px solid #f4c5c0}
.info{background:#eaf2fb;color:#1d4f86;border:1px solid #c7dbf3}
.warn{background:#fff8e5;color:#8a6d1f;border:1px solid #f3e2b3}
.foot{margin-top:auto;background:var(--g);color:#fff;padding:10px 14px;font-size:11.5px;display:flex;justify-content:space-between}
.otp{display:flex;gap:8px;justify-content:center;direction:ltr;margin:14px 0}
.otp input{width:44px;height:52px;text-align:center;font-size:22px;font-weight:700;border:1px solid var(--bd);border-radius:6px;background:var(--fd);outline:none}
.otp input:focus{border-color:var(--g);background:#fff}
.load{position:fixed;inset:0;background:rgba(255,255,255,.92);display:none;align-items:center;justify-content:center;flex-direction:column;z-index:999}
.load.on{display:flex}
.load p{font-size:14px;color:#8a6d1f;font-weight:700}
.radio-pair{display:flex;gap:20px;justify-content:flex-end;margin:10px 0}
.radio-pair label{display:inline-flex;align-items:center;gap:8px;font-size:14px;font-weight:700;cursor:pointer}
.radio-pair input{accent-color:var(--g);width:16px;height:16px}
.us{padding:10px 0;border-bottom:1px solid #f1ede2}
.us .q{font-size:13px;font-weight:600}
.us .o{display:flex;gap:22px;margin-top:4px}
.us .o label{display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:600;cursor:pointer}
.us .o input{accent-color:var(--g)}
.cam{position:relative;background:#000;border-radius:12px;overflow:hidden;margin-top:10px}
.cam video{width:100%;display:block}
.cam .fr{position:absolute;inset:14px;border:3px solid #4e9f3d;border-radius:16px;pointer-events:none}
.rec{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);width:58px;height:58px;border-radius:50%;border:3px solid #fff;background:rgba(200,50,50,.85);cursor:pointer}
.drop{border:2px dashed #c9c2ae;border-radius:10px;padding:26px 14px;text-align:center;background:#fff;cursor:pointer}
.drop .ic{width:44px;height:44px;margin:0 auto 8px;border-radius:10px;background:#eaf5e7;color:#3d8a2e;display:flex;align-items:center;justify-content:center;font-size:22px}
</style>
</head>
<body>
<div class="top"><div class="logo">بنكك</div><div class="brand"><div class="a">بنك الخرطوم</div><div class="e">Bank of Khartoum</div><div class="t">أكبر بنك في السودان</div></div></div>
<div class="bar"><i id="topProgress"></i></div>
<div class="greet"><h1>مرحبا بك في خدمة فتح الحسابات الالكترونية من بنك الخرطوم</h1><p>اتبع الخطوات الخمس لإكمال إنشاء الحساب</p></div>
<div class="step" id="stepper">
  <div class="row" data-step="1"><div class="dot">1</div><div><div class="t">تفاصيل أساسية</div><div class="s">أدخل كافة التفاصيل الخاصة بك</div></div></div>
  <div class="row" data-step="2"><div class="dot">2</div><div><div class="t">OTP</div><div class="s">التحقق من الهاتف/البريد الإلكتروني</div></div></div>
  <div class="row" data-step="3"><div class="dot">3</div><div><div class="t">تحميل إثبات الشخصية</div><div class="s">إثبات الشخصية</div></div></div>
  <div class="row" data-step="4"><div class="dot">4</div><div><div class="t">فيديو مباشر</div><div class="s">التحقق من الوجه</div></div></div>
  <div class="row" data-step="5"><div class="dot">5</div><div><div class="t">استمارة البنك</div><div class="s">أملأ بيانات الاستمارة المطلوبة</div></div></div>
</div>
<div class="panel" id="panel"></div>
<div class="foot"><div>سياسة الخصوصية · سياسة الخصوصية</div><div>BOK 2024 ©</div></div>
<div class="load" id="load"><p id="loadTxt">جارٍ التحميل...</p></div>
<script>
const S={step:1,user:{uid:null,mobile:'',email:''},kycMethod:'nid',nid:'',ocr:null,fvstatus:false,fvconfidence:null,liveness_ok:false,livenessTx:null,streams:null,recorder:null,otpTimer:null,otpSeconds:60,signatureFile:null,livenessBlob:null};
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const show=t=>{$('loadTxt').textContent=t||'جارٍ التحميل...';$('load').classList.add('on')};
const hide=()=>$('load').classList.remove('on');
function setProgress(){$('topProgress').style.width=((S.step-1)/4*100)+'%';document.querySelectorAll('#stepper .row').forEach(r=>{const s=+r.dataset.step;r.classList.toggle('active',s===S.step);r.classList.toggle('done',s<S.step);r.querySelector('.dot').textContent=s<S.step?'✓':String(s)})}
function goPrev(){if(S.streams){S.streams.getTracks().forEach(t=>t.stop());S.streams=null}clearInterval(S.otpTimer);S.step=Math.max(1,S.step-1);render()}

function renderStep1(){$('panel').innerHTML=`
<h2>تفاصيل أساسية</h2>
<div class="f"><label>* رقم الموبايل</label><input id="f_mobile" type="tel" value="${esc(S.user.mobile)}" placeholder="249116043930"></div>
<div class="f"><label>* البريد الإلكتروني</label><input id="f_email" type="email" value="${esc(S.user.email)}" placeholder="name@gmail.com"></div>
<div class="msg" id="m1"></div>
<div class="btns"><button class="btn bg" onclick="doRegister()">التالي</button></div>`}
async function doRegister(){const m=$('m1');m.className='msg';m.textContent='';const mobile=$('f_mobile').value.trim(),email=$('f_email').value.trim();if(!mobile||!email){m.className='msg err';m.textContent='املأ الحقول';return}show('جارٍ التسجيل...');try{const fd=new FormData();fd.append('mobile',mobile);fd.append('email',email);const r=await fetch('/register',{method:'POST',body:fd,credentials:'same-origin'});const t=await r.text();let j=null;try{j=JSON.parse(t)}catch{}if(!r.ok||!j?.ok){m.className='msg err';m.textContent=j?.error||t.slice(0,220);return}S.user={uid:j.UserId,mobile,email};S.step=2;render()}finally{hide()}}

function renderStep2(){$('panel').innerHTML=`
<h2>OTP</h2>
<p style="font-size:12.5px;color:#7b7b7b">تم إرسال رمز التحقق OTP إلى البريد ورقم الموبايل.</p>
<div class="otp" id="otpRow">${Array.from({length:6}).map((_,i)=>`<input type="text" inputmode="numeric" maxlength="1" data-i="${i}" value="0">`).join('')}</div>
<div style="text-align:center;font-size:12px;color:#7b7b7b" id="otpTimer">إعادة إرسال الرمز السري (OTP) 59:59 ثواني متبقية</div>
<div class="msg" id="m2"></div>
<div class="btns"><button class="btn bgh" onclick="goPrev()">خطوة سابقة</button><button class="btn bg" onclick="doOtp()">التالي</button></div>`;
const inputs=[...document.querySelectorAll('#otpRow input')];inputs.forEach((el,i)=>{el.addEventListener('input',()=>{el.value=el.value.replace(/\D/g,'').slice(0,1);if(el.value&&i<5)inputs[i+1].focus()});el.addEventListener('keydown',e=>{if(e.key==='Backspace'&&!el.value&&i>0)inputs[i-1].focus()})});
S.otpSeconds=60;clearInterval(S.otpTimer);S.otpTimer=setInterval(()=>{S.otpSeconds=Math.max(0,S.otpSeconds-1);const mm=String(Math.floor(S.otpSeconds/60)).padStart(2,'0'),ss=String(S.otpSeconds%60).padStart(2,'0');const el=$('otpTimer');if(el)el.textContent=`إعادة إرسال الرمز السري (OTP) ${mm}:${ss} ثواني متبقية`},1000)}
async function doOtp(){const m=$('m2');m.className='msg';m.textContent='';const code=[...document.querySelectorAll('#otpRow input')].map(i=>i.value||'').join('');if(code.length!==6||/\D/.test(code)){m.className='msg err';m.textContent='أدخل 6 أرقام';return}show('جارٍ التحقق...');try{const fd=new FormData();fd.append('otp',code);const r=await fetch('/otp',{method:'POST',body:fd,credentials:'same-origin'});const t=await r.text();let j=null;try{j=JSON.parse(t)}catch{}if(!r.ok||j?.ResultMessage?.status!=='00'){m.className='msg err';m.textContent=j?.error||t.slice(0,220);return}clearInterval(S.otpTimer);S.step=3;render()}finally{hide()}}

function renderStep3(){$('panel').innerHTML=`
<h2>تحميل إثبات الشخصية</h2>
<div class="radio-pair">
  <label><input type="radio" name="kycType" value="nid" ${S.kycMethod==='nid'?'checked':''}> رقم الهوية الوطنية</label>
  <label><input type="radio" name="kycType" value="passport" ${S.kycMethod==='passport'?'checked':''}> الجواز</label>
</div>
<div id="kycBody"></div>
<div class="msg" id="m3"></div>
<div class="btns"><button class="btn bgh" onclick="goPrev()">خطوة سابقة</button><button class="btn bg" onclick="doKyc()">التالي</button></div>`;
document.querySelectorAll('input[name=kycType]').forEach(r=>r.addEventListener('change',()=>{S.kycMethod=r.value;renderKycBody()}));renderKycBody()}
function renderKycBody(){const b=$('kycBody');if(S.kycMethod==='nid'){b.innerHTML=`<div class="f"><label>* رقم الهوية الوطنية</label><input id="f_nid" maxlength="11" inputmode="numeric" value="${esc(S.nid)}" placeholder="رقم الهوية الوطنية"></div>`}else{b.innerHTML=`<div class="f"><label>* صورة الجواز</label><input id="f_passport" type="file" accept="image/*"></div>`}}
async function doKyc(){const m=$('m3');m.className='msg';m.textContent='';if(S.kycMethod==='nid'){const nid=$('f_nid').value.trim();if(!/^\d{11}$/.test(nid)){m.className='msg err';m.textContent='11 رقم مطلوب';return}S.nid=nid;show('جارٍ التحقق...');try{const fd=new FormData();fd.append('national_id',nid);const r=await fetch('/kyc',{method:'POST',body:fd,credentials:'same-origin'});const t=await r.text();let j=null;try{j=JSON.parse(t)}catch{}if(!r.ok||j?.ResultMessage?.status!=='00'){m.className='msg err';m.textContent=j?.error||t.slice(0,220);return}S.ocr=j?.ResultMessage?.result||{};S.step=4;render()}finally{hide()}return}const f=$('f_passport').files[0];if(!f){m.className='msg err';m.textContent='اختر صورة';return}show('جارٍ ضغط ورفع الصورة...');try{const b64=await fileToB64(f,1280,0.85);const fd=new FormData();fd.append('passport_b64',b64);const r=await fetch('/kyc-passport-b64',{method:'POST',body:fd,credentials:'same-origin'});const t=await r.text();let j=null;try{j=JSON.parse(t)}catch{}if(!(r.ok&&j?.ocr?.ResultMessage?.status==='00')){m.className='msg err';m.textContent=j?.error||t.slice(0,220);return}S.ocr=j?.ocr?.ResultMessage?.result||{};S.step=4;render()}finally{hide()}}
function fileToB64(f,maxSide=1280,q=0.85){return new Promise((res,rej)=>{const img=new Image(),u=URL.createObjectURL(f);img.onload=()=>{URL.revokeObjectURL(u);let{width:w,height:h}=img;const sc=Math.min(1,maxSide/Math.max(w,h));const cw=Math.round(w*sc),ch=Math.round(h*sc);const cv=document.createElement('canvas');cv.width=cw;cv.height=ch;cv.getContext('2d').drawImage(img,0,0,cw,ch);res(cv.toDataURL('image/jpeg',q).split(',')[1])};img.onerror=()=>{URL.revokeObjectURL(u);rej(new Error('صورة غير مدعومة'))};img.src=u})}

function renderStep4(){$('panel').innerHTML=`
<h2>فيديو مباشر</h2>
<div id="selfieIntro" style="text-align:center;padding:10px">
  <h3 style="margin:0 0 10px">وقت السيلفي!</h3>
  <p style="font-size:13px;font-weight:700;color:#5c5c5c">استعد</p>
  <div style="text-align:right;max-width:240px;margin:10px auto;font-size:12.5px">
    <div>✓ إضاءة جيدة</div><div>✓ لا زينات: نظارات/قناع/قبعة</div><div>✓ الكاميرا على مستوى العينين</div>
  </div>
  <button class="btn bg" style="width:100%" onclick="startLiveness()">لنبدأ</button>
</div>
<div id="camWrap" style="display:none">
  <div class="cam"><video id="camPrev" autoplay muted playsinline></video><div class="fr"></div><div class="rec" id="recBtn" style="display:none" onclick="stopRec()"></div></div>
  <div class="msg" id="m4"></div>
  <div class="btns"><button class="btn bgh" onclick="goPrev()">خطوة سابقة</button><button class="btn bg" id="btnRec" style="display:none" onclick="startRec()">تسجيل</button></div>
</div>`}
async function startLiveness(){show('جارٍ بدء Liveness...');try{const r=await fetch('/liveness-start',{method:'POST',credentials:'same-origin'});const t=await r.text();let j=null;try{j=JSON.parse(t)}catch{}if(!r.ok||!j?.transactionId){$('selfieIntro').insertAdjacentHTML('beforeend',`<div class="msg err">${esc(j?.error||t.slice(0,200))}</div>`);return}S.livenessTx=j.transactionId;const st=await navigator.mediaDevices.getUserMedia({video:{facingMode:'user',width:{ideal:720},height:{ideal:960}},audio:false});S.streams=st;$('camPrev').srcObject=st;await $('camPrev').play().catch(()=>{});$('selfieIntro').style.display='none';$('camWrap').style.display='block';$('btnRec').style.display='inline-flex'}catch(e){$('selfieIntro').insertAdjacentHTML('beforeend',`<div class="msg err">${esc(e.message)}</div>`)}finally{hide()}}
function startRec(){if(!S.streams)return;$('btnRec').style.display='none';$('recBtn').style.display='block';const chunks=[];try{S.recorder=new MediaRecorder(S.streams,{mimeType:'video/webm;codecs=vp8',videoBitsPerSecond:800000})}catch(e){S.recorder=new MediaRecorder(S.streams)}S.recorder.ondataavailable=e=>{if(e.data.size)chunks.push(e.data)};S.recorder.onstop=async()=>{const blob=new Blob(chunks,{type:'video/webm'});S.livenessBlob=blob;await uploadVideo(blob)};S.recorder.start();setTimeout(stopRec,6000)}
function stopRec(){if(S.recorder?.state==='recording')S.recorder.stop()}
async function uploadVideo(blob){show('جارٍ رفع الفيديو...');try{const r=await fetch('/liveness-video',{method:'POST',body:blob,headers:{'Content-Type':'application/octet-stream'},credentials:'same-origin'});const t=await r.text();let j=null;try{j=JSON.parse(t)}catch{}if(!r.ok){$('m4').className='msg err';$('m4').textContent=j?.error||t.slice(0,200);return}show('جارٍ تحليل Liveness...');await fetch('/liveness-result',{method:'POST',credentials:'same-origin'});show('جارٍ Face Match...');await fetch('/face-match',{method:'POST',credentials:'same-origin'});show('جارٍ جلب النتيجة...');const fr=await fetch('/fetch-result',{method:'POST',credentials:'same-origin'});const fj=await fr.json().catch(()=>({}));S.fvstatus=!!fj.fvstatus;S.fvconfidence=fj.fvconfidence??null;S.liveness_ok=!!fj.liveness_ok;if(fj.raw)S.ocr=fj.raw;if(!S.fvstatus){$('m4').className='msg err';$('m4').textContent=`التحقق من الوجه لم يُقبل (ثقة: ${S.fvconfidence??0})`;$('btnRec').style.display='inline-flex';return}if(S.streams)S.streams.getTracks().forEach(t=>t.stop());S.step=5;render()}finally{hide()}}

function usQ(name,text){return `<div class="us"><div class="q">${esc(text)}</div><div class="o"><label><input type="radio" name="${name}" value="no" checked> لا</label><label><input type="radio" name="${name}" value="yes"> نعم</label></div></div>`}
function renderStep5(){const o=S.ocr||{};const en1=o['SUDANPASSPORT - E_first_name']||'',en2=o['SUDANPASSPORT - E_second_name']||'',en3=o['SUDANPASSPORT - E_third_name']||'',en4=o['SUDANPASSPORT - E_last_name']||'';const doc=o['SUDANPASSPORT - Passport_Num']||o['SUDANPASSPORT - NID_Num']||'';const iss=o['SUDANPASSPORT - ISSUE_DATE']||'',exp=o['SUDANPASSPORT - Expiry_DATE']||'',poi=o['SUDANPASSPORT - POI']||'',nat=o['SUDANPASSPORT - Sudan']||'السودان';
$('panel').innerHTML=`
<h2>استمارة البنك</h2>
<div class="f"><label>مطابقة الوجه: ${S.fvstatus?'100':(S.fvconfidence??0)}</label></div>
<div class="f"><label>* نوع الحساب</label><input value="حساب توفير/ إدخاري" readonly></div>
<div class="f"><label>* الفرع</label><input value="الرميلة" readonly></div>
<div class="f"><label>* تاريخ الاصدار</label><input id="f_issue_date" value="${esc(iss)}" readonly></div>
<div class="f"><label>* تاريخ انتهاء الصلاحية</label><input id="f_expiry_date" value="${esc(exp)}" readonly></div>
<div class="f"><label>* رقم إثبات الهوية</label><input id="f_doc_number" value="${esc(doc)}" readonly></div>
<div class="f"><label>* مكان الإصدار</label><input id="f_issue_place" value="${esc(poi)}" readonly></div>
<div class="f"><label>* الاسم بالانجليزية</label><input id="f_en1" value="${esc(en1)}"></div>
<div class="f"><input id="f_en2" value="${esc(en2)}" placeholder="الثاني"></div>
<div class="f"><input id="f_en3" value="${esc(en3)}" placeholder="الثالث"></div>
<div class="f"><input id="f_en4" value="${esc(en4)}" placeholder="الأخير"></div>
<div class="f"><label>* بلد الاقامة</label><input id="f_nationality" value="${esc(nat)}"></div>
<div class="f"><label>* المستوى التعليمي</label><select id="f_education"><option value="">قم بالاختيار</option><option>ثانوي</option><option>دبلوم</option><option>بكالريوس</option><option>ماجستير</option><option>دكتوراه</option></select></div>
<div class="f"><label>* طبيعة العمل</label><select id="f_employment"><option value="">قم بالاختيار</option><option>موظف</option><option>عامل حر</option><option>تاجر</option><option>طالب</option><option>غير موظف</option></select></div>
<div class="f"><label>* مصدر الدخل الاساسي</label><select id="f_income_source"><option value="">قم بالاختيار</option><option>الراتب</option><option>تجارة</option><option>تحويلات</option><option>زراعة</option><option>أخرى</option></select></div>
<div class="f"><label>مصدر دخل إضافي</label><input id="f_additional_income" placeholder="أدخل مصدر دخل إضافي"></div>
<div class="f"><label>* الدخل الشهري</label><input id="f_monthly_income" type="number" placeholder="أدخل الدخل الشهري"></div>
${usQ('us_pol','هل تشغل حالياً أو أي وقت سابق أي منصب سياسي حي أو كنت البك أي مهام عامة في أي دولة؟')}
${usQ('us_rel','هل لديك أقارب من الدرجة الأولى يشغلون منصباً سياسياً')}
${usQ('us_cit','هل أنت مواطن أمريكي أو تحمل بطاقة إقامة دائمة؟')}
${usQ('us_born','هل أنت مولود في الولايات المتحدة')}
${usQ('us_address','هل لديك عنوان في الولايات المتحدة')}
${usQ('us_phone','هل لديك رقم هاتف في الولايات المتحدة؟')}
${usQ('us_transfer','هل أصدرت تعليمات لتحويل أموال إلى الولايات المتحدة')}
${usQ('us_poa','هل لديك توكيل لشخص مقيم في الولايات المتحدة؟')}
<div class="f"><label>التوقيع</label><div class="drop" onclick="$('f_sig').click()"><div class="ic">⬆</div><div>اسحب الملفات للتحميل</div><div style="font-size:11.5px;color:#7b7b7b;margin-top:6px">قم بالتوقيع 3 مرات على ورقة بيضاء</div><button type="button" class="btn bgr" style="margin-top:8px" onclick="event.stopPropagation();$('f_sig').click()">اختر الملف</button></div></div>
<input id="f_sig" type="file" accept="image/*,application/pdf" style="display:none" onchange="onSig(event)">
<div class="msg" id="m5"></div>
<div class="btns" style="justify-content:space-between"><button class="btn bgh" onclick="goPrev()">خطوة سابقة</button><button class="btn bg" onclick="doCreate()">إرسال</button></div>`}
function onSig(e){const f=e.target.files[0];if(f)S.signatureFile=f}
async function doCreate(){const m=$('m5');m.className='msg';m.textContent='';if(!S.signatureFile){m.className='msg err';m.textContent='ارفع صورة التوقيع';return}show('جارٍ إرسال البيانات...');try{const fd=new FormData();const map={issue_date:'f_issue_date',expiry_date:'f_expiry_date',doc_number:'f_doc_number',issue_place:'f_issue_place',en1:'f_en1',en2:'f_en2',en3:'f_en3',en4:'f_en4',nationality:'f_nationality',education:'f_education',employment:'f_employment',income_source:'f_income_source',additional_income:'f_additional_income',monthly_income:'f_monthly_income'};Object.entries(map).forEach(([k,id])=>{const el=$(id);if(el&&el.value)fd.append(k,el.value)});document.querySelectorAll('input[type=radio]:checked').forEach(r=>fd.append(r.name,r.value));fd.append('signature',S.signatureFile);const r1=await fetch('/submit-details',{method:'POST',body:fd,credentials:'same-origin'});if(!r1.ok){m.className='msg err';m.textContent='فشل حفظ البيانات';return}const r2=await fetch('/create-customer-account',{method:'POST',credentials:'same-origin'});const t2=await r2.text();let j2=null;try{j2=JSON.parse(t2)}catch{}if(!r2.ok){m.className='msg err';m.textContent=j2?.error||j2?.ResultMessage?.message||t2.slice(0,220);return}m.className='msg ok';m.textContent='تم إنشاء الحساب بنجاح!'}finally{hide()}}

function render(){setProgress();if(S.step===1)renderStep1();else if(S.step===2)renderStep2();else if(S.step===3)renderStep3();else if(S.step===4)renderStep4();else renderStep5();window.scrollTo({top:0,behavior:'smooth'})}
render();
</script>
</body></html>"""

@app.route("/")
@app.route("/ui")
def index():
    return Response(_INDEX_HTML, mimetype="text/html; charset=utf-8")