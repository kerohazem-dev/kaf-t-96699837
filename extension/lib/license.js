// Offline activation codes: Ed25519-signed, duration in days. Only the PUBLIC key lives here.
(function (g) {
  const SERVER = (typeof globalThis !== 'undefined' && globalThis.KAF_SERVER) || 'https://kaf-license.kerohazem405.workers.dev';
  const GRACE = 3 * 86400000, EVERY = 6 * 3600000;
  const PUB = 'u6waf5hiPBeQ9p2Gs94ufGj78R7w4BsZ3V9SjRDbcWA';
  const EPOCH = Date.UTC(2026, 0, 1);
  const FOREVER = 253402300000000;
  const A = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  function b32dec(s) {
    s = s.toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
    let bits = 0, v = 0; const out = [];
    for (const ch of s) { const i = A.indexOf(ch); if (i < 0) return null; v = (v << 5) | i; bits += 5; if (bits >= 8) { bits -= 8; out.push((v >> bits) & 255); v &= (1 << bits) - 1; } }
    return Uint8Array.from(out);
  }
  async function verifyCode(code) {
    const raw = b32dec(String(code || '').replace(/^KAF1?[-\s]*/i, ''));
    if (!raw || raw.length !== 75 || raw[0] !== 1) return { ok: false, err: 'الكود غير صحيح' };
    const msg = raw.slice(0, 11), sig = raw.slice(11);
    let ok = false;
    try {
      const key = await crypto.subtle.importKey('raw', b64u(PUB), { name: 'Ed25519' }, false, ['verify']);
      ok = await crypto.subtle.verify({ name: 'Ed25519' }, key, sig, new Uint8Array([75, 65, 70, 49, ...msg]));
    } catch (e) { return { ok: false, err: 'المتصفح ده مش بيدعم التحقق (حدّث كروم)' }; }
    if (!ok) return { ok: false, err: 'الكود غير صحيح' };
    const id = [...raw.slice(1, 5)].map((x) => x.toString(16).padStart(2, '0')).join('');
    const hrs = ((raw[5] << 24) | (raw[6] << 16) | (raw[7] << 8) | raw[8]) >>> 0; const rb = (raw[9] << 8) | raw[10];
    if (!hrs) return { ok: false, err: 'الكود غير صحيح' };
    return { ok: true, id, hours: hrs, life: hrs === 0xffffffff, redeemBy: rb ? EPOCH + rb * 86400000 : 0 };
  }
  async function getLic() { return (await chrome.storage.local.get('lic')).lic || null; }
  async function status() {
    const lic = await getLic(); const now = Date.now();
    if (!lic || !lic.exp) return { ok: false, reason: 'none', msg: 'الإضافة مقفولة. ادخل كود التفعيل.' };
    if (lic.seen && now < lic.seen - 10 * 60000) return { ok: false, reason: 'clock', msg: 'ساعة الجهاز اتغيّرت للخلف. صحّح الوقت أو ادخل كود جديد.', lic };
    if (lic.srv && lic.srv.status && lic.srv.status !== 'active') return { ok: false, reason: lic.srv.status, msg: lic.srv.status === 'revoked' ? 'الكود ده اتلغى من الأدمن. ادخل كود جديد.' : 'الكود ده موقوف مؤقتاً من الأدمن.', lic };
    if (lic.srv && lic.srv.sid && now - (lic.srv.ok || 0) > GRACE) return { ok: false, reason: 'offline', msg: 'لازم النت يتوصّل مرة عشان نتأكد من الكود (عدّت 3 أيام من غير تحقق).', lic };
    if (now >= lic.exp) return { ok: false, reason: 'expired', msg: 'انتهت صلاحية الكود. ادخل كود جديد.', lic };
    if (now - (lic.seen || 0) > 60000) { lic.seen = Math.max(now, lic.seen || 0); await chrome.storage.local.set({ lic }); }
    const left = lic.exp - now; return { ok: true, lic, left, life: lic.exp >= FOREVER, daysLeft: Math.ceil(left / 86400000), label: lic.exp >= FOREVER ? 'مدى الحياة' : left < 86400000 * 2 ? 'باقي ' + Math.max(1, Math.ceil(left / 3600000)) + ' ساعة' : 'باقي ' + Math.ceil(left / 86400000) + ' يوم' };
  }
  async function post(path, body) {
    const c = new AbortController(); const t = setTimeout(() => c.abort(), 10000);
    try { const r = await fetch(SERVER + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: c.signal }); return await r.json(); } catch (e) { return null; } finally { clearTimeout(t); }
  }
  async function inst() { let i = (await chrome.storage.local.get('inst')).inst; if (!i) { i = [...crypto.getRandomValues(new Uint8Array(16))].map((x) => x.toString(16).padStart(2, '0')).join(''); await chrome.storage.local.set({ inst: i }); } return i; }
  async function activate(code) {
    code = String(code || '').trim(); const now = Date.now(); const ks = /^KS[-\s]/i.test(code);
    let v = null;
    if (!ks) { v = await verifyCode(code); if (!v.ok) return v; }
    const lic = (await getLic()) || { used: [] };
    if (v && lic.used && lic.used.includes(v.id)) return { ok: false, err: 'الكود ده اتستخدم قبل كده على الجهاز ده' };
    if (v && v.redeemBy && now > v.redeemBy + 86400000) return { ok: false, err: 'الكود ده انتهت مهلة استخدامه' };
    const sv = await post('/api/activate', { code, inst: await inst() });
    if (ks && !sv) return { ok: false, err: 'الكود ده محتاج نت عشان يتفعّل' };
    if (sv && sv.ok === false) return { ok: false, err: sv.err || 'السيرفر رفض الكود' };
    if (ks && !sv.ok) return { ok: false, err: 'الكود غير صحيح' };
    const base = lic.exp && lic.exp > now && !(lic.seen && now < lic.seen - 600000) ? lic.exp : now;
    const life = ks ? !!sv.life : (v.life || (lic.life && !!lic.exp));
    let exp;
    if (ks) exp = life ? FOREVER : (sv.exp || now);
    else exp = life ? FOREVER : Math.min(FOREVER, base + v.hours * 3600000);
    const n = { used: v ? [...(lic.used || []), v.id] : (lic.used || []), exp, seen: now, act: now, life: !!life };
    if (sv && sv.ok && sv.id) n.srv = { sid: sv.id, status: 'active', ok: now, chk: now };
    else if (lic.srv) n.srv = lic.srv;
    if (n.life) n.exp = FOREVER;
    await chrome.storage.local.set({ lic: n }); return { ok: true, hours: v ? v.hours : 0, life: n.life, lic: n, online: !!sv };
  }
  async function sync(force) {
    const lic = await getLic(); if (!lic || !lic.srv || !lic.srv.sid) return { ok: true, skipped: true };
    const now = Date.now(); if (!force && now - (lic.srv.chk || 0) < EVERY) return { ok: true, skipped: true };
    const r = await post('/api/check', { id: lic.srv.sid, inst: await inst() }); if (!r) return { ok: false, offline: true };
    lic.srv.chk = now;
    if (r.status === 'unknown') { /* server doesn't know this install: keep local state */ lic.srv.ok = now; }
    else { lic.srv.status = r.status; lic.srv.ok = now; if (r.status === 'active') { if (r.life) { lic.exp = FOREVER; lic.life = true; } else if (r.exp) lic.exp = r.exp; } }
    if (r.now && r.now > (lic.seen || 0)) lic.seen = Math.min(r.now, Date.now() + 86400000);
    await chrome.storage.local.set({ lic }); return { ok: true, status: r.status };
  }
  g.KLicense = { status, activate, verifyCode, sync };
})(typeof window !== 'undefined' ? window : globalThis);
