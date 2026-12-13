// dela. push — напоминания, когда приложение закрыто.
// Хранилище: KV (binding DELA). Крон: каждую минуту.
const ORIGINS = ['https://karinakaramel.github.io'];
const SUBJECT = 'https://karinakaramel.github.io/dela/';
const enc = new TextEncoder();
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const cat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of a) { out.set(x, o); o += x.length; } return out; };

export async function vapidKeys(env) {
  let v = await env.DELA.get('vapid', 'json');
  if (!v) {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    v = { jwk: await crypto.subtle.exportKey('jwk', kp.privateKey), pub: b64u(await crypto.subtle.exportKey('raw', kp.publicKey)) };
    await env.DELA.put('vapid', JSON.stringify(v));
  }
  return v;
}
async function vapidHeader(endpoint, v) {
  const aud = new URL(endpoint).origin;
  const h = b64u(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const p = b64u(enc.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJECT })));
  const key = await crypto.subtle.importKey('jwk', v.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + p));
  return `vapid t=${h}.${p}.${b64u(sig)}, k=${v.pub}`;
}
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
// RFC 8291 (aes128gcm)
export async function encryptPayload(sub, text) {
  const uaPub = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const uaKey = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(auth, secret, cat(enc.encode('WebPush: info\0'), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(enc.encode(text), new Uint8Array([2]))));
  const head = new Uint8Array(21); head.set(salt); new DataView(head.buffer).setUint32(16, 4096); head[20] = 65;
  return cat(head, asPub, ct);
}
async function sendPush(env, sub, data) {
  const v = await vapidKeys(env);
  const body = await encryptPayload(sub, JSON.stringify(data));
  return fetch(sub.endpoint, { method: 'POST', body, headers: { Authorization: await vapidHeader(sub.endpoint, v), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '3600', Urgency: 'high' } });
}
const okId = id => typeof id === 'string' && /^[a-z0-9]{16,64}$/.test(id);
function cors(req) {
  const o = req.headers.get('Origin');
  return { 'Access-Control-Allow-Origin': ORIGINS.includes(o) ? o : ORIGINS[0], 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'content-type', Vary: 'Origin' };
}
const json = (x, h, s = 200) => new Response(JSON.stringify(x), { status: s, headers: { ...h, 'Content-Type': 'application/json' } });
async function users(env) { return (await env.DELA.get('users', 'json')) || []; }

export default {
  async fetch(req, env) {
    const h = cors(req), url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: h });
    if (url.pathname === '/vapid') return json({ key: (await vapidKeys(env)).pub }, h);
    if (req.method !== 'POST') return json({ ok: true, app: 'dela-push' }, h);
    if (!ORIGINS.includes(req.headers.get('Origin'))) return json({ error: 'origin' }, h, 403);
    const raw = await req.text(); if (raw.length > 100000) return json({ error: 'too big' }, h, 413);
    let b; try { b = JSON.parse(raw); } catch (e) { return json({ error: 'json' }, h, 400); }
    if (!okId(b.id)) return json({ error: 'id' }, h, 400);
    const key = 'u:' + b.id;
    if (url.pathname === '/unsub') {
      await env.DELA.delete(key); const u = await users(env); if (u.includes(b.id)) await env.DELA.put('users', JSON.stringify(u.filter(x => x !== b.id)));
      return json({ ok: true }, h);
    }
    if (url.pathname === '/sync') {
      const sub = b.sub;
      if (!sub || typeof sub.endpoint !== 'string' || !/^https:\/\//.test(sub.endpoint) || !sub.keys?.p256dh || !sub.keys?.auth) return json({ error: 'sub' }, h, 400);
      const now = Date.now();
      const items = (Array.isArray(b.items) ? b.items : []).filter(i => typeof i.at === 'number' && i.at > now - 60000 && i.at < now + 15 * 864e5).slice(0, 600)
        .map(i => ({ at: i.at, t: String(i.t || '').slice(0, 120), b: String(i.b || '').slice(0, 200), g: String(i.g || '').slice(0, 80) }));
      await env.DELA.put(key, JSON.stringify({ sub: { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, items, at: now }));
      const u = await users(env); if (!u.includes(b.id)) { u.push(b.id); await env.DELA.put('users', JSON.stringify(u.slice(-50))); }
      return json({ ok: true, n: items.length }, h);
    }
    if (url.pathname === '/test') {
      const d = await env.DELA.get(key, 'json'); if (!d) return json({ error: 'not found' }, h, 404);
      const r = await sendPush(env, d.sub, { t: '🔔 dela.', b: 'Push-уведомления работают!', g: 'test' });
      return json({ ok: r.ok, status: r.status }, h, r.ok ? 200 : 502);
    }
    return json({ error: 'not found' }, h, 404);
  },
  async scheduled(ev, env) {
    const now = ev.scheduledTime, from = now - 60000;
    for (const id of await users(env)) {
      const d = await env.DELA.get('u:' + id, 'json'); if (!d) continue;
      const due = d.items.filter(i => i.at > from && i.at <= now + 5000);
      for (const i of due) {
        const r = await sendPush(env, d.sub, i);
        if (r.status === 404 || r.status === 410) { await env.DELA.delete('u:' + id); break; }
      }
    }
  },
};
