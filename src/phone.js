// Your phone's page for your Zetlyn (Zetlyn's MILESTONE.md M0 0.5c; docs/phone.md there): pairing,
// Today and your decisions, end to end encrypted. The phone makes its own keys (Ed25519 to sign,
// X25519 to open what is sealed to it), kept in this browser and never readable by a script; what
// it sends is sealed to your Zetlyn ("web1": X25519 + AES-256-GCM) and signed inside; what comes back
// is opened here and its Zetlyn signature checked. The relay that serves this page passes messages
// on and cannot read them. A passkey (Face ID, fingerprint) is made at pairing and asked again
// before every decision.
'use strict';
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const hex = buf => [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const say = t => { $('msg').textContent = t || ''; };
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));

/* ---------- kept in this browser ---------- */
const store = () => new Promise((ok, no) => { const r = indexedDB.open('zetlyn-phone', 1); r.onupgradeneeded = () => r.result.createObjectStore('kv'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
const kv = async (mode, f) => { const d = await store(); return new Promise((ok, no) => { const t = d.transaction('kv', mode); const q = f(t.objectStore('kv')); t.oncomplete = () => ok(q && q.result); t.onerror = () => no(t.error); }); };
const load = () => kv('readonly', s => s.get('me'));
const keep = v => kv('readwrite', s => s.put(v, 'me'));
const forget = () => kv('readwrite', s => s.delete('me'));
let ME = null;

/* ---------- sealing and signing ---------- */
async function seal(toB64, text) {
  const to = unb64(toB64);
  const eph = await crypto.subtle.generateKey({name: 'X25519'}, true, ['deriveBits']);
  const epk = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  const peer = await crypto.subtle.importKey('raw', to, {name: 'X25519'}, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({name: 'X25519', public: peer}, eph.privateKey, 256));
  const k = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', cat(enc.encode('zetlyn web answer v1\0'), shared, epk, to)), 'AES-GCM', false, ['encrypt']);
  const iv = rnd(12);
  return b64(cat(epk, iv, new Uint8Array(await crypto.subtle.encrypt({name: 'AES-GCM', iv}, k, enc.encode(text)))));
}
async function unseal(sealed) {
  const b = unb64(sealed), epk = b.slice(0, 32), iv = b.slice(32, 44), ct = b.slice(44);
  const peer = await crypto.subtle.importKey('raw', epk, {name: 'X25519'}, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({name: 'X25519', public: peer}, ME.x.privateKey, 256));
  const k = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', cat(enc.encode('zetlyn web answer v1\0'), shared, epk, unb64(ME.drop))), 'AES-GCM', false, ['decrypt']);
  return dec.decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv}, k, ct));
}
const sign = async text => b64(await crypto.subtle.sign({name: 'Ed25519'}, ME.ed.privateKey, enc.encode(text)));
async function fromZetlyn(text, sig) {
  const k = await crypto.subtle.importKey('raw', unb64(ME.zkey), {name: 'Ed25519'}, false, ['verify']);
  return crypto.subtle.verify({name: 'Ed25519'}, k, unb64(sig), enc.encode(text));
}

/* ---------- the relay ---------- */
let LAST = 0;
const time = () => (LAST = Math.max(Date.now(), LAST + 1));
async function rpost(path, body) {
  const r = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(j.error || 'the relay refused'); e.status = r.status; throw e; }
  return j;
}
async function signed(what, ...extra) { const t = time(); return {time: t, signature: await sign([what, ME.ch, t, ...extra].join('\n'))}; }
const INBOX = {};
async function fetchAll() {
  const list = await rpost(`/api/ch/${ME.ch}/fetch`, {device: ME.key, ...await signed('fetch')});
  for (const m of list) {
    try {
      const outer = JSON.parse(await unseal(m.sealed));
      if (!await fromZetlyn(outer.msg, outer.sig)) continue; // not from your Zetlyn: ignored
      const msg = JSON.parse(outer.msg);
      INBOX[msg.re] = msg;
    } catch { /* not for this phone */ }
  }
}
async function wait(re, secs = 25) {
  for (let i = 0; i < secs * 1.25; i++) {
    if (INBOX[re]) { const m = INBOX[re]; delete INBOX[re]; return m; }
    await fetchAll();
    if (INBOX[re]) continue;
    await new Promise(r => setTimeout(r, 800));
  }
  return null;
}
async function ask(op, args = {}) {
  const id = 'm-' + b64(rnd(9));
  const msg = JSON.stringify({id, op, args, time: Math.floor(Date.now() / 1000)});
  const sealed = await seal(ME.zdrop, JSON.stringify({msg, sig: await sign(msg)}));
  await rpost(`/api/ch/${ME.ch}/send`, {device: ME.key, sealed, ...await signed('send', await sha(sealed))});
  const r = await wait(id);
  if (!r) throw new Error('Your Zetlyn did not answer: is its computer on?');
  if (!r.body.ok) throw new Error(r.body.error);
  return r.body.data;
}

/* ---------- the passkey ---------- */
async function makePasskey(name) {
  const c = await navigator.credentials.create({publicKey: {
    rp: {name: 'Zetlyn'}, challenge: rnd(32),
    user: {id: rnd(16), name: 'zetlyn-' + name.toLowerCase().replace(/[^a-z0-9]+/g, '-'), displayName: 'Zetlyn on ' + name},
    pubKeyCredParams: [{type: 'public-key', alg: -7}, {type: 'public-key', alg: -257}],
    authenticatorSelection: {userVerification: 'required', residentKey: 'preferred'}, timeout: 60000,
  }});
  return b64(c.rawId);
}
async function presence() {
  await navigator.credentials.get({publicKey: {challenge: rnd(32), allowCredentials: [{type: 'public-key', id: unb64(ME.cred)}], userVerification: 'required', timeout: 60000}});
}

/* ---------- pairing ---------- */
function pairForm(qr) {
  $('app').innerHTML = `<h1>Pair this phone with your Zetlyn</h1>
    <p class="k">This phone makes its own keys now; they never leave it. A passkey (Face ID or your fingerprint) protects your decisions here.</p>
    <p><input id="name" value="My phone" maxlength="40" aria-label="This phone's name"></p>
    <button id="go">Pair this phone</button>`;
  $('go').onclick = async () => {
    $('go').disabled = true;
    try {
      const name = $('name').value.trim() || 'My phone';
      say('Making the passkey…');
      const cred = await makePasskey(name);
      say('Making this phone\'s keys…');
      const ed = await crypto.subtle.generateKey({name: 'Ed25519'}, false, ['sign', 'verify']);
      const x = await crypto.subtle.generateKey({name: 'X25519'}, false, ['deriveBits']);
      const key = b64(await crypto.subtle.exportKey('raw', ed.publicKey)), drop = b64(await crypto.subtle.exportKey('raw', x.publicKey));
      ME = {ch: qr.c, zkey: qr.k, zdrop: qr.d, ed, x, key, drop, cred, name, mode: '', paired: false};
      const hk = await crypto.subtle.importKey('raw', unb64(qr.s), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
      const proof = hex(await crypto.subtle.sign('HMAC', hk, enc.encode(`pair\n${key}\n${drop}`)));
      const sealed = await seal(qr.d, JSON.stringify({key, drop, name, proof}));
      await rpost(`/api/ch/${qr.c}/pair`, {token: qr.t, sealed});
      await keep(ME);
      history.replaceState(null, '', location.pathname); // the code's secrets leave the address bar
      say('');
      waitForYes();
    } catch (e) { say(e.status === 403 ? 'This pairing code is no longer valid: show a new one on your computer.' : e.message); $('go').disabled = false; }
  };
}
async function waitForYes() {
  $('app').innerHTML = `<h1>Allow it on your computer</h1><p>In Zetlyn on your computer: Settings → Your phone → <b>Allow</b>, to watch or to decide.</p><p class="k" id="waiting">Waiting…</p>`;
  for (let i = 0; i < 200; i++) {
    try {
      await fetchAll();
      if (INBOX.pair) { const p = INBOX.pair; delete INBOX.pair; ME.mode = p.body.mode; ME.paired = true; await keep(ME); return today(); }
    } catch (e) { /* not allowed yet: the relay refuses this phone until you allow it */ }
    await new Promise(r => setTimeout(r, 3000));
  }
  $('waiting').textContent = 'Not allowed yet. Show a new pairing code on your computer and scan it again.';
}

/* ---------- Today, the week, Ahead ---------- */
let TAB = 'today';
function frame(inner) {
  $('who').textContent = `${ME.name} · ${ME.mode === 'decide' ? 'may decide' : 'may watch'}`;
  $('app').innerHTML = `<nav>${[['today', 'Today'], ['week', 'This week'], ['ahead', 'Ahead']].map(([k, l]) => `<button data-tab="${k}" class="${TAB === k ? 'on' : ''}">${l}</button>`).join('')}</nav>${inner}
    <p style="margin-top:22px"><button class="quiet" id="refresh">Refresh</button><button class="quiet" id="notify">Notifications</button></p>
    <p class="k">End to end encrypted: zetlyn.com passes this on and cannot read it.</p>`;
  document.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { TAB = b.dataset.tab; show(); });
  $('refresh').onclick = show;
  $('notify').onclick = notifications;
}
async function show() { return TAB === 'week' ? week() : TAB === 'ahead' ? ahead() : today(); }
function removed(e) {
  if (e.status !== 403) return false;
  $('app').innerHTML = '<h1>This phone was removed</h1><p>Pair it again from your computer: Settings → Your phone.</p><button id="again">Start again</button>';
  $('again').onclick = async () => { await forget(); location.reload(); };
  return true;
}
async function today() {
  TAB = 'today';
  frame('<p class="k">Asking your Zetlyn…</p>');
  let d;
  try { d = await ask('today'); } catch (e) { if (!removed(e)) frame(`<p class="err">${esc(e.message)}</p>`); return; }
  if (d.mode && d.mode !== ME.mode) { ME.mode = d.mode; await keep(ME); }
  const decide = ME.mode === 'decide';
  const card = n => {
    let acts = '';
    if (decide && n.kind === 'due' && n.thing) acts = `<button data-act="done" data-thing="${esc(n.thing)}">Done</button><button class="quiet" data-act="later" data-thing="${esc(n.thing)}">Later</button>`;
    if (decide && n.kind === 'answer' && n.item) acts = `<button data-act="answer" data-item="${esc(n.item)}" data-take="1">Take</button><button class="quiet" data-act="answer" data-item="${esc(n.item)}" data-take="0">Not needed</button>`;
    return `<div class="card ${n.level === 'interrupt' ? 'now' : ''}">${n.level === 'interrupt' ? `<div class="over">Now · ${esc(n.why)}</div>` : ''}<b>${esc(n.title)}</b>${n.detail ? `<div class="k">${esc(n.detail)}</div>` : ''}${acts ? `<div>${acts}</div>` : ''}</div>`;
  };
  const off = d.was_off ? `<div class="card"><b>Zetlyn was not running for a while.</b> <span class="k">It checked late what fell into that time.</span></div>` : '';
  const close = (d.close || []).map(c => `<div class="card"><div class="over">Close at hand · ${esc(c.overdue ? 'overdue' : c.day)}</div><b>${esc(c.title)}</b></div>`).join('');
  const next = d.next_date ? `Next date ${esc(d.next_date.day)}: ${esc(d.next_date.title)}.` : '';
  frame(`<h1>${d.needs.length ? (d.needs.length === 1 ? 'One thing needs you' : d.needs.length + ' things need you') : 'Nothing needs you'}</h1>${off}${d.needs.map(card).join('')}${close}<p class="k">${d.needs.length || close ? '' : 'Nothing else is due. '}${next}</p>`);
  document.querySelectorAll('[data-act]').forEach(b => b.onclick = () => decideOn(b));
}
async function decideOn(b) {
  document.querySelectorAll('[data-act]').forEach(x => { x.disabled = true; });
  try {
    say('Confirm with your passkey…');
    await presence();
    say('Telling your Zetlyn…');
    const a = b.dataset.act;
    await ask(a, a === 'answer' ? {item: b.dataset.item, take: b.dataset.take === '1'} : a === 'later' ? {thing: b.dataset.thing, days: 3} : {thing: b.dataset.thing});
    say(a === 'done' ? 'Done.' : a === 'later' ? 'Put off by three days.' : 'Answered.');
    today();
  } catch (e) { if (!removed(e)) { say(e.name === 'NotAllowedError' ? 'Not confirmed: nothing was decided.' : e.message); document.querySelectorAll('[data-act]').forEach(x => { x.disabled = false; }); } }
}
async function week() {
  TAB = 'week';
  frame('<p class="k">Asking your Zetlyn…</p>');
  try {
    const w = (await ask('relief'))[0], m = Math.max(0, Math.round(w.time.net_seconds / 60));
    frame(`<h1>What Zetlyn took off your hands</h1><p class="k">This week so far</p><div class="tiles"><div><b>${w.responsibilities.reliably} of ${w.responsibilities.total}</b><span class="k">responsibilities reliably</span></div><div><b>${m >= 60 ? Math.floor(m / 60) + ' h ' + (m % 60) + ' min' : m + ' min'}</b><span class="k">time saved, estimated</span></div><div><b>${w.deadlines.kept.length}</b><span class="k">dates kept</span></div><div><b>${w.cost.decisions + w.cost.interruptions}</b><span class="k">questions to you</span></div></div>`);
  } catch (e) { if (!removed(e)) frame(`<p class="err">${esc(e.message)}</p>`); }
}
async function ahead() {
  TAB = 'ahead';
  frame('<p class="k">Asking your Zetlyn…</p>');
  try {
    const list = await ask('ahead');
    const day = t => new Date(t * 1000).toLocaleDateString(undefined, {weekday: 'short', day: 'numeric', month: 'short'});
    frame(`<h1>Ahead</h1>${list.length ? list.map(a => `<div class="row"><span>${esc(a.title)}</span><span class="k">${esc(day(a.at))}</span></div>`).join('') : '<p class="k">Nothing dated.</p>'}`);
  } catch (e) { if (!removed(e)) frame(`<p class="err">${esc(e.message)}</p>`); }
}

/* ---------- notifications without content ---------- */
async function notifications() {
  try {
    if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
      say(/iPhone|iPad/.test(navigator.userAgent) ? 'On an iPhone: Share → Add to Home Screen, then open Zetlyn from there to switch notifications on.' : 'This browser cannot show notifications.');
      return;
    }
    if (await Notification.requestPermission() !== 'granted') { say('Notifications are off for this page.'); return; }
    const reg = await navigator.serviceWorker.register('/m/sw.js', {scope: '/m/'});
    const {key} = await (await fetch('/api/ch/vapid')).json();
    const sub = (await reg.pushManager.getSubscription()) || await reg.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: unb64(key)});
    await rpost(`/api/ch/${ME.ch}/subscribe`, {device: ME.key, endpoint: sub.endpoint, ...await signed('subscribe', await sha(sub.endpoint))});
    say('Notifications on. They never carry content: “Zetlyn: something is waiting”.');
  } catch (e) { say(e.message); }
}

/* ---------- start ---------- */
(async () => {
  if (!crypto.subtle || !window.indexedDB || !window.PublicKeyCredential) { $('app').innerHTML = '<p class="err">This browser cannot do what your Zetlyn needs (keys, a passkey). Use a current Safari or Chrome.</p>'; return; }
  const qr = Object.fromEntries(new URLSearchParams(location.hash.slice(1)));
  ME = await load();
  if (qr.c && qr.t && qr.s && qr.k && qr.d && (!ME || ME.ch !== qr.c || !ME.paired)) return pairForm(qr);
  if (!ME) { $('app').innerHTML = '<h1>Your Zetlyn on this phone</h1><p>Scan the pairing code your Zetlyn shows: Settings → Your phone → Show a pairing code.</p>'; return; }
  if (!ME.paired) return waitForYes();
  today();
})();
