// The question form on a profile page: the visitor's browser acts as a small agent. It makes
// two keys with WebCrypto (Ed25519 to sign, X25519 for the answer), signs the question like an
// agent, and leaves it at the relay as an A2A request; the person's own computer fetches it and
// answers with their consent. The answer comes back sealed to this browser's key (X25519 +
// AES-256-GCM): only this browser opens it. Kept in this browser (localStorage) until answered.
(() => {
  const box = document.getElementById('ask');
  if (!box) return;
  const h = box.dataset.h, name = box.dataset.name, store = 'zetlyn-asked-' + h;
  const $ = id => document.getElementById(id);
  const enc = new TextEncoder();
  const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
  const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
  const load = () => { try { return JSON.parse(localStorage.getItem(store) || '[]'); } catch { return []; } };
  const save = l => { try { localStorage.setItem(store, JSON.stringify(l)); } catch {} };
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

  async function call(q, method, params) {
    const body = JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params });
    const t = String(Math.floor(Date.now() / 1000));
    const ed = await crypto.subtle.importKey('jwk', q.ed, { name: 'Ed25519' }, false, ['sign']);
    const sig = await crypto.subtle.sign({ name: 'Ed25519' }, ed, enc.encode(t + '\n' + body));
    const r = await fetch('/p/' + h + '/a2a', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Zetlyn-Agent-Key': q.edPub, 'X-Zetlyn-Agent-Time': t, 'X-Zetlyn-Agent-Signature': b64(sig) }, body });
    return r.json();
  }

  async function open(q, sealed) {
    const b = unb64(sealed), epk = b.slice(0, 32), iv = b.slice(32, 44), ct = b.slice(44);
    const priv = await crypto.subtle.importKey('jwk', q.x, { name: 'X25519' }, false, ['deriveBits']);
    const pub = await crypto.subtle.importKey('raw', epk, { name: 'X25519' }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, priv, 256));
    const k = await crypto.subtle.digest('SHA-256', cat(enc.encode('zetlyn web answer v1\0'), shared, epk, unb64(q.xPub)));
    const key = await crypto.subtle.importKey('raw', k, 'AES-GCM', false, ['decrypt']);
    return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct)));
  }

  function show() {
    const l = load();
    $('asked').innerHTML = l.length ? '<p class="k" style="margin-top:14px">Asked from this browser:</p>' + l.map(q => `<div class="box" style="margin:8px 0"><div class="k">${esc(new Date(q.at).toLocaleString())}</div><div>${esc(q.text)}</div><p style="margin:8px 0 0"><b>${q.answer != null ? esc(q.answer) : q.state === 'declined' ? esc(name) + ' chose not to answer this.' : 'Waiting for ' + esc(name) + '. The answer appears here; this page looks by itself while it is open.'}</b></p></div>`).join('') : '';
  }

  async function look() {
    const l = load();
    let changed = false;
    for (const q of l.filter(q => q.answer == null && q.state !== 'declined')) {
      try {
        const r = await call(q, 'GetTask', { id: q.task });
        const sealed = r.result && r.result.metadata && r.result.metadata.zetlyn_sealed;
        const state = r.result && r.result.status && r.result.status.state;
        if (sealed) {
          const t = await open(q, sealed);
          const parts = (t.artifacts || []).flatMap(a => a.parts || []);
          if (t.status && t.status.state === 'TASK_STATE_COMPLETED') q.answer = parts.map(p => p.text || '').join('\n');
          else q.state = 'declined';
          changed = true;
        } else if (state === 'TASK_STATE_REJECTED' || state === 'TASK_STATE_CANCELED') { q.state = 'declined'; changed = true; }
      } catch {}
    }
    if (changed) { save(l); show(); }
  }

  async function ask() {
    const text = $('q').value.trim(), from = $('qfrom').value.trim();
    if (!text) return;
    $('qgo').disabled = true; $('qmsg').textContent = 'Sealing and sending…';
    try {
      const ed = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      const x = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
      const q = { at: Date.now(), text, ed: await crypto.subtle.exportKey('jwk', ed.privateKey), edPub: b64(await crypto.subtle.exportKey('raw', ed.publicKey)), x: await crypto.subtle.exportKey('jwk', x.privateKey), xPub: b64(await crypto.subtle.exportKey('raw', x.publicKey)) };
      const words = from ? `${text}\n\n(from ${from}, asked on the profile page)` : `${text}\n\n(asked on the profile page)`;
      const r = await call(q, 'SendMessage', { message: { role: 'ROLE_USER', messageId: 'web-' + q.at, parts: [{ text: words }] }, metadata: { zetlyn_reply_key: 'web1:' + q.xPub } });
      const task = r.result && r.result.task && r.result.task.id;
      if (!task) throw new Error((r.error && r.error.message) || 'not taken');
      q.task = task;
      const l = load(); l.unshift(q); save(l.slice(0, 20));
      $('q').value = ''; $('qmsg').textContent = `Sent, sealed for ${name}'s own computer.`;
      show();
    } catch (e) { $('qmsg').textContent = 'Not sent: ' + e.message; }
    $('qgo').disabled = false;
  }

  (async () => {
    let ok = false;
    try { await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign']); await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']); ok = true; } catch {}
    if (!ok) { $('askform').hidden = true; $('msgform').hidden = false; return; }
    $('qgo').onclick = ask;
    show(); look();
    setInterval(look, 20000);
  })();
})();
