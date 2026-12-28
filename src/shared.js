// A shared matter (Zetlyn's MILESTONE.md M3 3.2): a log of changes sealed with the key in this
// address's fragment (after #, never sent), signed inside by each member's own key (Ed25519, made
// here and kept in this browser). Everyone with the link may change everything; each change shows
// who made it. The state is the latest change of each thing.
(() => {
  const $ = id => document.getElementById(id);
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));
  const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
  const [id, keyB64] = (location.hash || '').slice(1).split('.');
  const store = 'zetlyn-shared-' + id;
  const fail = t => { $('app').innerHTML = `<h1>A shared matter</h1><p class="err">${esc(t)}</p>`; };
  let KEY, ME, OPS = [], NEXT = 0, editing = null;

  const symKey = () => crypto.subtle.importKey('raw', unb64(keyB64), 'AES-GCM', false, ['encrypt', 'decrypt']);
  async function seal(obj) { const iv = rnd(12); return b64(new Uint8Array([...iv, ...new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, KEY, enc.encode(JSON.stringify(obj))))])); }
  async function unseal(s) { const b = unb64(s); return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, KEY, b.slice(12)))); }
  const signed = o => `zetlyn shared v1\n${o.op}\n${o.at}\n${o.by.name}\n${o.item}\n${o.kind}\n${o.del ? 1 : 0}\n${o.body}`;

  async function me() {
    const saved = JSON.parse(localStorage.getItem(store) || 'null');
    if (saved && saved.jwk) {
      const sk = await crypto.subtle.importKey('jwk', saved.jwk, { name: 'Ed25519' }, false, ['sign']);
      return { name: saved.name, pub: saved.pub, sk };
    }
    return null;
  }
  async function makeMe(name) {
    const k = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const jwk = await crypto.subtle.exportKey('jwk', k.privateKey);
    const pub = b64(await crypto.subtle.exportKey('raw', k.publicKey));
    localStorage.setItem(store, JSON.stringify({ name, pub, jwk }));
    return me();
  }
  async function verify(o) {
    try { const k = await crypto.subtle.importKey('raw', unb64(o.by.key), { name: 'Ed25519' }, false, ['verify']); return await crypto.subtle.verify({ name: 'Ed25519' }, k, unb64(o.sig), enc.encode(signed(o))); } catch { return false; }
  }

  async function change(item, kind, set, del) {
    const o = { v: 1, op: b64(rnd(12)), at: Date.now(), by: { name: ME.name, key: ME.pub }, item, kind, del: !!del, body: JSON.stringify(set || {}) };
    o.sig = b64(await crypto.subtle.sign({ name: 'Ed25519' }, ME.sk, enc.encode(signed(o))));
    const r = await fetch('/api/sm/' + id + '/ops', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sealed: await seal(o) }) });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || 'not saved');
    await pull();
  }

  async function pull() {
    for (;;) {
      const r = await fetch('/api/sm/' + id + '/ops?from=' + NEXT, { cache: 'no-store' });
      if (r.status === 404) { fail('This shared matter was deleted, or the link is wrong.'); return false; }
      const d = await r.json();
      for (const x of d.ops) { try { const o = await unseal(x.sealed); o.ok = await verify(o); o.n = x.n; OPS.push(o); } catch {} }
      NEXT = d.next;
      if (NEXT >= d.total) break;
    }
    return true;
  }

  // The latest valid change of each thing wins; a deleted thing is gone.
  function state() {
    const items = new Map();
    let title = '';
    for (const o of [...OPS].filter(o => o.ok).sort((a, b) => a.at - b.at || (a.op < b.op ? -1 : 1))) {
      let body = {}; try { body = JSON.parse(o.body); } catch {}
      if (o.kind === 'title') { title = body.text || title; continue; }
      if (o.del) items.delete(o.item); else items.set(o.item, { id: o.item, kind: o.kind, ...body, by: o.by.name, at: o.at });
    }
    return { title, items: [...items.values()] };
  }
  const today = () => new Date().toISOString().slice(0, 10);
  const soon = d => d && d <= new Date(Date.now() + 3 * 86400e3).toISOString().slice(0, 10);
  const day = d => d ? new Date(d + 'T12:00').toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' }) : '';
  const what = o => { let b = {}; try { b = JSON.parse(o.body); } catch {} return o.kind === 'title' ? `named it “${b.text}”` : `${o.del ? 'removed' : o.kind === 'doc' ? 'added' : 'set'} ${o.kind === 'task' ? 'the task' : o.kind === 'date' ? 'the date' : o.kind === 'doc' ? 'a document' : 'a note'}${b.title || b.text || b.name ? ' “' + String(b.title || b.text || b.name).slice(0, 60) + '”' : ''}${o.kind === 'task' && b.done ? ' (done)' : ''}`; };

  function render() {
    const s = state();
    const dates = s.items.filter(i => i.kind === 'date').sort((a, b) => (a.day + (a.time || '')).localeCompare(b.day + (b.time || '')));
    const tasks = s.items.filter(i => i.kind === 'task').sort((a, b) => (a.done - b.done) || (a.due || '9').localeCompare(b.due || '9'));
    const notes = s.items.filter(i => i.kind === 'note').sort((a, b) => b.at - a.at);
    const docs = s.items.filter(i => i.kind === 'doc').sort((a, b) => b.at - a.at);
    const size = n => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
    const ed = i => editing === i.id;
    const row = (i, body, acts) => `<div class="row ${i.kind === 'task' && i.done ? 'done' : ''} ${!(i.kind === 'task' && i.done) && soon(i.day || i.due) ? 'due' : ''}">${body}<span>${acts}</span></div>`;
    const actions = i => `<button class="small quiet" data-edit="${i.id}">change</button> <button class="small quiet" data-del="${i.id}" data-kind="${i.kind}">remove</button>`;
    const dateRow = i => ed(i) ? `<div class="add" data-form="${i.id}" data-kind="date"><input type="text" name="title" value="${esc(i.title)}"><input type="date" name="day" value="${esc(i.day)}"><input type="time" name="time" value="${esc(i.time || '')}"><button class="small">Save</button><button class="small quiet" data-cancel="1">Cancel</button></div>`
      : row(i, `<div class="grow"><b class="t">${esc(i.title)}</b><div class="k">${esc(day(i.day))}${i.time ? ' ' + esc(i.time) : ''} · ${esc(i.by)}</div></div>`, actions(i));
    const taskRow = i => ed(i) ? `<div class="add" data-form="${i.id}" data-kind="task"><input type="text" name="title" value="${esc(i.title)}"><input type="text" name="who" value="${esc(i.who || '')}" placeholder="who" style="max-width:130px"><input type="date" name="due" value="${esc(i.due || '')}"><button class="small">Save</button><button class="small quiet" data-cancel="1">Cancel</button></div>`
      : row(i, `<input type="checkbox" data-done="${i.id}" ${i.done ? 'checked' : ''} aria-label="done"><div class="grow"><span class="t">${esc(i.title)}</span><div class="k">${i.who ? esc(i.who) : 'anyone'}${i.due ? ' · by ' + esc(day(i.due)) : ''}</div></div>`, actions(i));
    const noteRow = i => ed(i) ? `<div class="add" data-form="${i.id}" data-kind="note"><textarea name="text" style="flex:1">${esc(i.text)}</textarea><button class="small">Save</button><button class="small quiet" data-cancel="1">Cancel</button></div>`
      : row(i, `<div class="grow"><span class="t">${esc(i.text)}</span><div class="k">${esc(i.by)}</div></div>`, actions(i));
    const bad = OPS.filter(o => !o.ok).length;
    $('app').innerHTML = `<p class="over">A shared matter · you are ${esc(ME.name)}</p><h1>${esc(s.title || 'Untitled')}</h1>
      <h2>Dates</h2>${dates.map(dateRow).join('') || '<p class="k">None yet.</p>'}
      <div class="add" data-form="" data-kind="date"><input type="text" name="title" placeholder="What (e.g. Removal van)"><input type="date" name="day"><input type="time" name="time"><button class="small">Add</button></div>
      <h2>Tasks</h2>${tasks.map(taskRow).join('') || '<p class="k">None yet.</p>'}
      <div class="add" data-form="" data-kind="task"><input type="text" name="title" placeholder="What needs doing"><input type="text" name="who" placeholder="who" value="${esc(ME.name)}" style="max-width:130px"><input type="date" name="due"><button class="small">Add</button></div>
      <h2>Notes</h2>${notes.map(noteRow).join('') || '<p class="k">None yet.</p>'}
      <div class="add" data-form="" data-kind="note"><textarea name="text" placeholder="A note for everyone" style="flex:1"></textarea><button class="small">Add</button></div>
      <h2>Documents</h2>${docs.map(i => row(i, `<div class="grow"><b class="t">${esc(i.name)}</b><div class="k">${esc(size(i.size || 0))} · ${esc(i.by)}</div></div>`, `<button class="small quiet" data-get="${i.id}">Download</button> <button class="small quiet" data-del="${i.id}" data-kind="doc">remove</button>`)).join('') || '<p class="k">None yet.</p>'}
      <div class="add"><input type="file" id="docfile"><span class="k">Encrypted here before it leaves this browser; at most 10 MB.</span></div>
      <h2>Changes</h2><div class="log">${[...OPS].filter(o => o.ok).sort((a, b) => b.at - a.at).slice(0, 30).map(o => `<div>${esc(new Date(o.at).toLocaleString())} · <b>${esc(o.by.name)}</b> ${esc(what(o))}</div>`).join('')}${bad ? `<div class="err">${bad} change(s) not shown: their signature does not hold.</div>` : ''}</div>`;
  }

  document.addEventListener('click', async e => {
    const t = e.target;
    try {
      if (t.dataset.edit) { editing = t.dataset.edit; render(); return; }
      if (t.dataset.cancel) { editing = null; render(); return; }
      if (t.dataset.del) {
        if (!confirm('Remove it for everyone?')) return;
        const old = state().items.find(i => i.id === t.dataset.del);
        await change(t.dataset.del, t.dataset.kind, {}, true);
        if (old && old.kind === 'doc' && old.file) await fetch('/api/sm/' + id + '/files/' + old.file + '/delete', { method: 'POST' });
        render(); return;
      }
      if (t.dataset.get) {
        const d = state().items.find(i => i.id === t.dataset.get); if (!d) return;
        $('msg').textContent = 'Fetching and opening ' + d.name + '…';
        const r = await fetch('/api/sm/' + id + '/files/' + d.file, { cache: 'no-store' });
        if (!r.ok) throw new Error('the document is not there any more');
        const b = new Uint8Array(await r.arrayBuffer());
        const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, KEY, b.slice(12)));
        const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', plain))].map(x => x.toString(16).padStart(2, '0')).join('');
        if (hash !== d.sha) throw new Error('the document does not match what was shared');
        const a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([plain], { type: d.type || 'application/octet-stream' }));
        a.download = d.name; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 30000);
        $('msg').textContent = '';
        return;
      }
      if (t.tagName === 'BUTTON' && t.closest('[data-form]')) {
        const f = t.closest('[data-form]'), kind = f.dataset.kind, v = n => (f.querySelector(`[name=${n}]`) || {}).value || '';
        const s = state(), old = s.items.find(i => i.id === f.dataset.form) || {};
        let set;
        if (kind === 'date') { if (!v('title').trim() || !v('day')) throw new Error('A date needs what and a day.'); set = { title: v('title').trim().slice(0, 120), day: v('day'), time: v('time') }; }
        if (kind === 'task') { if (!v('title').trim()) throw new Error('A task needs what.'); set = { title: v('title').trim().slice(0, 160), who: v('who').trim().slice(0, 40), due: v('due'), done: !!old.done }; }
        if (kind === 'note') { if (!v('text').trim()) throw new Error('A note needs text.'); set = { text: v('text').trim().slice(0, 2000) }; }
        await change(f.dataset.form || b64(rnd(9)), kind, set, false);
        editing = null; render();
      }
    } catch (err) { $('msg').textContent = err.message; }
  });
  document.addEventListener('change', async e => {
    if (e.target.id === 'docfile') {
      const f = e.target.files[0]; if (!f) return;
      try {
        if (f.size > 10 * 1024 * 1024) throw new Error('at most 10 MB');
        $('msg').textContent = 'Encrypting and adding ' + f.name + '…';
        const plain = new Uint8Array(await f.arrayBuffer());
        const sha = [...new Uint8Array(await crypto.subtle.digest('SHA-256', plain))].map(x => x.toString(16).padStart(2, '0')).join('');
        const iv = rnd(12);
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, KEY, plain));
        const sealed = new Uint8Array(12 + ct.length); sealed.set(iv); sealed.set(ct, 12);
        const r = await fetch('/api/sm/' + id + '/files', { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: sealed });
        const d = await r.json();
        if (!r.ok) throw new Error(d.error || 'not added');
        await change(b64(rnd(9)), 'doc', { name: f.name.slice(0, 120), size: f.size, type: (f.type || '').slice(0, 80), file: d.file, sha }, false);
        $('msg').textContent = 'Added.'; render();
      } catch (err) { $('msg').textContent = err.message; }
      return;
    }
    const d = e.target.dataset.done; if (!d) return;
    const i = state().items.find(x => x.id === d); if (!i) return;
    try { await change(d, 'task', { title: i.title, who: i.who, due: i.due, done: e.target.checked }, false); render(); } catch (err) { $('msg').textContent = err.message; }
  });

  async function start() {
    if (!id || !keyB64) return fail('This link is incomplete: ask for it again.');
    try { KEY = await symKey(); } catch { return fail('This link does not open the matter.'); }
    if (!(await pull())) return;
    if (OPS.length && !OPS.some(o => o.ok)) return fail('This link does not open the matter: ask for it again.');
    ME = await me();
    if (!ME) {
      $('app').innerHTML = `<p class="over">A shared matter</p><h1>${esc(state().title || 'Untitled')}</h1><p>Your name, so the others see who changed what:</p><div class="add"><input type="text" id="myname" maxlength="40" autocomplete="name"><button id="go">Open it</button></div>`;
      $('go').onclick = async () => { const n = $('myname').value.trim(); if (!n) return; ME = await makeMe(n); render(); };
      return;
    }
    render();
    setInterval(async () => { if (editing || document.activeElement && ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName)) return; const before = NEXT; if (await pull() && NEXT !== before) render(); }, 15000);
  }
  if (!window.crypto || !crypto.subtle) fail('This browser cannot open encrypted pages: please use a current browser.');
  else start();
})();
