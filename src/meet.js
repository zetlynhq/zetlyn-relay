// The invitation page (Zetlyn's MILESTONE.md M3 3.1): the invitation is sealed with the key in this
// address's fragment (after #), which the browser never sends; the answer is sealed here to the
// inviter's key ("web1": X25519 + AES-256-GCM), so the relay sees neither. Your own answer is kept
// in this browser only, so you can change it.
(() => {
  const $ = id => document.getElementById(id);
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
  const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
  const rnd = n => crypto.getRandomValues(new Uint8Array(n));
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
  const [id, keyB64] = (location.hash || '').slice(1).split('.');
  const store = 'zetlyn-meet-' + id;
  const fail = t => { $('app').innerHTML = `<h1>Find a time</h1><p class="err">${esc(t)}</p>`; };

  async function openSym(sealed) {
    const b = unb64(sealed);
    const k = await crypto.subtle.importKey('raw', unb64(keyB64), 'AES-GCM', false, ['decrypt']);
    return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.slice(0, 12) }, k, b.slice(12))));
  }
  async function seal(toB64, text) {
    const to = unb64(toB64);
    const eph = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const epk = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
    const peer = await crypto.subtle.importKey('raw', to, { name: 'X25519' }, false, []);
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, eph.privateKey, 256));
    const k = await crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', cat(enc.encode('zetlyn web answer v1\0'), shared, epk, to)), 'AES-GCM', false, ['encrypt']);
    const iv = rnd(12);
    return b64(cat(epk, iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, enc.encode(text)))));
  }
  const when = s => {
    const a = new Date(s.start * 1000), b = new Date(s.end * 1000);
    const day = a.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' });
    const t = d => d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    return `${day}, ${t(a)}–${t(b)}`;
  };
  // A calendar file for the agreed time, made here (nothing is fetched).
  const ics = (title, s) => {
    const f = t => new Date(t * 1000).toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '');
    const body = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Zetlyn//Find a time//EN', 'BEGIN:VEVENT', 'UID:' + id + '@zetlyn', 'DTSTAMP:' + f(Date.now() / 1000), 'DTSTART:' + f(s.start), 'DTEND:' + f(s.end), 'SUMMARY:' + String(title).replace(/[\r\n,;]/g, ' '), 'END:VEVENT', 'END:VCALENDAR'].join('\r\n');
    return 'data:text/calendar;charset=utf-8,' + encodeURIComponent(body);
  };

  async function show() {
    if (!id || !keyB64) return fail('This link is incomplete: ask for it again.');
    let r;
    try { r = await fetch('/api/t/' + encodeURIComponent(id), { cache: 'no-store' }); } catch { return fail('The page cannot be reached just now: try again in a moment.'); }
    if (r.status === 404) return fail('This invitation has ended or was withdrawn.');
    const d = await r.json();
    let inv;
    try { inv = await openSym(d.blob); } catch { return fail('This link does not open the invitation: ask for it again.'); }
    const mine = JSON.parse(localStorage.getItem(store) || 'null');
    if (d.outcome) {
      const o = await openSym(d.outcome).catch(() => null);
      if (o && o.cancelled) { $('app').innerHTML = `<p class="over">${esc(inv.from)} invites you</p><h1>${esc(inv.title)}</h1><div class="card"><b>It does not take place.</b>${o.note ? `<p>${esc(o.note)}</p>` : ''}</div>`; return; }
      if (o) {
        $('app').innerHTML = `<p class="over">${esc(inv.from)} invites you</p><h1>${esc(inv.title)}</h1>
          <div class="card agreed"><p class="k" style="margin:0">Agreed</p><p style="font-size:20px;margin:4px 0"><b>${esc(when(o))}</b></p>${o.note ? `<p>${esc(o.note)}</p>` : ''}
          <a href="${ics(inv.title, o)}" download="${esc(inv.title.replace(/[^\w\- ]/g, '') || 'appointment')}.ics"><button type="button" class="quiet">Add to my calendar</button></a></div>`;
        return;
      }
    }
    const slots = inv.slots || [];
    const yes = new Set(mine ? mine.yes : []);
    $('app').innerHTML = `<p class="over">${esc(inv.from)} invites you</p><h1>${esc(inv.title)}</h1>${inv.note ? `<p>${esc(inv.note)}</p>` : ''}
      <p class="k">Tick every time that suits you${slots.length ? '' : ''}. ${esc(inv.from)} then picks the one that suits everyone and this page shows it.</p>
      <div id="slots">${slots.map((s, i) => `<label class="slot ${yes.has(i) ? 'on' : ''}"><input type="checkbox" data-i="${i}" ${yes.has(i) ? 'checked' : ''}><span>${esc(when(s))}</span></label>`).join('')}</div>
      <label class="f" for="name">Your name</label><input type="text" id="name" maxlength="60" autocomplete="name" value="${esc(mine ? mine.name : '')}">
      <label class="f" for="note">A note (optional)</label><textarea id="note" maxlength="300">${esc(mine ? mine.note : '')}</textarea>
      <button type="button" id="send">${mine ? 'Change my answer' : 'Send my answer'}</button><button type="button" class="quiet" id="none">None of these suits me</button>
      ${mine ? `<p class="k">You answered ${esc(new Date(mine.at).toLocaleString())}. Come back to this link to see the time agreed.</p>` : ''}`;
    document.querySelectorAll('.slot input').forEach(x => x.onchange = () => x.closest('.slot').classList.toggle('on', x.checked));
    const send = async none => {
      const name = $('name').value.trim();
      if (!name) { $('msg').textContent = 'Your name, please, so ' + inv.from + ' knows who answered.'; $('name').focus(); return; }
      const picked = none ? [] : [...document.querySelectorAll('.slot input:checked')].map(x => +x.dataset.i);
      if (!none && !picked.length) { $('msg').textContent = 'Tick at least one time, or say none suits you.'; return; }
      const a = { v: 1, aid: mine ? mine.aid : b64(rnd(12)), name, yes: picked, note: $('note').value.trim().slice(0, 300), at: Date.now() };
      $('send').disabled = $('none').disabled = true;
      try {
        const r = await fetch('/api/t/' + encodeURIComponent(id) + '/answer', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sealed: await seal(inv.answer, JSON.stringify(a)) }) });
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || 'not sent');
        localStorage.setItem(store, JSON.stringify(a));
        $('msg').textContent = 'Sent. ' + inv.from + ' sees your answer; come back to this link to see the time agreed.';
        show();
      } catch (e) { $('msg').textContent = 'It did not go out: ' + e.message; $('send').disabled = $('none').disabled = false; }
    };
    $('send').onclick = () => send(false);
    $('none').onclick = () => send(true);
  }
  if (!window.crypto || !crypto.subtle) fail('This browser cannot encrypt your answer: please open the link in a current browser.');
  else show();
})();
