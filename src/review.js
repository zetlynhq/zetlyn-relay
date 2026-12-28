// The founder's review of the catalog (Zetlyn's MILESTONE.md M5): what waits, approve or refuse.
(() => {
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
  const h = () => ({ 'X-Zetlyn-Admin': $('tok').value, 'Content-Type': 'application/json' });
  async function load() {
    const r = await fetch('/api/catalog/pending', { headers: h() });
    const d = await r.json();
    if (!r.ok) { $('list').innerHTML = `<p>${esc(d.error || 'refused')}</p>`; return; }
    $('list').innerHTML = d.entries.length ? d.entries.map(x => `<div class="box"><b>${esc(x.summary.name)}</b> <span class="k">${esc(x.summary.kind)} · by ${esc(x.summary.author.name)} · key ${esc(String(x.summary.author.key).slice(0, 12))}… · ${Math.round((x.summary.size || 0) / 1024)} KB</span><p>${esc(x.summary.about)}</p><pre>${esc(JSON.stringify(x.content, null, 1).slice(0, 20000))}</pre><button data-id="${esc(x.summary.id)}" data-w="approve">Approve</button><button class="q" data-id="${esc(x.summary.id)}" data-w="refuse">Refuse</button></div>`).join('') : '<p class="k">Nothing waits.</p>';
  }
  $('load').onclick = load;
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-w]'); if (!b) return;
    await fetch('/api/catalog/' + b.dataset.id + '/' + b.dataset.w, { method: 'POST', headers: h() });
    load();
  });
})();
