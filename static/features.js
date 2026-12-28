/* Bharat-Seva personal shortcuts: local-first. */
(() => {
  'use strict';

  const $ = id => document.getElementById(id);
  const read = (k, d = []) => {
    try { return JSON.parse(localStorage.getItem(k) || JSON.stringify(d)); } catch (_) { return d; }
  };
  const write = (k, v) => {
    try { localStorage.setItem(k, JSON.stringify(v)); } catch (_) {}
  };
  
  let favs = read('bsp:favorites'), recent = read('bsp:recent');
  favs=Array.isArray(favs)?favs.filter(x=>x&&x.url):[];recent=Array.isArray(recent)?recent.filter(x=>x&&x.url):[];
  const safe = s => String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

  const EMOJI_PREFIX = /^[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}\u{2300}-\u{23FF}\u{2190}-\u{21FF}]/u;
  function withEmoji(name) {
    const s = String(name || '').trim();
    if (!s) return '🔗';
    try { if (EMOJI_PREFIX.test(s)) return s; } catch (_) {}
    return '🔗 ' + s;
  }

  function renderList(id, items, empty) {
    const el = $(id); if (!el) return;
    el.innerHTML = items.length
      ? items.slice(0, 8).map(x => `<a class="mini-link" href="${safe(x.url)}" target="_blank" rel="noopener noreferrer"><span>${safe(withEmoji(x.name))}</span><small>${safe(x.category || '')}</small></a>`).join('')
      : `<p class="muted">${empty}</p>`;
  }
  
  function refresh() {
    renderList('favoriteLinks', favs, 'अभी कोई पसंदीदा लिंक नहीं।');
    renderList('recentLinks', recent, 'लिंक खोलने पर यहाँ दिखेंगे।');
  }
  refresh();

  async function trending() {
    const el = $('trendingLinks'); if (!el) return;
    try {
      const r = await fetch('/api/trending',{signal:AbortSignal.timeout(6000)});if(!r.ok)throw new Error('Trending unavailable'); const d = await r.json();
      const seen = new Set(); const uniq = [];
      for (const item of (Array.isArray(d) ? d : [])) {
        const k = String(item.url || '').toLowerCase().replace(/\/+$/, '');
        if (!k || seen.has(k)) continue;
        seen.add(k); uniq.push(item);
      }
      renderList('trendingLinks', uniq, 'अभी लोकप्रियता डेटा उपलब्ध नहीं है।');
    } catch (_) { renderList('trendingLinks', [], 'लोकप्रिय लिंक बाद में दिखेंगे।'); }
  }
  trending();

  const detail = document.getElementById('detailBox');

  // ==========================================
  // 4. FAVORITE + RECENT TRACKING
  // ==========================================
  document.addEventListener('click', e => {
    const star = e.target.closest('[data-favorite]');
    if (star) {
      e.preventDefault(); e.stopPropagation();
      let item;try{item=JSON.parse(decodeURIComponent(star.dataset.favorite))}catch(_){return}
      const idx = favs.findIndex(x => x.url === item.url);
      if (idx >= 0) favs.splice(idx, 1); else favs.unshift(item);
      favs = favs.slice(0, 40); write('bsp:favorites', favs);
      star.textContent = idx >= 0 ? '☆' : '★';star.setAttribute('aria-pressed',String(idx<0));refresh();return;
    }
    const a = e.target.closest('a[href]'); if (!a) return;
    const url = a.href; if (!/^https?:/i.test(url)||a.origin===location.origin) return;
    const name = (a.querySelector('span')?.textContent || a.textContent || 'Website').trim().replace(/[→⭐☆🔗]/g, '').trim().slice(0, 120);
    if (!name || url.includes('/static/')) return;
    const category = document.querySelector('#detailBox h2')?.textContent || 'Quick link';
    const item = { name, url, category };
    recent = [item, ...recent.filter(x => x.url !== url)].slice(0, 12);
    write('bsp:recent', recent); refresh();
    fetch('/api/track-link', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(item), keepalive: true }).catch(() => {});
  });

  if (detail) {
    const decorateFavorites = () => {
      detail.querySelectorAll('.service-row > a.btn[href^="http"]:not([data-star-ready])').forEach(a => {
        a.dataset.starReady = '1';
        const name = (a.querySelector('span')?.textContent || a.textContent || 'Website').trim().replace(/[→]/g, '').trim();
        const url = a.href;
        const category = document.querySelector('#detailBox h2')?.textContent || '';
        const item = { name, url, category };
        const exists = favs.some(x => x.url === url);
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'favorite-toggle';
        b.textContent = exists ? '★' : '☆'; b.title = 'पसंदीदा में जोड़ें';
        b.dataset.favorite = encodeURIComponent(JSON.stringify(item));
        b.setAttribute('aria-label', 'पसंदीदा में जोड़ें: '+name);b.setAttribute('aria-pressed',String(exists));
        a.parentElement.appendChild(b);
      });
    };
    document.addEventListener('detail:render',decorateFavorites);decorateFavorites();
  }

  // ==========================================
  // 5. UNIFIED SEARCH (theme-aware, keyboard nav, highlight)
  // ==========================================
  const sInput = document.getElementById('searchInput');
  if (sInput) {
    let sBox = document.getElementById('serviceSearchResults');
    if (!sBox) {
      sBox = document.createElement('div');
      sBox.id = 'serviceSearchResults';
      sBox.className = 'service-search-results';
      sInput.parentElement.appendChild(sBox);
    }
    sBox.style.display = 'none';
    sBox.setAttribute('aria-label', 'सेवा खोज परिणाम');
    let activeIdx = -1;
    const fitResults = () => {
      const viewport = window.visualViewport;
      const bottom = viewport ? viewport.height + viewport.offsetTop : window.innerHeight;
      const available = bottom - sInput.getBoundingClientRect().bottom - 20;
      sBox.style.maxHeight = Math.max(80, Math.min(480, available)) + 'px';
    };
    window.addEventListener('resize', fitResults, { passive: true });
    if (window.visualViewport) {
      window.visualViewport.addEventListener('resize', fitResults, { passive: true });
      window.visualViewport.addEventListener('scroll', fitResults, { passive: true });
    }
    sInput.addEventListener('focus', () => { render(sInput.value); fitResults(); });
    const hi = (text, q) => {
      const t = safe(text);
      if (!q) return t;
      const i = String(text).toLowerCase().indexOf(q);
      if (i < 0) return t;
      return safe(String(text).slice(0, i)) + '<mark>' + safe(String(text).slice(i, i + q.length)) + '</mark>' + safe(String(text).slice(i + q.length));
    };
    const render = (raw) => {
      fitResults();
      const q = raw.trim().toLowerCase();
      if (!q) { sBox.innerHTML = ''; sBox.style.display = 'none'; return; }
      const data = (typeof DATA !== 'undefined' ? DATA : []);
      const seen = new Set(); const found = [];
      data.forEach(cat => {
        const cT = String(cat.title || '').toLowerCase();
        const cS = String(cat.sub || '').toLowerCase();
        (cat.items || []).forEach(it => {
          const name = String(it[0] || ''), url = String(it[1] || '');
          if (!(name.toLowerCase().includes(q) || cT.includes(q) || cS.includes(q))) return;
          const k = url.trim().toLowerCase().replace(/\/+$/, '');
          if (!k || seen.has(k)) return;
          seen.add(k);
          found.push({ name, url, category: cat.title, icon: cat.icon || '🔗' });
        });
      });
      activeIdx = -1;
      if (!found.length) { sBox.innerHTML = '<div class="search-empty">कोई सेवा नहीं मिली 🔍</div>'; sBox.style.display = ''; return; }
      sBox.innerHTML = found.slice(0, 12).map((x, i) =>
        `<a class="search-result" data-i="${i}" href="${safe(x.url)}" target="_blank" rel="noopener"><span class="sr-ico">${safe(x.icon)}</span><span><b>${hi(x.name, q)}</b><small>${safe(x.category)}</small></span></a>`
      ).join('');
      sBox.style.display = '';
    };
    sInput.addEventListener('input', () => render(sInput.value));
    document.addEventListener('directory:ready',()=>{if(document.activeElement===sInput)render(sInput.value)});
    sInput.addEventListener('keydown', e => {
      const items = [...sBox.querySelectorAll('.search-result')];
      if (e.key === 'ArrowDown') { e.preventDefault(); activeIdx = Math.min(activeIdx + 1, items.length - 1); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); activeIdx = Math.max(activeIdx - 1, 0); }
      else if (e.key === 'Enter') { if(items.length){e.preventDefault();items[Math.max(0,activeIdx)].click();} return; }
      else return;
      items.forEach((el, i) => el.classList.toggle('active', i === activeIdx));
      if (items[activeIdx]) items[activeIdx].scrollIntoView({ block: 'nearest' });
    });
    document.addEventListener('click', e => { if (!sBox.contains(e.target) && e.target !== sInput) sBox.style.display = 'none'; });
  }

  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('/static/sw.js', { scope: '/' }).then(async () => {
      // Remove only this app's legacy registration, which could not control '/'.
      const registrations = await navigator.serviceWorker.getRegistrations();
      for (const registration of registrations) {
        if (registration.scope === location.origin + '/static/' &&
            (registration.active || registration.waiting || registration.installing)?.scriptURL === location.origin + '/static/sw.js') await registration.unregister();
      }
    }).catch(() => {});
  }
})();
