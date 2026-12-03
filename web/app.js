// koffer web client. No dependencies; the DOM is only ever built with
// createElement/textContent so the strict CSP + Trusted Types policy holds.
'use strict';
(() => {
  const { Sha256, sha256Hex, b64u, unb64u, E2E } = self.KofferCrypto;

  // ------------------------------------------------------------------ helpers
  const $app = () => document.getElementById('app');

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'indeterminate') el[k] = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of children.flat(Infinity)) {
      if (c === null || c === undefined || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
  // Icons from Feather (https://feathericons.com, MIT licensed), built as SVG DOM nodes.
  const ICONS = {
    settings: [['circle', { cx: 12, cy: 12, r: 3 }], ['path', { d: 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z' }]],
    copy: [['rect', { x: 9, y: 9, width: 13, height: 13, rx: 2, ry: 2 }], ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }]],
    check: [['polyline', { points: '20 6 9 17 4 12' }]],
    'log-in': [['path', { d: 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4' }], ['polyline', { points: '10 17 15 12 10 7' }], ['line', { x1: 15, y1: 12, x2: 3, y2: 12 }]],
    'log-out': [['path', { d: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4' }], ['polyline', { points: '16 17 21 12 16 7' }], ['line', { x1: 21, y1: 12, x2: 9, y2: 12 }]],
  };
  function icon(name, size = 18) {
    const ns = 'http://www.w3.org/2000/svg';
    const el = (tag, attrs) => { const e = document.createElementNS(ns, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v)); return e; };
    const svg = el('svg', { viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor', 'stroke-width': 2,
      'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: 'icon' });
    for (const [tag, attrs] of ICONS[name]) svg.append(el(tag, attrs));
    return svg;
  }

  // ------------------------------------------------------------------ i18n
  let strings = {}; let lang = 'en'; let cfg = { languages: ['en'], site_name: '' };
  function t(key, vars) {
    let s = strings[key] ?? key;
    if (vars) s = s.replace(/\{(\w+)\}/g, (m, n) => (n in vars ? String(vars[n]) : m));
    return s;
  }
  async function loadLang(l) {
    const r = await fetch(`/i18n/${encodeURIComponent(l)}.json`);
    if (!r.ok) throw new Error('lang');
    strings = await r.json(); lang = l;
    document.documentElement.lang = l;
    localStorage.setItem('koffer.lang', l);
  }
  const fmtDate = (ts) => new Date(ts * 1000).toLocaleString(lang, { dateStyle: 'medium', timeStyle: 'short' });
  function fmtSize(b) {
    const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; let i = 0; let v = b;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return i === 0 ? `${b} B` : `${v.toFixed(1)} ${u[i]}`;
  }
  const toLocalInput = (ts) => { const d = new Date(ts * 1000 - new Date().getTimezoneOffset() * 60000); return d.toISOString().slice(0, 16); };
  const fromLocalInput = (s) => Math.floor(new Date(s).getTime() / 1000);
  const now = () => Math.floor(Date.now() / 1000);

  // ------------------------------------------------------------------ API
  class ApiError extends Error { constructor(status, code, msg) { super(msg); this.status = status; this.code = code; } }
  async function api(method, path, body) {
    const opt = { method, headers: { 'X-Koffer': '1' }, credentials: 'same-origin' };
    if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    const r = await fetch('/api' + path, opt);
    const data = r.status === 204 ? {} : await r.json().catch(() => ({}));
    if (!r.ok) throw new ApiError(r.status, data.error || 'internal', data.message || r.statusText);
    return data;
  }
  const errText = (e) => (e instanceof ApiError ? (strings['error.' + e.code] ? t('error.' + e.code) : e.message) : t('error.network') + ' ' + (e && e.message ? e.message : ''));

  let me = null;
  async function loadMe() {
    try { me = await api('GET', '/me'); } catch { me = null; }
  }

  const keyStore = {
    get: (code) => localStorage.getItem('koffer.key.' + code),
    set: (code, k) => localStorage.setItem('koffer.key.' + code, k),
    del: (code) => localStorage.removeItem('koffer.key.' + code),
  };
  function parseKeyInput(s) {
    s = s.trim();
    const m = s.match(/[#&]k=([A-Za-z0-9_-]{43})/);
    if (m) return m[1];
    return /^[A-Za-z0-9_-]{43}$/.test(s) ? s : null;
  }

  // ------------------------------------------------------------------ layout
  function flash(msg, kind = 'error') {
    const box = document.getElementById('flash');
    if (!box) return;
    const el = h('div', { class: `flash flash-${kind}`, role: kind === 'error' ? 'alert' : 'status' }, msg,
      h('button', { class: 'flash-close', 'aria-label': t('common.close'), onclick: () => el.remove() }, '×'));
    box.append(el);
    if (kind !== 'error') setTimeout(() => el.remove(), 6000);
  }
  function nav(path) { history.pushState(null, '', path); route(); }
  function link(path, text, cls) {
    return h('a', { href: path, class: cls, onclick: (e) => { if (e.button === 0 && !e.metaKey && !e.ctrlKey) { e.preventDefault(); nav(path); } } }, text);
  }

  function renderHeader() {
    const header = clear(document.getElementById('header'));
    const langSel = h('select', {
      class: 'lang', 'aria-label': t('common.language'),
      onchange: async (e) => { await loadLang(e.target.value); renderHeader(); route(); },
    }, cfg.languages.map((l) => h('option', { value: l, selected: l === lang }, t('lang.' + l) === 'lang.' + l ? l : t('lang.' + l))));
    const right = h('div', { class: 'header-right' }, langSel);
    if (me) {
      right.append(link('/app', t('nav.lockers'), 'btn btn-ghost'),
        h('span', { class: 'who', title: me.email }, me.email),
        h('button', { class: 'btn btn-ghost btn-icon', onclick: logout, title: t('nav.logout'), 'aria-label': t('nav.logout') }, icon('log-out', 20)));
    } else {
      const login = link('/login', icon('log-in', 20), 'btn btn-primary btn-icon');
      login.title = t('nav.login'); login.setAttribute('aria-label', t('nav.login'));
      right.append(login);
    }
    header.append(link('/', [h('img', { src: '/theme/logo', alt: '', class: 'logo' }), h('span', { class: 'site' }, cfg.site_name)], 'brand'), right);
    document.title = cfg.site_name;
  }

  async function logout() {
    try { await api('POST', '/auth/logout', {}); } catch { /* ignore */ }
    me = null; renderHeader(); nav('/');
  }

  function page(...children) {
    const main = clear($app());
    main.append(h('div', { id: 'flash', class: 'flash-box', 'aria-live': 'polite' }), ...children);
    return main;
  }

  // ------------------------------------------------------------------ home
  function formatCodeInput(v) {
    const s = v.toUpperCase().replace(/[^0-9A-Z]/g, '').slice(0, 16);
    return s.replace(/(.{4})(?=.)/g, '$1-');
  }
  function home() {
    const input = h('input', {
      class: 'code-input', id: 'code', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false',
      placeholder: 'XXXX-XXXX-XXXX-XXXX', 'aria-label': t('home.code_label'), maxlength: 19, inputmode: 'text',
      oninput: (e) => { e.target.value = formatCodeInput(e.target.value); },
    });
    const form = h('form', {
      class: 'code-form', onsubmit: (e) => {
        e.preventDefault();
        const c = input.value.replace(/-/g, '');
        if (c.length !== 16) { flash(t('home.code_invalid')); return; }
        nav('/c/' + formatCodeInput(c));
      },
    }, input, h('button', { class: 'btn btn-primary btn-big', type: 'submit' }, t('home.open')));
    page(h('section', { class: 'hero' },
      h('h1', {}, t('home.title')), h('p', { class: 'muted' }, t('home.subtitle')), form,
      h('p', { class: 'muted small' }, t('home.hint'))));
    input.focus();
  }

  // ------------------------------------------------------------------ login
  function login() {
    if (me) { nav('/app'); return; }
    const email = h('input', { type: 'email', required: true, autocomplete: 'email', id: 'email', value: localStorage.getItem('koffer.email') || '' });
    const code = h('input', { required: true, autocomplete: 'one-time-code', inputmode: 'numeric', id: 'otp', maxlength: 12, class: 'otp' });
    const step2 = h('form', {
      class: 'card narrow', hidden: true, onsubmit: async (e) => {
        e.preventDefault();
        try {
          await api('POST', '/auth/verify', { email: email.value, code: code.value });
          await loadMe(); renderHeader(); nav('/app');
        } catch (err) { flash(errText(err)); code.select(); }
      },
    }, h('h2', {}, t('login.code_title')), h('p', { class: 'muted' }, t('login.code_sent')),
    field(t('login.code'), code),
    h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, t('login.verify'))));
    const step1 = h('form', {
      class: 'card narrow', onsubmit: async (e) => {
        e.preventDefault();
        const btn = e.submitter; if (btn) btn.disabled = true;
        try {
          await api('POST', '/auth/request', { email: email.value, lang });
          localStorage.setItem('koffer.email', email.value);
          step1.hidden = true; step2.hidden = false; code.focus();
        } catch (err) { flash(errText(err)); } finally { if (btn) btn.disabled = false; }
      },
    }, h('h2', {}, t('login.title')), h('p', { class: 'muted' }, t('login.intro')),
    field(t('login.email'), email),
    h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, t('login.send'))));
    page(step1, step2);
    email.focus();
  }

  // ------------------------------------------------------------------ dashboard
  async function dashboard() {
    if (!me) { nav('/login'); return; }
    const list = h('div', { class: 'card' }, h('p', { class: 'muted' }, t('common.loading')));
    page(h('div', { class: 'toolbar' }, h('h1', {}, t('dash.title')),
      h('div', { class: 'actions' }, link('/app/new/share', t('dash.new_share'), 'btn btn-primary'), link('/app/new/invite', t('dash.new_invite'), 'btn'))),
    list);
    try {
      const { lockers } = await api('GET', '/lockers');
      clear(list);
      if (!lockers.length) { list.append(h('p', { class: 'muted' }, t('dash.empty'))); return; }
      list.append(h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [t('dash.col_kind'), t('dash.col_recipient'), t('dash.col_code'), t('dash.col_files'), t('dash.col_access'), t('dash.col_expires')].map((x) => h('th', {}, x)))),
        h('tbody', {}, lockers.map((c) => h('tr', { class: 'clickable', onclick: () => nav('/c/' + c.code) },
          h('td', {}, h('span', { class: 'badge badge-' + c.kind }, t('kind.' + c.kind)), c.e2e ? h('span', { class: 'badge badge-e2e', title: t('locker.e2e') }, 'E2E') : null),
          h('td', {}, c.title ? h('div', { class: 'strong' }, c.title) : null, recipientSummary(c.recipients)),
          h('td', { class: 'mono' }, link('/c/' + c.code, c.code)),
          h('td', {}, `${c.file_count} · ${fmtSize(c.bytes)}`),
          h('td', {}, c.revoked ? h('span', { class: 'badge badge-bad' }, t('locker.revoked')) : (c.access_open ? fmtDate(c.access_until) : h('span', { class: 'badge' }, t('locker.closed')))),
          h('td', {}, fmtDate(c.expires_at)))))));
    } catch (e) { flash(errText(e)); }
  }

  // ------------------------------------------------------------------ key-by-email transport security (DANE)
  const mailSecCache = new Map();
  async function mailSecurity(email) {
    if (!mailSecCache.has(email)) mailSecCache.set(email, api('GET', '/mail-security?email=' + encodeURIComponent(email)).catch(() => null));
    return mailSecCache.get(email);
  }
  function mailSecText(v) {
    if (!v) return { ok: false, text: t('dane.reason.lookup_failed') };
    if (v.status === 'dane') return { ok: true, text: t('dane.dane', { domain: v.domain }) };
    if (v.status === 'trusted') return { ok: true, text: t('dane.trusted.' + v.reason, { domain: v.domain }) };
    return { ok: false, text: t('dane.reason.' + v.reason, { domain: v.domain }) };
  }
  // Status line shown wherever the key is about to be emailed.
  function mailSecBox(v) {
    const m = mailSecText(v);
    return h('div', { class: 'banner ' + (m.ok ? 'banner-ok' : 'banner-warn') },
      m.ok ? null : h('div', { class: 'strong' }, t('dane.warn_title')), m.text, m.ok ? null : h('div', { class: 'small' }, t('dane.advice')));
  }
  // Transport security of key emails to several recipients: one OK line, or a warning listing the
  // recipients whose delivery is not verified secure.
  async function mailSecSummary(emails) {
    const vs = await Promise.all(emails.map(mailSecurity));
    const bad = emails.map((e, i) => [e, vs[i]]).filter(([, v]) => !mailSecText(v).ok);
    if (!bad.length) return { ok: true, el: emails.length === 1 ? mailSecBox(vs[0]) : h('div', { class: 'banner banner-ok' }, t('dane.all_secure')) };
    return {
      ok: false,
      el: h('div', { class: 'banner banner-warn' }, h('div', { class: 'strong' }, t('dane.warn_title')),
        h('ul', { class: 'dane-list' }, bad.map(([e, v]) => h('li', {}, h('span', { class: 'strong' }, e + ': '), mailSecText(v).text))),
        h('div', { class: 'small' }, t('dane.advice'))),
    };
  }
  // Ask the owner to confirm sending a key by email although the transport is not verified secure.
  function confirmInsecureKeyMail(emails) {
    return new Promise(async (resolve) => {
      const sum = await mailSecSummary(emails);
      const dlg = h('dialog', { class: 'dialog' },
        h('h2', { class: 'danger' }, t('dane.warn_title')), sum.el,
        h('div', { class: 'actions' },
          h('button', { class: 'btn', onclick: () => { dlg.close(); resolve(false); } }, t('common.cancel')),
          h('button', { class: 'btn btn-danger', onclick: () => { dlg.close(); resolve(true); } }, t('dane.send_anyway'))));
      dlg.addEventListener('close', () => { dlg.remove(); resolve(false); });
      document.body.append(dlg);
      dlg.showModal();
    });
  }
  // Run fn(accept); if the server refuses because of an unverified key email, ask and retry.
  async function withKeyMailConfirm(emails, fn) {
    try { return await fn(false); } catch (e) {
      if (!(e instanceof ApiError) || e.code !== 'insecure_key_delivery') throw e;
      if (!(await confirmInsecureKeyMail(emails))) return undefined;
      return fn(true);
    }
  }

  // ------------------------------------------------------------------ recipients
  const emailsOf = (view) => (view.recipients || []).map((x) => x.email);
  function recipientSummary(emails) {
    return emails.length <= 2 ? emails.join(', ') : t('locker.n_recipients', { first: emails[0], n: emails.length - 1 });
  }
  // Multiple email addresses as removable chips. Enter, comma, semicolon, space or leaving the
  // field adds what was typed; pasting a list works too. Fires 'change' on the wrapper.
  function recipientsInput() {
    const list = [];
    const chips = h('span', { class: 'chips' });
    const input = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', inputmode: 'email', placeholder: t('form.recipients_placeholder') });
    const wrap = h('div', { class: 'chip-input', onclick: () => input.focus() }, chips, input);
    const changed = () => wrap.dispatchEvent(new Event('change'));
    function render() {
      clear(chips).append(...list.map((e) => h('span', { class: 'chip' }, e,
        h('button', { type: 'button', class: 'chip-x', 'aria-label': t('owner.remove') + ' ' + e,
          onclick: (ev) => { ev.stopPropagation(); list.splice(list.indexOf(e), 1); render(); changed(); } }, '×'))));
    }
    function commit() {
      const parts = input.value.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean);
      const bad = [];
      for (const x of parts) {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x)) bad.push(x);
        else if (!list.includes(x)) list.push(x);
      }
      input.value = bad.join(', ');
      input.setCustomValidity(bad.length ? t('error.invalid_email') : '');
      render();
      if (parts.length > bad.length) changed();
    }
    input.addEventListener('keydown', (e) => {
      if (['Enter', ',', ';', ' '].includes(e.key)) { e.preventDefault(); commit(); }
      else if (e.key === 'Backspace' && !input.value && list.length) { list.pop(); render(); changed(); }
    });
    input.addEventListener('blur', commit);
    input.addEventListener('paste', () => setTimeout(commit));
    wrap.emails = () => { commit(); return [...list]; };
    wrap.input = input;
    return wrap;
  }

  // ------------------------------------------------------------------ create form
  function field(label, input, hint) {
    const id = input.id || ('f' + Math.random().toString(36).slice(2));
    input.id = id;
    return h('div', { class: 'field' }, h('label', { for: id }, label), input, hint ? h('div', { class: 'hint' }, hint) : null);
  }
  function check(label, input, hint) {
    return h('div', { class: 'field check' }, h('label', {}, input, ' ', label), hint ? h('div', { class: 'hint' }, hint) : null);
  }
  function sizeInput(bytes, maxBytes) {
    const gib = 1024 ** 3, mib = 1024 ** 2;
    const unit = bytes % gib === 0 ? gib : mib;
    const num = h('input', { type: 'number', min: 1, step: 1, value: Math.max(1, Math.round(bytes / unit)), class: 'num' });
    const sel = h('select', {}, h('option', { value: mib, selected: unit === mib }, 'MiB'), h('option', { value: gib, selected: unit === gib }, 'GiB'));
    const wrap = h('span', { class: 'inline' }, num, sel);
    wrap.id = num.id = 'f' + Math.random().toString(36).slice(2);
    wrap.bytes = () => Math.min(maxBytes, Number(num.value) * Number(sel.value));
    return wrap;
  }

  function lockerForm(kind) {
    if (!me) { nav('/login'); return; }
    const p = me.policy;
    const n = now();
    const recipient = recipientsInput();
    const rlang = h('select', {}, cfg.languages.map((l) => h('option', { value: l, selected: l === lang }, t('lang.' + l))));
    const title = h('input', { maxlength: 200 });
    const message = h('textarea', { rows: 4, maxlength: 4000 });
    const access = h('input', { type: 'datetime-local', required: true, value: toLocalInput(n + p.access_default), min: toLocalInput(n), max: toLocalInput(n + p.access_max) });
    const expires = h('input', { type: 'datetime-local', required: true, value: toLocalInput(n + p.retention_default), min: toLocalInput(n), max: toLocalInput(n + p.retention_max) });
    const maxDl = h('input', { type: 'number', min: 1, max: p.downloads_max, value: p.downloads_default, class: 'num' });
    const maxFiles = h('input', { type: 'number', min: 1, max: p.invite_max_max_files, value: p.invite_default_max_files, class: 'num' });
    const quota = sizeInput(p.invite_default_quota, p.invite_max_quota);
    const e2e = h('input', { type: 'checkbox', checked: p.e2e_default });
    const kdEmail = h('input', { type: 'radio', name: 'kd', value: 'email', checked: true });
    const kdManual = h('input', { type: 'radio', name: 'kd', value: 'manual' });
    const secBox = h('div', {});
    const ack = h('input', { type: 'checkbox' });
    const ackBox = h('label', { class: 'ack', hidden: true }, ack, ' ', t('dane.ack'));
    const kdBox = h('div', { class: 'subfield', hidden: !p.e2e_default },
      h('label', {}, kdEmail, ' ', t('form.key_email')), secBox, ackBox, h('label', {}, kdManual, ' ', t('form.key_manual')),
      h('div', { class: 'hint' }, t('form.key_hint')));
    let secVerdict = null;
    // Inform the owner (as soon as possible) how securely the key email would travel.
    async function updateSec() {
      clear(secBox); ackBox.hidden = true; ack.checked = false; secVerdict = null;
      const emails = recipient.emails();
      if (!e2e.checked || !kdEmail.checked || !emails.length) return;
      const key = emails.join(',');
      secBox.append(h('div', { class: 'hint' }, t('dane.checking')));
      const sum = await mailSecSummary(emails);
      if (recipient.emails().join(',') !== key) return;
      secVerdict = sum;
      clear(secBox).append(sum.el);
      ackBox.hidden = sum.ok || kind !== 'invite';
    }
    e2e.addEventListener('change', () => { kdBox.hidden = !e2e.checked; updateSec(); });
    kdEmail.addEventListener('change', updateSec);
    kdManual.addEventListener('change', updateSec);
    recipient.addEventListener('change', updateSec);
    const allowDl = h('input', { type: 'checkbox' });
    const allowDel = h('input', { type: 'checkbox' });
    const allowRep = h('input', { type: 'checkbox' });
    // Shares: let the recipient upload files back into the same locker.
    const allowUp = h('input', { type: 'checkbox' });
    const upLimits = h('div', { class: 'subfield', hidden: true },
      field(t('form.max_files'), maxFiles, t('form.max', { v: p.invite_max_max_files })),
      field(t('form.quota'), quota, t('form.max', { v: fmtSize(p.invite_max_quota) })));
    allowUp.addEventListener('change', () => { upLimits.hidden = !allowUp.checked; });
    // On by default; off lets anyone with the code in as one shared anonymous recipient.
    const reqVerify = h('input', { type: 'checkbox', checked: true });
    const notify = h('input', { type: 'email', placeholder: me.email });
    const exts = h('input', { value: p.extensions_default === '*' ? '' : p.extensions_default, placeholder: t('form.ext_any') });
    const regex = h('input', { value: p.filename_regex_default, class: 'mono' });
    const isInvite = kind === 'invite';
    const globalHints = [];
    if (p.extensions_global !== '*') globalHints.push(t('form.ext_global', { list: p.extensions_global }));
    if (p.filename_regex_global) globalHints.push(t('form.regex_global', { re: p.filename_regex_global }));

    const form = h('form', {
      class: 'card form', onsubmit: async (e) => {
        e.preventDefault();
        const btn = e.submitter; if (btn) btn.disabled = true;
        try {
          const body = {
            kind, recipients: recipient.emails(), lang: rlang.value, owner_lang: lang, title: title.value, message: message.value,
            access_until: Math.min(fromLocalInput(access.value), now() + p.access_max),
            expires_at: Math.min(fromLocalInput(expires.value), now() + p.retention_max),
            e2e: e2e.checked, allowed_extensions: exts.value.trim() || '*', filename_regex: regex.value,
            send: isInvite,
          };
          if (!body.recipients.length) { flash(t('form.recipients_required')); recipient.input.focus(); return; }
          let key = null;
          if (e2e.checked) {
            key = E2E.newKey();
            body.key_check = await E2E.keyCheck(key);
            body.key_delivery = kdManual.checked ? 'manual' : 'email';
            if (body.key_delivery === 'email' && isInvite) body.key = key;
          }
          if (isInvite && e2e.checked && kdEmail.checked && !ackBox.hidden && !ack.checked) {
            flash(t('dane.ack_required')); return;
          }
          body.accept_insecure_key_delivery = ack.checked;
          if (isInvite) {
            Object.assign(body, { max_files: Number(maxFiles.value), quota_bytes: quota.bytes(), allow_download: allowDl.checked, allow_delete: allowDel.checked, allow_replace: allowRep.checked, notify_email: notify.value });
          } else if (allowUp.checked) {
            Object.assign(body, { allow_upload: true, max_files: Number(maxFiles.value), quota_bytes: quota.bytes() });
          }
          body.max_downloads = Number(maxDl.value);
          if (p.verification_optional) body.require_verification = reqVerify.checked;
          const locker = await withKeyMailConfirm(body.recipients, (accept) =>
            api('POST', '/lockers', { ...body, accept_insecure_key_delivery: body.accept_insecure_key_delivery || accept }));
          if (!locker) return;
          if (key) keyStore.set(locker.code, key);
          sessionStorage.setItem('koffer.created', locker.code);
          nav('/c/' + locker.code);
        } catch (err) { flash(errText(err)); } finally { if (btn) btn.disabled = false; }
      },
    },
    h('h1', {}, t(isInvite ? 'form.invite_title' : 'form.share_title')),
    h('p', { class: 'muted' }, t(isInvite ? 'form.invite_intro' : 'form.share_intro')),
    h('div', { class: 'grid2' },
      field(t('form.recipients'), recipient, t(isInvite ? 'form.recipient_invite_hint' : 'form.recipients_hint')),
      field(t('form.recipient_lang'), rlang)),
    field(t('form.title_field'), title),
    field(t('form.message'), message),
    h('div', { class: 'grid2' },
      field(t('form.access_until'), access, t('form.max', { v: fmtDate(n + p.access_max) })),
      field(t('form.expires_at'), expires, t('form.max', { v: fmtDate(n + p.retention_max) }))),
    isInvite ? field(t('form.quota'), quota, t('form.max', { v: fmtSize(p.invite_max_quota) })) : null,
    check(t('form.e2e'), e2e, t('form.e2e_hint')), kdBox,
    h('details', { class: 'advanced' }, h('summary', {}, t('form.advanced')),
      field(t('form.max_downloads'), maxDl, t(isInvite ? 'form.max_downloads_invite_hint' : 'form.max_downloads_hint') + ' ' + t('form.max', { v: p.downloads_max })),
      p.verification_optional ? check(t('form.require_verification'), reqVerify, t('form.require_verification_hint')) : null,
      isInvite ? [
        field(t('form.max_files'), maxFiles, t('form.max', { v: p.invite_max_max_files })),
        check(t('form.allow_download'), allowDl), check(t('form.allow_delete'), allowDel), check(t('form.allow_replace'), allowRep),
        field(t('form.notify'), notify, t('form.notify_hint')),
      ] : [check(t('form.allow_upload'), allowUp, t('form.allow_upload_hint')), upLimits],
      field(t('form.extensions'), exts, t('form.extensions_hint')),
      field(t('form.regex'), regex, t('form.regex_hint')),
      globalHints.length ? h('div', { class: 'hint' }, globalHints.join(' ')) : null),
    h('div', { class: 'actions' },
      link('/app', t('common.cancel'), 'btn btn-ghost'),
      h('button', { class: 'btn btn-primary', type: 'submit' }, t(isInvite ? 'form.create_invite' : 'form.create_share'))));
    page(form);
    recipient.input.focus();
  }

  // ------------------------------------------------------------------ locker page
  async function lockerPage(code) {
    const m = location.hash.match(/[#&]k=([A-Za-z0-9_-]{43})/);
    if (m) {
      keyStore.set(code, m[1]);
      history.replaceState(null, '', location.pathname); // keep the key out of the address bar/history
    }
    const box = h('div', {}, h('p', { class: 'muted' }, t('common.loading')));
    page(box);
    let view;
    try {
      view = await api('POST', `/c/${encodeURIComponent(code)}/open`, {});
    } catch (e) {
      clear(box).append(h('div', { class: 'card narrow center' }, h('h2', {}, t('locker.not_found')), h('p', { class: 'muted' }, t('locker.not_found_hint')), link('/', t('common.back'), 'btn')));
      return;
    }
    if (view.verify) { verifyGuest(box, view.code); return; }
    renderLocker(clear(box), view);
  }

  function verifyGuest(box, code) {
    const email = h('input', { type: 'email', required: true, autocomplete: 'email' });
    const otp = h('input', { required: true, autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 12, class: 'otp' });
    const step2 = h('form', {
      class: 'card narrow', hidden: true, onsubmit: async (e) => {
        e.preventDefault();
        try {
          const view = await api('POST', `/c/${code}/verify`, { email: email.value, code: otp.value });
          clear(box); renderLocker(box, view);
        } catch (err) { flash(errText(err)); otp.select(); }
      },
    }, h('h2', {}, t('login.code_title')), h('p', { class: 'muted' }, t('verify.code_sent')), field(t('login.code'), otp),
    h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, t('login.verify'))));
    const step1 = h('form', {
      class: 'card narrow', onsubmit: async (e) => {
        e.preventDefault();
        try {
          await api('POST', `/c/${code}/otp`, { email: email.value, lang });
          step1.hidden = true; step2.hidden = false; otp.focus();
        } catch (err) { flash(errText(err)); }
      },
    }, h('h2', {}, t('verify.title')), h('p', { class: 'muted' }, t('verify.intro')), field(t('login.email'), email),
    h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, t('login.send'))));
    clear(box).append(step1, step2);
    email.focus();
  }

  async function refresh(box, code) {
    try {
      const view = await api('GET', `/c/${encodeURIComponent(code)}`);
      clear(box); renderLocker(box, view);
    } catch (e) { flash(errText(e)); }
  }

  // Copy button: icon only (labelled for assistive technology), or icon + text when a label is given.
  function copyBtn(text, label) {
    const ico = h('span', { class: 'icon-slot' }, icon('copy', 16));
    const btn = h('button', {
      class: 'btn btn-small' + (label ? '' : ' btn-icon'), type: 'button', title: label || t('common.copy'), 'aria-label': label || t('common.copy'),
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(text);
          clear(ico).append(icon('check', 16));
          setTimeout(() => clear(ico).append(icon('copy', 16)), 1500);
          flash(t('common.copied'), 'ok');
        } catch { flash(t('common.copy_failed')); }
      },
    }, ico, label || null);
    return btn;
  }

  function validationBadge(f, view) {
    if (f.e2e) return view.validation_enabled ? h('span', { class: 'badge badge-warn', title: t('val.skipped_e2e_hint') }, t('val.skipped_e2e')) : null;
    const cls = { passed: 'badge-ok', failed: 'badge-bad', error: 'badge-bad', pending: 'badge-warn', running: 'badge-warn' }[f.validation];
    return f.validation === 'none' ? null : h('span', { class: 'badge ' + (cls || ''), title: f.validation_output || '' }, t('val.' + f.validation));
  }

  function renderLocker(box, view) {
    const code = view.code;
    const isOwner = view.role === 'owner';
    const key = view.e2e ? keyStore.get(code) : null;
    const state = { key, keyOk: false };
    const header = isOwner
      ? t(view.kind === 'invite' ? 'locker.owner_invite_title' : 'locker.owner_share_title', { email: recipientSummary(emailsOf(view)) })
      : t(view.kind === 'invite' ? 'locker.guest_invite_title' : 'locker.guest_share_title', { owner: view.owner_email });

    const top = h('div', { class: 'card' },
      h('div', { class: 'toolbar' },
        h('div', {}, h('h1', {}, view.title || header), view.title ? h('p', { class: 'muted' }, header) : null),
        h('div', { class: 'codebox' }, h('span', { class: 'muted small' }, t('locker.code')), h('span', { class: 'mono strong' }, code), copyBtn(code),
          isOwner ? h('button', { class: 'btn btn-icon', type: 'button', title: t('owner.title'), 'aria-label': t('owner.title'),
            onclick: () => openManage(box, view, state) }, icon('settings')) : null)),
      view.message ? h('blockquote', { class: 'message' }, view.message) : null,
      h('dl', { class: 'facts' },
        h('dt', {}, t('locker.access_until')), h('dd', {}, fmtDate(view.access_until), !view.access_open ? h('span', { class: 'badge badge-bad' }, view.revoked ? t('locker.revoked') : t('locker.closed')) : null),
        h('dt', {}, t('locker.expires_at')), h('dd', {}, fmtDate(view.expires_at)),
        view.kind === 'invite' || view.allow_upload ? [
          h('dt', {}, t(view.kind === 'invite' ? 'locker.files' : 'locker.uploads')), h('dd', {}, `${view.limits.used_files} / ${view.limits.max_files}`),
          h('dt', {}, t('locker.quota')), h('dd', {}, `${fmtSize(view.limits.used_bytes)} / ${fmtSize(view.limits.quota_bytes)}`),
        ] : null,
        view.kind === 'share' || view.perms.download ? [h('dt', {}, t('locker.max_downloads')), h('dd', {}, String(view.limits.max_downloads))] : null,
        view.e2e ? [h('dt', {}, t('locker.encryption')), h('dd', {}, h('span', { class: 'badge badge-e2e' }, t('locker.e2e')))] : null,
        isOwner && view.require_verification === false
          ? [h('dt', {}, t('locker.verification')), h('dd', {}, h('span', { class: 'badge badge-warn' }, t('locker.no_verification')))] : null));

    const banners = h('div', {});
    if (view.e2e && view.validation_enabled) banners.append(h('div', { class: 'banner banner-warn' }, t('locker.e2e_not_validated')));

    // Key handling for end-to-end encrypted lockers.
    const keyCard = h('div', {});
    async function setupKey() {
      clear(keyCard);
      if (!view.e2e) { renderUpload(); renderFiles(); return; }
      if (state.key) {
        try { state.keyOk = (await E2E.keyCheck(state.key)) === view.key_check; } catch { state.keyOk = false; }
      }
      if (state.keyOk) {
        const parts = [h('span', { class: 'badge badge-ok' }, t('key.loaded'))];
        if (isOwner) {
          const keyLink = `${location.origin}/c/${code}#k=${state.key}`;
          const keyFile = () => saveBlob(new Blob([t('key.file', { code, key: state.key, link: keyLink, site: cfg.site_name, recipient: emailsOf(view).join(', ') })],
            { type: 'text/plain' }), `key-${code}.txt`);
          const justCreated = sessionStorage.getItem('koffer.created') === code;
          const reveal = h('div', { class: 'keyreveal', hidden: !justCreated },
            justCreated ? h('h3', {}, t('key.created_title')) : null,
            h('p', {}, t('key.owner_hint')),
            view.key_delivery === 'manual' ? h('p', { class: 'strong' }, t('key.manual_hint')) : null,
            h('div', { class: 'mono wrap keyvalue' }, state.key),
            h('div', { class: 'actions start' }, copyBtn(state.key, t('key.copy_key')), copyBtn(keyLink, t('key.copy_link')),
              h('button', { class: 'btn btn-small', type: 'button', onclick: keyFile }, t('key.download'))));
          parts.push(h('button', { class: 'btn btn-small', onclick: () => { reveal.hidden = !reveal.hidden; } }, t('key.show')), reveal);
        }
        parts.push(h('button', { class: 'btn btn-small btn-ghost', onclick: () => { keyStore.del(code); state.key = null; state.keyOk = false; setupKey(); renderFiles(); } }, t('key.forget')));
        keyCard.append(h('div', { class: 'card keycard' }, ...parts));
      } else {
        const inp = h('input', { class: 'mono', placeholder: t('key.placeholder'), autocomplete: 'off', spellcheck: 'false' });
        keyCard.append(h('form', {
          class: 'card keycard', onsubmit: async (e) => {
            e.preventDefault();
            const k = parseKeyInput(inp.value);
            if (!k || (await E2E.keyCheck(k)) !== view.key_check) { flash(t('key.wrong')); return; }
            keyStore.set(code, k); state.key = k; setupKey(); renderFiles();
          },
        }, h('h3', {}, t('key.needed')), h('p', { class: 'muted' }, t('key.needed_hint')), inp,
        h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, t('key.use')))));
      }
      renderUpload(); renderFiles();
    }

    const uploadCard = h('div', {});
    const filesCard = h('div', { class: 'card' });
    function renderUpload() {
      clear(uploadCard);
      if (!view.perms.upload) return;
      if (view.e2e && !state.keyOk) return;
      const input = h('input', { type: 'file', multiple: true, class: 'visually-hidden', id: 'fileinput' });
      const queue = h('div', { class: 'queue' });
      const go = (files) => uploadFiles(view, state, [...files], queue, () => refresh(box, code));
      input.addEventListener('change', () => { go(input.files); input.value = ''; });
      const drop = h('label', {
        class: 'dropzone', for: 'fileinput',
        ondragover: (e) => { e.preventDefault(); drop.classList.add('over'); },
        ondragleave: () => drop.classList.remove('over'),
        ondrop: (e) => { e.preventDefault(); drop.classList.remove('over'); go(e.dataTransfer.files); },
      }, h('span', { class: 'strong' }, t('up.drop')), h('span', { class: 'muted small' }, t('up.or_click')));
      const rules = [];
      const ex = [view.limits.extensions, view.limits.extensions_global].filter((x) => x && x !== '*');
      if (ex.length) rules.push(t('up.allowed_ext', { list: ex.join(' ∩ ') }));
      const re = [view.limits.filename_regex, view.limits.filename_regex_global].filter((x) => x);
      if (re.length) rules.push(t('up.regex', { re: re.join('  &  ') }));
      rules.push(t('up.max_size', { size: fmtSize(view.limits.max_file_size) }));
      uploadCard.append(h('div', { class: 'card' }, h('h2', {}, t('up.title')),
        view.kind === 'share' && !isOwner ? h('p', { class: 'muted' }, t('up.reply_hint', { owner: view.owner_email })) : null, input, drop,
        h('div', { class: 'hint' }, rules.join(' · ')), queue));
    }

    function renderFiles() {
      clear(filesCard).append(h('h2', {}, t('files.title')));
      if (!view.files.length) { filesCard.append(h('p', { class: 'muted' }, t('files.empty'))); return; }
      const canDl = view.perms.download && (!view.e2e || state.keyOk);
      filesCard.append(h('table', { class: 'table files' },
        h('thead', {}, h('tr', {}, [t('files.name'), t('files.size'), t('files.uploaded'), t('files.status'), ''].map((x) => h('th', {}, x)))),
        h('tbody', {}, view.files.map((f) => {
          const nameCell = h('td', {}, h('div', { class: 'strong break' }, f.name),
            h('details', { class: 'sha' }, h('summary', {}, 'SHA-256'), h('code', { class: 'wrap' }, f.sha256),
              f.e2e ? h('div', { class: 'hint' }, t('files.sha_ciphertext')) : null));
          const actions = h('td', { class: 'actions-cell' });
          if (canDl) {
            if (f.safe) actions.append(h('button', { class: 'btn btn-small btn-primary', onclick: () => download(view, state, f, false) }, t('files.download')));
            else if (f.validation !== 'failed' || isOwner) {
              actions.append(h('button', { class: 'btn btn-small btn-danger', onclick: () => confirmUnsafe(view, state, f) }, t('files.download_unsafe')));
            }
            if (f.downloads_left !== undefined && !isOwner) actions.append(h('div', { class: 'hint' }, t('files.downloads_left', { n: f.downloads_left })));
          }
          const mine = isOwner || f.uploaded_by === view.email;  // only the owner may touch others' files
          if (view.perms.replace && mine && (!view.e2e || state.keyOk)) {
            const inp = h('input', { type: 'file', class: 'visually-hidden' });
            inp.addEventListener('change', () => {
              if (inp.files[0]) uploadFiles(view, state, [inp.files[0]], uploadCard.querySelector('.queue') || filesCard, () => refresh(box, code), f.id);
            });
            actions.append(h('label', { class: 'btn btn-small' }, t('files.replace'), inp));
          }
          if (view.perms.delete && mine) {
            actions.append(h('button', {
              class: 'btn btn-small btn-ghost', onclick: async () => {
                if (!confirm(t('files.confirm_delete', { name: f.name }))) return;
                try { await api('DELETE', `/c/${code}/files/${f.id}`); refresh(box, code); } catch (e) { flash(errText(e)); }
              },
            }, t('files.delete')));
          }
          return h('tr', {}, nameCell, h('td', { class: 'nowrap' }, fmtSize(f.e2e ? e2ePlainSize(f) : f.size)),
            h('td', { class: 'nowrap' }, fmtDate(f.created_at), (isOwner && view.kind === 'invite') || view.allow_upload ? h('div', { class: 'hint' }, f.uploaded_by) : null),
            h('td', {}, validationBadge(f, view)), actions);
        }))));
    }

    box.append(top, banners, keyCard, uploadCard, filesCard);
    if (isOwner && view.pending_recipients.length) box.append(pendingSend(box, view, state));
    setupKey();
    // Poll while validation is in progress.
    if (view.files.some((f) => f.validation === 'pending' || f.validation === 'running')) {
      setTimeout(() => { if (document.body.contains(filesCard) && !document.querySelector('.queue .item:not(.done)')) refresh(box, code); }, 5000);
    }
  }

  function e2ePlainSize(f) {
    const cs = f.e2e_chunk_size + E2E.TAG;
    const n = Math.max(1, Math.ceil(f.size / cs));
    return f.size - n * E2E.TAG;
  }

  // Email the locker to recipients: the given ones, or (by default) those not notified yet.
  async function sendToRecipients(box, view, state, onError, targets) {
    if (view.e2e && view.key_delivery === 'email' && !state.keyOk) { onError(t('owner.key_needed')); return false; }
    const to = targets || (view.pending_recipients.length ? view.pending_recipients : emailsOf(view));
    try {
      const r = await withKeyMailConfirm(to, (accept) => api('POST', `/lockers/${view.code}/notify`,
        { key: view.e2e && view.key_delivery === 'email' ? state.key : null, recipients: to, accept_insecure_key_delivery: accept }));
      if (!r) return false;
      flash(t('owner.sent', { email: to.join(', ') }), 'ok'); sessionStorage.removeItem('koffer.created'); refresh(box, view.code);
      return true;
    } catch (err) { onError(errText(err)); return false; }
  }

  function keyMailStatus(view, emails) {
    const line = h('div', { class: 'notify-sec' });
    if (view.e2e && view.key_delivery === 'email' && view.access_open && emails.length) mailSecSummary(emails).then((x) => line.append(x.el));
    return line;
  }

  // Shown on the page while recipients have not been notified: the required next step.
  function pendingSend(box, view, state) {
    const all = view.pending_recipients.length === view.recipients.length;
    const text = all ? t(view.kind === 'share' ? 'owner.not_sent_share' : 'owner.not_sent')
      : t('owner.pending_some', { list: view.pending_recipients.join(', ') });
    return h('div', { class: 'card owner' },
      h('div', { class: 'notify-block' },
        h('p', { class: 'banner banner-info' }, text),
        h('button', { class: 'btn btn-primary', onclick: () => sendToRecipients(box, view, state, (m) => flash(m)), disabled: !view.access_open }, t('owner.send'))),
      keyMailStatus(view, view.pending_recipients));
  }

  // Management of a locker, in a modal behind the cogwheel.
  function openManage(box, view, state) {
    const errBox = h('div', { role: 'alert' });
    const content = h('div', {});
    const ui = {
      error: (m) => clear(errBox).append(h('div', { class: 'flash flash-error' }, m)),
      close: () => dlg.close(),
      // Re-render the modal (and the page) after an immediate change such as adding a recipient.
      reload: async () => {
        try {
          view = await api('GET', `/lockers/${view.code}`);
          clear(errBox); clear(content).append(managePanel(box, view, state, ui)); refresh(box, view.code);
        } catch (e) { ui.error(errText(e)); }
      },
    };
    content.append(managePanel(box, view, state, ui));
    const dlg = h('dialog', { class: 'dialog dialog-wide', 'aria-labelledby': 'manage-title' },
      h('div', { class: 'dialog-head' }, h('h2', { id: 'manage-title' }, t('owner.title')),
        h('button', { class: 'btn btn-ghost', type: 'button', 'aria-label': t('common.close'), onclick: ui.close }, '×')),
      errBox, content);
    dlg.addEventListener('close', () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
  }

  function managePanel(box, view, state, ui) {
    const p = me ? me.policy : null;
    const code = view.code;
    const n = now();
    const access = h('input', { type: 'datetime-local', value: toLocalInput(Math.max(view.access_until, n + 60)), min: toLocalInput(n) });
    const expires = h('input', { type: 'datetime-local', value: toLocalInput(view.expires_at), min: toLocalInput(n) });
    if (p) { access.max = toLocalInput(n + p.access_max); expires.max = toLocalInput(n + p.retention_max); }
    const maxDl = h('input', { type: 'number', min: 1, value: view.limits.max_downloads || 1, class: 'num' });
    const maxFiles = h('input', { type: 'number', min: 1, value: view.limits.max_files || (p ? p.invite_default_max_files : 10), class: 'num' });
    const quota = sizeInput(view.limits.quota_bytes || (p ? p.invite_default_quota : 1024 ** 3), p ? p.invite_max_quota : Number.MAX_SAFE_INTEGER);
    const revoked = h('input', { type: 'checkbox', checked: view.revoked });
    const reqVerify = h('input', { type: 'checkbox', checked: view.require_verification !== false });
    const allowUp = h('input', { type: 'checkbox', checked: view.allow_upload });
    const limitsBox = h('div', { class: 'grid2', hidden: view.kind === 'share' && !view.allow_upload },
      field(t('form.max_files'), maxFiles), field(t('form.quota'), quota));
    allowUp.addEventListener('change', () => { limitsBox.hidden = !allowUp.checked; });
    const sendMail = h('input', { type: 'checkbox' });
    async function save(e) {
      e.preventDefault();
      const body = {
        access_until: fromLocalInput(access.value), expires_at: fromLocalInput(expires.value), revoked: revoked.checked,
      };
      if (p) { body.access_until = Math.min(body.access_until, now() + p.access_max); body.expires_at = Math.min(body.expires_at, now() + p.retention_max); }
      if (view.kind === 'share') body.allow_upload = allowUp.checked;
      if (view.kind === 'invite' || allowUp.checked) { body.max_files = Number(maxFiles.value); body.quota_bytes = quota.bytes(); }
      body.max_downloads = Number(maxDl.value);
      if (p && p.verification_optional) body.require_verification = reqVerify.checked;
      if (sendMail.checked) { body.send = true; if (view.e2e && view.key_delivery === 'email') body.key = state.key; }
      try {
        const r = await withKeyMailConfirm(emailsOf(view), (accept) => api('PATCH', `/lockers/${code}`, { ...body, accept_insecure_key_delivery: accept }));
        if (r) { ui.close(); flash(t('owner.saved'), 'ok'); refresh(box, code); }
      } catch (err) { ui.error(errText(err)); }
    }
    const adder = recipientsInput();
    async function addRecipients() {
      const add = adder.emails();
      if (!add.length) return;
      try { await api('PATCH', `/lockers/${code}`, { add_recipients: add }); ui.reload(); } catch (err) { ui.error(errText(err)); }
    }
    const recipientsBox = h('div', { class: 'recipients' },
      h('h3', {}, t('owner.recipients_title')),
      h('ul', { class: 'rlist' }, view.recipients.map((x) => h('li', {},
        h('div', {}, h('div', { class: 'strong break' }, x.email),
          h('div', { class: 'muted small' }, x.notified_at ? t('owner.notified_on', { date: fmtDate(x.notified_at) }) : t('owner.not_notified'))),
        h('div', { class: 'rl-actions' },
          h('button', {
            class: 'btn btn-small', type: 'button', disabled: !view.access_open,
            onclick: async () => { if (await sendToRecipients(box, view, state, ui.error, [x.email])) ui.reload(); },
          }, t(x.notified_at ? 'owner.resend' : 'owner.send_one')),
          view.recipients.length > 1 ? h('button', {
            class: 'btn btn-small btn-ghost', type: 'button',
            onclick: async () => {
              if (!confirm(t('owner.confirm_remove', { email: x.email }))) return;
              try { await api('PATCH', `/lockers/${code}`, { remove_recipients: [x.email] }); ui.reload(); } catch (err) { ui.error(errText(err)); }
            },
          }, t('owner.remove')) : null)))),
      h('div', { class: 'add-row' }, adder, h('button', { class: 'btn', type: 'button', onclick: addRecipients }, t('owner.add'))),
      h('div', { class: 'hint' }, t('owner.add_hint')),
      view.notify_email ? h('p', { class: 'hint' }, t('owner.notify_target', { email: view.notify_email })) : null);
    return h('div', { class: 'owner' },
      recipientsBox,
      keyMailStatus(view, emailsOf(view)),
      h('form', { class: 'form', onsubmit: save },
        h('div', { class: 'grid2' }, field(t('form.access_until'), access), field(t('form.expires_at'), expires)),
        field(t('form.max_downloads'), maxDl, t('owner.downloads_hint')),
        p && p.verification_optional ? check(t('form.require_verification'), reqVerify, t('form.require_verification_hint')) : null,
        view.kind === 'share' ? check(t('form.allow_upload'), allowUp, t('form.allow_upload_hint')) : null,
        limitsBox,
        check(t('owner.revoke'), revoked),
        check(t('owner.send_after_save'), sendMail),
        h('div', { class: 'actions spread' },
          h('button', {
            class: 'btn btn-danger', type: 'button', onclick: async () => {
              if (!confirm(t('owner.confirm_delete'))) return;
              try { await api('DELETE', `/lockers/${code}`); keyStore.del(code); ui.close(); nav('/app'); } catch (err) { ui.error(errText(err)); }
            },
          }, t('owner.delete')),
          h('button', { class: 'btn btn-primary', type: 'submit' }, t('owner.save')))));
  }

  // ------------------------------------------------------------------ uploads
  const PARALLEL = 3;
  async function uploadFiles(view, state, files, queue, done, replaces) {
    let ok = 0;
    for (const file of files) {
      const bar = h('progress', { max: 100, value: 0 });
      const status = h('span', { class: 'muted small' }, t('up.preparing'));
      const ctl = { aborted: false, id: null };
      const cancel = h('button', {
        class: 'btn btn-small btn-ghost', onclick: async () => {
          ctl.aborted = true;
          if (ctl.id) { try { await api('DELETE', `/uploads/${ctl.id}`); } catch { /* ignore */ } }
        },
      }, t('common.cancel'));
      const item = h('div', { class: 'item' }, h('div', { class: 'strong break' }, file.name), bar, status, cancel);
      queue.append(item);
      try {
        await uploadOne(view, state, file, replaces, ctl, (frac, msg) => { bar.value = Math.round(frac * 100); status.textContent = msg; });
        item.classList.add('done'); cancel.remove(); status.textContent = t('up.done'); ok++;
      } catch (e) {
        item.classList.add('done', 'failed'); cancel.remove();
        status.textContent = ctl.aborted ? t('up.cancelled') : errText(e);
      }
    }
    if (ok) { flash(t('up.finished', { n: ok }), 'ok'); setTimeout(done, 800); }
  }

  async function uploadOne(view, state, file, replaces, ctl, progress) {
    const e2e = view.e2e;
    const cs = view.limits.chunk_size;
    const plainChunk = e2e ? cs - E2E.TAG : cs;
    const nChunks = Math.max(1, Math.ceil(file.size / plainChunk));
    const storedSize = e2e ? file.size + nChunks * E2E.TAG : file.size;
    let salt = null; let fileKey = null;
    if (e2e) {
      salt = crypto.getRandomValues(new Uint8Array(16));
      fileKey = await E2E.derive(state.key, salt, 'koffer-e2e-file-v1');
    }
    const up = await api('POST', `/c/${view.code}/uploads`, {
      name: file.name, size: storedSize, content_type: e2e ? '' : (file.type || ''), replaces: replaces || null, e2e_salt: salt ? b64u(salt) : null,
    });
    ctl.id = up.id;
    if (up.chunk_count !== nChunks) throw new Error('chunk count mismatch');
    const storedHash = new Sha256(); const plainHash = e2e ? new Sha256() : null;
    let sent = 0; const inflight = new Set();
    const put = async (i, body) => {
      const sum = await sha256Hex(body);
      for (let attempt = 0; ; attempt++) {
        if (ctl.aborted) throw new Error('aborted');
        try {
          const r = await fetch(`/api/uploads/${up.id}/chunks/${i}`, { method: 'PUT', headers: { 'X-Koffer': '1', 'X-Chunk-Sha256': sum, 'Content-Type': 'application/octet-stream' }, body });
          if (r.ok) break;
          const d = await r.json().catch(() => ({}));
          if (r.status < 500 && r.status !== 422 && r.status !== 429) throw new ApiError(r.status, d.error, d.message);
          if (attempt >= 4) throw new ApiError(r.status, d.error || 'internal', d.message || r.statusText);
        } catch (e) {
          if (e instanceof ApiError || attempt >= 4) throw e;
        }
        await new Promise((res) => setTimeout(res, 1000 * 2 ** attempt));
      }
      sent += body.length;
      progress(sent / Math.max(1, storedSize), t('up.uploading', { done: fmtSize(sent), total: fmtSize(storedSize) }));
    };
    for (let i = 0; i < nChunks; i++) {
      if (ctl.aborted) throw new Error('aborted');
      const plain = new Uint8Array(await file.slice(i * plainChunk, Math.min(file.size, (i + 1) * plainChunk)).arrayBuffer());
      let body = plain;
      if (e2e) { plainHash.update(plain); body = await E2E.encryptChunk(fileKey, i, i === nChunks - 1, plain); }
      storedHash.update(body);
      const p = put(i, body).finally(() => inflight.delete(p));
      inflight.add(p);
      if (inflight.size >= PARALLEL) await Promise.race(inflight);
    }
    await Promise.all(inflight);
    progress(1, t('up.verifying'));
    const meta = e2e ? await E2E.sealMeta(state.key, salt, { sha256: plainHash.hex(), size: file.size, type: file.type || '' }) : null;
    await api('POST', `/uploads/${up.id}/complete`, { sha256: storedHash.hex(), e2e_meta: meta });
  }

  // ------------------------------------------------------------------ downloads
  function confirmUnsafe(view, state, f) {
    const dlg = h('dialog', { class: 'dialog' },
      h('h2', { class: 'danger' }, t('unsafe.title')),
      h('p', {}, t(f.validation === 'failed' ? 'unsafe.failed' : 'unsafe.intro', { name: f.name })),
      f.validation_output ? h('pre', { class: 'output' }, f.validation_output) : null,
      h('p', { class: 'strong' }, t('unsafe.extension')),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', onclick: () => dlg.close() }, t('common.cancel')),
        h('button', { class: 'btn btn-danger', onclick: () => { dlg.close(); download(view, state, f, true); } }, t('unsafe.confirm'))));
    dlg.addEventListener('close', () => dlg.remove());
    document.body.append(dlg);
    dlg.showModal();
  }


  // Downloads stream through the service worker (sw.js) straight to disk while
  // being decrypted and verified. Without an active service worker (e.g. some
  // private browsing modes) files are buffered in memory up to MEMORY_LIMIT.
  const MEMORY_LIMIT = 1024 ** 3;
  async function setupServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    try {
      // Trusted Types: the only script URL this app ever creates is its own service worker.
      const url = self.trustedTypes
        ? self.trustedTypes.createPolicy('koffer-sw', { createScriptURL: (u) => { if (u !== '/sw.js') throw new TypeError('blocked'); return u; } }).createScriptURL('/sw.js')
        : '/sw.js';
      await navigator.serviceWorker.register(url, { scope: '/' });
    } catch (e) { console.warn('service worker unavailable', e); }
  }
  const swActive = () => !!(navigator.serviceWorker && navigator.serviceWorker.controller);

  function swDownload(job, onProgress) {
    const sw = navigator.serviceWorker.controller;
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join('');
    const ch = new MessageChannel();
    return new Promise((resolve, reject) => {
      let started = false;
      // Keep the worker alive while the download runs.
      const ping = setInterval(() => sw.postMessage({ type: 'ping' }), 10000);
      const finish = (fn, arg) => { clearInterval(ping); clearTimeout(startTimer); ch.port1.close(); fn(arg); };
      const startTimer = setTimeout(() => { if (!started) finish(reject, new Error('service worker did not start the download')); }, 20000);
      ch.port1.onmessage = (e) => {
        const m = e.data || {};
        if (m.type === 'ready') {
          const a = h('a', { href: '/sw-dl/' + id, class: 'visually-hidden' });
          document.body.append(a); a.click(); a.remove();
        } else if (m.type === 'progress') { started = true; onProgress(m.bytes); }
        else if (m.type === 'done') finish(resolve);
        else if (m.type === 'error') finish(reject, new Error(m.message === 'checksum' ? t('dl.checksum_failed') : m.message));
      };
      sw.postMessage({ type: 'download', id, job }, [ch.port2]);
    });
  }

  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: name, class: 'visually-hidden' });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  async function memoryDownload(job, onProgress) {
    const parts = []; const hash = new Sha256(); let got = 0;
    if (job.e2e) {
      const fileKey = await E2E.derive(job.key, unb64u(job.salt), 'koffer-e2e-file-v1');
      const cs = job.chunkSize + E2E.TAG;
      const n = Math.max(1, Math.ceil(job.size / cs));
      for (let i = 0; i < n; i++) {
        const r = await fetch(job.url, { headers: { Range: `bytes=${i * cs}-${Math.min(job.size, (i + 1) * cs) - 1}` } });
        if (r.status !== 206 && r.status !== 200) throw new Error('HTTP ' + r.status);
        const pt = await E2E.decryptChunk(fileKey, i, i === n - 1, new Uint8Array(await r.arrayBuffer()));
        hash.update(pt); parts.push(pt); got += pt.length; onProgress(got);
      }
    } else {
      const r = await fetch(job.url);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const reader = r.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        hash.update(value); parts.push(value); got += value.length; onProgress(got);
      }
    }
    if (hash.hex() !== job.sha256) throw new Error(t('dl.checksum_failed'));
    saveBlob(new Blob(parts, { type: 'application/octet-stream' }), job.name);
  }

  async function download(view, state, f, unsafe) {
    const name = unsafe ? f.name + '.unsafe' : f.name;
    const plainSize = f.e2e ? e2ePlainSize(f) : f.size;
    const streaming = swActive();
    if (!streaming && f.e2e && plainSize > MEMORY_LIMIT) { flash(t('dl.no_streaming')); return; }
    let job;
    try {
      const meta = f.e2e ? await E2E.openMeta(state.key, unb64u(f.e2e_salt), f.e2e_meta) : null;
      job = { name, size: f.size, plainSize, e2e: f.e2e, sha256: f.e2e ? meta.sha256 : f.sha256,
        key: f.e2e ? state.key : null, salt: f.e2e_salt, chunkSize: f.e2e_chunk_size };
    } catch (e) { flash(t('dl.failed', { name }) + ' ' + (e.message || '')); return; }
    let ticket;
    try { ticket = await api('POST', `/c/${view.code}/files/${f.id}/ticket`, { unsafe }); } catch (e) { flash(errText(e)); return; }
    job.url = ticket.url;
    if (!streaming && !f.e2e && plainSize > MEMORY_LIMIT) {
      // Too large to buffer without a service worker: plain browser download, checksum shown for manual verification.
      const a = h('a', { href: ticket.url, download: name, class: 'visually-hidden' });
      document.body.append(a); a.click(); a.remove();
      flash(t('dl.direct', { sha: f.sha256 }), 'info');
      return;
    }
    const toast = h('div', { class: 'flash flash-info' }, h('span', {}, t('dl.progress', { name })), h('progress', { max: 100, value: 0 }));
    document.getElementById('flash').append(toast);
    const bar = toast.querySelector('progress');
    const onProgress = (bytes) => { bar.value = Math.round((bytes / Math.max(1, plainSize)) * 100); };
    try {
      await (streaming ? swDownload(job, onProgress) : memoryDownload(job, onProgress));
      flash(t('dl.verified', { name }), 'ok');
    } catch (e) {
      flash(t('dl.failed', { name }) + ' ' + (e.message || ''));
    } finally { toast.remove(); }
  }

  // ------------------------------------------------------------------ router
  function route() {
    const p = location.pathname;
    let m;
    if (p === '/') home();
    else if (p === '/login') login();
    else if (p === '/app') dashboard();
    else if (p === '/app/new/share') lockerForm('share');
    else if (p === '/app/new/invite') lockerForm('invite');
    else if ((m = p.match(/^\/c\/([0-9A-Za-z-]{16,24})$/))) lockerPage(m[1].toUpperCase());
    else page(h('div', { class: 'card narrow center' }, h('h2', {}, t('common.not_found')), link('/', t('common.back'), 'btn')));
    window.scrollTo(0, 0);
  }
  window.addEventListener('popstate', route);

  async function init() {
    try { cfg = await (await fetch('/api/config', { headers: { 'X-Koffer': '1' } })).json(); } catch { /* keep defaults */ }
    const wanted = [localStorage.getItem('koffer.lang'), ...(navigator.languages || []).map((l) => l.slice(0, 2)), cfg.default_lang, 'en'];
    const l = wanted.find((x) => x && cfg.languages.includes(x)) || 'en';
    try { await loadLang(l); } catch { /* fall back to keys */ }
    setupServiceWorker();
    await loadMe();
    renderHeader();
    route();
  }
  document.addEventListener('DOMContentLoaded', init);
})();
