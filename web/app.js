// ossfs web client. No dependencies; the DOM is only ever built with
// createElement/textContent so the strict CSP + Trusted Types policy holds.
'use strict';
(() => {
  const { Sha256, sha256Hex, b64u, unb64u, E2E } = self.OssfsCrypto;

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
    localStorage.setItem('ossfs.lang', l);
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
    const opt = { method, headers: { 'X-OSSFS': '1' }, credentials: 'same-origin' };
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
    get: (code) => localStorage.getItem('ossfs.key.' + code),
    set: (code, k) => localStorage.setItem('ossfs.key.' + code, k),
    del: (code) => localStorage.removeItem('ossfs.key.' + code),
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
      right.append(link('/app', t('nav.transfers'), 'btn btn-ghost'),
        h('span', { class: 'who', title: me.email }, me.email),
        h('button', { class: 'btn btn-ghost', onclick: logout }, t('nav.logout')));
    } else {
      right.append(link('/login', t('nav.login'), 'btn btn-primary'));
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
    const email = h('input', { type: 'email', required: true, autocomplete: 'email', id: 'email', value: localStorage.getItem('ossfs.email') || '' });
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
    h('label', { for: 'otp' }, t('login.code')), code,
    h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, t('login.verify'))));
    const step1 = h('form', {
      class: 'card narrow', onsubmit: async (e) => {
        e.preventDefault();
        const btn = e.submitter; if (btn) btn.disabled = true;
        try {
          await api('POST', '/auth/request', { email: email.value, lang });
          localStorage.setItem('ossfs.email', email.value);
          step1.hidden = true; step2.hidden = false; code.focus();
        } catch (err) { flash(errText(err)); } finally { if (btn) btn.disabled = false; }
      },
    }, h('h2', {}, t('login.title')), h('p', { class: 'muted' }, t('login.intro')),
    h('label', { for: 'email' }, t('login.email')), email,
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
      const { contexts } = await api('GET', '/contexts');
      clear(list);
      if (!contexts.length) { list.append(h('p', { class: 'muted' }, t('dash.empty'))); return; }
      list.append(h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, [t('dash.col_kind'), t('dash.col_recipient'), t('dash.col_code'), t('dash.col_files'), t('dash.col_access'), t('dash.col_expires')].map((x) => h('th', {}, x)))),
        h('tbody', {}, contexts.map((c) => h('tr', { class: 'clickable', onclick: () => nav('/c/' + c.code) },
          h('td', {}, h('span', { class: 'badge badge-' + c.kind }, t('kind.' + c.kind)), c.e2e ? h('span', { class: 'badge badge-e2e', title: t('ctx.e2e') }, 'E2E') : null),
          h('td', {}, c.title ? h('div', { class: 'strong' }, c.title) : null, c.recipient_email),
          h('td', { class: 'mono' }, link('/c/' + c.code, c.code)),
          h('td', {}, `${c.file_count} · ${fmtSize(c.bytes)}`),
          h('td', {}, c.revoked ? h('span', { class: 'badge badge-bad' }, t('ctx.revoked')) : (c.access_open ? fmtDate(c.access_until) : h('span', { class: 'badge' }, t('ctx.closed')))),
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
  // Ask the owner to confirm sending a key by email although the transport is not verified secure.
  function confirmInsecureKeyMail(email) {
    return new Promise(async (resolve) => {
      const v = await mailSecurity(email);
      const dlg = h('dialog', { class: 'dialog' },
        h('h2', { class: 'danger' }, t('dane.warn_title')),
        h('p', {}, mailSecText(v).text), h('p', {}, t('dane.advice')),
        h('div', { class: 'actions' },
          h('button', { class: 'btn', onclick: () => { dlg.close(); resolve(false); } }, t('common.cancel')),
          h('button', { class: 'btn btn-danger', onclick: () => { dlg.close(); resolve(true); } }, t('dane.send_anyway'))));
      dlg.addEventListener('close', () => { dlg.remove(); resolve(false); });
      document.body.append(dlg);
      dlg.showModal();
    });
  }
  // Run fn(accept); if the server refuses because of an unverified key email, ask and retry.
  async function withKeyMailConfirm(email, fn) {
    try { return await fn(false); } catch (e) {
      if (!(e instanceof ApiError) || e.code !== 'insecure_key_delivery') throw e;
      if (!(await confirmInsecureKeyMail(email))) return undefined;
      return fn(true);
    }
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

  function ctxForm(kind) {
    if (!me) { nav('/login'); return; }
    const p = me.policy;
    const n = now();
    const recipient = h('input', { type: 'email', required: true, autocomplete: 'off' });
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
      if (!e2e.checked || !kdEmail.checked || !recipient.checkValidity() || !recipient.value) return;
      const email = recipient.value.trim().toLowerCase();
      secBox.append(h('div', { class: 'hint' }, t('dane.checking')));
      const v = await mailSecurity(email);
      if (recipient.value.trim().toLowerCase() !== email) return;
      secVerdict = v;
      clear(secBox).append(mailSecBox(v));
      ackBox.hidden = !!(v && v.status !== 'unverified') || kind !== 'invite';
    }
    e2e.addEventListener('change', () => { kdBox.hidden = !e2e.checked; updateSec(); });
    kdEmail.addEventListener('change', updateSec);
    kdManual.addEventListener('change', updateSec);
    recipient.addEventListener('change', updateSec);
    const allowDl = h('input', { type: 'checkbox' });
    const allowDel = h('input', { type: 'checkbox' });
    const allowRep = h('input', { type: 'checkbox' });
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
            kind, recipient_email: recipient.value, lang: rlang.value, owner_lang: lang, title: title.value, message: message.value,
            access_until: Math.min(fromLocalInput(access.value), now() + p.access_max),
            expires_at: Math.min(fromLocalInput(expires.value), now() + p.retention_max),
            e2e: e2e.checked, allowed_extensions: exts.value.trim() || '*', filename_regex: regex.value,
            send: isInvite,
          };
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
          }
          body.max_downloads = Number(maxDl.value);
          const ctx = await withKeyMailConfirm(body.recipient_email, (accept) =>
            api('POST', '/contexts', { ...body, accept_insecure_key_delivery: body.accept_insecure_key_delivery || accept }));
          if (!ctx) return;
          if (key) keyStore.set(ctx.code, key);
          sessionStorage.setItem('ossfs.created', ctx.code);
          nav('/c/' + ctx.code);
        } catch (err) { flash(errText(err)); } finally { if (btn) btn.disabled = false; }
      },
    },
    h('h1', {}, t(isInvite ? 'form.invite_title' : 'form.share_title')),
    h('p', { class: 'muted' }, t(isInvite ? 'form.invite_intro' : 'form.share_intro')),
    h('div', { class: 'grid2' },
      field(t('form.recipient'), recipient, isInvite ? t('form.recipient_invite_hint') : null),
      field(t('form.recipient_lang'), rlang)),
    field(t('form.title_field'), title),
    field(t('form.message'), message),
    h('div', { class: 'grid2' },
      field(t('form.access_until'), access, t('form.max', { v: fmtDate(n + p.access_max) })),
      field(t('form.expires_at'), expires, t('form.max', { v: fmtDate(n + p.retention_max) }))),
    h('div', { class: 'grid2' },
      field(t('form.max_downloads'), maxDl, t(isInvite ? 'form.max_downloads_invite_hint' : 'form.max_downloads_hint') + ' ' + t('form.max', { v: p.downloads_max })),
      isInvite ? field(t('form.quota'), quota, t('form.max', { v: fmtSize(p.invite_max_quota) })) : null),
    check(t('form.e2e'), e2e, t('form.e2e_hint')), kdBox,
    h('details', { class: 'advanced' }, h('summary', {}, t('form.advanced')),
      isInvite ? [
        field(t('form.max_files'), maxFiles, t('form.max', { v: p.invite_max_max_files })),
        check(t('form.allow_download'), allowDl), check(t('form.allow_delete'), allowDel), check(t('form.allow_replace'), allowRep),
        field(t('form.notify'), notify, t('form.notify_hint')),
      ] : null,
      field(t('form.extensions'), exts, t('form.extensions_hint')),
      field(t('form.regex'), regex, t('form.regex_hint')),
      globalHints.length ? h('div', { class: 'hint' }, globalHints.join(' ')) : null),
    h('div', { class: 'actions' },
      link('/app', t('common.cancel'), 'btn btn-ghost'),
      h('button', { class: 'btn btn-primary', type: 'submit' }, t(isInvite ? 'form.create_invite' : 'form.create_share'))));
    page(form);
    recipient.focus();
  }

  // ------------------------------------------------------------------ context page
  async function contextPage(code) {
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
      clear(box).append(h('div', { class: 'card narrow center' }, h('h2', {}, t('ctx.not_found')), h('p', { class: 'muted' }, t('ctx.not_found_hint')), link('/', t('common.back'), 'btn')));
      return;
    }
    if (view.verify) { verifyGuest(box, view.code); return; }
    renderContext(box, view);
  }

  function verifyGuest(box, code) {
    const email = h('input', { type: 'email', required: true, autocomplete: 'email' });
    const otp = h('input', { required: true, autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 12, class: 'otp' });
    const step2 = h('form', {
      class: 'card narrow', hidden: true, onsubmit: async (e) => {
        e.preventDefault();
        try {
          const view = await api('POST', `/c/${code}/verify`, { email: email.value, code: otp.value });
          clear(box); renderContext(box, view);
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
      clear(box); renderContext(box, view);
    } catch (e) { flash(errText(e)); }
  }

  function copyBtn(text, label) {
    return h('button', {
      class: 'btn btn-small', type: 'button', onclick: async () => {
        try { await navigator.clipboard.writeText(text); flash(t('common.copied'), 'ok'); } catch { flash(t('common.copy_failed')); }
      },
    }, label || t('common.copy'));
  }

  function validationBadge(f, view) {
    if (f.e2e) return view.validation_enabled ? h('span', { class: 'badge badge-warn', title: t('val.skipped_e2e_hint') }, t('val.skipped_e2e')) : null;
    const cls = { passed: 'badge-ok', failed: 'badge-bad', error: 'badge-bad', pending: 'badge-warn', running: 'badge-warn' }[f.validation];
    return f.validation === 'none' ? null : h('span', { class: 'badge ' + (cls || ''), title: f.validation_output || '' }, t('val.' + f.validation));
  }

  function renderContext(box, view) {
    const code = view.code;
    const isOwner = view.role === 'owner';
    const key = view.e2e ? keyStore.get(code) : null;
    const state = { key, keyOk: false };
    const header = isOwner
      ? t(view.kind === 'invite' ? 'ctx.owner_invite_title' : 'ctx.owner_share_title', { email: view.recipient_email })
      : t(view.kind === 'invite' ? 'ctx.guest_invite_title' : 'ctx.guest_share_title', { owner: view.owner_email });

    const top = h('div', { class: 'card' },
      h('div', { class: 'toolbar' },
        h('div', {}, h('h1', {}, view.title || header), view.title ? h('p', { class: 'muted' }, header) : null),
        h('div', { class: 'codebox' }, h('span', { class: 'muted small' }, t('ctx.code')), h('span', { class: 'mono strong' }, code), copyBtn(code))),
      view.message ? h('blockquote', { class: 'message' }, view.message) : null,
      h('dl', { class: 'facts' },
        h('dt', {}, t('ctx.access_until')), h('dd', {}, fmtDate(view.access_until), !view.access_open ? h('span', { class: 'badge badge-bad' }, view.revoked ? t('ctx.revoked') : t('ctx.closed')) : null),
        h('dt', {}, t('ctx.expires_at')), h('dd', {}, fmtDate(view.expires_at)),
        view.kind === 'invite' ? [
          h('dt', {}, t('ctx.files')), h('dd', {}, `${view.limits.used_files} / ${view.limits.max_files}`),
          h('dt', {}, t('ctx.quota')), h('dd', {}, `${fmtSize(view.limits.used_bytes)} / ${fmtSize(view.limits.quota_bytes)}`),
        ] : null,
        view.kind === 'share' || view.perms.download ? [h('dt', {}, t('ctx.max_downloads')), h('dd', {}, String(view.limits.max_downloads))] : null,
        view.e2e ? [h('dt', {}, t('ctx.encryption')), h('dd', {}, h('span', { class: 'badge badge-e2e' }, t('ctx.e2e')))] : null));

    const banners = h('div', {});
    if (view.e2e && view.validation_enabled) banners.append(h('div', { class: 'banner banner-warn' }, t('ctx.e2e_not_validated')));

    // Key handling for end-to-end encrypted contexts.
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
          const keyFile = () => saveBlob(new Blob([t('key.file', { code, key: state.key, link: keyLink, site: cfg.site_name, recipient: view.recipient_email })],
            { type: 'text/plain' }), `key-${code}.txt`);
          const justCreated = sessionStorage.getItem('ossfs.created') === code;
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
      uploadCard.append(h('div', { class: 'card' }, h('h2', {}, t('up.title')), input, drop,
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
          if (view.perms.replace && (!view.e2e || state.keyOk)) {
            const inp = h('input', { type: 'file', class: 'visually-hidden' });
            inp.addEventListener('change', () => {
              if (inp.files[0]) uploadFiles(view, state, [inp.files[0]], uploadCard.querySelector('.queue') || filesCard, () => refresh(box, code), f.id);
            });
            actions.append(h('label', { class: 'btn btn-small' }, t('files.replace'), inp));
          }
          if (view.perms.delete) {
            actions.append(h('button', {
              class: 'btn btn-small btn-ghost', onclick: async () => {
                if (!confirm(t('files.confirm_delete', { name: f.name }))) return;
                try { await api('DELETE', `/c/${code}/files/${f.id}`); refresh(box, code); } catch (e) { flash(errText(e)); }
              },
            }, t('files.delete')));
          }
          return h('tr', {}, nameCell, h('td', { class: 'nowrap' }, fmtSize(f.e2e ? e2ePlainSize(f) : f.size)),
            h('td', { class: 'nowrap' }, fmtDate(f.created_at), isOwner && view.kind === 'invite' ? h('div', { class: 'hint' }, f.uploaded_by) : null),
            h('td', {}, validationBadge(f, view)), actions);
        }))));
    }

    box.append(top, banners, keyCard, uploadCard, filesCard);
    if (isOwner) box.append(ownerPanel(box, view, state));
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

  function ownerPanel(box, view, state) {
    const p = me ? me.policy : null;
    const code = view.code;
    const n = now();
    const access = h('input', { type: 'datetime-local', value: toLocalInput(Math.max(view.access_until, n + 60)), min: toLocalInput(n) });
    const expires = h('input', { type: 'datetime-local', value: toLocalInput(view.expires_at), min: toLocalInput(n) });
    if (p) { access.max = toLocalInput(n + p.access_max); expires.max = toLocalInput(n + p.retention_max); }
    const maxDl = h('input', { type: 'number', min: 1, value: view.limits.max_downloads || 1, class: 'num' });
    const maxFiles = h('input', { type: 'number', min: 1, value: view.limits.max_files || 1, class: 'num' });
    const quota = sizeInput(view.limits.quota_bytes || 1024 ** 3, p ? p.invite_max_quota : Number.MAX_SAFE_INTEGER);
    const revoked = h('input', { type: 'checkbox', checked: view.revoked });
    const sendMail = h('input', { type: 'checkbox' });
    async function save(e) {
      e.preventDefault();
      const body = {
        access_until: fromLocalInput(access.value), expires_at: fromLocalInput(expires.value), revoked: revoked.checked,
      };
      if (p) { body.access_until = Math.min(body.access_until, now() + p.access_max); body.expires_at = Math.min(body.expires_at, now() + p.retention_max); }
      if (view.kind === 'invite') { body.max_files = Number(maxFiles.value); body.quota_bytes = quota.bytes(); }
      body.max_downloads = Number(maxDl.value);
      if (sendMail.checked) { body.send = true; if (view.e2e && view.key_delivery === 'email') body.key = state.key; }
      try {
        const r = await withKeyMailConfirm(view.recipient_email, (accept) => api('PATCH', `/contexts/${code}`, { ...body, accept_insecure_key_delivery: accept }));
        if (r) { flash(t('owner.saved'), 'ok'); refresh(box, code); }
      } catch (err) { flash(errText(err)); }
    }
    async function notify() {
      if (view.e2e && view.key_delivery === 'email' && !state.keyOk) { flash(t('owner.key_needed')); return; }
      try {
        const r = await withKeyMailConfirm(view.recipient_email, (accept) => api('POST', `/contexts/${code}/notify`,
          { key: view.e2e && view.key_delivery === 'email' ? state.key : null, accept_insecure_key_delivery: accept }));
        if (!r) return;
        flash(t('owner.sent', { email: view.recipient_email }), 'ok'); sessionStorage.removeItem('ossfs.created'); refresh(box, code);
      } catch (err) { flash(errText(err)); }
    }
    const secLine = h('div', { class: 'notify-sec' });
    if (view.e2e && view.key_delivery === 'email' && view.access_open) {
      mailSecurity(view.recipient_email).then((v) => secLine.append(mailSecBox(v)));
    }
    const notifyBlock = h('div', { class: 'notify-block' },
      view.notified_at ? h('p', { class: 'muted' }, t('owner.notified_at', { date: fmtDate(view.notified_at) }))
        : h('p', { class: 'banner banner-info' }, t(view.kind === 'share' ? 'owner.not_sent_share' : 'owner.not_sent')),
      h('button', { class: 'btn ' + (view.notified_at ? '' : 'btn-primary'), onclick: notify, disabled: !view.access_open }, t(view.notified_at ? 'owner.resend' : 'owner.send')));
    return h('div', { class: 'card owner' },
      h('h2', {}, t('owner.title')),
      notifyBlock, secLine,
      h('form', { class: 'form', onsubmit: save },
        h('div', { class: 'grid2' }, field(t('form.access_until'), access), field(t('form.expires_at'), expires)),
        field(t('form.max_downloads'), maxDl, t('owner.downloads_hint')),
        view.kind === 'invite' ? h('div', { class: 'grid2' }, field(t('form.max_files'), maxFiles), field(t('form.quota'), quota)) : null,
        check(t('owner.revoke'), revoked),
        check(t('owner.send_after_save'), sendMail),
        h('div', { class: 'actions' },
          h('button', { class: 'btn btn-primary', type: 'submit' }, t('owner.save')),
          h('button', {
            class: 'btn btn-danger', type: 'button', onclick: async () => {
              if (!confirm(t('owner.confirm_delete'))) return;
              try { await api('DELETE', `/contexts/${code}`); keyStore.del(code); nav('/app'); } catch (err) { flash(errText(err)); }
            },
          }, t('owner.delete')))),
      view.recipient_email ? h('p', { class: 'hint' }, t('owner.recipient', { email: view.recipient_email }), view.notify_email ? ' · ' + t('owner.notify_target', { email: view.notify_email }) : '') : null);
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
      fileKey = await E2E.derive(state.key, salt, 'ossfs-e2e-file-v1');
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
          const r = await fetch(`/api/uploads/${up.id}/chunks/${i}`, { method: 'PUT', headers: { 'X-OSSFS': '1', 'X-Chunk-Sha256': sum, 'Content-Type': 'application/octet-stream' }, body });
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
        ? self.trustedTypes.createPolicy('ossfs-sw', { createScriptURL: (u) => { if (u !== '/sw.js') throw new TypeError('blocked'); return u; } }).createScriptURL('/sw.js')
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
      const fileKey = await E2E.derive(job.key, unb64u(job.salt), 'ossfs-e2e-file-v1');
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
    else if (p === '/app/new/share') ctxForm('share');
    else if (p === '/app/new/invite') ctxForm('invite');
    else if ((m = p.match(/^\/c\/([0-9A-Za-z-]{16,24})$/))) contextPage(m[1].toUpperCase());
    else page(h('div', { class: 'card narrow center' }, h('h2', {}, t('common.not_found')), link('/', t('common.back'), 'btn')));
    window.scrollTo(0, 0);
  }
  window.addEventListener('popstate', route);

  async function init() {
    try { cfg = await (await fetch('/api/config', { headers: { 'X-OSSFS': '1' } })).json(); } catch { /* keep defaults */ }
    const wanted = [localStorage.getItem('ossfs.lang'), ...(navigator.languages || []).map((l) => l.slice(0, 2)), cfg.default_lang, 'en'];
    const l = wanted.find((x) => x && cfg.languages.includes(x)) || 'en';
    try { await loadLang(l); } catch { /* fall back to keys */ }
    setupServiceWorker();
    await loadMe();
    renderHeader();
    route();
  }
  document.addEventListener('DOMContentLoaded', init);
})();
