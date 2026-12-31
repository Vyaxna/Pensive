(function () {
  'use strict';

  var DATA = null;
  var sessionEnded = false;
  var connectionRequest = null;
  var CURRENT_PAGE = 'home';
  var CURRENT_PROTO = 'socks5';
  var DIRTY_FIELDS = {};
  var portBase, returnFocus, lastPanelSuccess;
  var TRACKED_FIELDS = ['clientPort','sHost','sChain','sFallbackMode','proxyCredUser','adminCredUser','sAuthMode','mtpSecretMode','mtpCloakDomain'];
  var MTP_CLOAK_FALLBACK = true;
  var CURRENT_QR_URI = '';
  var toastTimer = null;

  function $(id) {
    return document.getElementById(id);
  }

  function on(id, evt, fn) {
    var node = $(id);
    if (node) node.addEventListener(evt, fn);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function getCookie(name) {
    var parts = document.cookie.split(';');
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i].trim();
      if (p.indexOf(name + '=') === 0) {
        try {
          return decodeURIComponent(p.slice(name.length + 1));
        } catch (_) {
          return '';
        }
      }
    }
    return '';
  }

  function toast(msg, isErr) {
    var t = $('toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.remove('toast-err');
    if (isErr) t.classList.add('toast-err');
    t.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      t.classList.remove('show');
    }, 3200);
  }

  function copyText(text, label, rowEl) {
    if (!text) {
      toast('Nothing to copy yet — set Public Host in Settings', true);
      return;
    }
    var done = function () {
      toast(label || 'Copied to clipboard');
      if (rowEl) {
        rowEl.classList.remove('copied-flash');
        void rowEl.offsetWidth;
        rowEl.classList.add('copied-flash');
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {
        fallbackCopy(text, done);
      });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, onDone) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', 'readonly');
    document.body.appendChild(ta);
    try {
      ta.select();
      if (!document.execCommand('copy')) throw new Error('Copy failed');
      onDone();
    } catch (_) {
      toast('Clipboard copy blocked by browser', true);
    } finally {
      ta.value = '';
      document.body.removeChild(ta);
    }
  }

  function formatBytes(b) {
    var n = Number(b || 0);
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1073741824) return (n / 1048576).toFixed(2) + ' MB';
    return (n / 1073741824).toFixed(2) + ' GB';
  }

  function makeSvgIcon(kind) {
    var NS = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('width', '18');
    svg.setAttribute('height', '18');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2.2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');

    function addPath(tag, attrs) {
      var p = document.createElementNS(NS, tag);
      for (var k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) p.setAttribute(k, attrs[k]);
      }
      svg.appendChild(p);
    }

    if (kind === 'copy') {
      addPath('rect', { x: '9', y: '9', width: '13', height: '13', rx: '2', ry: '2' });
      addPath('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' });
    } else if (kind === 'key') {
      addPath('path', { d: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4' });
    } else if (kind === 'shield') {
      addPath('path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' });
    } else if (kind === 'link') {
      addPath('path', { d: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71' });
      addPath('path', { d: 'M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71' });
    } else if (kind === 'bolt') {
      addPath('polygon', { points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' });
    } else {
      addPath('circle', { cx: '12', cy: '12', r: '10' });
      addPath('line', { x1: '2', y1: '12', x2: '22', y2: '12' });
      addPath('path', { d: 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' });
    }
    return svg;
  }

  function finishSession() {
    if (sessionEnded) return;
    sessionEnded = true;
    DATA = null;
    hidePrivateValues();
    clearConnections();
    document.body.replaceChildren();
    window.location.replace('/login');
  }

  async function apiRequest(method, url, body, controller) {
    if (sessionEnded) throw new Error('Session expired');
    var headers = { Accept: 'application/json' };
    if (method !== 'GET') {
      var csrf = getCookie('parsa_csrf');
      if (!csrf || /[\x00-\x1f\x7f]/.test(csrf)) {
        throw new Error('Missing or invalid session token. Sign in again.');
      }
      headers['X-CSRF-Token'] = csrf;
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
      }
    }
    var cancel = controller || new AbortController();
    var timeout = setTimeout(function () { cancel.abort(); }, 30000);
    try {
      return await requestJson(method, url, headers, body, cancel.signal);
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('Request timed out. Refresh to check the latest state.');
      throw e;
    } finally {
      clearTimeout(timeout);
    }
  }

  async function requestJson(method, url, headers, body, signal) {
    var resp = await fetch(url, {
      signal: signal,
      cache: 'no-store',
      mode: 'same-origin',
      method: method,
      headers: headers,
      credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (sessionEnded) throw new Error('Session expired');
    if (signal.aborted) throw new Error('Request cancelled');
    if (resp.status === 401 || (resp.redirected && new URL(resp.url).pathname === '/login')) {
      finishSession();
      throw new Error('Session expired');
    }
    var text = await resp.text();
    if (sessionEnded) throw new Error('Session expired');
    if (signal.aborted) throw new Error('Request cancelled');
    var trimmed = text.trim();
    var ct = (resp.headers.get('content-type') || '').toLowerCase();
    if (trimmed.charAt(0) === '<' || ct.indexOf('text/html') !== -1) {
      throw new Error('Unexpected HTML response (HTTP ' + resp.status + ')');
    }
    var json;
    try {
      json = JSON.parse(trimmed);
      if (!json || typeof json !== 'object' || Array.isArray(json)) throw new Error('Expected a JSON object');
    } catch (_) {
      throw new Error('Server returned invalid JSON (HTTP ' + resp.status + ')');
    }
    if (!resp.ok) {
      throw new Error(json.error || json.detail || 'HTTP ' + resp.status);
    }
    if (json.error) throw new Error(json.error);
    return json;
  }

  function makeDetailRow(label, value, iconKind, copyVal) {
    var effectiveCopy = copyVal !== undefined ? copyVal : value;
    var row = el('div', 'detail-row');
    var keyBox = el('div', 'detail-key');
    var kIcon = el('div', 'key-icon');
    kIcon.appendChild(makeSvgIcon(iconKind || 'globe'));
    keyBox.appendChild(kIcon);
    keyBox.appendChild(el('span', '', label));

    var secret = /password|secret|uri|subscription|telegram|token|uuid/i.test(label);
    var valBox = el('div', 'detail-val mono');
    if (secret && value && value !== '—') {
      var reveal = el('button', 'btn-sm btn-xs', 'Show');
      reveal.type = 'button';
      reveal.setAttribute('aria-label', 'Show ' + label);
      var shown = el('span', '', '••••••••');
      reveal.addEventListener('click', function (event) {
        event.stopPropagation();
        var hidden = reveal.textContent === 'Show';
        shown.textContent = hidden ? value : '••••••••';
        reveal.textContent = hidden ? 'Hide' : 'Show';
        reveal.setAttribute('aria-label', reveal.textContent + ' ' + label);
      });
      valBox.appendChild(shown);
      valBox.appendChild(document.createTextNode(' '));
      valBox.appendChild(reveal);
    } else {
      valBox.textContent = value || '—';
    }
    var copyBtn = el('button', 'copy-icon-btn');
    copyBtn.type = 'button';
    copyBtn.title = 'Copy ' + label;
    copyBtn.setAttribute('aria-label', copyBtn.title);
    copyBtn.appendChild(makeSvgIcon('copy'));

    row.appendChild(keyBox);
    row.appendChild(valBox);
    row.appendChild(copyBtn);

    copyBtn.addEventListener('click', function () {
      copyText(effectiveCopy, label + ' copied', row);
    });
    return row;
  }

  function openQrModal(title, uri) {
    if (!uri) {
      toast('No URI available yet — configure Public Host in Settings', true);
      return;
    }
    if (typeof window.qrcode !== 'function') {
      toast('QR generator not loaded', true);
      return;
    }
    returnFocus = document.activeElement;
    CURRENT_QR_URI = uri;
    $('qrModalTitle').textContent = title || 'QR Code';
    $('qrModalUri').textContent = uri;

    var wrap = $('qrCanvasWrap');
    clearEl(wrap);
    try {
      var qr = window.qrcode(0, 'M');
      qr.addData(uri);
      qr.make();
      var count = qr.getModuleCount();
      var pad = 2;
      var size = count + pad * 2;
      var NS = 'http://www.w3.org/2000/svg';
      var svg = document.createElementNS(NS, 'svg');
      svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
      svg.setAttribute('shape-rendering', 'crispEdges');

      var bg = document.createElementNS(NS, 'rect');
      bg.setAttribute('width', String(size));
      bg.setAttribute('height', String(size));
      bg.setAttribute('fill', '#ffffff');
      svg.appendChild(bg);

      var dParts = [];
      for (var r = 0; r < count; r++) {
        for (var c = 0; c < count; c++) {
          if (qr.isDark(r, c)) {
            dParts.push('M' + (c + pad) + ',' + (r + pad) + 'h1v1h-1z');
          }
        }
      }
      var path = document.createElementNS(NS, 'path');
      path.setAttribute('d', dParts.join(''));
      path.setAttribute('fill', '#03080b');
      svg.appendChild(path);
      wrap.appendChild(svg);
    } catch (e) {
      wrap.appendChild(el('div', 'empty-state', 'Unable to display this QR code'));
    }

    $('qrModalBackdrop').classList.remove('hide');
    $('btnCloseQrModal').focus();
  }

  function closeQrModal() {
    $('qrModalBackdrop').classList.add('hide');
    $('qrModalUri').textContent = '';
    clearEl($('qrCanvasWrap'));
    CURRENT_QR_URI = '';
    if (returnFocus && returnFocus.isConnected) returnFocus.focus();
    returnFocus = null;
  }

  function hidePrivateValues() {
    if ($('qrModalBackdrop')) closeQrModal();
    document.querySelectorAll('.detail-val button[aria-label^="Hide "]').forEach(function (b) { b.click(); });
  }

  function navPage(page) {
    hidePrivateValues();
    CURRENT_PAGE = page;
    var pages = ['home', 'protocols', 'sessions', 'settings'];
    for (var i = 0; i < pages.length; i++) {
      var p = pages[i];
      var view = $('page-' + p);
      var btn = $('nav-' + p);
      if (view) view.classList.toggle('hide', p !== page);
      if (btn) btn.classList.toggle('active', p === page);
    }
    if (page === 'sessions') loadConns();
    else clearConnections();
  }

  function selectProtoTab(proto) {
    hidePrivateValues();
    CURRENT_PROTO = proto;
    var tabs = ['socks5', 'http', 'https', 'mtproto', 'trusttunnel', 'vless'];
    for (var i = 0; i < tabs.length; i++) {
      var b = $('ptab-' + tabs[i]);
      if (b) b.classList.toggle('active', tabs[i] === proto);
    }
    renderProtocolPanel();
  }

  function selectSettingsTab(stab) {
    hidePrivateValues();
    var tabs = ['general', 'security', 'mtproto', 'trusttunnel', 'vless'];
    for (var i = 0; i < tabs.length; i++) {
      var b = $('stab-' + tabs[i]);
      var panel = $('settings-tab-' + tabs[i]);
      if (b) b.classList.toggle('active', tabs[i] === stab);
      if (panel) panel.classList.toggle('hide', tabs[i] !== stab);
    }
  }

  function computeIspCidr(ipStr, prefix) {
    if (!ipStr) return null;
    if (ipStr.indexOf(':') !== -1) {
      var parts = ipStr.split(':');
      var head = parts.slice(0, 4).join(':');
      return head + '::/64';
    }
    var oct = ipStr.split('.').map(function (x) { return parseInt(x, 10); });
    if (oct.length !== 4 || oct.some(isNaN)) return null;
    var num = (((oct[0] << 24) >>> 0) + (oct[1] << 16) + (oct[2] << 8) + oct[3]) >>> 0;
    var mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
    var net = (num & mask) >>> 0;
    return [
      (net >>> 24) & 255,
      (net >>> 16) & 255,
      (net >>> 8) & 255,
      net & 255,
    ].join('.') + '/' + prefix;
  }

  function authModeDescription(mode) {
    if (mode === 'ip_only') return 'Allowlisted IPs connect directly without password prompts. Unlisted IPs are blocked.';
    if (mode === 'either') return 'An explicitly listed IP or CIDR needs no password. All other clients, including unlisted local clients, need valid proxy credentials.';
    if (mode === 'dual') return 'Requires BOTH an allowlisted IP/CIDR AND valid proxy username/password.';
    if (mode === 'credentials_only') return 'Any client IP can connect using valid proxy username/password.';
    return 'Open access without IP or password checks. Requires PARSA_ALLOW_OPEN_ACCESS=true on the server.';
  }

  function syncOpenAccessNotice() {
    var mode = $('sAuthMode').value;
    $('sAuthModeHint').textContent = authModeDescription(mode);
    var row = $('openAccessConfirmRow');
    if (row) row.classList.toggle('hide', mode !== 'none');
  }

  function renderTelemetry(d) {
    if (!d || !d.proxy) return;
    $('stEndpoint').textContent = d.proxy.endpoint || '—';
    $('stMyIp').textContent = d.my_ip || '—';
    var ipBadge = $('stMyIpBadge');
    if (ipBadge) {
      ipBadge.textContent = d.my_ip_authorized ? 'Authorized' : 'Not Listed';
      ipBadge.className = 'badge-pill badge-mini ' + (d.my_ip_authorized ? 'ok' : 'warn');
    }
    $('stIpCount').textContent = String((d.authorized_ips || []).length);
    $('stAuthModeBadge').textContent = (d.auth_mode || 'credentials_only').toUpperCase();
    $('stTraffic').textContent = formatBytes(d.total_bytes);
    $('stUp').textContent = d.uptime || '00:00:00';
  }

  function renderAllowlist(d) {
    var box = $('ipListBox');
    clearEl(box);
    var ips = d.authorized_ips || [];
    $('whitelistCountBadge').textContent = ips.length + ' Allowlisted';
    $('secAllowCountBadge').textContent = ips.length + ' Allowlisted';

    if (ips.length === 0) {
      box.appendChild(el('div', 'empty-state', 'No allowlisted IPs yet. Click "Set My IP" above to authorize your current address.'));
      return;
    }

    ips.forEach(function (item) {
      var row = el('div', 'ip-row');
      var left = el('div', 'ip-left');
      left.appendChild(el('span', 'ip-dot'));
      left.appendChild(el('span', 'mono', item.ip));
      if (item.label) left.appendChild(el('span', 'badge-pill ok badge-mini', item.label));
      left.appendChild(el('span', 'badge-pill badge-mini', (item.active_streams || 0) + ' active'));
      left.appendChild(el('span', 'badge-pill badge-mini mono', formatBytes(item.used_bytes)));

      var rm = el('button', 'btn-sm danger btn-xs', 'Remove');
      rm.type = 'button';
      rm.addEventListener('click', async function () {
        try {
          await apiRequest('DELETE', '/api/ips/' + encodeURIComponent(item.ip));
          toast('Removed ' + item.ip);
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      });

      row.appendChild(left);
      row.appendChild(rm);
      box.appendChild(row);
    });
  }

  function renderQuickConnect(d) {
    var box = $('homeQuickRows');
    if (!box) return;
    clearEl(box);
    if (!d || !d.proxy) return;
    var mtp = d.mtproto || {};
    var mtpUri = mtp.secret_mode === 'dd' ? (mtp.tme_dd_uri || '') : (mtp.tme_ee_uri || '');
    var subUrl = (d.subscription && d.subscription.subscription_url) || '';
    var rows = [
      ['Proxy Endpoint', d.proxy.endpoint || '—', 'globe'],
      ['Proxy Username', d.proxy.username || '—', 'key'],
      ['Proxy Password', d.proxy.password || '—', 'key'],
      ['SOCKS5 URI', d.proxy.socks5_uri || '—', 'link'],
      ['HTTP Proxy URI', d.proxy.http_proxy_uri || '—', 'link'],
      ['Primary VLESS subscription', subUrl || '—', 'bolt'],
      ['Telegram MTProto', mtpUri || '—', 'link'],
      ['TLS Cert SHA-256', d.proxy.tls_cert_sha256 || '—', 'shield'],
    ];
    rows.forEach(function (r) {
      box.appendChild(makeDetailRow(r[0], r[1], r[2]));
    });
  }

  function renderProtocolPanel() {
    if (!DATA) return;
    var d = DATA;
    var rowsEl = $('detailsRows');
    var footerEl = $('detailsFooter');
    var vlSec = $('vlessUsersSection');
    clearEl(rowsEl);
    clearEl(footerEl);
    vlSec.classList.add('hide');

    var btnGroup = el('div', 'btn-group');
    var addBtn = function (label, cls, fn) {
      var b = el('button', cls, label);
      b.type = 'button';
      b.addEventListener('click', fn);
      btnGroup.appendChild(b);
    };
    var addLink = function (label, cls, href, newTab) {
      var a = el('a', cls, label);
      a.href = href;
      if (newTab) {
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
      }
      btnGroup.appendChild(a);
    };

    if (CURRENT_PROTO === 'socks5') {
      var on = !!d.services.socks;
      $('detailsTitle').textContent = 'SOCKS5 & SOCKS4/4a Connection Details';
      rowsEl.appendChild(makeDetailRow('Server Host', d.proxy.host, 'globe'));
      rowsEl.appendChild(makeDetailRow('Port', String(d.proxy.port), 'globe'));
      rowsEl.appendChild(makeDetailRow('Username', d.proxy.username, 'key'));
      rowsEl.appendChild(makeDetailRow('Password', d.proxy.password, 'key'));
      rowsEl.appendChild(makeDetailRow('SOCKS5 URI', d.proxy.socks5_uri, 'link'));

      addBtn('Copy SOCKS5 URI', 'pill-cta', function () { copyText(d.proxy.socks5_uri, 'SOCKS5 URI copied'); });
      addBtn('Show QR Code', 'btn-sm emerald', function () { openQrModal('SOCKS5 Proxy URI', d.proxy.socks5_uri); });
      addBtn(on ? 'Disable SOCKS' : 'Enable SOCKS', 'btn-sm' + (on ? ' danger' : ' emerald'), async function () {
        try {
          await apiRequest('POST', '/api/socks/service', { enabled: !on });
          toast('SOCKS ' + (on ? 'disabled' : 'enabled'));
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    } else if (CURRENT_PROTO === 'http') {
      var hon = !!d.services.http_proxy;
      $('detailsTitle').textContent = 'HTTP Proxy Connection Details';
      rowsEl.appendChild(makeDetailRow('Server Host', d.proxy.host, 'globe'));
      rowsEl.appendChild(makeDetailRow('Port', String(d.proxy.port), 'globe'));
      rowsEl.appendChild(makeDetailRow('Username', d.proxy.username, 'key'));
      rowsEl.appendChild(makeDetailRow('Password', d.proxy.password, 'key'));
      rowsEl.appendChild(makeDetailRow('HTTP Proxy URI', d.proxy.http_proxy_uri, 'link'));

      addBtn('Copy HTTP URI', 'pill-cta', function () { copyText(d.proxy.http_proxy_uri, 'HTTP URI copied'); });
      addBtn('Show QR Code', 'btn-sm emerald', function () { openQrModal('HTTP Proxy URI', d.proxy.http_proxy_uri); });
      addBtn(hon ? 'Disable HTTP Proxy' : 'Enable HTTP Proxy', 'btn-sm' + (hon ? ' danger' : ' emerald'), async function () {
        try {
          await apiRequest('POST', '/api/http_proxy/service', { enabled: !hon });
          toast('HTTP Proxy ' + (hon ? 'disabled' : 'enabled'));
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    } else if (CURRENT_PROTO === 'https') {
      $('detailsTitle').textContent = 'HTTPS (TLS) Proxy Connection Details';
      rowsEl.appendChild(makeDetailRow('Server Host', d.proxy.host, 'globe'));
      rowsEl.appendChild(makeDetailRow('Port', String(d.proxy.port), 'globe'));
      rowsEl.appendChild(makeDetailRow('Username', d.proxy.username, 'key'));
      rowsEl.appendChild(makeDetailRow('Password', d.proxy.password, 'key'));
      rowsEl.appendChild(makeDetailRow('HTTPS Proxy URI', d.proxy.https_proxy_uri, 'link'));

      addBtn('Copy HTTPS URI', 'pill-cta', function () { copyText(d.proxy.https_proxy_uri, 'HTTPS URI copied'); });
      addBtn('Show QR Code', 'btn-sm emerald', function () { openQrModal('HTTPS Proxy URI', d.proxy.https_proxy_uri); });
      addLink('Download Root CA (.crt)', 'btn-sm', '/api/tls-cert', false);
      addLink('Download Server Cert (.pem)', 'btn-sm', '/api/trusttunnel/cert.pem', false);
    } else if (CURRENT_PROTO === 'mtproto') {
      var m = d.mtproto;
      var activeSecret = m.secret_mode === 'dd' ? m.dd_secret : m.ee_secret;
      var activeLink = m.secret_mode === 'dd' ? m.tme_dd_uri : m.tme_ee_uri;
      $('detailsTitle').textContent = 'Telegram MTProto Connection Details';
      rowsEl.appendChild(makeDetailRow('Server Host', m.server_address, 'globe'));
      rowsEl.appendChild(makeDetailRow('Port', String(m.port), 'globe'));
      rowsEl.appendChild(makeDetailRow('Active Mode', m.secret_mode === 'dd' ? 'Obfuscated2 (dd)' : 'Fake-TLS (ee)', 'shield'));
      rowsEl.appendChild(makeDetailRow('Cloak Domain (SNI)', m.cloak_domain, 'globe'));
      rowsEl.appendChild(makeDetailRow('Active Secret', activeSecret, 'key'));
      rowsEl.appendChild(makeDetailRow('Telegram Link', activeLink, 'link'));

      if (activeLink) addLink('Open in Telegram', 'pill-cta', activeLink, true);
      addBtn('Show QR Code', 'btn-sm emerald', function () { openQrModal('Telegram MTProto', activeLink); });
            addBtn('Regenerate Secret', 'btn-sm danger', async function () {
        try {
          await apiRequest('POST', '/api/mtproto/regenerate', { cloak_domain: m.cloak_domain });
          toast('MTProto secret regenerated');
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    } else if (CURRENT_PROTO === 'trusttunnel') {
      var tt = d.trusttunnel;
      $('detailsTitle').textContent = 'TrustTunnel HTTP/2 Connection Details';
      rowsEl.appendChild(makeDetailRow('Server Host', tt.server_address, 'globe'));
      rowsEl.appendChild(makeDetailRow('Port', String(tt.port), 'globe'));
      rowsEl.appendChild(makeDetailRow('Custom SNI', tt.custom_sni, 'shield'));
      rowsEl.appendChild(makeDetailRow('Username', tt.username, 'key'));
      rowsEl.appendChild(makeDetailRow('Password', tt.password, 'key'));

      addLink('Download Client TOML', 'pill-cta', '/api/trusttunnel/client-config', false);
      addLink('Download Server Cert (.pem)', 'btn-sm emerald', '/api/trusttunnel/cert.pem', false);
          } else if (CURRENT_PROTO === 'vless') {
      var vl = d.vless;
      $('detailsTitle').textContent = 'VLESS Connection Details';
      rowsEl.appendChild(makeDetailRow('Server Host', vl.server_address, 'globe'));
      rowsEl.appendChild(makeDetailRow('Port', String(vl.port), 'globe'));
      rowsEl.appendChild(makeDetailRow('uTLS Fingerprint', vl.fingerprint, 'shield'));
      rowsEl.appendChild(makeDetailRow('Primary subscription URL', vl.subscription_url, 'bolt'));

      vlSec.classList.remove('hide');
      renderVlessUsers(vl);
    }

    footerEl.appendChild(btnGroup);
  }

  function renderVlessUsers(vl) {
    var box = $('vlessUsersList');
    clearEl(box);
    var users = vl.users || [];
    if (users.length === 0) {
      box.appendChild(el('div', 'empty-state', 'No VLESS users configured.'));
      return;
    }
    users.forEach(function (u) {
      var row = el('div', 'ip-row');
      var left = el('div', 'ip-left');
      left.appendChild(el('span', 'ip-dot'));
      left.appendChild(el('strong', '', u.label || 'Client'));
      left.appendChild(el('span', 'mono hint-caption', 'Client ' + (box.children.length + 1) + ' | UUID hidden'));

      var actions = el('div', 'user-row-actions');
      var bCopy = el('button', 'btn-sm emerald btn-xs', 'Copy URI');
      bCopy.type = 'button';
      bCopy.addEventListener('click', function () { copyText(u.vless_uri, 'Copied URI for ' + u.label); });

      var bQr = el('button', 'btn-sm btn-xs', 'QR');
      bQr.type = 'button';
      bQr.addEventListener('click', function () { openQrModal('VLESS — ' + u.label, u.vless_uri); });

      var bRot = el('button', 'btn-sm btn-xs', 'Rotate UUID');
      bRot.type = 'button';
      bRot.addEventListener('click', async function () {
        try {
          await apiRequest('POST', '/api/vless/users', { action: 'regenerate_uuid', id: u.id });
          toast('Rotated UUID and subscription for ' + u.label);
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });

      var bRm = el('button', 'btn-sm danger btn-xs', 'Remove');
      bRm.type = 'button';
      bRm.addEventListener('click', async function () {
        try {
          await apiRequest('POST', '/api/vless/users', { action: 'remove', id: u.id });
          toast('Removed user ' + u.label);
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });

      actions.appendChild(bCopy);
      if (u.subscription_url) {
        var bSub = el('button', 'btn-sm btn-xs', 'Copy subscription');
        bSub.type = 'button';
        bSub.addEventListener('click', function () { copyText(u.subscription_url, 'Copied subscription for ' + u.label); });
        actions.appendChild(bSub);
      }
      actions.appendChild(bQr);
      actions.appendChild(bRot);
      actions.appendChild(bRm);
      row.appendChild(left);
      row.appendChild(actions);
      box.appendChild(row);
    });
  }

  function renderServerChoices(d) {
    var select = $('sChain');
    var editing = DIRTY_FIELDS.sChain || document.activeElement === select;
    var selected = editing ? select.value : (d.settings.outbound_proxy_id || '');
    var proxies = d.proxies || {};
    var choices = [{ value: '', label: 'Direct Routing (Default)' }];
    Object.keys(proxies).forEach(function (id) {
      var p = proxies[id];
      choices.push({ value: id, label: p.label + ' (' + p.scheme.toUpperCase() + ' ' + p.host + ':' + p.port + ')' });
    });
    if (selected && !Object.prototype.hasOwnProperty.call(proxies, selected)) {
      choices.push({ value: selected, label: 'Unavailable — choose another option', disabled: true });
    }
    var unchanged = select.options.length === choices.length && choices.every(function (choice, index) {
      var option = select.options[index];
      return option.value === choice.value && option.textContent === choice.label && option.disabled === !!choice.disabled;
    });
    if (!unchanged) {
      clearEl(select);
      choices.forEach(function (choice) {
        var option = el('option', '', choice.label);
        option.value = choice.value;
        option.disabled = !!choice.disabled;
        select.appendChild(option);
      });
    }
    if (select.value !== selected) select.value = selected;
  }

  function renderReadOnlySettings(d) {
    var tt = $('ttConfigRows');
    var vl = $('vlConfigRows');
    clearEl(tt);
    clearEl(vl);
    var port = d.trusttunnel.client_socks_port;
    tt.appendChild(makeDetailRow('Custom TLS SNI', d.trusttunnel.custom_sni));
    tt.appendChild(makeDetailRow('Client SOCKS5 port', port == null ? '' : String(port)));
    vl.appendChild(makeDetailRow('uTLS fingerprint', d.vless.fingerprint));
    [
      ['XHTTP (stream-one)', 'sub_xhttp_one'],
      ['XHTTP (stream-up)', 'sub_xhttp_up'],
      ['XHTTP (packet-up)', 'sub_xhttp_packet']
    ].forEach(function (pair) {
      var flag = d.vless[pair[1]];
      vl.appendChild(makeDetailRow(pair[0], typeof flag === 'boolean' ? (flag ? 'Yes' : 'No') : ''));
    });
  }

  function renderSettings(d) {
    renderServerChoices(d);
    var setField = function (id, val) {
      var el = $(id);
      if (el && !DIRTY_FIELDS[id] && document.activeElement !== el) {
        el.value = val;
      }
    };
    $('sPort').value = String(d.settings.port || '');
    setField('sHost', d.settings.host || '');
    setField('sFallbackMode', d.settings.outbound_fallback_mode || 'strict');
    setField('proxyCredUser', d.settings.proxy_username || 'Parsa');
    setField('adminCredUser', d.settings.admin_username || 'Parsa');
    setField('sAuthMode', d.auth_mode || 'credentials_only');
    setField('mtpSecretMode', d.mtproto.secret_mode || 'ee');
    setField('mtpCloakDomain', d.mtproto.cloak_domain || 'www.speedtest.net');
    renderReadOnlySettings(d);
    if (!DIRTY_FIELDS.clientPort && document.activeElement !== $('clientPort')) {
      portBase = d.trusttunnel.client_socks_port;
      $('clientPort').value = Number.isInteger(portBase) ? String(portBase) : '';
    }

    if (!DIRTY_FIELDS.mtpCloakFallback) {
      MTP_CLOAK_FALLBACK = !!d.mtproto.cloak_fallback;
      $('mtpCloakFallbackRow').classList.toggle('active', MTP_CLOAK_FALLBACK);
      var mSw = $('mtpCloakSwitch');
      if (mSw) mSw.parentElement.classList.toggle('active', MTP_CLOAK_FALLBACK);
    }

    $('mtpSetStatusBadge').textContent = d.mtproto.enabled ? 'Enabled' : 'Disabled';
    $('mtpSetStatusBadge').className = 'badge-pill ' + (d.mtproto.enabled ? 'ok' : 'warn');
    $('ttSetStatusBadge').textContent = d.trusttunnel.enabled ? 'Enabled' : 'Disabled';
    $('ttSetStatusBadge').className = 'badge-pill ' + (d.trusttunnel.enabled ? 'ok' : 'warn');
    $('vlSetStatusBadge').textContent = d.vless.enabled ? 'Enabled' : 'Disabled';
    $('vlSetStatusBadge').className = 'badge-pill ' + (d.vless.enabled ? 'ok' : 'warn');

    syncOpenAccessNotice();
    renderUpstreamHopsList(d);
    renderSecurityTables(d);
  }

  function renderUpstreamHopsList(d) {
    var box = $('upList');
    clearEl(box);
    var proxies = d.proxies || {};
    var ids = Object.keys(proxies);
    if (ids.length === 0) {
      box.appendChild(el('div', 'empty-state', 'No upstream proxy hops configured (using Direct Routing).'));
      return;
    }
    ids.forEach(function (id) {
      var p = proxies[id];
      var active = d.settings.outbound_proxy_id === id;
      var row = el('div', 'ip-row');
      var left = el('div', 'ip-left');
      left.appendChild(el('span', 'ip-dot'));
      left.appendChild(el('strong', '', p.label));
      left.appendChild(el('span', 'mono hint-caption', p.scheme + '://' + p.host + ':' + p.port));
      if (active) left.appendChild(el('span', 'badge-pill badge-mini', 'SELECTED'));
      var stText = 'Historical probe (time unknown) · ' + (p.status || 'unknown') + (p.latency_ms !== null && p.latency_ms !== undefined ? ' · ' + p.latency_ms + 'ms' : '');
      left.appendChild(el('span', 'badge-pill badge-mini', stText));

      var acts = el('div', 'hop-row-actions');
                  
      var bUse = el('button', 'btn-sm emerald btn-xs', active ? 'Deactivate' : 'Activate');
      bUse.type = 'button';
      bUse.addEventListener('click', async function () {
        try {
          await apiRequest('POST', '/api/settings', { outbound_proxy_id: active ? '' : id });
          toast(active ? 'Switched to Direct Routing' : 'Activated hop: ' + p.label);
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });

      var bDel = el('button', 'btn-sm danger btn-xs', 'Delete');
      bDel.type = 'button';
      bDel.disabled = active && d.settings.outbound_fallback_mode !== 'fallback_direct';
      if (bDel.disabled) bDel.title = 'Deactivate the selected upstream before deleting it';
      bDel.addEventListener('click', async function () {
        if (bDel.disabled) return;
        try {
          await apiRequest('DELETE', '/api/proxies/' + encodeURIComponent(id));
          toast('Deleted hop ' + p.label);
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });

      acts.appendChild(bUse);
      acts.appendChild(bDel);
      row.appendChild(left);
      row.appendChild(acts);
      box.appendChild(row);
    });
  }

  function setCredentialLocks(d) {
    function apply(user, passwords, button, lockName, lockPassword) {
      $(user).disabled = !!(lockName || lockPassword);
      passwords.forEach(function (id) {
        $(id).disabled = !!lockPassword;
        if (lockPassword) $(id).value = '';
      });
      var action = $(button);
      if (!action.dataset.originalText) action.dataset.originalText = action.textContent;
      action.dataset.pinned = String(!!lockPassword);
      action.disabled = !!lockPassword || action.dataset.saving === 'true';
      action.textContent = lockPassword ? 'Password set in startup configuration' : action.dataset.originalText;
    }
    apply('adminCredUser', ['adminCredCur', 'adminCredNew'], 'btnSaveAdminCreds', d.admin_username_pinned, d.admin_password_pinned);
    apply('proxyCredUser', ['proxyCredPass'], 'btnSaveProxyCreds', d.proxy_username_pinned, d.proxy_password_pinned);
  }

  async function saveCredentials(buttonId, url, fields) {
    var button = $(buttonId);
    if (sessionEnded || button.disabled) return false;
    button.dataset.saving = 'true';
    button.disabled = true;
    try {
      var result = await apiRequest('POST', url, fields);
      if (result.ok !== true) throw new Error('Credential update not confirmed. Check the current settings.');
      return true;
    } finally {
      delete button.dataset.saving;
      button.disabled = button.dataset.pinned === 'true';
    }
  }

  function renderSecurityTables(d) {
    setCredentialLocks(d.credential_locks || {});
    var polBox = $('securityPolicyRows');
    clearEl(polBox);
    polBox.appendChild(makeDetailRow('Open Access Flag', d.open_access_allowed ? 'Allowed by Server' : 'Locked Off (Safe)', 'shield'));
    if (d.auth_mode_pinned || d.host_pinned) {
      var pinned = [];
      if (d.auth_mode_pinned) pinned.push('auth_mode');
      if (d.host_pinned) pinned.push('host');
      polBox.appendChild(makeDetailRow('Startup Env/CLI Pins', pinned.join(', ') + ' (re-applied on restart)', 'shield'));
    }

    var tlsBox = $('securityTlsRows');
    clearEl(tlsBox);
    tlsBox.appendChild(makeDetailRow('Configured TLS version', d.proxy.tls_version, 'shield'));
    tlsBox.appendChild(makeDetailRow('Certificate Expires', d.proxy.tls_cert_expires_at, 'globe'));
  }

  function clearConnections() {
    if (connectionRequest) connectionRequest.abort();
    connectionRequest = null;
    clearEl($('connsBox'));
  }

  async function loadConns() {
    var box = $('connsBox');
    if (!box || document.hidden || CURRENT_PAGE !== 'sessions' || connectionRequest || sessionEnded) return;
    var request = new AbortController();
    connectionRequest = request;
    try {
      var res = await apiRequest('GET', '/api/connections', undefined, request);
      if (request !== connectionRequest || document.hidden || sessionEnded) return;
      var list = res.connections;
      if (!Array.isArray(list)) throw new Error('Invalid session list');
      clearEl(box);
      if (list.length === 0) {
        box.appendChild(el('div', 'empty-state', 'No active proxy sessions right now.'));
        return;
      }
      var grouped = {};
      list.forEach(function(c) {
        var key = c.ip + '|' + (c.username || 'allowlist');
        if (!grouped[key]) {
          grouped[key] = {
            ip: c.ip,
            username: c.username || 'allowlist',
            streams: 0,
            bytes: 0,
            protocols: {}
          };
        }
        grouped[key].streams++;
        grouped[key].bytes += c.bytes || 0;
        grouped[key].protocols[c.protocol] = true;
      });

      var activeUsers = Object.keys(grouped).map(function(k) { return grouped[k]; });
      activeUsers.sort(function(a, b) { return b.bytes - a.bytes; });

      var table = el('table', 'sessions-table');
      var thead = el('thead');
      var hr = el('tr');
      ['Client IP', 'User / Identity', 'Protocols', 'Active Streams', 'Total Traffic'].forEach(function (h) {
        hr.appendChild(el('th', '', h));
      });
      thead.appendChild(hr);
      table.appendChild(thead);

      var tbody = el('tbody');
      activeUsers.forEach(function (u) {
        var tr = el('tr');
        tr.appendChild(el('td', 'mono', u.ip));
        var userTd = el('td');
        var userBadge = el('span', 'badge-pill badge-mini', u.username);
        userBadge.classList.add(u.username === 'allowlist' ? 'warn' : 'ok');
        userTd.appendChild(userBadge);
        tr.appendChild(userTd);

        var protoTd = el('td');
        Object.keys(u.protocols).sort().forEach(function(p) {
          protoTd.appendChild(el('span', 'badge-pill badge-mini mono', p));
          protoTd.appendChild(document.createTextNode(' '));
        });
        tr.appendChild(protoTd);

        tr.appendChild(el('td', 'mono', String(u.streams)));
        tr.appendChild(el('td', 'mono emerald', formatBytes(u.bytes)));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      box.appendChild(table);
    } catch (e) {
      if (request === connectionRequest && !sessionEnded) {
        clearEl(box);
        toast('Failed to load sessions: ' + e.message, true);
      }
    } finally {
      if (connectionRequest === request) connectionRequest = null;
    }
  }

  var refreshRunning = null;
  var refreshAgain = false;

  var probeEpoch = 0;
  var panelReady = false;

  function routeStatus(text) {
    var node = $('routeStatus');
    if (node) node.textContent = text;
  }

  function selectedId() {
    return DATA && DATA.settings && DATA.settings.outbound_proxy_id;
  }

  function resetRoute() {
    probeEpoch++;
    var id = selectedId();
    var button = $('checkSelected');
    var selected = id && DATA.proxies && Object.prototype.hasOwnProperty.call(DATA.proxies, id);
    if (button) button.disabled = !panelReady || !selected;
    var failed = selected && DATA.proxies[id].status === 'unhealthy';
    routeStatus(panelReady && failed ? 'Upstream unknown (last check degraded)' : 'Upstream unknown');
  }

  function validProbe(result, id) {
    return result.ok === true && result.scope === 'server_upstream' &&
      result.status === 'healthy' && result.id === id && result.end_to_end_verified === false;
  }

  async function checkSelected() {
    var button = $('checkSelected');
    if (!panelReady || button.disabled || sessionEnded || document.hidden) return;
    var id = selectedId();
    var epoch = ++probeEpoch;
    button.disabled = true;
    routeStatus('Checking upstream');
    try {
      var result = await apiRequest('POST', '/api/proxies/check', {id: id});
      if (epoch !== probeEpoch || sessionEnded || document.hidden || id !== selectedId()) return;
      routeStatus(validProbe(result, id) ? 'Upstream probe verified at ' + new Date().toLocaleTimeString() +
        ' (server only)' : 'Upstream unknown');
    } catch (_) {
      if (epoch === probeEpoch && !sessionEnded) routeStatus('Degraded (upstream check failed)');
    } finally {
      if (epoch === probeEpoch) button.disabled = !panelReady;
    }
  }

  function panelHealth(status, reloaded) {
    var wasReady = panelReady;
    panelReady = status === 'reachable';
    if (panelReady) lastPanelSuccess = new Date().toLocaleTimeString();
    if (reloaded || !panelReady || !wasReady) resetRoute();
    var node = $('panelHealth');
    if (!node) return;
    node.textContent = 'Dashboard ' + status + (panelReady ? ' | Listening | Panel ready' : ' | Readiness unknown') +
      ' | Last success ' + (lastPanelSuccess || 'unknown') + ' | End-to-end traffic unverified.';
    node.classList.toggle('warn', !panelReady);
  }

  function refreshAll(activityOnly) {
    if (sessionEnded || document.hidden) return Promise.resolve(false);
    if (refreshRunning) {
      refreshAgain = true;
      return refreshRunning;
    }
    refreshRunning = (async function () {
      var success;
      try {
        do {
          refreshAgain = false;
          success = activityOnly === true && DATA ? await refreshActivity() : await refreshOnce();
          activityOnly = false;
        } while (refreshAgain && !document.hidden && !sessionEnded);
        return success;
      } finally {
        refreshRunning = null;
      }
    })();
    return refreshRunning;
  }

  function validDashboardData(data) {
    function record(value) {
      return !!value && typeof value === 'object' && !Array.isArray(value);
    }
    function rows(value) {
      return Array.isArray(value) && value.every(record);
    }
    if (!record(data)) return false;
    var sections = ['proxy', 'proxies', 'services', 'settings', 'mtproto', 'trusttunnel', 'vless'];
    return sections.every(function (key) { return record(data[key]); })
      && typeof data.proxy.endpoint === 'string'
      && rows(data.authorized_ips)
      && rows(data.vless.users)
      && Object.values(data.proxies).every(function (proxy) {
        return record(proxy) && typeof proxy.scheme === 'string';
      });
  }

  function refreshFailed(error) {
    if (!sessionEnded) {
      hidePrivateValues();
      clearConnections();
      var message = error && typeof error.message === 'string' ? error.message : 'Request failed';
      panelHealth(message.includes('timed out') ? 'timed out' : 'unavailable');
      if (message !== 'Session expired') toast('Refresh failed: ' + message, true);
    }
    return false;
  }

  async function refreshActivity() {
    try {
      var update = await apiRequest('GET', '/api/activity');
      if (document.hidden || sessionEnded || refreshAgain) return false;
      if (update && update.busy === true) {
        panelHealth('busy');
        return false;
      }
      if (!update || !Number.isSafeInteger(update.revision) ||
          !Number.isFinite(update.total_bytes) || update.total_bytes < 0 ||
          typeof update.uptime !== 'string' || typeof update.my_ip_authorized !== 'boolean' ||
          !Number.isSafeInteger(update.active_connections_count) || update.active_connections_count < 0 ||
          !Array.isArray(update.activity) || !update.activity.every(function (row) {
            return Array.isArray(row) && row.length === 2 && Number.isSafeInteger(row[0]) &&
              row[0] >= 0 && Number.isFinite(row[1]) && row[1] >= 0;
          })) throw new Error('Invalid activity data');
      if (DATA.revision !== update.revision || DATA.authorized_ips.length !== update.activity.length) {
        return refreshOnce();
      }
      DATA.total_bytes = update.total_bytes;
      DATA.uptime = update.uptime;
      DATA.my_ip_authorized = update.my_ip_authorized;
      DATA.active_connections_count = update.active_connections_count;
      update.activity.forEach(function (row, index) {
        DATA.authorized_ips[index].active_streams = row[0];
        DATA.authorized_ips[index].used_bytes = row[1];
      });
      renderTelemetry(DATA);
      renderAllowlist(DATA);
      panelHealth('reachable');
      if (CURRENT_PAGE === 'sessions') await loadConns();
      return true;
    } catch (e) {
      return refreshFailed(e);
    }
  }

  async function refreshOnce() {
    try {
      var initData = await apiRequest('GET', '/api/init');
      if (document.hidden || sessionEnded) return false;
      if (!validDashboardData(initData)) {
        throw new Error('Invalid initialization payload from /api/init');
      }
      DATA = initData;
      renderTelemetry(DATA);
      renderAllowlist(DATA);
      renderQuickConnect(DATA);
      renderProtocolPanel();
      renderSettings(DATA);
      panelHealth('reachable', true);
      if (CURRENT_PAGE === 'sessions') await loadConns();
      return true;
    } catch (e) {
      return refreshFailed(e);
    }
  }

  function clearDirty(ids) {
    for (var i = 0; i < ids.length; i++) delete DIRTY_FIELDS[ids[i]];
  }

  async function addHop(activate) {
    var save = $('btnAddHop'), select = $('btnAddHopActivate');
    if (save.disabled || select.disabled || sessionEnded) return;
    var host = $('upHost').value.trim();
    var rawPort = $('upPort').value;
    var port = Number(rawPort);
    if (!host) { toast('Host is required', true); return; }
    if (!/^[0-9]+$/.test(rawPort) || port < 1 || port > 65535) {
      toast('Enter a whole port number from 1 to 65535.', true);
      return;
    }
    var draft = {
      upName: $('upName').value, upHost: $('upHost').value,
      upUser: $('upUser').value, upPass: $('upPass').value
    };
    save.disabled = select.disabled = true;
    try {
      var result = await apiRequest('POST', '/api/proxies', {
        label: draft.upName.trim() || host,
        scheme: $('upScheme').value,
        host: host,
        port: port,
        username: draft.upUser,
        password: draft.upPass,
        activate: activate,
      });
      if (result.ok !== true || typeof result.id !== 'string' || !result.id.trim()) {
        throw new Error('Save unconfirmed. Refresh to check the upstream list.');
      }
      Object.keys(draft).forEach(function (id) {
        if ($(id).value === draft[id]) $(id).value = '';
      });
      toast(activate ? 'Upstream hop saved & activated' : 'Upstream hop saved');
      await refreshAll();
    } catch (e) {
      toast(e.message, true);
    } finally {
      save.disabled = select.disabled = false;
    }
  }

  function bindEvents() {
    TRACKED_FIELDS.forEach(function (fid) {
      var node = $(fid);
      if (!node) return;
      var mark = function () { DIRTY_FIELDS[fid] = true; };
      node.addEventListener('input', mark);
      node.addEventListener('change', mark);
    });
    on('brandHome', 'click', function () { navPage('home'); });
    on('brandHome', 'keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); navPage('home'); }
    });
    document.querySelectorAll('.nav-item[data-page]').forEach(function (btn) {
      btn.addEventListener('click', function () { navPage(btn.getAttribute('data-page')); });
    });
    on('btnLogout', 'click', async function () {
      var button = $('btnLogout');
      if (sessionEnded || button.disabled) return;
      button.disabled = true;
      hidePrivateValues();
      try {
        var result = await apiRequest('POST', '/logout', {});
        if (result.ok !== true) throw new Error('Unconfirmed sign-out');
        finishSession();
      } catch (e) {
        if (!sessionEnded) {
          button.disabled = false;
          toast('Sign-out failed. Retry before leaving the dashboard.', true);
        }
      }
    });

    on('cardEndpoint', 'keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('cardEndpoint').click(); }
    });
    on('cardEndpoint', 'click', function () {
      if (DATA) copyText(DATA.proxy.endpoint, 'Endpoint copied');
    });

    on('btnSetMyIp', 'click', async function () {
      if (!DATA || !DATA.my_ip) return;
      try {
        await apiRequest('POST', '/api/ips', { ip: DATA.my_ip, label: $('ipLabel').value.trim() || 'My Device' });
        toast('Authorized ' + DATA.my_ip);
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    on('btnAddManualIp', 'click', async function () {
      var ip = $('ipInput').value.trim();
      if (!ip) { toast('Enter an IP or CIDR first', true); return; }
      try {
        await apiRequest('POST', '/api/ips', { ip: ip, label: $('ipLabel').value.trim() || 'Authorized' });
        $('ipInput').value = '';
        $('ipLabel').value = '';
        toast('Authorized ' + ip);
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    document.querySelectorAll('button[data-cidr-prefix]').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        if (!DATA || !DATA.my_ip) return;
        var pref = parseInt(btn.getAttribute('data-cidr-prefix'), 10);
        var cidr = computeIspCidr(DATA.my_ip, pref);
        if (!cidr) { toast('Unable to compute subnet for ' + DATA.my_ip, true); return; }
        try {
          await apiRequest('POST', '/api/ips', { ip: cidr, label: 'My ISP /' + pref });
          toast('Authorized ' + cidr);
          await refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });

    document.querySelectorAll('.proto-btn[data-proto]').forEach(function (btn) {
      btn.addEventListener('click', function () { selectProtoTab(btn.getAttribute('data-proto')); });
    });
    on('btnSubQr', 'click', function () {
      if (DATA) openQrModal('Primary VLESS subscription', DATA.subscription.subscription_url);
    });
    on('btnRotateSub', 'click', async function () {
      try {
        await apiRequest('POST', '/api/subscription/rotate', {});
        toast('Rotated all subscription links');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    on('btnAddVlessUser', 'click', async function () {
      var lbl = $('vlNewUserLabel').value.trim() || 'Client';
      try {
        await apiRequest('POST', '/api/vless/users', { action: 'add', label: lbl });
        $('vlNewUserLabel').value = '';
        toast('Added VLESS user: ' + lbl);
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });

    document.querySelectorAll('.proto-btn[data-stab]').forEach(function (btn) {
      btn.addEventListener('click', function () { selectSettingsTab(btn.getAttribute('data-stab')); });
    });

    on('btnSaveServer', 'click', async function () {
      var select = $('sChain');
      var choice = select.options[select.selectedIndex];
      if (!choice || choice.disabled) {
        toast('Choose an available option before saving.', true);
        return;
      }
      var draft = { sHost: $('sHost').value, sChain: select.value, sFallbackMode: $('sFallbackMode').value };
      try {
        await apiRequest('POST', '/api/settings', {
          host: draft.sHost.trim(),
          outbound_proxy_id: draft.sChain,
          outbound_fallback_mode: draft.sFallbackMode,
        });
        clearDirty(Object.keys(draft).filter(function (id) { return $(id).value === draft[id]; }));
        toast('Server settings saved');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    on('btnResetTraffic', 'click', async function () {
      if (!window.confirm('Reset all traffic counters to zero?')) return;
      try {
        await apiRequest('POST', '/api/traffic/reset', {});
        toast('Traffic counters reset');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });

    on('btnSaveProxyCreds', 'click', async function () {
      var u = $('proxyCredUser').value.trim();
      var p = $('proxyCredPass').value;
      if (Array.from(p).length < 12 || new TextEncoder().encode(p).length > 255 || p.trim() !== p) {
        toast('Use at least 12 characters, at most 255 bytes and no outer spaces.', true);
        return;
      }
      
      try {
        var confirmed = await saveCredentials('btnSaveProxyCreds', '/api/proxy-credentials', {
          proxy_username: u,
          proxy_password: p,
        });
        if (!confirmed) return;
        if ($('proxyCredPass').value === p) $('proxyCredPass').value = '';
        if ($('proxyCredUser').value.trim() === u) clearDirty(['proxyCredUser']);
        toast('Proxy client credentials updated');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    on('btnSaveAdminCreds', 'click', async function () {
      var u = $('adminCredUser').value.trim();
      var cur = $('adminCredCur').value;
      var nw = $('adminCredNew').value;
      if (Array.from(nw).length < 12 || new TextEncoder().encode(nw).length > 255 || nw.trim() !== nw) {
        toast('Use at least 12 characters, at most 255 bytes and no outer spaces.', true);
        return;
      }
      
      try {
        var confirmed = await saveCredentials('btnSaveAdminCreds', '/api/change-password', {
          username: u,
          current_password: cur,
          new_password: nw,
        });
        if (!confirmed) return;
        $('adminCredCur').value = '';
        $('adminCredNew').value = '';
        finishSession();
      } catch (e) { toast(e.message, true); }
    });

    on('btnAddHop', 'click', function () { return addHop(false); });
    on('btnAddHopActivate', 'click', function () { return addHop(true); });
    on('checkSelected', 'click', checkSelected);
    on('applyClientPort', 'click', async function () {
      var button = $('applyClientPort'), field = $('clientPort');
      if (button.disabled) return;
      var port = Number(field.value);
      if (!Number.isInteger(port) || port < 1 || port > 65535 || !Number.isInteger(portBase)) {
        toast('Enter a port from 1 to 65535 after loading the settings.', true);
        return;
      }
      button.disabled = true;
      try {
        var result = await apiRequest('POST', '/api/trusttunnel/config', {client_socks_port:port, expected_port:portBase});
        if (!result || result.ok !== true || !result.trusttunnel || result.trusttunnel.client_socks_port !== port) throw new Error('Port update unconfirmed');
        portBase = port;
        if (Number(field.value) === port) clearDirty(['clientPort']);
        toast('Client port saved');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
      finally { button.disabled = false; }
    });
    on('sAuthMode', 'change', function () {
      $('chkConfirmOpenAccess').checked = false;
      syncOpenAccessNotice();
    });
    on('btnSaveSecurityPolicy', 'click', async function () {
      var mode = $('sAuthMode').value;
      var savePolicy = $('btnSaveSecurityPolicy');
      if (savePolicy.disabled) return;
      savePolicy.disabled = true;
      try {
        var result = await apiRequest('POST', '/api/settings', {
          auth_mode: mode,
          confirm_open_access: mode === 'none' && $('chkConfirmOpenAccess').checked,
        });
        if (!result || result.ok !== true) throw new Error('Policy update unconfirmed');
        if ($('sAuthMode').value === mode) clearDirty(['sAuthMode']);
        $('chkConfirmOpenAccess').checked = false;
        toast('Authentication policy saved');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
      finally { savePolicy.disabled = false; }
    });
    on('btnRegenPki', 'click', async function () {
      if (!window.confirm('Rotate TLS Root CA and server certificate? Clients pinning the old cert will need the new one.')) return;
      try {
        await apiRequest('POST', '/api/pki/regenerate', {});
        toast('TLS PKI rotated successfully');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });

    var toggleCloak = function () {
      DIRTY_FIELDS.mtpCloakFallback = true;
      MTP_CLOAK_FALLBACK = !MTP_CLOAK_FALLBACK;
      $('mtpCloakFallbackRow').classList.toggle('active', MTP_CLOAK_FALLBACK);
    };
    on('mtpCloakFallbackRow', 'click', toggleCloak);
    on('mtpCloakFallbackRow', 'keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleCloak(); }
    });
    on('btnSaveMtp', 'click', async function () {
      try {
        await apiRequest('POST', '/api/mtproto/config', {
          secret_mode: $('mtpSecretMode').value,
          cloak_domain: $('mtpCloakDomain').value.trim(),
          cloak_fallback: MTP_CLOAK_FALLBACK,
        });
        clearDirty(['mtpSecretMode','mtpCloakDomain','mtpCloakFallback']);
        toast('MTProto settings saved');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    on('btnRegenMtp', 'click', async function () {
      try {
        await apiRequest('POST', '/api/mtproto/regenerate', {
          cloak_domain: $('mtpCloakDomain').value.trim(),
        });
        toast('MTProto secret regenerated');
        await refreshAll();
      } catch (e) { toast(e.message, true); }
    });
    
    on('btnCloseQrModal', 'click', closeQrModal);
    on('btnCloseQrModal2', 'click', closeQrModal);
    on('btnCopyQrUri', 'click', function () { copyText(CURRENT_QR_URI, 'URI copied'); });
    on('qrModalBackdrop', 'click', function (e) {
      if (e.target === $('qrModalBackdrop')) closeQrModal();
    });
    document.addEventListener('keydown', function (e) {
      if (!CURRENT_QR_URI) return;
      if (e.key === 'Escape') closeQrModal();
      if (e.key === 'Tab') {
        var first = $('btnCloseQrModal'), last = $('btnCloseQrModal2');
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    });
  }

  document.addEventListener('DOMContentLoaded', function () {
    bindEvents();
    refreshAll();
    setInterval(function () {
      if (!document.hidden && !refreshRunning) return refreshAll(true);
    }, 15000);
    function hidePanel() {
      resetRoute();
      hidePrivateValues();
      clearConnections();
    }
    window.addEventListener('pagehide', hidePanel);
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        hidePanel();
      } else {
        refreshAll();
      }
    });
  });
})();
