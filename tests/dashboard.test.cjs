'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const asset = name => fs.readFileSync(path.join(__dirname, '..', 'assets', name), 'utf8');
const code = asset('app.js');
const html = asset('dashboard.html');

function harness(fetch) {
  function element() {
    return {
      classList: { add() {}, remove() {}, toggle() {} },
      children: [], events: {}, dataset: {},
      get options() { return this.children; },
      get firstChild() { return this.children[0]; },
      removeChild(child) { this.children.splice(this.children.indexOf(child), 1); },
      appendChild(child) { this.children.push(child); },
      addEventListener(type, cb) { this.events[type] = cb; },
      setAttribute(k, v) { this[k] = v; },
      click() { return this.events.click({ stopPropagation() {} }); }
    };
  }
  const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(m => [m[1], element()]));
  nodes.get('mtpCloakSwitch').parentElement = nodes.get('mtpCloakFallbackRow');
  const handlers = {};
  const intervals = [];
  const document = {
    hidden: false, body: { cleared: false, replaceChildren() { this.cleared = true; } },
    cookie: 'parsa_csrf=sample%2Btest',
    addEventListener(type, cb) { handlers[type] = cb; },
    getElementById(id) { return nodes.get(id) || null; },
    querySelectorAll() { return []; },
    createElement: element,
    createElementNS: element,
    createTextNode(value) { return { textContent: value }; }
  };
  const globals = {
    document, window: { location: { replace(url) { this.href = url; } }, addEventListener(type, cb) { handlers[type] = cb; } }, fetch, AbortController, TextEncoder, URL,
    navigator: { clipboard: { writes: [], async writeText(value) { this.writes.push(value); } } },
    setTimeout() { return 1; }, clearTimeout() {},
    setInterval(cb) { intervals.push(cb); }
  };
  const tail = code.lastIndexOf('})();');
  assert.ok(tail > 0);
  vm.runInNewContext(code.slice(0,tail) +
    'globalThis.api = {apiRequest, refreshAll, bindEvents, makeDetailRow, closeQrModal, setCredentialLocks, navPage, renderUpstreamHopsList, renderServerChoices, renderReadOnlySettings, renderVlessUsers, loadConns};})();',
    globals, {timeout: 2000});
  return { ...globals.api, document, handlers, nodes, intervals, window: globals.window, clipboard: globals.navigator.clipboard };
}

test('templates use local assets and unique ids', () => {
  for (const page of [html, asset('login.html')]) {
    const ids = [...page.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]);
    assert.equal(new Set(ids).size, ids.length);
    assert.doesNotMatch(page, /<(link|script|img)\b[^>]+(?:src|href)="https?:/i);
    for (const [,file] of page.matchAll(/(?:src|href)="\/assets\/([\w.-]+)/g)) {
      assert.ok(asset(file).length > 0);
    }
  }
  for (const [,id] of code.matchAll(/\bon\('([\w-]+)'/g)) assert.ok(html.includes('id="'+id+'"'), id);
});

test('dashboard credentials require an explicit reveal and can be hidden', () => {
  const ui=harness();
  for (const label of ['Password','Proxy Password','Active Secret','SOCKS5 URI','Subscription URL','Telegram Link']) {
    const row=ui.makeDetailRow(label,'private value','key');
    const box=row.children[1], value=box.children[0], reveal=box.children[2];
    assert.notEqual(value.textContent,'private value');
    reveal.click();
    assert.equal(value.textContent,'private value');
    reveal.click();
    assert.notEqual(value.textContent,'private value');
  }
  assert.equal(ui.makeDetailRow('Port','8443','globe').children[1].textContent,'8443');
});

test('requests use the correct origin, CSRF, timeout and cache policy', async () => {
  let options;
  const ui=harness(async (_,opts)=>{
    options=opts;
    return {ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=> '{"ok":true}'};
  });
  assert.equal((await ui.apiRequest('POST','/logout',{})).ok,true);
  assert.equal(options.headers['X-CSRF-Token'],'sample+test');
  assert.equal(options.mode,'same-origin');
  assert.equal(options.cache,'no-store');
  assert.ok(options.signal instanceof AbortSignal);
});

test('an expired or redirected response never passes as dashboard data', async () => {
  const ui=harness(async ()=>({status:401}));
  await assert.rejects(ui.apiRequest('GET','/api/init'),/Session expired/);
  assert.equal(ui.window.location.href,'/login');
});

test('sign-out failure is reported without pretending it succeeded', async () => {
  const ui=harness(async ()=>{throw Error('offline');});
  ui.bindEvents();
  await ui.nodes.get('btnLogout').click();
  assert.match(ui.nodes.get('toast').textContent,/Sign-out failed/);
  assert.equal(ui.window.location.href,undefined);
});

test('concurrent refreshes coalesce and background tabs skip polls', async () => {
  let calls=0;
  let finish;
  const ui=harness(()=>{calls++;return new Promise((_,reject)=>{finish=reject;});});
  ui.handlers.DOMContentLoaded();
  const first=ui.refreshAll();
  assert.equal(first,ui.refreshAll());
  assert.equal(calls,1);
  ui.document.hidden=true;
  ui.intervals[0]();
  finish(Error('offline'));
  assert.equal(await first,false);
  ui.intervals[0]();
  assert.equal(calls,1);
});

test('health responses exclude connection credentials', () => {
  const probe = fs.readFileSync(path.join(__dirname,'..','src','panel_probes.rs'),'utf8');
  assert.doesNotMatch(probe, /build_(vless|trusttunnel|mtproto)_json/);
  assert.match(probe, /"end_to_end_verified":\s*false/);
});

test('startup credentials lock only the affected fields', () => {
  const ui = harness();
  const el = id => ui.nodes.get(id);
  el('btnSaveAdminCreds').textContent = 'Rotate Admin Password';
  el('adminCredNew').value = 'unsaved value';
  ui.setCredentialLocks({admin_password_pinned:true, proxy_username_pinned:true});
  assert.equal(el('adminCredNew').disabled, true);
  assert.equal(el('adminCredNew').value, '');
  assert.equal(el('btnSaveAdminCreds').disabled, true);
  assert.equal(el('proxyCredUser').disabled, true);
  assert.equal(el('proxyCredPass').disabled, false);
  assert.equal(el('btnSaveProxyCreds').disabled, false);
  ui.setCredentialLocks({});
  assert.equal(el('btnSaveAdminCreds').textContent, 'Rotate Admin Password');
  assert.equal(el('adminCredNew').disabled, false);
});

test('only the copy button puts a secret on the clipboard', () => {
  const ui = harness();
  const row = ui.makeDetailRow('Password', 'sample text', 'key');
  assert.equal(row.events.click, undefined);
  row.children[1].children[2].click();
  assert.equal(ui.clipboard.writes.length, 0);
  assert.equal(row.children[2]['aria-label'], 'Copy Password');
  row.children[2].click();
  assert.deepEqual(ui.clipboard.writes, ['sample text']);
});

test('missing or malformed CSRF tokens stop a write before fetch', async () => {
  let calls = 0;
  const ui = harness(() => { calls++; });
  for (const cookie of ['', 'parsa_csrf=%', 'parsa_csrf=%0a']) {
    ui.document.cookie = cookie;
    await assert.rejects(ui.apiRequest('POST','/logout',{}), /session token/);
  }
  assert.equal(calls, 0);
});

test('a blank or scalar API result never reports success', async () => {
  for (const text of ['', 'null', 'true', 'invalid']) {
    const ui = harness(async () => ({
      status: 200, ok: true, text: async () => text, headers: { get: () => 'application/json' }
    }));
    await assert.rejects(ui.apiRequest('POST', '/logout', {}), /invalid JSON/);
  }
});

test('navigation and page hiding mask revealed values and clear QR content', () => {
  const ui = harness(() => new Promise(() => {}));
  ui.handlers.DOMContentLoaded();
  const row = ui.makeDetailRow('Password', 'fixture-secret', 'key');
  const box = row.children[1];
  const button = box.children[2];
  ui.document.querySelectorAll = selector => selector.includes('Hide ') && button.textContent === 'Hide' ? [button] : [];
  for (const hide of [() => ui.navPage('settings'), ui.handlers.pagehide, ui.handlers.visibilitychange]) {
    button.click();
    assert.equal(box.children[0].textContent, 'fixture-secret');
    ui.document.hidden = true;
    ui.nodes.get('qrModalUri').textContent = 'fixture-link';
    hide();
    assert.equal(ui.nodes.get('qrModalUri').textContent, '');
    assert.equal(button.textContent, 'Show');
    assert.notEqual(box.children[0].textContent, 'fixture-secret');
  }
});

function serverSelect(ui) {
  ui.bindEvents();
  const select = ui.nodes.get('sChain');
  Object.defineProperties(select, {
    firstChild: { get() { return this.children[0]; } },
    options: { get() { return this.children; } },
    selectedIndex: { get() { return this.options.findIndex(o => o.value === this.value); } }
  });
  select.removeChild = () => { select.children.shift(); select.value = ''; };
  const proxy = { label: 'Sample', scheme: 'http', host: 'sample.invalid', port: 80 };
  const data = { proxies: { one:proxy, two:proxy }, settings: {outbound_proxy_id:'one'} };
  ui.renderServerChoices(data);
  assert.equal(select.value, 'one');
  select.value = 'two';
  select.events.change();
  return { select, data };
}

test('refresh preserves the unsaved choice and rejects a removed choice', async () => {
  let writes = 0;
  const ui = harness(async () => { writes++; });
  const { select, data } = serverSelect(ui);
  const original = select.options[1];
  ui.renderServerChoices(data);
  assert.equal(select.options[1], original);
  data.proxies.three = data.proxies.one;
  ui.renderServerChoices(data);
  assert.equal(select.value, 'two');
  delete data.proxies.two;
  ui.renderServerChoices(data);
  assert.equal(select.options[select.selectedIndex].disabled, true);
  await ui.nodes.get('btnSaveServer').click();
  assert.equal(writes, 0);
  assert.match(ui.nodes.get('toast').textContent, /available option/);
  data.proxies.two = data.proxies.one;
  ui.renderServerChoices(data);
  assert.equal(select.options[select.selectedIndex].disabled, false);
});

test('server save leaves later changes pending', async () => {
  let finish;
  const ui = harness(async (_, opts) => {
    if (opts.method === 'POST') {
      assert.equal(JSON.parse(opts.body).outbound_proxy_id, 'two');
      return new Promise(resolve => { finish = resolve; });
    }
    throw Error('no live panel');
  });
  const { select, data } = serverSelect(ui);
  ui.nodes.get('sHost').value = 'sample.invalid';
  const save = ui.nodes.get('btnSaveServer').click();
  select.value = '';
  select.events.change();
  finish({ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=> '{"ok":true}'});
  await save;
  ui.renderServerChoices(data);
  assert.equal(select.value, '');
});

function reply(payload, status = 200) {
  return { ok: status < 400, status, headers: { get: () => 'application/json' },
    text: async () => JSON.stringify(payload) };
}

const flushUi = () => new Promise(resolve => setImmediate(resolve));

test('leaving sessions cancels its request and drops the stale response', async () => {
  const calls = [];
  const ui = harness((_, opts) => new Promise(resolve => calls.push({ resolve, signal: opts.signal })));
  const box = ui.nodes.get('connsBox');
  ui.navPage('sessions');
  ui.navPage('sessions');
  assert.equal(calls.length, 1);
  ui.navPage('home');
  assert.equal(calls[0].signal.aborted, true);
  ui.navPage('sessions');
  calls[1].resolve(reply({ connections: [] }));
  await flushUi();
  const current = box.firstChild;
  assert.match(current.textContent, /No active/);
  calls[0].resolve(reply({ connections: [{ ip: '192.0.2.1', username: 'stale', protocol: 'sample' }] }));
  await flushUi();
  assert.equal(box.firstChild, current);
  ui.navPage('home');
  assert.equal(box.children.length, 0);
});

test('missing connection data cannot be presented as an empty session list', async () => {
  const ui = harness(async () => reply({}));
  ui.navPage('sessions');
  await flushUi();
  assert.match(ui.nodes.get('toast').textContent, /Failed to load sessions/);
  assert.equal(ui.nodes.get('connsBox').children.length, 0);
});

test('confirmed logout runs once, clears the page and stops polling', async () => {
  let calls = 0;
  let finish;
  const ui = harness(() => { calls++; return new Promise(resolve => { finish = resolve; }); });
  ui.bindEvents();
  const button = ui.nodes.get('btnLogout');
  const first = button.click();
  const second = button.click();
  assert.equal(calls, 1);
  finish(reply({ ok: true }));
  await Promise.all([first, second]);
  assert.equal(ui.window.location.href, '/login');
  assert.equal(ui.document.body.cleared, true);
  assert.equal(await ui.refreshAll(), false);
  assert.equal(calls, 1);
});

test('unconfirmed logout leaves a retry available', async () => {
  const ui = harness(async () => reply({}));
  ui.bindEvents();
  const button = ui.nodes.get('btnLogout');
  await button.click();
  assert.match(ui.nodes.get('toast').textContent, /Sign-out failed/);
  assert.equal(button.disabled, false);
  assert.equal(ui.document.body.cleared, false);
  assert.equal(ui.window.location.href, undefined);
});

test('HTML service errors do not look like confirmed session expiry', async () => {
  const ui = harness(async () => ({ status: 503, ok: false,
    headers: { get: () => 'text/html' }, text: async () => '<h1>Unavailable</h1>' }));
  await assert.rejects(ui.apiRequest('GET', '/api/init'), /HTTP 503/);
  assert.equal(ui.window.location.href, undefined);
});

test('login redirects and expired sessions remove the authenticated view', async () => {
  for (const response of [{status:401}, {status:200, redirected:true, url:'https://test.invalid/login?expired=1'}]) {
    const ui = harness(async () => response);
    await assert.rejects(ui.apiRequest('GET', '/api/init'), /Session expired/);
    assert.equal(ui.document.body.cleared, true);
    assert.equal(ui.window.location.href, '/login');
  }
});

function credentialInputs(ui) {
  for (const [id, value] of Object.entries({
    adminCredUser:'admin', adminCredCur:'sample-current', adminCredNew:'sample-replacement',
    proxyCredUser:'client', proxyCredPass:'sample-replacement'
  })) ui.nodes.get(id).value = value;
  ui.bindEvents();
}

test('credential changes require explicit confirmation before clearing fields', async () => {
  for (const body of [{}, {ok:false}, {ok:'true'}]) {
    const ui = harness(async () => reply(body));
    credentialInputs(ui);
    for (const id of ['btnSaveAdminCreds', 'btnSaveProxyCreds']) {
      await ui.nodes.get(id).click();
      assert.match(ui.nodes.get('toast').textContent, /not confirmed/);
      assert.equal(ui.nodes.get(id).disabled, false);
    }
    assert.equal(ui.document.body.cleared, false);
    assert.equal(ui.nodes.get('adminCredNew').value, 'sample-replacement');
    assert.equal(ui.nodes.get('proxyCredPass').value, 'sample-replacement');
  }
});

test('one admin credential write survives a poll and clears credentials after success', async () => {
  const calls = [];
  const ui = harness((path, options) => new Promise(resolve => calls.push({path, options, resolve})));
  credentialInputs(ui);
  const button = ui.nodes.get('btnSaveAdminCreds');
  const first = button.click();
  ui.setCredentialLocks({});
  assert.equal(button.disabled, true);
  const second = button.click();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/api/change-password');
  assert.equal(calls[0].options.method, 'POST');
  calls[0].resolve(reply({ok:true}));
  await Promise.all([first,second]);
  assert.equal(ui.nodes.get('adminCredCur').value, '');
  assert.equal(ui.nodes.get('adminCredNew').value, '');
  assert.equal(ui.document.body.cleared, true);
  assert.equal(ui.window.location.href, '/login');
});

test('a failed credential write cannot undo a new startup lock', async () => {
  let finish;
  const ui = harness(() => new Promise(resolve => { finish=resolve; }));
  credentialInputs(ui);
  const button = ui.nodes.get('btnSaveProxyCreds');
  const pending = button.click();
  ui.setCredentialLocks({proxy_password_pinned:true});
  finish(reply({error:'Not available'},409));
  await pending;
  assert.equal(button.disabled, true);
  assert.equal(ui.nodes.get('proxyCredPass').value, '');
  assert.equal(ui.window.location.href, undefined);
});

test('read-only settings show server data and cannot report a fake save', () => {
  const ui = harness();
  assert.doesNotMatch(html + code, /btnSaveTt|btnSaveVl|TrustTunnel settings saved|VLESS settings saved/);
  const values = id => ui.nodes.get(id).children.map(row => row.children[1].textContent);
  ui.renderReadOnlySettings({
    trusttunnel: { custom_sni: 'fixture.example', client_socks_port: 9090 },
    vless: { fingerprint: 'fixture', sub_xhttp_one: true, sub_xhttp_up: false,
      sub_xhttp_packet: true }
  });
  assert.deepEqual(values('ttConfigRows'), ['fixture.example', '9090']);
  assert.deepEqual(values('vlConfigRows'), ['fixture', 'Yes', 'No', 'Yes']);
  ui.renderReadOnlySettings({ trusttunnel: {}, vless: {} });
  assert.deepEqual(values('ttConfigRows'), ['—', '—']);
  assert.deepEqual(values('vlConfigRows'), ['—', '—', '—', '—']);
});

test('incomplete refreshes cannot publish a partial dashboard and close private views', async () => {
  const valid = {
    proxy: { endpoint: 'incomplete.example' }, proxies: {}, services: {}, settings: {},
    trusttunnel: {}, vless: { users: [] }, mtproto: {}, authorized_ips: []
  };
  for (const invalid of [
    { services: undefined }, { settings: [] }, { proxies: { bad: {} } },
    { authorized_ips: [null] }, { vless: { users: 'bad' } }
  ]) {
    const ui = harness(async () => reply({ ...valid, ...invalid }));
    ui.nodes.get('stEndpoint').textContent = 'previous.example';
    ui.nodes.get('qrModalUri').textContent = 'private-fixture';
    ui.nodes.get('connsBox').appendChild({});
    assert.equal(await ui.refreshAll(), false);
    assert.equal(ui.nodes.get('stEndpoint').textContent, 'previous.example');
    assert.equal(ui.nodes.get('qrModalUri').textContent, '');
    assert.equal(ui.nodes.get('connsBox').children.length, 0);
    assert.match(ui.nodes.get('toast').textContent, /Invalid initialization payload/);
  }
});

test('each subscription copy button selects only its own account', () => {
  const ui = harness();
  const users = ['first', 'second'].map(id => ({
    id, label: id, subscription_url: 'https://example.test/sub/' + id
  }));
  ui.renderVlessUsers({users});
  const rows = ui.nodes.get('vlessUsersList').children;
  assert.equal(rows.length, 2);
  assert.deepEqual(ui.clipboard.writes, []);
  for (const i of [1, 0]) {
    const buttons = rows[i].children[1].children;
    buttons.find(b => b.textContent === 'Copy subscription').click();
  }
  assert.deepEqual(ui.clipboard.writes, [users[1].subscription_url, users[0].subscription_url]);
  ui.renderVlessUsers({users: [{id: 'offline', subscription_url: ''}]});
  assert.equal(rows[0].children[1].children.some(b => b.textContent === 'Copy subscription'), false);
});

test('timer only polls counters and discards stale or malformed rows', async () => {
  const calls = [];
  let revision = 1;
  let update = {revision, uptime:'01:02:03', total_bytes: 4096, my_ip_authorized:true,
    active_connections_count:2, activity:[[2,4096]]};
  const ui = harness(async path => {
    calls.push(path);
    return reply(path === '/api/init' ? {
      revision, proxy: {endpoint:'sample.invalid'}, proxies:{}, services:{}, settings:{},
      trusttunnel:{}, mtproto:{}, vless:{users:[]}, authorized_ips:[{ip:'192.0.2.1',label:'test'}]
    } : update);
  });
  ui.handlers.DOMContentLoaded();
  await flushUi();
  assert.match(ui.nodes.get('panelHealth').textContent, /Panel ready/);
  assert.equal(await ui.intervals[0](), true);
  assert.deepEqual(calls, ['/api/init','/api/activity']);
  assert.equal(ui.nodes.get('stUp').textContent,'01:02:03');
  const current = update;
  update = {busy:true};
  assert.equal(await ui.intervals[0](), false);
  update = {...current,uptime:'broken',activity:[[1,-4]]};
  assert.equal(await ui.intervals[0](), false);
  assert.equal(ui.nodes.get('stUp').textContent,'01:02:03');
  update = {...current, revision: ++revision};
  await ui.intervals[0]();
  assert.deepEqual(calls.slice(-2),['/api/activity','/api/init']);
  const before = calls.length;
  ui.document.hidden = true;
  await ui.intervals[0]();
  assert.equal(calls.length,before);
});

test('a pending activity response cannot replace a newer full refresh', async () => {
  let complete;
  let inits = 0;
  const ui = harness(path => {
    if (path === '/api/activity') return new Promise(resolve => {complete = resolve;});
    inits++;
    return Promise.resolve(reply({
      revision:inits, uptime:'new-' + inits, proxy:{endpoint:'fixture.invalid'},proxies:{},
      services:{},settings:{},trusttunnel:{},vless:{users:[]},mtproto:{},authorized_ips:[]
    }));
  });
  ui.handlers.DOMContentLoaded();
  await flushUi();
  const running=ui.intervals[0]();
  assert.equal(ui.intervals[0](), undefined);
  const forced=ui.refreshAll();
  complete(reply({revision:1,uptime:'stale',total_bytes:0,my_ip_authorized:false,
    active_connections_count:0,activity:[]}));
  await Promise.all([running,forced]);
  assert.equal(inits,2);
  assert.equal(ui.nodes.get('stUp').textContent,'new-2');
});

test('strict selection cannot be removed by a delete click', async () => {
  let calls = 0;
  const ui = harness(async () => { calls++; });
  const active = { label:'fixture',scheme:'http',host:'service.test',port:80 };
  const data = { proxies:{one:active,two:active}, settings:{outbound_proxy_id:'one',outbound_fallback_mode:'strict'} };
  const remove = i => ui.nodes.get('upList').children[i].children[1].children[1];
  ui.renderUpstreamHopsList(data);
  assert.equal(remove(0).disabled,true);
  assert.equal(remove(1).disabled,false);
  await remove(0).click();
  assert.equal(calls,0);
  data.settings.outbound_fallback_mode = 'fallback_direct';
  ui.renderUpstreamHopsList(data);
  assert.equal(remove(0).disabled,false);
});
test('either policy is distinct from strict and saves without open access', async () => {
  let saved;
  const ui=harness(async (url,opts)=>{
    if (url==='/api/settings') saved=JSON.parse(opts.body);
    throw Error('fixture');
  });
  assert.match(html, /value="either">IP Allowlist OR Credentials/);
  ui.bindEvents();
  const mode=ui.nodes.get('sAuthMode');
  mode.value='either';
  mode.events.change();
  assert.match(ui.nodes.get('sAuthModeHint').textContent,/explicitly listed/);
  await ui.nodes.get('btnSaveSecurityPolicy').click();
  assert.deepEqual(saved,{auth_mode:'either',confirm_open_access:false});
});
test('client rows keep the credential out of visible text and retain explicit copy', () => {
  const ui = harness();
  const id = 'e69be50c-643d-4e4c-83ac-471a4c574fb3';
  const uri = 'vless://' + id + '@example.test';
  ui.renderVlessUsers({users: [{id, label: 'Laptop', vless_uri: uri}]});
  const row = ui.nodes.get('vlessUsersList').children[0];
  const text = node => [node.textContent, ...node.children.map(text)].join(' ');
  assert.ok(text(row).includes('Laptop'));
  assert.ok(!text(row).includes(id));
  assert.deepEqual(ui.clipboard.writes, []);
  row.children[1].children.find(b => b.textContent === 'Copy URI').click();
  assert.deepEqual(ui.clipboard.writes, [uri]);
});

const serverProbe = {ok:true, scope:'server_upstream', id:'one', status:'healthy', end_to_end_verified:false};

async function probeFixture(answer, selected = 'one') {
  const ui = harness(async (url, options) => {
    if (url === '/api/init') return reply({
      revision:1, proxy:{endpoint:'sample.invalid'}, services:{}, settings:{outbound_proxy_id:selected},
      proxies:{one:{scheme:'http', label:'Fixture', host:'sample.invalid', port:80, status:'unhealthy'}},
      trusttunnel:{}, mtproto:{}, vless:{users:[]}, authorized_ips:[]
    });
    if (url === '/api/activity') return reply({busy:true});
    assert.equal(url, '/api/proxies/check');
    assert.equal(options.method, 'POST');
    assert.deepEqual(JSON.parse(options.body), {id:'one'});
    return answer();
  });
  ui.handlers.DOMContentLoaded();
  await flushUi();
  assert.match(ui.nodes.get('panelHealth').textContent, /Panel ready/, ui.nodes.get('toast').textContent);
  return {ui, button:ui.nodes.get('checkSelected'), status:ui.nodes.get('routeStatus')};
}

test('only the selected upstream can confirm a server-only check', async () => {
  let response = reply(serverProbe);
  const {ui, button, status} = await probeFixture(() => response);
  assert.match(status.textContent, /unknown.*degraded/);
  await button.click();
  assert.match(status.textContent, /verified at .*server only/);
  assert.match(ui.nodes.get('panelHealth').textContent, /End-to-end traffic unverified/);
  for (const change of [{ok:'true'}, {id:'two'}, {scope:'server_tcp'}, {status:'unhealthy'}, {end_to_end_verified:true}]) {
    response = reply({...serverProbe, ...change});
    await button.click();
    assert.equal(status.textContent, 'Upstream unknown');
  }
  response = reply({ok:false}, 502);
  await button.click();
  assert.match(status.textContent, /Degraded/);
  assert.equal(button.disabled, false);
});

test('late checks cannot overwrite busy, refreshed or hidden panels', async () => {
  for (const reason of ['busy','reload','hidden']) {
    let complete;
    let calls = 0;
    const {ui, button, status} = await probeFixture(() => {
      calls++;
      return new Promise(resolve => { complete = resolve; });
    });
    const pending = button.click();
    await button.click();
    assert.equal(calls, 1);
    if (reason === 'hidden') {
      ui.document.hidden = true;
      ui.handlers.visibilitychange();
    } else {
      await ui.refreshAll(reason === 'busy');
    }
    complete(reply(serverProbe));
    await pending;
    assert.match(status.textContent, /unknown/);
    if (reason === 'busy') assert.equal(button.disabled, true);
  }
});

test('a missing or unconfigured selection cannot trigger a probe', async () => {
  for (const id of ['', 'missing', 'constructor']) {
    let calls = 0;
    const {button} = await probeFixture(() => { calls++; }, id);
    assert.equal(button.disabled, true);
    await button.click();
    assert.equal(calls, 0);
  }
});

function hopForm(fetch) {
  const ui = harness(fetch);
  ui.bindEvents();
  const fields = {upHost:'example.test', upPort:'1080', upName:'Sample', upScheme:'http', upUser:'user', upPass:'dummy'};
  for (const [id, value] of Object.entries(fields)) ui.nodes.get(id).value = value;
  return id => ui.nodes.get(id);
}

test('both hop actions reject malformed ports without sending or losing edits', async () => {
  let sends = 0;
  const field = hopForm(async () => { sends++; return reply({}, 400); });
  for (const action of ['btnAddHop', 'btnAddHopActivate']) {
    for (const port of ['0','-1','65536','8080.5','1e3','80x','', ' 80', '12345678901234567890']) {
      field('upPort').value = port;
      await field(action).click();
      await flushUi();
      assert.equal(sends, 0, port);
      assert.equal(field('upPass').value, 'dummy');
      assert.match(field('toast').textContent, /65535/);
    }
  }
});

test('hop save sends one exact bounded port and preserves edits made during save', async () => {
  for (const [action, port] of [['btnAddHop',1], ['btnAddHopActivate',65535]]) {
    let finish;
    const sent = [];
    const field = hopForm((url, options) => {
      if (url === '/api/init') return Promise.resolve(reply({},503));
      sent.push([url,JSON.parse(options.body)]);
      return new Promise(resolve => { finish = resolve; });
    });
    field('upPort').value = String(port);
    const pending = field(action).click();
    await field('btnAddHop').click();
    await field('btnAddHopActivate').click();
    assert.equal(sent.length,1);
    assert.equal(sent[0][0],'/api/proxies');
    assert.equal(sent[0][1].port,port);
    assert.equal(sent[0][1].activate,action === 'btnAddHopActivate');
    field('upName').value = 'Second draft';
    finish(reply({ok:true,id:'saved'}));
    await pending;
    await flushUi();
    assert.equal(field('upName').value,'Second draft');
    assert.equal(field('upPass').value,'');
    assert.equal(field('btnAddHop').disabled,false);
    assert.equal(field('btnAddHopActivate').disabled,false);
  }
});

test('an unconfirmed or failed hop save retains the form for retry', async () => {
  for (const response of [reply({}),reply({ok:false}),reply({ok:true}),reply({ok:true,id:'  '}),reply({},503)]) {
    const field = hopForm(async () => response);
    await field('btnAddHopActivate').click();
    await flushUi();
    assert.equal(field('upHost').value,'example.test');
    assert.equal(field('upPass').value,'dummy');
    assert.equal(field('btnAddHopActivate').disabled,false);
    assert.doesNotMatch(field('toast').textContent,/saved/);
  }
});
