const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const context = { window: {}, Intl, document: { getElementById: () => null } };
for (const name of ['sign-in-evidence', 'user-behavior', 'user-sign-in-logs'])
    vm.runInNewContext(fs.readFileSync(`src/Bifrost/wwwroot/js/${name}.js`, 'utf8'), context);
const { prepare, sortRows, bind } = context.window.BifrostUserSignInLogs;
const fact = (label, value) => ({ label, value });
const sample = (id, fields = {}) => ({ id, source: 'endpoint_data', provider: 'Microsoft 365', isAuthentication: true,
    account: 'alex@example.com', timestamp: '2026-11-18T12:00:00Z', ips: [], devices: [],
    facts: [fact('User display name', 'Alex Sample'), fact('Application', 'Focus'), fact('Sign-in result', 'Succeeded'),
        fact('Error code', '0'), fact('Client', 'Browser'), fact('Operating system', 'Windows10'), fact('Browser', 'Chrome 157'),
        fact('Reported location', 'Salt Lake City, Utah, US')], sourceIps: ['192.0.2.12'], ...fields });
let checks = 0;
function check(name, test) { test(); checks++; console.log('PASS ' + name); }
check('dense columns use normalized Adlumin fields, including error zero and source IP only', () => {
    const row = prepare([sample('one', { ips: ['192.0.2.12', '198.51.100.7'] })], 'alex@example.com').rows[0];
    assert.equal(row.user, 'Alex Sample'); assert.equal(row.username, 'alex@example.com'); assert.equal(row.application, 'Focus');
    assert.equal(row.status, 'Success'); assert.equal(row.code, '0'); assert.equal(row.ip, '192.0.2.12');
    assert.equal(row.location, 'Salt Lake City, Utah, US'); assert.equal(row.client, 'Browser');
    assert.equal(row.os, 'Windows10'); assert.equal(row.browser, 'Chrome 157');
});
check('Graph enrichment is removed before merging and unrelated actors and snapshots are excluded', () => {
    const native = sample('native', { signInId: 'attempt', facts: [] });
    const graph = sample('graph', { signInId: 'attempt', source: 'microsoft_graph', facts: [fact('User display name', 'Graph only')] });
    const report = prepare([{ ...graph, sourceRecords: [graph, native] }, sample('owner', { account: 'other@example.com' }),
        sample('snapshot', { isSnapshot: true }), sample('not-auth', { isAuthentication: false })], 'alex@example.com');
    assert.equal(report.rows.length, 1); assert.equal(report.rows[0].event.id, 'native'); assert.equal(report.rows[0].user, '');
    assert.equal(report.recordCount, 1);
});
check('duplicate native attempts become one row retaining both original Adlumin records and complementary fields', () => {
    const native = sample('native', { signInId: 'ABCDEF01-2345-6789-ABCD-0123456789AB', facts: [fact('Application', 'Not reported')] });
    const audit = sample('audit', { signInAuditId: native.signInId.toLowerCase(), facts: [fact('Application', 'Focus'), fact('Error code', '53003'), fact('Sign-in result', 'Blocked by Conditional Access')] });
    const report = prepare([native, audit], 'alex');
    assert.equal(report.rows.length, 1); assert.equal(report.recordCount, 2); assert.equal(report.rows[0].event.sourceRecords.length, 2);
    assert.equal(report.rows[0].application, 'Focus'); assert.equal(report.rows[0].code, '53003'); assert.equal(report.rows[0].status, 'Blocked by Conditional Access');
});
check('pending, expired, failed, Google challenges and missing outcomes remain distinct', () => {
    const values = ['Authorization pending', 'Session expired', 'Unsuccessful', 'Challenge recorded', 'Not reported'];
    const rows = prepare(values.map((value, i) => sample(String(i), { facts: [fact('Reported outcome', value)] })), 'alex').rows;
    assert.deepEqual(Array.from(rows, row => row.status), ['Pending', 'Session expired', 'Failure', 'Challenge recorded', 'Unknown']);
});
check('Google and Silverfort show their available fields without inventing Microsoft data', () => {
    const rows = prepare([sample('google', { provider: 'Google Workspace', facts: [fact('Service', 'Google sign-in'), fact('Reported outcome', 'Succeeded'), fact('Google network country', 'US')], sourceIps: [] }),
        sample('silverfort', { provider: 'Silverfort', facts: [fact('Protocol / application', 'LDAP'), fact('Request result', 'Denied'), fact('City (reported)', 'London'), fact('Country (reported)', 'GB')] })], 'alex').rows;
    assert.equal(rows[0].application, ''); assert.equal(rows[0].code, ''); assert.equal(rows[0].ip, ''); assert.equal(rows[0].client, '');
    assert.equal(rows[1].application, 'LDAP'); assert.equal(rows[1].status, 'Failure'); assert.equal(rows[1].location, 'London, GB');
});
check('ambiguous bare usernames require full identity while missing dates and IPs remain missing', () => {
    const events = [sample('one', { timestamp: null, sourceIps: [], ips: ['198.51.100.7'] }), sample('two', { account: 'alex@other.example' })];
    assert(prepare(events, 'alex').ambiguous); assert.equal(prepare(events, 'alex').rows.length, 0);
    const row = prepare(events, 'alex@example.com').rows[0]; assert.equal(row.time, null); assert.equal(row.ip, '');
});
check('date and numeric code sorting are deterministic, place missing values last, and never mutate evidence', () => {
    const events = [sample('old', { timestamp: '2026-11-17T12:00:00Z', facts: [fact('Error code', '10')] }),
        sample('new', { facts: [fact('Error code', '2')] }), sample('missing', { timestamp: null, facts: [] })];
    const original = JSON.stringify(events), report = prepare(events, 'alex');
    assert.deepEqual(Array.from(sortRows(report.rows, 'time', true), row => row.event.id), ['new', 'old', 'missing']);
    assert.deepEqual(Array.from(sortRows(report.rows, 'time', false), row => row.event.id), ['old', 'new', 'missing']);
    assert.deepEqual(Array.from(sortRows(report.rows, 'code', false), row => row.code), ['2', '10', '']);
    assert.equal(JSON.stringify(events), original);
});

class Node {
    constructor(tag = 'div') { this.tag = tag; this.children = []; this.handlers = {}; this.attributes = {}; this.open = false; this.textContent = ''; }
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) { this.children = nodes; }
    addEventListener(type, handler) { this.handlers[type] = handler; }
    setAttribute(name, value) { this.attributes[name] = value; }
}
const nodes = new Map();
const get = id => { if (!nodes.has(id)) nodes.set(id, new Node()); return nodes.get(id); };
context.document = { getElementById: get, createElement: tag => new Node(tag) };
context.fetch = () => { throw new Error('The table must never fetch data'); };
const events = Array.from({ length: 105 }, (_, i) => sample('event-' + i, { timestamp: new Date(Date.UTC(2026, 10, 18, 12, i)).toISOString() }));
events[104].facts = [fact('User display name', '<img src=x onerror=alert(1)>')];
let selected;
bind({ events, account: 'alex@example.com', warnings: ['Partial evidence'] }, event => { selected = event; });
check('table starts collapsed, renders no rows until expanded and exposes partial coverage', () => {
    assert.equal(get('user-sign-in-logs').open, false); assert.equal(get('user-sign-in-rows').children.length, 0);
    assert.equal(get('user-sign-in-count').textContent, '105'); assert.match(get('user-sign-in-scope').textContent, /Partial evidence/);
    const panel = get('user-sign-in-logs'); panel.open = true; panel.handlers.toggle();
    assert.equal(get('user-sign-in-rows').children.length, 100); assert.equal(get('user-sign-in-columns').children.length, 11);
});
check('rows retain original identity for timeline navigation and render untrusted values as text', () => {
    const first = get('user-sign-in-rows').children[0]; first.handlers.click();
    assert.equal(selected.id, 'event-104'); assert.equal(first.children[1].textContent, '<img src=x onerror=alert(1)>');
    assert.equal(first.children[1].children.length, 0);
    assert.match(first.children[0].children[0].attributes['aria-label'], /Go to sign-in timeline entry/);
});
check('paging retains every result and header sorting returns to page one with correct aria-sort', () => {
    get('user-sign-in-next').handlers.click(); assert.equal(get('user-sign-in-rows').children.length, 5);
    assert.match(get('user-sign-in-status').textContent, /101–105 of 105/); assert(get('user-sign-in-next').disabled);
    get('user-sign-in-rows').children[4].handlers.click(); assert.equal(selected.id, 'event-0');
    const date = get('user-sign-in-columns').children[0]; date.children[0].handlers.click();
    assert.equal(date.attributes['aria-sort'], 'ascending'); assert.equal(get('user-sign-in-rows').children.length, 100);
    get('user-sign-in-rows').children[0].handlers.click(); assert.equal(selected.id, 'event-0');
    get('user-sign-in-logs').open = false; get('user-sign-in-logs').handlers.toggle();
    get('user-sign-in-logs').open = true; get('user-sign-in-logs').handlers.toggle();
    assert.equal(date.attributes['aria-sort'], 'ascending');
});
console.log(checks + ' user sign-in log checks passed.');
