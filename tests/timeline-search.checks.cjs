const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const context = { window: {}, SyntaxError };
for (const name of ['timeline-search', 'sign-in-evidence'])
    vm.runInNewContext(fs.readFileSync(`src/Bifrost/wwwroot/js/${name}.js`, 'utf8'), context);
const { compile } = context.window.BifrostTimelineSearch;
const { timelinePage, merge } = context.window.BifrostSignIns;
const record = (title, extra = {}) => ({ id: title, title, summary: '', source: 'firewall', provider: 'iboss',
    ips: [], devices: [], facts: [], raw: {}, ...extra });
const matches = (query, text) => compile(query)(record(text));
assert(matches('', 'anything')); assert(matches('  ', 'anything'));
assert(matches('BLOCK', 'Request blocked')); assert(matches('"search query"', 'Google Search Query'));
assert(!matches('"search query"', 'search unrelated query'));
assert(matches('allowed google', 'google request allowed')); assert(!matches('allowed google', 'request allowed'));
assert(matches('(allowed OR blocked) AND google', 'google request blocked'));
assert(!matches('(allowed OR blocked) AND google', 'request blocked'));
assert(matches('allowed OR blocked AND google', 'allowed')); // AND binds more tightly than OR.
assert(!matches('allowed OR blocked AND google', 'blocked'));
assert(matches('NOT blocked AND google', 'google allowed')); assert(!matches('NOT blocked AND google', 'google blocked'));
assert(matches('google AND NOT (blocked OR malware)', 'google allowed'));
assert(matches('google NOT blocked', 'google allowed')); assert(matches('NOT NOT google', 'google'));
assert(matches('google and not blocked', 'GOOGLE ALLOWED'));
assert(matches('"AND"', 'and')); assert(matches('"say \\"hello\\""', 'say "hello"'));
assert(matches('"DOMAIN\\user"', 'DOMAIN\\user'));
assert(matches('https://example.org/search?q=a+b&x=2', 'https://example.org/search?q=a+b&x=2'));
assert(matches('"https://example.org/path(a)"', 'https://example.org/path(a)'));
assert(matches('.*', 'literal .*')); assert(!matches('.*', 'no regex here'));
assert(matches('"<script>alert(1)</script>"', '<script>alert(1)</script>'));
console.log('PASS Boolean precedence, grouping, implicit AND, negation, quoted phrases and literal URL/punctuation searches');

for (const query of ['AND foo', 'foo OR', 'NOT', 'foo AND OR bar', 'foo )', '(foo', '()', '"unfinished', '""', '"   "',
    'x'.repeat(2049), Array(130).fill('x').join(' ')]) assert.throws(() => compile(query), SyntaxError, query);
assert(matches('('.repeat(40) + 'foo' + ')'.repeat(40), 'foo'));
console.log('PASS malformed or oversized searches produce actionable errors rather than silently broadening results');

const rich = record('Web request', { account: 'alice@example.com', ips: ['203.0.113.5'], devices: ['WS-01'],
    source: 'iboss_api', summary: 'Google search: district calendar', severity: 'high', kindLabel: 'Detection',
    facts: [{ label: 'Policy group', value: 'Staff' }], raw: { audit: { code: 50126, path: 'DOMAIN\\alice', values: ['unique original phrase'] } } });
const original = JSON.stringify(rich);
for (const query of ['"alice@example.com" AND WS-01', '203.0.113.5 high', '"iboss API"', '"district calendar"', '"Policy group" Staff',
    '50126', '"DOMAIN\\alice"', '"unique original phrase"']) assert(compile(query)(rich), query);
assert.equal(JSON.stringify(rich), original);
assert(compile('iboss AND NOT blocked')(record('Allowed request', { raw: { blocked: false } })));
assert(!compile('iboss AND NOT blocked')(record('Blocked request', { raw: { blocked: true } })));
const shared = { account: 'alice@example.com', signInId: 'attempt-1', timestamp: '2026-12-09T16:00:00Z' };
const joined = merge([record('Sign-in', { ...shared, source: 'microsoft_graph', raw: { status: 'Graph-only marker' } }),
    record('Audit', { ...shared, source: 'office365', raw: { reason: 'Audit-only marker', detail: 'blocked' } })])[0];
assert(compile('"Graph-only marker" AND "Audit-only marker"')(joined));
assert(!compile('NOT blocked')(joined));
console.log('PASS details and nested raw values are searchable, including every original in a deduplicated event');

const start = Date.parse('2026-12-09T00:00:00Z'), end = start + 86400000;
const state = { kind: 'all', source: '', entity: null, bucket: null, page: 0, searchMatch: compile('needle') };
const events = Array.from({ length: 250 }, (_, i) => record('event ' + i, { id: String(i), timestamp: new Date(start + 1000).toISOString(),
    summary: i >= 110 ? 'needle' : 'other', account: 'alice', outsideSourceIps: ['203.0.113.5'], isDetection: i === 249 }));
let page = timelinePage(events, state, start, end);
assert.equal(page.total, 140); assert.equal(page.pages, 2); assert.equal(page.events[0].id, '110');
page = timelinePage(events, { ...state, page: 1 }, start, end);
assert.equal(page.events.length, 40); assert.equal(page.events[39].id, '249');
page = timelinePage(events, { ...state, kind: 'detections', page: 5, source: 'provider:iboss', entity: { type: 'users', value: 'alice' },
    outsideNetworks: true, bucket: 0, behaviorIds: new Set(['249']) }, start, end);
assert.equal(page.total, 1); assert.equal(page.page, 0); assert.equal(page.events[0].id, '249');
assert.equal(timelinePage(events, { ...state, searchMatch: compile('absent') }, start, end).total, 0);
assert.equal(timelinePage(events, { ...state, searchMatch: compile('') }, start, end).total, 250);
assert.equal(timelinePage([...events, record('new needle')], state, start, end).total, 141);
const updated = { ...events[0], summary: 'needle' };
assert(!state.searchMatch(events[0])); assert(state.searchMatch(updated));
console.log('PASS search covers every page, composes with all timeline filters and includes newly loaded or updated evidence');
