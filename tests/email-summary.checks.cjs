const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const source = fs.readFileSync('src/Bifrost/wwwroot/js/email-summary.js', 'utf8');
function setup(autoload = 'true') {
    const nodes = new Map(), timers = new Map(), handlers = {};
    const node = id => {
        if (!nodes.has(id)) nodes.set(id, { dataset: {}, handlers: {}, textContent: '', innerHTML: 'Loaded evidence', disabled: false,
            addEventListener(type, fn) { this.handlers[type] = fn; }, setAttribute() {}, removeAttribute() {},
            querySelector() { return node('button'); }, querySelectorAll() { return []; } });
        return nodes.get(id);
    };
    node('email-summary-form').dataset.autoload = autoload;
    let resolve, calls = 0, fields;
    vm.runInNewContext(source, { document: { getElementById: node }, window: { addEventListener: (type, fn) => handlers[type] = fn },
        FormData: class { constructor() { this.fields = {}; } set(key, value) { this.fields[key] = value; } }, AbortController, Intl, Date,
        setTimeout: (fn, ms) => { timers.set(ms, fn); return ms; }, clearTimeout: ms => timers.delete(ms),
        fetch: (_, options) => { calls++; fields = options.body.fields; return new Promise((done, reject) => {
            resolve = done; options.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
        }); } });
    return { node, timers, handlers, calls: () => calls, fields: () => fields,
        submit: () => node('email-summary-form').handlers.submit({ preventDefault() {} }),
        respond: (overrides = {}) => resolve({ ok: true, status: 200, redirected: false, headers: { get: () => 'text/html' }, text: async () => '<div>Encoded summary</div>', ...overrides }) };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
(async () => {
    const initial = setup(); initial.submit();
    assert.equal(initial.calls(), 1); assert.equal(initial.fields().Refresh, 'false'); assert(initial.node('button').disabled);
    initial.respond(); await settle();
    assert.equal(initial.node('email-summary-content').innerHTML, '<div>Encoded summary</div>'); assert.equal(initial.timers.size, 0); assert(!initial.node('button').disabled);
    console.log('PASS automatic summary load is asynchronous, suppresses duplicate requests and restores controls');
    const cached = setup('false'); assert.equal(cached.calls(), 0); cached.submit(); assert.equal(cached.fields().Refresh, 'true');
    cached.respond(); await settle();
    console.log('PASS cached summaries do not reload automatically; refresh explicitly requests new evidence');
    const timeout = setup(); timeout.timers.get(225000)(); await settle();
    assert.match(timeout.node('email-summary-status').textContent, /timed out/); assert.equal(timeout.node('email-summary-content').innerHTML, 'Loaded evidence'); assert.equal(timeout.timers.size, 0);
    timeout.submit(); assert.equal(timeout.calls(), 2); timeout.respond(); await settle();
    console.log('PASS timeouts preserve existing evidence and permit retry');
    const expired = setup(); expired.respond({ ok: false, status: 404 }); await settle();
    assert.match(expired.node('email-summary-status').textContent, /expired/); assert.equal(expired.node('email-summary-content').innerHTML, 'Loaded evidence');
    console.log('PASS expired evidence is distinguished from an empty summary');
    const redirected = setup(); redirected.respond({ redirected: true }); await settle();
    assert.equal(redirected.node('email-summary-content').innerHTML, 'Loaded evidence');
    console.log('PASS authentication redirects cannot replace summary content with a sign-in page');
    const leaving = setup(); leaving.handlers.pagehide(); await settle(); assert.equal(leaving.timers.size, 0);
    console.log('PASS navigation cancels pending summary requests');
})().catch(error => { console.error(error); process.exitCode = 1; });
