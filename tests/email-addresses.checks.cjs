const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const nodes = new Map(), events = {}, classes = new Set();
function node(id) {
    if (!nodes.has(id)) nodes.set(id, { id, handlers: {}, attributes: {}, value: '', dataset: {}, isConnected: true,
        addEventListener(type, callback) { this.handlers[type] = callback; },
        setAttribute(name, value) { this.attributes[name] = value; }, removeAttribute(name) { delete this.attributes[name]; },
        showModal() { this.open = true; }, close() { this.open = false; this.handlers.close(); }, focus() { this.focused = true; }
    });
    return nodes.get(id);
}
const context = { window: { addEventListener(type, callback) { events[type] = callback; } },
    document: { getElementById: node, addEventListener(type, callback, capture) { events[type] = callback; assert.equal(capture, true); },
        body: { isConnected: false, classList: { add: name => classes.add(name), remove: name => classes.delete(name) } } },
    MutationObserver: class { observe() {} } };
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/email-addresses.js', 'utf8'), context);
const { matches, valid } = context.window.BifrostEmailAddresses;
const addresses = text => Array.from(matches(text), match => match.address);
assert.deepEqual(addresses('From: Casey <Casey.Sender+docs@example.org>; To: o\'neil@example.net, 名字@example.com.'),
    ['Casey.Sender+docs@example.org', "o'neil@example.net", '名字@example.com']);
assert.deepEqual(addresses('First one@example.com\nSecond one@example.com!'), ['one@example.com', 'one@example.com']);
assert.equal(matches('By: user@example.com.')[0].index, 4);
for (const value of ['bad..name@example.com', '.bad@example.com', 'bad.@example.com', 'bad@-example.com', 'bad@example-.com',
    'bad@example..com', 'bad@@example.com', 'https://host/path/user@example.com', 'https://user@example.com/path',
    'https://host/?email=user@example.com', '%partial@example.com', 'name@example', 'a'.repeat(250) + '@example.com']) {
    assert.deepEqual(addresses(value), [], value);
}
assert.equal(valid(undefined), false);
console.log('PASS complete email addresses preserve spelling and offsets without turning URLs, malformed addresses or partial tokens into searches');
const button = node('address'); button.dataset.emailAddress = 'Casey+docs@example.org';
const click = { target: { closest: () => button }, preventDefault() { this.prevented = true; }, stopPropagation() { this.stopped = true; } };
events.click(click);
assert(click.prevented && click.stopped); assert(node('email-address-dialog').open);
assert.equal(node('email-address-account').value, 'Casey+docs@example.org');
assert.equal(node('email-address-preview').textContent, 'Casey+docs@example.org');
assert.equal(node('email-address-form').attributes['aria-busy'], undefined);
node('cancel-email-address').handlers.click();
assert.equal(node('email-address-dialog').open, false); assert.equal(node('email-address-account').value, ''); assert(button.focused);
assert.equal(classes.size, 0);
console.log('PASS address activation opens a confirmation without triggering its enclosing row; Cancel restores focus without searching');
let prevented = 0; const submit = { preventDefault() { prevented++; } };
node('email-address-form').handlers.submit(submit); assert.equal(prevented, 1);
events.click(click); node('email-address-dialog').handlers.cancel(submit); assert.equal(prevented, 1);
node('email-address-form').handlers.submit(submit); assert.equal(prevented, 1);
assert(node('confirm-email-address').disabled && node('cancel-email-address').disabled);
node('email-address-form').handlers.submit(submit); assert.equal(prevented, 2);
node('email-address-dialog').handlers.cancel(submit); assert.equal(prevented, 3);
events.pageshow(); assert.equal(node('confirm-email-address').disabled, false);
console.log('PASS only confirmation submits, empty and duplicate searches are prevented, and returning to the page restores controls');
