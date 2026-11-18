const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
class Element {
    constructor() { this.value = ''; this.textContent = ''; this.options = []; this.handlers = {}; this.hidden = false; }
    addEventListener(name, fn) { this.handlers[name] = fn; }
    emit(name) { const event = { prevented: false, preventDefault() { this.prevented = true; } }; this.handlers[name]?.(event); return event; }
    add(option) { this.options.push(option); }
    replaceChildren() { this.options = []; }
    showModal() { this.open = true; }
    close() { this.open = false; this.emit('close'); }
    focus() { this.focused = true; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
    requestSubmit() { this.submitted = !this.emit('submit').prevented; }
}
const elements = new Map(), get = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
get('email-investigation-targets').textContent = JSON.stringify({
    mail: { targets: [{ field: 'Subject', value: 'Budget <review> & plans' }, { field: 'Sender', value: 'sender+tag@example.com' }, { field: 'Recipient', value: 'alex@example.com' }] },
    other: { targets: [{ field: 'Recipient', value: 'casey@example.com' }] },
    named: { targets: [{ field: 'SenderDisplayName', value: 'Casey <Sender>' }] },
    exact: { targets: [], direct: true }
});
const classes = new Set();
const pageHandlers = {};
const context = { window: { addEventListener: (name, fn) => pageHandlers[name] = fn }, document: { getElementById: get, body: { classList: { add: name => classes.add(name), remove: name => classes.delete(name) } } },
    Option: function(text, value) { this.text = text; this.value = value; } };
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/email-investigation.js', 'utf8'), context);
const select = context.window.BifrostEmailInvestigation.select;
select({ id: 'named' });
assert.equal(get('email-investigation-target').options[0].text, 'Sender display name: Casey <Sender>');
assert.equal(get('email-investigation-field').value, 'SenderDisplayName');
assert.equal(get('email-investigation-account').value, 'Casey <Sender>');
select({ id: 'mail' });
assert.equal(get('investigate-selected-email').hidden, false);
get('investigate-selected-email').emit('click');
assert.equal(get('email-investigation-dialog').open, true);
assert.equal(get('email-investigation-account').value, 'Budget <review> & plans');
assert.equal(get('email-investigation-field').value, 'Subject');
assert.equal(get('email-investigation-value').textContent, 'Budget <review> & plans');
get('email-investigation-target').value = '1'; get('email-investigation-target').emit('change');
assert.equal(get('email-investigation-field').value, 'Sender');
assert.equal(get('email-investigation-account').value, 'sender+tag@example.com');
get('cancel-email-investigation').emit('click');
assert.equal(get('email-investigation-dialog').open, false);
assert.equal(classes.size, 0); assert.equal(get('investigate-selected-email').focused, true);
console.log('PASS email action opens safe subject text, lets the investigator choose an address, and restores focus on cancel');
select({ id: 'other' });
assert.equal(get('email-investigation-account').value, 'casey@example.com');
select({ id: 'sign-in' });
assert.equal(get('investigate-selected-email').hidden, true); assert.equal(get('email-investigation-account').value, '');
assert.equal(get('email-investigation-form').emit('submit').prevented, true);
console.log('PASS changing original records updates the target and unrelated events cannot reuse a previous email choice');
select({ id: 'mail' });
assert.equal(get('email-investigation-form').emit('submit').prevented, false);
assert.equal(get('confirm-email-investigation').disabled, true);
assert.equal(get('email-investigation-dialog').emit('cancel').prevented, true);
assert.equal(get('email-investigation-form').emit('submit').prevented, true);
console.log('PASS submitting an email search prevents duplicate requests and cancellation while navigating');
pageHandlers.pageshow();
select({ id: 'exact' });
assert.equal(get('investigate-selected-email').hidden, false);
get('investigate-selected-email').emit('click');
assert.equal(get('email-investigation-direct-form').submitted, true);
assert.equal(get('email-investigation-event').value, 'exact');
assert.equal(get('email-investigation-dialog').open, false);
assert.equal(get('investigate-selected-email').textContent, 'Opening email…');
assert.equal(get('email-investigation-direct-form').emit('submit').prevented, true);
pageHandlers.pageshow();
assert.equal(get('investigate-selected-email').disabled, false);
select({ id: 'other' });
assert.equal(get('email-investigation-event').value, '');
assert.equal(get('email-investigation-direct-form').emit('submit').prevented, true);
console.log('PASS exact messages open directly, prevent repeat submissions, reset on Back and cannot reuse another original log');
