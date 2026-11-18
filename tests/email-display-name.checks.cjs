const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const clicks = {}, lifecycle = {}, nodes = new Map(), cards = [];
let focused;
function node(id) {
    if (!nodes.has(id)) nodes.set(id, { handlers: {}, value: '', textContent: '', disabled: false, open: false,
        addEventListener(type, handler) { this.handlers[type] = handler; }, setAttribute() {}, removeAttribute() {},
        showModal() { this.open = true; }, close() { this.open = false; this.handlers.close?.(); } });
    return nodes.get(id);
}
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/email-display-name.js', 'utf8'), {
    document: { getElementById: node, addEventListener: (type, handler) => clicks[type] = handler, querySelectorAll: () => cards.filter(card => card.isConnected),
        body: { classList: { add() {}, remove() {} } } },
    window: { addEventListener: (type, handler) => lifecycle[type] = handler }
});
const dialog = node('email-display-name-dialog'), form = node('email-display-name-form'), account = node('email-display-name-account');
const preview = node('email-display-name-value'), confirm = node('confirm-display-name-investigation'), cancel = node('cancel-display-name-investigation');
function card(name) {
    const button = { dataset: { displayName: name }, isConnected: true, focus() { focused = this; } };
    cards.push(button);
    return { button, click: () => clicks.click({ target: { closest: () => button } }) };
}
function submit() { let prevented = false; form.handlers.submit({ preventDefault() { prevented = true; } }); return !prevented; }
const first = card('Casey "Sender" <script> & Co');
assert.equal(submit(), false);
first.click();
assert.equal(dialog.open, true); assert.equal(preview.textContent, 'Casey "Sender" <script> & Co'); assert.equal(confirm.disabled, false);
cancel.handlers.click();
assert.equal(dialog.open, false); assert.equal(focused, first.button); assert.equal(submit(), false);
console.log('PASS a card opens a confirmation with literal name text; Cancel restores focus and prevents a search');
first.click();
assert.equal(submit(), true); assert.equal(submit(), false); assert.equal(confirm.disabled, true); assert.equal(cancel.disabled, true);
let blockedEscape = false; dialog.handlers.cancel({ preventDefault() { blockedEscape = true; } }); assert.equal(blockedEscape, true);
assert.equal(confirm.textContent, 'Finding emails…');
console.log('PASS confirmation permits one protected form submission and prevents duplicate requests or cancellation during navigation');
lifecycle.pageshow();
assert.equal(dialog.open, false); assert.equal(confirm.disabled, false); assert.equal(confirm.textContent, 'Investigate');
const refreshed = card('Another sender'); refreshed.click();
assert.equal(account.value, 'Another sender'); assert.equal(preview.textContent, 'Another sender');
refreshed.button.isConnected = false;
const replacement = card('Another sender');
cancel.handlers.click(); assert.equal(focused, replacement.button);
console.log('PASS refreshed cards select their own name and restoring focus tolerates a summary refresh while the dialog is open');
replacement.click();
replacement.button.isConnected = false;
assert.equal(account.value, 'Another sender'); assert.equal(submit(), true);
console.log('PASS the confirmation form survives replacement of the original summary card');
clicks.click({ target: { closest: () => null } });
