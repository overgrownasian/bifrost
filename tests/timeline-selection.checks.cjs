const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
class Node {
    constructor(tag = 'div') { this.tag = tag; this.children = []; this.handlers = {}; this.dataset = {}; this.checked = false; this.disabled = false; this.textContent = ''; this.classes = new Set(); this.classList = { toggle: (key, enabled) => enabled ? this.classes.add(key) : this.classes.delete(key) }; }
    append(...nodes) { for (const node of nodes) { node.parent = this; this.children.push(node); } }
    addEventListener(type, handler) { this.handlers[type] = handler; }
    closest(selector) { return this.className === selector.slice(1) ? this : this.parent?.closest(selector); }
    querySelectorAll(selector) { return this.children.flatMap(child => [ ...(child.className === selector.slice(1) ? [child] : []), ...child.querySelectorAll(selector) ]); }
}
const nodes = new Map();
const get = id => { if (!nodes.has(id)) nodes.set(id, new Node()); return nodes.get(id); };
const context = { window: {}, document: { getElementById: () => null } };
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/save-evidence.js', 'utf8'), context);
const locker = context.window.BifrostEvidenceLocker;
let submitted = [];
Object.assign(locker, { maxRecords: 100, selectMany(button, events, captures) { const count = locker.referencesMany(events, captures).length; button.disabled = !count || count > 100; button.onclick = () => { submitted = events; }; } });
context.document = { getElementById: get, createElement: tag => new Node(tag) };
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/timeline-selection.js', 'utf8'), context);
const originals = Array.from({length: 105}, (_, i) => ({ id: 'original-' + i, title: i === 0 ? '<script>literal evidence</script>' : 'Event ' + i }));
const capture = { evidenceCaptureId: 'capture-one', events: originals };
const control = context.window.BifrostTimelineSelection.bind([capture]);
const merged = { id: 'merged', title: 'Merged event', sourceRecords: [originals[0], originals[1]] };
function page(events) { get('event-list').children = []; for (const event of events) get('event-list').append(control.wrap(new Node('button'), event)); control.page(events); return get('event-list').querySelectorAll('.timeline-select-input'); }
function toggle(input, checked = true) { input.checked = checked; input.handlers.change(); }
let checkboxes = page([merged, originals[2]]);
toggle(checkboxes[0]); toggle(checkboxes[1]);
assert.match(get('timeline-selection-status').textContent, /2 events selected \/ 3 source records/);
assert.equal(get('save-timeline-selection').disabled, false); get('save-timeline-selection').onclick();
assert.equal(submitted.length, 2); assert.equal(locker.referencesMany(submitted, [capture]).length, 3);
assert.equal(checkboxes[0].closest('.timeline-event').children[1].tag, 'button');
console.log('PASS independent timeline checkboxes collect multiple events and every merged original without nesting controls inside the inspector button');
checkboxes = page([originals[3]]);
assert.match(get('timeline-selection-status').textContent, /2 not on this page/);
toggle(get('select-timeline-page'));
assert.match(get('timeline-selection-status').textContent, /3 events selected/);
toggle(get('select-timeline-page'), false);
assert.match(get('timeline-selection-status').textContent, /2 events selected/);
checkboxes = page([merged, originals[2], originals[3]]);
assert(checkboxes[0].checked && checkboxes[1].checked && !checkboxes[2].checked);
assert(get('select-timeline-page').indeterminate);
console.log('PASS paging and filtering preserve selection; select/deselect page affects only the visible page and reports hidden selections');
get('clear-timeline-selection').handlers.click();
assert.equal(get('save-timeline-selection').disabled, true); assert(checkboxes.every(input => !input.checked));
page(originals.slice(0, 100)); toggle(get('select-timeline-page'));
assert.equal(get('save-timeline-selection').disabled, false);
checkboxes = page(originals.slice(100)); toggle(checkboxes[0]);
assert.equal(get('save-timeline-selection').disabled, true); assert.match(get('timeline-selection-status').textContent, /Limit: 100/);
toggle(checkboxes[0], false); assert.equal(get('save-timeline-selection').disabled, false);
console.log('PASS selection limits count original records, disable oversized saves without silently dropping events, and allow recovery');
get('clear-timeline-selection').handlers.click();
checkboxes = page([{id: 'missing', title: 'Missing original'}]);
assert(checkboxes[0].disabled); assert(get('select-timeline-page').disabled);
assert.equal(get('save-timeline-selection').disabled, true);
console.log('PASS unavailable originals cannot be selected or saved');
get('clear-timeline-selection').handlers.click();
checkboxes = page([originals[0]]); toggle(checkboxes[0]);
control.update([merged]); page([merged]);
assert.match(get('timeline-selection-status').textContent, /1 event selected \/ 2 source records/);
control.update([merged]); page([merged]);
assert.match(get('timeline-selection-status').textContent, /1 event selected \/ 2 source records/);
console.log('PASS newly merged originals follow an existing case selection as evidence arrives');
