const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const nodes = new Map();
function node(id) {
    if (!nodes.has(id)) {
        const classes = new Set();
        nodes.set(id, { id, handlers: {}, children: [], hidden: false, isConnected: true, scrollTop: 0,
            classList: { contains: value => classes.has(value), add: value => classes.add(value), remove: value => classes.delete(value),
                toggle(value, on) { if (on) classes.add(value); else classes.delete(value); } },
            addEventListener(type, handler) { this.handlers[type] = handler; },
            append(child) { child.remove(); this.children.push(child); child.parentElement = this; },
            remove() { if (this.parentElement) this.parentElement.children.splice(this.parentElement.children.indexOf(this), 1); this.parentElement = null; },
            before(child) { child.remove(); this.parentElement.children.splice(this.parentElement.children.indexOf(this), 0, child); child.parentElement = this.parentElement; },
            replaceWith(child) { this.before(child); this.remove(); },
            showModal() { this.open = true; }, close() { this.open = false; this.handlers.close(); },
            focus(options) { this.focusOptions = options; this.focused = true; }
        });
    }
    return nodes.get(id);
}
const context = { window: {}, document: { getElementById: node, createComment: () => node('placeholder'), body: node('body') } };
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/event-inspector-modal.js', 'utf8'), context);
const home = node('inspector'), content = node('inspector-content'), dialog = node('event-inspector-dialog'), modalBody = node('event-inspector-dialog-body');
const opener = node('open-event-inspector'), list = node('event-list'), row = node('row');
home.append(node('heading')); home.append(content); home.append(node('after'));
home.scrollTop = 140; row.dataset = { eventId: 'second-page-event' };
content.selectedLog = 'original-2'; content.activeTab = 'raw'; content.saveHandler = () => 'save original-2';
let selected;
context.window.BifrostEventInspectorModal.bind(id => { selected = id; return id === 'second-page-event'; });
const doubleClick = target => list.handlers.dblclick({ target });
const eventTarget = { closest: selector => selector === '.event-row' ? row : null };
assert.equal(list.handlers.click, undefined); // The normal selection handler stays in site.js.
doubleClick({ closest: () => null }); assert(!dialog.open); // Checkbox and empty-list clicks are ignored.
row.dataset.eventId = 'missing'; doubleClick(eventTarget); assert(!dialog.open);
row.dataset.eventId = 'second-page-event'; doubleClick(eventTarget);
assert.equal(selected, 'second-page-event'); assert.equal(dialog.open, true);
assert.equal(content.parentElement, modalBody); assert(context.document.body.classList.contains('event-inspector-open'));
assert.equal(content.activeTab, 'raw'); assert.equal(content.selectedLog, 'original-2'); assert.equal(content.saveHandler(), 'save original-2');
console.log('PASS delegated double-click selects the requested event, ignores checkboxes and reuses the original inspector controls');
node('close-event-inspector').handlers.click();
assert.equal(content.parentElement, home); assert.deepEqual(home.children.map(n => n.id), ['heading', 'inspector-content', 'after']);
assert.equal(home.scrollTop, 140); assert.equal(row.focused, true); assert.equal(row.focusOptions.preventScroll, true);
assert(!context.document.body.classList.contains('event-inspector-open'));
console.log('PASS closing restores the inspector in place, its scroll position and focus on the timeline event');
home.classList.add('is-collapsed'); content.classList.add('collapse-content-hidden');
opener.handlers.click(); assert.equal(dialog.open, true); assert(!content.classList.contains('collapse-content-hidden'));
opener.handlers.click(); // Reopening an open dialog must not overwrite its return location.
dialog.close(); // Escape uses the same native close event.
assert.equal(content.parentElement, home); assert.equal(opener.focused, true); assert(content.classList.contains('collapse-content-hidden'));
content.hidden = true; opener.handlers.click(); assert.equal(dialog.open, false);
console.log('PASS the keyboard-accessible opener and native close preserve collapsed panels and ignore empty inspectors');
