const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
class Element {
    constructor() { this.value = ""; this.textContent = ""; this.handlers = {}; this.options = []; this.dataset = {}; this.children = []; }
    addEventListener(name, fn) { this.handlers[name] = fn; }
    emit(name) { const event = { prevented: false, preventDefault() { this.prevented = true; } }; this.handlers[name]?.(event); return event; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
    add(option) { this.options.push(option); }
    replaceChildren(...nodes) { this.options = []; this.children = nodes; }
    append(...nodes) { this.children.push(...nodes); }
    showModal() { this.open = true; }
    close() { this.open = false; this.emit("close"); }
    focus() { this.focused = true; }
    requestSubmit() { this.submitted = !this.emit("submit").prevented; }
}
const elements = new Map(), get = id => {
    if (["file-evidence-form", "file-access-form"].includes(id)) return null;
    if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id);
};
get("file-investigation-targets").textContent = JSON.stringify({
    share: [{ key: "file-1", name: "Plan.docx", provider: "Microsoft 365", location: "https://example.sharepoint.com/Plan.docx", documentUrl: "https://example.sharepoint.com/Plan.docx" }],
    multi: [{ key: "file-2", name: "<unsafe>.docx", provider: "Google Drive", documentUrl: "https://docs.google.com/document/d/first/edit" }, { key: "file-3", name: "Plan.docx", provider: "Google Drive", documentUrl: "https://docs.google.com/document/d/second/edit" }],
    unsafe: ['javascript:alert(1)', 'https://docs.google.com.evil.test/doc', 'https://user@docs.google.com/document/d/id/edit', 'https://docs.google.com:444/document/d/id/edit'].map((documentUrl, index) => ({ key: 'bad-' + index, provider: 'Google Drive', name: 'Bad', documentUrl })),
    duplicate: [{ key: 'same', name: 'Same', provider: 'Google Drive', documentUrl: 'https://drive.google.com/file/d/same/view' }, { key: 'same', name: 'Same', provider: 'Google Drive', documentUrl: 'https://drive.google.com/file/d/same/view' }]
});
const listeners = {}, context = {
    window: { addEventListener: (name, fn) => listeners[name] = fn },
    document: { getElementById: get, createElement: () => new Element() }, URL,
    Option: function(text, value) { this.text = text; this.value = value; }
};
vm.runInNewContext(fs.readFileSync("src/Bifrost/wwwroot/js/file-investigation.js", "utf8"), context);
const select = context.window.BifrostFileInvestigation.select;
select({ id: "share" }); get("investigate-selected-file").emit("click");
assert.equal(get("file-investigation-form").submitted, true);
assert.equal(get("file-investigation-key").value, "file-1");
assert.equal(get("file-investigation-event").value, "share");
assert.equal(get("investigate-selected-file").disabled, true);
assert.equal(get("file-investigation-form").emit("submit").prevented, true);
console.log("PASS single-file events open directly and prevent duplicate submissions");
listeners.pageshow(); assert.equal(get("investigate-selected-file").disabled, false);
select({ id: "multi" }); get("investigate-selected-file").emit("click");
assert.equal(get("file-investigation-dialog").open, true);
assert.match(get("file-investigation-choice").options[0].text, /<unsafe>/);
get("file-investigation-choice").value = "file-3"; get("file-investigation-choice").emit("change");
assert.equal(get("file-investigation-key").value, "file-3");
get("cancel-file-investigation").emit("click");
assert.equal(get("file-investigation-dialog").open, false);
assert.equal(get("investigate-selected-file").focused, true);
console.log("PASS multi-file records offer explicit choices as inert text and restore focus on cancel");
select({ id: "unrelated" });
assert.equal(get("investigate-selected-file").hidden, true);
assert.equal(get("file-investigation-event").value, "");
assert.equal(get("file-investigation-key").value, "");
assert.equal(get("file-investigation-form").emit("submit").prevented, true);
console.log("PASS switching original logs cannot reuse another event's file target");
select({ id: "share" }); get("file-investigation-key").value = "injected";
assert.equal(get("file-investigation-form").emit("submit").prevented, true);
console.log("PASS file submission rejects a target outside the selected record");
select({ id: 'multi' });
const links = get('document-link-list').children.map(item => item.children[0]);
assert.equal(links.length, 2); assert.equal(links[0].href, 'https://docs.google.com/document/d/first/edit');
assert.equal(links[0].target, '_blank'); assert.equal(links[0].rel, 'noopener noreferrer');
assert.equal(links[0].children[0].textContent, 'Open document: <unsafe>.docx');
assert.equal(links[0].children[1].textContent, links[0].href);
console.log('PASS each document has an explicit new-tab link with an inert name and visible destination');
select({ id: 'unsafe' }); assert.equal(get('detail-document-links').hidden, true);
select({ id: 'duplicate' }); assert.equal(get('document-link-list').children.length, 1);
select({ id: 'unrelated' }); assert.equal(get('detail-document-links').hidden, true); assert.equal(get('document-link-list').children.length, 0);
console.log('PASS unsafe destinations and duplicate URLs are suppressed and switching records clears stale links');
context.document.getElementById = id => ['investigate-selected-file', 'file-investigation-form'].includes(id) ? null : get(id);
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/file-investigation.js', 'utf8'), context);
context.window.BifrostFileInvestigation.select({ id: 'share' });
assert.equal(get('detail-document-links').hidden, false); assert.equal(get('document-link-list').children[0].children[0].href, 'https://example.sharepoint.com/Plan.docx');
console.log('PASS document links work in non-user investigation inspectors without a file pivot form');
