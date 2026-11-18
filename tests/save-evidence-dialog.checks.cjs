const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const nodes = new Map(), requests = [];
function node(id) {
    if (!nodes.has(id)) nodes.set(id, { id, dataset: { maxRecords: '100' }, handlers: {}, options: [], elements: { Records: { value: '' } },
        hidden: false, disabled: false, textContent: '', action: '/EvidenceLocker?handler=Save',
        addEventListener(type, handler) { this.handlers[type] = handler; }, reset() { this.elements.Records.value = ''; },
        replaceChildren() { this.options = []; }, add(option) { this.options.push(option); }, showModal() { this.open = true; },
        close() { this.open = false; this.handlers.close(); }, querySelector(selector) { return node(id + selector); }, focus() { this.focused = true; } });
    return nodes.get(id);
}
let failure = false, added = 2;
const context = { window: {}, document: { getElementById: node, createElement: () => node('created') }, AbortSignal,
    Option: class { constructor(text, value) { this.text = text; this.value = value; } },
    FormData: class { constructor(form) { this.records = form.elements.Records.value; } },
    fetch: async (url, options) => {
        requests.push({ url, options });
        return { ok: !failure, headers: { get: () => 'application/json' }, json: async () => failure ? { error: 'The investigation expired.' } :
            url.includes('Choices') ? { cases: [{ id: 'case-one', title: 'Review', shared: false }] } : { added, url: '/EvidenceLocker/case-one' } };
    }
};
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/save-evidence.js', 'utf8'), context);
const locker = context.window.BifrostEvidenceLocker, a = { id: 'a', title: '<script>evidence</script>' }, b = { id: 'b', title: 'Second' };
const captures = [{ evidenceCaptureId: 'capture', events: [a, b] }], trigger = node('trigger');
const form = node('save-evidence-form'), dialog = node('save-evidence-dialog'), status = node('save-evidence-status');
const submit = () => form.handlers.submit({ preventDefault() {} });
(async () => {
    locker.selectMany(trigger, [a, b], captures); assert.equal(trigger.disabled, false); await trigger.onclick();
    assert.equal(dialog.open, true); assert.match(node('save-evidence-description').textContent, /2 selected timeline events/);
    assert.equal(JSON.parse(form.elements.Records.value).length, 2); assert.equal(node('save-evidence-submit').disabled, false);
    assert(requests[0].url.includes('handler=Choices'));
    console.log('PASS bulk action opens the existing case chooser with all selected original references');
    failure = true; await submit(); assert.match(status.textContent, /expired/); assert.equal(node('saved-case-link').hidden, true);
    assert.equal(JSON.parse(form.elements.Records.value).length, 2); assert.equal(node('save-evidence-submit').disabled, false);
    failure = false; await submit();
    assert.equal(JSON.parse(requests.at(-1).options.body.records).length, 2); assert.equal(requests.at(-1).options.method, 'POST');
    assert.equal(status.textContent, 'Saved 2 records.'); assert.equal(node('saved-case-link').href, '/EvidenceLocker/case-one'); assert.equal(node('saved-case-link').hidden, false);
    added = 0; await submit(); assert.match(status.textContent, /already in this case/);
    console.log('PASS bulk saves submit the complete selection, retain it after failure, show the case link on success and explain duplicate saves');
    dialog.close(); assert.equal(trigger.focused, true);
    locker.select(trigger, a, captures); await trigger.onclick();
    assert.equal(node('save-evidence-description').textContent, '<script>evidence</script>'); assert.equal(JSON.parse(form.elements.Records.value).length, 1);
    console.log('PASS the existing single-record save action remains compatible and renders evidence titles as text');
})().catch(error => { console.error(error); process.exitCode = 1; });
