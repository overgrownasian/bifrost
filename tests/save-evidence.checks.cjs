const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const context = { window: {}, document: { getElementById: () => null } };
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/save-evidence.js', 'utf8'), context);
const refs = context.window.BifrostEvidenceLocker.references;
const adlumin = { id: 'a', raw: { original: 'adlumin' } }, graph = { id: 'g', raw: { original: 'graph' } };
const captures = [{ evidenceCaptureId: 'capture-a', events: [adlumin] }, { evidenceCaptureId: 'capture-g', events: [graph] }];
assert.deepEqual(JSON.parse(JSON.stringify(refs({ sourceRecords: [graph, adlumin] }, captures))), [
    { captureId: 'capture-g', eventId: 'g' }, { captureId: 'capture-a', eventId: 'a' }
]);
assert.equal(refs({ sourceRecords: [graph, adlumin] }, captures.slice(0, 1)).length, 0);
assert.equal(refs(adlumin, [{ events: [adlumin] }]).length, 0);
assert.equal(refs(adlumin, [null, ...captures]).length, 1);
assert(!JSON.stringify(refs(adlumin, captures)).includes('raw'));
console.log('PASS evidence selection preserves both merged sources, requires server captures, and sends references rather than original payloads');
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/sign-in-evidence.js', 'utf8'), context);
const attempt = { ...adlumin, source: 'endpoint_data', signInId: 'native-attempt', account: 'alex@example.com', ips: [], devices: [] };
const audit = { ...attempt, id: 'audit', signInId: null, signInAuditId: 'native-attempt' };
const [merged] = context.window.BifrostSignIns.merge([audit, attempt]);
assert.deepEqual(JSON.parse(JSON.stringify(refs(merged, [{ evidenceCaptureId: 'capture-a', events: [audit, attempt] }]))), [
    { captureId: 'capture-a', eventId: 'a' }, { captureId: 'capture-a', eventId: 'audit' }
]);
console.log('PASS a merged Adlumin attempt saves both original logs from the unchanged source capture');
