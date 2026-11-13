const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
const source = fs.readFileSync("src/Bifrost/wwwroot/js/time-range.js", "utf8"), previousZone = process.env.TZ;
const nodes = new Map();
function node(id) {
    if (!nodes.has(id)) nodes.set(id, { value: "", dataset: {}, hidden: false, disabled: false, handlers: {}, validationMessage: "",
        querySelector: () => node("custom-option"), addEventListener(name, fn) { this.handlers[name] = fn; },
        setCustomValidity(message) { this.validationMessage = message; }, replaceChildren(...children) { this.children = children; this.value = children[0]?.value || ""; } });
    return nodes.get(id);
}
const context = { window: {}, Date, Intl, document: { getElementById: node }, Option: function(text, value) { return { textContent: text, value: String(value) }; } };
vm.runInNewContext(source, context);
const time = context.window.BifrostTimeRange;
try {
    process.env.TZ = "America/Denver";
    assert.equal(time.candidates("2026-11-10T08:15")[0].toISOString(), "2026-11-10T15:15:00.000Z");
    assert.equal(time.localValue(new Date("2026-07-10T14:15Z")), "2026-07-10T08:15");
    console.log("PASS calendar times convert using the selected date's local UTC offset");
    assert.equal(time.candidates("2026-03-08T02:30").length, 0); assert.equal(time.candidates("2026-02-30T08:00").length, 0);
    console.log("PASS nonexistent daylight-saving times and invalid dates are rejected");
    const repeated = time.candidates("2026-11-01T01:30");
    assert.equal(repeated.length, 2); assert.equal(repeated[0].toISOString(), "2026-11-01T07:30:00.000Z"); assert.equal(repeated[1].toISOString(), "2026-11-01T08:30:00.000Z");
    console.log("PASS both occurrences of a repeated local hour remain selectable");
    process.env.TZ = "Australia/Lord_Howe";
    const halfHour = time.candidates("2026-04-05T01:45"); assert.equal(halfHour.length, 2); assert.equal(halfHour[1] - halfHour[0], 1800000);
    console.log("PASS non-hour daylight-saving changes retain both instants");
    process.env.TZ = "America/Denver";
    const now = new Date("2026-11-12T23:00Z"), start = new Date("2026-11-10T15:00Z"), end = new Date("2026-11-10T17:00Z");
    assert.equal(time.rangeError(start, end, 31, now), ""); assert.match(time.rangeError(end, start, 31, now), /after/);
    assert.match(time.rangeError(new Date("2026-11-01T00:00Z"), end, null, now), /seven/);
    assert.match(time.rangeError(start, new Date("2026-11-13T00:00Z"), null, now), /future/);
    assert.match(time.rangeError(new Date("2026-10-01T00:00Z"), new Date("2026-10-02T00:00Z"), 31, now), /31/);
    assert.equal(time.rangeError(new Date("2026-10-01T00:00Z"), new Date("2026-10-02T00:00Z"), null, now), "");
    console.log("PASS ordering, duration, future and provider history limits are distinct");
    node("test-hours").value = "0";
    node("test-start-utc").value = "2026-11-01T08:30:00.000Z"; node("test-end-utc").value = "2026-11-01T09:30:00.000Z";
    const control = time.bind({ reportValidity: () => true }, "test");
    assert.equal(node("test-start-local").value, "2026-11-01T01:30"); assert.equal(node("test-start-occurrence").value, "1");
    assert.equal(control.read().start.toISOString(), "2026-11-01T08:30:00.000Z");
    console.log("PASS an inherited custom window preserves the later DST occurrence");
    const key = control.key(); node("test-start-occurrence").value = "0"; node("test-start-occurrence").handlers.input();
    assert.notEqual(control.key(), key); assert.equal(node("test-start-utc").value, "2026-11-01T07:30:00.000Z");
    node("test-hours").value = "24"; node("test-hours").handlers.change(); assert(node("test-range").hidden && node("test-range").disabled);
    node("test-hours").value = "0"; node("test-hours").handlers.change(); assert.equal(node("test-start-local").value, "2026-11-01T01:30");
    console.log("PASS occurrence changes affect request identity and presets exclude stale custom fields");
    node("test-end-local").value = "2026-10-31T01:00"; node("test-end-local").handlers.input(); assert.equal(control.read(), null);
    console.log("PASS invalid local intervals cannot produce a request even before server validation");
    console.log("8 time range checks passed.");
} finally { if (previousZone === undefined) delete process.env.TZ; else process.env.TZ = previousZone; }
