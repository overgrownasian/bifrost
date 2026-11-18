const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = { window: {} }; vm.createContext(context);
vm.runInContext(fs.readFileSync("src/Bifrost/wwwroot/js/url-investigation.js", "utf8"), context);
vm.runInContext(fs.readFileSync("src/Bifrost/wwwroot/js/sign-in-evidence.js", "utf8"), context);
const helper = context.window.BifrostUrlInvestigation, timeline = context.window.BifrostSignIns;
const event = (id, account, kind, outcome, outside = []) => ({ id, account, accountLabel: "Reported user", provider: "iboss", source: "endpoint_data",
    timestamp: "2026-11-16T10:00:00Z", ips: [], devices: [], outsideSourceIps: outside,
    urlActivity: { kind, outcome, urls: ["https://example.net/path", "https://example.net/path"] } });
const events = [event("1", "Alex@example.com", "request", "allowed"), event("2", "alex@example.com", "click", "blocked", ["1.1.1.1"]),
    event("3", "casey@example.com", "click", "overridden"), event("4", null, "request", "unknown")];
const report = helper.summarize(events);
assert.equal(report.users.length, 3);
assert.equal(report.users[0].request, 1);
assert.equal(report.users[0].click, 1);
assert.equal(report.users[0].blocked, 1);
assert.equal(report.counts.unattributed, 1);
assert.equal(report.counts.allowed, 1);
assert.equal(report.counts.overridden, 1);
assert.equal(report.counts.unknown, 1);
assert.equal(report.urls[0][1], 4, "each URL counts once per evidence record");
const state = { kind: "all", source: "", bucket: null, entity: { type: "users", value: "alex@example.com" },
    outsideNetworks: true, behaviorIds: new Set(events.filter(e => helper.matches(e, "click")).map(e => e.id)) };
assert.equal(timeline.timelineEvents(events, state, 0, Date.now()).length, 1, "user, click and outside-source filters combine");
assert.equal(timeline.connectedEntities(events, false, true).users[0].count, 2, "connected users combine casing variants");
assert.equal(helper.summarize([]).users.length, 0);
assert.equal(helper.summarize([event("5", null, "click", "pending")]).counts.pending, 1);
assert.equal(helper.summarize([{ ...events[0], accountLabel: "Reporting service" }]).counts.unattributed, 1);
console.log("PASS URL activity grouping, attribution, outcome counts and combined timeline filters");

class Element {
    constructor() { this.value = ""; this.handlers = {}; this.textContent = ""; }
    addEventListener(name, handler) { this.handlers[name] = handler; }
    emit(name) { const event = { prevented: false, preventDefault() { this.prevented = true; } }; this.handlers[name]?.(event); return event; }
    setAttribute(key, value) { this[key] = value; }
    removeAttribute(key) { delete this[key]; }
    requestSubmit() { this.submitted = !this.emit("submit").prevented; }
}
const elements = new Map(), get = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
const listeners = {};
context.document = { getElementById: get };
context.window.addEventListener = (name, handler) => listeners[name] = handler;
get("url-investigation-targets").textContent = JSON.stringify({ web: "https://example.net/path?a=1&b=2", host: "example.net" });
const pivot = helper.bindPivot(), form = get("url-investigation-form"), button = get("investigate-selected-url"), field = get("url-investigation-account");
pivot.select({ id: "web" }); button.emit("click");
assert.equal(field.value, "https://example.net/path?a=1&b=2");
assert.equal(form.submitted, true); assert.equal(button.disabled, true);
assert.equal(form.emit("submit").prevented, true, "duplicate navigation is blocked");
listeners.pageshow(); assert.equal(button.disabled, false);
pivot.select({ id: "unrelated" }); assert.equal(button.hidden, true); assert.equal(field.value, "");
assert.equal(form.emit("submit").prevented, true, "switching original records clears a previous URL target");
pivot.select({ id: "host" }); assert.equal(button.hidden, false);
field.value = "https://injected.example"; assert.equal(form.emit("submit").prevented, true);
console.log("PASS iboss URL action opens its destination, guards duplicate submits and clears stale targets");
