const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = { window: {} };
vm.runInNewContext(fs.readFileSync("src/Bifrost/wwwroot/js/sign-in-evidence.js", "utf8"), context);
const { timelinePage } = context.window.BifrostSignIns;
const start = Date.parse("2026-11-12T00:00:00Z"), end = start + 12 * 3600000;
const state = { kind: "all", source: "", entity: null, bucket: null, outsideNetworks: false, page: 0 };
const events = Array.from({ length: 4100 }, (_, i) => ({ id: String(i), source: "endpoint_data", provider: "Microsoft 365",
    isDetection: false, isSnapshot: false, ips: ["205.127.85.203"], devices: ["WS-01"],
    outsideSourceIps: [], timestamp: new Date(start + (i % 12) * 3600000).toISOString(), raw: { original: i } }));
let checks = 0;
const check = (name, test) => { test(); checks++; console.log("PASS " + name); };
check("large investigations page all records exactly once without losing original evidence", () => {
    const pages = Array.from({ length: 41 }, (_, page) => timelinePage(events, { ...state, page }, start, end));
    assert(pages.every(page => page.events.length === 100 && page.total === 4100 && page.pages === 41));
    assert.deepEqual(pages.flatMap(page => [...page.events]).map(e => e.id), events.map(e => e.id));
    assert.equal(pages[40].events[99], events[4099]);
});
check("filters find matches beyond the initial page and compose across the full retrieved set", () => {
    events[4099] = { ...events[4099], isDetection: true, provider: "Google Workspace", ips: ["8.8.8.8"], outsideSourceIps: ["8.8.8.8"] };
    const page = timelinePage(events, { ...state, kind: "detections", source: "provider:Google Workspace", outsideNetworks: true,
        entity: { type: "ips", value: "8.8.8.8" } }, start, end);
    assert.equal(page.total, 1); assert.equal(page.events[0].id, "4099");
});
check("paging clamps after filter changes and handles empty and partial final pages", () => {
    assert.equal(timelinePage(events, { ...state, kind: "detections", page: 40 }, start, end).page, 0);
    const partial = timelinePage(events.slice(0, 215), { ...state, page: 2 }, start, end);
    assert.equal(partial.events.length, 15); assert.equal(partial.pages, 3);
    const empty = timelinePage([], state, start, end);
    assert.equal(empty.events.length, 0); assert.equal(empty.total, 0); assert.equal(empty.page, 0);
});
check("timeline activity and time filters still exclude snapshots while preserving unknown-time evidence", () => {
    const sample = [{ ...events[0], isSnapshot: true }, { ...events[1], timestamp: null }, events[0]];
    assert.equal(timelinePage(sample, { ...state, kind: "activity" }, start, end).total, 2);
    assert.equal(timelinePage(sample, { ...state, kind: "snapshots" }, start, end).total, 1);
    assert.equal(timelinePage(sample, { ...state, bucket: 0 }, start, end).total, 1);
});
check("outside filter includes directory audits without requiring authentication or matching unrelated IPs", () => {
    const consent = { ...events[0], id: "consent", isAuthentication: false, outsideAuthenticationIps: [], outsideSourceIps: ["135.232.161.108"] };
    const page = timelinePage([events[0], consent], { ...state, outsideNetworks: true }, start, end);
    assert.equal(page.total, 1); assert.equal(page.events[0].id, "consent");
});
console.log(checks + " timeline pagination checks passed.");
