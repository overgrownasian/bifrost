const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = { window: {} };
vm.runInNewContext(fs.readFileSync("src/Bifrost/wwwroot/js/sign-in-evidence.js", "utf8"), context);
const { timelinePage, connectedEntities } = context.window.BifrostSignIns;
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
const connections = [
    { devices: ["OFFICE", "SHARED"], ips: ["205.127.85.203", "8.8.8.8"], outsideSourceIps: [] },
    { devices: ["LAPTOP", "SHARED"], ips: ["8.8.8.8", "10.1.2.3", "205.127.85.203", "9.9.9.9"], outsideSourceIps: ["8.8.8.8"] },
    { devices: ["laptop"], ips: ["2a04:4e41:80:67a2::b7aa:67a2"], outsideSourceIps: ["2a04:4e41:80:67a2::b7aa:67a2"] },
    { devices: ["PRIVATE"], ips: ["10.1.2.3"], outsideSourceIps: [] },
    { devices: ["UNKNOWN"], ips: ["9.9.9.9"] }
];
check("outside connected evidence shows source IPs and their associated devices only", () => {
    const result = connectedEntities(connections, true);
    assert.deepEqual(Array.from(result.ips, entity => entity.value), ["8.8.8.8", "2a04:4e41:80:67a2::b7aa:67a2"]);
    assert.deepEqual(Array.from(result.devices, entity => [entity.value, entity.count]), [["laptop", 2], ["SHARED", 1]]);
    assert.equal(result.ips[0].count, 1); // Its appearance as an internal event's destination doesn't count.
});
check("clearing outside mode restores all relationships and counts without changing evidence", () => {
    const before = JSON.stringify(connections), all = JSON.stringify(connectedEntities(connections, false));
    connectedEntities(connections, true);
    assert.equal(JSON.stringify(connectedEntities(connections, false)), all);
    assert.equal(JSON.stringify(connections), before);
    assert.equal(connectedEntities(connections, false).ips.find(entity => entity.value === "8.8.8.8").count, 2);
});
check("unknown and private-only sources leave no outside relationship boxes", () => {
    for (const sample of [[], connections.slice(3)]) {
        const result = connectedEntities(sample, true);
        assert.equal(result.ips.length, 0); assert.equal(result.devices.length, 0);
    }
});
check("connected evidence covers records beyond one timeline page and counts records once", () => {
    const sample = Array.from({ length: 205 }, (_, i) => ({ devices: ["LAPTOP", "laptop"], ips: ["8.8.8.8"], outsideSourceIps: ["8.8.8.8", "8.8.8.8"] }));
    sample[204] = { devices: ["LAST"], ips: ["9.9.9.9"], outsideSourceIps: ["9.9.9.9"] };
    const result = connectedEntities(sample, true);
    assert.equal(result.devices[0].count, 204); assert.equal(result.ips[0].count, 204);
    assert.equal(result.devices[1].value, "LAST"); assert.equal(result.ips[1].value, "9.9.9.9");
});
const users = [
    { ...events[0], id: "alice-1", account: "Alice@example.com", outsideSourceIps: ["8.8.8.8"] },
    { ...events[0], id: "alice-2", account: " alice@example.com ", outsideSourceIps: ["8.8.8.8"] },
    { ...events[0], id: "bob", account: "bob@example.com", raw: { recipient: "unrelated@example.com" } },
    { ...events[0], id: "alias", account: "alice" },
    { ...events[0], id: "missing", account: null, raw: { email: "unrelated@example.com" } },
    { ...events[0], id: "empty", account: "  " },
    { ...events[0], id: "service", account: "ThreatIntel", accountLabel: "Reporting service" },
    { ...events[0], id: "literal", account: "<img src=x onerror=bad()>" }
];
check("IP relationships count normalized accounts once per event without mining raw addresses or combining aliases", () => {
    const before = JSON.stringify(users), connected = connectedEntities(users, false, true);
    assert.deepEqual(Array.from(connected.users, user => [user.value, user.count]), [["alice@example.com", 2], ["bob@example.com", 1], ["alice", 1], ["<img src=x onerror=bad()>", 1]]);
    assert.equal(JSON.stringify(users), before);
    assert.equal(connectedEntities(users, false).users, undefined); // Other investigation graphs keep their existing shape.
});
check("outside-only relationships restrict users and counts to matching outside activity", () => {
    const connected = connectedEntities(users, true, true);
    assert.deepEqual(Array.from(connected.users, user => [user.value, user.count]), [["alice@example.com", 2]]);
    assert.equal(connectedEntities(users.slice(2), true, true).users.length, 0);
});
check("user node filters are exact, case-insensitive and compose with source and network filters", () => {
    const filtered = timelinePage(users, { ...state, entity: { type: "users", value: "ALICE@example.com" }, outsideNetworks: true, source: "provider:Microsoft 365" }, start, end);
    assert.deepEqual(Array.from(filtered.events, event => event.id), ["alice-1", "alice-2"]);
    assert.equal(timelinePage(users, { ...state, entity: { type: "users", value: "unrelated@example.com" } }, start, end).total, 0);
    assert.equal(timelinePage(users, { ...state, entity: { type: "users", value: "alice" } }, start, end).total, 1);
});
check("user selection covers all timeline pages and clearing it restores all records", () => {
    const many = Array.from({ length: 205 }, (_, i) => ({ ...users[0], id: String(i) }));
    many.push(users[2]);
    const filtered = timelinePage(many, { ...state, page: 2, entity: { type: "users", value: "alice@example.com" } }, start, end);
    assert.equal(filtered.total, 205); assert.equal(filtered.events.length, 5);
    assert.equal(connectedEntities(many, false, true).users[0].count, 205);
    assert.equal(timelinePage(many, state, start, end).total, 206);
});
console.log(checks + " timeline pagination checks passed.");
