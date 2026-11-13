const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const context = { window: {} };
for (const file of ["sign-in-evidence", "sign-in-patterns"]) vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../src/Bifrost/wwwroot/js/" + file + ".js"), "utf8"), context);
const { outcome, summarize, filter } = context.window.BifrostSignInPatterns;
const { merge } = context.window.BifrostSignIns;
let checks = 0;
function check(name, run) { run(); console.log("PASS " + name); checks++; }
const start = Date.parse("2026-11-01T06:00:00Z"), end = start + 24 * 3600000;
function event(id, code = 0, changes = {}) {
    return { id, signInId: id, source: "microsoft_graph", timestamp: new Date(start).toISOString(), account: "alex@example.com", ips: [], devices: [], authenticationIps: ["205.127.85.203"], outsideAuthenticationIps: [], raw: { appId: "app1", appDisplayName: "Bifrost", status: { errorCode: code } }, ...changes };
}
check("pending code is distinct from failure and similarly numbered errors", () => {
    assert.equal(outcome(event("a", 0)), "succeeded");
    assert.equal(outcome(event("b", 70016)), "pending");
    for (const code of [700016, 50076, 50126]) assert.equal(outcome(event("c", code)), "unsuccessful");
});
check("missing, malformed, negative or noninteger codes stay unknown", () => {
    for (const code of [null, "0", -1, .5, 2147483648, {}, true]) assert.equal(outcome(event("a", code)), "unknown");
    assert.equal(outcome(event("a", 0, { raw: {} })), "unknown");
});
check("counts reconcile and stable Graph IDs count once", () => {
    const result = summarize([event("a"), event("a"), event("b", 70016), event("c", 50126), event("d", null)], start, end);
    assert.equal(result.rows.length, 4);
    for (const key of ["succeeded", "pending", "unsuccessful", "unknown"]) assert.equal(result.counts[key], 1);
    assert.equal(result.bins.reduce((n, bin) => n + bin.total, 0), 4);
});
check("exact Adlumin matches keep both originals without inflating Graph counts", () => {
    const graph = event("g"), adlumin = event("ad", 0, { signInId: "g", source: "endpoint_data", outsideAuthenticationIps: ["8.8.8.8"] });
    const before = JSON.stringify([graph, adlumin]);
    const result = summarize(merge([adlumin, graph, event("ad-only", 0, { source: "endpoint_data" })]), start, end);
    assert.equal(result.rows.length, 1);
    assert.equal(result.rows[0].event.sourceRecords.length, 2);
    assert.equal(result.counts.outside, 1);
    assert.equal(JSON.stringify([graph, adlumin]), before);
});
check("absolute-time bins include endpoints and handle DST without shifted boundaries", () => {
    const result = summarize([event("first"), event("edge", 0, { timestamp: new Date(start + 3600000).toISOString() }), event("last", 0, { timestamp: new Date(end).toISOString() })], start, end);
    assert.equal(result.rows.find(r => r.event.id === "first").bin, 0);
    assert.equal(result.rows.find(r => r.event.id === "edge").bin, 1);
    assert.equal(result.rows.find(r => r.event.id === "last").bin, 23);
    assert.equal(result.bins.length, 24);
});
check("missing and out-of-window times are counted but never put in a misleading bin", () => {
    const result = summarize([event("missing", 0, { timestamp: null }), event("before", 0, { timestamp: new Date(start - 1).toISOString() }), event("after", 0, { timestamp: new Date(end + 1).toISOString() })], start, end);
    assert.equal(result.unplotted, 3);
    assert.equal(result.rows.length, 3);
    assert.equal(result.bins.reduce((n, bin) => n + bin.total, 0), 0);
});
check("applications group by ID while missing IP stays separate and neutral", () => {
    const result = summarize([event("a"), event("b", 0, { raw: { appId: "app2", appDisplayName: "Bifrost", status: { errorCode: 0 } } }), event("c", 70016, { authenticationIps: [] })], start, end);
    assert.equal(result.apps.length, 2);
    assert.equal(result.ips.find(ip => ip.key === "").total, 1);
    assert.equal(result.counts.outside, 0);
});
check("filters compose and treat a missing IP selection as a real filter", () => {
    const rows = summarize([event("a"), event("b", 70016, { authenticationIps: [] }), event("c", 50126, { outsideAuthenticationIps: ["8.8.8.8"] })], start, end).rows;
    const all = { outcome: "", outside: false, app: null, ip: null, bin: null };
    assert.equal(filter(rows, all).length, 3);
    assert.equal(filter(rows, { ...all, ip: "" })[0].event.id, "b");
    assert.equal(filter(rows, { ...all, outcome: "unsuccessful", outside: true, app: "app1", bin: 0 }).length, 1);
    assert.equal(filter(rows, { ...all, outcome: "succeeded", outside: true }).length, 0);
});
check("empty result produces a complete zero overview", () => {
    const report = summarize([], start, end);
    assert.equal(report.rows.length, 0);
    assert.equal(report.apps.length, 0);
    assert.equal(report.ips.length, 0);
    assert.equal(report.bins.length, 24);
    assert.equal(report.counts.outside, 0);
});
check("outside-only overview excludes inside, unknown and incidental destination IPs everywhere", () => {
    const events = [event("inside"), event("unknown", 70016, { authenticationIps: [] }),
        event("destination", 0, { ips: ["8.8.8.8"] }),
        event("outside", 50126, { authenticationIps: ["8.8.4.4"], outsideAuthenticationIps: ["8.8.4.4"], raw: { appId: "external-app", appDisplayName: "External app", status: { errorCode: 50126 } } })];
    const before = JSON.stringify(events);
    const report = summarize(events, start, end, true);
    assert.equal(report.rows.length, 1);
    assert.equal(report.rows[0].event.id, "outside");
    assert.equal(report.counts.unsuccessful, 1);
    assert.equal(report.counts.succeeded, 0);
    assert.equal(report.counts.pending, 0);
    assert.equal(report.bins.reduce((n, bin) => n + bin.total, 0), 1);
    assert.equal(report.apps.length, 1);
    assert.equal(report.apps[0].key, "external-app");
    assert.equal(report.ips.length, 1);
    assert.equal(report.ips[0].key, "8.8.4.4");
    assert.equal(summarize(events, start, end, false).rows.length, 4);
    assert.equal(JSON.stringify(events), before);
});
check("outside-only overview retains an exact Adlumin match and both originals once", () => {
    const events = merge([event("g"), event("ad", 0, { signInId: "g", source: "endpoint_data", outsideAuthenticationIps: ["8.8.8.8"] })]);
    const report = summarize(events, start, end, true);
    assert.equal(report.rows.length, 1);
    assert.equal(report.rows[0].event.sourceRecords.length, 2);
    assert.equal(report.counts.outside, 1);
    assert.equal(report.bins[0].total, 1);
});
check("no outside matches gives zero chart totals while retaining the original time window", () => {
    const report = summarize([event("inside"), event("unknown", null, { authenticationIps: [] })], start, end, true);
    assert.equal(report.rows.length, 0);
    assert.equal(report.bins.reduce((n, bin) => n + bin.total, 0), 0);
    assert.equal(report.bins[0].start, start);
    assert.equal(report.bins[23].end, end);
    assert.equal(report.apps.length, 0);
    assert.equal(report.ips.length, 0);
});
console.log(checks + " sign-in pattern checks passed.");
