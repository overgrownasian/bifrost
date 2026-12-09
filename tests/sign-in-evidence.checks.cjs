const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const context = { window: {} };
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../src/Bifrost/wwwroot/js/sign-in-evidence.js"), "utf8"), context);
const { merge, refresh, matchesSource, sourceLabel, recordLabel } = context.window.BifrostSignIns;
let checks = 0;
function check(name, run) { run(); console.log("PASS " + name); checks++; }
function event(id, source, changes = {}) {
    return { id, source, signInId: "fde9b6f9-b782-4c54-8b83-d6d93d876000", account: "alex@example.com",
        timestamp: "2026-11-12T18:04:32Z", title: "Sign-in succeeded", severity: "unknown", isDetection: false,
        kindLabel: "Activity", provider: source === "microsoft_graph" ? "Microsoft Entra (Graph)" : "Microsoft 365",
        ips: ["192.0.2.1"], devices: [], facts: [], raw: { original: id, correlationId: "shared-correlation", payload: "<script>never execute</script>" }, ...changes };
}
const adlumin = event("adlumin-1", "endpoint_data", { severity: "informational", devices: ["WS-01"] });
const graph = event("graph:1", "microsoft_graph");
check("a Graph primary cannot hide authentication details from an original Adlumin record", () => {
    const detail = "Password: Failed — Incorrect password";
    const detailed = { ...adlumin, facts: [{ label: "Authentication", value: detail }], summary: "Authentication: " + detail + ". Blocked by Conditional Access" };
    const primary = { ...graph, summary: "Authentication: Method not reported. Error 53003: Blocked by Conditional Access" };
    const before = JSON.stringify([detailed, primary]);
    const [row] = merge([detailed, primary]);
    assert(row.summary.startsWith("Authentication (other original logs): " + detail));
    assert(row.summary.includes("Blocked by Conditional Access"));
    assert.equal(row.sourceRecords[0], primary);
    assert.equal(row.sourceRecords[1], detailed);
    assert.equal(JSON.stringify([detailed, primary]), before);
    assert.equal(merge([row])[0].summary, row.summary);
});
check("identical authentication detail is shown once while different outcomes remain visible", () => {
    const auth = value => ({ facts: [{ label: "Authentication", value }], summary: "Authentication: " + value });
    const detail = "Password: Failed — Incorrect password";
    const [identical] = merge([{ ...adlumin, ...auth(detail) }, { ...graph, ...auth(detail) }]);
    assert.equal(identical.summary, "Authentication: " + detail);
    const [different] = merge([{ ...adlumin, ...auth(detail) }, { ...graph, ...auth("Password: Succeeded") }]);
    assert(different.summary.includes(detail)); assert(different.summary.includes("Password: Succeeded"));
    assert(different.summary.includes("other original logs"));
    const [unknown] = merge([{ ...adlumin, ...auth("Method not reported (reported code 16)") }, { ...graph, ...auth(detail) }]);
    assert.equal(unknown.summary, "Authentication: " + detail);
    const [unnamed] = merge([{ ...adlumin, ...auth("Method not reported: Failed — Incorrect password") }, graph]);
    assert(unnamed.summary.includes("Failed — Incorrect password"));
});
check("matching sign-in becomes one event with both unchanged source records", () => {
    const before = JSON.stringify([adlumin, graph]);
    const result = merge([adlumin, graph]);
    assert.equal(result.length, 1);
    assert.equal(result[0].id, graph.id);
    assert.equal(result[0].sourceRecords.length, 2);
    assert.equal(result[0].sourceRecords[0], graph);
    assert.equal(result[0].sourceRecords[1], adlumin);
    assert.equal(JSON.stringify([adlumin, graph]), before);
    assert.equal(sourceLabel(result[0]), "Microsoft Graph + Adlumin");
});
const audit = event("audit-1", "endpoint_data", { signInId: null, signInAuditId: adlumin.signInId, title: "Audit view", facts: [{ label: "Audit operation result", value: "Success" }] });
check("Adlumin sign-in and STS audit merge without Graph while preserving each original", () => {
    const before = JSON.stringify([audit, adlumin]);
    const [result] = merge([audit, adlumin]);
    assert.equal(merge([audit, adlumin]).length, 1);
    assert.equal(result.id, adlumin.id);
    assert.equal(result.title, adlumin.title);
    assert.deepEqual(Array.from(result.sourceRecords), [adlumin, audit]);
    assert.equal(JSON.stringify([audit, adlumin]), before);
    assert.match(recordLabel(adlumin), /Entra sign-in \/ endpoint data/);
    assert.match(recordLabel(audit), /Entra sign-in audit \/ endpoint data/);
    assert.equal(sourceLabel(result), "Adlumin");
});
check("success and expired attempts with the same correlation and session stay separate", () => {
    const failedId = "d24f8fa5-95ff-4e0e-8b3c-0199e4fec800";
    const expired = { ...adlumin, id: "expired", signInId: failedId, title: "Session expired", timestamp: "2026-11-12T18:04:13Z" };
    const expiredAudit = { ...audit, id: "expired-audit", signInAuditId: failedId, title: "Audit session expired", timestamp: expired.timestamp };
    const result = merge([expiredAudit, audit, expired, adlumin]);
    assert.equal(result.length, 2);
    assert.equal(result[0].title, adlumin.title); assert.equal(result[1].title, expired.title);
    assert(result.every(row => row.sourceRecords.length === 2));
});
check("audit matching requires its explicit native ID and the same nonempty account", () => {
    for (const changes of [{ signInAuditId: null }, { signInAuditId: "different-id" }, { account: null }, { account: " " }, { account: "another@example.com" }])
        assert.equal(merge([adlumin, { ...audit, ...changes }]).length, 2);
    assert.equal(merge([adlumin, { ...audit, account: " ALEX@example.com ", signInAuditId: audit.signInAuditId.toUpperCase() }]).length, 1);
});
check("repeated merging and Graph updates retain each original once", () => {
    const once = merge([audit, adlumin]), twice = merge([...once, audit]);
    assert.equal(twice.length, 1); assert.equal(twice[0].sourceRecords.length, 2);
    const [withGraph] = merge([...twice, graph]);
    assert.equal(withGraph.id, graph.id); assert.equal(withGraph.sourceRecords.length, 3);
    assert.equal(withGraph.sourceRecords[0], graph);
    assert.deepEqual(Array.from(withGraph.sourceRecords.map(record => record.id)).sort(), [adlumin.id, audit.id, graph.id].sort());
});
check("audit-only duplicates, detection severity and outside evidence survive grouping", () => {
    const copy = { ...audit, id: "audit-copy", source: "detections", isDetection: true, severity: "high", outsideSourceIps: ["8.8.8.8"], ips: ["8.8.8.8"] };
    const [result] = merge([audit, copy]);
    assert.equal(result.sourceRecords.length, 2); assert.equal(result.isDetection, true); assert.equal(result.severity, "high");
    assert.equal(result.outsideSourceIps[0], "8.8.8.8"); assert(matchesSource(result, "detections")); assert(matchesSource(result, "endpoint_data"));
});
check("merged event matches both product filters and the original Adlumin feed", () => {
    const [result] = merge([adlumin, graph]);
    for (const source of ["", "provider:Microsoft 365", "provider:Microsoft Entra (Graph)", "endpoint_data", "microsoft_graph"])
        assert.equal(matchesSource(result, source), true);
    assert.equal(matchesSource(result, "provider:Google Workspace"), false);
});
check("nearby attempts and shared correlation IDs never establish identity", () => {
    const different = { ...graph, signInId: "another-sign-in", timestamp: adlumin.timestamp };
    assert.equal(merge([adlumin, different]).length, 2);
    assert.equal(merge([{ ...adlumin, signInId: null }, graph]).length, 2);
    assert.equal(merge([adlumin, { ...graph, signInId: null }]).length, 2);
    assert.equal(merge([adlumin, { ...graph, account: "another@example.com" }]).length, 2);
    assert.equal(merge([adlumin, { ...graph, account: null }]).length, 2);
});
check("GUID and account casing do not create duplicate sign-ins", () => {
    assert.equal(merge([adlumin, { ...graph, signInId: graph.signInId.toUpperCase(), account: graph.account.toUpperCase() }]).length, 1);
});
check("source-specific outcomes remain inspectable and detection evidence survives merging", () => {
    const pending = { ...adlumin, isDetection: true, severity: "high", title: "Authorization pending", ips: ["192.0.2.1", "192.0.2.2"] };
    const [result] = merge([pending, graph]);
    assert.equal(result.isDetection, true);
    assert.equal(result.kindLabel, "Detection");
    assert.equal(result.severity, "high");
    assert.equal(result.title, graph.title);
    assert.equal(result.sourceRecords[1].title, "Authorization pending");
    assert.equal(result.ips.length, 2);
    assert.equal(result.devices[0], "WS-01");
});
check("multiple Adlumin feeds retain every original but count the sign-in once", () => {
    const result = merge([adlumin, { ...adlumin, id: "adlumin-2", source: "detections", isDetection: true }, graph]);
    assert.equal(result.length, 1);
    assert.equal(result[0].sourceRecords.length, 3);
    assert.equal(sourceLabel(result[0]), "Microsoft Graph + Adlumin");
    assert.equal(result.reduce((sum, item) => sum + (item.isDetection ? 1 : 0), 0), 1);
});
check("refresh updates Graph evidence without accumulating duplicate rows or originals", () => {
    let current = refresh([], { events: [graph], warnings: [] });
    current = refresh(current, { events: [{ ...graph, title: "Updated sign-in" }], warnings: [] });
    const result = merge([adlumin, ...current]);
    assert.equal(current.length, 1);
    assert.equal(result.length, 1);
    assert.equal(result[0].title, "Updated sign-in");
    assert.equal(result[0].sourceRecords.length, 2);
});
check("partial refresh retains earlier Graph evidence and a complete empty refresh restores Adlumin", () => {
    const partial = refresh([graph], { events: [], warnings: ["Incomplete"] });
    assert.equal(merge([adlumin, ...partial]).length, 1);
    const complete = refresh(partial, { events: [], warnings: [] });
    const result = merge([adlumin, ...complete]);
    assert.equal(result.length, 1);
    assert.equal(result[0], adlumin);
    assert.equal(result[0].sourceRecords, undefined);
});
check("unmatched events and null timestamps survive in descending order", () => {
    const unknown = event("unknown", "endpoint_data", { signInId: null, timestamp: null });
    const newer = event("other", "endpoint_data", { signInId: "other", timestamp: "2026-11-12T19:00:00Z" });
    const result = merge([unknown, adlumin, graph, newer]);
    assert.equal(result.length, 3);
    assert.equal(result[0], newer);
    assert.equal(result[2], unknown);
});
check("merged sign-ins retain an outside-network flag from either source", () => {
    const outside = { ...adlumin, outsideSourceIps: ["8.8.8.8"], outsideAuthenticationIps: ["8.8.8.8"], authenticationNetwork: { status: "outside", addresses: [{ address: "8.8.8.8", matchedRange: null }] } };
    const inside = { ...graph, outsideAuthenticationIps: [], authenticationNetwork: { status: "expected", addresses: [{ address: "205.127.85.203", matchedRange: "205.127.0.0/16" }] } };
    const [result] = merge([outside, inside]);
    assert.equal(result.outsideAuthenticationIps.length, 1);
    assert.equal(result.outsideAuthenticationIps[0], "8.8.8.8");
    assert.equal(result.outsideSourceIps[0], "8.8.8.8");
    assert.equal(result.sourceRecords[0].authenticationNetwork.status, "expected");
    assert.equal(result.sourceRecords[1].authenticationNetwork.status, "outside");
    assert.match(context.window.BifrostSignIns.networkDescription(inside), /within 205\.127\.0\.0\/16/);
    assert.match(context.window.BifrostSignIns.networkDescription(outside), /outside expected networks/);
    assert.equal(result.severity, "informational");
    assert.equal(result.isDetection, false);
});
check("missing and unavailable network checks never read as expected", () => {
    assert.match(context.window.BifrostSignIns.networkDescription({ authenticationNetwork: { status: "unknown" } }), /unknown/);
    assert.match(context.window.BifrostSignIns.networkDescription({ authenticationNetwork: { status: "unavailable" } }), /unavailable/);
    assert.equal(context.window.BifrostSignIns.networkDescription({}), "");
});
check("audit network details identify activity rather than sign-in and preserve private source uncertainty", () => {
    const describe = context.window.BifrostSignIns.networkDescription;
    const audit = { isAuthentication: false, sourceNetwork: { status: "outside", addresses: [{ address: "135.232.161.108", matchedRange: null, isPublic: true }] } };
    assert.match(describe(audit), /^Activity source: 135\.232\.161\.108 \(outside expected networks\)/);
    assert.match(describe({ ...audit, isAuthentication: true }), /^Authentication source:/);
    assert.match(describe({ sourceNetwork: { status: "non-public", addresses: [{ address: "10.1.2.3", matchedRange: null, isPublic: false }] } }), /outside origin not inferred/);
});
check("custom network names retain the outside-network meaning and matching range", () => {
    const describe = context.window.BifrostSignIns.networkDescription;
    const value = describe({ sourceNetwork: { status: "outside", addresses: [{ address: "8.8.8.8", isPublic: true, matchedRange: null, networkLabel: "External DNS", namedRange: "8.8.8.0/24" }] } });
    assert.match(value, /External DNS \[8\.8\.8\.0\/24\]/);
    assert.match(value, /outside expected networks/);
});
check("iboss API and CEF retain both originals when the complete native request identity matches", () => {
    const fields = { provider: "iboss", signInId: null, webRequestId: '["gateway", "123", "2026-12-01T10:00:00Z"]' };
    const cef = event("cef", "endpoint_data", fields), api = event("api", "iboss_api", fields);
    const before = JSON.stringify([cef, api]);
    const [row] = merge([cef, api]);
    assert.equal(merge([cef, api]).length, 1);
    assert.deepEqual(Array.from(row.sourceRecords), [cef, api]);
    assert.equal(sourceLabel(row), "Adlumin + iboss API");
    assert.equal(recordLabel(api), "iboss API / URL log");
    assert(matchesSource(row, "iboss_api")); assert(matchesSource(row, "provider:iboss"));
    assert.equal(JSON.stringify([cef, api]), before);
    assert.equal(merge([row, api])[0].sourceRecords.length, 2);
});
check("iboss does not merge on URL or proximity alone or conflate different users", () => {
    const fields = { provider: "iboss", signInId: null, webRequestId: "native-request" };
    const cef = event("cef", "endpoint_data", fields);
    for (const changed of [{ webRequestId: null }, { webRequestId: "another" }, { account: "other@example.org" }, { account: null }]) {
        const api = event("api", "iboss_api", { ...fields, ...changed });
        assert.equal(merge([cef, api]).length, 2);
    }
});
console.log(`${checks} total sign-in evidence checks passed.`);
