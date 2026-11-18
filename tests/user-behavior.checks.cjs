const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = { window: {} };
for (const script of ["user-behavior", "sign-in-evidence"])
    vm.runInNewContext(fs.readFileSync(`src/Bifrost/wwwroot/js/${script}.js`, "utf8"), context);
const { summarize, matchesActor } = context.window.BifrostUserBehavior;
const { timelineEvents, timelinePage } = context.window.BifrostSignIns;
const start = Date.parse("2026-11-12T00:00:00Z"), end = start + 24 * 3600000;
const state = { kind: "all", source: "", entity: null, bucket: null, outsideNetworks: false, page: 0, behaviorIds: null };
const event = (id, changes = {}) => ({ id, behaviorId: id, behaviorCategories: ["email-sent"], account: "alex@example.com",
    provider: "Microsoft 365", source: "endpoint_data", ips: ["205.127.85.203"], devices: [], timestamp: new Date(start).toISOString(), ...changes });
const metric = (events, key = "email-sent", account = "alex") => summarize(events, account).find(item => item.key === key);
let checks = 0;
function check(name, test) { test(); checks++; console.log("PASS " + name); }
check("actor attribution excludes substring, mailbox-owner and recipient-only matches", () => {
    assert(matchesActor("Alex@example.com", "alex"));
    assert(matchesActor("DOMAIN\\Alex", "alex"));
    for (const actor of [null, "alex2@example.com", "other@example.com", "service@example.com"])
        assert.equal(matchesActor(actor, "alex"), false);
    assert.equal(matchesActor("alex@other.example", "alex@example.com"), false);
    assert.equal(matchesActor("alex@example.com", "DOMAIN\\alex"), false);
    assert.equal(metric([event("a"), event("b", { account: "service@example.com", raw: { MailboxOwnerUPN: "alex@example.com" } })]).count, 1);
});
check("native IDs deduplicate counts across feeds while every evidence record remains selectable", () => {
    const events = [event("a", { behaviorId: "same" }), event("b", { behaviorId: "same", source: "detections" })];
    const result = metric(events);
    assert.equal(result.count, 1); assert.equal(result.recordCount, 2);
    assert.deepEqual([...result.eventIds], ["a", "b"]);
    assert.equal(timelinePage(events, { ...state, behaviorIds: result.eventIds }, start, end).total, 2);
});
check("missing native IDs and different providers or actors never collapse separate evidence", () => {
    const events = [event("a", { behaviorId: null }), event("b", { behaviorId: null }),
        event("c", { behaviorId: "same" }), event("d", { behaviorId: "same", provider: "Google Workspace" })];
    assert.equal(metric(events).count, 4);
});
check("unsupported evidence and device snapshots do not become behavior", () => {
    assert(summarize([event("a", { behaviorCategories: [] }), event("b", { isSnapshot: true })], "alex").every(item => item.count === 0));
    assert(summarize([], "alex").every(item => item.count === 0));
});
check("multi-category activity contributes once to each category", () => {
    const events = [event("a", { behaviorCategories: ["file-downloaded", "file-edited", "file-edited"] })];
    assert.equal(metric(events, "file-downloaded").count, 1);
    assert.equal(metric(events, "file-edited").count, 1);
    assert.equal(metric(events).count, 0);
});
check("behavior totals follow network, source and entity filters across every page", () => {
    const events = Array.from({ length: 250 }, (_, i) => event(String(i), { outsideSourceIps: i % 2 ? ["8.8.8.8"] : [] }));
    const scoped = timelineEvents(events, { ...state, outsideNetworks: true, source: "provider:Microsoft 365" }, start, end);
    const report = metric(scoped);
    assert.equal(report.count, 125);
    const second = timelinePage(events, { ...state, outsideNetworks: true, behaviorIds: report.eventIds, page: 1 }, start, end);
    assert.equal(second.total, 125); assert.equal(second.events.length, 25);
    assert.equal(metric(timelineEvents(events, { ...state, entity: { type: "ips", value: "1.1.1.1" } }, start, end)).count, 0);
});
check("choosing a behavior keeps other summary counts and clearing it restores the timeline", () => {
    const events = [event("sent"), event("shared", { behaviorCategories: ["sharing"] }), event("other", { behaviorCategories: [] })];
    const selected = { ...state, behaviorIds: metric(events).eventIds };
    assert.equal(timelinePage(events, selected, start, end).total, 1);
    const scope = timelineEvents(events, { ...selected, behaviorIds: null }, start, end);
    assert.equal(metric(scope, "sharing").count, 1);
    assert.equal(timelinePage(events, state, start, end).total, 3);
});
check("the same username in different provider accounts is ambiguous until a full identity is chosen", () => {
    const events = [event("a"), event("b", { provider: "Google Workspace", account: "alex@another.example" })];
    assert(summarize(events, "alex").every(item => item.ambiguous && item.count === 0));
    assert.equal(metric(events, "email-sent", "alex@example.com").count, 1);
    assert(summarize(events.slice(0, 1), "alex", events).every(item => item.ambiguous));
});
check("File opens combines attributed Google and Microsoft evidence, deduplicates and filters to documents", () => {
    const open = (id, changes = {}) => event(id, { behaviorCategories: ["file-opened"], ...changes });
    const events = [open("google-view", { provider: "Google Workspace", title: "Drive file viewed: Project plan" }),
        open("onedrive", { title: "File accessed: Budget.xlsx", behaviorId: "access-1" }),
        open("onedrive-copy", { behaviorId: "access-1", source: "detections" }),
        open("preview", { title: "File previewed: Review.docx" }),
        open("owner-only", { account: "other@example.com" }), open("no-actor", { account: null }),
        event("download", { behaviorCategories: ["file-downloaded"] }), event("sent")];
    const result = metric(events, "file-opened");
    assert.equal(result.label, "File opens");
    assert.equal(result.count, 3); assert.equal(result.recordCount, 4);
    assert.deepEqual([...result.eventIds], ["google-view", "onedrive", "onedrive-copy", "preview"]);
    assert.equal(timelinePage(events, { ...state, behaviorIds: result.eventIds }, start, end).total, 4);
    assert.equal(metric(timelineEvents(events, { ...state, source: "provider:Google Workspace" }, start, end), "file-opened").count, 1);
});
check("Safe Links counts attributed click records once and filters their evidence, including blocked clicks", () => {
    const events = [event("blocked", { behaviorCategories: ["safe-links-clicked"], behaviorId: "click-1", outsideSourceIps: ["8.8.8.8"] }),
        event("duplicate", { behaviorCategories: ["safe-links-clicked"], behaviorId: "click-1", source: "detections" }),
        event("override", { behaviorCategories: ["safe-links-clicked"], behaviorId: "click-2" }),
        event("unattributed", { behaviorCategories: ["safe-links-clicked"], account: null }), event("mail")];
    const result = metric(events, "safe-links-clicked");
    assert.equal(result.label, "Safe Links clicks");
    assert.equal(result.count, 2); assert.equal(result.recordCount, 3);
    assert.deepEqual([...result.eventIds], ["blocked", "duplicate", "override"]);
    assert.equal(timelinePage(events, { ...state, behaviorIds: result.eventIds }, start, end).total, 3);
    assert.equal(metric(timelineEvents(events, { ...state, outsideNetworks: true }, start, end), "safe-links-clicked").count, 1);
    assert.equal(metric(events).count, 1);
});
check("Authentications includes every reported outcome but excludes other activity and other actors", () => {
    const attempts = ["Succeeded", "Unsuccessful", "Pending", "Unknown", "Challenge"].map(outcome =>
        event(outcome, { isAuthentication: true, outcome, behaviorCategories: [] }));
    const events = [...attempts, event("mail"), event("logout", { isAuthentication: false }),
        event("title-only", { title: "Sign-in" }), event("snapshot", { isAuthentication: true, isSnapshot: true }),
        event("other-user", { isAuthentication: true, account: "other@example.com" })];
    const result = metric(events, "authentication");
    assert.equal(result.label, "Authentications");
    assert.equal(result.count, 5);
    assert.deepEqual([...result.eventIds], attempts.map(item => item.id));
    assert.deepEqual(timelinePage(events, { ...state, behaviorIds: result.eventIds }, start, end).events.map(item => item.id), attempts.map(item => item.id));
});
check("authentication counts use native sign-in and Google activity IDs while preserving every evidence record", () => {
    const native = "ABCDEF01-2345-6789-ABCD-0123456789AB";
    const auth = (id, changes) => event(id, { isAuthentication: true, behaviorCategories: [], ...changes });
    const events = [auth("entra", { signInId: native }), auth("entra-copy", { signInId: native.toLowerCase(), source: "detections" }),
        auth("google", { provider: "Google Workspace", behaviorId: "google-native-id" }),
        auth("google-copy", { provider: "Google Workspace", behaviorId: "google-native-id", source: "detections" }),
        auth("missing-1", { behaviorId: null }), auth("missing-2", { behaviorId: null }),
        auth("other-provider", { provider: "Google Workspace", behaviorId: native })];
    const result = metric(events, "authentication");
    assert.equal(result.count, 5); assert.equal(result.recordCount, 7); assert.equal(result.eventIds.size, 7);
});
check("authentication filtering composes with outside-network, source and entity filters across pages, then clears", () => {
    const attempts = Array.from({ length: 250 }, (_, i) => event(String(i), {
        isAuthentication: true, behaviorCategories: [], outsideSourceIps: i % 2 ? ["8.8.8.8"] : [] }));
    const events = [...attempts, event("mail", { outsideSourceIps: ["8.8.8.8"] })];
    const filters = { ...state, outsideNetworks: true, source: "provider:Microsoft 365", entity: { type: "ips", value: "205.127.85.203" } };
    const result = metric(timelineEvents(events, filters, start, end), "authentication");
    assert.equal(result.count, 125);
    const selected = timelinePage(events, { ...filters, behaviorIds: result.eventIds, page: 1 }, start, end);
    assert.equal(selected.total, 125); assert.equal(selected.events.length, 25); assert(selected.events.every(item => item.isAuthentication));
    assert.equal(timelinePage(events, filters, start, end).total, 126);
    assert.equal(timelinePage(events, state, start, end).total, 251);
});
check("merged attempts count actions once but report every original evidence record", () => {
    const native = "ABCDEF01-2345-6789-ABCD-0123456789AB";
    const signIn = event("sign-in", { isAuthentication: true, signInId: native, behaviorCategories: [] });
    const audit = event("audit", { isAuthentication: true, signInAuditId: native, behaviorCategories: [] });
    const merged = context.window.BifrostSignIns.merge([audit, signIn]);
    const report = metric(merged, "authentication");
    assert.equal(report.count, 1); assert.equal(report.recordCount, 2); assert.equal(report.eventIds.size, 1);
    assert.equal(timelinePage(merged, { ...state, behaviorIds: report.eventIds }, start, end).total, 1);
});
check("Silverfort counts request records without adding incident summaries or separate MFA responses", () => {
    const request = event("request", { provider: "Silverfort", isAuthentication: true, behaviorCategories: [] });
    const related = [event("incident", { provider: "Silverfort", isDetection: true, isAuthentication: false, behaviorCategories: [] }),
        event("mfa", { provider: "Silverfort", isAuthentication: false, behaviorCategories: [] })];
    assert.equal(metric([request, ...related], "authentication").count, 1);
    const ambiguous = event("other-domain", { provider: "Silverfort", account: "alex@other.example", isAuthentication: true });
    assert.equal(metric([request, ambiguous], "authentication").ambiguous, true);
    assert.equal(metric([request, ambiguous], "authentication", "alex@example.com").count, 1);
});
check("Web Browsing filters iboss requests across outcomes while excluding other actors and non-web records", () => {
    const web = (id, changes = {}) => event(id, { provider: "iboss", account: "alex", behaviorCategories: ["web-browsing"], ...changes });
    const events = [web("allowed"), web("blocked", { outsideSourceIps: ["8.8.8.8"] }), web("connect"),
        web("threat", { isDetection: true }), web("other", { account: "someoneelse" }),
        web("audit", { behaviorCategories: [] }), event("mail")];
    const report = metric(events, "web-browsing");
    assert.equal(report.label, "Web Browsing"); assert.equal(report.count, 4);
    assert.deepEqual([...report.eventIds], ["allowed", "blocked", "connect", "threat"]);
    assert.equal(timelinePage(events, { ...state, behaviorIds: report.eventIds }, start, end).total, 4);
    const outside = metric(timelineEvents(events, { ...state, outsideNetworks: true }, start, end), "web-browsing");
    assert.deepEqual([...outside.eventIds], ["blocked"]);
    assert.equal(timelinePage(events, { ...state, behaviorIds: report.eventIds, kind: "detections" }, start, end).total, 1);
    assert.equal(timelinePage(events, state, start, end).total, 7);
});
check("iboss bare usernames coexist with directory identities but conflicting qualified accounts stay ambiguous", () => {
    const web = account => event(account, { provider: "iboss", account, behaviorCategories: ["web-browsing"] });
    assert.equal(metric([event("mail"), web("alex")], "web-browsing").count, 1);
    const events = [web("alex@example.com"), web("alex@other.example")];
    assert.equal(metric(events, "web-browsing").ambiguous, true);
    assert.equal(metric(events, "web-browsing", "alex@example.com").count, 1);
});
console.log(checks + " user behavior checks passed.");
