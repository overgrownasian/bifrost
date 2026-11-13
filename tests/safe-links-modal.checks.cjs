const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
const source = fs.readFileSync("src/Bifrost/wwwroot/js/safe-links-modal.js", "utf8");
const timeSource = fs.readFileSync("src/Bifrost/wwwroot/js/time-range.js", "utf8");
function setup() {
    const nodes = new Map(), timers = new Map(); let id = 0, respond, submitted;
    function element(tag = "div") { return {
        tag, textContent: "", value: "", dataset: {}, hidden: false, checked: false, disabled: false, handlers: {}, children: [],
        classList: { add() {}, remove() {}, toggle() {} },
        addEventListener(event, fn) { this.handlers[event] = fn; },
        querySelector(selector) { return node(selector.includes("NetworkPolicy") ? "version" : "refresh"); },
        setAttribute() {}, removeAttribute() {}, focus() {}, reportValidity: () => true, showModal() {},
        setCustomValidity(value) { this.validationMessage = value; },
        append(...items) { this.children.push(...items); }, add(item) { this.children.push(item); },
        replaceChildren(...items) { this.children = items; this.value = items[0]?.value || ""; }
    }; }
    const node = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
    node("safe-links-account").value = "alex@example.com"; node("safe-links-hours").dataset.hours = "24"; node("version").value = "test-version";
    vm.runInNewContext(timeSource + "\n" + source, {
        document: { getElementById: node, createElement: element, body: { classList: { add() {}, remove() {} } } },
        window: { BifrostSignIns: { networkDescription: () => "Network evidence" } }, AbortController, Intl, Date,
        FormData: class { constructor() { this.fields = {}; } set(k, v) { this.fields[k] = v; } }, Option: function(text, value) { return { textContent: text, value: String(value) }; },
        setTimeout: (fn, ms) => { timers.set(++id, { fn, ms }); return id; }, clearTimeout: id => timers.delete(id),
        fetch: (_url, opts) => new Promise((resolve, reject) => { submitted = opts.body.fields; respond = data => resolve({ ok: true, headers: { get: () => "application/json" }, json: async () => data });
            opts.signal.addEventListener("abort", () => reject(new Error("aborted"))); })
    });
    return { node, timers, submitted: () => submitted, submit: () => node("safe-links-query").handlers.submit({ preventDefault() {} }), respond: data => respond(data),
        fire(ms) { const [id, timer] = [...timers].find(([, t]) => t.ms === ms); timers.delete(id); timer.fn(); } };
}
const event = (action, outside = false) => ({ timestamp: "2026-11-12T15:00:00Z", sourceIps: [], outsideSourceIps: outside ? ["8.8.8.8"] : [], raw: { ReportId: "same", Url: '<img src=x onerror="bad()">' },
    facts: [{ label: "Action at click time", value: action }, { label: "Application", value: "Email" }, { label: "Clicked URL", value: '<img src=x onerror="bad()">' }] });
const result = events => ({ events, account: "alex@example.com", start: "2026-11-11T15:00:00Z", end: "2026-11-12T15:00:00Z", warnings: [], enrichmentWarnings: [], networkPolicyVersion: "test-version" });
const settle = () => new Promise(resolve => setImmediate(resolve));
(async () => {
    const all = setup(); all.submit(); all.respond(result([event("ClickAllowed"), event("ClickBlocked", true), event("NewAction")])); await settle();
    assert.equal(all.node("safe-links-rows").children.length, 3); assert.equal(all.node("safe-links-action").value, "");
    assert.equal(all.node("safe-links-action").children.length, 4); assert.equal(all.timers.size, 0);
    assert.equal(all.node("safe-links-rows").children[0].children[1].children[0].textContent, 'alex@example.com clicked a link to <img src=x onerror="bad()"> in an email. Sender and subject unavailable.');
    assert.equal(all.node("safe-links-rows").children[0].children[2].children[0].textContent, "Allowed");
    console.log("PASS all actions and repeated report IDs remain visible; URLs are inert text");
    all.node("safe-links-outside").checked = true; all.node("safe-links-outside").handlers.change();
    assert.equal(all.node("safe-links-rows").children.length, 1);
    all.node("safe-links-outside").checked = false; all.node("safe-links-action").value = "NewAction"; all.node("safe-links-action").handlers.change();
    assert.equal(all.node("safe-links-rows").children.length, 1);
    console.log("PASS network and action filters keep unknown actions available");
    const many = setup(); many.submit(); many.respond(result(Array.from({ length: 51 }, () => event("ClickAllowed")))); await settle();
    assert.equal(many.node("safe-links-rows").children.length, 50); assert.equal(many.node("safe-links-more").hidden, false);
    many.node("safe-links-more").handlers.click(); assert.equal(many.node("safe-links-rows").children.length, 51);
    console.log("PASS every loaded click remains reachable through Show more clicks");
    const denied = setup(); denied.submit(); denied.respond({ ...result([]), warnings: ["Grant ThreatHunting.Read.All"] }); await settle();
    assert.equal(denied.node("safe-links-results").hidden, true); assert.match(denied.node("safe-links-status").textContent, /Could not load clicks.*ThreatHunting/);
    console.log("PASS denied access is not displayed as zero clicks");
    const partial = setup(); partial.submit(); partial.respond({ ...result([event("ClickAllowed")]), warnings: ["record limit"] }); await settle();
    assert.equal(partial.node("safe-links-rows").children.length, 1); assert.match(partial.node("safe-links-status").textContent, /Partial/);
    console.log("PASS incomplete results remain visible with a warning");
    const timeout = setup(); timeout.submit(); timeout.fire(15000); assert.match(timeout.node("safe-links-status").textContent, /Still loading/);
    timeout.fire(150000); await settle(); assert.match(timeout.node("safe-links-status").textContent, /too long/); assert.equal(timeout.timers.size, 0);
    assert.equal(timeout.node("refresh").disabled, false);
    console.log("PASS slow queries, timeouts and timer cleanup are explicit");
    const canceled = setup(); canceled.submit(); canceled.node("safe-links-modal").handlers.close(); await settle();
    assert.match(canceled.node("safe-links-status").textContent, /canceled/); assert.equal(canceled.timers.size, 0);
    console.log("PASS closing the dialog cancels the request");
    const empty = setup(); empty.submit(); empty.respond(result([])); await settle(); assert.match(empty.node("safe-links-status").textContent, /does not establish/);
    console.log("PASS empty results state the coverage limit");
    const stories = setup(); stories.submit(); stories.respond(result([{ ...event("ClickAllowed"), relatedEmail: { SenderFromAddress: "sender@example.net", SenderDisplayName: "<b>Sender</b>", Subject: "Project update" } }])); await settle();
    assert.equal(stories.node("safe-links-rows").children[0].children[1].children[0].textContent,
        'alex@example.com clicked a link to <img src=x onerror="bad()"> in an email from <b>Sender</b> <sender@example.net> with subject “Project update”.');
    assert.match(stories.node("safe-links-status").textContent, /Related emails matched for 1 of 1 email click records/);
    console.log("PASS click story describes matched sender and subject as inert text");
    const missing = setup(); missing.submit(); missing.respond(result([{ ...event("ClickAllowed"), relatedEmail: { SenderMailFromAddress: "bounce@example.net" } }])); await settle();
    assert.match(missing.node("safe-links-rows").children[0].children[1].children[0].textContent, /from an unreported sender\. Subject not reported\./);
    console.log("PASS incomplete headers do not become an invented sender or subject");
    const teams = setup(); teams.submit(); const teamsEvent = event("ClickAllowed"); teamsEvent.facts[1].value = "Teams";
    teams.respond(result([teamsEvent])); await settle(); assert.match(teams.node("safe-links-rows").children[0].children[1].children[0].textContent, /in Teams\.$/);
    console.log("PASS non-email clicks are described without an email attribution");
    const query = setup(); query.submit(); const tracked = event("ClickAllowed");
    tracked.raw.Url = "https://example.test/path?tracking=long-value"; tracked.facts[2].value = tracked.raw.Url;
    query.respond(result([tracked])); await settle();
    const storyCell = query.node("safe-links-rows").children[0].children[1];
    assert.match(storyCell.children[0].textContent, /https:\/\/example\.test\/path\?…/);
    assert(storyCell.children[1].children[1].children.some(field => field.textContent === tracked.raw.Url));
    console.log("PASS tracking parameters are shortened in the story while full URL evidence remains available");
    const custom = setup(); custom.node("safe-links-hours").value = "0";
    custom.node("safe-links-start-local").value = "2026-11-10T08:15"; custom.node("safe-links-end-local").value = "2026-11-10T10:45";
    custom.node("safe-links-hours").handlers.change(); custom.submit();
    assert.equal(custom.submitted()["Query.Start"], new Date("2026-11-10T08:15").toISOString());
    assert.equal(custom.submitted()["Query.End"], new Date("2026-11-10T10:45").toISOString());
    custom.respond(result([])); await settle();
    custom.node("safe-links-end-local").value = "2026-11-10T11:00"; custom.node("safe-links-end-local").handlers.input();
    custom.node("open-safe-links").handlers.click(); assert.equal(custom.submitted()["Query.End"], new Date("2026-11-10T11:00").toISOString());
    custom.node("safe-links-modal").handlers.close(); await settle();
    console.log("PASS Safe Links uses custom bounds and reloads when a cached window changes");
    console.log("13 Safe Links modal checks passed.");
})().catch(error => { console.error(error); process.exitCode = 1; });
