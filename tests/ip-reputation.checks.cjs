const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
const source = fs.readFileSync("src/Bifrost/wwwroot/js/ip-reputation.js", "utf8");
function setup() {
    const nodes = new Map(), timers = new Map(); let respond, requests = 0;
    const element = tag => ({ tag, textContent: "", children: [], handlers: {}, dataset: {}, value: "", attributes: {}, hidden: false,
        classList: { add() {}, remove() {} }, append(...children) { this.children.push(...children); }, replaceChildren(...children) { this.children = children; },
        addEventListener(name, handler) { this.handlers[name] = handler; }, setAttribute(name, value) { this.attributes[name] = value; },
        showModal() { this.open = true; }, close() { this.open = false; this.handlers.close(); }, focus() { this.focused = true; } });
    const node = id => { if (!nodes.has(id)) nodes.set(id, element("div")); return nodes.get(id); };
    node("ip-reputation-modal").dataset.configured = "true";
    const context = { window: {}, document: { getElementById: node, createElement: element, querySelectorAll: () => [], body: { classList: { add() {}, remove() {} } } },
        Intl, Date, AbortController, FormData: class {}, setTimeout: (fn, ms) => { timers.set(ms, fn); return ms; }, clearTimeout: id => timers.delete(id),
        fetch: (_url, options) => { requests++; return new Promise((resolve, reject) => { respond = result => resolve({ ok: true, headers: { get: () => "application/json" }, json: async () => result });
            options.signal.addEventListener("abort", () => reject(new Error("aborted"))); }); } };
    vm.runInNewContext(source, context);
    return { node, timers, element, api: context.window.BifrostReputation, respond: result => respond(result), requests: () => requests };
}
const text = node => [node.textContent, ...node.children.map(text)].join(" ");
const buttons = node => [...(node.tag === "button" ? [node] : []), ...node.children.flatMap(buttons)];
const investigation = { ipReputations: { "8.8.8.8": { ip: "8.8.8.8", status: "not-listed", message: "No matches does not establish safety.", canCheckAbuseIpDb: true, matches: [], checkedAt: "2026-11-13T16:00:00Z" } }, reputationFeeds: [] };
const available = { ip: "8.8.8.8", status: "available", message: "Community reports.", confidenceScore: 0, totalReports: 0, distinctReporters: 0, cached: true, checkedAt: "2026-11-13T16:00:00Z", isp: "<img src=x onerror=bad()>" };
let checks = 0;
function check(name, run) { run(); checks++; console.log("PASS " + name); }
const settle = () => new Promise(resolve => setImmediate(resolve));
(async () => {
    const app = setup(), output = app.element("div"); app.api.render(output, "8.8.8.8", investigation);
    const feeds = ["Spamhaus DROP IPv4", "Spamhaus DROP IPv6", "blocklist.de"].map(name => ({ name, status: "Current" }));
    const clear = { ...investigation, reputationFeeds: feeds };
    const entry = clear.ipReputations["8.8.8.8"];
    check("all enabled lists show clear separately and the summary agrees", () => {
        const checks = app.api.feedChecks("8.8.8.8", clear);
        assert.equal(checks.length, 3); assert(checks.every(check => check.label === "Clear" && check.tone === "clear"));
        assert.deepEqual(Array.from(checks, check => check.name), feeds.map(feed => feed.name));
        assert.equal(app.api.summary(["8.8.8.8"], clear).label, "Clear");
        const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", clear);
        const disclosure = rendered.children[0].children[0]; assert.equal(disclosure.tag, "details"); assert(!disclosure.open);
        assert.equal(disclosure.children[0].textContent, "IP Blocklists: Matched 0/3");
        const list = disclosure.children[1]; assert.equal(list.tag, "ul");
        assert(list.children.every(row => row.className === "reputation-check reputation-clear"));
    });
    const matched = { ...clear, ipReputations: { ...clear.ipReputations, "9.9.9.9": { ...entry, status: "listed", matches: [
        { source: "Spamhaus DROP IPv4", indicator: "9.9.9.0/24", stale: false }, { source: "blocklist.de", indicator: "9.9.9.9", stale: false }
    ] } } };
    check("matches highlight only matching lists and take precedence across an event's IPs", () => {
        const checks = app.api.feedChecks("9.9.9.9", matched);
        assert.deepEqual(Array.from(checks, check => check.label), ["Matched", "Clear", "Matched"]);
        assert.equal(app.api.summary(["8.8.8.8", "9.9.9.9"], matched).label, "Matched");
        const rendered = app.element("div"); app.api.render(rendered, "9.9.9.9", matched);
        assert.equal(rendered.children[0].children[0].children[1].children[0].className, "reputation-check reputation-matched");
    });
    check("unavailable lists and failed refreshes cannot produce a clear summary", () => {
        for (const status of ["Unavailable", "Refresh failed"]) {
            const partial = { ...clear, reputationFeeds: [{ ...feeds[0], status }, ...feeds.slice(1)] };
            assert.equal(app.api.feedChecks("8.8.8.8", partial)[0].label, status);
            assert.equal(app.api.feedChecks("8.8.8.8", partial)[0].tone, "incomplete");
            assert.equal(app.api.summary(["8.8.8.8"], partial).label, "Incomplete");
            const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", partial);
            assert.match(text(rendered.children[0].children[0].children[0]), /Matched 0\/3.*Incomplete/);
        }
    });
    check("list age stays in the evidence data without showing warnings or incomplete counts", () => {
        const retained = { ...clear, reputationFeeds: [{ ...feeds[0], status: "Stale" }, ...feeds.slice(1)],
            ipReputations: { "8.8.8.8": { ...entry, status: "unknown" } } };
        assert.equal(app.api.feedChecks("8.8.8.8", retained)[0].label, "Clear");
        assert.equal(app.api.summary(["8.8.8.8"], retained).label, "Clear");
        const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", retained);
        assert.match(text(rendered), /IP Blocklists: Matched 0\/3/);
        assert.doesNotMatch(text(rendered), /stale|incomplete/i);
        const summary = app.element("p"); app.api.renderSummary(summary, ["8.8.8.8"], retained);
        assert.doesNotMatch(summary.title, /stale|current enabled/i);
        assert.equal(retained.reputationFeeds[0].status, "Stale");
        assert.equal(retained.ipReputations["8.8.8.8"].status, "unknown");
        const failed = { ...retained, reputationFeeds: [{ ...retained.reputationFeeds[0], error: "Download failed." }, ...feeds.slice(1)] };
        assert.equal(app.api.feedChecks("8.8.8.8", failed)[0].label, "Refresh failed");
        assert.equal(app.api.summary(["8.8.8.8"], failed).label, "Incomplete");
    });
    check("collapsed counts use matching lists rather than indicator count and omit redundant prose", () => {
        const five = { ...matched, reputationFeeds: [...feeds, { name: "IPsum", status: "Current" }, { name: "FireHOL", status: "Current" }] };
        const info = five.ipReputations["9.9.9.9"];
        const multiple = { ...five, ipReputations: { "9.9.9.9": { ...info, matches: [...info.matches, { ...info.matches[0], indicator: "9.9.0.0/16" }] } } };
        const rendered = app.element("div"); app.api.render(rendered, "9.9.9.9", multiple);
        const disclosure = rendered.children[0].children[0];
        assert.equal(disclosure.children[0].textContent, "IP Blocklists: Matched 2/5");
        assert.equal(disclosure.children[1].children.length, 5); assert(!disclosure.open);
        assert(!text(rendered).includes(info.message)); assert(!text(rendered).includes("Local check")); assert(!text(rendered).includes("Current intelligence"));
        const privateIp = app.element("div");
        app.api.render(privateIp, "10.0.0.1", { ...five, ipReputations: { "10.0.0.1": { status: "not-public", matches: [] } } });
        assert.match(text(privateIp), /IP Blocklists: Not applicable/); assert(!text(privateIp).includes("Matched 0/"));
    });
    check("retained matches remain highlighted without an age warning", () => {
        const stale = { ...matched, reputationFeeds: feeds.map(feed => ({ ...feed, status: "Stale" })) };
        assert.equal(app.api.feedChecks("9.9.9.9", stale)[0].label, "Matched");
        assert.equal(app.api.feedChecks("9.9.9.9", stale)[0].tone, "matched");
        assert.equal(app.api.summary(["9.9.9.9", "unavailable"], stale).label, "Matched");
        assert.equal(app.api.feedChecks("9.9.9.9", { ...matched, reputationFeeds: feeds.map(feed => ({ ...feed, status: "Refresh failed" })) })[0].label, "Matched (refresh failed)");
    });
    check("private-only evidence is not applicable, while private IPs do not invalidate checked public IPs", () => {
        const mixed = { ...clear, ipReputations: { ...clear.ipReputations, "10.0.0.1": { status: "not-public", matches: [] } } };
        assert.equal(app.api.feedChecks("10.0.0.1", mixed).length, 0);
        assert.equal(app.api.summary(["10.0.0.1"], mixed).label, "Not applicable");
        assert.equal(app.api.summary(["10.0.0.1", "8.8.8.8"], mixed).label, "Clear");
        assert.equal(app.api.summary(["10.0.0.1", "missing"], mixed).label, "Incomplete");
    });
    check("missing checks, absent feeds, disabled lists and demo data never show clear", () => {
        assert.equal(app.api.summary([], clear).label, "Not checked");
        assert.equal(app.api.summary(["missing"], clear).label, "Not checked");
        assert.equal(app.api.summary(["8.8.8.8", "missing"], clear).label, "Incomplete");
        assert.equal(app.api.feedChecks("missing", clear)[0].label, "Not checked");
        assert.equal(app.api.summary(["8.8.8.8"], investigation).label, "Incomplete");
        assert.equal(app.api.summary(["8.8.8.8"], { ...clear, isDemo: true }).label, "Not checked");
        const disabled = { ipReputations: { "8.8.8.8": { status: "disabled", matches: [] } }, reputationFeeds: [] };
        assert.equal(app.api.summary(["8.8.8.8"], disabled).label, "Disabled");
    });
    check("summary changes replace the previous event's label and color", () => {
        const rendered = app.element("p");
        app.api.renderSummary(rendered, ["9.9.9.9"], matched);
        assert.equal(text(rendered).trim(), "IP Reputation Lists:  Matched");
        assert.equal(rendered.children[1].className, "reputation-matched");
        app.api.renderSummary(rendered, ["8.8.8.8"], clear);
        assert.equal(rendered.children.length, 2); assert.equal(rendered.children[1].textContent, "Clear");
        assert.equal(rendered.children[1].className, "reputation-clear");
    });
    check("custom IP network names are inert text and preserve external lookup actions", () => {
        const rendered = app.element("div");
        app.api.render(rendered, "8.8.8.8", { ...investigation, ipReputations: { "8.8.8.8": { ...investigation.ipReputations["8.8.8.8"],
            networkLabel: "<img src=x onerror=bad()>", matchedCidr: "8.8.8.0/24", isInternalNetwork: false } } });
        assert.equal(rendered.children[0].children[0].textContent, "<img src=x onerror=bad()> (External, 8.8.8.0/24)");
        assert.equal(buttons(rendered).length, 1); assert.equal(app.requests(), 0);
    });
    check("Apple relay labels coexist with network names and five blocklists without becoming a threat match", () => {
        const five = { ...clear, reputationFeeds: [...feeds, { name: "IPsum", status: "Current" }, { name: "FireHOL", status: "Current" }],
            ipDetails: { "8.8.8.8": { networkLabel: "Named network", matchedCidr: "8.8.8.0/24", privateRelay: { cidr: "8.8.8.0/24", downloadedAt: "2026-11-13T16:00:00Z", stale: false } } } };
        const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", five);
        assert.match(text(rendered), /Named network/); assert.match(text(rendered), /Apple iCloud Private Relay/);
        assert.match(text(rendered), /IP Blocklists: Matched 0\/5/); assert.equal(app.api.listed(["8.8.8.8"], five).length, 0);
        assert.equal(app.api.relayLabel({ privateRelay: { stale: true } }), "Apple iCloud Private Relay");
        assert.equal(app.api.relayLabel({ network: "Apple Inc." }), ""); assert.equal(app.requests(), 0);
    });
    check("VPN, datacenter and TweetFeed matches count by list with their classification and unknown publication date", () => {
        const names = ["IPsum", "FireHOL", "X4B VPN IPv4", "X4B VPN IPv6", "X4B Datacenter IPv4", "X4B Datacenter IPv6", "TweetFeed IPs"];
        const sources = ["X4B VPN IPv4", "X4B Datacenter IPv4", "TweetFeed IPs"];
        const ten = { ...clear, reputationFeeds: [...feeds, ...names.map(name => ({ name, status: "Current" }))],
            ipReputations: { "8.8.8.8": { ...clear.ipReputations["8.8.8.8"], status: "listed", matches: sources.map(source => ({
                source, sourceUrl: "https://example.com/", indicator: "8.8.8.0/24", publishedAt: null, downloadedAt: "2026-11-13T16:00:00Z",
                description: "Infrastructure classification, not evidence of malicious activity.", stale: false })) } } };
        const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", ten);
        assert.match(text(rendered), /IP Blocklists: Matched 3\/10/);
        assert.equal(app.api.feedChecks("8.8.8.8", ten).filter(check => check.tone === "matched").length, 3);
        assert.match(text(rendered), /Infrastructure classification/); assert.match(text(rendered), /Source published Not reported/);
        assert.equal(app.api.summary(["8.8.8.8"], ten).tone, "matched"); assert.equal(app.requests(), 0);
    });
    check("managed matches count alongside downloaded sources and use amber match styling", () => {
        const managedFeed = { id: "bifrost-managed", name: "Bifrost IP blocklist", status: "Current" };
        const managed = { ...clear, reputationFeeds: [...feeds, managedFeed], ipReputations: { "8.8.8.8": { ...entry, status: "listed",
            matches: [{ source: managedFeed.name, sourceUrl: "/Blocklist", indicator: "8.8.8.8", description: "Manually listed." }] } } };
        const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", managed);
        assert.match(text(rendered), /IP Blocklists: Matched 1\/4/);
        assert.equal(app.api.feedChecks("8.8.8.8", managed)[3].tone, "matched");
        assert.equal(app.api.summary(["8.8.8.8"], managed).tone, "matched");
        assert.equal(app.api.listed(["8.8.8.8"], managed).length, 1);
        assert.doesNotMatch(text(rendered), /downloaded|Source published/);
        const privateData = { ...managed, ipReputations: { "10.0.0.1": { ...managed.ipReputations["8.8.8.8"], publicFeedsApplicable: false, canCheckAbuseIpDb: false } } };
        const privateRendered = app.element("div"); app.api.render(privateRendered, "10.0.0.1", privateData);
        assert.match(text(privateRendered), /IP Blocklists: Matched 1\/1/);
        assert.equal(app.api.feedChecks("10.0.0.1", privateData).length, 1);
        assert.equal(buttons(privateRendered).length, 0);
        privateData.ipReputations["10.0.0.1"].matches = [];
        privateData.ipReputations["10.0.0.1"].status = "not-listed";
        assert.equal(app.api.summary(["10.0.0.1"], privateData).label, "Clear");
        privateData.reputationFeeds[3].status = "Unavailable";
        assert.equal(app.api.summary(["10.0.0.1"], privateData).label, "Incomplete");
        assert.equal(app.requests(), 0);
    });
    check("rendering local reputation never consumes AbuseIPDB quota", () => { assert.equal(app.requests(), 0); assert.match(text(output), /Cached for 12 hours/); assert.equal(buttons(output).length, 1); });
    buttons(output)[0].handlers.click(); app.respond(available); await settle();
    check("explicit lookup shows cached zero reports and treats provider strings as text", () => {
        assert.equal(app.requests(), 1); assert.equal(app.node("abuseipdb-ip").value, "8.8.8.8");
        assert.equal(app.node("abuseipdb-fields").hidden, false); assert.match(text(app.node("abuseipdb-fields")), /0 \/ 100/);
        assert.match(text(app.node("abuseipdb-fields")), /<img src=x onerror=bad\(\)>/); assert.match(app.node("abuseipdb-status").textContent, /Cached result/);
        assert.equal(app.timers.size, 0);
    });
    app.node("abuseipdb-query").handlers.submit({ preventDefault() {} }); app.respond({ status: "rate-limited", message: "Quota reached." }); await settle();
    check("quota and provider errors do not appear as zero reports", () => { assert(app.node("abuseipdb-fields").hidden); assert.equal(app.node("abuseipdb-status").textContent, "Quota reached."); });
    app.node("abuseipdb-query").handlers.submit({ preventDefault() {} }); app.node("close-ip-reputation").handlers.click(); await settle();
    check("closing cancels pending lookup, clears its timer and returns focus", () => { assert.equal(app.timers.size, 0); assert(buttons(output)[0].focused); assert.equal(app.node("abuseipdb-check").disabled, false); });
    app.node("abuseipdb-query").handlers.submit({ preventDefault() {} }); app.timers.get(20000)(); await settle();
    check("a timeout is explicit and permits a later retry", () => { assert.match(app.node("abuseipdb-status").textContent, /too long/); assert.equal(app.node("abuseipdb-check").disabled, false); });
    check("internal and demo addresses have no external lookup action", () => {
        const internal = app.element("div"), demo = app.element("div");
        app.api.render(internal, "8.8.8.8", { ...investigation, ipReputations: { "8.8.8.8": { ...investigation.ipReputations["8.8.8.8"], canCheckAbuseIpDb: false } } });
        app.api.render(demo, "203.0.113.1", { isDemo: true }); assert.equal(buttons(internal).length, 0); assert.equal(buttons(demo).length, 0);
    });
    check("matches preserve source and indicator details without age labels", () => {
        const listed = { ...investigation, ipReputations: { "8.8.8.8": { ...investigation.ipReputations["8.8.8.8"], status: "listed", matches: [
            { source: "Example source", sourceUrl: "https://example.com/", indicator: "8.8.8.0/24", description: "Network evidence", stale: true }] } } };
        const rendered = app.element("div"); app.api.render(rendered, "8.8.8.8", listed);
        assert.match(text(rendered), /Example source/); assert.match(text(rendered), /8\.8\.8\.0\/24/);
        assert.doesNotMatch(text(rendered), /stale/i);
        assert.deepEqual(Array.from(app.api.listed(["8.8.8.8", "1.1.1.1"], listed)), ["8.8.8.8"]);
    });
    console.log(checks + " IP reputation UI checks passed.");
})().catch(error => { console.error(error); process.exitCode = 1; });
