const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync("src/Bifrost/wwwroot/js/sign-in-modal.js", "utf8");
const timeSource = fs.readFileSync("src/Bifrost/wwwroot/js/time-range.js", "utf8");

function setup() {
    const nodes = new Map(), timers = new Map();
    let nextTimer = 0, respond, submitted;
    const node = id => {
        if (!nodes.has(id)) nodes.set(id, {
            value: "", dataset: {}, textContent: "", hidden: false, disabled: false, handlers: {},
            classList: { add() {}, remove() {}, toggle() {} },
            addEventListener(event, callback) { this.handlers[event] = callback; },
            setAttribute() {}, removeAttribute() {}, reportValidity: () => true, setCustomValidity(value) { this.validationMessage = value; },
            replaceChildren(...items) { this.children = items; this.value = items[0]?.value || ""; },
            querySelector: selector => node(selector.includes("option") ? "custom-option" : "refresh"), focus() {}
        });
        return nodes.get(id);
    };
    node("investigation-data").textContent = JSON.stringify({ events: [], networkPolicyVersion: "test-version" });
    node("graph-signins").dataset.timeoutMs = "150000";
    node("graph-account").value = "alex@example.com";
    node("graph-hours").dataset.hours = "168";
    vm.runInNewContext(timeSource + "\n" + source, {
        document: { getElementById: node, body: { classList: { remove() {} } } },
        window: { BifrostSignInPatterns: {}, BifrostSignIns: {} },
        AbortController, Intl, Date, FormData: class { constructor() { this.fields = {}; } set(k, v) { this.fields[k] = v; } },
        Option: function(text, value) { return { textContent: text, value: String(value) }; },
        ResizeObserver: class { observe() {} },
        setTimeout: (callback, ms) => { const id = ++nextTimer; timers.set(id, { callback, ms }); return id; },
        clearTimeout: id => timers.delete(id),
        fetch: (_url, options) => new Promise((resolve, reject) => {
            submitted = options.body.fields;
            respond = result => resolve({ ok: true, headers: { get: () => "application/json" }, json: async () => result });
            options.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
        })
    });
    return { node, timers, submitted: () => submitted, submit: () => node("graph-signins").handlers.submit({ preventDefault() {} }),
        respond: result => respond(result), fire: ms => {
            const [id, timer] = [...timers].find(([, timer]) => timer.ms === ms);
            timers.delete(id); timer.callback();
        } };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
(async () => {
    const delayed = setup(); delayed.submit();
    assert(delayed.node("refresh").disabled);
    assert(delayed.timers.size === 2 && [...delayed.timers.values()].some(timer => timer.ms === 150000));
    delayed.fire(15000);
    assert.match(delayed.node("graph-status").textContent, /Still loading/);
    assert(delayed.node("sign-in-results").hidden);
    console.log("PASS slow Graph queries retain a loading state instead of failing at the former request limit");
    delayed.respond({ networkPolicyVersion: "test-version", events: [], warnings: ["Graph page timed out."] }); await settle();
    assert.match(delayed.node("graph-status").textContent, /Could not load sign-ins/);
    assert(!delayed.node("refresh").disabled && delayed.timers.size === 0);
    console.log("PASS completed requests clear loading timers and restore controls without replacing an error with zero results");

    const timedOut = setup(); timedOut.submit(); timedOut.fire(150000); await settle();
    assert.match(timedOut.node("graph-status").textContent, /took too long/);
    assert(timedOut.timers.size === 0 && !timedOut.node("graph-hours").disabled);
    console.log("PASS browser deadline reports timeout distinctly and clears the delayed loading notice");

    const canceled = setup(); canceled.submit(); canceled.node("sign-in-modal").handlers.close(); await settle();
    assert.match(canceled.node("graph-status").textContent, /Query canceled/);
    assert(canceled.timers.size === 0 && !canceled.node("graph-account").disabled);
    console.log("PASS closing the modal aborts a pending request and prevents stale status updates");
    const custom = setup(); custom.node("graph-hours").value = "0";
    custom.node("graph-start-local").value = "2026-11-10T08:15"; custom.node("graph-end-local").value = "2026-11-10T10:45";
    custom.node("graph-hours").handlers.change(); custom.submit();
    assert.equal(custom.submitted()["Query.Start"], new Date("2026-11-10T08:15").toISOString());
    assert.equal(custom.submitted()["Query.End"], new Date("2026-11-10T10:45").toISOString());
    assert.equal(custom.node("graph-range").disabled, true);
    custom.node("sign-in-modal").handlers.close(); await settle(); assert.equal(custom.node("graph-range").disabled, false);
    console.log("PASS Graph requests use exact custom timestamps and unlock date controls after cancellation");
    console.log("5 sign-in loading checks passed.");
})().catch(error => { console.error(error); process.exitCode = 1; });
