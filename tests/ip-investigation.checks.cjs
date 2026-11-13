const assert = require("node:assert/strict"), fs = require("node:fs"), vm = require("node:vm");
const source = fs.readFileSync("src/Bifrost/wwwroot/js/ip-investigation.js", "utf8");
function setup() {
    const nodes = new Map(), classes = new Set();
    function element(tag = "div") { return {
        tag, children: [], handlers: {}, attributes: {}, textContent: "", value: "", open: false,
        append(...children) { this.children.push(...children); }, replaceChildren() { this.children = []; },
        addEventListener(event, fn) { this.handlers[event] = fn; }, setAttribute(name, value) { this.attributes[name] = value; },
        showModal() { this.open = true; }, close() { this.open = false; this.handlers.close(); }, focus() { this.focused = true; }
    }; }
    const node = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
    const context = { window: {}, document: { getElementById: node, createElement: element,
        createTextNode: text => ({ tag: "text", textContent: text }), body: { classList: { add: value => classes.add(value), remove: value => classes.delete(value) } } } };
    vm.runInNewContext(source, context);
    return { node, classes, render(text, ips) { const result = element(); context.window.BifrostIpInvestigation.render(result, text, ips); return result; } };
}
const buttons = container => container.children.filter(child => child.tag === "button");
let checks = 0;
function check(name, run) { run(); checks++; console.log("PASS " + name); }
check("mapped IPv4 and IPv6 addresses become individual actions without changing evidence text", () => {
    const app = setup(), text = "Source 10.0.0.1:443; destination [2001:DB8::1]:80\n10.0.0.1";
    const rendered = app.render(text, ["10.0.0.1", "2001:db8::1", "10.0.0.1"]);
    assert.equal(rendered.children.map(child => child.textContent).join(""), text);
    assert.deepEqual(buttons(rendered).map(child => child.textContent), ["10.0.0.1", "2001:DB8::1", "10.0.0.1"]);
    assert(buttons(rendered).every(button => button.type === "button" && button.attributes["aria-haspopup"] === "dialog"));
});
check("IP links do not match address prefixes, hostnames or unrecognized addresses", () => {
    const rendered = setup().render("10.0.0.10 110.0.0.1 host10.0.0.1 10.0.0.1.example 2001:db8::1:2 2001:db8::10 8.8.8.8 10x0x0x1", ["10.0.0.1", "2001:db8::1"]);
    assert.equal(buttons(rendered).length, 0);
});
check("untrusted evidence remains literal text and missing IPs remain plain text", () => {
    const text = '<img src=x onerror="bad()"> 10.0.0.1';
    const rendered = setup().render(text, ["10.0.0.1"]);
    assert.equal(rendered.children[0].textContent, '<img src=x onerror="bad()"> ');
    assert.deepEqual(rendered.children.map(child => child.tag), ["text", "button", "text"]);
    assert.equal(buttons(setup().render("Not mapped", [])).length, 0);
});
check("clicking asks about the exact IP; cancel closes without submitting and restores focus", () => {
    const app = setup(), button = buttons(app.render("10.0.0.1", ["10.0.0.1"]))[0];
    button.handlers.click();
    assert.equal(app.node("ip-investigation-account").value, "10.0.0.1");
    assert.equal(app.node("ip-investigation-address").textContent, "10.0.0.1");
    assert(app.node("ip-investigation-dialog").open); assert(app.classes.has("ip-investigation-open"));
    assert.equal(app.node("ip-investigation-form").attributes["aria-busy"], undefined);
    app.node("cancel-ip-investigation").handlers.click();
    assert(!app.node("ip-investigation-dialog").open); assert.equal(app.classes.size, 0);
    assert.equal(app.node("ip-investigation-account").value, ""); assert(button.focused);
});
check("Escape can dismiss the prompt; confirmation allows one form POST and prevents duplicate submissions", () => {
    const app = setup(); let prevented = 0; const event = { preventDefault() { prevented++; } };
    app.node("ip-investigation-form").handlers.submit(event); assert.equal(prevented, 1);
    buttons(app.render("2001:db8::1", ["2001:db8::1"]))[0].handlers.click();
    app.node("ip-investigation-dialog").handlers.cancel(event); assert.equal(prevented, 1);
    app.node("ip-investigation-form").handlers.submit(event); assert.equal(prevented, 1);
    assert.equal(app.node("ip-investigation-account").value, "2001:db8::1");
    assert(app.node("confirm-ip-investigation").disabled); assert(app.node("cancel-ip-investigation").disabled);
    assert.equal(app.node("ip-investigation-form").attributes["aria-busy"], "true");
    app.node("ip-investigation-form").handlers.submit(event); assert.equal(prevented, 2);
    app.node("ip-investigation-dialog").handlers.cancel(event); assert.equal(prevented, 3);
});
console.log(checks + " IP investigation checks passed.");
