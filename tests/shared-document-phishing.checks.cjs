const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync("src/Bifrost/wwwroot/js/shared-document-phishing.js", "utf8");
const context = { window: {}, URL };
vm.runInNewContext(source, context);
const { documentId, search } = context.window.BifrostPhishingWorkflow;
const id = "AbC_123-document";
for (const value of [id, ` https://docs.google.com/document/d/${id}/edit?usp=sharing `,
    `https://docs.google.com/spreadsheets/u/0/d/${id}/edit`, `https://docs.google.com/presentation/d/${id}/edit`,
    `https://drive.google.com/file/d/${id}/view`, `https://drive.google.com/open?id=${id}`])
    assert.equal(documentId(value), id);
for (const value of ["", "report.pdf", "x".repeat(257), `http://docs.google.com/document/d/${id}/edit`,
    `https://docs.google.com.attacker.test/document/d/${id}`, `https://docs.google.com@attacker.test/document/d/${id}`,
    `https://user@docs.google.com/document/d/${id}`, `https://docs.google.com:8443/document/d/${id}`,
    `https://docs.google.com/forms/d/e/${id}/viewform`, `https://drive.google.com/open?id=${id}&id=other`,
    `https://docs.google.com/document/d/${id}\n/edit`, "javascript:alert(1)"])
    assert.equal(documentId(value), null, value);
assert.equal(search("file", { document: id }).account, id);
assert.equal(search("document-web", { document: id }).kind, "URL");
assert.equal(search("email", { mailField: "Recipient", account: "user@example.org" }).account, "user@example.org");
assert.equal(search("email", { mailField: "Sender", account: "user@example.org" }).field, "mail-value");
assert.equal(search("email", { mailField: "Recipient", mailValue: "second@example.org", account: "first@example.org" }).account, "second@example.org");
assert.equal(search("email", { mailField: "Subject", mailValue: "Shared invoice" }).emailField, "Subject");
assert.equal(search("email", { mailField: "SenderDisplayName", mailValue: " Casey Sender " }).emailField, "SenderDisplayName");
assert.equal(search("email", { mailField: "SenderDisplayName", mailValue: " Casey Sender " }).account, "Casey Sender");
assert.equal(search("email", { mailField: "SenderDisplayName", account: "user@example.org" }).field, "mail-value");
assert.equal(search("destination", { destination: " https://example.net/path?x=a&y=b " }).account, "https://example.net/path?x=a&y=b");
assert.equal(search("destination", {}).field, "destination");
assert.equal(search("account", {}).field, "account");
assert.equal(search("discover", { account: "another@example.org" }).kind, "User");
assert(search("unknown", {}).error);

// Exercise submission, including exact bounds, missing inputs and unchanged workflow fields.
const elements = new Map();
for (const key of ["account", "document", "destination", "mail-field", "mail-value", "error", "search-value", "search-kind", "email-field", "start-utc", "end-utc"])
    elements.set("phishing-" + key, { value: "", focus() { this.focused = true; } });
const get = key => elements.get("phishing-" + key);
get("account").value = "user@example.org";
get("document").value = `https://docs.google.com/document/d/${id}/edit`;
get("destination").value = "https://example.net/signin?campaign=one";
get("mail-field").value = "Recipient";
const buttons = Object.entries({ email: "email", file: "file", "document-web": "url", destination: "url", discover: "user", account: "user" })
    .map(([step, kind]) => ({ disabled: true, dataset: { step, action: "/investigate/" + kind } }));
let submit, range = { start: new Date("2026-11-15T12:00:00Z"), end: new Date("2026-11-16T12:00:00Z") };
const form = { querySelectorAll: () => buttons, addEventListener(name, handler) { if (name === "submit") submit = handler; } };
elements.set("phishing-workflow", form);
vm.runInNewContext(source, { window: { BifrostTimeRange: { bind: () => ({ read: () => range }) } }, URL,
    document: { getElementById: id => elements.get(id) } });
assert(buttons.every(button => !button.disabled));
for (const button of buttons) {
    let prevented = false;
    submit({ submitter: button, preventDefault() { prevented = true; } });
    assert(!prevented);
    assert.equal(form.action, button.dataset.action);
    assert.equal(get("start-utc").value, "2026-11-15T12:00:00.000Z");
    assert.equal(get("end-utc").value, "2026-11-16T12:00:00.000Z");
    assert.equal(get("document").value, `https://docs.google.com/document/d/${id}/edit`);
}
get("destination").value = "";
let prevented = false;
submit({ submitter: buttons.find(button => button.dataset.step === "destination"), preventDefault() { prevented = true; } });
assert(prevented && !get("error").hidden && get("destination").focused);
range = null; prevented = false;
submit({ submitter: buttons[1], preventDefault() { prevented = true; } });
assert(prevented);
console.log("PASS shared-document workflow preserves document identity, separates search stages and posts fixed dates without visiting links");
