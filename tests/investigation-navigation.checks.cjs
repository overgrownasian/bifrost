const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
let stored, unavailable = false;
const context = { window: {}, Date, sessionStorage: {
    getItem() { if (unavailable) throw Error("blocked"); return stored; },
    setItem(key, value) { if (unavailable) throw Error("blocked"); stored = value; }
} };
vm.runInNewContext(fs.readFileSync("src/Bifrost/wwwroot/js/investigation-navigation.js", "utf8"), context);
const api = context.window.BifrostInvestigationNavigation;
const expires = Date.now() + 60000;
api.save("one", expires, { source: "office365", outsideNetworks: true, entity: { type: "ips", value: "8.8.8.8" },
    selected: "event-1", page: 2, behavior: "authentications", detailTab: "raw", expanded: true, scroll: 321, searchQuery: '(iboss OR "Microsoft 365") AND NOT blocked', searchMatch: () => true, events: ["SECRET EVIDENCE"] });
const restored = api.load("one");
assert.equal(restored.source, "office365"); assert.equal(restored.outsideNetworks, true);
assert.equal(restored.entity.value, "8.8.8.8"); assert.equal(restored.selected, "event-1"); assert.equal(restored.page, 2);
assert.equal(restored.detailTab, "raw"); assert.equal(restored.scroll, 321); assert.equal(restored.expanded, true);
assert.equal(restored.searchQuery, '(iboss OR "Microsoft 365") AND NOT blocked'); assert.equal(restored.searchMatch, undefined);
assert.equal(api.load("different").searchQuery, "");
assert(!stored.includes("SECRET EVIDENCE")); assert.equal(api.load("different").selected, null);
api.save("user-filter", expires, { entity: { type: "users", value: "alice@example.com" } });
assert.equal(api.load("user-filter").entity.type, "users"); assert.equal(api.load("user-filter").entity.value, "alice@example.com");
api.save("invalid-filter", expires, { entity: { type: "raw", value: "unrelated@example.com" } });
assert.equal(api.load("invalid-filter").entity, null);
for (let i = 0; i < 12; i++) api.save("entry-" + i, expires, {});
assert.equal(JSON.parse(stored).length, 10); assert.equal(api.load("one").selected, null);
stored = JSON.stringify([{ id: "old", expires: Date.now() - 1, state: { selected: "expired" } }, { id: "null", expires, state: null }]);
assert.equal(api.load("old").selected, null); assert.equal(api.load("null").selected, null);
stored = "invalid json"; assert.equal(api.load("any").page, 0);
unavailable = true; api.save("blocked", expires, {}); assert.equal(api.load("blocked").source, "");
console.log("PASS navigation restores filters/selection without evidence storage; isolates IDs, bounds retention and tolerates unavailable/malformed storage");
