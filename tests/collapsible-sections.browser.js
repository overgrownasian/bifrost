(async () => {
    "use strict";
    const results = [], api = window.BifrostCollapsible;
    const byId = id => document.getElementById(id);
    const button = id => byId(id).querySelector(".collapse-toggle");
    const collapsed = id => byId(id).classList.contains("is-collapsed");
    const hidden = id => getComputedStyle(byId(id)).display === "none";
    const settle = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    function check(value, name) {
        if (!value) throw new Error(name);
        results.push("PASS " + name);
        const item = document.createElement("li"); item.textContent = results.at(-1); byId("check-results").append(item);
    }
    try {
        check(button("parent").getAttribute("aria-expanded") === "true" && !collapsed("child"), "panels and nested sections start expanded");
        check(!byId("native").open && !byId("native").querySelector(":scope > .collapse-toggle") && !button("excluded"), "native disclosures retain their defaults and exclusions remain visible");
        check(button("parent").type === "button" && button("parent").getAttribute("aria-controls") === "parent" &&
            button("parent").getAttribute("aria-labelledby").includes("parent-title"), "controls expose state, title and target without submitting forms");
        byId("required-input").value = "Retain this value";
        const evidence = byId("evidence");
        let submits = 0; byId("fixture-form").addEventListener("submit", event => { event.preventDefault(); submits++; });
        button("child").click(); button("parent").click(); button("parent").click();
        check(collapsed("child") && hidden("evidence") && !collapsed("parent"), "reopening a parent preserves its child's collapsed state");
        button("child").click();
        check(byId("evidence") === evidence && byId("required-input").value === "Retain this value" && !byId("required-input").disabled && submits === 0,
            "collapse preserves evidence nodes, form values and handlers without disabling inputs");
        check(hidden("provider-hidden") && byId("provider-hidden").hidden && hidden("unavailable") && byId("unavailable").hidden,
            "expansion never exposes provider-hidden elements");
        byId("required-input").focus(); button("child").click();
        check(document.activeElement === button("child"), "collapsing focused content returns focus to its control");
        button("parent").click(); byId("required-input").value = ""; byId("fixture-form").checkValidity();
        check(!collapsed("parent") && !collapsed("child") && !hidden("required-input"), "invalid inputs reveal every collapsed section before browser validation");
        button("parent").click(); byId("native-input").dispatchEvent(new Event("invalid", { cancelable: true }));
        check(!collapsed("parent") && byId("native").open, "validation also opens native disclosure ancestors");
        byId("header-action").addEventListener("click", event => event.preventDefault()); byId("header-action").click();
        check(!collapsed("parent"), "header links remain independent actions");
        button("case-row").click();
        check(hidden("owner") && hidden("case-count") && button("case-row").getAttribute("aria-expanded") === "false",
            "nested heading containers collapse their sibling content as well as the outer body");
        const before = document.querySelectorAll(".collapse-toggle").length; api.init(); api.init();
        check(document.querySelectorAll(".collapse-toggle").length === before, "repeated initialization never duplicates controls");
        byId("dynamic").innerHTML = '<section id="async-panel"><h3 id="async-title">Loaded evidence</h3><p id="async-body">First response</p></section>';
        await settle();
        check(!!button("async-panel"), "asynchronous fragments receive collapse controls");
        button("async-panel").click();
        byId("dynamic").innerHTML = '<section id="async-panel"><h3 id="async-title">Refreshed evidence</h3><p id="async-body">Second response</p></section>';
        await settle();
        check(collapsed("async-panel") && hidden("async-body"), "stable section identity preserves collapse state across fragment refreshes");
        const added = document.createElement("p"); added.id = "late-evidence"; added.textContent = "Later evidence"; byId("async-panel").append(added);
        await settle();
        check(hidden("late-evidence"), "new children honor an already-collapsed section");
        byId("async-title").textContent = "Changed provider title"; await settle();
        check(byId("async-panel").querySelectorAll(".collapse-toggle").length === 1 && button("async-panel").getAttribute("aria-labelledby").includes("async-title"),
            "title updates keep a single control with a current accessible name");
        location.hash = "#async-body"; await settle();
        check(!collapsed("async-panel") && !hidden("async-body"), "fragment links reveal their evidence section");
        const rules = [...document.styleSheets[0].cssRules];
        check(rules.some(rule => rule.conditionText === "screen" && rule.cssText.includes(".collapse-content-hidden")) &&
            !rules.some(rule => rule.selectorText?.includes("collapse-content-hidden")), "collapse hiding is screen-only so print retains section contents");
        byId("check-status").textContent = results.length + " checks passed";
        await fetch("/result", { method: "POST", body: JSON.stringify({ passed: true, results }) });
    } catch (error) {
        byId("check-status").textContent = "FAILED: " + error.message;
        await fetch("/result", { method: "POST", body: JSON.stringify({ passed: false, results, error: error.message }) });
    }
})();
