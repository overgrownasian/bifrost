(() => {
    "use strict";
    const selector = "section, article, details, .panel, [data-collapsible], .phishing-steps > li";
    const preferences = window.BifrostViewPreferences;
    const headers = "header, .section-heading, .file-heading, .email-connections-heading, .blocklist-list-heading, .sign-in-section-heading, .investigation-heading, .collapse-heading";
    const records = new WeakMap(), states = new Map();
    let sequence = 0;

    function contents(region, bar) {
        const items = [];
        for (let branch = bar; branch && branch !== region; branch = branch.parentElement)
            for (const sibling of branch.parentElement.children)
                if (sibling !== branch) items.push(sibling);
        return items;
    }
    function setCollapsed(record, collapsed) {
        if (record.native) {
            record.region.open = !collapsed;
            if (record.key) states.set(record.key, collapsed);
            return;
        }
        if (collapsed && record.items.some(item => item.contains(document.activeElement))) record.button.focus();
        record.region.classList.toggle("is-collapsed", collapsed);
        for (const item of record.items) item.classList.toggle("collapse-content-hidden", collapsed);
        record.button.setAttribute("aria-expanded", String(!collapsed));
        const label = collapsed ? "Expand" : "Collapse";
        if (record.action.textContent !== label) record.action.textContent = label;
        if (record.key) states.set(record.key, collapsed);
    }
    function enhance(region) {
        if (region.closest("template, [data-no-collapse]")) return;
        let record = records.get(region);
        if (region.tagName === "DETAILS") {
            if (record) return;
            const summary = region.querySelector(":scope > summary");
            if (!summary) return;
            const key = preferences?.key(region, summary) || region.id;
            const fallback = !region.open, preserve = states.has(key);
            record = { region, key, native: true }; records.set(region, record);
            if (preserve) setCollapsed(record, states.get(key));
            preferences?.register(region, key, fallback, collapsed => setCollapsed(record, collapsed), preserve);
            let userToggle = null;
            summary.addEventListener("click", event => {
                if (event.target.closest("button, a, input, select, textarea")) return;
                userToggle = event;
                if (preferences?.editing) preferences.announce("Saving your view…");
            });
            region.addEventListener("toggle", () => {
                if (!userToggle) return;
                const event = userToggle; userToggle = null;
                if (event.defaultPrevented) return;
                states.set(key, !region.open); preferences?.rememberCollapsed(key, !region.open);
            });
            return;
        }
        if (record && region.contains(record.bar) && record.bar.contains(record.button)) {
            record.items = contents(region, record.bar);
            setCollapsed(record, region.classList.contains("is-collapsed"));
            return;
        }
        if (record) for (const item of record.items) item.classList.remove("collapse-content-hidden");
        const heading = [...region.querySelectorAll("h1, h2, h3, h4, h5, h6")]
            .find(item => item.closest(selector) === region && !item.closest("summary, .empty-state"));
        if (!heading) return;
        const key = preferences?.key(region, heading) || region.dataset.collapseKey || heading.id || region.id;
        const fallback = region.classList.contains("is-collapsed"), preserve = states.has(key);
        const number = ++sequence;
        region.id ||= "collapse-region-" + number;
        heading.id ||= "collapse-title-" + number;
        let bar = heading.closest(headers);
        if (!bar || bar === region || !region.contains(bar)) {
            bar = document.createElement("div");
            bar.className = "collapse-heading-generated";
            heading.before(bar); bar.append(heading);
        }
        bar.classList.add("collapse-heading");
        const button = document.createElement("button"), action = document.createElement("span");
        button.type = "button"; button.className = "collapse-toggle";
        action.id = "collapse-action-" + number;
        button.setAttribute("aria-labelledby", action.id + " " + heading.id);
        button.setAttribute("aria-controls", region.id);
        button.append(action); bar.append(button);
        region.classList.add("collapsible-section");
        record = { region, bar, button, action, key, items: contents(region, bar) };
        records.set(region, record);
        setCollapsed(record, states.get(key) ?? fallback);
        preferences?.register(region, key, fallback, collapsed => setCollapsed(record, collapsed), preserve);
        button.addEventListener("click", () => {
            const collapsed = button.getAttribute("aria-expanded") === "true";
            setCollapsed(record, collapsed); preferences?.rememberCollapsed(key, collapsed);
        });
    }
    function init(root = document) {
        if (root.matches?.(selector)) enhance(root);
        root.querySelectorAll(selector).forEach(enhance);
    }
    function reveal(target) {
        for (let node = target; node; node = node.parentElement) {
            const record = records.get(node);
            if (record) setCollapsed(record, false);
            if (node.tagName === "DETAILS") node.open = true;
        }
    }
    function revealFragment() {
        try {
            const target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
            if (target) { reveal(target); target.scrollIntoView(); }
        } catch { /* An invalid fragment cannot identify a section. */ }
    }
    window.BifrostCollapsible = { init, reveal };
    init(); revealFragment();
    document.addEventListener("invalid", event => reveal(event.target), true);
    window.addEventListener("hashchange", revealFragment);
    // Refresh only changed branches; large evidence lists need no full-page rescan.
    const pending = new Set();
    let scheduled = false;
    new MutationObserver(changes => {
        for (const change of changes) {
            const owner = change.target.closest?.(selector);
            if (owner) pending.add(owner);
            for (const node of change.addedNodes) if (node.nodeType === 1) pending.add(node);
        }
        if (scheduled || pending.size === 0) return;
        scheduled = true;
        requestAnimationFrame(() => {
            scheduled = false;
            const roots = [...pending]; pending.clear();
            for (const root of roots) if (root.isConnected) init(root);
        });
    }).observe(document.body, { childList: true, subtree: true });
})();
