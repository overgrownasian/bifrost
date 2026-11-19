(() => {
    "use strict";
    const bar = document.getElementById("view-customization");
    if (!bar) return;
    const toggle = document.getElementById("customize-view"), reset = document.getElementById("reset-view"),
        help = document.getElementById("view-customization-help"), status = document.getElementById("view-save-status"), retry = document.getElementById("retry-view-save");
    const url = bar.dataset.endpoint + "?scope=" + encodeURIComponent(bar.dataset.scope);
    let value = { widgets: [], collapsed: {} }, loaded = false, editing = false, pending = false, saving = false, timer;
    const subscribers = new Set(), sections = new Set();
    bar.hidden = false;
    if (!document.querySelector("#investigation-dashboard [data-dashboard-widget]"))
        help.textContent = "Expand or collapse sections to set their defaults. Changes save to your account.";

    function announce(message, failed = false) {
        status.textContent = message; status.classList.toggle("warning-text", failed);
    }
    function apply() {
        for (const entry of sections) {
            if (!entry.node.isConnected) { sections.delete(entry); continue; }
            entry.apply(value.collapsed[entry.key] ?? entry.fallback);
        }
        for (const subscriber of subscribers) subscriber(value);
    }
    async function request(method, body) {
        const response = await fetch(url, { method, credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(10000),
            headers: { "Accept": "application/json", ...(body ? { "Content-Type": "application/json",
                "RequestVerificationToken": document.querySelector('#view-preferences-token input[name="__RequestVerificationToken"]').value } : {}) },
            ...(body ? { body: JSON.stringify(body) } : {}) });
        if (!response.ok || response.redirected || !response.headers.get("content-type")?.includes("application/json")) throw new Error("View preferences unavailable");
        return response.json();
    }
    async function load() {
        retry.hidden = true; announce("Loading your view…");
        try {
            value = await request("GET");
            if (!Array.isArray(value.widgets) || !value.collapsed || typeof value.collapsed !== "object") throw new Error("Invalid view");
            loaded = true; toggle.disabled = false; apply(); announce("");
        } catch { announce("Your saved view could not be loaded. Default layout shown.", true); retry.hidden = false; }
    }
    async function save() {
        clearTimeout(timer);
        if (!loaded || saving || !pending) return;
        saving = true; retry.hidden = true;
        try {
            while (pending) {
                pending = false; announce("Saving your view…");
                await request("POST", value);
            }
            announce("View saved for your account.");
        } catch { pending = true; announce("Your changes have not been saved. Choose Retry.", true); retry.hidden = false; }
        finally { saving = false; }
    }
    function changed() { pending = true; announce("Saving your view…"); clearTimeout(timer); timer = setTimeout(save, 250); }
    function setEditing(next) {
        editing = next; document.body.classList.toggle("customizing-view", next);
        toggle.textContent = next ? "Done" : "Customize view"; toggle.setAttribute("aria-pressed", String(next));
        reset.hidden = help.hidden = !next;
        window.dispatchEvent(new CustomEvent("bifrost:customize", { detail: next }));
        if (!next) save();
    }
    toggle.addEventListener("click", () => setEditing(!editing));
    reset.addEventListener("click", () => { value = { widgets: [], collapsed: {} }; apply(); changed(); });
    retry.addEventListener("click", () => loaded ? save() : load());
    window.addEventListener("beforeunload", event => { if (pending || saving) { event.preventDefault(); event.returnValue = ""; } });

    // Structural keys contain no evidence text, account names or document titles.
    function key(node, heading) {
        if (node.dataset.dashboardWidget) return "widget:" + node.dataset.dashboardWidget;
        const stableId = item => item?.id && !/^collapse-(region|title)-\d+$/.test(item.id) ? item.id : "";
        let path = node.dataset.collapseKey || stableId(heading) || stableId(node);
        if (!path) {
            const parts = [];
            for (let part = node; part && part !== document.body; part = part.parentElement) {
                const id = stableId(part);
                if (id) { parts.unshift("#" + id); break; }
                const siblings = [...(part.parentElement?.children || [])].filter(item => item.tagName === part.tagName && !item.classList.contains("collapse-heading-generated"));
                parts.unshift(part.tagName + ":" + siblings.indexOf(part));
            }
            path = parts.join("/");
        }
        let first = 2166136261, second = 5381;
        for (const character of path) { first = Math.imul(first ^ character.charCodeAt(0), 16777619); second = Math.imul(second, 33) ^ character.charCodeAt(0); }
        return "section:" + (first >>> 0).toString(16) + "-" + (second >>> 0).toString(16);
    }
    window.BifrostViewPreferences = {
        key,
        get editing() { return editing; },
        register(node, sectionKey, fallback, callback, preserveCurrent = false) {
            sections.add({ node, key: sectionKey, fallback, apply: callback });
            if (loaded && !preserveCurrent) callback(value.collapsed[sectionKey] ?? fallback);
        },
        rememberCollapsed(sectionKey, collapsed) {
            if (!loaded || !editing) return;
            value.collapsed[sectionKey] = collapsed; changed();
        },
        subscribe(callback) { subscribers.add(callback); if (loaded) callback(value); },
        saveWidgets(widgets) { if (loaded && editing) { value.widgets = widgets; changed(); } },
        announce
    };
    load();
})();
