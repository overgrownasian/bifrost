(() => {
    "use strict";
    const key = "bifrost.investigation-navigation";
    const text = (value, max = 254) => typeof value === "string" && value.length <= max ? value : "";
    function read() {
        try {
            const entries = JSON.parse(sessionStorage.getItem(key) || "[]");
            return Array.isArray(entries) ? entries.filter(entry => entry && entry.expires > Date.now()).slice(-10) : [];
        } catch { return []; }
    }
    function clean(state = {}) {
        if (!state || typeof state !== "object") state = {};
        return {
            kind: ["all", "activity", "detections", "snapshots"].includes(state.kind) ? state.kind : "all",
            source: text(state.source), outsideNetworks: state.outsideNetworks === true,
            searchQuery: text(state.searchQuery, 2048),
            entity: state.entity && ["ips", "devices", "users"].includes(state.entity.type) && text(state.entity.value) ? { type: state.entity.type, value: state.entity.value } : null,
            bucket: Number.isInteger(state.bucket) && state.bucket >= 0 && state.bucket < 12 ? state.bucket : null,
            page: Number.isInteger(state.page) && state.page >= 0 ? state.page : 0,
            selected: text(state.selected, 1024) || null, behavior: text(state.behavior, 80),
            expanded: state.expanded === true, detailTab: state.detailTab === "raw" ? "raw" : "evidence",
            scroll: Number.isFinite(state.scroll) && state.scroll >= 0 ? state.scroll : 0
        };
    }
    function load(id) { return clean(read().find(entry => entry.id === id)?.state); }
    function save(id, expires, state) {
        if (!id || !Number.isFinite(expires) || expires <= Date.now()) return;
        try { sessionStorage.setItem(key, JSON.stringify([...read().filter(entry => entry.id !== id), { id, expires, state: clean(state) }].slice(-10))); } catch { }
    }
    window.BifrostInvestigationNavigation = { load, save };
})();
