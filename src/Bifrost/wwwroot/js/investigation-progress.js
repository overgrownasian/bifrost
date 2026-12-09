(() => {
    "use strict";
    function bind(initial, update) {
        const panel = document.getElementById("investigation-progress");
        if (!panel) return;
        let revision = Number(panel.dataset.revision), loading = initial.isLoading, stopped = false;
        const node = (tag, text, css) => { const item = document.createElement(tag); item.textContent = text; if (css) item.className = css; return item; };
        const headline = node("strong", "", "investigation-progress-title");
        function busy(value) {
            panel.dataset.loading = String(value);
            document.getElementById("event-list")?.setAttribute("aria-busy", String(value));
        }
        function render(result) {
            const sources = result.sourceStatus || [];
            const pending = sources.filter(source => ["Queued", "Loading"].includes(source.state));
            const partial = sources.some(source => source.state === "Partial") || result.warnings?.length > 0 || result.enrichmentWarnings?.length > 0;
            busy(result.isLoading);
            headline.textContent = result.isLoading
                ? pending.length && pending.every(source => source.state === "Queued") ? "Waiting for sources…"
                    : pending.length && pending.every(source => source.name === "IP enrichment") ? "Enriching IP addresses…" : "Pulling records…"
                : partial ? "Finished with partial results" : "Records loaded";
            const count = result.events?.length || 0;
            panel.replaceChildren(headline, node("span", count.toLocaleString() + (count === 1 ? " record loaded" : " records loaded"), "investigation-progress-count"));
            const details = node("div", "", "investigation-progress-sources");
            for (const source of sources) {
                const item = node("span", "", "investigation-progress-source");
                item.append(node("span", source.name, "source-name"),
                    node("span", source.state + (source.name === "IP enrichment" ? "" : " · " + source.records.toLocaleString()), source.state === "Partial" ? "warning-text" : "source-state"));
                details.append(item);
            }
            panel.append(details);
            const warnings = document.getElementById("investigation-warnings");
            warnings.replaceChildren();
            for (const [label, values] of [["Incomplete evidence", result.warnings], ["IP enrichment", result.enrichmentWarnings]])
                for (const warning of values || []) {
                    const item = document.createElement("div"); item.className = "notice warning"; item.setAttribute("role", "status");
                    item.append(node("strong", label), node("span", warning)); warnings.append(item);
                }
        }
        render(initial);
        const empty = document.getElementById("initial-empty"); if (empty && loading) empty.hidden = true;
        async function poll() {
            if (stopped || !loading) return;
            // Keep dialogs and their draft inputs stable while new evidence is arriving.
            if (document.hidden || document.querySelector("dialog[open]")) { setTimeout(poll, 2000); return; }
            try {
                const url = new URL(panel.dataset.url, location.href); url.searchParams.set("revision", revision);
                const response = await fetch(url, { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(30000) });
                if (!response.ok || response.redirected) throw new Error(response.status === 409 ? "Network settings changed. Refresh evidence." : "Evidence updates stopped. Reload this page to reconnect or refresh evidence.");
                const value = await response.json();
                if (value.result) { update(value); render(value.result); }
                revision = value.revision; loading = value.loading;
            } catch (error) {
                busy(false);
                headline.textContent = "Live updates interrupted";
                panel.append(node("span", error instanceof SyntaxError ? "Sign in again to reconnect to this investigation." : error.message, "warning-text"));
                loading = false;
            }
            if (loading) setTimeout(poll, 2000);
        }
        window.addEventListener("pagehide", () => { stopped = true; });
        if (loading) setTimeout(poll, 1000);
    }
    window.BifrostInvestigationProgress = { bind };
})();
