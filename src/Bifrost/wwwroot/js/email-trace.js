(() => {
    "use strict";
    const form = document.getElementById("email-trace-form"); if (!form) return;
    const results = document.getElementById("email-trace-results"), status = document.getElementById("email-trace-status");
    const button = form.querySelector('button[type="submit"]'), pending = new Set();
    const time = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" });
    let loaded = false, generation = 0;
    const node = (tag, text, parent, className) => {
        const value = document.createElement(tag); if (text != null) value.textContent = text;
        if (className) value.className = className; parent?.append(value); return value;
    };
    const timestamp = value => value && !Number.isNaN(Date.parse(value)) ? time.format(new Date(value)) : "Time not reported";
    async function request(fields) {
        const controller = new AbortController(); pending.add(controller);
        const timer = setTimeout(() => controller.abort(), 125000);
        try {
            const body = new FormData(form); for (const [key, value] of Object.entries(fields)) body.set(key, value);
            const response = await fetch(form.action, { method: "POST", body, credentials: "same-origin", cache: "no-store", signal: controller.signal });
            if (response.redirected || !response.headers.get("content-type")?.includes("application/json"))
                throw Error(response.status === 404 ? "Saved evidence expired. Reload the message trace." : "Check your sign-in and retry.");
            const data = await response.json(); if (!response.ok) throw Error(data.error || "Could not load Exchange trace."); return data;
        } finally { clearTimeout(timer); pending.delete(controller); }
    }
    function render(rows) {
        results.replaceChildren();
        if (!rows.length) { node("p", "No matching Exchange trace records in this time range. This does not confirm that the message was never sent or delivered.", results, "email-scope"); return; }
        for (const row of rows) {
            const card = node("details", null, results, "email-trace-recipient");
            const summary = node("summary", null, card);
            node("strong", row.recipient, summary);
            node("span", row.status, summary, /^(failed|quarantined|filteredasspam|pending)$/i.test(row.status) ? "warning-text" : "");
            node("small", timestamp(row.received), summary);
            const facts = node("div", null, card, "email-trace-facts");
            node("p", "From: " + row.sender, facts);
            if (row.fromIp || row.toIp) node("p", "Source IP: " + (row.fromIp || "Not reported") + " · Destination IP: " + (row.toIp || "Not reported"), facts);
            if (row.size != null) node("p", "Message size: " + row.size.toLocaleString() + " bytes", facts);
            const progress = node("p", "", facts, "email-scope"); progress.setAttribute("role", "status");
            const steps = node("ol", null, facts, "email-flow-steps");
            const retry = node("button", "Retry details", facts, "secondary-button"); retry.type = "button"; retry.hidden = true;
            let done = false, busy = false;
            const current = generation;
            async function details() {
                if (busy || done) return; busy = true; retry.hidden = true; progress.textContent = "Loading processing steps…";
                try {
                    const data = await request({ TraceId: row.id, Recipient: row.recipient });
                    if (generation !== current) return;
                    steps.replaceChildren();
                    for (const step of data.steps) {
                        const item = node("li", null, steps);
                        node("strong", step.event + (step.action ? " · " + step.action : ""), item);
                        node("small", timestamp(step.timestamp), item);
                        if (step.description) node("p", step.description, item);
                        if (step.data) { const extra = node("details", null, item); node("summary", "Provider diagnostics", extra); node("pre", step.data, extra); }
                    }
                    progress.textContent = data.steps.length ? "" : "Exchange returned no processing details for this recipient."; done = true;
                } catch (error) { progress.textContent = error.name === "AbortError" ? "Detail lookup timed out. Retry to continue." : error.message; retry.hidden = false; }
                finally { busy = false; }
            }
            card.addEventListener("toggle", () => { if (card.open) details(); }); retry.addEventListener("click", details);
        }
    }
    form.addEventListener("submit", async event => {
        event.preventDefault(); if (button.disabled) return;
        generation++; for (const controller of pending) controller.abort();
        button.disabled = true; status.textContent = "Querying Exchange Online…"; results.replaceChildren();
        try {
            const data = await request({ Refresh: String(loaded) }); render(data.rows); loaded = true;
            button.textContent = "Refresh message trace";
            status.textContent = "Exchange Online · " + data.rows.length + " recipient records · checked " + timestamp(data.loadedAt) + (data.warnings.length ? ". " + data.warnings.join(" ") : "");
            status.classList.toggle("warning-text", data.warnings.length > 0);
        } catch (error) { status.textContent = error.name === "AbortError" ? "Message trace timed out. Retry or narrow the time range." : error.message; }
        finally { button.disabled = false; }
    });
    window.addEventListener("pagehide", () => { for (const controller of pending) controller.abort(); });
})();
