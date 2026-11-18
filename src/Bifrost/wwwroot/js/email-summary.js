(() => {
    "use strict";
    const form = document.getElementById("email-summary-form");
    if (!form) return;
    const content = document.getElementById("email-summary-content"), status = document.getElementById("email-summary-status");
    const button = form.querySelector('button[type="submit"]');
    let controller;
    async function load(refresh) {
        if (controller) return;
        controller = new AbortController();
        // Allow the Adlumin (90s) and Graph (120s) server budgets to finish.
        const timer = setTimeout(() => controller?.abort(), 225000);
        button.disabled = true; content.setAttribute("aria-busy", "true");
        status.textContent = "Loading email evidence and reported/clicked links. Microsoft links are enriched through Graph…";
        try {
            const body = new FormData(form); body.set("Refresh", String(refresh));
            const response = await fetch(form.action, { method: "POST", body, signal: controller.signal, credentials: "same-origin" });
            if (!response.ok || response.redirected || !response.headers.get("content-type")?.includes("text/html"))
                throw new Error(response.status === 404 ? "Saved evidence expired. Run the email search again." : "Could not load the summary. Check your session and retry.");
            // The authenticated endpoint renders Razor-encoded evidence, never provider HTML.
            content.innerHTML = await response.text();
            const formatter = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
            content.querySelectorAll("time[data-cache-time]").forEach(node => { node.textContent = formatter.format(new Date(node.dateTime)); });
            status.textContent = "Summary updated.";
        } catch (error) {
            status.textContent = error.name === "AbortError" ? "Summary lookup timed out. Loaded evidence is still shown; refresh to retry." : error.message;
        } finally {
            clearTimeout(timer); controller = null; button.disabled = false; content.removeAttribute("aria-busy");
        }
    }
    form.addEventListener("submit", event => { event.preventDefault(); load(true); });
    window.addEventListener("pagehide", () => controller?.abort());
    if (form.dataset.autoload === "true") load(false);
})();
