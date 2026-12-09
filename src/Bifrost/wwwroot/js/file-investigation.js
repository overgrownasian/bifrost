(() => {
    "use strict";
    const button = document.getElementById("investigate-selected-file");
    const form = document.getElementById("file-investigation-form");
    let targets = JSON.parse(document.getElementById("file-investigation-targets")?.textContent || "{}");
    function documentLinks(event) {
        const panel = document.getElementById("detail-document-links"), list = document.getElementById("document-link-list");
        if (!panel || !list) return;
        list.replaceChildren();
        const seen = new Set();
        for (const file of Object.hasOwn(targets, event.id) ? targets[event.id] : []) {
            if (!file.documentUrl || seen.has(file.documentUrl)) continue;
            let url;
            try { url = new URL(file.documentUrl); } catch { continue; }
            const allowed = file.provider === "Google Drive" ? ["docs.google.com", "drive.google.com"].includes(url.hostname) :
                file.provider === "Microsoft 365" && (url.hostname.endsWith(".sharepoint.com") || url.hostname === "onedrive.live.com");
            if (!allowed || url.protocol !== "https:" || url.username || url.password || url.port) continue;
            seen.add(file.documentUrl);
            const item = document.createElement("li"), link = document.createElement("a");
            const title = document.createElement("strong"), destination = document.createElement("span");
            title.textContent = "Open document: " + file.name; destination.textContent = url.href;
            link.href = url.href; link.target = "_blank"; link.rel = "noopener noreferrer"; link.className = "file-document-link";
            link.append(title, destination); item.append(link); list.append(item);
        }
        panel.hidden = !list.children.length;
    }
    window.BifrostFileInvestigation = { select: documentLinks, update(value) { targets = value; } };
    if (button && form) {
        const eventField = document.getElementById("file-investigation-event"), key = document.getElementById("file-investigation-key");
        const dialog = document.getElementById("file-investigation-dialog"), choice = document.getElementById("file-investigation-choice");
        let choices = [], busy = false;
        window.BifrostFileInvestigation = { update(value) { targets = value; }, select(event) {
            documentLinks(event);
            choices = Object.hasOwn(targets, event.id) ? targets[event.id] : [];
            eventField.value = choices.length ? event.id : ""; key.value = choices.length === 1 ? choices[0].key : "";
            button.hidden = !choices.length;
            if (choices.length > 1) { button.setAttribute("aria-haspopup", "dialog"); button.setAttribute("aria-controls", dialog.id); }
            else { button.removeAttribute("aria-haspopup"); button.removeAttribute("aria-controls"); }
            choice.replaceChildren();
            choices.forEach(file => choice.add(new Option(file.name + " / " + file.provider + " / " + (file.location || file.key.slice(0, 8)), file.key)));
            if (choices.length > 1) { choice.value = choices[0].key; key.value = choice.value; }
        } };
        choice.addEventListener("change", () => { key.value = choice.value; });
        button.addEventListener("click", () => {
            if (busy || !choices.length) return;
            if (choices.length === 1) form.requestSubmit(); else dialog.showModal();
        });
        document.getElementById("cancel-file-investigation").addEventListener("click", () => dialog.close());
        dialog.addEventListener("close", () => button.focus({ preventScroll: true }));
        form.addEventListener("submit", event => {
            if (busy || !choices.some(file => file.key === key.value) || !eventField.value) { event.preventDefault(); return; }
            busy = true; button.disabled = true; button.textContent = "Opening file…";
            form.setAttribute("aria-busy", "true");
        });
        window.addEventListener("pageshow", () => { busy = false; button.disabled = false; button.textContent = "Investigate file"; form.removeAttribute("aria-busy"); });
    }
    function bind(formId, statusId, isLogs) {
        const form = document.getElementById(formId);
        if (!form) return;
        const status = document.getElementById(statusId), button = form.querySelector("button");
        let request;
        async function load(event) {
            event?.preventDefault(); if (request) return;
            const controller = new AbortController(); request = controller;
            const timer = setTimeout(() => controller.abort("timeout"), isLogs ? 135000 : 65000);
            button.disabled = true; form.setAttribute("aria-busy", "true");
            status.textContent = isLogs ? "Loading file history across all users…" : "Checking current metadata and permissions…";
            try {
                const response = await fetch(form.action, { method: "POST", body: new FormData(form),
                    headers: { Accept: isLogs ? "application/json" : "text/html" }, signal: controller.signal });
                if (!response.ok || response.redirected) throw new Error(response.status === 404 ? "expired" : "request");
                if (isLogs) {
                    if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("request");
                    const result = await response.json(), url = new URL(result.url, location.origin);
                    if (url.origin !== location.origin || url.pathname !== "/investigate/file") throw new Error("request");
                    if (controller.signal.aborted) return;
                    if (form.dataset.autoload === "true") location.replace(url.href); else location.assign(url.href);
                } else {
                    if (!response.headers.get("content-type")?.includes("text/html")) throw new Error("request");
                    const html = await response.text();
                    if (controller.signal.aborted) return;
                    document.getElementById("file-access-content").innerHTML = html;
                    document.querySelectorAll("#file-access-content time").forEach(time => {
                        if (Number.isFinite(Date.parse(time.dateTime))) time.textContent = new Intl.DateTimeFormat(undefined,
                            { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" }).format(new Date(time.dateTime));
                    });
                    status.textContent = "Provider check finished.";
                }
            } catch (error) {
                if (controller.signal.aborted && controller.signal.reason !== "timeout") return;
                status.textContent = error.message === "expired" ? "This investigation expired. Run the search again." :
                    controller.signal.reason === "timeout" ? "The lookup timed out. Loaded evidence is still available; retry or shorten the time range." :
                    "Could not complete the lookup. Loaded evidence is still available; refresh and try again.";
            } finally { clearTimeout(timer); request = null; button.disabled = false; form.removeAttribute("aria-busy"); }
        }
        form.addEventListener("submit", load);
        window.addEventListener("pagehide", () => request?.abort("navigation"));
        if (form.dataset.autoload === "true") load();
    }
    bind("file-evidence-form", "file-evidence-status", true);
    bind("file-access-form", "file-access-status", false);
})();
