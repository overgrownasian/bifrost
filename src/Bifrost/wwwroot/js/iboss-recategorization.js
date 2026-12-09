(() => {
    "use strict";
    const dialog = document.getElementById("iboss-recategorization-dialog");
    if (!dialog) return;
    const form = document.getElementById("iboss-recategorization-form"), choice = document.getElementById("iboss-recategorization-url");
    const button = document.getElementById("recategorize-selected-url"), submit = document.getElementById("submit-iboss-recategorization");
    const close = document.getElementById("close-iboss-recategorization"), status = document.getElementById("iboss-recategorization-status");
    let targets = JSON.parse(document.getElementById("iboss-recategorization-targets").textContent), selected = [], busy = false, opener;
    function open(urls, origin) {
        if (!urls.length || busy) return;
        opener = origin; choice.replaceChildren(...urls.map(url => new Option(url, url)));
        status.textContent = ""; submit.disabled = false; submit.textContent = "Submit to iboss";
        document.getElementById("iboss-recategorization-note").value = "";
        dialog.showModal(); document.getElementById("iboss-recategorization-email").focus();
    }
    button.addEventListener("click", () => open(selected, button));
    close.addEventListener("click", () => { if (!busy) dialog.close(); });
    dialog.addEventListener("cancel", event => { if (busy) event.preventDefault(); });
    dialog.addEventListener("close", () => opener?.focus({ preventScroll: true }));
    form.addEventListener("submit", async event => {
        event.preventDefault(); if (busy || !form.reportValidity()) return;
        const body = new FormData(form); busy = true; submit.disabled = true; close.disabled = true;
        form.setAttribute("aria-busy", "true"); status.textContent = "Submitting to iboss…";
        try {
            const response = await fetch(form.action, { method: "POST", body, credentials: "same-origin", headers: { Accept: "application/json" }, signal: AbortSignal.timeout(100000) });
            if (response.redirected) throw new Error("Your session expired. Sign in again before submitting.");
            const result = await response.json();
            if (!response.ok) throw new Error(result.error || "This evidence is no longer available. Refresh the investigation.");
            status.textContent = result.message; submit.textContent = "Submitted";
        } catch (error) {
            status.textContent = error instanceof SyntaxError || error.name === "TimeoutError" || error.name === "TypeError"
                ? "No confirmation was received. Check iboss before submitting again; your request may have reached it." : error.message;
            // No automatic retries for a request that might already have been submitted.
            submit.textContent = "Close and review before retrying";
        } finally { busy = false; close.disabled = false; form.removeAttribute("aria-busy"); }
    });
    window.BifrostIbossRecategorization = {
        update(value) { targets = value; },
        select(event) { selected = Object.hasOwn(targets, event.id) ? targets[event.id] : []; button.hidden = selected.length === 0; },
        destination(url) {
            if (!Object.values(targets).some(urls => urls.includes(url))) return null;
            const action = document.createElement("button"); action.type = "button"; action.className = "text-button iboss-recat-link";
            action.textContent = "Request recategorization"; action.setAttribute("aria-label", "Request iboss recategorization for " + url);
            action.setAttribute("aria-haspopup", "dialog"); action.addEventListener("click", () => open([url], action)); return action;
        }
    };
})();
