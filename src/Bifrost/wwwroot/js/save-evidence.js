(() => {
    "use strict";
    function references(event, captures) {
        const sources = event.sourceRecords || [event], result = [];
        for (const source of sources) {
            const capture = captures.find(capture => capture?.evidenceCaptureId && capture.events.some(record => record.id === source.id));
            if (!capture) return []; // Never silently omit an original from a merged event.
            result.push({ captureId: capture.evidenceCaptureId, eventId: source.id });
        }
        return result;
    }
    window.BifrostEvidenceLocker = { references };
    const dialog = document.getElementById("save-evidence-dialog");
    if (!dialog) return;
    const form = document.getElementById("save-evidence-form"), quick = document.getElementById("quick-case-form");
    const choice = document.getElementById("save-case-choice"), status = document.getElementById("save-evidence-status"), submit = document.getElementById("save-evidence-submit");
    const link = document.getElementById("saved-case-link");
    let trigger, loading = false, generation = 0;
    async function json(url, options = {}) {
        const response = await fetch(url, { credentials: "same-origin", redirect: "error", signal: AbortSignal.timeout(20000), ...options });
        if (!response.headers.get("content-type")?.includes("application/json")) throw Error("Could not reach the evidence locker. Refresh the page and check your sign-in.");
        const data = await response.json();
        if (!response.ok) throw Error(data.error || "The case could not be saved. Try again.");
        return data;
    }
    async function open(event, captures, button) {
        trigger = button; const current = ++generation;
        form.reset(); link.hidden = true; choice.replaceChildren(); status.textContent = "Loading cases…"; submit.disabled = true;
        quick.querySelector("[data-form-status]").textContent = "";
        form.elements.Records.value = JSON.stringify(references(event, captures));
        document.getElementById("save-evidence-description").textContent = event.title + ((event.sourceRecords?.length || 0) > 1 ? " — saves all " + event.sourceRecords.length + " source records." : "");
        dialog.showModal();
        try {
            const result = await json(form.action.replace("handler=Save", "handler=Choices"));
            if (current !== generation) return;
            for (const item of result.cases) choice.add(new Option(item.title + (item.shared ? " (shared)" : ""), item.id));
            submit.disabled = loading || !choice.options.length;
            status.textContent = choice.options.length ? "" : "Create a case below to save this record.";
        } catch (error) { if (current === generation) status.textContent = error.message; }
    }
    function select(button, event, captures) {
        const available = references(event, captures).length > 0;
        button.disabled = !available;
        button.title = available ? "Preserve this evidence in a case" : "Refresh the investigation to make its original records available for saving.";
        button.onclick = () => open(event, captures, button);
    }
    function button(event, captures) {
        const button = document.createElement("button"); button.type = "button";
        button.className = "secondary-button locker-save-action"; button.textContent = "Save to case"; select(button, event, captures); return button;
    }
    Object.assign(window.BifrostEvidenceLocker, { select, button });
    document.getElementById("close-save-evidence").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => { generation++; trigger?.focus(); });
    form.addEventListener("submit", async event => {
        event.preventDefault(); if (loading) return;
        const current = generation;
        loading = true; submit.disabled = true; status.textContent = "Saving original evidence…"; link.hidden = true;
        try {
            const data = await json(form.action, { method: "POST", body: new FormData(form) });
            if (current !== generation) return;
            status.textContent = data.added ? "Saved " + data.added + (data.added === 1 ? " record." : " records.") : "These original records are already in this case.";
            link.href = data.url; link.hidden = false;
        } catch (error) { if (current === generation) status.textContent = error.message; }
        finally { loading = false; submit.disabled = !choice.options.length; }
    });
    quick.addEventListener("submit", async event => {
        event.preventDefault(); const button = quick.querySelector('button[type="submit"]'), message = quick.querySelector("[data-form-status]");
        const current = generation;
        button.disabled = true; message.textContent = "Creating case…";
        try {
            const data = await json(quick.action, { method: "POST", body: new FormData(quick) });
            if (current !== generation) return;
            choice.add(new Option(data.title, data.id)); choice.value = data.id; submit.disabled = loading;
            message.textContent = "Private case created. Use Save to case above to add the evidence."; status.textContent = ""; quick.reset();
        } catch (error) { if (current === generation) message.textContent = error.message; }
        finally { button.disabled = false; }
    });
})();
