(() => {
    "use strict";
    const format = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });
    document.querySelectorAll(".locker-time[datetime]").forEach(node => {
        const time = Date.parse(node.dateTime); if (Number.isFinite(time)) node.textContent = format.format(time);
    });
    document.getElementById("print-case")?.addEventListener("click", () => window.print());
    document.querySelectorAll("[data-locker-form]").forEach(form => form.addEventListener("submit", async event => {
        event.preventDefault(); if (form.getAttribute("aria-busy") === "true") return;
        const status = form.querySelector("[data-form-status]"), body = new FormData(form);
        if (event.submitter?.name) body.set(event.submitter.name, event.submitter.value);
        form.setAttribute("aria-busy", "true"); status.textContent = "Saving…";
        try {
            const response = await fetch(form.action, { method: "POST", body, credentials: "same-origin", redirect: "error", signal: AbortSignal.timeout(20000) });
            if (!response.headers.get("content-type")?.includes("application/json")) throw Error("Could not save. Check your connection and sign-in; your text is still here.");
            const data = await response.json(); if (!response.ok) throw Error(data.error || "Could not save these changes.");
            if (form.dataset.redirect) window.location.assign(data.url); else window.location.reload();
        } catch (error) { status.textContent = error.message; form.removeAttribute("aria-busy"); }
    }));
    document.querySelectorAll(".locker-original").forEach(details => details.addEventListener("toggle", async () => {
        if (!details.open || details.dataset.loaded) return;
        const pre = details.querySelector("pre"); details.dataset.loaded = "loading"; pre.textContent = "Loading original…";
        try {
            const response = await fetch(details.dataset.rawUrl, { credentials: "same-origin", redirect: "error", signal: AbortSignal.timeout(20000) });
            if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) throw Error();
            pre.textContent = await response.text(); details.dataset.loaded = "true";
        } catch { pre.textContent = "Could not load the original. Close and reopen to retry."; delete details.dataset.loaded; }
    }));
})();
