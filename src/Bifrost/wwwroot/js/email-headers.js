(() => {
    "use strict";
    const dialog = document.getElementById("email-headers-dialog");
    if (!dialog) return;
    const get = id => document.getElementById("email-headers-" + id);
    const form = get("form"), text = get("text"), status = get("status"), mailbox = get("mailbox"), provider = get("provider");
    const opener = document.getElementById("open-email-headers"), copy = document.getElementById("copy-email-headers");
    const load = document.getElementById("load-email-headers"), rawTab = get("raw-tab"), parsedTab = get("parsed-tab"), frame = get("html");
    let controller, copies = [], initialized = false, contentMode = false, trigger = opener, parsed = false, analysis = null, frameReady = false;
    function updateFrame() {
        if (frameReady) frame.contentWindow.postMessage({ type: "bifrost-email-preview", html: dialog.open && contentMode && parsed ? copies[Number(get("copy").value)]?.html || "" : "" }, "*");
    }
    frame.addEventListener("load", () => { frameReady = true; updateFrame(); });
    function selectTab(value, focus = false) {
        parsed = value;
        rawTab.setAttribute("aria-selected", String(!parsed)); parsedTab.setAttribute("aria-selected", String(parsed));
        rawTab.tabIndex = parsed ? -1 : 0; parsedTab.tabIndex = parsed ? 0 : -1;
        get("raw-panel").hidden = parsed; get("parsed-panel").hidden = !parsed;
        get("copy-status").textContent = "";
        if (focus) (parsed ? parsedTab : rawTab).focus();
        showAnalysis();
    }
    for (const [tab, value] of [[rawTab, false], [parsedTab, true]]) {
        tab.addEventListener("click", () => selectTab(value));
        tab.addEventListener("keydown", event => {
            if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
            event.preventDefault(); selectTab(event.key === "Home" ? false : event.key === "End" ? true : !value, true);
        });
    }
    function showAnalysis() {
        get("parsed").hidden = contentMode;
        const html = copies[Number(get("copy").value)]?.html;
        frame.hidden = !contentMode || !html; get("html-empty").hidden = !contentMode || !!html;
        if (contentMode && parsed && html && !frame.getAttribute("src")) frame.setAttribute("src", frame.dataset.previewUrl);
        updateFrame();
        copy.disabled = !text.value || (!contentMode && parsed && !analysis?.count);
        if (contentMode || !parsed) return;
        if (analysis) window.BifrostHeaderAnalysis.render(analysis, get("parsed"));
        else get("parsed").textContent = text.value ? "This copy could not be parsed. Use Raw Headers." : "Load headers to see the parsed view.";
    }
    function options(select, entries) {
        select.replaceChildren(...entries.map(([value, label]) => {
            const option = document.createElement("option"); option.value = value; option.textContent = label; return option;
        }));
    }
    function showCopy() {
        const selected = copies[Number(get("copy").value)];
        text.value = selected?.text || ""; get("source").textContent = selected?.source || "";
        analysis = null;
        if (!contentMode && text.value) {
            try { analysis = window.BifrostHeaderAnalysis.parse(text.value); }
            catch (error) { status.textContent = error.message; }
        }
        get("parsed").replaceChildren(); showAnalysis();
        get("copy-status").textContent = "";
    }
    function showCopies(values) {
        copies = values || [];
        options(get("copy"), copies.map((item, index) => [String(index), item.source]));
        get("copy-selector").hidden = copies.length < 2;
        showCopy();
    }
    async function request(initial) {
        if (controller) return;
        const active = new AbortController(); controller = active;
        const timer = setTimeout(() => active.abort(), 65000);
        load.disabled = mailbox.disabled = provider.disabled = true;
        status.textContent = initial ? "Checking available mailbox copies…" : "Loading " + (contentMode ? "email" : "headers") + " from " + mailbox.value + "…";
        // Clear the previous copy before a different mailbox lookup so errors cannot mislabel old headers.
        showCopies([]); dialog.setAttribute("aria-busy", "true"); get("note").textContent = "";
        let autoLoad = false;
        try {
            const body = new FormData(form);
            // Disabled selectors are excluded from FormData, so set their validated values explicitly.
            if (initial) { body.delete("Mailbox"); body.delete("Provider"); }
            else { body.set("Mailbox", mailbox.value); body.set("Provider", provider.value); }
            const url = new URL(form.action); if (contentMode) url.searchParams.set("handler", "Content");
            const response = await fetch(url, { method: "POST", body, credentials: "same-origin", cache: "no-store", signal: active.signal });
            if (response.redirected || !response.headers.get("content-type")?.includes("application/json"))
                throw Error(response.status === 404 ? "Saved evidence expired. Run the email search again." : "Could not load the mailbox copy. Check your sign-in and retry.");
            const data = await response.json();
            if (!response.ok) throw Error(data.error || "Could not load the mailbox copy. Check the connection and retry.");
            if (!dialog.open || controller !== active) return;
            if (initial) {
                options(mailbox, data.mailboxes.map(value => [value, value]));
                options(provider, [...(data.microsoft ? [["microsoft", "Microsoft 365"]] : []), ...(data.google ? [["google", "Google Gmail"]] : [])]);
                if (data.preferGoogle && data.google) provider.value = "google";
                const available = data.canLookup && data.mailboxes.length > 0 && (data.microsoft || data.google);
                get("lookup").hidden = !available;
                autoLoad = available && !data.copies.length;
                initialized = true;
                status.textContent = data.copies.length || available ? "" : !data.canLookup
                    ? "Mailbox lookup needs one Internet Message-ID; a subject or network message ID is not enough."
                    : !data.mailboxes.length ? "No recipient mailboxes were recorded for this email."
                    : "Configure Microsoft Graph or a Google mail connection in Settings to load this mailbox copy.";
            } else status.textContent = contentMode ? "Email loaded." : "Headers loaded.";
            showCopies(data.copies); get("note").textContent = data.note || "";
        } catch (error) {
            if (dialog.open && controller === active) status.textContent = error.name === "AbortError" ? "Mailbox lookup timed out. Use " + (contentMode ? "Load email" : "Load headers") + " to retry." : error.message;
        } finally {
            clearTimeout(timer);
            if (controller === active) { controller = null; load.disabled = mailbox.disabled = provider.disabled = false; dialog.removeAttribute("aria-busy"); }
        }
        if (autoLoad && dialog.open) request(false);
    }
    function open(button, content) {
        const changed = contentMode !== content; contentMode = content; trigger = button;
        if (changed) { initialized = false; showCopies([]); }
        get("title").textContent = content ? "Email preview" : "Email headers";
        copy.textContent = content ? "Copy message text" : "Copy headers";
        load.textContent = content ? "Load email" : "Load headers";
        rawTab.textContent = content ? "Text email" : "Raw Headers"; parsedTab.textContent = content ? "HTML email" : "Parsed Headers";
        get("tabs").setAttribute("aria-label", content ? "Email format" : "Header view");
        selectTab(false);
        text.placeholder = content ? "Message content will appear here." : "Headers will appear here.";
        text.setAttribute("aria-label", content ? "Email message content" : "Raw message headers");
        text.wrap = content ? "soft" : "off"; dialog.classList.toggle("email-content-mode", content);
        dialog.showModal(); if (!initialized) request(true);
    }
    opener.addEventListener("click", () => open(opener, false));
    const contentOpener = document.getElementById("open-email-content");
    contentOpener.addEventListener("click", () => open(contentOpener, true));
    document.getElementById("close-email-headers").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => {
        if (controller) { initialized = false; controller.abort(); controller = null; }
        load.disabled = mailbox.disabled = provider.disabled = false; dialog.removeAttribute("aria-busy");
        if (frameReady) frame.contentWindow.postMessage({ type: "bifrost-email-preview", html: "" }, "*");
        trigger.focus();
    });
    form.addEventListener("submit", event => { event.preventDefault(); request(false); });
    get("copy").addEventListener("change", showCopy);
    for (const select of [mailbox, provider]) select.addEventListener("change", () => { showCopies([]); status.textContent = "Choose " + (contentMode ? "Load email" : "Load headers") + " to inspect this mailbox copy."; });
    async function copyHeaders() {
        const tables = !contentMode && parsed && analysis ? window.BifrostHeaderAnalysis.clipboard(analysis, get("source").textContent) : null;
        try {
            if (tables && navigator.clipboard.write && typeof ClipboardItem !== "undefined") {
                try {
                    await navigator.clipboard.write([new ClipboardItem({ "text/html": new Blob([tables.html], { type: "text/html" }), "text/plain": new Blob([tables.text], { type: "text/plain" }) })]);
                    get("copy-status").textContent = "Header tables copied. Paste into your ticket."; return;
                } catch { /* Plain-text ticket editors still receive a tab-separated table. */ }
            }
            await navigator.clipboard.writeText(tables ? tables.text : text.value);
            get("copy-status").textContent = tables ? "Header tables copied as plain text; formatted clipboard access is unavailable." : contentMode ? "Message text copied." : "Headers copied.";
        } catch {
            if (tables) {
                const selection = window.getSelection(), range = document.createRange(); range.selectNodeContents(get("parsed")); selection.removeAllRanges(); selection.addRange(range);
            } else { text.focus(); text.select(); }
            get("copy-status").textContent = "Clipboard access was blocked. Copy the selected content manually.";
        }
    }
    copy.addEventListener("click", copyHeaders);
    window.addEventListener("pagehide", () => controller?.abort());
})();
