(() => {
    "use strict";
    const local = "[\\p{L}\\p{N}_+'#-]+", label = "[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]*[\\p{L}\\p{N}])?";
    const addressPattern = new RegExp("^" + local + "(?:\\." + local + ")*@" + label + "(?:\\." + label + ")+$", "u");
    const valid = value => typeof value === "string" && value.length <= 254 && addressPattern.test(value);
    function matches(text) {
        const result = [];
        for (const token of text.matchAll(/[^\s<>()\[\]{},;:"\\]+/gu)) {
            const address = token[0].replace(/[.!?]+$/, "");
            if (valid(address)) result.push({ address, index: token.index });
        }
        return result;
    }
    window.BifrostEmailAddresses = { matches, valid };
    const dialog = document.getElementById("email-address-dialog");
    if (!dialog) return;
    const form = document.getElementById("email-address-form"), account = document.getElementById("email-address-account");
    const cancel = document.getElementById("cancel-email-address"), confirm = document.getElementById("confirm-email-address");
    // Keep original records, URLs, editable fields and existing controls intact.
    const excluded = 'script, style, template, textarea, input, select, option, pre, code, a, button, svg, [contenteditable], [data-no-email-links]';
    let trigger, submitting = false;
    function enhance(root) {
        if (!root.isConnected) return;
        const texts = [];
        if (root.nodeType === 3) texts.push(root);
        else {
            if (root.closest?.(excluded)) return;
            const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
            while (walker.nextNode()) texts.push(walker.currentNode);
        }
        for (const text of texts) {
            if (!text.textContent.includes("@") || !text.parentElement || text.parentElement.closest(excluded)) continue;
            const definition = text.parentElement.closest("dd");
            if (/message\s*id/i.test(definition?.previousElementSibling?.textContent || "")) continue;
            const found = matches(text.textContent);
            if (!found.length) continue;
            const fragment = document.createDocumentFragment();
            let offset = 0;
            for (const match of found) {
                const button = document.createElement("button");
                button.type = "button"; button.className = "email-address-link"; button.dataset.emailAddress = match.address;
                button.textContent = match.address;
                button.setAttribute("aria-label", "Investigate email address " + match.address);
                button.setAttribute("aria-haspopup", "dialog"); button.setAttribute("aria-controls", dialog.id);
                fragment.append(document.createTextNode(text.textContent.slice(offset, match.index)), button);
                offset = match.index + match.address.length;
            }
            fragment.append(document.createTextNode(text.textContent.slice(offset))); text.replaceWith(fragment);
        }
    }
    document.addEventListener("click", event => {
        const button = event.target.closest?.(".email-address-link");
        if (!button) return;
        event.preventDefault(); event.stopPropagation();
        if (submitting || dialog.open || !valid(button.dataset.emailAddress)) return;
        trigger = button; account.value = button.dataset.emailAddress;
        document.getElementById("email-address-preview").textContent = account.value;
        dialog.showModal(); document.body.classList.add("email-address-open");
    }, true);
    document.addEventListener("dblclick", event => {
        if (event.target.closest?.(".email-address-link")) { event.preventDefault(); event.stopPropagation(); }
    }, true);
    cancel.addEventListener("click", () => dialog.close());
    dialog.addEventListener("cancel", event => { if (submitting) event.preventDefault(); });
    dialog.addEventListener("close", () => {
        document.body.classList.remove("email-address-open"); account.value = "";
        if (trigger?.isConnected) trigger.focus({ preventScroll: true });
    });
    form.addEventListener("submit", event => {
        if (submitting || !valid(account.value)) { event.preventDefault(); return; }
        submitting = true; confirm.disabled = cancel.disabled = true;
        confirm.textContent = "Finding emails…"; form.setAttribute("aria-busy", "true");
    });
    window.addEventListener("pageshow", () => {
        submitting = false; confirm.disabled = cancel.disabled = false;
        confirm.textContent = "Yes, investigate email"; form.removeAttribute("aria-busy");
    });
    enhance(document.body);
    const pending = new Set();
    let scheduled = false;
    new MutationObserver(changes => {
        for (const change of changes) {
            if (change.type === "characterData") pending.add(change.target);
            else for (const node of change.addedNodes) if (node.nodeType === 1 || node.nodeType === 3) pending.add(node);
        }
        if (scheduled || !pending.size) return;
        scheduled = true;
        requestAnimationFrame(() => {
            scheduled = false;
            const roots = [...pending]; pending.clear(); roots.forEach(enhance);
        });
    }).observe(document.body, { childList: true, characterData: true, subtree: true });
})();
