(() => {
    "use strict";
    const dialog = document.getElementById("ip-investigation-dialog");
    if (!dialog) return;
    const form = document.getElementById("ip-investigation-form");
    const account = document.getElementById("ip-investigation-account");
    const cancel = document.getElementById("cancel-ip-investigation");
    const confirm = document.getElementById("confirm-ip-investigation");
    let trigger, submitting = false;
    function ipButton(ip) {
        const button = document.createElement("button");
        button.type = "button"; button.className = "inspector-ip"; button.textContent = ip;
        button.setAttribute("aria-label", "Investigate IP " + ip);
        button.setAttribute("aria-haspopup", "dialog");
        button.addEventListener("click", () => {
            trigger = button; account.value = ip;
            document.getElementById("ip-investigation-address").textContent = ip;
            dialog.showModal(); document.body.classList.add("ip-investigation-open");
        });
        return button;
    }
    // Link only addresses mapped from this event, never arbitrary text from its raw record.
    function render(container, text, ips) {
        container.replaceChildren();
        const patterns = [...new Set(ips)].filter(Boolean).sort((a, b) => b.length - a.length).map(ip =>
            ip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + (ip.includes(":") ? "(?![\\w.:%])" : "(?![\\w.%])"));
        let offset = 0;
        if (patterns.length) for (const match of text.matchAll(new RegExp("(?<![\\w.:%])(?:" + patterns.join("|") + ")", "gi"))) {
            container.append(document.createTextNode(text.slice(offset, match.index)), ipButton(match[0]));
            offset = match.index + match[0].length;
        }
        container.append(document.createTextNode(text.slice(offset)));
    }
    cancel.addEventListener("click", () => dialog.close());
    dialog.addEventListener("cancel", event => { if (submitting) event.preventDefault(); });
    dialog.addEventListener("close", () => {
        document.body.classList.remove("ip-investigation-open");
        account.value = ""; trigger?.focus({ preventScroll: true });
    });
    form.addEventListener("submit", event => {
        if (submitting || !account.value) { event.preventDefault(); return; }
        submitting = true; confirm.disabled = true; cancel.disabled = true;
        confirm.textContent = "Investigating…"; form.setAttribute("aria-busy", "true");
    });
    window.BifrostIpInvestigation = { render };
})();
