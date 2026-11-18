(() => {
    "use strict";
    const dialog = document.getElementById("email-display-name-dialog");
    if (!dialog) return;
    const form = document.getElementById("email-display-name-form");
    const account = document.getElementById("email-display-name-account");
    const preview = document.getElementById("email-display-name-value");
    const cancel = document.getElementById("cancel-display-name-investigation");
    const confirm = document.getElementById("confirm-display-name-investigation");
    let trigger, submitting = false;
    // Delegate so cards returned by a summary refresh behave like the initial evidence.
    document.addEventListener("click", event => {
        const button = event.target.closest?.(".email-display-name-card");
        if (!button || submitting || dialog.open) return;
        trigger = button;
        account.value = button.dataset.displayName;
        preview.textContent = account.value;
        dialog.showModal();
        document.body.classList.add("ip-investigation-open");
    });
    cancel.addEventListener("click", () => dialog.close());
    dialog.addEventListener("cancel", event => { if (submitting) event.preventDefault(); });
    dialog.addEventListener("close", () => {
        document.body.classList.remove("ip-investigation-open");
        const target = trigger?.isConnected ? trigger : [...document.querySelectorAll(".email-display-name-card")]
            .find(button => button.dataset.displayName === account.value);
        target?.focus({ preventScroll: true });
    });
    form.addEventListener("submit", event => {
        if (submitting || !dialog.open || !account.value) { event.preventDefault(); return; }
        submitting = true;
        confirm.disabled = cancel.disabled = true;
        confirm.textContent = "Finding emails…";
        form.setAttribute("aria-busy", "true");
    });
    window.addEventListener("pageshow", () => {
        submitting = false;
        confirm.disabled = cancel.disabled = false;
        confirm.textContent = "Investigate";
        form.removeAttribute("aria-busy");
        if (dialog.open) dialog.close();
    });
})();
