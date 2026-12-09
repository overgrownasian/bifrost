(() => {
    "use strict";
    const button = document.getElementById("investigate-selected-email");
    if (!button) return;
    const dialog = document.getElementById("email-investigation-dialog");
    const form = document.getElementById("email-investigation-form");
    const chooser = document.getElementById("email-investigation-target");
    const account = document.getElementById("email-investigation-account");
    const field = document.getElementById("email-investigation-field");
    const preview = document.getElementById("email-investigation-value");
    const cancel = document.getElementById("cancel-email-investigation");
    const confirm = document.getElementById("confirm-email-investigation");
    let targets = JSON.parse(document.getElementById("email-investigation-targets").textContent);
    const directForm = document.getElementById("email-investigation-direct-form");
    const directEvent = document.getElementById("email-investigation-event");
    let choices = [], submitting = false, direct = false;
    function update() {
        const target = choices[chooser.value];
        account.value = target?.value || "";
        field.value = target?.field || "";
        preview.textContent = target?.value || "";
        confirm.disabled = !target;
    }
    function select(event) {
        const target = Object.hasOwn(targets, event.id) ? targets[event.id] : null;
        choices = target?.targets || [];
        direct = !!(target?.direct && directForm);
        if (directEvent) directEvent.value = direct ? event.id : "";
        button.hidden = !direct && choices.length === 0;
        if (direct) { button.removeAttribute("aria-haspopup"); button.removeAttribute("aria-controls"); }
        else { button.setAttribute("aria-haspopup", "dialog"); button.setAttribute("aria-controls", dialog.id); }
        chooser.replaceChildren();
        choices.forEach((target, index) => chooser.add(new Option((target.field === "SenderDisplayName" ? "Sender display name" : target.field) + ": " + target.value, String(index))));
        chooser.value = choices.length ? "0" : "";
        update();
    }
    button.addEventListener("click", () => {
        if (submitting) return;
        if (direct) { directForm.requestSubmit(); return; }
        if (!choices.length) return;
        dialog.showModal(); document.body.classList.add("ip-investigation-open");
    });
    chooser.addEventListener("change", update);
    cancel.addEventListener("click", () => dialog.close());
    dialog.addEventListener("cancel", event => { if (submitting) event.preventDefault(); });
    dialog.addEventListener("close", () => {
        document.body.classList.remove("ip-investigation-open"); button.focus({ preventScroll: true });
    });
    form.addEventListener("submit", event => {
        if (submitting || !account.value || !field.value) { event.preventDefault(); return; }
        submitting = true; confirm.disabled = true; cancel.disabled = true; chooser.disabled = true;
        confirm.textContent = "Finding emails…"; form.setAttribute("aria-busy", "true");
    });
    directForm?.addEventListener("submit", event => {
        if (submitting || !direct || !directEvent.value) { event.preventDefault(); return; }
        submitting = true; button.disabled = true; button.textContent = "Opening email…"; button.setAttribute("aria-busy", "true");
    });
    window.addEventListener("pageshow", () => {
        submitting = false; button.disabled = false; button.textContent = "Investigate email"; button.removeAttribute("aria-busy");
        cancel.disabled = false; chooser.disabled = false; confirm.textContent = "Find emails"; form.removeAttribute("aria-busy"); update();
    });
    window.BifrostEmailInvestigation = { select, update(value) { targets = value; } };
})();
