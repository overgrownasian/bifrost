(() => {
    "use strict";
    const rows = document.getElementById("network-range-rows"), template = document.getElementById("network-range-template");
    if (!rows || !template) return;
    const add = document.getElementById("add-network-range"), status = document.getElementById("network-range-status");
    function update() {
        [...rows.children].forEach((row, index) => {
            row.querySelectorAll("[data-field]").forEach(input => {
                input.name = "NetworkRanges[" + index + "]." + input.dataset.field;
                input.id = "NetworkRanges_" + index + "__" + input.dataset.field;
                input.parentElement.querySelector("label").htmlFor = input.id;
            });
            const remove = row.querySelector(".remove-network-range");
            remove.disabled = false;
            remove.setAttribute("aria-label", "Remove range " + (index + 1));
        });
        add.disabled = rows.children.length >= 128;
    }
    add.addEventListener("click", () => {
        if (rows.children.length >= 128) return;
        const row = template.content.firstElementChild.cloneNode(true);
        rows.append(row); update();
        row.querySelector("input").focus();
        status.textContent = "Range added. Save to apply changes.";
    });
    rows.addEventListener("click", event => {
        const remove = event.target.closest(".remove-network-range");
        if (!remove) return;
        const row = remove.closest(".network-range-row"), next = row.nextElementSibling || row.previousElementSibling;
        row.remove(); update();
        (next?.querySelector("input") || add).focus();
        status.textContent = "Range removed. Save to apply changes.";
    });
    update();
})();
