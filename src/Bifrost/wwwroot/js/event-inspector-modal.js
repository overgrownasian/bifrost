(() => {
    "use strict";
    function bind(selectEvent) {
        const dialog = document.getElementById("event-inspector-dialog");
        if (!dialog) return;
        const content = document.getElementById("inspector-content"), opener = document.getElementById("open-event-inspector");
        const body = document.getElementById("event-inspector-dialog-body"), home = content.parentElement;
        const placeholder = document.createComment("Event inspector location");
        let trigger, scrollTop;
        function open(button) {
            if (dialog.open || content.hidden) return;
            trigger = button; scrollTop = home.scrollTop;
            // Move the original controls so their handlers, selected log and raw-record tab stay intact.
            content.before(placeholder); body.append(content);
            content.classList.remove("collapse-content-hidden");
            document.body.classList.add("event-inspector-open");
            dialog.showModal(); body.scrollTop = 0;
        }
        document.getElementById("event-list").addEventListener("dblclick", event => {
            const row = event.target.closest(".event-row");
            if (row && selectEvent(row.dataset.eventId)) open(row);
        });
        opener.addEventListener("click", () => open(opener));
        document.getElementById("close-event-inspector").addEventListener("click", () => dialog.close());
        dialog.addEventListener("close", () => {
            placeholder.replaceWith(content);
            content.classList.toggle("collapse-content-hidden", home.classList.contains("is-collapsed"));
            document.body.classList.remove("event-inspector-open");
            home.scrollTop = scrollTop;
            if (trigger?.isConnected) trigger.focus({ preventScroll: true });
        });
    }
    window.BifrostEventInspectorModal = { bind };
})();
