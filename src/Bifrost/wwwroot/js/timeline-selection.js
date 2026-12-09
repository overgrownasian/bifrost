(() => {
    "use strict";
    function bind(captures) {
        const toolbar = document.getElementById("timeline-selection"), locker = window.BifrostEvidenceLocker;
        if (!toolbar || !locker?.selectMany) return null;
        const list = document.getElementById("event-list"), selectPage = document.getElementById("select-timeline-page");
        const status = document.getElementById("timeline-selection-status"), clear = document.getElementById("clear-timeline-selection");
        const save = document.getElementById("save-timeline-selection"), selected = new Map();
        let pageEvents = [];
        const available = event => locker.references(event, captures).length > 0;
        function sync() {
            const events = [...selected.values()], originals = locker.referencesMany(events, captures);
            const pageIds = new Set(pageEvents.map(event => event.id));
            const hidden = events.filter(event => !pageIds.has(event.id)).length;
            status.textContent = events.length ? events.length + (events.length === 1 ? " event selected" : " events selected") + " / " + originals.length + " source records" +
                (hidden ? " (" + hidden + " not on this page)" : "") + (originals.length > locker.maxRecords ? ". Limit: " + locker.maxRecords + " source records; select fewer events." : "") : "No events selected";
            const availablePage = pageEvents.filter(available), onPage = availablePage.filter(event => selected.has(event.id)).length;
            selectPage.disabled = !availablePage.length;
            selectPage.checked = availablePage.length > 0 && onPage === availablePage.length;
            selectPage.indeterminate = onPage > 0 && onPage < availablePage.length;
            clear.disabled = !events.length;
            locker.selectMany(save, events, captures);
            list.querySelectorAll(".timeline-select-input").forEach(input => {
                input.checked = selected.has(input.dataset.eventId);
                input.closest(".timeline-event").classList.toggle("is-selected-for-case", input.checked);
            });
        }
        selectPage.addEventListener("change", () => {
            for (const event of pageEvents.filter(available)) {
                if (selectPage.checked) selected.set(event.id, event); else selected.delete(event.id);
            }
            sync();
        });
        clear.addEventListener("click", () => { selected.clear(); sync(); });
        toolbar.hidden = false;
        return {
            update(events) {
                const byOriginal = new Map(events.flatMap(event => [[event.id, event], ...(event.sourceRecords || []).map(record => [record.id, event])]));
                const refreshed = [...selected.values()].map(event => byOriginal.get(event.id) || (event.sourceRecords || []).map(record => byOriginal.get(record.id)).find(Boolean)).filter(Boolean);
                selected.clear(); for (const event of refreshed) selected.set(event.id, event);
            },
            page(events) { pageEvents = events; sync(); },
            wrap(row, event) {
                const wrapper = document.createElement("div"), label = document.createElement("label"), input = document.createElement("input"), text = document.createElement("span");
                wrapper.className = "timeline-event"; label.className = "timeline-select"; text.className = "sr-only";
                text.textContent = "Select for case: " + event.title + (event.timestamp ? " (" + new Date(event.timestamp).toLocaleString() + ")" : "");
                input.type = "checkbox"; input.className = "timeline-select-input"; input.dataset.eventId = event.id;
                input.disabled = !available(event);
                if (input.disabled) label.title = "Original evidence is unavailable or sample data. Refresh live evidence before saving.";
                input.addEventListener("change", () => {
                    if (input.checked) selected.set(event.id, event); else selected.delete(event.id);
                    sync();
                });
                label.append(input, text); wrapper.append(label, row);
                return wrapper;
            }
        };
    }
    window.BifrostTimelineSelection = { bind };
})();
