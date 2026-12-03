(() => {
    "use strict";
    const grid = document.getElementById("investigation-dashboard"), preferences = window.BifrostViewPreferences;
    if (!grid || !preferences) return;
    const panels = [...grid.querySelectorAll("[data-dashboard-widget]")];
    if (!panels.length) return;
    const defaults = { "connected-evidence": 7, "user-behavior": 5, activity: 5, "user-remediation": 12, "resource-response": 12, "sign-in-logs": 12, timeline: 7, inspector: 5 };
    const slots = [], byId = new Map();
    let gesture = null;
    function collapsed(slot) { return slot.panel.tagName === "DETAILS" ? !slot.panel.open : slot.panel.classList.contains("is-collapsed"); }
    function render(slot) {
        slot.element.style.setProperty("--widget-columns", slot.width);
        slot.element.style.setProperty("--widget-height", slot.height ? slot.height + "px" : "auto");
        slot.element.classList.toggle("widget-sized", !!slot.height);
        slot.element.classList.toggle("widget-partial-width", slot.width < 12);
        slot.element.classList.toggle("widget-collapsed", collapsed(slot));
        slot.resize.hidden = collapsed(slot);
    }
    function snapshot() {
        return [...grid.children].filter(node => node.classList.contains("dashboard-widget")).map(node => {
            const slot = byId.get(node.dataset.widget);
            return { id: slot.id, width: slot.width, height: slot.height };
        });
    }
    function persist(message) { preferences.saveWidgets(snapshot()); preferences.announce(message); }
    function button(className, text, label) {
        const node = document.createElement("button"); node.type = "button"; node.className = className;
        node.textContent = text; node.setAttribute("aria-label", label); node.title = label; return node;
    }
    function cancel() {
        if (!gesture) return;
        if (gesture.type === "resize") { gesture.slot.width = gesture.width; gesture.slot.height = gesture.height; render(gesture.slot); }
        finish();
    }
    function finish() {
        if (!gesture) return;
        if (gesture.handle.hasPointerCapture?.(gesture.pointerId)) gesture.handle.releasePointerCapture(gesture.pointerId);
        gesture.ghost?.remove();
        slots.forEach(slot => slot.element.classList.remove("widget-dragging", "widget-drop-before", "widget-drop-after"));
        document.body.classList.remove("widget-gesture"); gesture = null;
    }
    function begin(event, slot, type, handle) {
        if (!preferences.editing || event.button !== 0) return;
        event.preventDefault(); cancel();
        const rect = slot.element.getBoundingClientRect();
        gesture = { type, slot, handle, pointerId: event.pointerId, x: event.clientX, y: event.clientY,
            width: slot.width, height: slot.height, pixels: rect.height, target: null, after: false };
        handle.setPointerCapture(event.pointerId); handle.focus(); document.body.classList.add("widget-gesture");
        if (type === "move") {
            slot.element.classList.add("widget-dragging");
            gesture.ghost = document.createElement("div"); gesture.ghost.className = "widget-drag-label";
            gesture.ghost.textContent = slot.label; document.body.append(gesture.ghost);
        }
    }
    function move(event) {
        if (!gesture || event.pointerId !== gesture.pointerId) return;
        event.preventDefault(); const slot = gesture.slot;
        if (gesture.type === "resize") {
            const gap = parseFloat(getComputedStyle(grid).columnGap) || 18;
            const unit = (grid.clientWidth + gap) / 12;
            slot.width = grid.classList.contains("dashboard-stacked") ? gesture.width : Math.max(4, Math.min(12, gesture.width + Math.round((event.clientX - gesture.x) / unit)));
            slot.height = Math.max(180, Math.min(1600, Math.round((gesture.pixels + event.clientY - gesture.y) / 10) * 10));
            render(slot); return;
        }
        gesture.ghost.style.left = event.clientX + 14 + "px"; gesture.ghost.style.top = event.clientY + 14 + "px";
        slots.forEach(item => item.element.classList.remove("widget-drop-before", "widget-drop-after"));
        let nearest = null, distance = Infinity;
        for (const other of slots) {
            if (other === slot || other.element.hidden) continue;
            const rect = other.element.getBoundingClientRect();
            const dx = Math.max(rect.left - event.clientX, 0, event.clientX - rect.right), dy = Math.max(rect.top - event.clientY, 0, event.clientY - rect.bottom);
            if (dx * dx + dy * dy < distance) { distance = dx * dx + dy * dy; nearest = { slot: other, rect }; }
        }
        if (nearest) {
            gesture.target = nearest.slot;
            gesture.after = event.clientY > nearest.rect.top + nearest.rect.height / 2;
            nearest.slot.element.classList.add(gesture.after ? "widget-drop-after" : "widget-drop-before");
        }
        if (event.clientY < 70) window.scrollBy(0, -20);
        else if (event.clientY > window.innerHeight - 70) window.scrollBy(0, 20);
    }
    function end(event) {
        if (!gesture || event.pointerId !== gesture.pointerId) return;
        const { slot, type, target, after, handle } = gesture;
        if (type === "move" && target) grid.insertBefore(slot.element, after ? target.element.nextSibling : target.element);
        finish(); handle.focus(); persist(type === "move" ? slot.label + " moved." : slot.label + " resized.");
    }
    for (const panel of panels) {
        const id = panel.dataset.dashboardWidget, heading = panel.querySelector("h2");
        const label = heading?.childNodes[0]?.textContent.trim() || id;
        const element = document.createElement("div"); element.className = "dashboard-widget"; element.dataset.widget = id;
        element.hidden = !!panel.closest("[hidden]");
        const handle = button("widget-move", "⠿", "Move " + label + ". Use arrow keys to reorder.");
        const resize = button("widget-resize", "◢", "Resize " + label + ". Left/right change width; up/down change height; Home restores natural height.");
        panel.classList.add("dashboard-panel"); element.append(panel, handle, resize); grid.append(element);
        const slot = { id, label, element, panel, handle, resize, width: defaults[id], height: null };
        slots.push(slot); byId.set(id, slot); render(slot);
        handle.addEventListener("pointerdown", event => begin(event, slot, "move", handle));
        resize.addEventListener("pointerdown", event => begin(event, slot, "resize", resize));
        for (const control of [handle, resize]) {
            control.addEventListener("pointermove", move); control.addEventListener("pointerup", end);
            control.addEventListener("pointercancel", cancel);
            control.addEventListener("keydown", event => {
                if (!preferences.editing) return;
                if (event.key === "Escape") { event.preventDefault(); cancel(); return; }
                if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home"].includes(event.key)) return;
                event.preventDefault();
                if (control === handle) {
                    const order = [...grid.children].filter(node => node.classList.contains("dashboard-widget") && !node.hidden);
                    const index = order.indexOf(element), direction = ["ArrowLeft", "ArrowUp"].includes(event.key) ? -1 : 1;
                    const target = order[index + direction];
                    if (target && event.key !== "Home") grid.insertBefore(element, direction < 0 ? target : target.nextSibling);
                    handle.focus(); persist(label + " moved.");
                } else {
                    if (event.key === "Home") slot.height = null;
                    else if (["ArrowLeft", "ArrowRight"].includes(event.key)) {
                        if (!grid.classList.contains("dashboard-stacked")) slot.width = Math.max(4, Math.min(12, slot.width + (event.key === "ArrowLeft" ? -1 : 1)));
                    } else slot.height = Math.max(180, Math.min(1600, Math.round((slot.height ?? element.getBoundingClientRect().height) + (event.key === "ArrowUp" ? -40 : 40))));
                    render(slot); persist(label + " resized.");
                }
            });
        }
        new MutationObserver(() => render(slot)).observe(panel, { attributes: true, attributeFilter: ["class", "open"] });
    }
    for (const wrapper of grid.querySelectorAll(":scope > .visualizations, :scope > .evidence-workbench")) if (!wrapper.children.length) wrapper.remove();
    grid.classList.add("dashboard-grid");
    new ResizeObserver(() => grid.classList.toggle("dashboard-stacked", grid.clientWidth < 760)).observe(grid);
    preferences.subscribe(value => {
        cancel();
        const ordered = [...value.widgets.map(item => byId.get(item.id)).filter(Boolean), ...slots.filter(slot => !value.widgets.some(item => item.id === slot.id))];
        for (const slot of ordered) {
            const saved = value.widgets.find(item => item.id === slot.id);
            slot.width = saved?.width ?? defaults[slot.id]; slot.height = saved?.height ?? null;
            grid.append(slot.element); render(slot);
        }
    });
    window.addEventListener("bifrost:customize", event => { if (!event.detail) cancel(); });
})();
