(async () => {
    const results = [], $ = id => document.getElementById(id), fixture = window.layoutFixture;
    const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
    async function until(predicate) { for (let i = 0; i < 300; i++) { if (predicate()) return; await wait(10); } throw new Error("Timed out waiting for UI state"); }
    const slot = id => document.querySelector('.dashboard-widget[data-widget="' + id + '"]');
    const order = () => [...$("investigation-dashboard").querySelectorAll(":scope > .dashboard-widget")].map(node => node.dataset.widget);
    const key = (node, value) => node.dispatchEvent(new KeyboardEvent("keydown", { key: value, bubbles: true, cancelable: true }));
    const collapse = id => $(id).querySelector(".collapse-toggle").click();
    async function saved() { await wait(0); await until(() => $("view-save-status").textContent === "View saved for your account."); }
    function check(value, name) { if (!value) throw new Error(name); results.push("PASS " + name); const row = document.createElement("li"); row.textContent = results.at(-1); $("check-results").append(row); }
    function pointer(handle, type, x, y) {
        // Real pointer capture is exercised in the live app; synthetic DOM events have no active OS pointer.
        handle.setPointerCapture = () => {}; handle.hasPointerCapture = () => false;
        handle.dispatchEvent(new PointerEvent(type, { pointerId: 1, button: 0, clientX: x, clientY: y, bubbles: true, cancelable: true }));
    }
    try {
        await until(() => !$("customize-view").disabled);
        check(order()[0] === "inspector" && slot("inspector").style.getPropertyValue("--widget-columns") === "12" && slot("inspector").style.getPropertyValue("--widget-height") === "360px", "saved order and dimensions restore on page load");
        check($("behavior").classList.contains("is-collapsed") && $("user-sign-in-logs").open, "saved defaults apply to panels and native disclosures independently");
        check(getComputedStyle($("hidden-evidence")).display === "none", "preferences never reveal provider-hidden evidence");
        const evidence = $("original-evidence"); let inspected = 0; $("evidence-action").onclick = () => inspected++;
        $("customize-view").click(); $("reset-view").click(); await saved();
        check(order().join() === "connected-evidence,user-behavior,sign-in-logs,timeline,inspector" && !$("user-sign-in-logs").open && !$("behavior").classList.contains("is-collapsed"), "reset restores original order, natural heights and default disclosure states");
        const timeline = $("timeline"), eventList = $("fixture-events"), timelineResize = slot("timeline").querySelector(".widget-resize");
        for (let i = 0; i < 20; i++) {
            const event = document.createElement("button"); event.className = "event-row"; event.textContent = "Sign-in event " + (i + 1); eventList.append(event);
        }
        const heightOf = node => node.getBoundingClientRect().height;
        const footerFits = () => Math.abs($("fixture-timeline-foot").getBoundingClientRect().bottom - timeline.getBoundingClientRect().bottom) <= 2;
        const resizeTimeline = async height => {
            const y = 500 + height - heightOf(slot("timeline"));
            pointer(timelineResize, "pointerdown", 500, 500); pointer(timelineResize, "pointermove", 500, y); pointer(timelineResize, "pointerup", 500, y); await saved();
        };
        await resizeTimeline(1100);
        check(heightOf(eventList) > 800 && footerFits() && timeline.scrollHeight <= timeline.clientHeight + 2,
            "tall timeline widgets fill their available height with events and keep pagination inside the panel");
        const expandedHeight = heightOf(eventList);
        for (let i = 0; i < 3; i++) key(timelineResize, "ArrowLeft"); await saved();
        check(footerFits() && eventList.scrollHeight > eventList.clientHeight && timeline.scrollWidth <= timeline.clientWidth + 2,
            "narrow timeline widgets wrap controls while the event list remains scrollable");
        collapse("timeline"); await saved(); collapse("timeline"); await saved();
        check(heightOf(slot("timeline")) === 1100 && heightOf(eventList) > 530 && footerFits(),
            "reopening a resized timeline restores its content height");
        await resizeTimeline(420);
        check(heightOf(eventList) < expandedHeight && heightOf(eventList) >= 80 && footerFits() && eventList.contains($("evidence-action")),
            "shorter timelines shrink the scrolling area without losing evidence or the footer");
        const originalRows = [...eventList.children]; eventList.replaceChildren(); $("fixture-empty").hidden = false; $("fixture-pagination").hidden = true;
        check(heightOf(eventList) === 0 && $("fixture-empty").getBoundingClientRect().bottom <= $("fixture-timeline-foot").getBoundingClientRect().top + 1,
            "empty timelines show their message without an unused scrolling area");
        eventList.append(...originalRows); $("fixture-empty").hidden = true; $("fixture-pagination").hidden = false;
        key(timelineResize, "Home"); await saved();
        check(heightOf(eventList) <= 530 && fixture.saved.widgets.find(item => item.id === "timeline").height === null,
            "restoring natural height keeps the original bounded timeline layout");
        const inspectorResize = slot("inspector").querySelector(".widget-resize"), inspectorY = 500 + 1400 - heightOf(slot("inspector"));
        pointer(inspectorResize, "pointerdown", 500, 500); pointer(inspectorResize, "pointermove", 500, inspectorY); pointer(inspectorResize, "pointerup", 500, inspectorY); await saved();
        check(!slot("timeline").classList.contains("widget-sized") && heightOf(eventList) > 1000 && footerFits(),
            "a timeline with natural height fills space created by a taller neighboring inspector");
        key(inspectorResize, "Home"); await saved();
        const resize = slot("connected-evidence").querySelector(".widget-resize");
        key(resize, "ArrowDown"); await saved();
        check(Number.isInteger(fixture.saved.widgets.find(item => item.id === "connected-evidence").height), "keyboard resizing from a natural height saves whole pixels accepted by the server");
        key(resize, "Home"); await saved();
        const before = slot("connected-evidence").getBoundingClientRect(); const unit = ($("investigation-dashboard").clientWidth + 18) / 12;
        pointer(resize, "pointerdown", before.right - 5, before.bottom - 5);
        pointer(resize, "pointermove", before.right - 5 + unit * 2, before.bottom + 95);
        pointer(resize, "pointerup", before.right - 5 + unit * 2, before.bottom + 95); await saved();
        check(fixture.saved.widgets.find(item => item.id === "connected-evidence").width === 9 && fixture.saved.widgets.find(item => item.id === "connected-evidence").height >= 180, "corner dragging changes grid width and scrollable panel height and saves both");
        const height = fixture.saved.widgets.find(item => item.id === "connected-evidence").height;
        collapse("connected"); await saved();
        check(slot("connected-evidence").getBoundingClientRect().height < 100 && resize.hidden, "collapsed panels reclaim their height and hide the resize handle");
        collapse("connected"); await saved();
        check(Math.abs(slot("connected-evidence").getBoundingClientRect().height - height) < 2, "expansion restores the chosen height without discarding evidence");
        const handle = slot("timeline").querySelector(".widget-move"), target = slot("connected-evidence").getBoundingClientRect();
        pointer(handle, "pointerdown", 500, 500); pointer(handle, "pointermove", target.left + 10, target.top + 2); pointer(handle, "pointerup", target.left + 10, target.top + 2); await saved();
        check(order()[0] === "timeline" && fixture.saved.widgets[0].id === "timeline", "dragging a panel to another panel's top edge moves and persists its position");
        key(handle, "ArrowDown"); await saved();
        check(order()[0] === "connected-evidence" && document.activeElement === handle, "keyboard reordering preserves focus and saves the same layout");
        key(resize, "ArrowRight"); key(resize, "ArrowDown"); await saved();
        check(fixture.saved.widgets.find(item => item.id === "connected-evidence").width === 10, "keyboard resizing is available without a mouse");
        const previous = slot("connected-evidence").style.getPropertyValue("--widget-height");
        pointer(resize, "pointerdown", 500, 500); pointer(resize, "pointermove", 500, 600); key(resize, "Escape");
        check(slot("connected-evidence").style.getPropertyValue("--widget-height") === previous, "Escape cancels an in-progress resize");
        $("user-sign-in-logs").querySelector("summary").click(); await saved();
        check(fixture.saved.collapsed["widget:sign-in-logs"] === false, "native disclosure clicks in edit mode save an expanded default");
        collapse("nested-section"); await saved();
        check(Object.keys(fixture.saved.collapsed).some(item => item.startsWith("section:")), "nested sections can have their own defaults without storing evidence text");
        const count = fixture.requests.length;
        window.BifrostCollapsible.reveal($("native-input")); $("customize-view").click(); collapse("behavior"); await wait(400);
        check(fixture.requests.length === count, "normal toggles and programmatic reveals do not overwrite saved defaults");
        $("evidence-action").click();
        check($("original-evidence") === evidence && $("retained-input").value === "Keep me" && inspected === 1, "moving and resizing preserve original evidence nodes, inputs and event handlers");
        $("investigation-dashboard").style.width = "600px"; await until(() => $("investigation-dashboard").classList.contains("dashboard-stacked"));
        check(Math.abs(slot("connected-evidence").getBoundingClientRect().width - 600) < 2 && fixture.saved.widgets.find(item => item.id === "connected-evidence").width === 10, "narrow screens stack panels without overwriting desktop sizes");
        $("investigation-dashboard").style.width = ""; $("customize-view").click(); fixture.fail = true; key(resize, "Home");
        await until(() => !$("retry-view-save").hidden);
        check($("view-save-status").textContent.includes("not been saved"), "failed persistence stays visible and is never presented as saved");
        fixture.fail = false; $("retry-view-save").click(); await saved();
        check(fixture.saved.widgets.find(item => item.id === "connected-evidence").height === null && fixture.requests.every(item => item.headers.RequestVerificationToken === "fixture-token"), "Retry saves pending changes with antiforgery protection and Home restores natural height");
        $("reset-view").click(); await saved(); $("customize-view").click();
        $("check-status").textContent = results.length + " checks passed";
        await fixture.originalFetch("/result", { method: "POST", body: JSON.stringify({ passed: true, results }) });
    } catch (error) {
        $("check-status").textContent = "FAILED: " + error.message;
        await fixture.originalFetch("/result", { method: "POST", body: JSON.stringify({ passed: false, results, error: error.message }) });
    }
})();
