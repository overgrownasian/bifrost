(() => {
    "use strict";
    const categories = [
        { key: "request", label: "Web requests" }, { key: "click", label: "Link clicks" },
        { key: "allowed", label: "Allowed" }, { key: "blocked", label: "Blocked" },
        { key: "overridden", label: "Overrides" }, { key: "pending", label: "Pending" },
        { key: "unknown", label: "Outcome unknown" }, { key: "unattributed", label: "No user reported" }
    ];
    const account = event => event.account && event.accountLabel !== "Reporting service" ? event.account.trim() : "";
    const matches = (event, key) => key === "unattributed" ? !account(event) : event.urlActivity?.kind === key || event.urlActivity?.outcome === key;
    function summarize(events) {
        const users = new Map(), urls = new Map();
        const counts = Object.fromEntries(categories.map(category => [category.key, 0]));
        for (const event of events) {
            if (!event.urlActivity) continue;
            for (const category of categories) if (matches(event, category.key)) counts[category.key]++;
            const name = account(event), key = name.toLowerCase();
            if (!users.has(key)) users.set(key, { account: name, request: 0, click: 0, blocked: 0, total: 0, last: null });
            const user = users.get(key);
            user.total++; user[event.urlActivity.kind]++;
            if (event.urlActivity.outcome === "blocked") user.blocked++;
            if (event.timestamp && Number.isFinite(Date.parse(event.timestamp)) && (!user.last || Date.parse(event.timestamp) > Date.parse(user.last))) user.last = event.timestamp;
            for (const url of new Set(event.urlActivity.urls)) urls.set(url, (urls.get(url) || 0) + 1);
        }
        return { counts, users: [...users.values()].sort((a, b) => b.total - a.total || a.account.localeCompare(b.account)),
            urls: [...urls].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])) };
    }
    function render(report, state, formatTime, selectUser, filterCounts = report.counts) {
        document.querySelectorAll("[data-url-filter]").forEach(button => {
            const key = button.dataset.urlFilter;
            button.querySelector("strong").textContent = filterCounts[key].toLocaleString();
            button.setAttribute("aria-pressed", String(state.behavior === key));
            button.disabled = filterCounts[key] === 0 && state.behavior !== key;
        });
        document.getElementById("url-scope").textContent = report.users.filter(user => user.account).length + " users / loaded evidence";
        const body = document.getElementById("url-users"); body.replaceChildren();
        for (const user of report.users) {
            const row = document.createElement("tr"), cell = document.createElement("th"), button = document.createElement("button");
            cell.scope = "row"; button.type = "button"; button.className = "quiet-button";
            button.textContent = user.account || "No user reported";
            button.setAttribute("aria-pressed", String(user.account ? state.entity?.type === "users" && state.entity.value.toLowerCase() === user.account.toLowerCase() : state.behavior === "unattributed"));
            button.title = "Filter timeline to " + button.textContent;
            button.addEventListener("click", () => selectUser(user.account));
            if (window.BifrostEmailAddresses?.valid(user.account)) {
                const address = document.createElement("span"); address.textContent = user.account; cell.append(address);
                button.textContent = "Filter timeline"; button.setAttribute("aria-label", "Filter timeline to " + user.account);
            }
            cell.append(button); row.append(cell);
            for (const value of [user.request, user.click, user.blocked, user.last ? formatTime(user.last) : "Not reported"]) {
                const cell = document.createElement("td"); cell.textContent = value; row.append(cell);
            }
            body.append(row);
        }
        if (!report.users.length) {
            const row = document.createElement("tr"), cell = document.createElement("td");
            cell.colSpan = 5; cell.textContent = "No matching web activity in the current filters."; row.append(cell); body.append(row);
        }
        const destinations = document.getElementById("url-destinations"); destinations.replaceChildren();
        document.getElementById("url-destination-count").textContent = "Matching URLs / hosts: " + report.urls.length;
        for (const [url, count] of report.urls) {
            const entry = document.createElement("p"), text = document.createElement("span"), badge = document.createElement("small");
            text.textContent = url; badge.textContent = count + (count === 1 ? " record" : " records"); entry.append(text, badge); destinations.append(entry);
            const review = window.BifrostIbossRecategorization?.destination(url); if (review) entry.append(review);
        }
    }
    function bindPivot() {
        const form = document.getElementById("url-investigation-form"), button = document.getElementById("investigate-selected-url");
        if (!form || !button) return null;
        let targets = JSON.parse(document.getElementById("url-investigation-targets").textContent);
        const field = document.getElementById("url-investigation-account");
        let target = "", busy = false;
        button.addEventListener("click", () => { if (target && !busy) form.requestSubmit(); });
        form.addEventListener("submit", event => {
            if (!target || busy || field.value !== target) { event.preventDefault(); return; }
            busy = true; button.disabled = true; button.textContent = "Investigating URL…"; form.setAttribute("aria-busy", "true");
        });
        window.addEventListener("pageshow", () => { busy = false; button.disabled = false; button.textContent = "Investigate URL"; form.removeAttribute("aria-busy"); });
        return { update(value) { targets = value; }, select(event) {
            target = Object.hasOwn(targets, event.id) ? targets[event.id] : "";
            field.value = target; button.hidden = !target;
            button.title = target ? "Search this URL across users: " + target : "";
        } };
    }
    window.BifrostUrlInvestigation = { categories, matches, summarize, render, bindPivot };
})();
