(() => {
    "use strict";
    const columns = [
        ["time", "Date"], ["user", "User"], ["username", "Username"], ["application", "Application"],
        ["status", "Status"], ["code", "Sign-in error code"], ["ip", "IP address"], ["location", "Location"],
        ["client", "Client app"], ["os", "Operating system"], ["browser", "Device browser"]
    ];
    function status(value) {
        switch (value?.toLowerCase()) {
            case "succeeded": case "success": case "allow": case "allowed": return "Success";
            case "unsuccessful": case "failed": case "failure": case "deny": case "denied": return "Failure";
            case "authorization pending": return "Pending";
            case "not reported": case undefined: case "": return "Unknown";
            default: return value;
        }
    }
    function prepare(events, account) {
        // Filter before merging so Graph enrichment cannot enter this Adlumin-only view.
        const adlumin = events.flatMap(event => event.sourceRecords || [event]).filter(event => event.source !== "microsoft_graph");
        const authentication = window.BifrostUserBehavior.summarize(adlumin, account).find(item => item.key === "authentication");
        const matching = adlumin.filter(event => authentication.eventIds.has(event.id));
        const rows = window.BifrostSignIns.merge(matching).map(event => {
            const originals = event.sourceRecords || [event];
            const fact = (...labels) => {
                for (const label of labels) for (const record of originals) {
                    const value = record.facts?.find(item => item.label === label)?.value;
                    if (value && !["Not reported", "Name not reported", "Not mapped"].includes(value)) return value;
                }
                return "";
            };
            const time = Date.parse(event.timestamp);
            return { event, time: Number.isFinite(time) ? time : null,
                user: fact("User display name"), username: event.account,
                application: fact("Application", "Destination service", "Protocol / application"),
                status: status(fact("Sign-in result", "Reported outcome", "Request result")), code: fact("Error code"),
                ip: [...new Set(originals.flatMap(record => record.sourceIps || record.authenticationIps || []))].join(", "),
                location: fact("Reported location") || [fact("City (reported)"), fact("Country (reported)")].filter(Boolean).join(", ") ||
                    [fact("Google network region"), fact("Google network country")].filter(Boolean).join(", "),
                client: fact("Client"), os: fact("Operating system"), browser: fact("Browser") };
        });
        return { rows, ambiguous: authentication.ambiguous, recordCount: matching.length };
    }
    function sortRows(rows, key, descending) {
        return [...rows].sort((a, b) => {
            const left = a[key], right = b[key];
            const missingLeft = left === "" || left == null, missingRight = right === "" || right == null;
            if (missingLeft || missingRight) return Number(missingLeft) - Number(missingRight);
            const comparison = key === "time" ? left - right : String(left).localeCompare(String(right), undefined, { numeric: true, sensitivity: "base" });
            return (descending ? -comparison : comparison) || (b.time || 0) - (a.time || 0) || a.event.id.localeCompare(b.event.id);
        });
    }
    function bind(investigation, inspect) {
        const panel = document.getElementById("user-sign-in-logs");
        if (!panel) return;
        const $ = id => document.getElementById("user-sign-in-" + id);
        let report = prepare(investigation.events, investigation.account);
        const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
        const formatter = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone: zone });
        const node = (tag, text) => { const element = document.createElement(tag); if (text !== undefined) element.textContent = text; return element; };
        let key = "time", descending = true, page = 0;
        const size = 100, heads = new Map();
        $("count").textContent = report.rows.length.toLocaleString();
        $("scope").textContent = (investigation.warnings.length ? "Partial evidence. " : "") +
            "Sign-ins for this account from loaded Adlumin evidence. Times in " + zone + ". Timeline filters do not change these logs. Select a record to go to its timeline entry. — means not reported.";
        if (report.ambiguous) $("empty").textContent = "Multiple actor identities match this username. Search by full email to see that account's sign-in logs.";
        for (const [column, label] of columns) {
            const th = node("th"), button = node("button", label);
            th.scope = "col"; button.type = "button";
            button.addEventListener("click", () => { descending = key === column ? !descending : column === "time"; key = column; page = 0; render(); });
            th.append(button); $("columns").append(th); heads.set(column, th);
            const option = node("option", label); option.value = column; $("sort").append(option);
        }
        const statusClass = row => row.status === "Success" ? "signin-success" : /failure|blocked|expired/i.test(row.status) ? "signin-failure" : "signin-unknown";
        const date = row => row.time === null ? "—" : formatter.format(row.time);
        function selection(row, text, className) {
            const button = node("button", text); button.type = "button"; button.className = className;
            button.setAttribute("aria-label", "Go to sign-in timeline entry " + date(row) + ", " + row.application + ", " + row.status);
            button.title = window.BifrostSignIns.sourceLabel(row.event) + " / " + (row.event.provider || "Authentication");
            return button;
        }
        function compactRecord(row) {
            const item = node("li"), card = node("div"), button = selection(row, undefined, "user-sign-in-record-select");
            card.className = "user-sign-in-record";
            const header = node("span"), outcome = node("span", row.status);
            header.className = "user-sign-in-record-heading"; outcome.className = statusClass(row);
            header.append(node("strong", row.application || "Application not reported"), outcome);
            const time = node("span", date(row)); time.className = "user-sign-in-record-time";
            const identity = node("span", [row.user, row.username].filter(Boolean).join(" / ") || "—"); identity.className = "user-sign-in-record-identity";
            const facts = node("span"); facts.className = "user-sign-in-record-facts";
            for (const [label, value] of [["IP address", row.ip], ["Location", row.location], ["Client app", row.client],
                ["Device", [row.os, row.browser].filter(Boolean).join(" / ")]]) {
                const field = node("span"), caption = node("span", label);
                caption.className = "user-sign-in-record-label"; field.append(caption, node("span", value || "—")); facts.append(field);
            }
            const code = node("span", "Error code: " + (row.code || "—")); code.className = "user-sign-in-record-code";
            button.append(header, time); card.append(button, identity, facts, code);
            card.addEventListener("click", () => inspect(row.event)); item.append(card); return item;
        }
        function render() {
            const sorted = sortRows(report.rows, key, descending);
            const pages = Math.max(1, Math.ceil(sorted.length / size));
            page = Math.min(pages - 1, Math.max(0, page));
            for (const [column, th] of heads) th.setAttribute("aria-sort", key === column ? descending ? "descending" : "ascending" : "none");
            $("sort").value = key;
            $("direction").textContent = descending ? "Descending ↓" : "Ascending ↑";
            $("direction").setAttribute("aria-label", "Sort " + (descending ? "ascending" : "descending"));
            const visible = sorted.slice(page * size, (page + 1) * size);
            const rows = visible.map(row => {
                const tr = node("tr");
                for (const [column] of columns) {
                    const value = column === "time" ? date(row) : row[column] || "—";
                    const td = node("td"); td.title = value;
                    if (column === "time") {
                        td.append(selection(row, value, "user-sign-in-select"));
                    } else td.textContent = value;
                    if (column === "status") td.className = statusClass(row);
                    tr.append(td);
                }
                tr.addEventListener("click", () => inspect(row.event));
                return tr;
            });
            $("rows").replaceChildren(...rows); $("scroll").scrollTop = 0;
            $("records").replaceChildren(...visible.map(compactRecord)); $("records").scrollTop = 0;
            $("compact").hidden = rows.length === 0;
            $("empty").hidden = rows.length > 0; $("scroll").hidden = rows.length === 0;
            $("status").textContent = sorted.length ? "Showing " + (page * size + 1) + "–" + (page * size + rows.length) + " of " + sorted.length + " sign-ins / " + report.recordCount + " original logs" : "0 sign-ins";
            $("pagination").hidden = pages <= 1; $("previous").disabled = page === 0; $("next").disabled = page === pages - 1;
        }
        $("sort").addEventListener("change", () => { key = $("sort").value; descending = key === "time"; page = 0; render(); });
        $("direction").addEventListener("click", () => { descending = !descending; page = 0; render(); });
        $("previous").addEventListener("click", () => { page--; render(); });
        $("next").addEventListener("click", () => { page++; render(); });
        panel.addEventListener("toggle", () => { if (panel.open) render(); });
        if (panel.open) render();
        return { update(value) {
            investigation = value; report = prepare(value.events, value.account);
            $("count").textContent = report.rows.length.toLocaleString();
            if (panel.open) render();
        } };
    }
    window.BifrostUserSignInLogs = { prepare, sortRows, bind };
})();
