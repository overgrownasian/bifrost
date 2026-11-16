(() => {
    "use strict";
    const dialog = document.getElementById("sign-in-modal");
    if (!dialog) return;
    const $ = id => document.getElementById(id);
    const form = $("graph-signins"), launch = $("open-sign-ins"), refresh = form.querySelector('button[type="submit"]');
    const patterns = window.BifrostSignInPatterns, evidence = window.BifrostSignIns;
    const investigation = JSON.parse($("investigation-data").textContent);
    const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const dateFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone: zone, timeZoneName: "short" });
    const axisFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: zone, timeZoneName: "short" });
    const format = time => Number.isFinite(time) ? dateFormat.format(time) : "Time not reported";
    const selection = { outcome: "", outside: false, app: null, ip: null, bin: null };
    let report = null, loadedReport = null, ipDetails = {}, request = null, limit = 50, loadedKey = "", evidenceCapture = null;
    const timeRange = window.BifrostTimeRange.bind(form, "graph");
    $("sign-in-zone").textContent = zone;
    const element = (tag, text, className) => {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = text;
        if (className) node.className = className;
        return node;
    };
    function svg(tag, attrs) {
        const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
        for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
        return node;
    }
    function context(ip) {
        const info = ipDetails[ip];
        const provider = info?.status === "available" ? [info.network, info.asn, info.country].filter(Boolean).join(" / ") : info?.message || "Network context unavailable";
        const network = info?.networkLabel ? info.networkLabel + " (" + info.matchedCidr + ") / " + provider : provider;
        return [window.BifrostReputation?.relayLabel(info), network].filter(Boolean).join(" / ");
    }
    function clear(keepNetwork = false) {
        Object.assign(selection, { outcome: "", outside: keepNetwork && selection.outside, app: null, ip: null, bin: null });
        $("sign-in-outcome").value = "";
        $("sign-in-outside").checked = selection.outside;
        limit = 50;
    }
    function applyNetworkFilter() {
        if (!loadedReport) return;
        report = selection.outside ? patterns.summarize(loadedReport.rows.map(row => row.event), loadedReport.bins[0].start, loadedReport.bins[23].end, true) : loadedReport;
        $("sign-in-network-status").textContent = selection.outside
            ? "Showing " + report.rows.length + " of " + loadedReport.rows.length + " loaded sign-ins from outside our network."
            : "Showing all " + loadedReport.rows.length + " loaded sign-ins.";
        drawOverview(); renderList();
    }
    function drawOverview() {
        const counts = $("sign-in-counts");
        counts.replaceChildren();
        for (const [key, label] of Object.entries({ total: "Sign-ins", ...patterns.outcomes, outside: "Outside networks" })) {
            const item = element("div", undefined, "sign-in-count " + key);
            item.append(element("dt", label), element("dd", key === "total" ? report.rows.length : report.counts[key]));
            counts.append(item);
        }
        const chart = $("sign-in-chart"), maximum = Math.max(2, Math.ceil(Math.max(0, ...report.bins.map(bin => bin.total)) / 2) * 2);
        const width = Math.max(280, chart.clientWidth), step = (width - 38) / 24;
        chart.setAttribute("viewBox", "0 0 " + width + " 160");
        chart.replaceChildren();
        for (const fraction of [0, .5, 1]) {
            const y = 140 - fraction * 124;
            chart.append(svg("line", { x1: 35, x2: width - 2, y1: y, y2: y, class: "chart-grid" }));
            const label = svg("text", { x: 0, y: y + 4, class: "chart-label" });
            label.textContent = String(Math.ceil(maximum * fraction));
            if (fraction !== .5 || maximum > 1) chart.append(label);
        }
        report.bins.forEach((bin, index) => {
            const group = svg("g", { class: "sign-in-bin", role: "button", tabindex: 0, "aria-pressed": false,
                "aria-label": axisFormat.format(bin.start) + " to " + axisFormat.format(bin.end) + ": " + bin.total + " sign-ins; " + Object.entries(bin.counts).map(([k, n]) => n + " " + patterns.outcomes[k].toLowerCase()).join(", ") });
            group.dataset.bin = index;
            const title = svg("title", {}); title.textContent = group.getAttribute("aria-label"); group.append(title);
            let y = 140;
            for (const [key, count] of Object.entries(bin.counts)) {
                const height = count / maximum * 124; y -= height;
                group.append(svg("rect", { x: 37 + index * step, y, width: Math.max(3, step - 7), height, class: "sign-in-bar " + key }));
            }
            group.append(svg("rect", { x: 35 + index * step, y: 5, width: step - 2, height: 140, class: "chart-hit" }));
            const choose = () => { selection.bin = selection.bin === index ? null : index; limit = 50; renderList(); };
            group.addEventListener("click", choose);
            group.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); choose(); } });
            chart.append(group);
        });
        $("sign-in-axis").replaceChildren(...[report.bins[0].start, report.bins[12].start, report.bins[23].end].map(time => element("span", axisFormat.format(time))));
        for (const [id, key, groups] of [["sign-in-apps", "app", report.apps], ["sign-in-ips", "ip", report.ips]]) {
            const container = $(id); container.replaceChildren();
            for (const group of groups.slice(0, 6)) {
                const button = element("button", undefined, "sign-in-breakdown"); button.type = "button";
                button.dataset.filter = key; button.dataset.key = group.key; button.setAttribute("aria-pressed", "false");
                const copy = element("span"); copy.append(element("strong", group.label));
                const notes = [key === "ip" && group.key ? context(group.key) : "", group.unsuccessful ? group.unsuccessful + " unsuccessful" : "", group.outside ? group.outside + " outside expected networks" : ""].filter(Boolean);
                if (notes.length) copy.append(element("small", notes.join("; ")));
                button.append(copy, element("span", group.total, "sign-in-breakdown-count"));
                button.addEventListener("click", () => { selection[key] = selection[key] === group.key ? null : group.key; limit = 50; renderList(); });
                container.append(button);
            }
            if (groups.length > 6) container.append(element("p", "Top 6 of " + groups.length + ". All entries appear in the list below.", "sign-in-note"));
            if (!groups.length) container.append(element("p", selection.outside ? "No outside-network sign-ins in the loaded results." : "No sign-ins returned.", "sign-in-note"));
        }
    }
    function details(event) {
        const disclosure = element("details", undefined, "sign-in-evidence");
        disclosure.append(element("summary", "View evidence"));
        disclosure.addEventListener("toggle", () => {
            if (!disclosure.open || disclosure.childElementCount > 1) return;
            const sources = event.sourceRecords || [event], content = element("div");
            function show(record) {
                content.replaceChildren(element("p", record.title), element("p", record.interpretation || record.summary), element("p", evidence.networkDescription(record)));
                const facts = element("dl", undefined, "sign-in-facts");
                for (const fact of record.facts || []) facts.append(element("dt", fact.label), element("dd", fact.timestamp ? format(Date.parse(fact.timestamp)) : fact.value));
                content.append(facts);
                const raw = element("details"); raw.append(element("summary", "Original JSON"));
                raw.addEventListener("toggle", () => { if (raw.open && raw.childElementCount === 1) { const pre = element("pre", JSON.stringify(record.raw, null, 2)); pre.tabIndex = 0; raw.append(pre); } });
                content.append(raw);
            }
            if (sources.length > 1) {
                const label = element("label", "Original log"), picker = element("select");
                sources.forEach((record, index) => picker.add(new Option((index + 1) + ". " + evidence.recordLabel(record), index)));
                picker.addEventListener("change", () => show(sources[Number(picker.value)])); label.append(picker); disclosure.append(label);
            }
            show(sources[0]); disclosure.append(content);
            if (window.BifrostEvidenceLocker) disclosure.append(window.BifrostEvidenceLocker.button(event, [investigation, evidenceCapture]));
        });
        return disclosure;
    }
    function renderList() {
        if (!report) return;
        const rows = patterns.filter(report.rows, selection), body = $("sign-in-rows"); body.replaceChildren();
        const fragments = document.createDocumentFragment();
        for (const row of rows.slice(0, limit)) {
            const tr = element("tr"), time = element("td"), app = element("td"), outcome = element("td"), ip = element("td");
            if (row.outside) tr.className = "sign-in-outside-row";
            time.append(element("span", format(row.time)), element("small", evidence.sourceLabel(row.event)), details(row.event));
            app.append(element("strong", row.app));
            const device = row.event.raw?.deviceDetail || {};
            app.append(element("small", [device.displayName, device.operatingSystem, device.browser].filter(Boolean).join(" / ") || "Device not reported"));
            const appFilter = element("button", "Filter application", "text-button"); appFilter.type = "button";
            appFilter.addEventListener("click", () => { selection.app = row.appKey; limit = 50; renderList(); $("sign-in-clear").focus(); }); app.append(appFilter);
            outcome.append(element("span", patterns.outcomes[row.outcome], "sign-in-outcome " + row.outcome));
            const code = row.event.raw?.status?.errorCode;
            if (row.outcome !== "unknown" && code !== 0) outcome.append(element("small", "Code " + code));
            if (row.ip) {
                const button = element("button", row.ip, "text-button"); button.type = "button";
                button.addEventListener("click", () => { selection.ip = row.ip; limit = 50; renderList(); $("sign-in-clear").focus(); }); ip.append(button, element("small", context(row.ip)));
                const network = row.event.authenticationNetwork;
                ip.append(element("small", network?.status === "expected" ? "Expected network" : network?.status === "outside" ? "Outside expected networks" : "Network match unavailable"));
            } else ip.append(element("span", "IP not reported"));
            if (row.outside) ip.append(element("strong", "Outside expected networks in source evidence", "network-flag"));
            tr.append(time, app, outcome, ip); fragments.append(tr);
        }
        body.append(fragments);
        const description = [selection.outcome ? patterns.outcomes[selection.outcome] : "", selection.app !== null ? "Application: " + loadedReport.apps.find(app => app.key === selection.app)?.label : "", selection.ip !== null ? "IP: " + (selection.ip || "not reported") : "", selection.bin !== null ? "Interval: " + axisFormat.format(report.bins[selection.bin].start) + " to " + axisFormat.format(report.bins[selection.bin].end) : "", selection.outside ? "Outside expected networks" : ""].filter(Boolean);
        $("sign-in-filter-description").textContent = description.join("; ") || "All loaded sign-ins. Authorization pending does not establish a failed password or final outcome.";
        $("sign-in-list-count").textContent = "Showing " + Math.min(limit, rows.length) + " of " + rows.length + " matching sign-ins (" + loadedReport.rows.length + " loaded).";
        $("sign-in-empty").hidden = rows.length > 0;
        $("sign-in-empty").textContent = report.rows.length ? "No sign-ins match these filters." : selection.outside && loadedReport.rows.length ? "No outside-network sign-ins in the loaded results. Turn off Only outside our network to see all sign-ins." : "No sign-ins returned for this account and time window.";
        $("sign-in-more").hidden = limit >= rows.length;
        dialog.querySelectorAll("[data-filter]").forEach(button => button.setAttribute("aria-pressed", selection[button.dataset.filter] === button.dataset.key));
        dialog.querySelectorAll("[data-bin]").forEach(bin => bin.setAttribute("aria-pressed", selection.bin === Number(bin.dataset.bin)));
    }
    async function load() {
        if (request) return;
        const windowRange = timeRange.read();
        if (!windowRange) return;
        const controller = new AbortController(); request = controller;
        const timeout = setTimeout(() => controller.abort("timeout"), Number(form.dataset.timeoutMs));
        const slowNotice = setTimeout(() => {
            $("graph-status").textContent = "Still loading from Microsoft Graph. Larger lookbacks can take a minute or more. Close this window to cancel.";
        }, 15000);
        const { start, end } = windowRange;
        const account = $("graph-account").value.trim(), key = account.toLowerCase() + ":" + timeRange.key();
        const body = new FormData(form); body.set("Query.Account", account); body.set("Query.Start", start.toISOString()); body.set("Query.End", end.toISOString());
        refresh.disabled = true; $("graph-account").disabled = true; timeRange.setBusy(true);
        form.setAttribute("aria-busy", "true");
        $("graph-status").classList.remove("warning-text");
        $("graph-status").textContent = "Requesting sign-ins for " + account + "…";
        $("sign-in-results").hidden = true;
        loadedKey = "";
        try {
            const response = await fetch(form.action, { method: "POST", body, credentials: "same-origin", redirect: "error", signal: controller.signal });
            if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("session");
            const result = await response.json();
            if (!response.ok) { $("graph-status").textContent = result.error || "Could not load sign-ins. Refresh the page and sign in again."; $("graph-status").classList.add("warning-text"); return; }
            if (result.networkPolicyVersion !== investigation.networkPolicyVersion) { $("graph-status").textContent = "Expected authentication networks changed. Run the investigation again before loading sign-ins."; $("graph-status").classList.add("warning-text"); return; }
            if (controller.signal.aborted) return;
            if (result.warnings.length && !result.events.length) {
                report = null; loadedReport = null;
                $("graph-status").textContent = "Could not load sign-ins. " + result.warnings.join(" ") + " Try a shorter lookback or refresh again.";
                $("graph-status").classList.add("warning-text");
                loadedKey = key;
                return;
            }
            const events = evidence.merge([...investigation.events, ...result.events]).filter(event => event.source === "microsoft_graph");
            evidenceCapture = result;
            loadedReport = patterns.summarize(events, Date.parse(result.start), Date.parse(result.end));
            ipDetails = { ...investigation.ipDetails, ...result.ipDetails };
            const notices = [...result.warnings, ...result.enrichmentWarnings, result.networkPolicyWarning].filter(Boolean);
            const partial = result.warnings.length > 0;
            $("graph-status").textContent = [partial ? "Partial results; patterns may be incomplete." : "Loaded " + loadedReport.rows.length + " sign-ins.", ...notices, loadedReport.unplotted ? loadedReport.unplotted + " records lack a time within the chart window." : ""].filter(Boolean).join(" ");
            $("graph-status").classList.toggle("warning-text", notices.length > 0);
            $("sign-in-window").textContent = result.account + " / " + format(Date.parse(result.start)) + " to " + format(Date.parse(result.end)) + (partial ? " / Partial results" : "");
            $("sign-in-results").hidden = false;
            clear(true); applyNetworkFilter();
            loadedKey = key;
        } catch {
            $("graph-status").classList.add("warning-text");
            $("graph-status").textContent = controller.signal.reason === "closed" ? "Query canceled. Refresh to load sign-ins." :
                controller.signal.reason === "timeout" ? "The sign-in request took too long. Try a shorter lookback or refresh again." :
                "Could not load Graph sign-ins. Check the connection, or refresh the page and sign in again.";
        } finally {
            clearTimeout(timeout); clearTimeout(slowNotice); request = null; refresh.disabled = false; $("graph-account").disabled = false; timeRange.setBusy(false); form.removeAttribute("aria-busy");
        }
    }
    launch.disabled = false;
    launch.addEventListener("click", () => {
        dialog.showModal(); document.body.classList.add("sign-in-open");
        const key = $("graph-account").value.trim().toLowerCase() + ":" + timeRange.key();
        if (key !== loadedKey && $("graph-account").value.includes("@")) load();
        else if (!$("graph-account").value.includes("@")) $("graph-account").focus();
    });
    $("close-sign-ins").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => { request?.abort("closed"); document.body.classList.remove("sign-in-open"); launch.focus(); });
    form.addEventListener("submit", event => { event.preventDefault(); load(); });
    $("sign-in-outcome").addEventListener("change", event => { selection.outcome = event.target.value; limit = 50; renderList(); });
    $("sign-in-outside").addEventListener("change", event => { selection.outside = event.target.checked; limit = 50; applyNetworkFilter(); });
    $("sign-in-clear").addEventListener("click", () => { clear(); applyNetworkFilter(); });
    $("sign-in-more").addEventListener("click", () => { limit += 50; renderList(); });
    let chartWidth = 0;
    new ResizeObserver(() => {
        const width = $("sign-in-chart").clientWidth;
        if (report && width && width !== chartWidth) { chartWidth = width; drawOverview(); renderList(); }
    }).observe($("sign-in-chart"));
})();
