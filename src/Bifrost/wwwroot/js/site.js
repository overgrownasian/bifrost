(() => {
    "use strict";
    const navigation = document.querySelector(".workspace-navigation");
    const narrowNavigation = matchMedia("(max-width: 950px)");
    if (navigation) {
        navigation.open = !narrowNavigation.matches;
        narrowNavigation.addEventListener("change", event => { navigation.open = !event.matches; });
    }
    const search = document.getElementById("investigation-search");
    const emailField = document.getElementById("email-search-field");
    if (emailField) {
        const updateEmailSearch = () => {
            const subject = emailField.value === "Subject", input = document.getElementById("Query_Account");
            const senderName = emailField.value === "SenderDisplayName";
            const domain = emailField.value.endsWith("Domain");
            const messageId = emailField.value === "NetworkMessageId" || emailField.value === "InternetMessageId";
            input.maxLength = messageId ? 1024 : 254;
            input.placeholder = emailField.value === "NetworkMessageId" ? "00000000-0000-0000-0000-000000000000" :
                emailField.value === "InternetMessageId" ? "<message@example.com>" :
                domain ? "example.org" : subject ? "Invoice review" : senderName ? "Casey Sender" : emailField.value === "Recipient" ? "recipient@example.com" : "sender@example.com";
            document.querySelector('label[for="Query_Account"]').textContent = emailField.value === "NetworkMessageId" ? "Network message ID" :
                emailField.value === "InternetMessageId" ? "Internet message ID" :
                domain ? "Email domain (exact)" : subject ? "Subject (exact)" : senderName ? "Sender display name (exact)" : emailField.value === "SenderOrRecipient" ? "Email address" : emailField.value + " email";
        };
        emailField.addEventListener("change", updateEmailSearch); updateEmailSearch();
    }
    const searchTime = search ? window.BifrostTimeRange.bind(search, "investigation") : null;
    const cacheTime = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
    document.querySelectorAll("[data-cache-time]").forEach(node => { node.textContent = cacheTime.format(new Date(node.dateTime)); });
    search?.addEventListener("submit", event => {
        if (!searchTime.read()) { event.preventDefault(); return; }
        // Disabled submit buttons are omitted from form data.
        if (event.submitter?.name === "Refresh") {
            let force = search.querySelector('input[name="Refresh"]');
            if (!force) { force = document.createElement("input"); force.type = "hidden"; force.name = "Refresh"; search.append(force); }
            force.value = "true";
        }
        document.querySelectorAll('#investigation-search button[type="submit"],button[form="investigation-search"]').forEach(button => { button.disabled = true; });
        if (event.submitter) event.submitter.textContent = "Investigating…";
        search.setAttribute("aria-busy", "true");
        document.getElementById("investigation-search-progress").hidden = false;
        const progress = document.getElementById("investigation-progress");
        if (progress) progress.hidden = true;
    });
    window.addEventListener("pageshow", event => { if (event.persisted) window.location.reload(); });
    const dataElement = document.getElementById("investigation-data");
    if (!dataElement) return;
    const sourceData = JSON.parse(dataElement.textContent);
    const signIns = window.BifrostSignIns;
    const data = { ...sourceData, events: signIns.merge(sourceData.events) };
    document.getElementById("total-records").textContent = data.events.length;
    document.getElementById("total-detections").textContent = data.events.filter(event => event.isDetection).length;
    const investigatedReputation = document.getElementById("investigated-ip-reputation");
    if (investigatedReputation) window.BifrostReputation.render(investigatedReputation, data.account, data);
    const isIpInvestigation = document.getElementById("relationship-graph")?.dataset.investigationKind === "ip";
    const isUrlInvestigation = document.getElementById("relationship-graph")?.dataset.investigationKind === "url";
    const isDeviceInvestigation = document.getElementById("relationship-graph")?.dataset.investigationKind === "device";
    const hasUserNodes = isIpInvestigation || isUrlInvestigation || isDeviceInvestigation;
    const urlActivity = window.BifrostUrlInvestigation;
    const urlPivot = urlActivity?.bindPivot();
    const byId = new Map(data.events.flatMap(event => (event.sourceRecords || [event]).map(original => [original.id, event])));
    let rows = [];
    const eventList = document.getElementById("event-list");
    const caseSelection = window.BifrostTimelineSelection?.bind([sourceData]);
    const savedInvestigation = document.getElementById("investigation-cache-id");
    const navigationState = window.BifrostInvestigationNavigation;
    const restored = navigationState.load(savedInvestigation?.value);
    const state = { ...restored, behaviorIds: null };
    const timelineSearch = document.getElementById("timeline-search-query");
    const timelineSearchError = document.getElementById("timeline-search-error");
    timelineSearch.value = state.searchQuery;
    function readTimelineSearch() {
        try {
            const match = window.BifrostTimelineSearch.compile(timelineSearch.value);
            state.searchQuery = timelineSearch.value;
            state.searchMatch = match;
            timelineSearchError.hidden = true;
            timelineSearch.removeAttribute("aria-invalid");
            return true;
        } catch (error) {
            if (!(error instanceof SyntaxError)) throw error;
            timelineSearchError.textContent = "Search not applied: " + error.message + " The current filters remain in effect.";
            timelineSearchError.hidden = false;
            timelineSearch.setAttribute("aria-invalid", "true");
            return false;
        }
    }
    if (!readTimelineSearch()) state.searchMatch = () => false;
    document.getElementById("timeline-search").addEventListener("submit", event => {
        event.preventDefault();
        if (readTimelineSearch()) applyFilters();
    });
    document.getElementById("clear-timeline-search").addEventListener("click", () => {
        timelineSearch.value = ""; readTimelineSearch(); applyFilters(); timelineSearch.focus();
    });
    state.selected = byId.get(state.selected)?.id ?? state.selected;
    let visualizedOutsideNetworks;
    const saveNavigation = () => navigationState.save(savedInvestigation?.value, Date.parse(savedInvestigation?.dataset.expires), { ...state, scroll: window.scrollY });
    window.addEventListener("pagehide", saveNavigation);
    const behaviorPanel = document.getElementById("behavior-actions");
    const behavior = window.BifrostUserBehavior;
    const fileCategories = JSON.parse(document.getElementById("file-event-categories")?.textContent || "null");
    if (!(fileCategories ? ["sharing", "access", "changes", "created", "deleted"].includes(state.behavior) : (isUrlInvestigation ? urlActivity : behavior).categories.some(category => category.key === state.behavior))) state.behavior = "";
    if (isUrlInvestigation) {
        for (const category of urlActivity.categories) {
            const button = document.createElement("button"), count = document.createElement("strong"), label = document.createElement("span");
            button.type = "button"; button.className = "behavior-action"; button.dataset.urlFilter = category.key;
            label.textContent = category.label; button.append(count, label);
            button.addEventListener("click", () => { state.behavior = state.behavior === category.key ? "" : category.key; applyFilters(); });
            document.getElementById("url-filters").append(button);
        }
    }
    document.querySelectorAll("[data-file-filter]").forEach(button => button.addEventListener("click", () => {
        state.behavior = button.dataset.fileFilter; applyFilters();
    }));
    document.querySelectorAll("[data-file-event]").forEach(button => button.addEventListener("click", () => {
        const event = byId.get(button.dataset.fileEvent);
        if (!event) return;
        Object.assign(state, { kind: "all", source: "", entity: null, bucket: null, outsideNetworks: false, behavior: "", behaviorIds: null });
        document.getElementById("outside-networks-filter").checked = false;
        document.getElementById("source-filter").value = "";
        applyFilters(); selectEvent(event, true, button.dataset.fileEvent);
    }));
    document.getElementById("source-filter").value = state.source;
    state.source = document.getElementById("source-filter").value;
    document.getElementById("outside-networks-filter").checked = state.outsideNetworks;
    const behaviorButtons = new Map();
    if (behaviorPanel) {
        for (const category of behavior.categories) {
            const button = document.createElement("button"), count = document.createElement("strong"), label = document.createElement("span");
            button.type = "button"; button.className = "behavior-action"; button.title = category.detail;
            button.dataset.behavior = category.key; button.setAttribute("aria-pressed", "false");
            label.textContent = category.label; button.append(count, label); behaviorPanel.append(button);
            button.addEventListener("click", () => { state.behavior = state.behavior === category.key ? "" : category.key; applyFilters(); });
            behaviorButtons.set(category.key, { button, count });
        }
    }
    const svgNS = "http://www.w3.org/2000/svg";
    const start = Date.parse(data.start), end = Date.parse(data.end);
    const bucketWidth = (end - start) / 12;
    const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const dateFormat = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone, timeZoneName: "short" });
    const clockFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZone });
    const dayFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "2-digit", timeZone, timeZoneName: "short" });
    const axisFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone, timeZoneName: "short" });
    const formatTime = value => value && Number.isFinite(Date.parse(value)) ? dateFormat.format(new Date(value)) : "Not mapped";
    document.querySelectorAll("[data-time-zone]").forEach(label => { label.textContent = timeZone; });
    document.querySelectorAll(".event-time[datetime]").forEach(element => {
        const date = new Date(element.dateTime);
        if (!Number.isFinite(date.getTime())) return;
        const day = document.createElement("small");
        day.textContent = dayFormat.format(date);
        element.replaceChildren(document.createTextNode(clockFormat.format(date)), day);
        element.title = formatTime(element.dateTime);
    });
    document.querySelectorAll(".chart-axis time[datetime]").forEach(element => {
        element.textContent = axisFormat.format(new Date(element.dateTime));
    });
    const setText = (id, value) => { document.getElementById(id).textContent = value; };
    const bucketOf = event => event.timestamp ? Math.min(11, Math.max(0, Math.floor((Date.parse(event.timestamp) - start) / bucketWidth))) : -1;
    const svg = (name, attrs = {}) => {
        const element = document.createElementNS(svgNS, name);
        Object.entries(attrs).forEach(([key, value]) => element.setAttribute(key, value));
        return element;
    };

    function selectEvent(event, scroll = false, sourceId = null) {
        state.selected = event?.id ?? null;
        saveNavigation();
        rows.forEach(row => {
            const selected = row.dataset.eventId === state.selected;
            row.classList.toggle("selected", selected);
            row.querySelector(".event-select").setAttribute("aria-pressed", selected);
        });
        document.getElementById("inspector-empty").hidden = !!event;
        document.getElementById("inspector-content").hidden = !event;
        document.getElementById("open-event-inspector").disabled = !event;
        document.getElementById("inspector-content").parentElement.scrollTop = 0;
        setText("inspector-position", event ? (data.isDemo ? "Sample record" : signIns.sourceLabel(event)) : "Select an event");
        if (!event) return;
        window.BifrostEvidenceLocker?.select(document.getElementById("save-selected-evidence"), event, [sourceData]);
        const outside = event.outsideSourceIps || [];
        document.getElementById("detail-network-alert").hidden = outside.length === 0;
        window.BifrostIpInvestigation.render(document.getElementById("detail-network-alert"), "Source IP outside expected networks: " + outside.join(", "), outside);
        const originals = event.sourceRecords || [event];
        const sourcePicker = document.getElementById("evidence-source");
        sourcePicker.replaceChildren();
        document.getElementById("record-sources").hidden = originals.length < 2;
        originals.forEach((record, index) => sourcePicker.add(new Option((index + 1) + ". " + signIns.recordLabel(record), record.id)));
        event = originals.find(record => record.id === sourceId) || originals[0];
        window.BifrostIbossRecategorization?.select(event);
        window.BifrostEmailInvestigation?.select(event);
        window.BifrostFileInvestigation?.select(event);
        urlPivot?.select(event);
        const renderIps = (element, text) => window.BifrostIpInvestigation.render(element, text, event.ips);
        sourcePicker.value = event.id;
        const networkNote = signIns.networkDescription(event);
        document.getElementById("detail-authentication-network").hidden = !networkNote;
        renderIps(document.getElementById("detail-authentication-network"), networkNote);
        const badge = document.getElementById("detail-severity");
        badge.className = "severity " + event.severity;
        badge.textContent = event.severity;
        setText("detail-source", (event.provider ? event.provider + " / " : "") + event.kindLabel + " / " + event.source.replaceAll("_", " "));
        setText("detail-title", event.title);
        window.BifrostReputation.renderSummary(document.getElementById("detail-reputation-summary"), event.ips, data);
        renderIps(document.getElementById("detail-summary"), event.summary);
        setText("detail-time", formatTime(event.timestamp));
        setText("detail-account", event.account || "Not mapped");
        setText("detail-account-label", event.accountLabel);
        const interpretation = event.provider === "iboss" ? "" : event.interpretation;
        setText("detail-interpretation", interpretation);
        document.getElementById("detail-interpretation").hidden = !interpretation;
        setText("detail-devices", event.devices.join("\n") || "Not mapped");
        renderIps(document.getElementById("detail-ips"), event.ips.join("\n") || "Not mapped");
        const ipContext = document.getElementById("detail-ip-context");
        ipContext.replaceChildren();
        document.getElementById("ip-context").hidden = event.ips.length === 0;
        for (const ip of event.ips) {
            const info = data.ipDetails?.[ip];
            const entry = document.createElement("section");
            entry.className = "ip-context-entry";
            entry.setAttribute("aria-label", "Network and reputation for " + ip);
            const heading = document.createElement("h5");
            renderIps(heading, ip);
            entry.append(heading);
            if (info?.status !== "available") {
                const note = document.createElement("p");
                note.className = "ip-context-note";
                note.textContent = info?.message || (data.isDemo ? "Sample address. No external lookup performed." : "IP enrichment unavailable.");
                entry.append(note);
            }
            window.BifrostReputation.render(entry, ip, data);
            if (info?.status === "available") {
                const fields = document.createElement("dl");
                fields.className = "detail-fields";
                for (const [label, value] of [
                    ["Country", info.country && info.countryCode ? info.country + " (" + info.countryCode + ")" : info.country || info.countryCode],
                    ["Continent", info.continent], ["Network", info.network], ["ASN", info.asn],
                    ["Network domain", info.domain], ["Looked up at", formatTime(info.lookedUpAt)]
                ]) {
                    const term = document.createElement("dt"), definition = document.createElement("dd");
                    term.textContent = label;
                    definition.textContent = value || "Not provided by IPinfo";
                    fields.append(term, definition);
                }
                entry.append(fields);
            }
            ipContext.append(entry);
        }
        const facts = document.getElementById("detail-facts");
        facts.replaceChildren();
        const providerDetails = document.getElementById("provider-details");
        providerDetails.hidden = !event.facts.length;
        const evidence = document.getElementById("detail-evidence");
        if (event.provider === "iboss") evidence.prepend(providerDetails);
        else evidence.append(providerDetails);
        setText("provider-details-title", (event.provider || "Record") + " details");
        for (const fact of event.facts) {
            const label = document.createElement("dt"), value = document.createElement("dd");
            label.textContent = fact.label;
            renderIps(value, fact.timestamp ? formatTime(fact.timestamp) : fact.value);
            facts.append(label, value);
        }
        setText("raw-json", JSON.stringify(event.raw, null, 2));
        setText("copy-status", "");
        document.querySelectorAll(".entity-node").forEach(node => {
            node.classList.toggle("related", signIns.entityValues(event, node.dataset.type).some(value => value.toLowerCase() === node.dataset.value.toLowerCase()));
        });
        drawConnections();
        if (scroll) window.BifrostCollapsible?.reveal(document.getElementById("detail-title"));
        if (scroll && matchMedia("(max-width: 720px)").matches) {
            document.getElementById("detail-title").focus({ preventScroll: true });
            document.querySelector(".inspector").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth", block: "start" });
        }
    }

    function renderRows(events) {
        const element = (tag, text, className) => {
            const node = document.createElement(tag);
            if (text !== null) node.textContent = text;
            if (className) node.className = className;
            return node;
        };
        rows = events.map(event => {
            const outside = event.outsideSourceIps || [];
            const row = element("div", null, "event-row" + (event.isSnapshot ? " snapshot-row" : "") + (outside.length ? " network-outside" : ""));
            row.tabIndex = -1; row.dataset.eventId = event.id;
            const date = new Date(event.timestamp), validTime = event.timestamp && Number.isFinite(date.getTime());
            const time = element("time", validTime ? clockFormat.format(date) : "Unknown", "event-time");
            if (validTime) { time.dateTime = event.timestamp; time.title = formatTime(event.timestamp); }
            time.append(element("small", validTime ? dayFormat.format(date) : "No time"));
            const select = element("button", null, "event-select event-time");
            select.type = "button"; select.setAttribute("aria-pressed", "false");
            select.setAttribute("aria-label", "Inspect event: " + event.title + ", " + formatTime(event.timestamp)); select.append(time);
            const marker = element("span", null, "timeline-marker " + event.severity); marker.setAttribute("aria-hidden", "true");
            const copy = element("span", null, "event-copy"), detail = element("small", null);
            detail.append(document.createTextNode(event.provider || event.source.replaceAll("_", " ")), element("span", "/"),
                document.createTextNode(event.kindLabel), element("span", "/"), document.createTextNode(event.devices[0] || "Device not mapped"));
            if (event.sourceRecords?.length > 1) detail.append(element("span", "/"), document.createTextNode(event.sourceRecords.length + " original logs"));
            copy.append(element("strong", event.title), detail);
            if (event.provider) copy.append(element("span", event.summary, "event-explanation"));
            if (isUrlInvestigation && event.urlActivity) {
                copy.append(element("span", (event.account || "No user reported") + " · " + (event.urlActivity.kind === "click" ? "Link click" : "Web request") + " · " + event.urlActivity.outcome, "event-explanation"));
                copy.append(element("span", event.urlActivity.urls.join(" · "), "url-event-destination"));
            }
            if (outside.length) copy.append(element("span", "Outside expected networks: " + outside.join(", "), "network-flag"));
            const relays = event.ips.filter(ip => data.ipDetails?.[ip]?.privateRelay);
            if (relays.length) copy.append(element("span", window.BifrostReputation.relayLabel(data.ipDetails[relays[0]]) + ": " + relays.join(", "), "private-relay-label"));
            const matchedLists = [...new Set(window.BifrostReputation.listed(event.ips, data).flatMap(ip => data.ipReputations[ip].matches.map(match => match.source)))];
            if (matchedLists.length) copy.append(element("span", "IP List Match: " + matchedLists.join(", "), "reputation-flag"));
            row.append(select, marker, copy, element("span", event.severity, "severity " + event.severity));
            return row;
        });
        eventList.replaceChildren(...rows.map((row, index) => caseSelection?.wrap(row, events[index]) ?? row));
        caseSelection?.page(events);
        eventList.scrollTop = 0;
    }

    function applyFilters(resetPage = true) {
        if (resetPage) state.page = 0;
        if (visualizedOutsideNetworks !== state.outsideNetworks) drawVisualizations();
        if (behaviorPanel) {
            const scope = signIns.timelineEvents(data.events, { ...state, behaviorIds: null }, start, end);
            const report = behavior.summarize(scope, data.account, data.events);
            for (const item of report) {
                const { button, count } = behaviorButtons.get(item.key);
                count.textContent = item.ambiguous ? "—" : item.count.toLocaleString();
                button.setAttribute("aria-label", item.label + (item.ambiguous ? ": ambiguous actor identity." : ": " + item.count + " recorded actions. Filter timeline."));
                button.setAttribute("aria-pressed", String(state.behavior === item.key));
                button.disabled = item.count === 0 && state.behavior !== item.key;
            }
            state.behaviorIds = report.find(item => item.key === state.behavior)?.eventIds ?? null;
            const selected = report.find(item => item.key === state.behavior);
            const filtered = state.kind !== "all" || state.source || state.entity || state.bucket !== null || state.outsideNetworks || state.searchQuery;
            setText("behavior-scope", report.some(item => item.ambiguous) ? "Multiple actor identities match this username. Search by full email to attribute behavior; matching timeline evidence remains available." :
                (data.isLoading ? "Provisional counts. " : data.warnings.length ? "Partial counts. " : "") + (filtered ? "Counts follow timeline filters. " : "Counts cover the selected time range. ") +
                (selected ? selected.label + ": " + selected.count + " actions / " + selected.recordCount + " evidence records. Select again to clear." +
                    (selected.key === "file-opened" ? " " + selected.detail : "") : "Select an action to inspect its evidence."));
        }
        if (fileCategories) {
            state.behaviorIds = state.behavior ? new Set(Object.keys(fileCategories).filter(id => fileCategories[id].includes(state.behavior))) : null;
            document.querySelectorAll("[data-file-filter]").forEach(button => button.setAttribute("aria-pressed", String(button.dataset.fileFilter === state.behavior)));
        }
        if (isUrlInvestigation) {
            const scope = signIns.timelineEvents(data.events, { ...state, behaviorIds: null }, start, end);
            state.behaviorIds = state.behavior ? new Set(scope.filter(event => urlActivity.matches(event, state.behavior)).map(event => event.id)) : null;
            const filtered = signIns.timelineEvents(data.events, state, start, end);
            urlActivity.render(urlActivity.summarize(filtered), state, value => cacheTime.format(new Date(value)), account => {
                if (!account) { state.behavior = state.behavior === "unattributed" ? "" : "unattributed"; state.entity = null; }
                else state.entity = state.entity?.type === "users" && state.entity.value.toLowerCase() === account.toLowerCase() ? null : { type: "users", value: account };
                applyFilters();
            }, urlActivity.summarize(scope).counts);
        }
        const page = signIns.timelinePage(data.events, state, start, end), count = page.total;
        state.page = page.page;
        renderRows(page.events);
        setText("visible-count", count);
        const range = count ? (page.page * 100 + 1) + "–" + (page.page * 100 + page.events.length) : "0";
        setText("timeline-status", "Showing " + range + " of " + count + " matching events" + (data.isLoading ? " / loading, provisional counts" : data.warnings.length || data.graphWarnings?.length ? " / partial results" : ""));
        document.getElementById("timeline-pagination").hidden = page.pages <= 1;
        document.getElementById("timeline-previous").disabled = page.page === 0;
        document.getElementById("timeline-next").disabled = page.page + 1 === page.pages;
        setText("timeline-page-status", "Page " + (page.page + 1) + " of " + page.pages);
        document.getElementById("filtered-empty").hidden = count > 0 || data.events.length === 0;
        const descriptions = [];
        if (state.searchQuery.trim()) descriptions.push("Search: " + state.searchQuery);
        if (state.kind === "detections") descriptions.push("Detections");
        if (state.kind === "activity") descriptions.push("Activity / snapshots excluded");
        if (state.kind === "snapshots") descriptions.push("Device status");
        if (state.outsideNetworks) descriptions.push("Source IP outside expected networks");
        if (state.behavior) descriptions.push(fileCategories ? "File " + state.behavior : isUrlInvestigation ? urlActivity.categories.find(category => category.key === state.behavior).label : behavior.categories.find(category => category.key === state.behavior).label + " by " + data.account);
        if (state.source) descriptions.push(state.source.replace(/^provider:/, "").replaceAll("_", " "));
        if (state.entity) descriptions.push(state.entity.value);
        if (state.bucket !== null) descriptions.push(formatTime(new Date(start + state.bucket * bucketWidth).toISOString()) + " interval");
        document.getElementById("active-filters").hidden = descriptions.length === 0;
        setText("filter-description", descriptions.join(" / "));
        document.querySelectorAll("[data-kind]").forEach(button => {
            button.classList.toggle("active", button.dataset.kind === state.kind);
            button.setAttribute("aria-pressed", button.dataset.kind === state.kind);
        });
        document.querySelectorAll(".entity-node").forEach(node => {
            const selected = state.entity?.type === node.dataset.type && state.entity?.value === node.dataset.value;
            node.classList.toggle("active", selected);
            const control = node.matches("button") ? node : node.querySelector("button[type='button']");
            control?.setAttribute("aria-pressed", selected);
        });
        document.querySelectorAll(".chart-bar").forEach(bar => {
            bar.classList.toggle("active", Number(bar.dataset.bucket) === state.bucket);
            bar.setAttribute("aria-pressed", Number(bar.dataset.bucket) === state.bucket);
        });
        selectEvent(page.events.find(event => event.id === state.selected) || page.events[0]);
    }

    eventList.addEventListener("click", event => {
        const row = event.target.closest(".event-row");
        if (row) selectEvent(byId.get(row.dataset.eventId), true);
    });
    window.BifrostEventInspectorModal.bind(id => {
        const event = byId.get(id);
        if (!event) return false;
        selectEvent(event);
        return true;
    });
    document.getElementById("timeline-previous").addEventListener("click", () => { state.page--; applyFilters(false); });
    document.getElementById("timeline-next").addEventListener("click", () => { state.page++; applyFilters(false); });
    document.querySelectorAll("[data-kind]").forEach(button => button.addEventListener("click", () => {
        state.kind = button.dataset.kind;
        if (state.kind === "snapshots") state.bucket = null;
        applyFilters();
    }));
    document.getElementById("source-filter").addEventListener("change", event => { state.source = event.target.value; applyFilters(); });
    document.getElementById("evidence-source").addEventListener("change", event => selectEvent(byId.get(state.selected), false, event.target.value));
    document.getElementById("outside-networks-filter").addEventListener("change", event => { state.outsideNetworks = event.target.checked; applyFilters(); });
    function clearFilters() {
        Object.assign(state, { kind: "all", source: "", entity: null, bucket: null, outsideNetworks: false, behavior: "", behaviorIds: null });
        document.getElementById("outside-networks-filter").checked = false;
        document.getElementById("source-filter").value = "";
        timelineSearch.value = ""; readTimelineSearch();
        applyFilters();
    }
    document.getElementById("clear-filters").addEventListener("click", clearFilters);
    document.getElementById("show-all-relationships")?.addEventListener("click", clearFilters);
    document.querySelectorAll("[data-detail-tab]").forEach(button => button.addEventListener("click", () => {
        const raw = button.dataset.detailTab === "raw";
        state.detailTab = raw ? "raw" : "evidence";
        saveNavigation();
        document.getElementById("detail-raw").hidden = !raw;
        document.getElementById("detail-evidence").hidden = raw;
        document.querySelectorAll("[data-detail-tab]").forEach(tab => {
            tab.classList.toggle("active", tab === button);
            tab.setAttribute("aria-pressed", tab === button);
        });
    }));
    document.getElementById("copy-record").addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(document.getElementById("raw-json").textContent);
            setText("copy-status", "JSON copied.");
        } catch { setText("copy-status", "Select the JSON and copy it manually; clipboard access is unavailable."); }
    });

    function entityButton(value, type, count) {
        const button = document.createElement("button");
        const opensUser = isDeviceInvestigation && type === "users";
        button.type = opensUser ? "submit" : "button";
        button.className = "entity-node " + (type === "users" ? "user-node" : type === "devices" ? "device-node" : "ip-node");
        button.dataset.type = type;
        button.dataset.value = value;
        button.textContent = value;
        if (opensUser) {
            button.setAttribute("form", "user-investigation-form");
            button.name = "Query.Account";
            button.value = value;
            button.title = "Open User Investigation using the same time range";
            button.setAttribute("aria-label", value + ", " + count + " matching records. " + button.title + ".");
        } else {
            button.setAttribute("aria-pressed", "false");
            button.setAttribute("aria-label", value + ", " + count + " matching records. Filter timeline.");
        }
        const label = document.createElement("small");
        label.textContent = (isIpInvestigation ? (type === "users" ? "User/account" : type === "devices" ? "Device" : "IP address") + " · " : "") + count + (count === 1 ? " record" : " records");
        button.append(label);
        const info = type === "ips" ? data.ipDetails?.[value] : null;
        if (info?.networkLabel || info?.status === "available" || info?.status === "internal" || info?.status === "private") {
            const context = document.createElement("small");
            context.className = "ip-context-label";
            context.textContent = info.networkLabel || (info.status === "available" ? [info.countryCode || info.country, info.network || info.asn].filter(Boolean).join(" / ") : info.message);
            if (info.matchedCidr) context.title = info.matchedCidr + " (" + (info.isInternalNetwork ? "Internal" : "External") + ")";
            button.append(context);
            button.setAttribute("aria-label", value + ", " + context.textContent + ", " + count + " matching records. Filter timeline.");
        }
        const relayInfo = type === "ips" ? data.ipDetails?.[value] : null;
        if (relayInfo?.privateRelay) {
            const relay = document.createElement("small");
            relay.className = "private-relay-label";
            relay.textContent = window.BifrostReputation.relayLabel(relayInfo);
            relay.title = relayInfo.privateRelay.cidr;
            button.insertBefore(relay, label);
            button.setAttribute("aria-label", button.getAttribute("aria-label") + " " + relay.textContent + ".");
        }
        if (type === "ips" && window.BifrostReputation.listed([value], data).length) {
            const matches = data.ipReputations[value].matches;
            const warning = document.createElement("small");
            warning.className = "entity-reputation-label";
            warning.textContent = "IP list match";
            const sources = [...new Set(matches.map(match => match.source))].join(", ");
            button.classList.add("ip-reputation-match");
            button.title = "Matched: " + sources;
            button.setAttribute("aria-label", button.getAttribute("aria-label") + " " + warning.textContent + ": " + sources + ".");
            button.append(warning);
        }
        if (!opensUser) button.addEventListener("click", () => {
            state.entity = state.entity?.value === value && state.entity?.type === type ? null : { value, type };
            applyFilters();
        });
        if (type === "users" && window.BifrostEmailAddresses.valid(value)) {
            const card = document.createElement("div"), address = document.createElement("span");
            card.className = button.className; card.dataset.type = type; card.dataset.value = value;
            address.textContent = value; button.firstChild.remove(); button.className = "entity-account-action";
            card.append(address, button); return card;
        }
        return button;
    }
    function drawConnections() {
        const graph = document.getElementById("relationship-graph");
        if (!graph) return;
        const canvas = graph.querySelector("svg");
        const frame = graph.getBoundingClientRect();
        const center = graph.querySelector(".subject-glyph").getBoundingClientRect();
        canvas.replaceChildren();
        canvas.setAttribute("viewBox", "0 0 " + frame.width + " " + frame.height);
        graph.querySelectorAll(".entity-node").forEach(node => {
            const bounds = node.getBoundingClientRect();
            const left = bounds.left < center.left;
            const x1 = left ? bounds.right - frame.left : center.right - frame.left;
            const x2 = left ? center.left - frame.left : bounds.left - frame.left;
            const y1 = left ? bounds.top + bounds.height / 2 - frame.top : center.top + center.height / 2 - frame.top;
            const y2 = left ? center.top + center.height / 2 - frame.top : bounds.top + bounds.height / 2 - frame.top;
            const middle = (x1 + x2) / 2;
            canvas.append(svg("path", { d: "M" + x1 + "," + y1 + " C" + middle + "," + y1 + " " + middle + "," + y2 + " " + x2 + "," + y2,
                class: (node.classList.contains("related") ? "selected " : "") + (node.classList.contains("ip-reputation-match") ? "reputation-link" : "") }));
        });
    }
    function drawVisualizations() {
        const connected = signIns.connectedEntities(data.events, state.outsideNetworks, hasUserNodes);
        if (isDeviceInvestigation) delete connected.devices;
        if (isDeviceInvestigation && state.entity?.type === "users") state.entity = null;
        if (state.entity && !connected[state.entity.type]?.some(entity => entity.value.toLowerCase() === state.entity.value.toLowerCase())) state.entity = null;
        visualizedOutsideNetworks = state.outsideNetworks;
        const hideVisualizations = !!fileCategories || !data.events.length;
        const visualizations = document.querySelector(".visualizations");
        if (visualizations) visualizations.hidden = hideVisualizations;
        document.querySelectorAll('.dashboard-widget[data-widget="connected-evidence"], .dashboard-widget[data-widget="user-behavior"], .dashboard-widget[data-widget="activity"]')
            .forEach(widget => { widget.hidden = hideVisualizations; });
        if (document.getElementById("relationship-graph")) {
            document.getElementById("reputation-graph-legend").hidden = !window.BifrostReputation.listed(connected.ips.map(entity => entity.value), data).length;
            document.getElementById("more-entities").hidden = true;
            document.getElementById("entity-list").replaceChildren();
            const columns = isIpInvestigation ? [["users", "user-nodes"], ["devices", "device-nodes"]] : [[hasUserNodes ? "users" : "devices", hasUserNodes ? "user-nodes" : "device-nodes"], ["ips", "ip-nodes"]];
            columns.forEach(([type, target]) => {
                const entities = connected[type];
                const column = document.getElementById(target);
                column.replaceChildren();
                if (!entities.length) {
                    const note = document.createElement("span"); note.className = "muted";
                    const name = type === "users" ? "users/accounts" : type === "ips" ? "IP addresses" : "devices";
                    note.textContent = state.outsideNetworks ? (type === "ips" ? "No outside-network source IPs" : "No " + name + " mapped to outside-network activity") : "No mapped " + name;
                    column.append(note);
                }
                entities.slice(0, 4).forEach(entity => column.append(entityButton(entity.value, type, entity.count)));
            });
            const hasMore = columns.some(([type]) => connected[type].length > 4) || isIpInvestigation && connected.ips.length > 0;
            document.getElementById("more-entities").hidden = !hasMore;
            if (hasMore) Object.entries(connected).forEach(([type, entities]) =>
                entities.forEach(entity => document.getElementById("entity-list").append(entityButton(entity.value, type, entity.count))));
        }
        const chart = document.getElementById("activity-chart");
        if (!chart) { drawConnections(); return; }
        chart.replaceChildren();
        const buckets = Array.from({ length: 12 }, () => ({ total: 0, detections: 0 }));
        data.events.forEach(event => { const index = bucketOf(event); if (!event.isSnapshot && index >= 0) { buckets[index].total++; if (event.isDetection) buckets[index].detections++; } });
        const max = Math.max(1, ...buckets.map(bucket => bucket.total));
        [0, 0.5, 1].forEach(ratio => {
            const y = 130 - 110 * ratio;
            chart.append(svg("line", { x1: 25, y1: y, x2: 397, y2: y, class: "chart-grid" }));
            const label = svg("text", { x: 5, y: y + 3, class: "chart-label" }); label.textContent = (max * ratio).toFixed(max % 2 && ratio === .5 ? 1 : 0); chart.append(label);
        });
        buckets.forEach((bucket, index) => {
            const height = bucket.total / max * 110, detections = bucket.detections / max * 110;
            const label = formatTime(new Date(start + index * bucketWidth).toISOString()) + ": " + bucket.total + " events, " + bucket.detections + " detections";
            const group = svg("g", { class: "chart-bar", tabindex: "0", role: "button", "aria-label": label, "aria-pressed": "false", "data-bucket": index });
            const title = svg("title"); title.textContent = label; group.append(title);
            group.append(svg("rect", { x: 30 + index * 30.5, y: 130 - height, width: 17, height, rx: 2, class: "chart-base" }));
            group.append(svg("rect", { x: 30 + index * 30.5, y: 130 - height, width: 17, height: detections, rx: 2, class: "chart-detection" }));
            group.append(svg("rect", { x: 26 + index * 30.5, y: 10, width: 25, height: 126, rx: 3, class: "chart-hit" }));
            const activate = () => {
                state.bucket = state.bucket === index ? null : index;
                if (state.bucket !== null && state.kind === "snapshots") state.kind = "activity";
                applyFilters();
            };
            group.addEventListener("click", activate);
            group.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); activate(); } });
            chart.append(group);
        });
        drawConnections();
    }

    const relationshipGraph = document.getElementById("relationship-graph"), moreEntities = document.getElementById("more-entities");
    if (relationshipGraph) new ResizeObserver(drawConnections).observe(relationshipGraph);
    if (moreEntities) {
        moreEntities.open = state.expanded;
        moreEntities.addEventListener("toggle", event => { state.expanded = event.target.open; saveNavigation(); });
    }
    applyFilters(false);
    const signInLogs = window.BifrostUserSignInLogs?.bind(sourceData, event => {
        const target = byId.get(event.id);
        if (!target) return;
        clearFilters();
        state.page = Math.floor(data.events.indexOf(target) / 100);
        state.selected = target.id;
        applyFilters(false);
        selectEvent(target, true, event.id);
        const row = rows.find(item => item.dataset.eventId === target.id);
        if (row) {
            window.BifrostCollapsible?.reveal(row);
            row.focus({ preventScroll: true });
            row.scrollIntoView({ block: "center" });
        }
    });
    document.querySelector('[data-detail-tab="' + state.detailTab + '"]').click();
    if (savedInvestigation && restored.scroll) requestAnimationFrame(() => window.scrollTo({ top: restored.scroll, behavior: "instant" }));
    window.BifrostInvestigationProgress?.bind(sourceData, update => {
        const selected = state.selected, original = document.getElementById("evidence-source").value;
        const scroll = eventList.scrollTop, inspectorScroll = document.querySelector(".inspector").scrollTop;
        Object.assign(sourceData, update.result);
        Object.assign(data, sourceData, { events: signIns.merge(sourceData.events) });
        byId.clear();
        for (const event of data.events) for (const record of event.sourceRecords || [event]) byId.set(record.id, event);
        caseSelection?.update(data.events);
        urlPivot?.update(update.urlTargets);
        window.BifrostIbossRecategorization?.update(update.recategorizationTargets);
        window.BifrostEmailInvestigation?.update?.(update.emailTargets);
        window.BifrostFileInvestigation?.update?.(update.fileTargets);
        signInLogs?.update(sourceData);
        const sourceFilter = document.getElementById("source-filter");
        sourceFilter.replaceChildren(new Option("All sources", ""));
        for (const provider of new Set(data.events.map(event => event.provider).filter(Boolean))) sourceFilter.add(new Option(provider, "provider:" + provider));
        for (const source of new Set(data.events.map(event => event.source))) sourceFilter.add(new Option(source.replaceAll("_", " "), source));
        sourceFilter.value = state.source;
        if (!sourceFilter.value) state.source = "";
        setText("total-records", data.events.length);
        setText("total-detections", data.events.filter(event => event.isDetection).length);
        setText("total-devices", new Set(data.events.flatMap(event => event.devices).map(value => value.toLowerCase())).size);
        setText("total-ips", new Set(data.events.flatMap(event => event.ips)).size);
        setText("records-scanned", data.recordsScanned + " source records scanned");
        document.querySelector('[data-kind="snapshots"]').hidden = !data.events.some(event => event.isSnapshot);
        const behaviorLabel = document.getElementById("behavior-evidence-label");
        if (behaviorLabel) behaviorLabel.textContent = data.isLoading ? "Loading / provisional counts" : data.warnings.length ? "Partial evidence" : "Loaded evidence";
        const empty = document.getElementById("initial-empty");
        if (empty) empty.hidden = data.isLoading || data.events.length > 0;
        visualizedOutsideNetworks = undefined;
        applyFilters(false);
        if (selected && byId.has(selected)) selectEvent(byId.get(selected), false, original);
        eventList.scrollTop = scroll;
        document.querySelector(".inspector").scrollTop = inspectorScroll;
        window.dispatchEvent(new CustomEvent("bifrost-evidence-updated", { detail: sourceData }));
    });
})();
