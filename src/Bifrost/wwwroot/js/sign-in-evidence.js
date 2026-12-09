(() => {
    "use strict";
    const records = event => event.sourceRecords || [event];
    const sourceLabel = event => [...new Set(records(event).map(record => record.source === "microsoft_graph" ? "Microsoft Graph" : record.source === "iboss_api" ? "iboss API" : "Adlumin"))].join(" + ");
    const recordLabel = record => record.source === "iboss_api" ? "iboss API / URL log" : record.source === "microsoft_graph" ? "Microsoft Graph / Entra sign-in" :
        "Adlumin / " + (record.signInId ? "Entra sign-in / " : record.signInAuditId ? "Entra sign-in audit / " : "") + record.source.replaceAll("_", " ");
    const unique = values => [...new Map(values.map(value => [value.toLowerCase(), value])).values()];
    function merge(events) {
        const groups = new Map();
        for (const event of new Map(events.flatMap(records).map(event => [event.id, event])).values()) {
            // Exact native attempt IDs and accounts only; session/correlation IDs and timing cannot join attempts.
            const id = event.signInId || event.signInAuditId;
            const normalizedId = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id || "") ? id.toLowerCase() : id;
            const key = event.webRequestId && event.provider === "iboss" && event.account?.trim()
                ? JSON.stringify(["iboss", event.webRequestId, event.account.trim().toLowerCase()])
                : id && event.account?.trim() ? JSON.stringify([normalizedId, event.account.trim().toLowerCase()]) : "record:" + event.id;
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(event);
        }
        const merged = [];
        for (const group of groups.values()) {
            if (group.length === 1) { merged.push(group[0]); continue; }
            const primary = group.find(event => event.source === "microsoft_graph") || group.find(event => event.signInId) || group[0];
            const severityOrder = ["unknown", "informational", "low", "medium", "high", "critical"];
            const severity = group.reduce((value, event) => severityOrder.indexOf(event.severity) > severityOrder.indexOf(value) ? event.severity : value, "unknown");
            const isDetection = group.some(event => event.isDetection);
            const authentication = event => event.facts?.find(fact => fact.label === "Authentication")?.value;
            const otherAuthentication = unique(group.filter(event => event !== primary).map(authentication)
                .filter(value => value && value !== authentication(primary) && value !== "Method not reported" && !value.startsWith("Method not reported (reported code ")));
            const summary = otherAuthentication.length ? "Authentication (other original logs): " + otherAuthentication.join("; ") + ". " + (primary.summary || "") : primary.summary;
            merged.push({ ...primary, severity, isDetection, kindLabel: isDetection ? "Detection" : primary.kindLabel,
                summary,
                outsideSourceIps: unique(group.flatMap(event => event.outsideSourceIps || [])),
                outsideAuthenticationIps: unique(group.flatMap(event => event.outsideAuthenticationIps || [])),
                ips: unique(group.flatMap(event => event.ips)), devices: unique(group.flatMap(event => event.devices)),
                sourceRecords: [primary, ...group.filter(event => event !== primary)] });
        }
        return merged.sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));
    }
    function refresh(previous, result) {
        const events = new Map((result.warnings.length ? previous : []).map(event => [event.id, event]));
        result.events.forEach(event => events.set(event.id, event));
        return [...events.values()];
    }
    function matchesSource(event, source) {
        return !source || records(event).some(record => source.startsWith("provider:") ? record.provider === source.slice(9) : record.source === source);
    }
    function networkDescription(event) {
        const assessment = event.sourceNetwork || event.authenticationNetwork;
        if (!assessment) return "";
        const subject = event.isAuthentication ? "Authentication source" : "Activity source";
        if (assessment.status === "unavailable") return "Expected networks are unavailable. Review the list on Connections.";
        if (assessment.status === "unknown") return subject + " IP unavailable; network match is unknown.";
        return subject + ": " + assessment.addresses.map(address => address.address +
            (address.networkLabel ? " — " + address.networkLabel + (address.namedRange ? " [" + address.namedRange + "]" : "") : "") +
            (address.matchedRange ? " (within " + address.matchedRange + ")" :
            address.isPublic === false ? " (private or special-use address; outside origin not inferred)" : " (outside expected networks)")).join("; ");
    }
    function entityValues(event, type) {
        if (type === "users") return typeof event.account === "string" && event.account.trim() && event.accountLabel !== "Reporting service" ? [event.account.trim()] : [];
        return ["devices", "ips"].includes(type) && Array.isArray(event[type]) ? event[type] : [];
    }
    function timelineEvents(events, state, start, end) {
        return events.filter(event => {
            const bucket = event.timestamp ? Math.min(11, Math.max(0, Math.floor((Date.parse(event.timestamp) - start) / ((end - start) / 12)))) : -1;
            return (state.kind !== "detections" || event.isDetection) &&
                (state.kind !== "activity" || !event.isSnapshot) &&
                (state.kind !== "snapshots" || event.isSnapshot) && matchesSource(event, state.source) &&
                (!state.outsideNetworks || event.outsideSourceIps?.length > 0) &&
                (!state.behaviorIds || state.behaviorIds.has(event.id)) &&
                (!state.searchMatch || state.searchMatch(event)) &&
                (!state.entity || entityValues(event, state.entity.type).some(value => value.toLowerCase() === state.entity.value.toLowerCase())) &&
                (state.bucket === null || !event.isSnapshot && bucket === state.bucket);
        });
    }
    function timelinePage(events, state, start, end) {
        const matching = timelineEvents(events, state, start, end);
        const pages = Math.max(1, Math.ceil(matching.length / 100));
        const page = Math.min(pages - 1, Math.max(0, state.page));
        return { events: matching.slice(page * 100, (page + 1) * 100), total: matching.length, page, pages };
    }
    function connectedEntities(events, outsideNetworks, includeUsers = false) {
        const scope = outsideNetworks ? events.filter(event => event.outsideSourceIps?.length > 0) : events;
        return Object.fromEntries((includeUsers ? ["users", "devices", "ips"] : ["devices", "ips"]).map(type => {
            const counts = new Map();
            for (const event of scope) {
                const values = outsideNetworks && type === "ips" ? event.outsideSourceIps : entityValues(event, type);
                for (const [key, value] of new Map(values.map(value => [value.toLowerCase(), value]))) {
                    counts.set(key, { value, count: (counts.get(key)?.count ?? 0) + 1 });
                }
            }
            return [type, [...counts.values()].sort((a, b) => b.count - a.count)];
        }));
    }
    window.BifrostSignIns = { merge, refresh, matchesSource, sourceLabel, recordLabel, networkDescription, timelineEvents, timelinePage, connectedEntities, entityValues };
})();
