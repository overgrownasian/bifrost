(() => {
    "use strict";
    const records = event => event.sourceRecords || [event];
    const sourceLabel = event => [...new Set(records(event).map(record => record.source === "microsoft_graph" ? "Microsoft Graph" : "Adlumin"))].join(" + ");
    const unique = values => [...new Map(values.map(value => [value.toLowerCase(), value])).values()];
    function merge(events) {
        const groups = new Map();
        for (const event of events) {
            // Only a provider-issued sign-in ID plus the same account establishes identity.
            const id = event.signInId;
            const normalizedId = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id || "") ? id.toLowerCase() : id;
            const key = id && event.account ? JSON.stringify([normalizedId, event.account.toLowerCase()]) : "record:" + event.id;
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(event);
        }
        const merged = [];
        for (const group of groups.values()) {
            const graph = group.find(event => event.source === "microsoft_graph");
            if (!graph || !group.some(event => event.source !== "microsoft_graph")) { merged.push(...group); continue; }
            const severityOrder = ["unknown", "informational", "low", "medium", "high", "critical"];
            const severity = group.reduce((value, event) => severityOrder.indexOf(event.severity) > severityOrder.indexOf(value) ? event.severity : value, "unknown");
            const isDetection = group.some(event => event.isDetection);
            merged.push({ ...graph, severity, isDetection, kindLabel: isDetection ? "Detection" : graph.kindLabel,
                outsideSourceIps: unique(group.flatMap(event => event.outsideSourceIps || [])),
                outsideAuthenticationIps: unique(group.flatMap(event => event.outsideAuthenticationIps || [])),
                ips: unique(group.flatMap(event => event.ips)), devices: unique(group.flatMap(event => event.devices)),
                sourceRecords: [graph, ...group.filter(event => event !== graph)] });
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
    function timelineEvents(events, state, start, end) {
        return events.filter(event => {
            const bucket = event.timestamp ? Math.min(11, Math.max(0, Math.floor((Date.parse(event.timestamp) - start) / ((end - start) / 12)))) : -1;
            return (state.kind !== "detections" || event.isDetection) &&
                (state.kind !== "activity" || !event.isSnapshot) &&
                (state.kind !== "snapshots" || event.isSnapshot) && matchesSource(event, state.source) &&
                (!state.outsideNetworks || event.outsideSourceIps?.length > 0) &&
                (!state.behaviorIds || state.behaviorIds.has(event.id)) &&
                (!state.entity || event[state.entity.type].some(value => value.toLowerCase() === state.entity.value.toLowerCase())) &&
                (state.bucket === null || !event.isSnapshot && bucket === state.bucket);
        });
    }
    function timelinePage(events, state, start, end) {
        const matching = timelineEvents(events, state, start, end);
        const pages = Math.max(1, Math.ceil(matching.length / 100));
        const page = Math.min(pages - 1, Math.max(0, state.page));
        return { events: matching.slice(page * 100, (page + 1) * 100), total: matching.length, page, pages };
    }
    window.BifrostSignIns = { merge, refresh, matchesSource, sourceLabel, networkDescription, timelineEvents, timelinePage };
})();
