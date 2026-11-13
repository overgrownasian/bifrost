(() => {
    "use strict";
    const outcomes = { succeeded: "Succeeded", unsuccessful: "Unsuccessful", pending: "Authorization pending", unknown: "Unknown" };
    function outcome(event) {
        const code = event.raw?.status?.errorCode;
        if (!Number.isInteger(code) || code < 0 || code > 2147483647) return "unknown";
        return code === 0 ? "succeeded" : code === 70016 ? "pending" : "unsuccessful";
    }
    function summarize(events, start, end, outsideOnly = false) {
        const rows = [...new Map(events.filter(e => e.source === "microsoft_graph").map(e => [e.id, e])).values()]
            .filter(event => !outsideOnly || event.outsideAuthenticationIps?.length > 0)
            .map(event => {
                const raw = event.raw || {};
                return { event, time: Date.parse(event.timestamp), outcome: outcome(event),
                    app: raw.appDisplayName || "Application not reported", appKey: raw.appId || raw.appDisplayName || "",
                    ip: event.authenticationIps?.[0] || "", outside: !!event.outsideAuthenticationIps?.length };
            }).sort((a, b) => (b.time || 0) - (a.time || 0));
        const counts = { succeeded: 0, unsuccessful: 0, pending: 0, unknown: 0, outside: 0 };
        const bins = Array.from({ length: 24 }, (_, i) => ({ start: start + (end - start) * i / 24, end: start + (end - start) * (i + 1) / 24, counts: { succeeded: 0, unsuccessful: 0, pending: 0, unknown: 0 }, total: 0 }));
        let unplotted = 0;
        for (const row of rows) {
            counts[row.outcome]++;
            if (row.outside) counts.outside++;
            row.bin = Number.isFinite(row.time) && row.time >= start && row.time <= end && end > start
                ? Math.min(23, Math.floor((row.time - start) / (end - start) * 24)) : null;
            if (row.bin === null) { unplotted++; continue; }
            bins[row.bin].counts[row.outcome]++;
            bins[row.bin].total++;
        }
        function groups(key, label) {
            const values = new Map();
            for (const row of rows) {
                if (!values.has(row[key])) values.set(row[key], { key: row[key], label: row[label] || "IP not reported", total: 0, unsuccessful: 0, outside: 0 });
                const group = values.get(row[key]);
                group.total++;
                if (row.outcome === "unsuccessful") group.unsuccessful++;
                if (row.outside) group.outside++;
            }
            return [...values.values()].sort((a, b) => b.total - a.total || a.label.localeCompare(b.label));
        }
        return { rows, counts, bins, unplotted, apps: groups("appKey", "app"), ips: groups("ip", "ip") };
    }
    function filter(rows, selection) {
        return rows.filter(row => (!selection.outcome || row.outcome === selection.outcome) &&
            (!selection.outside || row.outside) && (selection.app === null || row.appKey === selection.app) &&
            (selection.ip === null || row.ip === selection.ip) && (selection.bin === null || row.bin === selection.bin));
    }
    window.BifrostSignInPatterns = { outcomes, outcome, summarize, filter };
})();
