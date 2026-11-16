(() => {
    "use strict";
    const dateFormat = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
    const date = value => value && Number.isFinite(Date.parse(value)) ? dateFormat.format(new Date(value)) : "Not reported";
    document.querySelectorAll("[data-reputation-time]").forEach(node => { node.textContent = date(node.dateTime); });
    const $ = id => document.getElementById(id), dialog = $("ip-reputation-modal");
    if (!dialog) return;
    const form = $("abuseipdb-query"), status = $("abuseipdb-status"), fields = $("abuseipdb-fields"), check = $("abuseipdb-check");
    let request, trigger;
    function element(tag, text, className) {
        const node = document.createElement(tag); node.textContent = text;
        if (className) node.className = className;
        return node;
    }
    async function lookup() {
        request?.abort();
        const controller = new AbortController(); request = controller;
        const timer = setTimeout(() => controller.abort("timeout"), 20000);
        check.disabled = true; fields.hidden = true; fields.replaceChildren();
        status.textContent = "Checking AbuseIPDB…"; status.classList.remove("warning-text");
        try {
            const response = await fetch(form.action, { method: "POST", body: new FormData(form), headers: { Accept: "application/json" }, signal: controller.signal });
            if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("response");
            const result = await response.json();
            if (controller.signal.aborted) return;
            if (!response.ok || result.status !== "available") {
                status.textContent = result.error || result.message || "No reputation information returned.";
                status.classList.add("warning-text"); return;
            }
            status.textContent = (result.cached ? "Cached result. " : "") + result.message;
            for (const [label, value] of [
                ["Abuse confidence", result.confidenceScore + " / 100"], ["Reports (90 days)", result.totalReports],
                ["Distinct reporters", result.distinctReporters], ["Last reported", date(result.lastReportedAt)],
                ["ISP", result.isp], ["Usage type", result.usageType], ["Domain", result.domain], ["Country", result.countryCode],
                ["Tor exit (reported)", result.isTor === true ? "Yes" : result.isTor === false ? "No" : null], ["Checked", date(result.checkedAt)]
            ]) fields.append(element("dt", label), element("dd", value ?? "Not reported"));
            fields.hidden = false;
        } catch {
            if (controller.signal.aborted && controller.signal.reason !== "timeout") return;
            status.textContent = controller.signal.reason === "timeout" ? "AbuseIPDB took too long. Try again later." : "Could not load AbuseIPDB details. Refresh the page, check your sign-in, and try again.";
            status.classList.add("warning-text");
        } finally { clearTimeout(timer); if (request === controller) { request = null; check.disabled = false; } }
    }
    form.addEventListener("submit", event => { event.preventDefault(); lookup(); });
    $("close-ip-reputation").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => { request?.abort("closed"); document.body.classList.remove("sign-in-open"); trigger?.focus({ preventScroll: true }); });
    function feedChecks(ip, investigation) {
        const info = investigation.ipReputations?.[ip];
        const publicFeeds = info?.publicFeedsApplicable !== false && info?.status !== "not-public";
        return (investigation.reputationFeeds || []).filter(feed => publicFeeds || feed.id === "bifrost-managed").map(feed => {
            const matches = (info?.matches || []).filter(match => match.source === feed.name);
            const status = feed.status === "Stale" && feed.error ? "Refresh failed" : feed.status;
            let label, tone = "incomplete";
            if (matches.length) {
                label = status === "Refresh failed" ? "Matched (refresh failed)" : "Matched";
                tone = "matched";
            } else if (status === "Disabled" || info?.status === "disabled") { label = "Disabled"; tone = "muted"; }
            else if (!info || investigation.isDemo) { label = "Not checked"; tone = "muted"; }
            else if (["Current", "Stale"].includes(status)) { label = "Clear"; tone = "clear"; }
            else label = ["Unavailable", "Refresh failed"].includes(status) ? status : "Unavailable";
            return { name: feed.name, label, tone };
        });
    }
    function summary(ips, investigation) {
        const entries = [...new Set(ips)].map(ip => investigation.ipReputations?.[ip]);
        if (investigation.isDemo || !entries.length || entries.every(entry => !entry)) return { label: "Not checked", tone: "muted" };
        if (entries.some(entry => entry?.matches?.length)) return { label: "Matched", tone: "matched" };
        const applicable = entries.filter(entry => entry?.status !== "not-public");
        if (!applicable.length) return { label: "Not applicable", tone: "muted" };
        if (applicable.every(entry => entry?.status === "disabled")) return { label: "Disabled", tone: "muted" };
        const checks = [...new Set(ips)].flatMap(ip => feedChecks(ip, investigation));
        if (applicable.every(entry => ["not-listed", "unknown"].includes(entry?.status)) && checks.length &&
            checks.every(check => check.tone === "clear"))
            return { label: "Clear", tone: "clear" };
        return { label: "Incomplete", tone: "incomplete" };
    }
    function renderSummary(container, ips, investigation) {
        const result = summary(ips, investigation);
        container.replaceChildren(element("span", "IP Reputation Lists: "), element("strong", result.label, "reputation-" + result.tone));
        container.title = "Applies to IPs in this evidence. Clear means no matches in the checked lists; it is not a safety verdict. Private and special-use IPs are checked only against Bifrost's managed list.";
    }
    function render(container, ip, investigation) {
        const info = investigation.ipReputations?.[ip];
        const block = element("div", "", "ip-reputation-context");
        const named = info?.networkLabel ? info : investigation.ipDetails?.[ip];
        const relay = investigation.ipDetails?.[ip]?.privateRelay;
        if (relay) {
            const label = element("p", relayLabel(investigation.ipDetails[ip]), "private-relay-label");
            label.title = relay.cidr + " · Apple egress feed downloaded " + date(relay.downloadedAt);
            block.append(label);
        }
        if (named?.networkLabel) block.append(element("p", named.networkLabel + " (" + (named.isInternalNetwork ? "Internal" : "External") + ", " + named.matchedCidr + ")", "named-network-label"));
        const checks = feedChecks(ip, investigation).filter(check => check.label !== "Disabled");
        const result = summary([ip], investigation);
        const matched = checks.filter(check => check.tone === "matched").length;
        const counted = checks.length && info && !investigation.isDemo && !["not-public", "disabled"].includes(info.status);
        const incomplete = counted && (result.tone === "incomplete" || checks.some(check => check.tone === "incomplete" || /refresh failed/i.test(check.label)));
        const label = "IP Blocklists: " + (counted ? "Matched " + matched + "/" + checks.length : result.label);
        const disclosure = element("details", "", "reputation-disclosure");
        const heading = element("summary", label, "reputation-" + result.tone);
        if (incomplete) heading.append(element("small", " · Incomplete", "reputation-incomplete"));
        if (info?.checkedAt) heading.title = "Checked " + date(info.checkedAt);
        disclosure.append(heading);
        if (checks.length) {
            const list = element("ul", "", "reputation-check-list");
            list.setAttribute("aria-label", "IP reputation list results for " + ip);
            for (const check of checks) {
                const row = element("li", "", "reputation-check reputation-" + check.tone);
                row.append(element("span", check.name), element("strong", check.label));
                list.append(row);
            }
            disclosure.append(list);
        }
        for (const match of info?.matches || []) {
            const item = element("div", "", "reputation-match");
            const source = element("a", match.source); source.href = match.sourceUrl; source.target = "_blank"; source.rel = "noopener noreferrer";
            item.append(source, element("p", match.indicator + ". " + match.description));
            if (!(investigation.reputationFeeds || []).some(feed => feed.id === "bifrost-managed" && feed.name === match.source))
                item.append(element("p", "Source published " + date(match.publishedAt) + "; downloaded " + date(match.downloadedAt) + ".", "muted"));
            disclosure.append(item);
        }
        block.append(checks.length || info?.matches?.length ? disclosure : element("p", label, "reputation-muted"));
        if (info?.canCheckAbuseIpDb) {
            const button = element("button", "Check AbuseIPDB", "text-button"); button.type = "button";
            button.setAttribute("aria-label", "Check " + ip + " with AbuseIPDB"); button.setAttribute("aria-haspopup", "dialog");
            button.disabled = dialog.dataset.configured !== "true";
            button.addEventListener("click", () => {
                trigger = button; $("abuseipdb-ip").value = info.ip; $("reputation-ip").textContent = info.ip;
                dialog.showModal(); document.body.classList.add("sign-in-open"); lookup();
            });
            block.append(button, element("p", button.disabled ? "AbuseIPDB API key is not configured." : "Sends this IP to AbuseIPDB on request. Cached for 12 hours.", "ip-context-note"));
        }
        container.append(block);
    }
    function listed(ips, investigation) { return ips.filter(ip => investigation.ipReputations?.[ip]?.matches?.length > 0); }
    function relayLabel(info) { return info?.privateRelay ? "Apple iCloud Private Relay" : ""; }
    window.BifrostReputation = { render, listed, feedChecks, summary, renderSummary, relayLabel };
})();
