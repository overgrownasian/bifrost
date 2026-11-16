(() => {
    "use strict";
    const $ = id => document.getElementById(id), dialog = $("safe-links-modal");
    if (!dialog) return;
    const form = $("safe-links-query"), launch = $("open-safe-links"), refresh = form.querySelector('button[type="submit"]');
    const account = $("safe-links-account"), action = $("safe-links-action"), outside = $("safe-links-outside");
    const networkVersion = form.querySelector('[name="NetworkPolicyVersion"]').value;
    const format = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZoneName: "short" });
    const time = value => Number.isFinite(Date.parse(value)) ? format.format(new Date(value)) : "Time not reported";
    const element = (tag, text, css) => { const node = document.createElement(tag); if (text !== undefined) node.textContent = text; if (css) node.className = css; return node; };
    const fact = (event, label) => event.facts.find(f => f.label === label)?.value || "Not reported";
    const actionLabel = value => ({ ClickAllowed: "Allowed", ClickBlocked: "Blocked" })[value] || value;
    const clickThrough = value => /^(1|true)$/i.test(value) ? "Yes" : /^(0|false)$/i.test(value) ? "No" : value;
    const text = value => typeof value === "string" ? value.trim() : "";
    const preview = (value, length) => value.length > length ? value.slice(0, length) + "…" : value;
    function clickStory(event) {
        const actor = event.account || result.account;
        const url = text(event.raw?.Url), app = fact(event, "Application");
        const queryAt = url.search(/[?#]/);
        const shownUrl = preview(queryAt < 0 ? url : url.slice(0, queryAt + 1) + "…", 100);
        let story = actor + " clicked a link" + (url ? " to " + shownUrl : " (URL not reported)");
        if (app.toLowerCase() !== "email") return story + (app === "Not reported" ? ". Application not reported." : " in " + app + ".");
        const email = event.relatedEmail;
        if (!email) return story + " in an email. Sender and subject unavailable.";
        const address = text(email.SenderFromAddress), name = text(email.SenderDisplayName), subject = text(email.Subject);
        const sender = name && address ? preview(name, 100) + " <" + preview(address, 254) + ">" :
            address ? preview(address, 254) : name ? preview(name, 100) + " (sender address not reported)" : "an unreported sender";
        return story + " in an email from " + sender + (subject ? " with subject “" + preview(subject, 180) + "”." : ". Subject not reported.");
    }
    let result = null, controller = null, limit = 50, loadedKey = "";
    const timeRange = window.BifrostTimeRange.bind(form, "safe-links");

    function render() {
        if (!result) return;
        const matching = result.events.filter(event => (!action.value || fact(event, "Action at click time") === action.value) &&
            (!outside.checked || event.outsideSourceIps?.length > 0));
        $("safe-links-list-count").textContent = "Showing " + Math.min(limit, matching.length) + " of " + matching.length +
            " matching click records (" + result.events.length + " loaded).";
        const rows = $("safe-links-rows"); rows.replaceChildren();
        for (const event of matching.slice(0, limit)) {
            const row = element("tr"), when = element("td"), url = element("td"), outcome = element("td"), network = element("td");
            if (event.outsideSourceIps?.length) row.className = "sign-in-outside-row";
            when.append(element("span", time(event.timestamp)), element("small", fact(event, "Application")));
            url.append(element("p", clickStory(event), "safe-links-story"));
            const details = element("details", undefined, "sign-in-evidence"), facts = element("dl", undefined, "sign-in-facts");
            details.append(element("summary", "Click evidence"));
            for (const item of event.facts) facts.append(element("dt", item.label), element("dd", item.timestamp ? time(item.timestamp) : item.value));
            details.append(facts, element("p", event.interpretation));
            const raw = element("details", undefined, "sign-in-evidence");
            raw.append(element("summary", "Original Defender record"), element("pre", JSON.stringify(event.raw, null, 2)));
            if (event.relatedEmail) {
                const emailRaw = element("details", undefined, "sign-in-evidence");
                emailRaw.append(element("summary", "Related Defender email record"), element("pre", JSON.stringify(event.relatedEmail, null, 2)));
                details.append(emailRaw);
            }
            details.append(raw);
            if (window.BifrostEvidenceLocker) details.append(window.BifrostEvidenceLocker.button(event, [result]));
            url.append(details);
            outcome.append(element("strong", actionLabel(fact(event, "Action at click time"))), element("small", "Threat: " + fact(event, "Threat verdict at click time")),
                element("small", "Continued through warning: " + clickThrough(fact(event, "Continued through warning"))));
            network.append(element("span", fact(event, "Client IP")), element("small", window.BifrostSignIns.networkDescription(event)));
            for (const ip of event.sourceIps || []) {
                const info = result.ipDetails?.[ip];
                if (info) network.append(element("small", [window.BifrostReputation?.relayLabel(info), info.networkLabel, info.matchedCidr, info.message, info.country, info.network, info.asn].filter(Boolean).join(" / ")));
            }
            row.append(when, url, outcome, network); rows.append(row);
        }
        $("safe-links-more").hidden = matching.length <= limit;
    }

    async function load(event) {
        event?.preventDefault();
        if (controller) return;
        const windowRange = timeRange.read();
        if (!windowRange) return;
        const request = new AbortController(); controller = request;
        const status = $("safe-links-status");
        const body = new FormData(form), { start, end } = windowRange;
        const key = account.value.trim().toLowerCase() + ":" + timeRange.key();
        body.set("Query.Account", account.value.trim());
        body.set("Query.Start", start.toISOString());
        body.set("Query.End", end.toISOString());
        result = null; loadedKey = ""; $("safe-links-results").hidden = true;
        status.classList.remove("warning-text"); status.textContent = "Loading click history and related email details from Microsoft Defender…";
        refresh.disabled = account.disabled = true; timeRange.setBusy(true); form.setAttribute("aria-busy", "true");
        let timedOut = false;
        const slow = setTimeout(() => { status.textContent = "Still loading Microsoft Defender click history…"; }, 15000);
        const deadline = setTimeout(() => { timedOut = true; request.abort(); }, 150000);
        try {
            const response = await fetch(form.action, { method: "POST", body, signal: request.signal, credentials: "same-origin", redirect: "error" });
            if (!response.headers.get("content-type")?.includes("application/json")) throw new Error("Session expired or the server could not respond. Reload the investigation and try again.");
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || "Could not load click history. Reload the investigation and try again.");
            if (data.networkPolicyVersion !== networkVersion) throw new Error("Network ranges changed. Run the investigation again.");
            if (request.signal.aborted) return;
            const warnings = [...data.warnings, ...data.enrichmentWarnings, ...(data.networkPolicyWarning ? [data.networkPolicyWarning] : [])];
            status.classList.toggle("warning-text", warnings.length > 0);
            status.textContent = data.warnings.length && !data.events.length ? "Could not load clicks. " + warnings.join(" ") :
                (data.warnings.length ? "Partial click history. " : "Microsoft Defender click history loaded. ") + warnings.join(" ");
            if (data.warnings.length && !data.events.length) return;
            const emailClicks = data.events.filter(record => fact(record, "Application").toLowerCase() === "email");
            if (emailClicks.length) status.textContent += " Related emails matched for " + emailClicks.filter(record => record.relatedEmail).length + " of " + emailClicks.length + " email click records.";
            result = data; limit = 50; action.replaceChildren(new Option("All actions", "")); outside.checked = false;
            const counts = new Map();
            for (const record of result.events) { const name = fact(record, "Action at click time"); counts.set(name, (counts.get(name) || 0) + 1); }
            const totals = $("safe-links-counts"); totals.replaceChildren();
            for (const [name, count] of [["Click records", result.events.length], ...counts]) {
                const item = element("div"); item.append(element("dt", actionLabel(name)), element("dd", count)); totals.append(item);
            }
            for (const name of counts.keys()) action.add(new Option(actionLabel(name), name));
            $("safe-links-window").textContent = result.account + " • " + time(result.start) + " to " + time(result.end);
            if (!result.events.length) status.textContent = "No click records returned for this identity and window. This does not establish that the user clicked no links. " + warnings.join(" ");
            $("safe-links-results").hidden = false; loadedKey = key; render();
        } catch (error) {
            status.classList.add("warning-text");
            status.textContent = request.signal.aborted ? (timedOut ? "The click query took too long. Try a shorter lookback." : "Query canceled. Refresh to try again.") : error.message;
        } finally {
            clearTimeout(slow); clearTimeout(deadline); controller = null;
            refresh.disabled = account.disabled = false; timeRange.setBusy(false); form.removeAttribute("aria-busy");
        }
    }
    launch.disabled = false;
    launch.addEventListener("click", () => { dialog.showModal(); document.body.classList.add("sign-in-open"); if (account.value && (!result || loadedKey !== account.value.trim().toLowerCase() + ":" + timeRange.key())) load(); });
    $("close-safe-links").addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => { controller?.abort(); document.body.classList.remove("sign-in-open"); launch.focus(); });
    form.addEventListener("submit", load);
    action.addEventListener("change", () => { limit = 50; render(); });
    outside.addEventListener("change", () => { limit = 50; render(); });
    $("safe-links-more").addEventListener("click", () => { limit += 50; render(); });
})();
