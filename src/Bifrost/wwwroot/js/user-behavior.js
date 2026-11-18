(() => {
    "use strict";
    const categories = [
        { key: "authentication", label: "Authentications", detail: "Recorded sign-ins and authentication challenges for this account, including successful, failed, pending and unknown outcomes." },
        { key: "web-browsing", label: "Web Browsing", detail: "iboss web request records, including allowed, blocked and connection requests. Counts requests, not unique sites or confirmed page visits." },
        { key: "email-sent", label: "Email sends", detail: "Recorded Send, Send as and Send on behalf actions by this actor." },
        { key: "sharing", label: "Sharing actions", detail: "Shares, new access grants, invitations and sharing links. Does not establish recipient access." },
        { key: "file-opened", label: "File opens", detail: "Google Drive views/previews and OneDrive/SharePoint access/preview records. Includes continued access and possible background activity; not proof of reading. Select an event for document details and Investigate file." },
        { key: "file-deleted", label: "File deletions", detail: "File deletion, trash and recycle-bin deletion records." },
        { key: "file-downloaded", label: "File downloads", detail: "File downloads, including full file sync downloads." },
        { key: "file-uploaded", label: "File uploads", detail: "File uploads, including full file sync uploads." },
        { key: "file-edited", label: "File edits", detail: "Reported file edits and modification records." },
        { key: "safe-links-clicked", label: "Safe Links clicks", detail: "Microsoft Safe Links click audit records, including blocks and warning overrides. Not a complete count of all link clicks." }
    ];
    function matchesActor(actor, query) {
        if (!actor || !query) return false;
        actor = actor.trim().toLowerCase(); query = query.trim().toLowerCase();
        if (actor === query) return true;
        if (query.includes("@") || query.includes("\\")) return false;
        return actor.split("@")[0].split("\\").at(-1) === query;
    }
    function summarize(events, query, identityEvidence = events) {
        const actors = new Set(identityEvidence.filter(event => matchesActor(event.account, query) &&
            ["Microsoft 365", "Google Workspace", "Silverfort", "iboss"].includes(event.provider) &&
            (event.provider !== "iboss" || /[@\\]/.test(event.account))).map(event => event.account.trim().toLowerCase()));
        const ambiguous = !query.includes("@") && !query.includes("\\") && actors.size > 1;
        return categories.map(category => {
            const matching = ambiguous ? [] : events.filter(event => !event.isSnapshot && matchesActor(event.account, query) &&
                (category.key === "authentication" ? event.isAuthentication === true : event.behaviorCategories?.includes(category.key)));
            const identities = matching.map(event => {
                let id = category.key === "authentication" ? event.signInId || event.behaviorId : event.behaviorId;
                if (/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id || "")) id = id.toLowerCase();
                return JSON.stringify([event.provider, event.account.toLowerCase(), !!id, id || event.id]);
            });
            return { ...category, ambiguous, count: new Set(identities).size, recordCount: matching.reduce((total, event) => total + (event.sourceRecords?.length || 1), 0), eventIds: new Set(matching.map(event => event.id)) };
        });
    }
    window.BifrostUserBehavior = { categories, matchesActor, summarize };
})();
