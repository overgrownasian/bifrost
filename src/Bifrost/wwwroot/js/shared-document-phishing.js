(() => {
    "use strict";
    function documentId(value) {
        value = (value || "").trim();
        if (/^[a-zA-Z0-9_-]{5,256}$/.test(value)) return value;
        if (value.length > 1024 || /[\x00-\x20]/.test(value)) return null;
        try {
            const url = new URL(value);
            if (url.protocol !== "https:" || url.username || url.password || url.port) return null;
            let id;
            if (url.hostname === "docs.google.com")
                id = url.pathname.match(/^\/(?:document|spreadsheets|presentation|drawings|forms)\/(?:u\/\d+\/)?d\/([a-zA-Z0-9_-]{5,256})(?:\/|$)/)?.[1];
            else if (url.hostname === "drive.google.com") {
                id = url.pathname.match(/^\/file\/(?:u\/\d+\/)?d\/([a-zA-Z0-9_-]{5,256})(?:\/|$)/)?.[1];
                if (!id && /^\/(?:open|uc)$/.test(url.pathname) && url.searchParams.getAll("id").length === 1) id = url.searchParams.get("id");
            }
            return id && /^[a-zA-Z0-9_-]{5,256}$/.test(id) ? id : null;
        } catch { return null; }
    }
    function search(step, values) {
        const account = (values.account || "").trim();
        if (step === "file" || step === "document-web") {
            const id = documentId(values.document);
            if (!id) return { error: "Enter an original Google Docs or Drive document URL, or its document ID.", field: "document" };
            return { kind: step === "file" ? "File" : "URL", account: id };
        }
        if (step === "email") {
            const field = values.mailField;
            if (!["Recipient", "Sender", "SenderDisplayName", "Subject", "NetworkMessageId", "InternetMessageId"].includes(field)) return { error: "Choose a message search field.", field: "mail-field" };
            const value = (values.mailValue || "").trim() || (field === "Recipient" ? account : "");
            return value ? { kind: "Email", account: value, emailField: field } : { error: "Enter a message search value or a reported account for a recipient search.", field: "mail-value" };
        }
        if (step === "destination") {
            const value = (values.destination || "").trim();
            return value ? { kind: "URL", account: value } : { error: "Enter the suspected destination URL or domain. If it is unknown, review the account to find the link.", field: "destination" };
        }
        if (step === "discover" || step === "account")
            return account ? { kind: "User", account } : { error: "Enter the reported account above, using its full address.", field: "account" };
        return { error: "Choose an investigation step." };
    }
    window.BifrostPhishingWorkflow = { documentId, search };
    if (typeof document === "undefined") return;
    const form = document.getElementById("phishing-workflow");
    if (!form) return;
    const field = name => document.getElementById("phishing-" + name);
    const timeRange = window.BifrostTimeRange.bind(form, "phishing");
    form.querySelectorAll("button[data-step]").forEach(button => { button.disabled = false; });
    form.addEventListener("submit", event => {
        const button = event.submitter;
        const query = search(button?.dataset.step, {
            account: field("account").value, document: field("document").value,
            destination: field("destination").value, mailField: field("mail-field").value, mailValue: field("mail-value").value
        });
        const error = field("error");
        error.hidden = true;
        if (query.error) {
            event.preventDefault(); error.textContent = query.error; error.hidden = false;
            if (query.field) field(query.field).focus();
            return;
        }
        const range = timeRange.read();
        if (!range) { event.preventDefault(); return; }
        field("search-value").value = query.account;
        field("search-kind").value = query.kind;
        field("email-field").value = query.emailField || "Recipient";
        field("start-utc").value = range.start.toISOString();
        field("end-utc").value = range.end.toISOString();
        form.action = button.dataset.action;
    });
})();
