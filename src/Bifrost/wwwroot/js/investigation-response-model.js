(function(root){
    "use strict";
    const terminal = value => !["Queued", "Running"].includes(value);
    const available = (targets, actions) => targets.length && targets.length <= 25 ? actions.filter(action => targets.every(target => target.actions.includes(action.code)) && (!action.permission || targets.length === 1)) : [];
    const state = outcome => outcome === "VerifiedSuccessful" ? "enabled" : outcome === "Failed" ? "failed" : ["RequestAccepted", "VerificationPending"].includes(outcome) ? "pending" : ["Running", "Queued"].includes(outcome) ? "processing" : "unknown";
    const label = value => String(value).replace(/([a-z])([A-Z])/g,"$1 $2");
    const canConfirm = (plan, text, now = Date.now()) => !!plan && Date.parse(plan.expiresAt) > now && text === plan.confirmation;
    const latest = history => { const seen = new Set(); return history.filter(row => { const key = row.id + ":" + row.result.operation; if(seen.has(key))return false; seen.add(key);return true; }); };
    const access = role => ({reader:"View",read:"View",writer:"Edit",write:"Edit",commenter:"Comment",owner:"Owner",organizer:"Manager",fileOrganizer:"Content manager"}[role]||role);
    const audience = permission => !permission.link ? permission.principal : permission.scope === "anyone" ? "Anyone with the link" : permission.scope === "organization" ? "Organization: "+permission.principal : "Specific people link: "+permission.principal;
    const fileUrl = target => {try{const url=new URL(target?.facts?.["Current location"]);return url.protocol==="https:"&&!url.username&&!url.password?url.href:null;}catch{return null;}};
    const api={terminal,available,state,label,canConfirm,latest,access,audience,fileUrl};
    if(typeof module === "object" && module.exports)module.exports=api;else root.BifrostResourceResponse=api;
})(typeof window === "undefined" ? globalThis : window);
