/* Shared, pure presentation rules: provider results remain distinct from requested changes. */
((root, factory) => { const model = factory(); if (typeof module === 'object') module.exports = model; else root.BifrostResponse = model; })(typeof window === 'object' ? window : {}, () => {
    'use strict';
    const labels = { Contain:'Contain compromised account', ResetPassword:'Reset password', RevokeSessions:'Revoke sessions', Restore:'Restore account access', Disable:'Disable account', Enable:'Re-enable account' };
    const states = { Enabled:['Enabled','enabled','✓'], Disabled:['Disabled','disabled','⊘'], PartiallyDisabled:['Partially disabled','pending','◷'], PendingSynchronization:['Pending synchronization','pending','◷'], Unknown:['Status unknown','unknown','?'], NotFound:['Not found','unknown','⌕'], NotConfigured:['Not enabled','unknown','—'], Unavailable:['Unavailable','unknown','?'], Error:['Error','failed','⚠'], Queued:['Queued','unknown','◷'], Running:['Running','processing','◌'], Processing:['Processing','processing','◌'], RequestAccepted:['Request accepted','pending','✓'], VerificationPending:['Verification pending','pending','◷'], VerifiedSuccessful:['Verified successful','enabled','✓'], Failed:['Failed','failed','⚠'], Partial:['Partially complete','pending','⚠'], Skipped:['Skipped','unknown','—'], Unsupported:['Unsupported','unknown','—'] };
    function overall(accounts) {
        const applicable = accounts.filter(x => !['NotConfigured','NotFound'].includes(x.state));
        const found = accounts.filter(x => x.account), enabled = found.filter(x=>x.account.enabled===true), disabled = found.filter(x=>x.account.enabled===false);
        const unknown = applicable.some(x=>!x.account || typeof x.account.enabled!=='boolean');
        const state = enabled.length && disabled.length ? 'PartiallyDisabled' : unknown || !found.length ? 'Unknown' : disabled.length===found.length ? 'Disabled' : 'Enabled';
        let warning = enabled.length && disabled.length ? disabled.map(x=>x.provider).join(', ') + ' disabled; ' + enabled.map(x=>x.provider).join(', ') + ' still enabled. Identity containment is incomplete.' : '';
        if (unknown) warning += (warning ? ' ' : '') + 'One or more provider states could not be verified. Full containment is not established.';
        return {state, linked:found.length, warning};
    }
    function outcome(row, action) {
        if (row.outcome) return row.outcome;
        if (row.status==='Succeeded') return ['ResetPassword','RevokeSessions'].includes(row.action || action) ? 'RequestAccepted' : 'VerifiedSuccessful';
        return row.status==='Unknown' ? 'VerificationPending' : row.status;
    }
    function resultSummary(rows, action) {
        const done = rows.filter(r=>!['Queued','Running'].includes(outcome(r,action))).length;
        const state = !rows.length ? 'No results recorded' : done<rows.length ? 'In progress' : rows.some(r=>['Failed','Partial','Skipped','Unsupported','VerificationPending','PendingSynchronization'].includes(outcome(r,action))) ? 'Partially complete' : rows.some(r=>outcome(r,action)==='RequestAccepted') ? 'Requests accepted' : rows.every(r=>outcome(r,action)==='VerifiedSuccessful') ? 'Verified complete' : 'Completion unconfirmed';
        return {done,total:rows.length,state};
    }
    function groupHistory(history) {
        const groups = new Map();
        for (const entry of [...history].reverse()) {
            let group = groups.get(entry.id);
            if (!group) { group={...entry,results:[],previous:[],started:false}; groups.set(entry.id,group); }
            let details; try { details=JSON.parse(entry.details); } catch { details=null; }
            if (entry.stage==='Started') { group.started=true; group.at=entry.at; group.previous=Array.isArray(details)?details:[]; }
            else if (details?.Provider) {
                const row={provider:details.Provider,status:details.Status || entry.stage,message:details.Message || '',action:details.Action || entry.action,outcome:details.Outcome,accountId:details.AccountId,accountLogin:details.AccountLogin,previousEnabled:details.PreviousEnabled};
                const i=group.results.findIndex(r=>r.provider===row.provider && r.action===row.action);
                if(i<0)group.results.push(row);else group.results[i]=row;
            }
        }
        return [...groups.values()].sort((a,b)=>Date.parse(b.at)-Date.parse(a.at));
    }
    function filterHistory(groups, filters) {
        return groups.filter(g=>(!filters.investigation || g.investigation===filters.investigation) && (!filters.action || g.action===filters.action || g.results.some(r=>r.action===filters.action)) &&
            (!filters.provider || g.results.some(r=>r.provider===filters.provider) || g.previous.some(r=>r.Provider===filters.provider)) &&
            (!filters.result || g.results.some(r=>outcome(r,g.action)===filters.result)) && (!filters.from || Date.parse(g.at)>=Date.parse(filters.from)) && (!filters.to || Date.parse(g.at)<=Date.parse(filters.to)));
    }
    return {labels,states,overall,outcome,resultSummary,groupHistory,filterHistory};
});
