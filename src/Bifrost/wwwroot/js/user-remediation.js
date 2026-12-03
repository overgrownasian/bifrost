(() => {
    'use strict';
    const $ = id => document.getElementById('remediation-' + id), form = $('status-form'), model = window.BifrostResponse;
    if (!form || !model) return;
    const account=$('account'), dialog=$('confirm'), prepare=$('prepare-form'), execute=$('execute-form'), password=$('password');
    let snapshot=null, history=[], plan=null, busy=false, executing=false, editing=false, loadedAt=0, selectedAccount=account.value, trigger=null;
    const providerName = name => name==='Entra'?'Microsoft Entra':name;
    const icons={Contain:'⛨',ResetPassword:'⚿',RevokeSessions:'↪',Restore:'↥',Disable:'⊘',Enable:'✓'};
    const descriptions={Contain:'Block access and request session revocation across selected identities.',ResetPassword:'Reset at the authoritative password provider. Require a change at next sign-in.',RevokeSessions:'Request sign-out without disabling the account.',Restore:'Restore explicitly selected disabled or suspended identities.'};
    const impacts={Contain:'High impact: selected accounts may lose access to email and other authenticated applications. Existing sessions may persist until provider enforcement.',ResetPassword:'Changes the selected provider password and requires a change at next sign-in. Existing sessions are not automatically revoked.',RevokeSessions:'Existing access tokens and application sessions may remain valid until expiration or provider enforcement. AD Kerberos tickets and Google OAuth grants are not revoked here.',Restore:'Explicitly select accounts to restore. Accounts disabled before this incident must remain disabled unless you intentionally select them.'};
    const element=(tag,text='',className='')=>{const node=document.createElement(tag);node.textContent=text;node.className=className;return node;};
    const time = value => value ? new Date(value).toLocaleString(undefined,{timeZoneName:'short'}) : 'Unavailable';
    function badge(state, label) { const [text,tone,icon]=model.states[state] || model.states.Unknown;return element('span',icon+' '+(label||text),'response-state state-'+tone); }
    function details(title,lines) { const node=element('details','','response-details');node.append(element('summary',title));for(const line of lines.filter(Boolean))node.append(element('p',line));return node; }
    function stale() { return loadedAt && Date.now()-loadedAt>300000; }
    function availability() {
        for(const button of document.querySelectorAll('#remediation-actions button, #remediation-advanced-actions button, #remediation-result-list button')) button.disabled=busy||editing||stale()||button.dataset.available==='false';
    }
    function lock(value) {
        busy=value;account.disabled=value;$('refresh').disabled=value;
        for(const button of form.querySelectorAll('button'))button.disabled=value;
        $('cancel').disabled=value;availability();validateDialog();
    }
    async function request(url, data) {
        const response=await fetch(url,{method:data?'POST':'GET',...(data?{body:data}:{}),credentials:'same-origin',cache:'no-store',headers:{Accept:'application/json'}});
        if(response.redirected || !response.headers.get('content-type')?.includes('application/json'))throw Error('Sign in again with the Remediator role and refresh the investigation.');
        const body=await response.json();if(!response.ok)throw Error(body.error || 'Request failed. Refresh the investigation and try again.');return body;
    }
    function edit(value) { editing=value;$('account-editor').hidden=!value;$('edit-account').hidden=value;$('edit-account').setAttribute('aria-expanded',String(value));availability();if(value){account.focus();account.select();} }
    function freshness() {
        const dates=(snapshot?.accounts||[]).map(row=>row.verifiedAt).filter(Boolean).sort();
        $('refreshed').textContent=dates.length?'Last verified '+time(dates.at(-1))+(stale()?' · Status is stale — refresh before responding.':''):'No successful provider verification';
        $('refreshed').classList.toggle('remediation-warning',!!stale());availability();
    }
    function renderIdentity() {
        const rows=snapshot?.accounts||[], overall=model.overall(rows), first=rows.find(row=>row.account)?.account;
        const name=first?.name||selectedAccount;$('name').textContent=name;
        $('avatar').textContent=name.split(/[\s,@]+/).filter(Boolean).slice(0,2).map(word=>word[0]).join('').toUpperCase();
        $('edit-account').textContent=selectedAccount;$('linked').textContent=overall.linked+' linked '+(overall.linked===1?'identity':'identities');
        $('overall').replaceWith(Object.assign(badge(overall.state),{id:'remediation-overall'}));
        $('inconsistency').hidden=!overall.warning;$('inconsistency').textContent=overall.warning;
        const box=$('accounts');box.replaceChildren();
        for(const row of rows) {
            const a=row.account, card=element('article','','identity-provider');
            const heading=element('div','','provider-heading'), icon=element('span',row.provider==='Active Directory'?'AD':row.provider==='Entra'?'⊞':'G','provider-icon');icon.setAttribute('aria-hidden','true');
            heading.append(icon,element('h4',providerName(row.provider)));card.append(heading,badge(row.state,row.state==='Disabled'&&row.provider==='Google Workspace'?'Suspended':undefined));
            const date=element('div','','provider-password');date.append(element('span','Password last changed','remediation-note'));
            if(a?.passwordChangedAt) {
                const stamp=new Date(a.passwordChangedAt), days=Math.floor((Date.now()-stamp.getTime())/86400000), readable=element('time',stamp.toLocaleDateString(undefined,{year:'numeric',month:'long',day:'numeric'}));readable.dateTime=a.passwordChangedAt;readable.title=time(a.passwordChangedAt);date.append(readable,element('small',days<0?'Reported date is in the future':days===0?'Today':days===1?'1 day ago':days+' days ago'));
            } else date.append(element('strong',row.provider==='Google Workspace'?'Unsupported by this API':'Unavailable'));
            card.append(date);
            let relationship=row.provider==='Entra'&&a?(a.synced?'Password source: Active Directory':'Password source: Entra'):row.provider==='Active Directory'&&a?'Password source: Active Directory':'Sync relationship not reported';
            if(row.provider==='Active Directory' && a && rows.some(s=>s.provider==='Entra'&&s.account?.synced&&s.account.sid&&s.account.sid===a.sid))relationship='Linked to synchronized Entra identity';
            card.append(element('p',relationship,'provider-relationship'),element('small',row.verifiedAt?'Verified '+time(row.verifiedAt):'Not verified','provider-verified'));
            if(!a)card.append(element('p',row.message,'remediation-note'));
            card.append(details('Technical details',[a&&'Username: '+a.login,a&&'Object ID: '+a.id,a?.distinguishedName&&'Distinguished name: '+a.distinguishedName,a?.sid&&'SID: '+a.sid,a&&(a.accountType?'Account type: '+a.accountType:row.provider==='Entra'?'Account type: unspecified':null),a?.adVerification&&'Legacy membership verified against the scoped AD identity.',a?.blockReason,row.message,row.lastBifrostPasswordResetAt&&'Last reset recorded by Bifrost: '+time(row.lastBifrostPasswordResetAt)]));box.append(card);
        }
        freshness();renderActions();
    }
    function choices(action, onlyKey) { return (snapshot?.choices||[]).filter(c=>onlyKey?c.key===onlyKey:action==='Contain'?['Disable','RevokeSessions'].includes(c.action):c.action===(action==='Restore'?'Enable':action)); }
    function actionButton(action, onlyKey) {
        const options=choices(action,onlyKey), available=options.some(c=>c.available), button=element('button','','response-action'+(action==='Contain'||action==='Disable'?' response-destructive':''));button.type='button';button.dataset.available=String(available);button.disabled=!available;
        const icon=element('span',icons[action]||'↗','response-action-icon');icon.setAttribute('aria-hidden','true');
        const copy=element('span','','response-action-copy');copy.append(element('strong',onlyKey?model.labels[action]+' · '+providerName(options[0]?.provider||''):model.labels[action]));
        if(!onlyKey)copy.append(element('span',descriptions[action]));
        const providers=options.filter(c=>c.available).map(c=>providerName(c.provider));
        copy.append(element('small',available?([...new Set(providers)].join(' / ')):(options.find(c=>c.unavailableReason)?.unavailableReason || 'No verified identity supports this action.')));
        if(action==='Contain')copy.append(element('small','High impact','response-impact-label'));
        button.append(icon,copy);button.addEventListener('click',()=>openAction(action,onlyKey,button));return button;
    }
    function renderActions() {
        $('actions').replaceChildren(...['Contain','ResetPassword','RevokeSessions','Restore'].map(a=>actionButton(a)));
        $('advanced-actions').replaceChildren(...(snapshot?.choices||[]).map(c=>actionButton(c.action,c.key)));availability();
    }
    function renderResultRows(box, rows, action, retry=false) {
        box.replaceChildren();
        for(const row of rows) {
            const item=element('li','','response-result'), title=element('div','','response-result-heading');title.append(element('strong',providerName(row.provider)+' · '+(model.labels[row.action||action]||action)),badge(model.outcome(row,action)));item.append(title,element('p',row.message,'remediation-note'));
            if(row.accountLogin || row.previousEnabled!==undefined)item.append(details('Operation details',[row.accountLogin&&'Account: '+row.accountLogin,row.accountId&&'Object ID: '+row.accountId,typeof row.previousEnabled==='boolean'?'Previous account state: '+(row.previousEnabled?'Enabled':'Disabled'):'Previous account state unavailable']));
            if(retry&&row.status==='Failed') {
                const key=row.provider+':'+row.action, current=snapshot?.choices?.find(c=>c.key===key&&c.login?.toLowerCase()===row.accountLogin?.toLowerCase());
                const button=element('button','Review retry','secondary-button');button.type='button';button.dataset.available=String(!!current?.available);button.disabled=!current?.available||busy;button.addEventListener('click',()=>openAction(row.action,key,button));item.append(button);
            }
            box.append(item);
        }
    }
    function renderResults(current, rows, uncertain=false) {
        $('results').hidden=false;const summary=model.resultSummary(rows,current.action);
        $('results-title').textContent=(model.labels[current.action]||'Response')+' — '+(uncertain?'Completion unconfirmed':summary.state);
        $('progress').max=Math.max(1,summary.total);$('progress').value=summary.done;
        $('progress-status').textContent=uncertain?'The request may still be running. Refresh status and review history before trying another action.':summary.done+' of '+summary.total+' operations returned results. Accepted requests may still await enforcement.';
        renderResultRows($('result-list'),rows,current.action,true);
    }
    function renderHistory() {
        const all=model.groupHistory(history), filters={};for(const name of ['investigation','action','provider','result','from','to'])filters[name]=$('filter-'+name).value;
        const groups=model.filterHistory(all,filters), box=$('history');box.replaceChildren();$('history-count').textContent=groups.length+' responses';
        if(!groups.length){box.append(element('p',all.length?'⌕ No responses match these filters.':'◷ No remediation has been recorded for this account.','response-empty'));return;}
        for(const g of groups) {
            const item=element('article','','response-audit'), head=element('div','','response-section-heading');head.append(element('h4',(icons[g.action]||'↗')+' '+(model.labels[g.action]||g.action)),element('time',time(g.at)));item.append(head,element('p',g.actor,'remediation-note'),element('p','Reason: '+g.reason));
            if(g.caseReference)item.append(element('p','Case / reference: '+g.caseReference,'remediation-note'));
            const rows=element('ol');renderResultRows(rows,g.results,g.action);item.append(rows);
            if(!g.results.length)item.append(element('p','Execution started; no provider result was recorded. Verify directory state before retrying.','remediation-warning'));
            item.append(details('Audit details',[g.investigation&&'Investigation: '+g.investigation,'Response ID: '+g.id,g.targetAccount&&'Target account: '+g.targetAccount,...g.previous.map(p=>providerName(p.Provider)+': '+p.Login+' · Previous state: '+(p.Enabled===true?'Enabled':p.Enabled===false?'Disabled':'Unknown'))]));box.append(item);
        }
    }
    async function refresh() {
        const data=new FormData(form);data.set('AccountOverride',selectedAccount);snapshot=await request(form.action,data);history=snapshot.history||[];loadedAt=Date.now();renderIdentity();renderHistory();
    }
    async function loadAccount() {
        if(busy)return;account.value=account.value.trim();if(!account.checkValidity()){edit(true);account.reportValidity();return;}
        const focus=editing;selectedAccount=account.value;edit(false);snapshot=null;loadedAt=0;lock(true);$('status').textContent='Reading current directory state…';$('accounts').replaceChildren();$('history').replaceChildren();$('results').hidden=true;renderIdentity();
        try {await refresh();$('status').textContent='';const latest=model.groupHistory(history)[0];if(latest)renderResults(latest,latest.results,latest.results.some(r=>['Queued','Running'].includes(r.status)));} catch(error){$('status').textContent=error.message;} finally {lock(false);if(focus)$('edit-account').focus();}
    }
    function openAction(action, onlyKey, button) {
        if(busy||editing||stale())return;trigger=button;plan=null;prepare.reset();execute.reset();password.value='';prepare.hidden=false;execute.hidden=true;
        $('action').value=action;$('target-account').value=selectedAccount;$('confirm-title').textContent=model.labels[action];$('confirm-description').textContent=$('name').textContent+' · '+selectedAccount;$('impact').textContent=impacts[action]||impacts[action==='Enable'?'Restore':'Contain'];$('execute-status').textContent='';
        $('submit').classList.toggle('response-confirm-destructive',['Contain','Disable'].includes(action));
        const box=$('operation-choices');box.replaceChildren();let passwordChosen=false;
        for(const c of choices(action,onlyKey)) {
            const label=element('label','','response-choice'), input=document.createElement('input');input.type=action==='ResetPassword'?'radio':'checkbox';input.name='SelectedOperations';input.value=c.key;input.disabled=!c.available;
            input.checked=c.available&&!['Restore','Enable'].includes(action)&&(action!=='ResetPassword'||!passwordChosen);if(input.checked)passwordChosen=true;
            const text=element('span',providerName(c.provider)+' · '+model.labels[c.action]);text.append(element('small',c.available?c.login:c.unavailableReason,'remediation-note'));label.append(input,text);box.append(label);
        }
        validateDialog();dialog.showModal();$('reason').focus();
    }
    function validateDialog() {
        $('review').disabled=busy||!$('reason').value.trim()||!prepare.querySelector('input[name="SelectedOperations"]:checked');
        const validPassword=password.value.length>=16&&password.value.length<=128&&!/[\u0000-\u001f\u007f-\u009f]/.test(password.value);
        $('submit').disabled=busy||!plan||$('confirmation').value.trim().toLowerCase()!==(plan.targetAccount||plan.account).toLowerCase()||(plan.action==='ResetPassword'&&!validPassword);
    }
    form.addEventListener('submit',e=>{e.preventDefault();loadAccount();});
    for(const id of ['edit-account','change-user'])$(id).addEventListener('click',()=>{if(!busy)edit(true);});
    function cancelEdit(){if(busy)return;account.value=selectedAccount;edit(false);loadAccount();}
    $('cancel-edit').addEventListener('click',cancelEdit);
    account.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();cancelEdit();}if(e.key==='Enter'){e.preventDefault();loadAccount();}});
    account.addEventListener('input',()=>{snapshot=null;history=[];loadedAt=0;renderIdentity();renderHistory();$('results').hidden=true;$('status').textContent='Load the corrected account to verify its identity.';});
    prepare.addEventListener('input',validateDialog);execute.addEventListener('input',validateDialog);
    prepare.addEventListener('submit',async e=>{
        e.preventDefault();if(busy||$('review').disabled)return;const data=new FormData(prepare);lock(true);$('execute-status').textContent='Verifying selected identities and operations…';
        try {
            plan=await request(prepare.action,data);$('operation').value=plan.id;prepare.hidden=true;execute.hidden=false;
            $('targets').replaceChildren(...(plan.operations||[]).map(o=>element('li',providerName(o.target.provider)+' · '+model.labels[o.action]+' · '+o.target.login+' ('+o.target.id+')')));
            $('notices').replaceChildren(...plan.notices.map(n=>element('li',n)));$('confirm-reason').textContent='Reason: '+plan.reason+(plan.caseReference?' · Reference: '+plan.caseReference:'');
            $('password-field').hidden=plan.action!=='ResetPassword';password.required=plan.action==='ResetPassword';password.disabled=plan.action!=='ResetPassword';$('submit').textContent='Confirm '+(model.labels[plan.action]||'action').toLowerCase();
            $('execute-status').textContent='Identities verified. Confirmation expires '+time(plan.expiresAt)+'.';$('confirmation').focus();
        }catch(error){$('execute-status').textContent=error.message;}finally{lock(false);}
    });
    $('cancel').addEventListener('click',()=>dialog.close());
    dialog.addEventListener('cancel',e=>{if(busy)e.preventDefault();});
    dialog.addEventListener('close',()=>{password.value='';execute.reset();trigger?.focus({preventScroll:true});});
    execute.addEventListener('submit',async e=>{
        e.preventDefault();if(busy||$('submit').disabled||!plan)return;
        const current=plan,data=new FormData(execute);password.value='';executing=true;lock(true);$('execute-status').textContent='Executing selected operations. Progress appears in the response panel.';
        let rows=current.operations.map(o=>({provider:o.target.provider,action:o.action,accountId:o.target.id,accountLogin:o.target.login,status:'Queued',outcome:'Queued',message:'Waiting to execute.'}));renderResults(current,rows);
        dialog.close();let polling=false;
        const poll=async()=>{if(polling||!executing)return;polling=true;try{const progress=await request('/Remediation?handler=Progress&operation='+encodeURIComponent(current.id));if(executing&&plan?.id===current.id){rows=progress.results;renderResults(current,rows);}}catch{if(executing)$('progress-status').textContent='Progress is temporarily unavailable. Waiting for the execution response.';}finally{polling=false;}};
        const timer=setInterval(poll,1000);
        try { const receipt=await request(execute.action,data);executing=false;rows=receipt.results;renderResults(current,rows); }
        catch(error){executing=false;renderResults(current,rows,true);$('status').textContent=error.message+' Check directory state and audit history before retrying.';}
        finally {clearInterval(timer);data.delete('Password');try{await refresh();}catch{$('status').textContent+=' Current state could not be refreshed.';}lock(false);renderResultRows($('result-list'),rows,current.action,true);}
    });
    for(const name of ['investigation','action','provider','result','from','to'])$('filter-'+name).addEventListener('change',renderHistory);
    setInterval(freshness,60000);
    loadAccount();
})();
