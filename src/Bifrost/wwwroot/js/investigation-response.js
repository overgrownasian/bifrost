(() => {
    "use strict";
    const form=document.getElementById("resource-status-form"), M=window.BifrostResourceResponse;
    if(!form||!M)return;
    const $=id=>document.getElementById("resource-"+id), dialog=$("confirm");
    const sharingHost=document.getElementById("file-sharing-management"),sharingRefresh=document.getElementById("file-sharing-refresh"),sharingStatus=document.getElementById("file-sharing-status");
    let targets=[],actions=[],history=[],actorEmail=null,plan=null,busy=false,loading=false,poll=null;
    const sharingActions=["GiveMeAccess","GrantAccess","SetLinkSharing","RemovePermission","ChangePermission","RevokeLinks"];
    const setStatus=text=>{$("status").textContent=text;if(sharingStatus)sharingStatus.textContent=text;};
    const refreshDisabled=value=>{$("refresh").disabled=value;if(sharingRefresh)sharingRefresh.disabled=value;};
    const node=(tag,text,className)=>{const el=document.createElement(tag);if(text!==undefined)el.textContent=text;if(className)el.className=className;return el;};
    const local=value=>{const date=new Date(value);return Number.isNaN(date.valueOf())?value:date.toLocaleString(undefined,{dateStyle:"medium",timeStyle:"medium"});};
    const badge=value=>node("span",M.label(value),"response-state state-"+M.state(value));
    const title=code=>actions.find(action=>action.code===code)?.title||M.label(code);
    const openFile=target=>{const url=M.fileUrl(target);if(!url)return null;const a=node("a","Open file","text-button");a.href=url;a.target="_blank";a.rel="noopener noreferrer";return a;};
    async function send(formNode){const response=await fetch(formNode.action,{method:"POST",body:new FormData(formNode),credentials:"same-origin",headers:{Accept:"application/json"}});const json=await response.json().catch(()=>({error:"The response could not be read. Refresh status before retrying."}));if(!response.ok)throw new Error(json.error||"The request failed.");return json;}
    function selected(){const keys=[...$("targets").querySelectorAll("input:checked")].map(input=>input.value);return targets.filter(target=>keys.includes(target.key));}
    function renderActions(){
        const chosen=selected(),allowed=M.available(chosen,actions);$("selected").textContent=chosen.length?chosen.length+" target"+(chosen.length===1?"":"s")+" selected" : "Select a verified target to see its available actions.";
        $("actions").replaceChildren();
        for(const action of allowed.filter(a=>!sharingActions.includes(a.code))){const button=node("button");button.type="button";button.dataset.destructive=String(action.destructive);button.disabled=busy;button.append(node("strong",action.title),node("small",action.description));button.addEventListener("click",()=>choose(action,chosen));$("actions").append(button);}
        for(const button of document.querySelectorAll("button[data-response-action]"))button.disabled=busy||loading||!chosen.some(t=>t.key===button.dataset.target);
        if(chosen.length&&!allowed.length)$("selected").textContent="No common action is available for these targets. Review their eligibility or select fewer targets.";
    }
    function renderTargets(){
        $("targets").replaceChildren();
        sharingHost?.replaceChildren();
        for(const target of targets){
            const card=node("article",undefined,"resource-target"),label=node("label"),input=node("input");input.type="checkbox";input.value=target.key;input.checked=targets.length===1&&target.actions.length>0;input.disabled=!target.actions.length;input.addEventListener("change",renderActions);label.append(input,node("strong",target.name));
            card.append(label);
            const metadata=node("div",undefined,"resource-file-metadata");metadata.append(node("div",target.provider,"remediation-note"),node("span",target.state,"response-state state-unknown"),node("time","Checked "+local(target.checkedAt),"resource-time"));
            const details=node("details"),list=node("dl");details.append(node("summary","Resource details"));if(sharingHost)list.append(node("dt","Current name"),node("dd",target.name));list.append(node("dt","Resource ID"),node("dd",target.id));
            for(const [key,value] of Object.entries(target.facts))if(value&&key!=="Version")list.append(node("dt",key),node("dd",key==="Created"?local(value):value));details.append(list);
            if(sharingHost){sharingHost.append(details);renderSharing(sharingHost,target,true);}
            else{card.append(metadata,details);if(["Google Drive","Microsoft 365"].includes(target.provider))renderSharing(card,target);}
            $("targets").append(card);
        }
        renderActions();
    }
    function sharingButton(target,code,text,permission){
        const action=actions.find(a=>a.code===code);if(!action||!target.actions.includes(code))return null;
        const button=node("button",text,"text-button");button.type="button";button.dataset.responseAction=code;button.dataset.target=target.key;
        if(permission)button.setAttribute("aria-label",text+" for "+M.audience(permission));
        button.addEventListener("click",()=>{if(!busy&&!loading)choose(action,[target],permission);});return button;
    }
    function renderSharing(card,target,combined=false){
        const sharing=node("section",undefined,"resource-sharing"),head=node("div",undefined,"resource-sharing-heading");if(!combined)head.append(node("h3","File sharing"));
        const open=openFile(target);if(open)head.append(open);sharing.append(head);
        if(target.sharingSummary){const summary=node("div",undefined,"file-sharing-summary");summary.append(node("strong","Shared with: "),document.createTextNode(target.sharingSummary));sharing.prepend(summary);}
        const tools=node("div",undefined,"resource-sharing-tools");for(const [code,text] of [["GiveMeAccess","Give me access"],["GrantAccess","Add person"],["SetLinkSharing","Change link sharing"],["RevokeLinks","Revoke sharing links"]]){if(code==="RevokeLinks"&&target.actions.includes("SetLinkSharing"))continue;const button=sharingButton(target,code,text);if(button)tools.append(button);}sharing.append(tools);
        for(const [links,heading] of [[false,"People and groups"],[true,"Link access"]]){
            sharing.append(node("h4",heading));const list=node("ul",undefined,"resource-permissions"),permissions=target.permissions.filter(p=>p.link===links);
            if(!permissions.length)sharing.append(node("p",links?"No link permissions returned.":"No people or group permissions returned.","remediation-note"));
            for(const permission of permissions){
                const row=node("li"),copy=node("div",undefined,"resource-permission-copy"),expired=permission.expiresAt&&Date.parse(permission.expiresAt)<=Date.parse(target.checkedAt);copy.append(node("strong",permission.description?.audience||M.audience(permission)),node("small",(expired?"Expired permission":permission.description?.access||M.access(permission.role))+(permission.direct||permission.role==="owner"?"":" · Inherited / unverified")));
                if(permission.description?.detail)copy.append(node("small",permission.description.detail));
                if(permission.expiresAt)copy.append(node("small",(expired?"Expired ":"Expires ")+local(permission.expiresAt)));row.append(copy);
                const controls=node("div",undefined,"resource-permission-controls");
                if(permission.editable){for(const [code,text] of [["ChangePermission","Change"],["RemovePermission","Remove"]]){if(code==="ChangePermission"&&permission.link&&target.provider!=="Google Drive")continue;const button=sharingButton(target,code,text,permission);if(button)controls.append(button);}}
                else controls.append(node("span",permission.role==="owner"?"Owner":"Managed at source","remediation-note"));
                row.append(controls);list.append(row);
            }
            sharing.append(list);
        }
        card.append(sharing);
    }
    function renderHistory(){
        const query=$("history-search").value.toLowerCase(),outcome=$("history-outcome").value;
        const rows=M.latest(history).filter(row=>(!outcome||row.result.outcome===outcome)&&[row.actor,row.reason,row.caseReference,row.result.target,row.result.provider,M.label(row.action)].join(" ").toLowerCase().includes(query));
        $("history-count").textContent="("+rows.length+")";$("history").replaceChildren();
        for(const row of rows){const el=node("article",undefined,"resource-history-row");el.append(badge(row.result.outcome),node("p",title(row.result.action)+" · "+row.result.provider+" · "+row.result.target),node("p",row.result.message),node("small",local(row.at)+" · "+row.actor),node("p",row.reason+(row.caseReference?" · Case: "+row.caseReference:"")));if(row.result.providerOperation)el.append(node("small","Provider action: "+row.result.providerOperation));$("history").append(el);}
        if(!rows.length)$("history").append(node("p","No matching response history.","remediation-note"));
    }
    async function load(){
        if(busy||loading)return;loading=true;refreshDisabled(true);setStatus("Checking current provider state…");targets=[];renderTargets();$("actions").replaceChildren();$("messages").replaceChildren();
        try{const data=await send(form);targets=data.targets;actions=data.actions;history=data.history;actorEmail=data.actorEmail;$("messages").replaceChildren(...data.messages.map(text=>node("p",text)));renderTargets();renderHistory();setStatus(targets.length?targets.length+" resource"+(targets.length===1?"":"s")+" checked · "+local(new Date()):"No response targets available.");if(sharingStatus&&!targets.length&&data.messages.length)sharingStatus.textContent=data.messages.join(" ");}
        catch(error){targets=[];renderTargets();setStatus(error.message);}
        finally{loading=false;refreshDisabled(false);renderActions();}
    }
    function choose(action,chosen,permission){
        plan=null;$("prepare-form").reset();$("execute-form").reset();$("prepare-form").hidden=false;$("execute-form").hidden=true;$("review").disabled=false;$("dialog-status").textContent="";$("confirm-title").textContent=action.title;$("action-description").textContent=action.description;$("action").value=action.code;
        $("chosen-targets").replaceChildren();for(const target of chosen){const input=node("input");input.type="hidden";input.name="Targets";input.value=target.key;$("chosen-targets").append(input,node("p",target.provider+" · "+target.name));}
        $("permission-field").hidden=!action.permission;$("role-field").hidden=!action.role;$("owner-field").hidden=!action.owner;$("owner").required=action.owner;$("permission").required=action.permission;
        $("recipient-field").hidden=!action.recipient;$("recipient").required=!!action.recipient;$("link-fields").hidden=!action.linkSharing;
        $("link-domain").value=chosen[0].facts["Sharing domain"]||"";
        const updateLinkFields=()=>{const scope=$("link-scope").value,domain=action.linkSharing&&scope==="organization"&&chosen[0].provider==="Google Drive";$("link-domain-field").hidden=!domain;$("link-domain").required=domain;$("role-field").hidden=!action.role||(action.linkSharing&&scope==="restricted");$("link-impact").textContent=scope==="anyone"?"Anyone who receives the link will be able to access this file. Existing link permissions will be replaced.":scope==="restricted"?"Remove all direct link permissions. People and group grants remain.":"Replace current links with organization-only access. People and group grants remain.";};
        $("link-scope").onchange=updateLinkFields;updateLinkFields();
        if(action.code==="GiveMeAccess")$("action-description").textContent="Grant view access to "+(actorEmail||"your signed-in account")+". You can open the file after access is confirmed.";
        $("permission").replaceChildren(node("option","Choose a permission"));$("permission").firstChild.value="";
        if(action.permission)for(const p of chosen[0].permissions.filter(p=>p.editable&&!(action.code==="ChangePermission"&&p.link&&chosen[0].provider!=="Google Drive"))){const option=node("option",p.principal+" — "+p.role);option.value=p.id;$("permission").append(option);}
        if(permission){$("permission").value=permission.id;$("permission-role").value=["writer","write"].includes(permission.role)?"write":"read";}
        dialog.showModal();(action.permission?$("permission"):action.owner?$("owner"):action.recipient?$("recipient"):action.linkSharing?$("link-scope"):$("reason")).focus();
    }
    function renderResults(results){const host=sharingHost&&sharingActions.includes(plan?.action)?document.getElementById("file-sharing-results"):$("results-host");host?.append($("results"));$("results").hidden=false;$("result-list").replaceChildren();for(const row of results){const li=node("li");li.append(badge(row.outcome),node("p",title(row.action)+" · "+row.provider+" · "+row.target),node("p",row.message));if(row.providerOperation)li.append(node("small","Provider action: "+row.providerOperation));if(row.outcome==="VerifiedSuccessful"&&["GiveMeAccess","GrantAccess"].includes(row.action)){const link=openFile(plan?.operations.find(op=>op.id===row.operation)?.target);if(link)li.append(link);}$("result-list").append(li);}$("progress").max=results.length||1;$("progress").value=results.filter(row=>M.terminal(row.outcome)).length;}
    form.addEventListener("submit",event=>{event.preventDefault();void load();});
    $("refresh").addEventListener("click",event=>event.stopPropagation());
    sharingRefresh?.addEventListener("click",event=>event.stopPropagation());
    $("history-search").addEventListener("input",renderHistory);$("history-outcome").addEventListener("change",renderHistory);
    $("cancel").addEventListener("click",()=>dialog.close());
    $("prepare-form").addEventListener("submit",async event=>{
        event.preventDefault();$("review").disabled=true;$("dialog-status").textContent="Rechecking targets and preparing the review…";
        try{plan=await send($("prepare-form"));$("prepare-form").hidden=true;$("execute-form").hidden=false;$("plan").value=plan.id;$("review-reason").textContent="Reason: "+plan.reason+(plan.caseReference?" · Case: "+plan.caseReference:"");$("review-operations").replaceChildren(...plan.operations.map(operation=>{const li=node("li",title(operation.action)+" · "+operation.target.provider+" · "+operation.target.name);li.append(node("small","Resource ID: "+operation.target.id),node("p",operation.impact));return li;}));$("confirmation-label").textContent="Type "+plan.confirmation+" to confirm";$("expiry").textContent="Review expires "+local(plan.expiresAt);$("confirmation").value="";$("execute").disabled=true;$("dialog-status").textContent="";$("confirmation").focus();}
        catch(error){$("dialog-status").textContent=error.message;$("review").disabled=false;}
    });
    $("confirmation").addEventListener("input",()=>{$("execute").disabled=busy||!M.canConfirm(plan,$("confirmation").value);});
    $("execute-form").addEventListener("submit",async event=>{
        event.preventDefault();if(busy||!M.canConfirm(plan,$("confirmation").value))return;
        let responseError=null;
        busy=true;$("execute").disabled=true;refreshDisabled(true);renderActions();dialog.close();setStatus("Response running. Each operation is recorded separately.");
        renderResults(plan.operations.map(op=>({operation:op.id,provider:op.target.provider,target:op.target.name,action:op.action,outcome:"Queued",message:"Waiting to execute."})));
        poll=setInterval(async()=>{try{const response=await fetch("/InvestigationResponse?handler=Progress&operation="+encodeURIComponent(plan.id),{headers:{Accept:"application/json"}});if(response.ok)renderResults((await response.json()).results);}catch{}},2000);
        try{const data=await send($("execute-form"));renderResults(data.results);history=data.history||history;renderHistory();setStatus("Response finished. Review each result before taking further action.");}
        catch(error){responseError=error.message+" Check progress and provider state before retrying.";setStatus(responseError);try{const response=await fetch("/InvestigationResponse?handler=Progress&operation="+encodeURIComponent(plan.id));if(response.ok)renderResults((await response.json()).results);}catch{}}
        finally{clearInterval(poll);busy=false;refreshDisabled(false);targets=[];renderTargets();$("selected").textContent="Refresh current status to prepare another response.";if(sharingHost)await load();if(responseError)setStatus(responseError);}
    });
    window.addEventListener("bifrost-evidence-updated", event => {
        if (!event.detail.isLoading && event.detail.events.length && !targets.length && !busy && !loading) void load();
    });
    void load();
})();
