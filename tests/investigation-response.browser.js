(async()=>{
    const results=[],check=(value,name)=>{if(!value)throw Error(name);results.push('PASS '+name);};
    const wait=async predicate=>{for(let i=0;i<100;i++){if(predicate())return;await new Promise(r=>setTimeout(r,40));}throw Error('Timed out waiting for fixture UI');};
    const $=id=>document.getElementById('resource-'+id);
    let passed=false,error;
    try{
        await wait(()=>document.querySelectorAll('#resource-actions button').length===2);
        check(window.resourceFixture.writes===0,'status auto-load never executes an action');
        check($('targets').textContent.includes('<script>unsafe</script>')&&!document.querySelector('#resource-targets script'),'resource names render as text, including markup');
        check($('targets').querySelector('input').checked,'one verified target is selected for review');
        const sharing=document.getElementById('file-sharing-management'),action=code=>sharing.querySelector('[data-response-action="'+code+'"]');
        check(sharing.textContent.includes('People and groups')&&sharing.textContent.includes('Anyone with the link'),'current provider permissions displays people and link access without expanding metadata');
        check(!document.querySelector('#resource-targets .resource-sharing')&&document.querySelectorAll('.resource-sharing').length===1,'sharing controls have one home in current provider permissions, with no duplicate response table');
        check(sharing.textContent.includes('Shared with: Anyone with link (view)'),'combined permissions preserves the sharing audience summary');
        action('GiveMeAccess').click();
        check($('confirm').open&&$('action-description').textContent.includes('analyst@example.org')&&$('recipient-field').hidden&&$('role-field').hidden,'give-me-access shows the signed-in recipient and fixed view access');
        $('reason').value='Synthetic read access';$('prepare-form').requestSubmit();await wait(()=>!$('execute-form').hidden);
        check($('review-operations').textContent.includes('Grant view access to analyst@example.org')&&window.resourceFixture.writes===0,'self access requires review and does not grant on click');$('cancel').click();
        action('GrantAccess').click();check(!$('recipient-field').hidden&&$('recipient').required&&!$('role-field').hidden,'add-person form requests email and access level');
        $('recipient').value='reviewer@example.org';$('permission-role').value='write';$('reason').value='Synthetic collaboration';$('prepare-form').requestSubmit();await wait(()=>!$('execute-form').hidden);
        check(window.resourceFixture.lastRequest.Recipient==='reviewer@example.org'&&window.resourceFixture.lastRequest.PermissionRole==='write','grant review submits the explicit recipient and role');$('cancel').click();
        action('SetLinkSharing').click();check($('role-field').hidden&&!$('link-fields').hidden,'restricted sharing hides the inapplicable access role');
        $('link-scope').value='organization';$('link-scope').dispatchEvent(new Event('change'));
        check(!$('link-domain-field').hidden&&$('link-domain').required&&$('link-domain').value==='example.org'&&!$('role-field').hidden,'organization sharing requests the configured Workspace domain and access level');
        $('link-scope').value='anyone';$('link-scope').dispatchEvent(new Event('change'));
        check($('link-domain-field').hidden&&!$('link-domain').required&&$('link-impact').textContent.includes('Anyone who receives'),'public links show their exposure and clear hidden domain validation');$('cancel').click();
        sharing.querySelector('button[aria-label="Change for contractor@example.org"]').click();
        check($('permission').value==='p1'&&$('permission-role').value==='write','per-person change opens the exact existing grant and role');$('cancel').click();
        sharing.querySelector('button[aria-label="Remove for contractor@example.org"]').click();
        check($('permission').value==='p1','per-person removal opens the exact permission');$('cancel').click();
        sharing.querySelector('button[aria-label="Remove for contractor@example.org"]').click();
        check($('confirm').open&&$('permission-field').hidden===false,'sharing action opens a focused permission review dialog');
        check($('permission').options.length===3&&![...$('permission').options].some(option=>option.value==='owner'),'owner grants are excluded from the editable permission picker');
        $('permission').value='p1';$('reason').value='Synthetic incident containment';$('prepare-form').requestSubmit();
        await wait(()=>!$('execute-form').hidden);
        check($('execute').disabled&&window.resourceFixture.writes===0,'prepared review does not submit a mutation');
        check($('review-operations').textContent.includes('synthetic-document-123')&&$('review-operations').textContent.includes('contractor@example.org'),'review shows exact resource ID and permission impact');
        $('confirmation').value='wrong';$('confirmation').dispatchEvent(new Event('input'));check($('execute').disabled,'incorrect typed confirmation keeps execution disabled');
        $('confirmation').value='CONFIRM 1';$('confirmation').dispatchEvent(new Event('input'));check(!$('execute').disabled,'exact typed confirmation enables execution');
        $('execute-form').requestSubmit();await wait(()=>!$('refresh').disabled&&window.resourceFixture.writes===1);
        check($('result-list').textContent.includes('Verified Successful')&&window.resourceFixture.writes===1,'one confirmed action renders its verified result');
        check($('history').textContent.includes('analyst@example.org')&&$('history').textContent.includes('Synthetic incident containment'),'results immediately update audit history with actor and reason');
        check(window.resourceFixture.requests.filter(handler=>handler==='Status').length===2&&sharing.children.length>0,'permissions automatically reload after a response before further sharing changes');
        check(document.querySelector('#file-sharing-results #resource-results')&&!document.querySelector('#resource-results-host #resource-results'),'sharing results appear with current permissions rather than in the separate response panel');
        document.getElementById('file-sharing-refresh').click();await wait(()=>!$('refresh').disabled&&window.resourceFixture.requests.filter(handler=>handler==='Status').length===3);
        check(!document.getElementById('file-sharing-refresh').disabled,'current permissions refresh shares the authenticated response status flow');
        window.resourceFixture.failExecute=true;action('GiveMeAccess').click();$('reason').value='Synthetic expired review';$('prepare-form').requestSubmit();await wait(()=>!$('execute-form').hidden);
        $('confirmation').value='CONFIRM 1';$('confirmation').dispatchEvent(new Event('input'));$('execute-form').requestSubmit();
        await wait(()=>!$('refresh').disabled&&document.getElementById('file-sharing-status').textContent.includes('Synthetic review expired.'));
        check(window.resourceFixture.writes===1&&$('status').textContent.includes('Synthetic review expired.'),'refreshing permissions after a rejected response preserves the execution error and does not repeat a write');
        window.resourceFixture.failExecute=false;$('status-form').requestSubmit();await wait(()=>!$('refresh').disabled);
        window.resourceFixture.emptyStatus=true;$('status-form').requestSubmit();await wait(()=>!$('refresh').disabled);
        check($('status').textContent==='No response targets available.'&&$('messages').children.length===2&&
            !$('status').textContent.includes('Directory API'),'empty-provider details appear once in the response panel, separate from the summary');
        window.resourceFixture.emptyStatus=false;$('status-form').requestSubmit();await wait(()=>!$('refresh').disabled);
        check($('messages').children.length===0,'successful refresh removes obsolete provider errors');
        if(location.hash==='#review'){
            sharing.querySelector('button[aria-label="Remove for contractor@example.org"]').click();$('permission').value='p1';$('reason').value='Review an unexpected external sharing grant';$('prepare-form').requestSubmit();await wait(()=>!$('execute-form').hidden);
        }
        check(document.documentElement.scrollWidth<=window.innerWidth,'response layout fits the viewport without horizontal overflow');
        passed=true;document.getElementById('check-status').textContent=results.length+' browser checks passed · Synthetic response only';
    }catch(e){error=e.message;document.getElementById('check-status').textContent='FAILED: '+error;}
    await fetch('/result',{method:'POST',body:JSON.stringify({passed,results,error})});
})();
