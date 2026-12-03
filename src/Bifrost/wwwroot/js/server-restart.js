(function(root){
    'use strict';
    const ready=(data,previous)=>data?.status==='healthy' && typeof data.instance==='string' && /^[a-f0-9]{32}$/i.test(data.instance) && data.instance!==previous && data.restarting===false;
    async function monitor(previous,read,delay,attempts=60){
        for(let attempt=0;attempt<attempts;attempt++){
            await delay();
            try{if(ready(await read(),previous))return true;}catch{/* Brief connection failures are expected during restart. */}
        }
        return false;
    }
    if(typeof module==='object'&&module.exports){module.exports={ready,monitor};return;}
    const $=id=>document.getElementById('server-restart-'+id),form=$('form');if(!form)return;
    const dialog=$('dialog'),open=$('open'),submit=$('submit'),input=$('confirmation'),status=$('status');
    let busy=false;
    open.disabled=form.dataset.pending==='true';
    open.addEventListener('click',()=>{if(busy)return;input.value='';submit.disabled=true;$('error').textContent='';dialog.showModal();input.focus();});
    $('cancel').addEventListener('click',()=>dialog.close());
    input.addEventListener('input',()=>{submit.disabled=busy||input.value!=='RESTART';});
    dialog.addEventListener('close',()=>open.focus());
    form.addEventListener('submit',async event=>{
        event.preventDefault();if(busy||input.value!=='RESTART')return;
        busy=true;submit.disabled=true;open.disabled=true;$('cancel').disabled=true;
        const previous=new FormData(form).get('Instance');
        $('error').textContent='Requesting restart…';
        try{
            const response=await fetch(form.action,{method:'POST',body:new FormData(form),credentials:'same-origin',headers:{Accept:'application/json'},signal:AbortSignal.timeout(10000)});
            if(!response.ok){const data=await response.json().catch(()=>({}));throw {rejected:true,message:data.error||'Restart was not accepted. Reload Settings and check your administrator access.'};}
        }catch(error){
            if(error.rejected){$('error').textContent=error.message;busy=false;open.disabled=false;$('cancel').disabled=false;return;}
            // A lost POST response does not prove rejection. Observe health; never resubmit automatically.
        }
        dialog.close();status.textContent='Restart requested. Waiting for Bifrost to come back online…';
        const returned=await monitor(previous,async()=>{
            const response=await fetch(form.dataset.healthUrl,{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(3000)});
            if(!response.ok)throw Error('Not ready');return response.json();
        },()=>new Promise(resolve=>setTimeout(resolve,1500)));
        if(returned){status.textContent='Bifrost restarted. Reloading Settings…';root.location.assign(form.dataset.returnUrl);}
        else{status.textContent='Restart has not been confirmed. Refresh this page or check the server logs before requesting another restart.';$('cancel').disabled=false;}
    });
})(typeof window==='undefined'?globalThis:window);
