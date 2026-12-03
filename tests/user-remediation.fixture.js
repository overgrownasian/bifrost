// This fixture never connects to real identity providers. Native fetch is used only to report assertions locally.
(() => {
 const nativeFetch=window.fetch.bind(window), calls=[], audit=[];
 let plan, finished=false, returnError=false;
 const accounts=[['Active Directory',true,'AD user'],['Entra',true,'Member'],['Google Workspace',true,'Workspace user']].map(([provider,enabled,accountType],i)=>({provider,state:'Enabled',verifiedAt:new Date().toISOString(),message:'Synthetic directory response',account:{provider,id:'fixture-id-'+i,login:'alex@example.org',name:'Alex Morgan',enabled,passwordChangedAt:i<2?'2026-08-03T16:57:00Z':null,synced:provider==='Entra',sid:i<2?'matching-sid':null,accountType,distinguishedName:i===0?'CN=Alex,OU=Staff,DC=example,DC=org':null}}));
 const choices=()=>accounts.flatMap(r=>['Disable','Enable','ResetPassword','RevokeSessions'].filter(a=>a==='ResetPassword'?r.provider==='Active Directory':a==='RevokeSessions'?r.provider!=='Active Directory':true).map(action=>({key:r.provider+':'+action,action,provider:r.provider,login:r.account.login,available:action==='Enable'?!r.account.enabled:action==='Disable'?r.account.enabled:true,unavailableReason:'Current account state does not support this operation.'})));
 const results=()=>plan.operations.map(o=>({provider:o.target.provider,action:o.action,status:o.target.provider==='Entra'&&o.action==='Disable'?'Failed':'Succeeded',outcome:o.target.provider==='Entra'&&o.action==='Disable'?'Failed':o.action==='RevokeSessions'?'RequestAccepted':'VerifiedSuccessful',message:o.target.provider==='Entra'&&o.action==='Disable'?'Permission denied. Review application permissions.':o.action==='RevokeSessions'?'Request accepted; session enforcement may be delayed.':'Account state verified.',accountLogin:o.target.login,accountId:o.target.id,previousEnabled:true}));
 const response=(data,ok=true)=>({ok,redirected:false,headers:new Headers({'content-type':'application/json'}),json:async()=>structuredClone(data)});
 window.fixture={calls,accounts,audit,report:result=>nativeFetch('/result',{method:'POST',body:JSON.stringify(result)}),failNextStatus(){returnError=true;}};
 window.fetch=async(url,options={})=>{
  const data=options.body, handler=new URL(url,location.href).searchParams.get('handler');calls.push({handler,values:data?[...data.entries()]:[]});
  if(handler==='Status'){
   await new Promise(r=>setTimeout(r,40));if(returnError){returnError=false;return response({error:'Synthetic directory unavailable'},false);}
   return response({accounts,choices:choices(),history:audit,investigation:'fixture-investigation'});
  }
  if(handler==='Prepare'){
   const selected=data.getAll('SelectedOperations');
   plan={id:'fixture-response-'+calls.length,action:data.get('Action'),account:'alex',targetAccount:data.get('AccountOverride'),reason:data.get('Reason'),caseReference:data.get('CaseReference'),expiresAt:new Date(Date.now()+300000).toISOString(),notices:['Synthetic provider limitations. Password changes require next-login change.'],operations:selected.map(key=>{const c=choices().find(c=>c.key===key);return {key,action:c.action,target:accounts.find(r=>r.provider===c.provider).account};})};
   return response(plan);
  }
  if(handler==='Progress')return response({plan,started:true,finished,results:finished?results():plan.operations.map((o,i)=>({provider:o.target.provider,action:o.action,status:i?'Queued':'Running',message:'Synthetic in progress'}))});
  if(handler==='Execute'){
   await new Promise(r=>setTimeout(r,1300));finished=true;const rows=results();
   for(const row of rows)if(row.action==='Disable'&&row.status==='Succeeded'){const a=accounts.find(r=>r.provider===row.provider);a.account.enabled=false;a.state='Disabled';}
   const common={id:plan.id,at:new Date().toISOString(),action:plan.action,actor:'Synthetic Analyst',reason:plan.reason,caseReference:plan.caseReference,investigation:'fixture-investigation',targetAccount:plan.targetAccount};
   audit.unshift({...common,stage:'Started',details:JSON.stringify(accounts.map(a=>({Provider:a.provider,Login:a.account.login,Enabled:true})))});
   for(const row of rows)audit.unshift({...common,stage:row.status,details:JSON.stringify(Object.fromEntries(Object.entries(row).map(([k,v])=>[k[0].toUpperCase()+k.slice(1),v])))});
   return response({results:rows});
  }
  throw Error('Unexpected request blocked by offline fixture: '+handler);
 };
})();
