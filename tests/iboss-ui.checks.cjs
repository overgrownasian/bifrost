const assert = require('node:assert/strict'), vm = require('node:vm'), fs = require('node:fs');
function setup(file) {
    const nodes = new Map(), requests = [], timers = [], handlers = {}, updates = [];
    const make = () => ({handlers:{},children:[],dataset:{},value:'',textContent:'',hidden:false,disabled:false,open:false,
        append(...values){this.children.push(...values);},replaceChildren(...values){this.children=values;this.value=values[0]?.value||'';},
        attributes:{},setAttribute(name,value){this.attributes[name]=value;},removeAttribute(){},addEventListener(type,fn){this.handlers[type]=fn;},focus(){this.focused=true;},
        reportValidity(){return true;},showModal(){this.open=true;},close(){this.open=false;this.handlers.close?.();}});
    const get=id=>{if(!nodes.has(id))nodes.set(id,make());return nodes.get(id);};
    get('iboss-recategorization-targets').textContent=JSON.stringify({one:['https://example.org/?q=<script>'],two:['other.example.org']});
    get('iboss-recategorization-form').action='/IbossRecategorization';
    get('investigation-progress').dataset={revision:'0',url:'/investigate/url?handler=Progress&investigation=owned'};
    const document={getElementById:get,createElement:make,hidden:false,querySelector:()=>null};
    const window={addEventListener:(name,fn)=>handlers[name]=fn};
    vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/'+file,'utf8'),{window,document,URL,location:{href:'https://bifrost.example/'},AbortSignal,
        Option:function(text,value){this.textContent=text;this.value=value;},FormData:class{constructor(){this.values={Email:get('iboss-recategorization-email').value,Note:get('iboss-recategorization-note').value};}},
        setTimeout:fn=>timers.push(fn),fetch:(url,options)=>new Promise((resolve,reject)=>requests.push({url:String(url),options,reject,respond:data=>resolve({ok:true,redirected:false,json:async()=>data})}))});
    return {get,document,window,requests,timers,handlers,updates};
}
(async()=>{
    const x=setup('iboss-recategorization.js'), helper=x.window.BifrostIbossRecategorization;
    helper.select({id:'one'});x.get('recategorize-selected-url').handlers.click();
    assert.equal(x.get('iboss-recategorization-dialog').open,true);
    assert.equal(x.get('iboss-recategorization-url').children[0].textContent,'https://example.org/?q=<script>');
    assert.equal(x.requests.length,0,'opening a review never submits');
    x.get('iboss-recategorization-email').value='alternate@example.org';x.get('iboss-recategorization-note').value='Hidden behavior';
    const sending=x.get('iboss-recategorization-form').handlers.submit({preventDefault(){}});
    await x.get('iboss-recategorization-form').handlers.submit({preventDefault(){}});
    assert.equal(x.requests.length,1); assert.equal(x.requests[0].options.body.values.Email,'alternate@example.org');
    assert.equal(x.requests[0].options.body.values.Note,'Hidden behavior','the reason stays separate from the editable email');
    let prevented=false;x.get('iboss-recategorization-dialog').handlers.cancel({preventDefault(){prevented=true;}});assert.equal(prevented,true);
    x.requests[0].respond({message:'Request sent to iboss for review.'});await sending;
    assert.equal(x.get('iboss-recategorization-status').textContent,'Request sent to iboss for review.');assert.equal(x.get('submit-iboss-recategorization').disabled,true);
    x.get('close-iboss-recategorization').handlers.click();assert.equal(x.get('recategorize-selected-url').focused,true);
    helper.select({id:'missing'});assert.equal(x.get('recategorize-selected-url').hidden,true);
    helper.update({new:['new.example.org']});helper.select({id:'new'});assert.equal(x.get('recategorize-selected-url').hidden,false);
    assert.equal(helper.destination('unrelated.example.org'),null);
    console.log('PASS recategorization waits for explicit submission, accepts edited contact details, prevents duplicates, renders URLs as text and refreshes targets');
    const y=setup('investigation-progress.js'), initial={isLoading:true,sourceStatus:[{name:'iboss API',state:'Loading',records:0}],warnings:[],enrichmentWarnings:[]};
    y.window.BifrostInvestigationProgress.bind(initial,value=>y.updates.push(value));
    assert.equal(y.get('initial-empty').hidden,true);
    assert.equal(y.get('investigation-progress').dataset.loading,'true');
    assert.equal(y.get('investigation-progress').children[0].textContent,'Pulling records…');
    assert.equal(y.get('event-list').attributes['aria-busy'],'true');
    y.document.querySelector=()=>({});await y.timers.shift()();assert.equal(y.requests.length,0,'polling pauses while a dialog is open');
    y.document.querySelector=()=>null;const polling=y.timers.shift()();assert.equal(y.requests.length,1);
    y.requests[0].respond({revision:1,loading:true,result:{...initial,events:[{id:'first'}]}});await polling;
    assert.equal(y.get('investigation-progress').children[1].textContent,'1 record loaded');
    assert.equal(y.get('investigation-progress').dataset.loading,'true','receiving records does not stop the loading animation');
    assert.equal(y.updates.length,1);const final=y.timers.shift()();assert.match(y.requests[1].url,/revision=1/);
    y.requests[1].respond({revision:2,loading:false,result:{...initial,isLoading:false,sourceStatus:[{name:'iboss API',state:'Partial',records:1}],warnings:['<b>Partial source</b>']}});await final;
    assert.equal(y.timers.length,0);assert.equal(y.get('investigation-warnings').children[0].children[1].textContent,'<b>Partial source</b>');
    assert.equal(y.updates.length,2);
    assert.equal(y.get('investigation-progress').dataset.loading,'false');
    assert.equal(y.get('investigation-progress').children[0].textContent,'Finished with partial results');
    assert.equal(y.get('event-list').attributes['aria-busy'],'false');
    for (const [state,name,title] of [['Queued','Adlumin','Waiting for sources…'],['Loading','IP enrichment','Enriching IP addresses…'],['Complete','Adlumin','Records loaded']]) {
        const z=setup('investigation-progress.js');
        z.window.BifrostInvestigationProgress.bind({...initial,isLoading:state!=='Complete',sourceStatus:[{name,state,records:0}]},()=>{});
        assert.equal(z.get('investigation-progress').children[0].textContent,title);
        assert.equal(z.get('investigation-progress').dataset.loading,String(state!=='Complete'));
    }
    const failed=setup('investigation-progress.js');failed.window.BifrostInvestigationProgress.bind(initial,()=>{});
    const failure=failed.timers.shift()();failed.requests[0].reject(new Error('Network unavailable'));await failure;
    assert.equal(failed.get('investigation-progress').dataset.loading,'false');
    assert.equal(failed.get('investigation-progress').children[0].textContent,'Live updates interrupted');
    assert.equal(failed.get('event-list').attributes['aria-busy'],'false');
    assert.equal(failed.timers.length,0);
    console.log('PASS progressive updates retain source state and warnings, pause for drafts, use revisions and stop after completion');
    console.log('PASS loading feedback follows queued, fetching, enriching, complete, partial and failed update states');
})().catch(error=>{console.error(error);process.exitCode=1;});
