const assert = require('node:assert/strict'), vm = require('node:vm'), fs = require('node:fs');
const source = fs.readFileSync('src/Bifrost/wwwroot/js/email-headers.js','utf8');
const analysisSource = fs.readFileSync('src/Bifrost/wwwroot/js/email-header-analysis.js','utf8');
function setup() {
    const nodes = new Map(), requests = [], timers = new Map(), copied = [], richCopied = [], frameMessages = [], windowHandlers = {};
    const make = () => ({ handlers:{}, children:[], value:'', textContent:'', disabled:false, hidden:false, open:false,
        attrs:{},dataset:{previewUrl:'/EmailPreview'},contentWindow:{postMessage:data=>frameMessages.push(data)},
        classList:{toggle(){}}, append(...children){this.children.push(...children);}, addEventListener(type,fn){this.handlers[type]=fn;}, setAttribute(name,value){this.attrs[name]=value;}, getAttribute(name){return this.attrs[name]??null;},removeAttribute(name){delete this.attrs[name];},
        replaceChildren(...children){this.children=children;this.value=children[0]?.value||'';}, focus(){this.focused=true;}, select(){this.selected=true;},
        showModal(){this.open=true;},close(){this.open=false;this.handlers.close?.();} });
    const get = id => {if(!nodes.has(id)) nodes.set(id,make());return nodes.get(id);};
    get('email-headers-form').action='https://bifrost.example/EmailHeaders';
    vm.runInNewContext(analysisSource+'\n'+source,{document:{getElementById:get,createElement:make},window:{addEventListener:(name,fn)=>windowHandlers[name]=fn},
        navigator:{clipboard:{writeText:async value=>copied.push(value),write:async value=>richCopied.push(value)}},URL,AbortController,TextDecoder,atob,Blob,ClipboardItem:class{constructor(values){this.values=values;}},
        FormData:class{constructor(){this.values={Investigation:'saved',Message:'selected'};}set(k,v){this.values[k]=v;}delete(k){delete this.values[k];}},
        setTimeout:(fn,ms)=>{timers.set(fn,ms);return fn;},clearTimeout:fn=>timers.delete(fn),
        fetch:(url,options)=>new Promise((resolve,reject)=>{
            requests.push({url:String(url),options,respond:data=>resolve({ok:true,redirected:false,status:200,headers:{get:()=> 'application/json'},json:async()=>data}),
                error:message=>resolve({ok:false,redirected:false,status:400,headers:{get:()=> 'application/json'},json:async()=>({error:message})})});
            options.signal.addEventListener('abort',()=>reject(Object.assign(Error('aborted'),{name:'AbortError'})));
        })});
    return {get,requests,timers,copied,richCopied,frameMessages,windowHandlers,click:id=>get(id).handlers.click(),submit:()=>get('email-headers-form').handlers.submit({preventDefault(){}})};
}
const tick = () => new Promise(resolve=>setImmediate(resolve));
const metadata = {copies:[],mailboxes:['alex@example.org','casey@example.org'],microsoft:true,google:true,canLookup:true,note:'Recorded headers'};
(async()=>{
    const page=setup();assert.equal(page.requests.length,0);page.click('open-email-headers');assert(page.get('email-headers-dialog').open);
    page.requests[0].respond(metadata);await tick();assert.equal(page.requests.length,2);assert.equal(page.requests[1].options.body.values.Mailbox,'alex@example.org');
    assert.equal(page.requests[1].options.body.values.Provider,'microsoft');assert.equal(page.requests[1].options.cache,'no-store');
    const raw='Received: one\r\nReceived: two\r\nSubject: </textarea><script>never execute</script>';
    page.requests[1].respond({copies:[{source:'Microsoft 365 · alex@example.org',text:raw},{source:'Second copy',text:'Received: alternate'}],note:'Provider headers'});await tick();
    assert.equal(page.get('email-headers-text').value,raw);assert.equal(page.get('email-headers-text').innerHTML,undefined);assert(!page.get('email-headers-copy-selector').hidden);
    page.click('copy-email-headers');await tick();assert.equal(page.copied[0],raw);assert.equal(page.timers.size,0);
    page.click('email-headers-parsed-tab');assert(page.get('email-headers-raw-panel').hidden);assert(!page.get('email-headers-parsed-panel').hidden);
    assert.equal(page.get('email-headers-parsed-tab').attrs['aria-selected'],'true');
    page.click('copy-email-headers');await tick();const formats=page.richCopied[0][0].values;
    assert.match(await formats['text/html'].text(),/<table/);assert.match(await formats['text/html'].text(),/&lt;script&gt;/);assert(!((await formats['text/html'].text()).includes('<script>')));
    assert.match(await formats['text/plain'].text(),/Header\tValue/);assert.equal(page.requests.length,2);
    page.get('email-headers-parsed-tab').handlers.keydown({key:'Home',preventDefault(){}});assert(page.get('email-headers-raw-tab').focused);assert(!page.get('email-headers-raw-panel').hidden);
    page.get('email-headers-raw-tab').handlers.keydown({key:'ArrowRight',preventDefault(){}});assert(page.get('email-headers-parsed-tab').focused);
    console.log('PASS raw copying, accessible tabs and formatted ticket tables use the same header copy without extra requests');
    page.get('email-headers-copy').value='1';page.get('email-headers-copy').handlers.change();assert.equal(page.get('email-headers-text').value,'Received: alternate');
    page.get('email-headers-mailbox').value='casey@example.org';page.get('email-headers-mailbox').handlers.change();assert.equal(page.get('email-headers-text').value,'');assert(page.get('copy-email-headers').disabled);
    page.submit();page.requests[2].error('Mailbox denied');await tick();assert.equal(page.get('email-headers-status').textContent,'Mailbox denied');assert.equal(page.get('email-headers-text').value,'');
    console.log('PASS changing copies works and changing mailbox clears previous evidence even when the new lookup fails');
    page.click('close-email-headers');assert(page.get('open-email-headers').focused);page.click('open-email-content');assert.equal(page.get('email-headers-title').textContent,'Email preview');
    assert.equal(page.get('email-headers-parsed-tab').textContent,'HTML email');assert(page.requests[3].url.endsWith('?handler=Content'));
    const html='<table><tr><td>Hello</td></tr></table>';
    page.requests[3].respond(metadata);await tick();page.requests[4].respond({copies:[{source:'Microsoft 365 · alex@example.org',text:'Subject: Hello\n\n<img src="https://tracking.invalid/pixel">',html}],note:'Preview'});await tick();
    assert.equal(page.get('email-headers-text').wrap,'soft');assert.equal(page.get('email-headers-text').innerHTML,undefined);assert.equal(page.get('copy-email-headers').textContent,'Copy message text');
    assert.equal(page.get('email-headers-html').getAttribute('src'),null);
    page.click('email-headers-parsed-tab');assert.equal(page.get('email-headers-html').getAttribute('src'),'/EmailPreview');
    page.get('email-headers-html').handlers.load();assert.equal(page.frameMessages.at(-1).html,html);
    page.click('email-headers-raw-tab');assert.equal(page.frameMessages.at(-1).html,'');
    page.get('email-headers-mailbox').handlers.change();page.click('email-headers-parsed-tab');assert(page.get('email-headers-html').hidden);assert(!page.get('email-headers-html-empty').hidden);
    console.log('PASS text and isolated HTML previews clear when changing copies and never insert email HTML in the main page');
    const closing=setup();closing.click('open-email-headers');closing.click('close-email-headers');closing.click('open-email-headers');
    closing.requests[1].respond({...metadata,copies:[{source:'Recorded evidence',text:'Subject: retained'}]});await tick();
    assert.equal(closing.get('email-headers-text').value,'Subject: retained');assert.equal(closing.timers.size,0);assert(!closing.get('load-email-headers').disabled);
    console.log('PASS close/reopen cancels the old lookup without overwriting the next result');
    const timeout=setup();timeout.click('open-email-headers');[...timeout.timers.keys()][0]();await tick();assert.match(timeout.get('email-headers-status').textContent,/timed out/);assert.equal(timeout.timers.size,0);
    console.log('PASS timeout restores controls without inventing empty successful evidence');
})().catch(error=>{console.error(error);process.exitCode=1;});
