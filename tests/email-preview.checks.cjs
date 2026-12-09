const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
function element(tag,attrs={},children=[],css={}) {
 const node={nodeType:1,namespaceURI:'http://www.w3.org/1999/xhtml',localName:tag,attributes:Object.entries(attrs).map(([name,value])=>({name,value})),childNodes:children,textContent:'',
  style:{getPropertyValue:key=>css[key]||'',setProperty(key,value){css[key]=value;}},css,
  getAttribute(name){return this.attributes.find(attr=>attr.name===name)?.value??null;},
  setAttribute(name,value){this.attributes.push({name,value});},append(child){this.childNodes.push(child);},replaceChildren(){this.childNodes=[];this.textContent='';}};
 return node;
}
const text=value=>({nodeType:3,textContent:value}),fragment=()=>({...element('fragment'),nodeType:11});
const content=element('main'),handlers={},parent={};let incoming=[];
const document={getElementById:()=>content,createTextNode:text,createDocumentFragment:fragment,createElement:tag=>tag==='template'?{set innerHTML(value){this.content={childNodes:incoming};}}:element(tag)};
const window={parent,location:{origin:'https://bifrost.example'},addEventListener:(type,fn)=>handlers[type]=fn};
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/email-preview.js','utf8'),{document,window});
const send=(options={})=>handlers.message({source:parent,origin:window.location.origin,data:{type:'bifrost-email-preview',html:'synthetic'},...options});
const walk=node=>[node,...node.childNodes?.flatMap(walk)||[]];
incoming=[element('p',{onclick:'evil()'},[text('Hello')],{color:'navy','background-color':'url(https://tracking.invalid/pixel)'}),
 element('table',{cellpadding:'12'},[element('tr',{},[element('td',{},[text('A cell')])])]),
 element('a',{href:'javascript:evil()',target:'_top'},[text('Disabled link')]),element('img',{src:'https://tracking.invalid/pixel',alt:'Logo',onerror:'evil()'}),
 ...['script','iframe','form','style','svg','math','object','meta'].map(tag=>element(tag,{src:'https://tracking.invalid',action:'https://tracking.invalid'},[text('REMOVED')])),
 {...element('foreign'),namespaceURI:'urn:custom'}];
send({origin:'https://attacker.invalid'});assert.equal(content.childNodes.length,0);send({source:{}});assert.equal(content.childNodes.length,0);
send();const nodes=walk(content),names=nodes.map(node=>node.localName);
assert(names.includes('table')&&names.includes('td'));assert(!names.some(name=>['a','img','script','iframe','style','form','svg','math','object','meta'].includes(name)));
assert(!nodes.some(node=>node.attributes?.some(attr=>['onclick','src','onerror','href','target','action'].includes(attr.name))));
assert(nodes.some(node=>node.css?.color==='navy'));assert(!nodes.some(node=>node.css?.['background-color']));assert(nodes.some(node=>node.textContent==='[Image: Logo]'));
assert(!nodes.some(node=>node.textContent==='REMOVED'));assert(nodes.some(node=>node.title==='Link disabled: javascript:evil()'));
console.log('PASS preview accepts only its parent, preserves text/tables and removes active HTML, embedded content, URLs and event attributes');
send({data:{type:'bifrost-email-preview',html:'x'.repeat(1024*1024+1)}});assert.match(content.textContent,/limit/);assert.equal(content.childNodes.length,0);
let deep=text('too deep');for(let i=0;i<105;i++)deep=element('div',{},[deep]);incoming=[deep];send();assert.match(content.textContent,/too large/);assert.equal(content.childNodes.length,0);
console.log('PASS oversized and deeply nested HTML fails without retaining a previous mailbox copy');
