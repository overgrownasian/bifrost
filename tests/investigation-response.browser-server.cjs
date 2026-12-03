// Offline fixture: uses the production partial and scripts with synthetic provider responses only.
const http=require('node:http'),fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'..');
let partial=fs.readFileSync(path.join(root,'src/Bifrost/Pages/Shared/_InvestigationResponse.cshtml'),'utf8');
partial=partial.slice(partial.indexOf('<div class="remediation-content"'),partial.indexOf('</dialog>')+9)
 .replace(/@Model\.Saved!?\.Id/g,'synthetic-investigation')
 .replace(/@\(Model\.SelectedFile\?\.Key \?\? Model\.SelectedMessage\?\.Key\)/g,'synthetic-file')
 .replace(/asp-page="[^"]*"/g,'').replace(/asp-page-handler="([^"]*)"/g,(_,handler)=>'action="/InvestigationResponse?handler='+handler+'"');
if(partial.includes('@Model'))throw Error('Unrendered Razor fixture');
let sharing=fs.readFileSync(path.join(root,'src/Bifrost/Pages/Shared/_FileOverview.cshtml'),'utf8');
sharing=sharing.slice(sharing.indexOf('<section aria-labelledby="file-current-access-title"'),sharing.indexOf('<div id="file-access-content"'))
 .replace('@if(manageSharing){','').replace('}\n</div>','</div>').replace('}\r\n</div>','</div>').replace('@if(manageSharing){','').replace('}else{','')+'</section>';
const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Resource response offline checks</title><link rel="stylesheet" href="/css/site.css"><link rel="stylesheet" href="/css/user-remediation.css"><link rel="stylesheet" href="/css/investigation-response.css"><link rel="stylesheet" href="/css/file-investigation.css"><body><main style="max-width:1000px;margin:24px auto;padding:12px"><p>Offline response fixture · Synthetic resources only</p><p id="check-status">Running browser checks…</p><section class="panel file-overview">'+sharing+'</section><details id="resource-response" class="panel user-remediation resource-response" open><summary class="section-heading"><h2>Response &amp; Remediation</h2><button id="resource-refresh" form="resource-status-form" type="submit" class="remediation-refresh" aria-label="Refresh resource status">↻</button></summary>'+partial+'</details></main><script src="/js/investigation-response-model.js"></script><script src="/fixture.js"></script><script src="/js/investigation-response.js"></script><script src="/checks.js"></script></body></html>';
const files=new Map([['/fixture.js','tests/investigation-response.fixture.js'],['/checks.js','tests/investigation-response.browser.js'],...['investigation-response-model.js','investigation-response.js'].map(n=>['/js/'+n,'src/Bifrost/wwwroot/js/'+n]),...['site.css','user-remediation.css','investigation-response.css','file-investigation.css'].map(n=>['/css/'+n,'src/Bifrost/wwwroot/css/'+n])]);
const server=http.createServer(async(req,res)=>{
 if(req.method==='POST'&&req.url==='/result'){let body='';for await(const chunk of req){body+=chunk;if(body.length>32768){res.writeHead(413).end();return;}}const result=JSON.parse(body);console.log(result.results.join('\n'));console.log(result.passed?result.results.length+' browser checks passed.':'FAILED: '+result.error);res.end('Recorded');return;}
 if(req.method!=='GET'){res.writeHead(405).end();return;}
 if(req.url==='/'){res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'}).end(html);return;}
 const file=files.get(req.url);if(!file){res.writeHead(404).end();return;}
 res.writeHead(200,{'Content-Type':file.endsWith('.css')?'text/css':'text/javascript','Cache-Control':'no-store'}).end(fs.readFileSync(path.join(root,file)));
});
server.listen(5196,'127.0.0.1',()=>console.log('Offline resource response fixture: http://127.0.0.1:5196/'));
