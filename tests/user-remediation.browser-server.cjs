// Manual real-browser regression fixture. All directory endpoints are synthetic and offline.
const http=require('node:http'),fs=require('node:fs'),path=require('node:path');
const root=path.resolve(__dirname,'..');
let partial=fs.readFileSync(path.join(root,'src/Bifrost/Pages/Shared/_UserRemediation.cshtml'),'utf8');
partial=partial.slice(partial.indexOf('<div class="remediation-content"'),partial.indexOf('</dialog>')+9)
 .replace(/@\(Model\.Saved!\.Id\)|@Model\.Saved\.Id/g,'fixture-investigation').replace(/@assumed/g,'alex@example.org')
 .replace(/asp-page="[^"]*"/g,'').replace(/asp-page-handler="([^"]*)"/g,(_,handler)=>'action="/Remediation?handler='+handler+'"');
if(partial.includes('@Model'))throw Error('Unrendered Razor fixture');
const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Identity response offline checks</title><link rel="stylesheet" href="/css/site.css"><link rel="stylesheet" href="/css/user-remediation.css"><body><main style="max-width:1100px;margin:24px auto;padding:12px"><p>Offline regression fixture · Synthetic identities only</p><p id="check-status">Running browser checks…</p><details id="user-remediation" class="panel user-remediation" open><summary class="section-heading"><h2>Identity Response &amp; Remediation</h2><button id="remediation-refresh" form="remediation-status-form" type="submit" class="remediation-refresh" aria-label="Refresh account information">↻</button></summary>'+partial+'</details></main><script src="/js/user-remediation-model.js"></script><script src="/fixture.js"></script><script src="/js/user-remediation.js"></script><script src="/checks.js"></script></body></html>';
const files=new Map([['/fixture.js','tests/user-remediation.fixture.js'],['/checks.js','tests/user-remediation.browser.js'],...['user-remediation-model.js','user-remediation.js'].map(n=>['/js/'+n,'src/Bifrost/wwwroot/js/'+n]),...['site.css','user-remediation.css'].map(n=>['/css/'+n,'src/Bifrost/wwwroot/css/'+n])]);
const server=http.createServer(async(req,res)=>{
 if(req.method==='POST'&&req.url==='/result'){
   let body='';for await(const chunk of req){body+=chunk;if(body.length>32768){res.writeHead(413).end();return;}}
   const result=JSON.parse(body);console.log(result.results.join('\n'));console.log(result.passed?result.results.length+' browser checks passed.':'FAILED: '+result.error);
   res.end('Recorded');clearTimeout(timeout);process.exitCode=result.passed?0:1;return;
 }
 if(req.method!=='GET'){res.writeHead(405).end();return;}
 if(req.url==='/'){res.writeHead(200,{'Content-Type':'text/html','Cache-Control':'no-store'}).end(html);return;}
 const file=files.get(req.url);if(!file){res.writeHead(404).end();return;}
 res.writeHead(200,{'Content-Type':file.endsWith('.css')?'text/css':'text/javascript','Cache-Control':'no-store'}).end(fs.readFileSync(path.join(root,file)));
});
const timeout=setTimeout(()=>{console.error('No browser result within five minutes.');server.close();process.exitCode=1;},300000);
server.listen(5195,'127.0.0.1',()=>console.log('Open http://127.0.0.1:5195/ for offline identity response checks. Ctrl+C to close after review.'));
