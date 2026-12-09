const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const context={window:{},TextDecoder,atob};
vm.runInNewContext(fs.readFileSync('src/Bifrost/wwwroot/js/email-header-analysis.js','utf8'),context);
const {parse,clipboard}=context.window.BifrostHeaderAnalysis;
const section=(analysis,name)=>analysis.sections.find(item=>item.title.startsWith(name));
const raw='Received: from relay.example (comment by fake; date) by final.example with ESMTPS; Tue, 8 Dec 2026 19:03:00 +0000\r\n'+
 'Received: from origin.example (192.0.2.4)\r\n\tby relay.example with SMTP; Tue, 8 Dec 2026 12:02:55 -0700\r\n'+
 'Subject: =?UTF-8?Q?Hello_=E2=9C=93?=\r\n\t=?UTF-8?B?IHdvcmxk?=\r\nFrom: Sender <sender@example.net>\r\n'+
 'Authentication-Results: mx.example; spf=pass smtp.mailfrom=example.net; dkim=fail (reason="bad; signature") header.d=example.net; dmarc=fail action=quarantine\r\n'+
 'Authentication-Results: other.example; spf=fail\r\nARC-Authentication-Results: i=1; relay.example; dkim=pass\r\n'+
 'Authentication-Results: spf=pass (sender IP is 192.0.2.4) smtp.mailfrom=example.net; dkim=none\r\n'+
 'X-Forefront-Antispam-Report: CIP:2001:db8::1;SCL:5;CAT:SPM;\r\nX-Microsoft-Antispam: BCL:4;\r\nX-Test: one\r\nX-Test: two\r\n\r\nPRIVATE BODY';
const analysis=parse(raw),hops=section(analysis,'Received').rows,auth=section(analysis,'Authentication').rows;
assert.equal(hops[0][1],'origin.example (192.0.2.4)');assert.equal(hops[1][2],'final.example');assert.equal(hops[1][4],'5s');
assert.equal(section(analysis,'Message').rows[0][1],'Hello ✓ world');assert.equal(section(analysis,'All').rows.filter(row=>row[0]==='X-Test').length,2);
assert(!JSON.stringify(analysis).includes('PRIVATE BODY'));assert.equal(auth.filter(row=>row[1]==='SPF').length,3);assert.equal(auth.find(row=>row[0].includes('i=1'))[2],'pass');
assert.equal(auth.find(row=>row[1]==='DKIM')[3],'(reason="bad; signature") header.d=example.net');
assert(section(analysis,'Spam').rows.some(row=>row[2]==='2001:db8::1'));
console.log('PASS folded and encoded headers, duplicate fields, IPv6, mixed authentication results and oldest-first hop timing');
const bad=parse('orphan\nReceived: by new; Tue, 8 Dec 2026 12:00:00 -0700\nReceived: by old; Tue, 8 Dec 2026 12:01:00 -0700\nSubject: =?unsupported?B?QQ==?=');
assert.equal(section(bad,'Received').rows[1][4],'−1m (clock skew)');assert(bad.warnings.some(item=>item.includes('malformed')));assert(bad.warnings.some(item=>item.includes('clock skew')));
assert.equal(section(bad,'Message').rows[0][1],'=?unsupported?B?QQ==?=');
assert.equal(section(parse('Received: by mx; Tue, 8 Dec 2026 12:00:00'),'Received').rows[0][3],'Unknown');
assert.throws(()=>parse('x'.repeat(256*1024+1)),/limit/);assert.equal(parse('not a header').count,0);
assert(!section(parse('Authentication-Results: mx; (spf=pass) dkim=fail'),'Authentication').rows.some(row=>row[1]==='SPF'));
console.log('PASS malformed lines, unsupported encoding, missing zones and negative clock deltas stay explicit');
const dangerous=parse('Subject: <img src=x onerror=alert(1)>\nX-Name: </td><script>evil()</script>');
const copied=clipboard(dangerous,'Mailbox <recipient@example.org>');
assert(copied.html.includes('<table'));assert(copied.html.includes('border-collapse:collapse'));assert(copied.html.includes('&lt;script&gt;'));assert(!/<script|<img/i.test(copied.html));
assert(copied.text.includes('Header\tValue'));assert(copied.text.includes('<script>evil()</script>'));
console.log('PASS clipboard exports escaped HTML tables and tab-separated text without treating headers as markup');
