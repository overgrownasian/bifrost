const assert=require('node:assert/strict');
const {ready,monitor}=require('../src/Bifrost/wwwroot/js/server-restart.js');
const old='a'.repeat(32),next='b'.repeat(32);
assert.equal(ready({status:'healthy',instance:old,restarting:false},old),false,'old HTTP 200 cannot prove a restart');
assert.equal(ready({status:'healthy',instance:next,restarting:true},old),false,'another pending restart is not ready');
assert.equal(ready({status:'healthy'},old),false,'missing instance is never mistaken for success');
assert.equal(ready({status:'unhealthy',instance:next,restarting:false},old),false);
assert.equal(ready({status:'healthy',instance:next,restarting:false},old),true);
(async()=>{
 let calls=0;const delay=async()=>{};
 assert.equal(await monitor(old,async()=>{calls++;if(calls===1)throw Error('connection reset');return {status:'healthy',instance:calls===2?old:next,restarting:false};},delay,4),true);
 assert.equal(calls,3,'monitor waits through temporary connection failure and the old server');
 assert.equal(await monitor(old,async()=>({status:'healthy',instance:old,restarting:false}),delay,2),false,'monitor stops when restart cannot be confirmed');
 console.log('8 restart monitoring checks passed.');
})().catch(error=>{console.error(error);process.exitCode=1;});
