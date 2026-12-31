import {Client} from '../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import {StdioClientTransport} from '../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js';
import fs from 'node:fs';
import {setTimeout as sleep} from 'node:timers/promises';
process.umask(0o077);
const load=f=>JSON.parse(fs.readFileSync(f,'utf8'));
const log=x=>fs.appendFileSync('activity.jsonl',JSON.stringify({at:Date.now()/1000,...x})+'\n');
const input=load('input.json');
const c=new Client({name:'superloop-324',version:'0.3.24-c'});
const tx=new StdioClientTransport({...load('server.json'),stderr:'pipe'});
tx.stderr?.on('data',()=>{});
async function call(name,args){
 const r=await c.callTool({name,arguments:args},undefined,{timeout:60000});
 let obj=r.structuredContent??r.content?.[0]?.text;
 if(typeof obj==='string')try{obj=JSON.parse(obj)}catch{}
 if(r.isError)throw Error('rack error');
 return obj;
}
let sessionId,cursor=0,ended=false,closing=false;
async function stop(){
 if(closing)return;
 closing=true;
 if(sessionId&&!ended)try{await call('agent_session_cancel',{sessionId})}catch{}
 try{await c.close()}catch{}
}
process.on('SIGTERM',async()=>{await stop();process.exit(143)});
try{
 await c.connect(tx,{timeout:20000});
 const create=await call('agent_session_create',{agent:'codex',mode:input.policy,workspace:input.repo,prompt:input.task,timeoutSeconds:325});
 sessionId=create.sessionId;
 if(!sessionId)throw Error('no session');
 log({sessionId,stage:'STARTED',policy:input.policy});
 for(let n=0;n<685;n++){
   let s=await call('agent_session_status',{sessionId});
   if(s.eventCount>cursor){
     const page=await call('agent_session_logs',{sessionId,cursor,limit:100});
     cursor=page.nextCursor;
     log({stage:'EVENTS',cursor,types:page.events.map(e=>e.type)});
   }
   if(!['running','cancelling'].includes(s.status)){
     ended=true;
     const done=s.status==='completed'&&s.exitCode===0;
     const ack=String(s.summary||'').includes('SL324_OK');
     const rejected=input.review_protocol==='host-v1'&&String(s.summary||'').includes('SL324_REJECTED');
     const terminal=done&&ack!==rejected;
     const failure=/auth_required|authentication|401|登录/i.test(String(s.summary||''))?'AUTH_REQUIRED':'INCOMPLETE';
     log({stage:'EXIT',status:s.status,exit:s.exitCode,ack,...(rejected?{rejected}:{}),problem:terminal?null:failure});
     process.exitCode=terminal?0:24;
     break;
   }
   await sleep(500);
 }
 if(!ended)process.exitCode=25;
}catch(e){log({stage:'ERROR',type:e.name});process.exitCode=26}
finally{await stop()}
