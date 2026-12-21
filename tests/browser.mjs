// Drives headless Chromium over the DevTools protocol.
// node tests/browser.mjs <page-path> [fixture.json|-] [--sample] [--save out.json] [--js expr] [--shot out.png]
//   [--size 1440x900] [--scale 2]   viewport size and device pixel ratio, for sharp screenshots
// Prints the Findings tab as JSON lines. Needs the dev server (npm run serve) on 127.0.0.1:8000.
// Fails (exit 2) on page exceptions, console errors, CSP violations or any request that leaves the site.
// CHROME picks the browser binary; CHROME_ARGS adds flags (CI uses --no-sandbox).
import {spawn} from 'node:child_process';import fs from 'node:fs';import os from 'node:os';import path from 'node:path';
const [page,fixture]=process.argv.slice(2),arg=k=>{const i=process.argv.indexOf(k);return i>0?process.argv[i+1]:null};
const BASE=process.env.BASE||'http://127.0.0.1:8000',prof=fs.mkdtempSync(path.join(os.tmpdir(),'chr-'));
const ch=spawn(process.env.CHROME||'chromium',['--headless=new','--disable-gpu','--no-first-run',`--user-data-dir=${prof}`,'--remote-debugging-port=0','--window-size=1440,900',...(process.env.CHROME_ARGS||'').split(' ').filter(Boolean),'about:blank'],{stdio:['ignore','ignore','pipe']});
// Keep the end of Chrome's stderr, to explain a failed start.
let chErr='';ch.stderr.on('data',d=>{chErr=(chErr+d).slice(-2000)});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));const errors=[];
try{
 // Chrome picks a free port and writes it to DevToolsActivePort. A cold start on a CI runner can take
 // well over ten seconds, so wait up to 60s, and stop early if Chrome has exited.
 let tabs;
 for(const until=Date.now()+60e3;Date.now()<until&&!tabs;await sleep(200)){
  if(ch.exitCode!==null)throw new Error(`Chrome exited with code ${ch.exitCode} before it was ready:\n${chErr}`);
  try{const port=fs.readFileSync(path.join(prof,'DevToolsActivePort'),'utf8').split('\n')[0];
   const t=await(await fetch(`http://127.0.0.1:${port}/json`)).json();if(t.some(x=>x.type==='page'))tabs=t}catch{}
 }
 if(!tabs)throw new Error(`Chrome did not open its debugging port within 60s:\n${chErr}`);
 const ws=new WebSocket(tabs.find(t=>t.type==='page').webSocketDebuggerUrl);await new Promise(r=>ws.onopen=r);
 let id=0;const pend={};ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id&&pend[m.id]){pend[m.id](m);delete pend[m.id]}
  if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.exception?.description||m.params.exceptionDetails.text);
  if(m.method==='Log.entryAdded'&&(m.params.entry.level==='error'||m.params.entry.source==='security'))errors.push('console: '+m.params.entry.text+(m.params.entry.url?' '+m.params.entry.url:''));
  if(m.method==='Network.requestWillBeSent'){const u=m.params.request.url;if(!u.startsWith(BASE+"/")&&!/^(data:|blob:|about:)/.test(u))errors.push('external request: '+u)}};
 const send=(method,params={})=>new Promise(r=>{const i=++id;pend[i]=r;ws.send(JSON.stringify({id:i,method,params}))});
 const ev=async x=>{const r=(await send('Runtime.evaluate',{expression:x,awaitPromise:true,returnByValue:true})).result;if(r.exceptionDetails)throw new Error(r.exceptionDetails.exception?.description);return r.result.value};
 await send('Runtime.enable');await send('Log.enable');await send('Network.enable');
 if(arg('--size')||arg('--scale')){const [w,h]=(arg('--size')||'1440x900').split('x').map(Number);await send('Emulation.setDeviceMetricsOverride',{width:w,height:h,deviceScaleFactor:Number(arg('--scale')||1),mobile:false})}
 const go=async u=>{await send('Page.navigate',{url:BASE+u});await sleep(1500)};
 await go('/404.html');  // any same-origin page with an icon, to seed localStorage before the app loads
 if(fixture&&fixture!=='-')await ev(`localStorage.setItem('zonemap.v1',${JSON.stringify(fs.readFileSync(fixture,'utf8'))})`);
 await go(page);
 if(process.argv.includes('--sample')){await ev(`document.querySelector('#b-sam').click()`);await sleep(300)}
 if(arg('--save'))fs.writeFileSync(arg('--save'),await ev(`localStorage.getItem('zonemap.v1')`));
 if(arg('--js'))console.log(JSON.stringify(await ev(arg('--js'))));
 if(arg('--shot')){await sleep(300);fs.writeFileSync(arg('--shot'),Buffer.from((await send('Page.captureScreenshot',{format:'png'})).result.data,'base64'))}
 const items=await ev(`(()=>{const tb=document.querySelector('[data-tab=find]');if(!tb)return[];tb.click();return[...document.querySelectorAll('#pane .fd')].map(d=>({sev:d.querySelector('.pill').textContent,rule:d.querySelector('b').textContent.replace(d.querySelector('.pill').textContent,''),msg:d.querySelector('span:not(.pill)')?.textContent}))})()`);
 for(const i of items)console.log(JSON.stringify(i));
 if(errors.length){console.error('PAGE ERRORS:\n'+errors.join('\n'));process.exitCode=2}
}finally{if(ch.exitCode===null&&ch.signalCode===null){const gone=new Promise(r=>ch.once('exit',r));ch.kill();await gone}await sleep(300);try{fs.rmSync(prof,{recursive:true,force:true,maxRetries:5,retryDelay:200})}catch{}}
