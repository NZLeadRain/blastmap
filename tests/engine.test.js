// Rule engine tests. Run: npm test   (UPDATE=1 npm test rewrites the golden files)
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('fs'),path=require('path');
const E=require('../public/engine.js');
const fx=n=>JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures',n+'.json'),'utf8'));
const run=d=>{const S=E.norm(d);return E.check(S).map(x=>({sev:E.SEV[x.sev],rule:x.r.id,at:x.flow||x.zone||x.conn,msg:x.msg}))};
const ids=(fd,rule)=>fd.filter(x=>x.rule===rule);

// a small design builder for targeted tests
const T4=[{id:'t0',name:'Untrusted',c:'red'},{id:'t1',name:'DMZ',c:'amber'},{id:'t2',name:'Internal',c:'blue'},{id:'t3',name:'Restricted',c:'purple'}];
const svc=n=>{const k=E.SVC.find(x=>x.n===n);return{n:k.n,p:k.p,port:k.port}};
function design(zones,flows,extra={}){return{tiers:T4,fws:[{id:'fw',name:'FW'}],
 zones:zones.map(([id,role,tier,x={}])=>({id,name:id,role,tier:'t'+tier,fw:'fw',...x})),
 flows:flows.map(([from,to,s,why='x'],i)=>({id:'f'+i,from,to,svc:s.map(svc),why})),...extra}}

for(const name of ['sample','sample-v2','coverage'])
 test(`golden findings: ${name}`,()=>{const file=path.join(__dirname,'expected',name+'.json'),got=run(fx(name));
  if(process.env.UPDATE||!fs.existsSync(file)){fs.writeFileSync(file,JSON.stringify(got,null,1)+'\n');return}
  assert.deepEqual(got,JSON.parse(fs.readFileSync(file,'utf8')))});

test('SMB between zones is file sharing, not remote administration',()=>{
 const fd=run(design([['users','users',2],['dc','identity',3]],[['users','dc',['SMB','Kerberos','LDAP']]]));
 assert.equal(ids(fd,'admin').length,0);assert.equal(ids(fd,'clear').length,0)});

test('SMB and RDP between hosts in one zone are lateral movement',()=>{
 const d=design([['users','users',2,{hosts:[{id:'a',name:'pc-a'},{id:'b',name:'pc-b'}]}]],[]);
 d.conns=[{id:'c1',from:'a',to:'b',svc:[svc('SMB')]}];
 assert.equal(ids(run(d),'lateral').length,1)});

test('RDP from a non-management zone into an equal tier fails',()=>{
 const fd=run(design([['users','users',2],['apps','servers',2]],[['users','apps',['RDP']]]));
 assert.equal(ids(fd,'admin')[0].sev,'Fail')});

test('a DMZ mail relay is Advice at most, and relaying inwards is clean',()=>{
 const fd=run(design([['inet','internet',0,{fw:''}],['relay','dmz',1],['mail','servers',2]],[['inet','relay',['SMTP']],['relay','mail',['SMTP']]]));
 assert.deepEqual(ids(fd,'clear').map(x=>[x.at,x.sev]),[['f0','Advice']])});

test('cleartext into the inner tiers warns; between the outer two it is Advice',()=>{
 const fd=run(design([['inet','internet',0,{fw:''}],['dmz','dmz',1],['app','servers',2]],[['inet','dmz',['HTTP']],['dmz','app',['HTTP']]]));
 assert.deepEqual(ids(fd,'clear').map(x=>[x.at,x.sev]),[['f1','Warn'],['f0','Advice']])});

test('skipping tiers: Fail from the outermost tier, Warn further in',()=>{
 const fd=run(design([['inet','internet',0,{fw:''}],['dmz','dmz',1],['db','data',3],['app','servers',2]],[['inet','app',['HTTPS']],['dmz','db',['SQL Server']]]));
 assert.deepEqual(ids(fd,'skip').map(x=>[x.at,x.sev]),[['f0','Fail'],['f1','Warn']])});

test('an explicit inbound policy turns placement findings into Advice, never hygiene ones',()=>{
 const d=design([['dmz','dmz',1],['db','data',3,{pol:{in:'list',inFrom:['dmz'],inPorts:''}}]],[['dmz','db',['SQL Server','Any']]]);
 const fd=run(d);
 assert.equal(ids(fd,'skip')[0].sev,'Advice');assert.match(ids(fd,'skip')[0].msg,/explicitly allowed by db’s inbound policy/);
 assert.equal(ids(fd,'any')[0].sev,'Fail')});

test('the policy waiver needs the ports to match too',()=>{
 const d=design([['dmz','dmz',1],['db','data',3,{pol:{in:'list',inFrom:['dmz'],inPorts:'5432/tcp'}}]],[['dmz','db',['SQL Server']]]);
 const fd=run(d);assert.equal(ids(fd,'skip')[0].sev,'Warn');assert.equal(ids(fd,'policy')[0].sev,'Fail')});

test('management connecting straight out is flagged like any innermost zone',()=>{
 const fd=run(design([['inet','internet',0,{fw:''}],['mgmt','mgmt',3]],[['mgmt','inet',['HTTPS']]]));
 assert.equal(ids(fd,'egress')[0].sev,'Warn')});

test('logs, telemetry and network services may enter management; other traffic may not',()=>{
 const fd=run(design([['apps','servers',2],['mgmt','mgmt',3]],[['apps','mgmt',['Syslog TLS','NTP','DNS','Wazuh enrol']],['apps','mgmt',['HTTPS']]]));
 assert.deepEqual(ids(fd,'mgmt').map(x=>x.at),['f1'])});

test('identity can be a control plane: paths to it from the outer tiers are reported',()=>{
 const d=design([['vpn','remote',1],['users','users',2],['dc','identity',3,{impact:'high',ctl:['users'],pol:{in:'list',inFrom:['users'],inPorts:''}}]],
  [['vpn','users',['HTTPS']],['users','dc',['Kerberos']]]);
 assert.match(ids(run(d),'ctlpath')[0].msg,/dc \(2 hops\), which controls users/)});

test('tier names never change what the rules find',()=>{
 const d=fx('coverage'),key=fd=>fd.map(x=>[x.sev,x.rule,x.at].join(' '));
 const renamed=JSON.parse(JSON.stringify(d));renamed.tiers.forEach((t,i)=>t.name='Band '+(9-i));
 assert.deepEqual(key(run(renamed)),key(run(d)))});

test('rules switched off in old saved designs carry over',()=>{
 assert.deepEqual(E.migrateOff({ingress:true},1),{},'merged rule stays on if only one old rule was off');
 assert.deepEqual(E.migrateOff({ingress:true,skip:true,why:true},1),{skip:true,why:true});
 assert.deepEqual(E.migrateOff({skip:true},2),{skip:true},'current designs are left alone');
 const S=E.norm({...fx('coverage'),off:{ingress:true,skip:true}});assert.equal(S.v,E.SCHEMA);assert.deepEqual(S.off,{skip:true});
 assert.deepEqual(E.norm(S).off,{skip:true},'normalising twice is stable')});

test('old custom traffic types get a purpose and encryption level',()=>{
 assert.deepEqual(E.kindOf({admin:true,log:true}),{purpose:'admin',enc:'na'});
 assert.deepEqual(E.kindOf({log:true,clear:true}),{purpose:'telemetry',enc:'clear'});
 assert.deepEqual(E.kindOf({purpose:'file',enc:'opp',admin:true}),{purpose:'file',enc:'opp'});
 const S=E.norm(fx('coverage'));assert.ok(S.svcs.every(d=>d.purpose&&d.enc&&!('admin' in d)))});

test('every rule is well formed',()=>{
 const cats=new Set(E.CATS.map(c=>c.id)),seen=new Set();
 for(const r of E.RULES){assert.ok(!seen.has(r.id),'duplicate '+r.id);seen.add(r.id);
  assert.ok(cats.has(r.cat),r.id+' category');assert.ok([1,2,3].includes(r.sev),r.id+' sev');assert.ok(r.name&&r.why,r.id+' text');
  assert.ok(r.flow||r.zone||r.conn,r.id+' has a check');assert.ok(!r.waive||['in','out'].includes(r.waive)&&r.flow,r.id+' waive');
  for(const k of Object.keys(r.refs||{}))assert.ok(E.FRAMEWORKS[k],r.id+' unknown framework '+k)}
 for(const old of Object.keys(E.RENAMED))assert.ok(!seen.has(old)&&seen.has(E.RENAMED[old]))});

test('the test designs exercise every rule',()=>{
 const fired=new Set(['sample','sample-v2','coverage'].flatMap(n=>run(fx(n)).map(x=>x.rule)));
 assert.deepEqual(E.RULES.map(r=>r.id).filter(id=>!fired.has(id)),[])});

test('minSev is only set below sev',()=>{for(const r of E.RULES)if(r.minSev)assert.ok(r.minSev<r.sev,r.id)});
