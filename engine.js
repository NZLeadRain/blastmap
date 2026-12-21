/* Engine: data model, traffic catalogue and design rules. No DOM access.
 Loaded as a classic script (window.Engine) and by Node tests (module.exports). */
(function(root){
'use strict';
let S;  // the design being worked on; set by each api call below
const uid=p=>p+Math.random().toString(36).slice(2,8);
const COLORS=['red','amber','blue','purple','teal','pink','slate','brown'];
const DEFT=()=>[{id:'t0',name:'Untrusted',c:'red'},{id:'t1',name:'Semi-trusted (DMZ)',c:'amber'},{id:'t2',name:'Internal',c:'blue'},{id:'t3',name:'Restricted',c:'purple'}];
const ROLES={internet:['Internet',0],partner:['Partner / B2B',0],guest:['Guest / BYOD',0],dmz:['DMZ',1],remote:['Remote access',1],cloud:['Cloud / SaaS',1],users:['Users',2],servers:['Servers / apps',2],identity:['Identity / directory',3],data:['Data',3],ot:['OT / IoT',3],security:['Security tooling',3],mgmt:['Management',3]};

/* ---- Traffic catalogue ----
 Each traffic type has a purpose (what it is for) and an encryption level.
 Rules read these, never the port numbers. */
const PURPOSES=[['web','Web'],['mail','Mail'],['data','Database'],['file','File sharing'],['auth','Directory and sign-in'],['admin','Remote administration'],['telemetry','Logs and agent telemetry'],['infra','Network services (DNS, time, ping)'],['other','Other']];
const ENC=[['enc','Encrypted'],['opp','Encrypted only if both ends agree (STARTTLS, SMB, SQL)'],['clear','Cleartext'],['na','Not applicable or unknown']];
const sv=(n,p,port,purpose,enc,x={})=>({n,p,port,purpose,enc,...x});
const SVC=[
 sv('HTTPS','tcp','443','web','enc'),sv('HTTP','tcp','80','web','clear'),sv('DNS','udp','53','infra','na'),sv('NTP','udp','123','infra','na'),
 sv('SMTP','tcp','25','mail','opp'),sv('SSH','tcp','22','admin','enc'),sv('RDP','tcp','3389','admin','enc'),sv('WinRM','tcp','5985-5986','admin','enc'),
 sv('SMB','tcp','445','file','opp'),sv('LDAPS','tcp','636','auth','enc'),sv('LDAP','tcp','389','auth','opp'),sv('Kerberos','tcp','88','auth','enc'),
 sv('SQL Server','tcp','1433','data','opp'),sv('PostgreSQL','tcp','5432','data','opp'),sv('MySQL','tcp','3306','data','opp'),sv('Syslog','udp','514','telemetry','clear'),
 sv('Syslog TLS','tcp','6514','telemetry','enc'),sv('Wazuh agent','tcp','1514','telemetry','enc'),sv('Wazuh enrol','tcp','1515','telemetry','enc'),sv('SNMP','udp','161','admin','clear'),
 sv('ICMP','icmp','','infra','na'),sv('Telnet','tcp','23','admin','clear'),sv('FTP','tcp','21','file','clear'),sv('Any','any','any','other','na',{any:1})];
const PURPOSE_IDS=PURPOSES.map(x=>x[0]),ENC_IDS=ENC.map(x=>x[0]);
/* traffic types saved before purposes existed had admin/clear/log ticks */
const legacyKind=d=>({purpose:d.admin?'admin':d.log?'telemetry':'other',enc:d.clear?'clear':'na'});
const kindOf=d=>{const l=legacyKind(d||{});return{purpose:PURPOSE_IDS.includes(d?.purpose)?d.purpose:l.purpose,enc:ENC_IDS.includes(d?.enc)?d.enc:l.enc}};
const UD=id=>S.svcs.find(d=>d.id===id);
/* what a service on a flow is: its custom type, else the catalogue entry for its port, else what it says about itself */
const flags=s=>{const k=(s.ref&&UD(s.ref))||SVC.find(x=>x.p===s.p&&x.port===s.port)||s;return{...kindOf(k),any:s.p==='any'||s.port==='any'}};
/* custom traffic: "8443/tcp, 5000-5010/udp, icmp" → [{p,port}] plus any bad tokens */
function parseDef(str){const ok=[],bad=[];for(const t of String(str||'').toLowerCase().split(/[,;\s]+/).filter(Boolean)){
  if(t==='icmp'){ok.push({p:'icmp',port:''});continue}if(t==='any'){ok.push({p:'any',port:'any'});continue}
  const m=t.match(/^(\d{1,5})(?:-(\d{1,5}))?(?:\/(tcp|udp))?$/);const lo=m&&+m[1],hi=m&&+(m[2]||m[1]);
  if(!m||lo<1||hi>65535||hi<lo){bad.push(t);continue}const port=m[2]?`${lo}-${hi}`:`${lo}`,p=m[3]||'tcp';if(!ok.some(x=>x.p===p&&x.port===port))ok.push({p,port})}
 return{ok,bad}}
const defSvcs=d=>parseDef(d.ports).ok.map(e=>({n:d.n,p:e.p,port:e.port,ref:d.id,admin:!!d.admin,clear:!!d.clear,log:!!d.log}));
const ptxt=s=>s.p==='any'?'any':s.p==='icmp'?'icmp':`${s.port}/${s.p}`;
const uniq=a=>[...new Set(a)].join(', ');
const poss=n=>n+(/s$/i.test(n)?'\u2019':'\u2019s');
const TN=i=>S.tiers[i]?.name||'?';
const EP=id=>{for(const z of S.zones){const h=z.hosts.find(x=>x.id===id);if(h)return{z,h}}const z=Z(id);return z?{z,h:null}:null};
const epLab=e=>!e?'?':e.h?e.h.name:e.z.hosts.length?`Any host in ${e.z.name}`:e.z.name;
const covers=(f,s)=>!!f&&f.svc.length>0&&svcOK(s,f.svc.map(ptxt).join(','));
const connsOf=f=>S.conns.filter(c=>EP(c.from)?.z.id===f.from&&EP(c.to)?.z.id===f.to);
/* port lists like "1514/tcp, 123/udp, 8000-8010" */
const parsePorts=str=>String(str||'').toLowerCase().split(/[,\s]+/).filter(Boolean).map(t=>{if(t==='any')return{p:'any'};if(t==='icmp')return{p:'icmp'};const[pr,proto='tcp']=t.split('/');const[lo,hi=lo]=pr.split('-').map(Number);return{p:proto,lo,hi}}).filter(x=>x.p==='any'||x.p==='icmp'||Number.isFinite(x.lo));
const svcOK=(s,str)=>{if(!String(str||'').trim())return true;return parsePorts(str).some(a=>a.p==='any'||(a.p===s.p&&(s.p==='icmp'||(()=>{const[lo,hi=lo]=String(s.port).split('-').map(Number);return lo>=a.lo&&hi<=a.hi})())))};
const allowedIn=(f,a,b)=>b.pol.in==='list'&&b.pol.inFrom.includes(a.id)&&f.svc.every(s=>svcOK(s,b.pol.inPorts));
const allowedOut=(f,a,b)=>a.pol.out==='list'&&a.pol.outTo.includes(b.id)&&f.svc.every(s=>svcOK(s,a.pol.outPorts));
const Z=id=>S.zones.find(z=>z.id===id);
/* ---- Design rules ----
 Severity: 3 Fail, 2 Warn, 1 Advice. sev is the most a rule reports; minSev, if set, is the least (for milder cases).
 waive: 'in' or 'out' means a flow explicitly allowed by the destination's inbound list ('in') or the
 source's outbound list ('out'), ports included, is reported as Advice instead. Rules without waive never relax.
 refs is a cross-reference to related controls, not a claim that the rule satisfies them. */
const SEV=['','Advice','Warn','Fail'];
const SEV_MEANING={3:'A direct path an attacker could use, or a flow that contradicts a policy you set. Fix it.',2:'Weakens defence in depth. Fix it, or record why it is acceptable.',1:'Good practice, or a deliberate exception worth reviewing. Not counted as a problem.'};
const CATS=[
 {id:'boundary',name:'Boundaries',blurb:'How traffic moves between trust tiers: in one tier at a time, out through the edge, and only through a firewall.'},
 {id:'hygiene',name:'Flow hygiene',blurb:'What every allowed flow should look like, wherever it is: named ports, encryption across boundaries, and a recorded reason.'},
 {id:'privileged',name:'Privileged access and control planes',blurb:'Protecting the zones that can change everything else: management, identity, and tools that control agents.'},
 {id:'inside',name:'Inside zones',blurb:'Host-level checks for zones whose hosts you have mapped. No firewall is crossed, so these rely on host firewalls and least privilege.'},
 {id:'consistency',name:'Design consistency',blurb:'Places where the design contradicts itself. Either the diagram or the firewall is wrong.'}];
const ADMIN_P=['admin'],LATERAL_P=['admin','file'],INTO_MGMT_OK=['telemetry','infra'];
const kinds=(f,F,pred)=>uniq(f.svc.filter((x,i)=>pred(F[i])).map(x=>x.n));
const N=()=>S.tiers.length;
const RULES=[
/* Boundaries */
{id:'skip',cat:'boundary',sev:3,minSev:2,waive:'in',name:'Inbound traffic crosses one tier at a time',
 why:'A connection should only start from the tier directly outside its destination. A flow that skips tiers puts one compromised host a single hop from something that should be several layers deep. It is a Fail when it starts in the outermost tier, and a Warn further in.',
 refs:{nist:['SC-7','AC-4'],cis:['12.2','13.4'],pci:['1.3.1','1.4.2'],iec:['SR 5.1','SR 5.2']},
 flow:(f,a,b)=>{const j=b.trust-a.trust;if(j<2)return false;return a.trust===0?{sev:3,msg:`${a.name} reaches ${b.name} directly from the outermost tier, skipping ${j-1} tier${j>2?'s':''}`}:{sev:2,msg:`${a.name} jumps ${j} tiers to ${b.name}`}}},
{id:'egress',cat:'boundary',sev:2,waive:'out',name:'The innermost tier does not connect straight out',
 why:'Zones in the most restricted tier starting connections to the outermost tier is the easiest path for exfiltration and command-and-control. Route it through a proxy in an intermediate tier, or allow-list it in the zone\u2019s outbound policy.',
 refs:{nist:['SC-7(5)','AC-4'],cis:['13.4'],iec:['SR 5.2']},
 flow:(f,a,b)=>N()>2&&a.trust===N()-1&&b.trust===0&&`${a.name} connects straight out to ${b.name}`},
{id:'mgmt',cat:'boundary',sev:2,waive:'in',name:'Only management starts connections into management',
 why:'Management zones hold the jump hosts and tools that administer everything else. Other zones may send logs, telemetry and network services (DNS, time) in, but nothing else.',
 refs:{nist:['SC-7(21)','AC-17'],cis:['12.8'],other:['Microsoft enterprise access model']},
 flow:(f,a,b,F)=>{if(b.role!=='mgmt'||a.role==='mgmt')return false;const s=kinds(f,F,k=>!INTO_MGMT_OK.includes(k.purpose)||k.any);return s&&`${a.name} starts ${s} into ${b.name}`}},
{id:'fw',cat:'boundary',sev:2,name:'Every zone with flows sits behind a firewall',
 why:'A zone with flows but no enforcing firewall only has a boundary on paper.',
 refs:{nist:['SC-7'],cis:['13.4'],iec:['SR 5.2']},
 zone:z=>!z.fw&&z.role!=='internet'&&S.flows.some(f=>f.from===z.id||f.to===z.id)&&`${z.name} has flows but no enforcing firewall`},
{id:'twoway',cat:'boundary',sev:1,name:'One side starts the connection',
 why:'When two zones in different tiers can each start connections to the other, a compromise can spread either way. Prefer one initiating side.',
 refs:{nist:['AC-4'],cis:['13.4']},
 flow:(f,a,b)=>a.trust>b.trust&&S.flows.some(g=>g.from===f.to&&g.to===f.from)&&`${a.name} and ${b.name} each start connections to the other`},
/* Flow hygiene */
{id:'any',cat:'hygiene',sev:3,name:'No any-port rules',
 why:'Every allowed flow should name its ports. An any-port rule quietly allows everything an attacker needs.',
 refs:{nist:['SC-7(5)','CM-7'],cis:['13.4'],pci:['1.2.5']},
 flow:(f,a,b,F)=>F.some(x=>x.any)&&`${a.name} → ${b.name} allows any port`,
 conn:(c,A,B,F)=>F.some(x=>x.any)&&`${epLab(A)} → ${epLab(B)} allows any port`},
{id:'clear',cat:'hygiene',sev:2,minSev:1,name:'Encrypt across trust boundaries',
 why:'Cleartext traffic crossing between tiers exposes credentials and data. It is a Warn when it reaches the inner tiers, and Advice when it stays between the two outermost tiers (an HTTP-to-HTTPS redirect, say). Traffic that is only encrypted when both ends agree (STARTTLS mail) gets Advice when it crosses the outermost boundary, where a downgrade is most likely.',
 refs:{nist:['SC-8'],cis:['3.10'],pci:['2.2.7'],iec:['SR 4.1']},
 flow:(f,a,b,F)=>{if(a.trust===b.trust)return false;const deep=Math.max(a.trust,b.trust)>=2,edge=Math.min(a.trust,b.trust)===0,c=kinds(f,F,k=>k.enc==='clear'),o=edge?kinds(f,F,k=>k.enc==='opp'):'',m=[];
  if(c)m.push(`${c} crosses in cleartext from ${TN(a.trust)} to ${TN(b.trust)}`);if(o)m.push(`${o} from ${a.name} to ${b.name} is only encrypted if both ends agree; enforce TLS where you can`);
  return m.length&&{sev:c&&deep?2:1,msg:m.join('; ')}}},
{id:'why',cat:'hygiene',sev:1,name:'Every flow has a business reason',
 why:'Recording why a flow exists, and who needs it, makes reviews and clean-up possible.',
 refs:{nist:['SC-7(4)'],pci:['1.2.5']},
 flow:(f,a,b)=>!String(f.why||'').trim()&&`${a.name} → ${b.name} has no reason recorded`},
/* Privileged access and control planes */
{id:'admin',cat:'privileged',sev:3,name:'Remote administration comes from management',
 why:'Remote administration (SSH, RDP, WinRM, SNMP, Telnet) into a zone of equal or higher trust, or into any high-impact zone, should start only from a management or jump-host zone. File sharing is not counted here; see the inside-zone rule.',
 refs:{nist:['AC-17','AC-6'],cis:['12.8'],other:['Microsoft enterprise access model']},
 flow:(f,a,b,F)=>{const s=kinds(f,F,k=>ADMIN_P.includes(k.purpose));return s&&a.role!=='mgmt'&&(b.trust>=a.trust||b.impact==='high')&&`${s} from ${a.name} into ${b.name}`}},
{id:'ctlpath',cat:'privileged',sev:2,name:'Control planes are out of reach of the outer tiers',
 why:'A zone that controls other zones (EDR, SIEM, RMM, configuration management, or identity: domain controllers control every domain-joined machine) turns any path into it into a path to everything it controls. Agents connecting out to a manager still give that manager a channel back in. Checked from zones in the two outermost tiers.',
 refs:{nist:['SC-7(13)'],other:['Microsoft enterprise access model']},
 zone:z=>{if(z.trust>1||z.role==='internet')return false;const net=bfs(z.id,false),out=[];
  for(const[cid,v]of net){const c=Z(cid);if(!c||cid===z.id||!c.ctl.length)continue;const t=c.ctl.map(Z).filter(x=>x&&x.id!==z.id&&x.trust>z.trust);if(t.length)out.push(`${c.name} (${v.h} hop${v.h>1?'s':''}), which controls ${t.map(x=>x.name).join(', ')}`)}
  return out.length&&`From ${z.name} an attacker can reach ${out.join('; and ')}`}},
{id:'ctlmark',cat:'privileged',sev:2,name:'Control planes are marked high impact',
 why:'Anything that can push changes or commands to other zones is as valuable as everything it controls.',
 refs:{nist:['SC-7(13)'],other:['Microsoft enterprise access model']},
 zone:z=>z.ctl.length&&z.impact!=='high'&&`${z.name} controls ${z.ctl.length} zone${z.ctl.length>1?'s':''} but isn't marked high impact`},
{id:'impact',cat:'privileged',sev:2,name:'High-impact zones list who may connect',
 why:'Zones whose compromise would be severe (identity, backups, SIEM, EDR consoles, crown-jewel data) should list exactly which zones and ports may connect in.',
 refs:{nist:['SC-7(21)','AC-4'],cis:['3.12']},
 zone:z=>z.impact==='high'&&z.pol.in==='any'&&S.flows.some(f=>f.to===z.id)&&`${z.name} is high impact but accepts inbound from anyone. Set an inbound policy.`},
{id:'exposed',cat:'privileged',sev:1,name:'Know where high-impact zones listen to the outer tiers',
 why:'A high-impact zone reachable from the two outermost tiers is one exploited listener away from compromise. Keep those ports few and patched.',
 refs:{nist:['SC-7'],cis:['12.2']},
 flow:(f,a,b)=>b.impact==='high'&&a.trust<=1&&`${b.name} listens to ${a.name} on ${f.svc.map(ptxt).join(', ')||'no ports yet'}`},
/* Inside zones */
{id:'lateral',cat:'inside',sev:2,name:'Limit admin and file sharing between hosts in a zone',
 why:'Remote administration and file sharing between peers inside one zone (workstation to workstation, server to server) is how attackers move sideways without crossing a firewall. Host firewalls should block it except from management.',
 refs:{cis:['4.4','4.5'],other:['MITRE ATT&CK TA0008 Lateral Movement']},
 conn:(c,A,B,F)=>{const s=uniq(c.svc.filter((x,i)=>LATERAL_P.includes(F[i].purpose)).map(x=>x.n));return A.z===B.z&&s&&A.z.role!=='mgmt'&&`${s} from ${epLab(A)} to ${epLab(B)} inside ${A.z.name}`}},
{id:'unused',cat:'inside',sev:1,name:'Zone flows only allow what hosts use',
 why:'Once you have mapped the host connections behind a zone flow, any port on the flow that no host uses is extra exposure.',
 refs:{nist:['CM-7','AC-6'],pci:['1.2.5']},
 flow:(f,a,b)=>{const cs=connsOf(f);if(!cs.length)return false;const u=f.svc.filter(s=>s.p!=='any'&&!cs.some(c=>c.svc.some(x=>svcOK(x,ptxt(s)))));return u.length&&`${a.name} → ${b.name} allows ${uniq(u.map(s=>s.n))} but no host connection uses it`}},
{id:'scope',cat:'inside',sev:1,name:'Scope zone flows to hosts',
 why:'A zone flow with no host connections reaches every host in the destination zone. Open the zone in host view to say which hosts need it.',
 refs:{nist:['AC-6'],cis:['4.4']},
 flow:(f,a,b)=>b.hosts.length>0&&!connsOf(f).length&&`${a.name} → ${b.name} reaches every host in ${b.name} (${b.hosts.length}), with no host connections mapped`},
/* Design consistency */
{id:'policy',cat:'consistency',sev:3,name:'Flows respect zone policies',
 why:'A flow that a zone\u2019s own inbound or outbound policy forbids contradicts your design. Change the flow or the policy.',
 refs:{nist:['AC-4']},
 flow:(f,a,b)=>{const m=[],pi=b.pol,po=a.pol;
  if(pi.in==='none')m.push(`${b.name} accepts no inbound connections`);
  else if(pi.in==='list'){if(!pi.inFrom.includes(a.id))m.push(`${a.name} isn't on ${poss(b.name)} inbound list`);else{const x=f.svc.filter(s=>!svcOK(s,pi.inPorts));if(x.length)m.push(`${b.name} doesn't accept ${uniq(x.map(s=>s.n))} inbound`)}}
  if(po.out==='none')m.push(`${a.name} shouldn't start any connections`);
  else if(po.out==='list'){if(!po.outTo.includes(b.id))m.push(`${b.name} isn't on ${poss(a.name)} outbound list`);else{const x=f.svc.filter(s=>!svcOK(s,po.outPorts));if(x.length)m.push(`${a.name} may not send ${uniq(x.map(s=>s.n))} out`)}}
  return m.join('; ')}},
{id:'hostflow',cat:'consistency',sev:2,name:'Host connections fit the zone flow',
 why:'A connection between hosts in different zones only works if the zone flow (the firewall rule) allows it. If it doesn\u2019t, the diagram or the firewall is wrong.',
 refs:{},
 conn:(c,A,B)=>{if(A.z===B.z)return false;const f=S.flows.find(x=>x.from===A.z.id&&x.to===B.z.id);if(!f)return`No ${A.z.name} → ${B.z.name} zone flow allows ${epLab(A)} → ${epLab(B)}`;const m=c.svc.filter(s=>!covers(f,s));return m.length&&`The ${A.z.name} → ${B.z.name} zone flow doesn\u2019t allow ${uniq(m.map(s=>s.n))} for ${epLab(A)} → ${epLab(B)}`}}];
/* framework names for the cross-reference; only controls checked against the source are listed */
const FRAMEWORKS={nist:'NIST SP 800-53 Rev 5',cis:'CIS Controls v8.1',pci:'PCI DSS v4.0.1',iec:'IEC 62443-3-3',other:'Also see'};
/* rule ids that were merged or renamed: old id -> new id */
const RENAMED={ingress:'skip'};
const POL=()=>({in:'any',inFrom:[],inPorts:'',out:'any',outTo:[],outPorts:''});
function norm(o){
 const tiers=Array.isArray(o?.tiers)&&o.tiers.length>=2?o.tiers.map(t=>({id:String(t.id||uid('t')),name:String(t.name||'Tier'),c:COLORS.includes(t.c)?t.c:'slate'})):DEFT();
 const zones=Array.isArray(o?.zones)?o.zones.map(z=>{const n={w:220,h:90,x:0,y:0,trust:2,fw:'',impact:'normal',...z};n.pol={...POL(),...(z.pol||{})};n.pol.inFrom=Array.isArray(n.pol.inFrom)?n.pol.inFrom:[];n.pol.outTo=Array.isArray(n.pol.outTo)?n.pol.outTo:[];n.ctl=Array.isArray(z.ctl)?z.ctl:[];n.hosts=Array.isArray(z.hosts)?z.hosts.filter(h=>h&&typeof h==='object').map(h=>({id:String(h.id||uid('h')),name:String(h.name||'Host'),ip:String(h.ip||''),notes:String(h.notes||'')})):[];if(!tiers.some(t=>t.id===n.tier))n.tier=tiers[Math.max(0,Math.min(tiers.length-1,+n.trust||0))].id;return n}):[];
 const svcs=Array.isArray(o?.svcs)?o.svcs.filter(d=>d&&typeof d==='object').map(d=>({id:String(d.id||uid('u')),n:String(d.n||'Custom'),ports:String(d.ports||''),...kindOf(d),notes:String(d.notes||'')})):[];
 const conns=Array.isArray(o?.conns)?o.conns.filter(c=>c&&c.from&&c.to).map(c=>({id:String(c.id||uid('c')),from:String(c.from),to:String(c.to),svc:Array.isArray(c.svc)?c.svc:[],why:String(c.why||'')})):[];
 return{v:SCHEMA,tiers,svcs,conns,zones,fws:Array.isArray(o?.fws)?o.fws:[],flows:Array.isArray(o?.flows)?o.flows.map(f=>({why:'',...f,svc:Array.isArray(f.svc)?f.svc:[]})):[],off:migrateOff(o?.off,+o?.v||1),peer:o?.peer!==false}}
function sync(){const ids=new Set(S.zones.map(z=>z.id));S.zones.forEach(z=>{let i=S.tiers.findIndex(t=>t.id===z.tier);if(i<0){i=Math.max(0,Math.min(S.tiers.length-1,z.trust||0));z.tier=S.tiers[i].id}z.trust=i;z.ctl=z.ctl.filter(x=>ids.has(x)&&x!==z.id);z.pol.inFrom=z.pol.inFrom.filter(x=>ids.has(x));z.pol.outTo=z.pol.outTo.filter(x=>ids.has(x))});
 const eids=new Set([...ids,...S.zones.flatMap(z=>z.hosts.map(h=>h.id))]);S.conns=S.conns.filter(c=>eids.has(c.from)&&eids.has(c.to)&&c.from!==c.to)}
/* A rule returns false, a message, or {sev,msg}. Explicit policy (see waive) turns the finding into Advice. */
function check(){sync();const out=[],off=S.off||{};
 const add=(r,res,where,f,a,b)=>{if(!res)return;let sev=typeof res==='object'?res.sev:r.sev,msg=typeof res==='object'?res.msg:res;
  if(f&&r.waive&&sev>1&&(r.waive==='in'?allowedIn(f,a,b):allowedOut(f,a,b))){sev=1;msg+=` (explicitly allowed by ${r.waive==='in'?poss(b.name)+' inbound':poss(a.name)+' outbound'} policy)`}
  out.push({r,sev,msg,...where})};
 for(const r of RULES){if(off[r.id])continue;
  if(r.flow)for(const f of S.flows){const a=Z(f.from),b=Z(f.to);if(!a||!b)continue;add(r,r.flow(f,a,b,f.svc.map(flags)),{flow:f.id},f,a,b)}
  if(r.zone)for(const z of S.zones)add(r,r.zone(z),{zone:z.id});
  if(r.conn)for(const c of S.conns){const A=EP(c.from),B=EP(c.to);if(!A||!B)continue;add(r,r.conn(c,A,B,c.svc.map(flags)),{conn:c.id})}}
 return out.sort((a,b)=>b.sev-a.sev)}
/* Designs saved before schema 2 used older rule ids. A merged rule stays on unless every rule it replaced was off. */
const SCHEMA=2;
function migrateOff(off,v){const o={...(off||{})};if(v>=SCHEMA)return o;
 const groups={};for(const[old,n]of Object.entries(RENAMED))(groups[n]=groups[n]||[n]).push(old);
 for(const[n,ids]of Object.entries(groups)){const allOff=ids.every(k=>o[k]);ids.forEach(k=>delete o[k]);if(allOff)o[n]=true}
 return o}
/* reachability: network flows, plus agent control when ctl is true */
function bfs(id,ctl=true){const m=new Map([[id,{h:0}]]),q=[id];while(q.length){const c=q.shift(),h=m.get(c).h+1;if(c!==id&&Z(c)?.role==='internet')continue;
 for(const f of S.flows)if(f.from===c&&!m.has(f.to)){m.set(f.to,{h,via:'flow',from:c});q.push(f.to)}
 if(ctl)for(const t of Z(c)?.ctl||[])if(!m.has(t)&&Z(t)){m.set(t,{h,via:'ctl',from:c});q.push(t)}}return m}
const api={uid,COLORS,DEFT,ROLES,SVC,PURPOSES,ENC,kindOf,POL,parseDef,defSvcs,ptxt,uniq,parsePorts,svcOK,RULES,CATS,SEV,SEV_MEANING,FRAMEWORKS,RENAMED,SCHEMA,migrateOff,norm,
 sync:st=>{S=st;sync()},check:st=>{S=st;return check()},bfs:(st,id,ctl)=>{S=st;return bfs(id,ctl)},flags:(st,s)=>{S=st;return flags(s)}};
root.Engine=api;if(typeof module!=='undefined'&&module.exports)module.exports=api;
})(typeof globalThis!=='undefined'?globalThis:this);
