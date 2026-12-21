{
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const {uid,COLORS,DEFT,ROLES,SVC,PURPOSES,ENC,POL,parseDef,defSvcs,ptxt,uniq,parsePorts,svcOK,RULES,CATS,SEV,SEV_MEANING,FRAMEWORKS,norm}=Engine;
const APP=globalThis.APP_NAME||'Network zones',APP_SLUG=APP.toLowerCase().replace(/['\u2019]/g,'').replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'')||'design';
document.title=APP;{const h=document.getElementById('app-name');if(h)h.textContent=APP}document.querySelectorAll('[data-stage]').forEach(e=>{const t=globalThis.APP_STAGE;if(t)e.textContent=t;else e.remove()});
const flags=s=>Engine.flags(S,s),sync=()=>Engine.sync(S),check=()=>{sync();return Engine.check(S)},bfs=(id,ctl=true)=>Engine.bfs(S,id,ctl);
const UD=id=>S.svcs.find(d=>d.id===id);
/* rewrite every flow's copy of a custom type after it is edited */
function syncDef(d){const L=defSvcs(d);if(!L.length)return;for(const f of [...S.flows,...S.conns]){const i=f.svc.findIndex(s=>s.ref===d.id);if(i<0)continue;
  const rest=f.svc.filter(s=>s.ref!==d.id);rest.splice(Math.min(i,rest.length),0,...L.filter(s=>!rest.some(x=>x.p===s.p&&x.port===s.port)));f.svc=rest}}
const TN=i=>S.tiers[i]?.name||'?';
/* hosts: an endpoint is a host id, or a zone id meaning any host in that zone */
const EP=id=>{for(const z of S.zones){const h=z.hosts.find(x=>x.id===id);if(h)return{z,h}}const z=Z(id);return z?{z,h:null}:null};
const epLab=e=>!e?'?':e.h?e.h.name:e.z.hosts.length?`Any host in ${e.z.name}`:e.z.name;
const CN=id=>S.conns.find(c=>c.id===id);
const covers=(f,s)=>!!f&&f.svc.length>0&&svcOK(s,f.svc.map(ptxt).join(','));
const connsOf=f=>S.conns.filter(c=>EP(c.from)?.z.id===f.from&&EP(c.to)?.z.id===f.to);
const trunc=(s,n)=>s.length>n?s.slice(0,n-1)+'…':s;

let S,V={x:40,y:30,k:1},hv=null,htrace=null,sel=null,tab='ins',pending=null,trace=htrace=null,U=[],R=[],drag=null,pd=null,before=null,LY=null;
const openD=new Set();
let lbl=(()=>{try{return localStorage.getItem('zonemap.lbl')||'ports'}catch(e){return'ports'}})();
const svg=$('#c'),W=$('#w'),pane=$('#pane');
const Z=id=>S.zones.find(z=>z.id===id),F=id=>S.fws.find(f=>f.id===id),FL=id=>S.flows.find(f=>f.id===id);
const snap=()=>JSON.stringify(S);
const save=()=>{try{localStorage.setItem('zonemap.v1',snap())}catch(e){}};
const commit=b=>{if(b===snap())return;U.push(b);if(U.length>200)U.shift();R=[];save()};
const change=fn=>{const b=snap();fn();layout();commit(b);draw()};
const sg=v=>Math.round(v/10)*10;

function sample(){
 const z=(id,name,role,trust,w,cidr,vlan,fw,notes='',x={})=>({id,name,role,trust,x:0,y:0,w,h:90,cidr,vlan,fw,notes,...x});
 const s=n=>{const k=SVC.find(x=>x.n===n);return{n:k.n,p:k.p,port:k.port}};
 const f=(from,to,sv,why)=>({id:uid('f'),from,to,svc:sv.map(s),why}),c=(from,to,sv,why)=>({id:uid('c'),from,to,svc:sv.map(s),why}),H=(id,name,ip)=>({id,name,ip,notes:''});
 return norm({zones:[
  z('inet','Internet','internet',0,260,'0.0.0.0/0','','edge'),
  z('guest','Guest Wi-Fi','guest',0,220,'192.168.50.0/24','50','edge'),
  z('dmz','Web DMZ','dmz',1,240,'172.16.10.0/24','10','edge','Reverse proxies, WAF',{hosts:[H('px1','proxy-01','172.16.10.11'),H('px2','proxy-02','172.16.10.12')]}),
  z('vpn','Remote access','remote',1,240,'172.16.20.0/24','11','edge','SSL VPN pool'),
  z('users','Staff','users',2,220,'10.20.0.0/16','20','core'),
  z('app','App servers','servers',2,240,'10.30.0.0/24','30','core','',{hosts:[H('ap1','app-01','10.30.0.11'),H('ap2','app-02','10.30.0.12')]}),
  z('data','Databases','data',3,220,'10.40.0.0/24','40','core','',{hosts:[H('sq1','sql-01','10.40.0.11')]}),
  z('mon','Monitoring','security',3,230,'10.98.0.0/24','98','core','SIEM and EDR manager',{impact:'high',ctl:['dmz','users','app','data','idm'],pol:{in:'list',inFrom:['dmz','users','app','data','idm'],inPorts:'1514/tcp',out:'list',outTo:['inet'],outPorts:'443/tcp, 123/udp'}}),
  z('idm','Identity','identity',3,220,'10.50.0.0/24','50','core','Domain controllers',{impact:'high',ctl:['users','app','data'],pol:{in:'list',inFrom:['users','app','mgmt'],inPorts:''}}),
  z('mgmt','Management','mgmt',3,220,'10.99.0.0/24','99','core','Jump hosts',{impact:'high',hosts:[H('jp1','jump-01','10.99.0.11')]})],
 conns:[c('inet','px1',['HTTPS'],'Public website'),c('inet','px2',['HTTPS'],'Public website'),c('px1','ap1',['HTTPS'],'Proxy to app'),c('px2','ap2',['HTTPS'],'Proxy to app'),
  c('ap1','sq1',['SQL Server'],'App database'),c('ap2','sq1',['SQL Server'],'App database'),c('jp1','ap1',['RDP'],'Server admin'),c('jp1','ap2',['SSH'],'Server admin'),c('ap1','ap2',['SMB'],'Shared upload folder')],
 fws:[{id:'edge',name:'FW-EDGE',notes:'HA pair'},{id:'core',name:'FW-CORE',notes:'Internal segmentation'}],
 flows:[f('inet','dmz',['HTTPS','HTTP'],'Public website'),f('inet','vpn',['HTTPS'],'SSL VPN for staff'),f('vpn','users',['Any'],'VPN users onto the LAN'),
  f('dmz','app',['HTTPS'],'Reverse proxy to app tier'),f('dmz','data',['SQL Server'],''),f('app','data',['SQL Server'],'App database'),
  f('users','app',['HTTPS','RDP'],'Line-of-business apps, helpdesk shortcut'),f('users','inet',['HTTPS','DNS'],'Web browsing'),f('guest','inet',['HTTPS','DNS'],'Guest internet'),
  f('mgmt','app',['SSH','RDP','WinRM'],'Server admin from jump hosts'),f('mgmt','idm',['RDP'],'Domain admin from jump hosts'),
  f('users','idm',['Kerberos','LDAP','DNS','SMB'],'Sign-in and Group Policy'),f('app','idm',['Kerberos','LDAP','DNS'],'Service sign-in'),f('idm','mon',['Wazuh agent'],'Agent telemetry'),
  f('dmz','mon',['Wazuh agent'],'Agent telemetry'),f('users','mon',['Wazuh agent'],'Agent telemetry'),f('app','mon',['Wazuh agent'],'Agent telemetry'),f('data','mon',['Wazuh agent'],'Agent telemetry'),
  f('mon','inet',['HTTPS','NTP'],'Rule and definition updates, time'),f('data','inet',['HTTPS'],'Vendor telemetry')]});
}

/* host-level reachability: host connections, zone flows with no hosts mapped, same-zone peers, agent control */
function hbfs(start){const peer=S.peer!==false,nodes=z=>z.hosts.length?z.hosts.map(h=>h.id):[z.id],m=new Map([[start,{h:0}]]),q=[start];
 const add=(n,h,via,from,ports)=>{if(!m.has(n)){m.set(n,{h,via,from,ports});q.push(n)}};
 while(q.length){const n=q.shift(),e=EP(n);if(!e)continue;const z=e.z,h=m.get(n).h+1;if(n!==start&&z.role==='internet')continue;
  for(const c of S.conns)if(c.from===n||(c.from===z.id&&e.h)){const t=EP(c.to);if(t)for(const x of t.h?[c.to]:nodes(t.z))if(x!==n)add(x,h,'conn',n,c.svc.map(ptxt).join(', '))}
  for(const f of S.flows){if(f.from!==z.id||f.to===z.id||connsOf(f).length)continue;const y=Z(f.to);if(y)for(const x of nodes(y))add(x,h,'flow',n,f.svc.map(ptxt).join(', '))}
  if(peer&&e.h)for(const x of z.hosts)if(x.id!==n)add(x.id,h,'peer',n,'');
  for(const t of z.ctl){const y=Z(t);if(y)for(const x of nodes(y))add(x,h,'ctl',n,'')}}
 return m}
/* the same, rolled up to zones for the zone view */
function hzReach(){const r=new Map();for(const[n,v]of hbfs(htrace)){const z=EP(n)?.z;if(!z)continue;const p=r.get(z.id);if(!p||v.h<p.h)r.set(z.id,{h:v.h,via:v.via==='ctl'?'ctl':'flow',from:v.from?EP(v.from)?.z.id:undefined})}return r}
const hHow=v=>v.via==='conn'?v.ports||'no ports yet':v.via==='flow'?`zone flow, ${v.ports||'no ports yet'}`:v.via==='peer'?'same zone':'agent control';
function clip(r,c,ux,uy){const tx=ux>0?(r.x+r.w-c.x)/ux:ux<0?(r.x-c.x)/ux:1e9,ty=uy>0?(r.y+r.h-c.y)/uy:uy<0?(r.y-c.y)/uy:1e9;const t=Math.max(0,Math.min(tx,ty));return{x:c.x+ux*t,y:c.y+uy*t}}
const ctr=r=>({x:r.x+r.w/2,y:r.y+r.h/2});

/* ---------- structured layout: trust bands, channels, orthogonal routes ---------- */
const FWW=140,FWH=44,LP=26,GMIN=96,TR=26,GX=70,ZH=90;
const ltxt=f=>{let t=lbl==='names'?[...new Set(f.svc.map(x=>x.n))].join(' · '):f.svc.map(x=>x.p==='any'?'any':x.p==='icmp'?'icmp':x.port).join(', ');t=t||'no services';return t.length>28?t.slice(0,27)+'…':t};
const cw=t=>t.length*6.8+18;
const lanesOf=()=>S.tiers.map((t,i)=>S.zones.filter(z=>z.trust===i).sort((a,b)=>a.x-b.x));
const between=(p,z)=>S.flows.filter(f=>(f.from===p.id&&f.to===z.id)||(f.from===z.id&&f.to===p.id));
function pack(){if(drag?.t==='mv')return;for(const L of lanesOf())for(let i=1;i<L.length;i++){const p=L[i-1],z=L[i],need=Math.max(GX,...between(p,z).map(f=>cw(ltxt(f))+40));if(z.x<p.x+p.w+need)z.x=sg(p.x+p.w+need)}}
function tidy(){sync();
 const lanes=lanesOf(),cx=z=>z.x+z.w/2;
 const nb=z=>S.flows.flatMap(f=>f.from===z.id?[Z(f.to)]:f.to===z.id?[Z(f.from)]:[]).filter(o=>o&&o.trust!==z.trust);
 const packL=L=>{L.sort((a,b)=>a.x-b.x);for(let i=1;i<L.length;i++){const p=L[i-1],need=Math.max(GX,...between(p,L[i]).map(f=>cw(ltxt(f))+40));if(L[i].x<p.x+p.w+need)L[i].x=p.x+p.w+need}};
 lanes.forEach(L=>{let x=0;L.forEach(z=>{z.x=x;x+=z.w+GX})});
 for(let it=0;it<6;it++)for(const L of(it%2?[...lanes].reverse():lanes)){for(const z of L){const n=nb(z);if(n.length)z.x=n.reduce((s,o)=>s+cx(o),0)/n.length-z.w/2}packL(L)}
 if(S.zones.length){const m=Math.min(...S.zones.map(z=>z.x));S.zones.forEach(z=>z.x=sg(z.x-m))}}
function layout(){
 sync();pack();
 const N=S.tiers.length,lanes=lanesOf(),L=[],G=[],seg=Array.from({length:N+1},()=>[]),R={},P=new Map(),cx=z=>z.x+z.w/2;
 const addP=(z,e,f,end,ox)=>{const k=z.id+'\u0001'+e;if(!P.has(k))P.set(k,{z,a:[]});P.get(k).a.push({f,end,ox})};
 for(const f of S.flows){const a=Z(f.from),b=Z(f.to);if(!a||!b||a===b)continue;const ta=a.trust,tb=b.trust,r={f,a,b};
  if(ta===tb){const lo=Math.min(a.x,b.x),hi=Math.max(a.x,b.x);if(!lanes[ta].some(z=>z!==a&&z!==b&&z.x>lo&&z.x<hi))r.t='side';else{r.t='loop';r.es='b';r.ed='b';r.g1=ta+1}}
  else if(ta<tb){r.t=tb-ta===1?'adj':'multi';r.es='b';r.ed='t';r.g1=ta+1;r.g2=tb}
  else{r.t=ta-tb===1?'adj':'multi';r.es='t';r.ed='b';r.g1=ta;r.g2=tb+1}
  if(r.t!=='side'){addP(a,r.es,f,'s',cx(b));addP(b,r.ed,f,'d',cx(a))}
  R[f.id]=r}
 const px={};
 for(const{z,a}of P.values()){a.sort((p,q)=>p.ox-q.ox);a.forEach((p,i)=>px[p.f.id+p.end]=z.x+z.w*(i+1)/(a.length+1))}
 const used=[];
 for(const r of Object.values(R)){if(r.t!=='multi')continue;const ps=px[r.f.id+'s'],pd=px[r.f.id+'d'],lo=Math.min(r.a.trust,r.b.trust)+1,hi=Math.max(r.a.trust,r.b.trust)-1;
  const blk=S.zones.filter(z=>z.trust>=lo&&z.trust<=hi).map(z=>[z.x-18,z.x+z.w+18]).concat(used.filter(u=>u.lo<=hi&&u.hi>=lo).map(u=>[u.x-12,u.x+12]));
  const want=(ps+pd)/2,free=x=>!blk.some(([p,q])=>x>p&&x<q);let g=want;
  for(let d=0;d<4000;d+=6){if(free(want+d)){g=want+d;break}if(free(want-d)){g=want-d;break}}
  r.gx=g;used.push({x:g,lo,hi})}
 for(const r of Object.values(R)){const t=ltxt(r.f),w=lbl==='off'&&sel?.id!==r.f.id?0:cw(t);r.lt=t;r.lw=w;if(r.t==='side')continue;
  const ps=px[r.f.id+'s'],pd=px[r.f.id+'d'];
  if(r.t==='multi'){r.s1={g:r.g1,x1:ps,x2:r.gx};r.s2={g:r.g2,x1:r.gx,x2:pd,lab:1}}else r.s1={g:r.g1,x1:ps,x2:pd,lab:1};
  for(const s of[r.s1,r.s2]){if(!s)continue;s.m=(s.x1+s.x2)/2;s.lo=Math.min(s.x1,s.x2,s.lab&&w?s.m-w/2:1e9)-8;s.hi=Math.max(s.x1,s.x2,s.lab&&w?s.m+w/2:-1e9)+8;seg[s.g].push(s)}}
 const nt=seg.map(list=>{const tr=[];list.sort((p,q)=>p.lo-q.lo).forEach(s=>{let i=tr.findIndex(e=>e<s.lo);if(i<0){i=tr.length;tr.push(0)}tr[i]=s.hi;s.k=i});return tr.length});
 let y=0;
 for(let k=0;k<=N;k++){const gh=k===0?24:Math.max(GMIN,nt[k]*TR+40);G[k]={y,h:gh,n:nt[k]};y+=gh;if(k<N){const lh=Math.max(ZH,...lanes[k].map(z=>z.h))+2*LP;L[k]={y,h:lh};y+=lh}}
 for(let t=0;t<N;t++)for(const z of lanes[t])if(!(drag?.t==='mv'&&drag.o===z))z.y=L[t].y+(L[t].h-z.h)/2;
 const ty=s=>{const g=G[s.g];return g.y+(g.h-g.n*TR)/2+TR/2+s.k*TR};
 const sides={};
 for(const r of Object.values(R)){const{a,b}=r;
  if(r.t==='side'){const key=[a.id,b.id].sort().join('|');(sides[key]=sides[key]||[]).push(r);continue}
  const ps=px[r.f.id+'s'],pd=px[r.f.id+'d'],ya=r.es==='b'?a.y+a.h:a.y,yb=r.ed==='b'?b.y+b.h:b.y,y1=ty(r.s1);
  if(r.t==='multi'){const y2=ty(r.s2);r.pts=[[ps,ya],[ps,y1],[r.gx,y1],[r.gx,y2],[pd,y2],[pd,yb]];r.lp={x:r.s2.m,y:y2}}
  else{r.pts=[[ps,ya],[ps,y1],[pd,y1],[pd,yb]];r.lp={x:r.s1.m,y:y1}}}
 for(const list of Object.values(sides))list.forEach((r,i)=>{const{a,b}=r,yy=Math.min(a.y+a.h/2,b.y+b.h/2)+(i-(list.length-1)/2)*26,x1=a.x<b.x?a.x+a.w:a.x,x2=a.x<b.x?b.x:b.x+b.w;r.pts=[[x1,yy],[x2,yy]];r.lp={x:(x1+x2)/2,y:yy}});
 const minX=Math.min(0,...S.zones.map(z=>z.x)),maxX=Math.max(800,...S.zones.map(z=>z.x+z.w)),byG={};
 for(const fw of S.fws){const g=S.zones.filter(z=>z.fw===fw.id&&z.role!=='internet'),t=g.length?Math.max(1,Math.min(...g.map(z=>z.trust))):1;(byG[t]=byG[t]||[]).push(fw)}
 for(const k in byG)byG[k].forEach((fw,i)=>{fw.x=minX-60-FWW-i*(FWW+14);fw.y=G[k].y+(G[k].h-FWH)/2});
 const bandL=Math.min(minX-60-FWW,...S.fws.map(f=>f.x))-30;
 return LY={L,G,R,bandL,bandR:maxX+60,H:y}}

function rpath(P){P=P.filter((p,i)=>!i||Math.abs(p[0]-P[i-1][0])+Math.abs(p[1]-P[i-1][1])>.5);let d=`M${P[0][0]},${P[0][1]}`;
 for(let i=1;i<P.length-1;i++){const a=P[i-1],b=P[i],c=P[i+1],l1=Math.hypot(b[0]-a[0],b[1]-a[1]),l2=Math.hypot(c[0]-b[0],c[1]-b[1]),r=Math.min(9,l1/2,l2/2);
  d+=`L${b[0]+(a[0]-b[0])*r/l1},${b[1]+(a[1]-b[1])*r/l1}Q${b[0]},${b[1]} ${b[0]+(c[0]-b[0])*r/l2},${b[1]+(c[1]-b[1])*r/l2}`}
 const e=P[P.length-1];return d+`L${e[0]},${e[1]}`}
function ctlLine(a,b){const ca=ctr(a),cb=ctr(b),L=Math.hypot(cb.x-ca.x,cb.y-ca.y)||1,ux=(cb.x-ca.x)/L,uy=(cb.y-ca.y)/L,p=clip(a,ca,ux,uy),q=clip(b,cb,-ux,-uy);return`<path class="cl" d="M${p.x},${p.y}L${q.x-ux*4},${q.y-uy*4}" marker-end="url(#m-ctl)"/>`}

/* ---------- host view: zones that connect in | this zone | zones it connects to ---------- */
const HW=210,HH=54,HG=14,ZP=14,ZHD=50,CG=30,TS=14,TOP=60;
function hlayout(){const c=Z(hv);
 const rel=[];for(const x of S.conns){const a=EP(x.from),b=EP(x.to);if(a&&b&&(a.z===c||b.z===c))rel.push({x,a,b})}
 const zref=new Set();rel.forEach(r=>[r.a,r.b].forEach(e=>{if(!e.h)zref.add(e.z.id)}));
 const out=new Set(),inn=new Set();
 for(const f of S.flows){if(f.from===c.id&&f.to!==c.id)out.add(f.to);if(f.to===c.id&&f.from!==c.id)inn.add(f.from)}
 for(const r of rel){if(r.a.z===c&&r.b.z!==c)out.add(r.b.z.id);if(r.b.z===c&&r.a.z!==c)inn.add(r.a.z.id)}
 const cols={L:[...inn].filter(id=>!out.has(id)).map(Z).filter(Boolean),R:[...out].map(Z).filter(Boolean)},colOf={[c.id]:'C'};
 cols.L.forEach(z=>colOf[z.id]='L');cols.R.forEach(z=>colOf[z.id]='R');
 const eid=e=>e.h?e.h.id:e.z.id,eps=z=>{const L=z.hosts.map(h=>({id:h.id,h,z}));if(!L.length||zref.has(z.id))L.push({id:z.id,h:null,z});return L};
 const links=rel.map(r=>{const ca=colOf[r.a.z.id],cb=colOf[r.b.z.id],l={...r,ea:eid(r.a),eb:eid(r.b)};
  if(ca==='C'&&cb==='C')Object.assign(l,{sa:'l',sb:'l',gap:'L',lab:'a',intra:1});
  else if(ca==='C')Object.assign(l,{sa:cb==='L'?'l':'r',sb:cb==='L'?'r':'l',gap:cb,lab:'b'});
  else Object.assign(l,{sa:ca==='L'?'r':'l',sb:ca==='L'?'l':'r',gap:ca,lab:'a'});
  l.t=ltxt(l.x);l.w=lbl==='off'&&sel?.id!==l.x.id?0:cw(l.t);return l});
 const cnt={},inc=k=>cnt[k]=(cnt[k]||0)+1;links.forEach(l=>{inc(l.ea+'|'+l.sa);inc(l.eb+'|'+l.sb)});
 const hOf=id=>Math.max(HH,24*Math.max(cnt[id+'|l']||0,cnt[id+'|r']||0)+10),B={};
 const stack=(zs,col,ord)=>{let y=0;const list=[];for(const z of zs){let L=eps(z);if(ord)L=L.map((e,i)=>({e,i,k:ord(e.id)})).sort((p,q)=>p.k-q.k||p.i-q.i).map(o=>o.e);
  const zb={z,col,y,L:[]};y+=ZHD;for(const e of L){const b={...e,y,hh:hOf(e.id)};B[e.id]=b;zb.L.push(b);y+=b.hh+HG}y+=ZP-HG;zb.h=y-zb.y;list.push(zb);y+=CG}return{list,H:Math.max(0,y-CG)}};
 const C=stack([c],'C'),cy=id=>B[id].y+B[id].hh/2;
 const bary=id=>{const ys=links.filter(l=>(l.ea===id&&colOf[l.b.z.id]==='C')||(l.eb===id&&colOf[l.a.z.id]==='C')).map(l=>cy(l.ea===id?l.eb:l.ea));return ys.length?ys.reduce((s,v)=>s+v,0)/ys.length:1e6};
 const ordZ=zs=>zs.map(z=>({z,k:Math.min(...eps(z).map(e=>bary(e.id)))})).sort((p,q)=>p.k-q.k||p.z.trust-q.z.trust).map(o=>o.z);
 const Lc=stack(ordZ(cols.L),'L',bary),Rc=stack(ordZ(cols.R),'R',bary),Hm=Math.max(C.H,Lc.H,Rc.H);
 for(const k of[C,Lc,Rc]){const dy=TOP+(Hm-k.H)/2;k.list.forEach(zb=>{zb.y+=dy;zb.L.forEach(b=>b.y+=dy)})}
 const att={};links.forEach(l=>{(att[l.ea+'|'+l.sa]=att[l.ea+'|'+l.sa]||[]).push({l,e:'a',o:l.eb});(att[l.eb+'|'+l.sb]=att[l.eb+'|'+l.sb]||[]).push({l,e:'b',o:l.ea})});
 for(const k in att){const b=B[k.split('|')[0]],A=att[k].sort((p,q)=>cy(p.o)-cy(q.o));A.forEach((p,i)=>p.l['y'+p.e]=b.y+b.hh*(i+1)/(A.length+1))}
 const tr={L:[],R:[]};[...links].sort((p,q)=>Math.abs(p.ya-p.yb)-Math.abs(q.ya-q.yb)).forEach(l=>{const lo=Math.min(l.ya,l.yb)-7,hi=Math.max(l.ya,l.yb)+7,T=tr[l.gap];let i=T.findIndex(s=>s.every(([p,q])=>hi<p||lo>q));if(i<0){i=T.length;T.push([])}T[i].push([lo,hi]);l.k=i});
 const mw=a=>Math.max(0,...a.map(l=>l.w)),wpL=mw(links.filter(l=>l.gap==='L'&&!l.intra)),wcL=mw(links.filter(l=>l.intra)),wpR=mw(links.filter(l=>l.gap==='R')),nL=tr.L.length,nR=tr.R.length,colW=HW+2*ZP,X={};
 let x=0;if(cols.L.length){X.L=0;x=colW}
 const aL=x+(wpL?wpL+28:24);if(cols.L.length||nL)x=aL+nL*TS+(nL?18:40)+(wcL?wcL+28:0);
 X.C=x;x+=colW;const aR=x+24;
 if(cols.R.length||nR){x=aR+nR*TS+(nR?18:40)+(wpR?wpR+28:0);X.R=x;x+=colW}
 const Zb=[...C.list,...Lc.list,...Rc.list];Zb.forEach(zb=>{zb.x=X[zb.col];zb.w=colW;zb.L.forEach(b=>b.x=zb.x+ZP)});
 const P=(id,s,y)=>[s==='l'?B[id].x:B[id].x+HW,y];
 for(const l of links){const tx=l.gap==='L'?aL+(nL-1-l.k)*TS:aR+l.k*TS,pa=P(l.ea,l.sa,l.ya),pb=P(l.eb,l.sb,l.yb);l.pts=[pa,[tx,pa[1]],[tx,pb[1]],pb];
  const[p,s]=l.lab==='a'?[pa,l.sa]:[pb,l.sb];l.lp={x:s==='r'?p[0]+14+l.w/2:p[0]-14-l.w/2,y:p[1]}}
 return HL={Zb,B,links,bandL:-40,bandR:x+40,H:TOP+Hm+40}}
let HL=null;
function renderHosts(){const fd=check(),wc={};for(const d of fd)if(d.conn)wc[d.conn]=Math.max(wc[d.conn]||0,d.sev);
 const ly=hlayout(),c=Z(hv),hs=sel?.k==='host'||sel?.k==='zone'?sel.id:null,R=htrace&&EP(htrace)?hbfs(htrace):null,on=id=>!R||R.has(id)||!!Z(id)?.hosts.some(x=>R.has(x.id));let h='';
 $('#hv-name').textContent=`Hosts · ${c.name}`;
 for(const zb of ly.Zb){const z=zb.z,col=`var(--c-${S.tiers[z.trust].c})`,me=z===c;
  h+=`<g class="hz" data-k="hz" data-id="${esc(z.id)}"><rect x="${zb.x}" y="${zb.y}" width="${zb.w}" height="${zb.h}" rx="10" style="fill:color-mix(in srgb,${col} ${me?13:7}%,var(--bg));stroke:${col};stroke-width:${me?3:1.5}"/><text class="zn" x="${zb.x+14}" y="${zb.y+24}">${esc(trunc(z.name,22))}</text><text class="zs" x="${zb.x+14}" y="${zb.y+42}">${esc(trunc(!me&&!ly.links.some(l=>l.a.z===z||l.b.z===z)?'Zone flow only, no hosts mapped':[TN(z.trust),z.cidr].filter(Boolean).join(' · '),32))}</text></g>`;
  for(const b of zb.L)h+=`<g class="hb${b.h?'':' ep'}${hs===b.id?' sel':''}${on(b.id)?'':' dim'}" data-k="host" data-id="${esc(b.id)}"><rect x="${b.x}" y="${b.y}" width="${HW}" height="${b.hh}" rx="6"/><text class="hn" x="${b.x+12}" y="${b.y+22}">${esc(trunc(b.h?b.h.name:z.role==='internet'?'Any address':'Any host',20))}</text><text class="zs" x="${b.x+12}" y="${b.y+40}">${esc(trunc(b.h?b.h.ip||'no IP yet':z.cidr||'whole zone',26))}</text>${R&&R.has(b.id)?`<text class="hop" x="${b.x+HW-12}" y="${b.y+b.hh-10}" text-anchor="end">${R.get(b.id).h?'hop '+R.get(b.id).h:'start'}</text>`:''}<circle class="dot" data-k="hdot" data-id="${esc(b.id)}" cx="${b.x+HW-16}" cy="${b.y+16}" r="8"/><path class="dp" d="M${b.x+HW-20},${b.y+16}h8M${b.x+HW-16},${b.y+12}v8"/></g>`}
 let ln='',lb='';
 for(const l of ly.links){const x=l.x,s=sel?.id===x.id,cl=s?'sel':['ok','info','warn','err'][wc[x.id]||0],cls=`flow ${cl}${hs&&l.ea!==hs&&l.eb!==hs?' fade':''}${R&&!(on(l.ea)&&on(l.eb))?' dim':''}`,d=rpath(l.pts);
  const g=`<g class="${cls}" data-k="conn" data-id="${esc(x.id)}"><path class="hit" d="${d}"/><path class="ln" d="${d}" marker-end="url(#m-${cl})"/></g>`;s?lb+=g:ln+=g;
  if(l.w)lb+=`<g class="${cls} chip" data-k="conn" data-id="${esc(x.id)}"><rect x="${l.lp.x-l.w/2}" y="${l.lp.y-10}" width="${l.w}" height="20" rx="10"/><text x="${l.lp.x}" y="${l.lp.y+4}" text-anchor="middle">${esc(l.t)}</text></g>`}
 h+=ln+lb;
 if(drag?.t==='hlink'){const b=ly.B[drag.from];if(b)h+=`<line class="tmp" x1="${b.x+HW-16}" y1="${b.y+16}" x2="${drag.p.x}" y2="${drag.p.y}"/>`}
 W.innerHTML=h;W.setAttribute('transform',`translate(${V.x},${V.y}) scale(${V.k})`);
 const n=fd.filter(d=>d.sev>1).length;$('#fc').textContent=n?`(${n})`:'';return fd}

function renderCanvas(){
 if(hv&&!Z(hv))hv=null;$('#crumb').hidden=!hv;$('#stage').classList.toggle('hv',!!hv);if(hv)return renderHosts();
 const fd=check(),wf={},wz={};
 for(const d of fd){if(d.flow)wf[d.flow]=Math.max(wf[d.flow]||0,d.sev);if(d.zone)wz[d.zone]=1}
 const ly=layout(),reach=trace&&Z(trace)?bfs(trace):htrace&&EP(htrace)?hzReach():null,fz=sel?.k==='zone'?sel.id:null;
 let h='';
 ly.L.forEach((l,t)=>{const c=`var(--c-${S.tiers[t].c})`;h+=`<rect x="${ly.bandL}" y="${l.y}" width="${ly.bandR-ly.bandL}" height="${l.h}" style="fill:color-mix(in srgb,${c} 8%,var(--bg))"/><line x1="${ly.bandL}" x2="${ly.bandR}" y1="${l.y}" y2="${l.y}" style="stroke:${c};stroke-opacity:.3"/><line x1="${ly.bandL}" x2="${ly.bandR}" y1="${l.y+l.h}" y2="${l.y+l.h}" style="stroke:${c};stroke-opacity:.3"/><text class="ll" x="${ly.bandL+14}" y="${l.y+22}" style="fill:${c}">${esc(S.tiers[t].name)}</text>`});
 if(sel?.k==='fw'){const fw=F(sel.id);if(fw)for(const z of S.zones.filter(z=>z.fw===fw.id)){const fc={x:fw.x+FWW,y:fw.y+FWH/2},c=ctr(z);h+=`<path class="fwl" d="M${fc.x},${fc.y}L${z.x-14},${fc.y}L${z.x-14},${c.y}L${z.x},${c.y}"/>`}}
 for(const z of S.zones){const st=z.role==='mgmt'?'var(--c-slate)':`var(--c-${S.tiers[z.trust].c})`,s=sel?.id===z.id,fw=F(z.fw),dim=reach&&!reach.has(z.id),rv=reach?.get(z.id);
  const sub=[z.cidr,z.vlan&&'VLAN '+z.vlan].filter(Boolean).join(' · ')||ROLES[z.role]?.[0]||'';
  const foot=rv?`<text class="hop" x="${z.x+16}" y="${z.y+z.h-12}">${rv.h?'hop '+rv.h+(rv.via==='ctl'?' · control':''):'start'}</text>`:z.ctl.length?`<text class="zc" x="${z.x+16}" y="${z.y+z.h-12}">Controls ${z.ctl.length} zone${z.ctl.length>1?'s':''}</text>`:z.hosts.length?`<text class="zs" x="${z.x+16}" y="${z.y+z.h-12}">${z.hosts.length} host${z.hosts.length>1?'s':''}</text>`:'';
  h+=`<g class="zone${s?' sel':''}${dim?' dim':''}${wz[z.id]?' zw':''}" data-k="zone" data-id="${esc(z.id)}">
<rect x="${z.x}" y="${z.y}" width="${z.w}" height="${z.h}" rx="8" style="fill:var(--bg);stroke:${st}"/><rect x="${z.x}" y="${z.y}" width="6" height="${z.h}" rx="3" style="fill:${st};pointer-events:none"/>
${z.impact==='high'?`<rect x="${z.x+4}" y="${z.y+4}" width="${z.w-8}" height="${z.h-8}" rx="5" style="fill:none;stroke:${st};stroke-width:1;pointer-events:none"/><text class="zi" x="${z.x+z.w-12}" y="${z.y+24}" text-anchor="end">High impact</text>`:''}
<text class="zn" x="${z.x+16}" y="${z.y+26}">${esc(z.name)}</text><text class="zs" x="${z.x+16}" y="${z.y+45}">${esc(sub)}</text>
${fw?`<text class="zf" x="${z.x+z.w-12}" y="${z.y+z.h-12}" text-anchor="end">${esc(fw.name)}</text>`:''}${foot}
<circle class="dot" data-k="dot" data-id="${esc(z.id)}" cx="${z.x+z.w}" cy="${z.y+z.h/2}" r="9"/><path class="dp" d="M${z.x+z.w-4},${z.y+z.h/2}h8M${z.x+z.w},${z.y+z.h/2-4}v8"/>
${s?`<rect class="rs" data-k="rs" data-id="${esc(z.id)}" x="${z.x+z.w-14}" y="${z.y+z.h-14}" width="14" height="14" rx="2"/>`:''}</g>`}
 for(const f of S.fws){const s=sel?.id===f.id;h+=`<g class="fw${s?' sel':''}${reach?' dim':''}" data-k="fw" data-id="${esc(f.id)}"><rect x="${f.x}" y="${f.y}" width="${FWW}" height="${FWH}" rx="5"/><text x="${f.x+FWW/2}" y="${f.y+19}" text-anchor="middle">${esc(f.name)}</text><text class="fn" x="${f.x+FWW/2}" y="${f.y+35}" text-anchor="middle">${esc(String(f.notes||'firewall').slice(0,20))}</text></g>`}
 let ln='',lb='';
 for(const r of Object.values(ly.R)){if(!r.pts)continue;const f=r.f,s=sel?.id===f.id,c=s?'sel':['ok','info','warn','err'][wf[f.id]||0];
  const cls=`flow ${c}${reach&&!reach.has(f.from)?' dim':''}${fz&&f.from!==fz&&f.to!==fz?' fade':''}`,d=rpath(r.pts);
  const g=`<g class="${cls}" data-k="flow" data-id="${esc(f.id)}"><path class="hit" d="${d}"/><path class="ln" d="${d}" marker-end="url(#m-${c})"/></g>`;
  s?lb+=g:ln+=g;
  if(r.lw)lb+=`<g class="${cls} chip" data-k="flow" data-id="${esc(f.id)}"><rect x="${r.lp.x-r.lw/2}" y="${r.lp.y-10}" width="${r.lw}" height="20" rx="10"/><text x="${r.lp.x}" y="${r.lp.y+4}" text-anchor="middle">${esc(r.lt)}</text></g>`}
 h+=ln+lb;
 /* control links: shown for the selected controller, or along a trace */
 if(reach){for(const[k,v]of reach)if(v.via==='ctl'&&Z(v.from)&&Z(k))h+=ctlLine(Z(v.from),Z(k))}
 else if(fz&&Z(fz)?.ctl.length){const c=Z(fz);for(const t of c.ctl)if(Z(t))h+=ctlLine(c,Z(t))}
 if(drag?.t==='link'){const z=Z(drag.from);h+=`<line class="tmp" x1="${z.x+z.w}" y1="${z.y+z.h/2}" x2="${drag.p.x}" y2="${drag.p.y}"/>`}
 W.innerHTML=h;W.setAttribute('transform',`translate(${V.x},${V.y}) scale(${V.k})`);
 const n=fd.filter(d=>d.sev>1).length;$('#fc').textContent=n?`(${n})`:'';
 return fd}

const opts=(arr,v)=>arr.map(([k,n])=>`<option value="${esc(k)}"${String(k)===String(v)?' selected':''}>${esc(n)}</option>`).join('');
const fitem=d=>`<div class="fd" data-sel="${d.conn?'conn':d.flow?'flow':'zone'}:${esc(d.conn||d.flow||d.zone)}"><b><span class="pill p${d.sev}">${SEV[d.sev]}</span>${esc(d.r.name)}</b><span>${esc(d.msg)}</span></div>`;
const zchecks=(z,key,list)=>S.zones.filter(o=>o.id!==z.id).map(o=>`<label class="ck"><input type="checkbox" data-cl="${key}" data-v="${esc(o.id)}"${list.includes(o.id)?' checked':''}>${esc(o.name)} <span class="tip" style="margin:0">${esc(TN(o.trust))}</span></label>`).join('');
const PSUM={any:'Anyone',list:'Only listed',none:'Nothing'};
const refsHtml=r=>{const parts=Object.entries(r.refs||{}).filter(([,v])=>v.length).map(([k,v])=>`${FRAMEWORKS[k]}: ${v.join(', ')}`);return parts.length?`<p>Related: ${esc(parts.join(' · '))}</p>`:''};
function details(key,open,sum,body){return`<details data-d="${key}"${open||openD.has(key)?' open':''}><summary>${sum}</summary>${body}</details>`}
function selObj(){return !sel?null:sel.k==='zone'?Z(sel.id):sel.k==='fw'?F(sel.id):sel.k==='svc'?UD(sel.id):sel.k==='host'?EP(sel.id)?.h:sel.k==='conn'?CN(sel.id):FL(sel.id)}
const epOpts=(v,ex)=>S.zones.map(z=>`<optgroup label="${esc(z.name)}">${[...z.hosts.map(h=>[h.id,h.name+(h.ip?' ('+h.ip+')':'')]),[z.id,z.hosts.length?'Any host in '+z.name:z.name]].filter(([k])=>k!==ex).map(([k,n])=>`<option value="${esc(k)}"${k===v?' selected':''}>${esc(n)}</option>`).join('')}</optgroup>`).join('');
const cItem=c=>`<li class="li"><button class="lk" data-sel="conn:${esc(c.id)}">${esc(epLab(EP(c.from)))} → ${esc(epLab(EP(c.to)))}</button><span class="tip" style="margin:0">${esc(c.svc.map(ptxt).join(', ')||'no services')}</span></li>`;
function openHosts(id){hv=id;sel=null;pending=null;hint();tab='ins';draw();requestAnimationFrame(fit);flash('Host view. Drag a host\u2019s + to another host to connect them. Esc goes back.')}
function closeHosts(){const z=hv;hv=null;sel=z&&Z(z)?{k:'zone',id:z}:null;draw();requestAnimationFrame(fit)}
/* select from a list or finding, switching view when needed */
function goSel(k,id){const was=hv;sel={k,id};tab='ins';
 if(k==='conn'){const c=CN(id),a=EP(c?.from),b=EP(c?.to);if(a&&b&&hv!==a.z.id&&hv!==b.z.id)hv=(a.z.role==='internet'?b:a).z.id}
 else if(k==='host'){const e=EP(id);if(e)hv=e.z.id}
 else if(k!=='svc'&&!(k==='zone'&&id===hv))hv=null;
 draw();if(was!==hv)requestAnimationFrame(fit)}
/* flow services, with a custom type's ports shown as one row */
function svcRows(f){const rows=[],seen={};f.svc.forEach((s,i)=>{if(s.ref&&UD(s.ref)){if(seen[s.ref]){seen[s.ref].i.push(i);seen[s.ref].ports.push(ptxt(s));return}const r={n:UD(s.ref).n,i:[i],ports:[ptxt(s)],ref:s.ref};seen[s.ref]=r;rows.push(r)}else rows.push({n:s.n,i:[i],ports:[ptxt(s)]})});return rows}
function renderPal(){const cur=sel?.k==='svc'?sel.id:null;
 $('#usvcs').innerHTML=S.svcs.map(d=>{const L=defSvcs(d),F=L.map(flags);return`<div class="svc u${F.some(x=>x.any||x.purpose==='admin')?' a':F.some(x=>x.enc==='clear')?' c':''}${d.id===cur?' on':''}" data-u="${esc(d.id)}"><span class="nm">${esc(d.n)}</span><button class="ed" data-ued="${esc(d.id)}" aria-label="Edit ${esc(d.n)}">Edit</button><small>${esc(L.map(ptxt).join(', ')||'no valid ports yet')}</small></div>`}).join('')||'<p class="tip" style="margin:0">Define the apps and agents you use, with their ports.</p>'}
function renderSide(){
 document.querySelectorAll('.tabs button').forEach(b=>b.classList.toggle('on',b.dataset.tab===tab));
 const fd=renderCanvas();let h='';
 if(tab==='find'){
  h=`<h2>Findings</h2>`+(fd.length?fd.map(fitem).join(''):`<p class="tip">No findings. Nice.</p>`);
 }else if(tab==='rules'){
  h=`<h2>Design rules</h2><p class="tip">${esc(APP)}'s own design principles. Turn off any that don't fit your environment. This is a design aid, not a compliance check: the references show related controls, not proof of meeting them.</p>`+
  `<ul class="sevkey">${[3,2,1].map(v=>`<li><span class="pill p${v}">${SEV[v]}</span>${esc(SEV_MEANING[v])}</li>`).join('')}</ul>`+
  `<p class="tip">If a zone's inbound or outbound policy explicitly lists a flow, rules marked <i>relaxed by policy</i> report it as Advice instead.</p>`+
  CATS.map(c=>`<h3 class="cat">${esc(c.name)}</h3><p class="tip">${esc(c.blurb)}</p>`+RULES.filter(r=>r.cat===c.id).map(r=>`<div class="rule"><label><input type="checkbox" data-rule="${r.id}"${S.off[r.id]?'':' checked'}><span class="pill p${r.sev}">${SEV[r.sev]}${r.minSev?' / '+SEV[r.minSev]:''}</span>${esc(r.name)}</label><p>${esc(r.why)}${r.waive?' <i>Relaxed by policy.</i>':''}</p>${refsHtml(r)}</div>`).join('')).join('')+
  `<p class="tip" style="margin-top:14px"><a href="docs/#rules" target="_blank" rel="noopener">Full rule reference</a></p>`;
 }else if(tab==='tiers'){
  h=`<h2>Trust tiers</h2><p class="tip">Top is least trusted. Rules use each tier's position, never its name: the top tier is the outermost, the second is the first layer in, and the bottom is the innermost.</p>`+
  S.tiers.map((t,i)=>{const n=S.zones.filter(z=>z.tier===t.id).length;return`<div class="tier"><input id="tn-${esc(t.id)}" data-tn="${esc(t.id)}" value="${esc(t.name)}" aria-label="Tier name"><div class="row"><span class="sw" style="background:var(--c-${t.c})"></span><select id="tc-${esc(t.id)}" data-tc="${esc(t.id)}" aria-label="Tier colour">${opts(COLORS.map(c=>[c,c[0].toUpperCase()+c.slice(1)]),t.c)}</select><button data-tu="${esc(t.id)}" aria-label="Move up"${i?'':' disabled'}>↑</button><button data-td="${esc(t.id)}" aria-label="Move down"${i<S.tiers.length-1?'':' disabled'}>↓</button><button data-tx="${esc(t.id)}" class="danger"${S.tiers.length>2?'':' disabled'}>Remove</button><span class="tip" style="margin:0">${n} zone${n===1?'':'s'}</span></div></div>`}).join('')+
  `<div class="row"><button id="t-add" class="pri">Add tier</button></div><p class="tip" style="margin-top:10px">Removing a tier moves its zones to the tier above it.</p>`;
 }else{
  if(htrace&&EP(htrace)){const m=hbfs(htrace),items=[...m].filter(([k])=>k!==htrace).map(([k,v])=>({k,v,e:EP(k)})).filter(i=>i.e).sort((a,b)=>a.v.h-b.v.h||a.e.z.name.localeCompare(b.e.z.name)),zs=new Set(items.map(i=>i.e.z.id)),hi=[...zs].filter(id=>Z(id).impact==='high').length;
   h+=`<div class="path"><b>Reachable from ${esc(epLab(EP(htrace)))}</b><p class="tip" style="margin:4px 0 0">${items.length} host${items.length===1?'':'s'} or zone${items.length===1?'':'s'} across ${zs.size} zone${zs.size===1?'':'s'}${hi?`, including ${hi} high-impact zone${hi>1?'s':''}`:''}.</p>
<label class="ck" style="margin-top:6px"><input type="checkbox" id="t-peer"${S.peer!==false?' checked':''}>Hosts in the same zone can reach each other</label>
<ul>${items.map(({k,v,e})=>`<li class="li"><button class="lk" data-sel="${e.h?'host':'zone'}:${esc(k)}">${esc(e.h?e.h.name:e.z.name)}</button><span class="tip" style="margin:0;text-align:right">${esc((e.h?e.z.name+' · ':'')+'hop '+v.h+' · '+hHow(v))}</span></li>`).join('')||'<li class="li">Nothing. It starts no connections.</li>'}</ul><div class="row"><button id="t-clr">Clear trace</button></div></div>`}
  if(trace&&Z(trace)){const m=bfs(trace);const ports=k=>{const v=m.get(k);if(v.via==='ctl')return`agent control from ${Z(v.from)?.name}`;return[...new Set(S.flows.filter(f=>f.to===k&&m.has(f.from)).flatMap(f=>f.svc.map(ptxt)))].join(', ')};
   h+=`<div class="path"><b>Reachable from ${esc(Z(trace).name)}</b><ul>${[...m].filter(([k])=>k!==trace).sort((a,b)=>a[1].h-b[1].h).map(([k,v])=>`<li class="li"><button class="lk" data-sel="zone:${esc(k)}">${esc(Z(k)?.name)}</button><span>hop ${v.h} · ${esc(ports(k)||'—')}</span></li>`).join('')||'<li class="li">Nothing. This zone starts no flows.</li>'}</ul><div class="row"><button id="t-clr">Clear trace</button></div></div>`}
  const o=selObj();
  if(!o&&hv){const z=Z(hv),cs=S.conns.filter(c=>[EP(c.from),EP(c.to)].some(e=>e?.z===z)),fc=fd.filter(d=>cs.some(c=>c.id===d.conn));
   h+=`<h2>${esc(z.name)} hosts</h2><p class="tip">${esc([TN(z.trust),z.cidr,z.vlan&&'VLAN '+z.vlan].filter(Boolean).join(' · '))}</p>
<ul>${z.hosts.map(x=>`<li class="li"><button class="lk" data-sel="host:${esc(x.id)}">${esc(x.name)}</button><span class="tip" style="margin:0">${esc(x.ip)}</span></li>`).join('')||'<li class="tip">No hosts yet. Until you add some, the zone is drawn as one “any host” box.</li>'}</ul>
<div class="row"><button id="h-add" class="pri">Add host</button><button id="hv-back2">Back to all zones</button></div>
${details('bulk',false,'Add several at once',`<label>One host per line: name, then IP<textarea id="h-bulk" placeholder="web-01 10.30.0.21&#10;web-02 10.30.0.22"></textarea></label><div class="row"><button id="h-bulkadd">Add hosts</button></div>`)}
<h3>How host view works</h3><ul class="tip"><li>• Left: zones that connect into ${esc(z.name)}. Right: zones it connects to. Click a neighbour’s header to move to it.</li><li>• Drag a host’s + handle to another host to connect them, then drop traffic on the arrow.</li><li>• A connection between zones must fit the zone flow. Adding one opens what it needs on the zone flow for you.</li><li>• Select a host and trace it to see every host an attacker there could reach. Zone flows with no hosts mapped count as reaching every host in the zone.</li></ul>
<h3>Connections</h3><ul>${cs.map(cItem).join('')||'<li class="tip">None yet.</li>'}</ul>`+(fc.length?`<h3>Findings</h3>`+fc.map(fitem).join(''):'');
  }else if(!o){const e=fd.filter(d=>d.sev===3).length,w=fd.filter(d=>d.sev===2).length;
   h+=`<h2>Design overview</h2><div class="stat"><div>${S.zones.length}<small>zones</small></div><div>${S.flows.length}<small>flows</small></div><div style="color:var(--err)">${e}<small>fails</small></div><div style="color:var(--warn)">${w}<small>warnings</small></div></div>
<h3>How it works</h3><ul class="tip"><li>• Bands run from least trusted at the top to most restricted at the bottom. Edit them in the Tiers tab, and drag a zone into another band to change its trust.</li><li>• Firewalls sit between the bands they guard. Click one to see its zones.</li><li>• Arrows point from the side that starts the connection. Red arrows fail a design rule and amber ones warn.</li><li>• A zone can have its own inbound and outbound policy, an impact level, and the zones it controls (EDR, SIEM, RMM, identity).</li><li>• Add your own traffic types under Your traffic, with one or more ports each. Editing one updates every flow that uses it.</li><li>• Double-click a zone, or use Open hosts, to drill down to its hosts and the host-to-host connections behind each zone flow.</li><li>• Trace a zone to see everything an attacker there could reach, through network flows and agent control.</li><li>• Your work saves in this browser. Use Save to keep it in GitHub or as a file, or to download a PDF of the current view with its findings.</li></ul>`+(fd.length?`<h3>Top findings</h3>`+fd.slice(0,4).map(fitem).join(''):'');
  }else if(sel.k==='zone'){const z=o,p=z.pol,fz=fd.filter(d=>d.zone===z.id||FL(d.flow)?.from===z.id||FL(d.flow)?.to===z.id);
   h+=`<h2>Zone</h2><label>Name<input id="z-name" data-f="name" value="${esc(z.name)}"></label>
<label>Role<select id="z-role" data-f="role">${opts(Object.entries(ROLES).map(([k,v])=>[k,v[0]]),z.role)}</select></label>
<label>Trust tier<select id="z-tier" data-f="tier">${opts(S.tiers.map(t=>[t.id,t.name]),z.tier)}</select></label>
<div class="two"><label>Subnet<input id="z-cidr" data-f="cidr" value="${esc(z.cidr)}" placeholder="10.0.0.0/24"></label><label>VLAN<input id="z-vlan" data-f="vlan" value="${esc(z.vlan)}"></label></div>
<label>Enforced by<select id="z-fw" data-f="fw">${opts([['','No firewall'],...S.fws.map(f=>[f.id,f.name])],z.fw)}</select></label>
<label>Impact if compromised<select id="z-impact" data-f="impact">${opts([['normal','Normal'],['high','High: crown jewels or control plane']],z.impact)}</select></label>
${details('in',p.in!=='any',`Inbound<small>${PSUM[p.in]}${p.in==='list'&&p.inPorts?' · '+esc(p.inPorts):''}</small>`,`<label>Who can start connections in<select id="z-pin" data-p="in">${opts([['any','Anyone'],['list','Only the zones below'],['none','Nothing']],p.in)}</select></label>${p.in==='list'?`<label>Allowed ports<input id="z-pinp" data-p="inPorts" value="${esc(p.inPorts)}" placeholder="1514/tcp, 123/udp (blank: any)"></label><div style="margin-top:8px">${zchecks(z,'inFrom',p.inFrom)}</div>`:''}`)}
${details('out',p.out!=='any',`Outbound<small>${PSUM[p.out]}${p.out==='list'&&p.outPorts?' · '+esc(p.outPorts):''}</small>`,`<label>What it can start connections to<select id="z-pout" data-p="out">${opts([['any','Anything'],['list','Only the zones below'],['none','Nothing']],p.out)}</select></label>${p.out==='list'?`<label>Allowed ports<input id="z-poutp" data-p="outPorts" value="${esc(p.outPorts)}" placeholder="443/tcp, 123/udp (blank: any)"></label><div style="margin-top:8px">${zchecks(z,'outTo',p.outTo)}</div>`:''}`)}
${details('ctl',z.ctl.length>0,`Controls<small>${z.ctl.length?z.ctl.length+' zone'+(z.ctl.length>1?'s':''):'none'}</small>`,`<p class="tip" style="margin-top:6px">For EDR, SIEM, RMM, configuration management, or identity (domain controllers control every domain-joined machine). Agents connect in, but the manager can push config, commands or upgrades back out to them.</p>${zchecks(z,'ctl',z.ctl)}`)}
<label>Notes<textarea id="z-notes" data-f="notes">${esc(z.notes)}</textarea></label>
<div class="row"><button id="z-hosts" class="pri">Open hosts (${z.hosts.length})</button><button id="z-trace">Trace what it can reach</button><button id="del" class="danger">Delete zone</button></div>
<h3>Flows</h3><ul>${S.flows.filter(f=>f.from===z.id||f.to===z.id).map(f=>`<li class="li"><button class="lk" data-sel="flow:${esc(f.id)}">${f.from===z.id?'→ '+esc(Z(f.to)?.name):'← '+esc(Z(f.from)?.name)}</button><span class="tip" style="margin:0">${esc(f.svc.map(ptxt).join(', '))}</span></li>`).join('')||'<li class="tip">None yet. Drag the round handle on its right edge to another zone.</li>'}</ul>`+(fz.length?`<h3>Findings</h3>`+fz.map(fitem).join(''):'');
  }else if(sel.k==='svc'){const d=o,pr=parseDef(d.ports),used=S.flows.filter(f=>f.svc.some(s=>s.ref===d.id));
   h+=`<h2>Traffic type</h2><label>Name<input id="u-name" data-f="n" value="${esc(d.n)}" placeholder="Veeam backup"></label>
<label>Ports<input id="u-ports" data-f="ports" value="${esc(d.ports)}" placeholder="9392/tcp, 10006/tcp, 2500-3300/tcp"></label>
<p class="tip" style="margin-top:4px">Separate with commas. Write 443 or 443/tcp, 53/udp, a range like 5000-5010/udp, or icmp.</p><p class="err" id="u-err"${pr.bad.length?'':' hidden'}>${pr.bad.length?`Not understood: ${esc(pr.bad.join(', '))}`:''}</p>
<h3>How rules treat it</h3>
<label>Purpose<select id="u-purpose" data-f="purpose">${opts(PURPOSES,d.purpose)}</select></label>
<label>Encryption<select id="u-enc" data-f="enc">${opts(ENC,d.enc)}</select></label>
<p class="tip" style="margin-top:4px">Remote administration must come from management. Logs, telemetry and network services may enter management. File sharing and administration are flagged between hosts in one zone. Cleartext is flagged across tiers.</p>
<label>Notes<textarea id="u-notes" data-f="notes" placeholder="Vendor docs link, version">${esc(d.notes)}</textarea></label>
<h3>Used in</h3><ul>${used.map(f=>`<li class="li"><button class="lk" data-sel="flow:${esc(f.id)}">${esc(Z(f.from)?.name)} → ${esc(Z(f.to)?.name)}</button></li>`).join('')||'<li class="tip">No flows yet. Drag it from the Traffic list onto a zone or an arrow.</li>'}</ul>
<p class="tip" style="margin-top:10px">Changes update every flow that uses it. Deleting it keeps the ports on those flows as plain entries.</p><div class="row"><button id="del" class="danger">Delete traffic type</button></div>`;
  }else if(sel.k==='host'){const x=o,z=EP(x.id).z,cs=S.conns.filter(c=>c.from===x.id||c.to===x.id),fc=fd.filter(d=>cs.some(c=>c.id===d.conn));
   h+=`<h2>Host</h2><label>Name<input id="h-name" data-f="name" value="${esc(x.name)}"></label>
<label>IP address<input id="h-ip" data-f="ip" value="${esc(x.ip)}" placeholder="10.30.0.10"></label>
<label>Zone<select id="h-zone" data-hz="1">${opts(S.zones.map(q=>[q.id,q.name]),z.id)}</select></label>
<label>Notes<textarea id="h-notes" data-f="notes" placeholder="Role, OS, owner">${esc(x.notes)}</textarea></label>
<h3>Connections</h3><ul>${cs.map(cItem).join('')||'<li class="tip">None yet. Drag the + on the host to another host.</li>'}</ul>
<label>Connect to<select id="h-conn"><option value="">Choose a host or zone…</option>${epOpts('',x.id)}</select></label>`+(fc.length?`<h3>Findings</h3>`+fc.map(fitem).join(''):'')+`<div class="row"><button id="h-trace" class="pri">Trace what it can reach</button><button id="del" class="danger">Delete host</button></div>`;
  }else if(sel.k==='conn'){const c=o,a=EP(c.from),b=EP(c.to),fc=fd.filter(d=>d.conn===c.id);let cov='',path='';
   if(a&&b){if(a.z===b.z)cov=`Both ends are in ${esc(a.z.name)}, so no zone firewall sits between them. Host firewalls or private VLANs are the only control.`;
    else{const f=S.flows.find(x=>x.from===a.z.id&&x.to===b.z.id),miss=c.svc.filter(s=>!covers(f,s));
     cov=!f?`There is no ${esc(a.z.name)} → ${esc(b.z.name)} zone flow, so the firewall would drop this.`:miss.length?`The ${esc(a.z.name)} → ${esc(b.z.name)} zone flow doesn’t allow ${esc(uniq(miss.map(s=>s.n)))}.`:`Allowed by the <button class="lk" data-sel="flow:${esc(f.id)}">${esc(a.z.name)} → ${esc(b.z.name)}</button> zone flow.`;
     if(!f||miss.length)cov+=`<div class="row"><button id="c-cover">Add to zone flow</button></div>`;
     path=[epLab(a),F(a.z.fw)?.name,a.z.fw!==b.z.fw?F(b.z.fw)?.name:null,epLab(b)].filter(Boolean).join(' → ')}}
   h+=`<h2>Host connection</h2><div class="two"><label>From<select id="c-from" data-f="from">${epOpts(c.from)}</select></label><label>To<select id="c-to" data-f="to">${epOpts(c.to)}</select></label></div>
<div class="row"><button id="f-swap">Reverse direction</button></div>
${path?`<div class="path">${esc(path)}</div>`:''}<div class="path">${cov}</div>
<h3>Services</h3><ul>${svcRows(c).map(r=>`<li class="li"><span><b>${r.ref?`<button class="lk" data-sel="svc:${esc(r.ref)}">${esc(r.n)}</button>`:esc(r.n)}</b> <span class="tip">${esc(r.ports.join(', '))}</span></span><button data-rm="${r.i.join(',')}">Remove</button></li>`).join('')||'<li class="tip">None yet. Drop a service from the Traffic list on this arrow, or add one below.</li>'}</ul>
<label>Add a service<select id="f-add"><option value="">Choose…</option>${S.svcs.length?`<optgroup label="Your traffic">${S.svcs.map(d=>`<option value="u:${esc(d.id)}">${esc(d.n)} (${esc(defSvcs(d).map(ptxt).join(', ')||'no ports')})</option>`).join('')}</optgroup>`:''}<optgroup label="Standard">${SVC.map((s,i)=>`<option value="${i}">${esc(s.n)} (${esc(ptxt(s))})</option>`).join('')}</optgroup></select></label>
<div class="two"><label>Custom port<input id="f-port" placeholder="8443 or 5000-5010"></label><label>Protocol<select id="f-proto"><option>tcp</option><option>udp</option></select></label></div>
<div class="row"><button id="f-addc">Add custom port</button><button id="f-savec">Save as traffic type</button></div>
<label>Business purpose<textarea id="c-why" data-f="why">${esc(c.why)}</textarea></label>`+(fc.length?`<h3>Findings</h3>`+fc.map(fitem).join(''):'')+`<div class="row"><button id="del" class="danger">Delete connection</button></div>`;
  }else if(sel.k==='fw'){const f=o;
   h+=`<h2>Firewall</h2><label>Name<input id="w-name" data-f="name" value="${esc(f.name)}"></label><label>Notes<input id="w-notes" data-f="notes" value="${esc(f.notes)}" placeholder="HA pair, vendor, model"></label>
<h3>Zones it enforces</h3><ul>${S.zones.map(z=>`<li class="li"><label class="ck"><input type="checkbox" data-z="${esc(z.id)}"${z.fw===f.id?' checked':''}>${esc(z.name)}</label><span class="tip" style="margin:0">${z.fw&&z.fw!==f.id?esc(F(z.fw)?.name):''}</span></li>`).join('')}</ul>
<p class="tip">A zone belongs to one firewall. Traffic between zones on different firewalls passes through both.</p><div class="row"><button id="del" class="danger">Delete firewall</button></div>`;
  }else{const f=o,a=Z(f.from),b=Z(f.to),zo=S.zones.map(z=>[z.id,z.name]),ff=fd.filter(d=>d.flow===f.id);
   const path=[a?.name,F(a?.fw)?.name,a?.fw!==b?.fw?F(b?.fw)?.name:null,b?.name].filter(Boolean);
   h+=`<h2>Flow</h2><div class="two"><label>From<select id="f-from" data-f="from">${opts(zo,f.from)}</select></label><label>To<select id="f-to" data-f="to">${opts(zo,f.to)}</select></label></div>
<div class="row"><button id="f-swap">Reverse direction</button></div>
<div class="path">${a&&b&&!a.fw&&!b.fw?'No firewall in this path':esc(path.join(' → '))}</div>
<h3>Services</h3><ul>${svcRows(f).map(r=>`<li class="li"><span><b>${r.ref?`<button class="lk" data-sel="svc:${esc(r.ref)}">${esc(r.n)}</button>`:esc(r.n)}</b> <span class="tip">${esc(r.ports.join(', '))}</span></span><button data-rm="${r.i.join(',')}">Remove</button></li>`).join('')||'<li class="tip">None yet. Drop a service from the Traffic list on this arrow, or add one below.</li>'}</ul>
<label>Add a service<select id="f-add"><option value="">Choose…</option>${S.svcs.length?`<optgroup label="Your traffic">${S.svcs.map(d=>`<option value="u:${esc(d.id)}">${esc(d.n)} (${esc(defSvcs(d).map(ptxt).join(', ')||'no ports')})</option>`).join('')}</optgroup>`:''}<optgroup label="Standard">${SVC.map((s,i)=>`<option value="${i}">${esc(s.n)} (${esc(ptxt(s))})</option>`).join('')}</optgroup></select></label>
<div class="two"><label>Custom port<input id="f-port" placeholder="8443 or 5000-5010"></label><label>Protocol<select id="f-proto"><option>tcp</option><option>udp</option></select></label></div>
<div class="row"><button id="f-addc">Add custom port</button><button id="f-savec">Save as traffic type</button></div>
<label>Business purpose<textarea id="f-why" data-f="why">${esc(f.why)}</textarea></label>`+(ff.length?`<h3>Findings</h3>`+ff.map(fitem).join(''):'')+`<div class="row"><button id="del" class="danger">Delete flow</button></div>`}
 }
 pane.innerHTML=h;renderPal()}
const draw=()=>renderSide();

function hint(t){const e=$('#hint');e.hidden=!t;e.textContent=t||''}
let ht;const flash=t=>{hint(t);clearTimeout(ht);ht=setTimeout(()=>{if(!pending)hint()},2400)};
function addSvcs(o,svcs){for(const s of svcs)if(!o.svc.some(x=>x.p===s.p&&x.port===s.port)){const c={n:s.n,p:s.p,port:s.port};if(s.ref)Object.assign(c,{ref:s.ref,purpose:s.purpose,enc:s.enc});o.svc.push(c)}}
function ensureFlow(from,to){let f=S.flows.find(g=>g.from===from&&g.to===to);if(!f){f={id:uid('f'),from,to,svc:[],why:''};S.flows.push(f)}return f}
function addFlow(from,to,svcs){const f=ensureFlow(from,to);addSvcs(f,svcs);sel={k:'flow',id:f.id};tab='ins'}
/* a host connection between zones also opens what it needs on the zone flow */
function addConn(from,to,svcs){if(from===to)return;let c=S.conns.find(x=>x.from===from&&x.to===to);if(!c){c={id:uid('c'),from,to,svc:[],why:''};S.conns.push(c)}addSvcs(c,svcs);
 const a=EP(from),b=EP(to);if(a&&b&&a.z!==b.z){const nf=!S.flows.some(g=>g.from===a.z.id&&g.to===b.z.id),f=ensureFlow(a.z.id,b.z.id),miss=svcs.filter(s=>!covers(f,s));addSvcs(f,miss);
  if(nf||miss.length)flash(`Also ${nf?'added':'updated'} the ${a.z.name} → ${b.z.name} zone flow`)}
 sel={k:'conn',id:c.id};tab='ins'}
const addTo=(o,L)=>sel?.k==='conn'?addConn(o.from,o.to,L):addFlow(o.from,o.to,L);
const wp=e=>{const r=svg.getBoundingClientRect();return{x:(e.clientX-r.left-V.x)/V.k,y:(e.clientY-r.top-V.y)/V.k}};
const hitAt=(x,y)=>document.elementFromPoint(x,y)?.closest('#c [data-k]');

svg.addEventListener('pointerdown',e=>{if(e.button>0)return;
 const t=e.target.closest('[data-k]'),k=t?.dataset.k,id=t?.dataset.id,p=wp(e);
 if(pending&&hv){if((k==='host'||k==='hdot')&&id!==pending.from){const{L,from}=pending;pending=null;hint();change(()=>addConn(from,id,L))}else if(!(k==='host'||k==='hdot')){pending=null;hint()}return}
 if(hv&&t){svg.setPointerCapture(e.pointerId);
  if(k==='hdot'){drag={t:'hlink',from:id,p};return}
  if(k==='hz'){if(id!==hv)openHosts(id);else{sel=null;draw()}return}
  if(k==='host'){sel=Z(id)?{k:'zone',id}:{k:'host',id};tab='ins';draw();return}
  if(k==='conn'){sel={k,id};tab='ins';draw()}return}
 if(pending){if((k==='zone'||k==='dot')&&id!==pending.from){const{L,from}=pending;pending=null;hint();change(()=>addFlow(from,id,L))}else if(!(k==='zone'||k==='dot')){pending=null;hint()}return}
 svg.setPointerCapture(e.pointerId);const b=snap();
 if(!t){sel=null;drag={t:'pan',sx:e.clientX,sy:e.clientY,vx:V.x,vy:V.y};draw();return}
 if(k==='dot'){drag={t:'link',from:id,p};return}
 if(k==='rs'){const z=Z(id);drag={t:'rs',o:z,ox:p.x-z.w,oy:p.y-z.h,b};return}
 if(k==='zone'){const o=Z(id);sel={k,id};tab='ins';drag={t:'mv',o,ox:p.x-o.x,oy:p.y-o.y,b};draw();return}
 if(k==='fw'||k==='flow'){sel={k,id};tab='ins';draw()}});
svg.addEventListener('pointermove',e=>{if(!drag)return;const p=wp(e);
 if(drag.t==='pan'){V.x=drag.vx+e.clientX-drag.sx;V.y=drag.vy+e.clientY-drag.sy}
 else if(drag.t==='mv'){drag.o.x=sg(p.x-drag.ox);drag.o.y=p.y-drag.oy;drag.moved=1}
 else if(drag.t==='rs'){drag.o.w=Math.max(160,sg(p.x-drag.ox));drag.o.h=Math.max(70,sg(p.y-drag.oy))}
 else drag.p=p;
 renderCanvas()});
svg.addEventListener('pointerup',e=>{const d=drag;if(!d)return;
 if(d.t==='hlink'){drag=null;const t=hitAt(e.clientX,e.clientY),id=t?.dataset.id;if(t&&/host|hdot/.test(t.dataset.k)&&id!==d.from)change(()=>addConn(d.from,id,[]));else renderCanvas();return}
 if(d.t==='link'){drag=null;const t=hitAt(e.clientX,e.clientY),id=t?.dataset.id;if(t&&/zone|dot/.test(t.dataset.k)&&id!==d.from)change(()=>addFlow(d.from,id,[]));else renderCanvas();return}
 if(d.t==='mv'&&d.moved&&LY){const o=d.o,cy=o.y+o.h/2;let best=o.trust,bd=1e9;LY.L.forEach((l,t)=>{const dd=Math.abs(l.y+l.h/2-cy);if(dd<bd){bd=dd;best=t}});
  if(best!==o.trust){o.tier=S.tiers[best].id;flash(`${o.name} is now ${TN(best)}`)}}
 drag=null;if(d.b)commit(d.b);d.t==='pan'?renderCanvas():draw()});
svg.addEventListener('dblclick',e=>{const z=!hv&&e.target.closest('[data-k=zone]');if(z)openHosts(z.dataset.id);else if(e.target.closest('[data-k=fw]'))$('#w-name')?.select()});
svg.addEventListener('wheel',e=>{e.preventDefault();const r=svg.getBoundingClientRect(),mx=e.clientX-r.left,my=e.clientY-r.top,nk=Math.min(2.5,Math.max(.25,V.k*(e.deltaY<0?1.1:1/1.1)));
 V.x=mx-(mx-V.x)*nk/V.k;V.y=my-(my-V.y)*nk/V.k;V.k=nk;renderCanvas()},{passive:false});
function zoomBy(f){const r=svg.getBoundingClientRect(),mx=r.width/2,my=r.height/2,nk=Math.min(2.5,Math.max(.25,V.k*f));V.x=mx-(mx-V.x)*nk/V.k;V.y=my-(my-V.y)*nk/V.k;V.k=nk;renderCanvas()}
function fit(){const r=svg.getBoundingClientRect(),ly=hv?hlayout():LY||layout();if(!r.width)return;const x0=ly.bandL,x1=ly.bandR,y1=ly.H;
 V.k=Math.min(1.3,(r.width-40)/(x1-x0),(r.height-40)/y1);V.x=(r.width-(x1-x0)*V.k)/2-x0*V.k;V.y=(r.height-y1*V.k)/2;renderCanvas()}
$('#z-in').onclick=()=>zoomBy(1.2);$('#z-out').onclick=()=>zoomBy(1/1.2);$('#z-fit').onclick=fit;

$('#svcs').innerHTML=SVC.map((s,i)=>`<div class="svc${s.any||s.purpose==='admin'?' a':s.enc==='clear'?' c':''}" data-i="${i}"><span class="nm">${esc(s.n)}</span><small>${esc(ptxt(s))}</small></div>`).join('');
const palDown=e=>{if(e.target.closest('.ed'))return;const c=e.target.closest('[data-i],[data-u]');if(!c)return;e.preventDefault();
 if(c.dataset.u){const d=UD(c.dataset.u);if(!d)return;pd={n:d.n,L:defSvcs(d),u:d.id,x:e.clientX,y:e.clientY}}else{const s=SVC[+c.dataset.i];pd={n:s.n,L:[s],x:e.clientX,y:e.clientY}}};
$('#svcs').addEventListener('pointerdown',palDown);$('#usvcs').addEventListener('pointerdown',palDown);
$('#usvcs').addEventListener('click',e=>{const b=e.target.closest('[data-ued]');if(b){sel={k:'svc',id:b.dataset.ued};tab='ins';draw()}});
$('#u-add').onclick=()=>{const id=uid('u');change(()=>{S.svcs.push({id,n:'New traffic type',ports:'',purpose:'other',enc:'na',notes:''});sel={k:'svc',id};tab='ins'});$('#u-name')?.select()};
addEventListener('pointermove',e=>{if(!pd)return;if(!pd.g&&Math.hypot(e.clientX-pd.x,e.clientY-pd.y)>6){pd.g=document.createElement('div');pd.g.className='ghost';pd.g.textContent=pd.n;document.body.append(pd.g)}
 if(pd.g){pd.g.style.left=e.clientX+'px';pd.g.style.top=e.clientY+'px'}});
addEventListener('pointerup',e=>{if(!pd)return;const{n,L,u,g}=pd;pd=null;
 if(!L.length){g?.remove();sel={k:'svc',id:u};tab='ins';draw();flash(`Add some ports to ${n} first.`);return}
 if(g){g.remove();const t=hitAt(e.clientX,e.clientY);if(!t)return;const k=t.dataset.k,id=t.dataset.id;
  if(k==='flow')change(()=>addFlow(FL(id).from,FL(id).to,L));
  else if(k==='conn')change(()=>addConn(CN(id).from,CN(id).to,L));
  else if(k==='host'||k==='hdot'){pending={L,from:id};hint(`${n} from ${epLab(EP(id))}: now click the host it goes to. Esc cancels.`)}
  else if(k==='zone'||k==='dot'){pending={L,from:id};hint(`${n} from ${Z(id).name}: now click the zone it goes to. Esc cancels.`)}}
 else if(sel?.k==='flow')change(()=>addFlow(FL(sel.id).from,FL(sel.id).to,L));
 else if(sel?.k==='conn')change(()=>addConn(CN(sel.id).from,CN(sel.id).to,L));
 else if(u){sel={k:'svc',id:u};tab='ins';draw()}
 else flash(`Drag ${n} onto a zone or an arrow.`)});

const T=id=>S.tiers.find(t=>t.id===id),TI=id=>S.tiers.findIndex(t=>t.id===id);
pane.addEventListener('toggle',e=>{const k=e.target.dataset?.d;if(k)e.target.open?openD.add(k):openD.delete(k)},true);
pane.addEventListener('click',e=>{const t=e.target.closest('button,[data-sel]');if(!t)return;
 if(t.dataset.sel){const[k,id]=t.dataset.sel.split(':');goSel(k,id);return}
 if(t.id==='hv-back2')return closeHosts();
 if(t.id==='z-hosts')return openHosts(sel.id);
 if(t.id==='h-add'){const id=uid('h'),z=Z(hv);change(()=>{z.hosts.push({id,name:'host-'+String(z.hosts.length+1).padStart(2,'0'),ip:'',notes:''});sel={k:'host',id}});$('#h-name')?.select();return}
 if(t.id==='h-bulkadd'){const z=Z(hv),L=$('#h-bulk').value.split(/\n/).map(s=>s.trim()).filter(Boolean).map(s=>{const p=s.split(/[\s,;\t]+/);return{id:uid('h'),name:p[0],ip:p[1]||'',notes:p.slice(2).join(' ')}});if(!L.length)return $('#h-bulk').focus();change(()=>{z.hosts.push(...L)});flash(`Added ${L.length} host${L.length>1?'s':''} to ${z.name}`);return}
 if(t.id==='c-cover'){const c=selObj(),a=EP(c.from),b=EP(c.to);return change(()=>{addSvcs(ensureFlow(a.z.id,b.z.id),c.svc)})}
 const o=selObj(),d=t.dataset;
 if(d.rm!=null)return change(()=>{d.rm.split(",").map(Number).sort((x,y)=>y-x).forEach(i=>o.svc.splice(i,1))});
 if(d.tu||d.td){const id=d.tu||d.td,i=TI(id),j=d.tu?i-1:i+1;if(j<0||j>=S.tiers.length)return;return change(()=>{[S.tiers[i],S.tiers[j]]=[S.tiers[j],S.tiers[i]]})}
 if(d.tx){const i=TI(d.tx);if(S.tiers.length<=2)return;return change(()=>{const to=S.tiers[i?i-1:1].id;S.zones.forEach(z=>{if(z.tier===d.tx)z.tier=to});S.tiers.splice(i,1)})}
 if(t.id==='t-add')return change(()=>{const used=S.tiers.map(x=>x.c);S.tiers.push({id:uid('t'),name:'New tier',c:COLORS.find(c=>!used.includes(c))||'slate'})});
 if(t.id==='del')return delSel();
 if(t.id==='h-trace'){trace=null;htrace=sel.id;draw();return}
 if(t.id==='z-trace'){htrace=null;trace=o.id;draw();return}
 if(t.id==='t-clr'){trace=htrace=null;draw();return}
 if(t.id==='f-swap')return change(()=>{[o.from,o.to]=[o.to,o.from]});
 if(t.id==='f-savec'){const port=$('#f-port').value.trim(),p=$('#f-proto').value;if(!/^\d{1,5}(-\d{1,5})?$/.test(port))return $('#f-port').focus();const id=uid('u'),d={id,n:'Custom '+port,ports:port+'/'+p,purpose:'other',enc:'na',notes:''};change(()=>{S.svcs.push(d);addTo(o,defSvcs(d));sel={k:'svc',id}});$('#u-name')?.select();flash('Saved. Give it a name: it is now in your Traffic list.');return}
 if(t.id==='f-addc'){const port=$('#f-port').value.trim(),p=$('#f-proto').value;if(!/^\d{1,5}(-\d{1,5})?$/.test(port))return $('#f-port').focus();change(()=>addTo(o,[{n:`${port}/${p}`,p,port}]))}});
pane.addEventListener('focusin',e=>{const d=e.target.dataset;if(d.f||d.p||d.tn)before=snap()});
pane.addEventListener('input',e=>{const t=e.target,d=t.dataset,o=selObj();
 if(d.tn){T(d.tn).name=t.value;renderCanvas();return}
 if(d.p&&o){o.pol[d.p]=t.value;if(d.p==='in'||d.p==='out')renderSide();else renderCanvas();return}
 const f=d.f;if(!f||!o)return;o[f]=t.value;
 if(sel.k==='svc'){const pr=parseDef(o.ports),er=$('#u-err');if(er){er.hidden=!pr.bad.length;er.textContent=pr.bad.length?'Not understood: '+pr.bad.join(', '):''}syncDef(o);renderCanvas();renderPal();return}
 if(f==='role')o.tier=S.tiers[Math.min(ROLES[t.value][1],S.tiers.length-1)].id;
 if(['role','from','to','fw','tier','impact'].includes(f))renderSide();else renderCanvas()});
pane.addEventListener('change',e=>{const t=e.target,d=t.dataset,o=selObj();
 if((d.f||d.p||d.tn)&&before){commit(before);before=snap();if(d.tn)renderSide();return}
 if(d.tc)return change(()=>{T(d.tc).c=t.value});
 if(t.id==='f-add'&&t.value!=='')return change(()=>addTo(o,t.value.startsWith('u:')?defSvcs(UD(t.value.slice(2))):[SVC[+t.value]]));
 if(t.id==='t-peer')return change(()=>{S.peer=t.checked});
 if(d.hz){const from=EP(o.id).z,to=Z(t.value);return change(()=>{from.hosts=from.hosts.filter(x=>x!==o);to.hosts.push(o);hv=to.id})}
 if(t.id==='h-conn'&&t.value)return change(()=>addConn(o.id,t.value,[]));
 if(d.rule)return change(()=>{if(t.checked)delete S.off[d.rule];else S.off[d.rule]=true});
 if(d.z)return change(()=>{const z=Z(d.z);z.fw=t.checked?o.id:''});
 if(d.cl)return change(()=>{const arr=d.cl==='ctl'?o.ctl:o.pol[d.cl],i=arr.indexOf(d.v);if(t.checked&&i<0)arr.push(d.v);if(!t.checked&&i>=0)arr.splice(i,1)})});
document.querySelector('.tabs').addEventListener('click',e=>{const b=e.target.closest('[data-tab]');if(b){tab=b.dataset.tab;draw()}});

function delSel(){if(!sel)return;const{k,id}=sel;change(()=>{
 if(k==='zone'){S.zones=S.zones.filter(z=>z.id!==id);S.flows=S.flows.filter(f=>f.from!==id&&f.to!==id);if(trace===id)trace=htrace=null}
 if(k==='fw'){S.fws=S.fws.filter(f=>f.id!==id);S.zones.forEach(z=>{if(z.fw===id)z.fw=''})}
 if(k==='flow')S.flows=S.flows.filter(f=>f.id!==id);
 if(k==='host'){const z=EP(id)?.z;if(z)z.hosts=z.hosts.filter(x=>x.id!==id);S.conns=S.conns.filter(c=>c.from!==id&&c.to!==id)}
 if(k==='conn')S.conns=S.conns.filter(c=>c.id!==id);
 if(k==='svc'){S.svcs=S.svcs.filter(d=>d.id!==id);[...S.flows,...S.conns].forEach(f=>f.svc.forEach(s=>{if(s.ref===id)delete s.ref}))}sel=null})}
function undo(){if(!U.length)return;R.push(snap());S=JSON.parse(U.pop());if(!selObj())sel=null;save();draw()}
function redo(){if(!R.length)return;U.push(snap());S=JSON.parse(R.pop());if(!selObj())sel=null;save();draw()}
$('#b-zone').onclick=()=>{const id=uid('z'),ti=Math.min(2,S.tiers.length-1),l=S.zones.filter(z=>z.tier===S.tiers[ti].id),x=l.length?Math.max(...l.map(z=>z.x+z.w))+GX:0;
 change(()=>{S.zones.push({id,name:'New zone',role:'servers',tier:S.tiers[ti].id,trust:ti,cidr:'',vlan:'',fw:S.fws.length===1?S.fws[0].id:'',notes:'',impact:'normal',pol:POL(),ctl:[],hosts:[],x,y:0,w:220,h:ZH});sel={k:'zone',id};tab='ins';hv=null});$('#z-name')?.select()};
$('#b-fw').onclick=()=>{const id=uid('w');change(()=>{S.fws.push({id,name:'FW-'+(S.fws.length+1),notes:'',x:0,y:0});sel={k:'fw',id};tab='ins';hv=null});$('#w-name')?.select()};
$('#b-arr').onclick=()=>{hv=null;change(tidy);fit()};
$('#hv-back').onclick=closeHosts;
const lblBtn=()=>$('#b-lbl').textContent='Labels: '+lbl;lblBtn();
$('#b-lbl').onclick=()=>{lbl=lbl==='ports'?'names':lbl==='names'?'off':'ports';try{localStorage.setItem('zonemap.lbl',lbl)}catch(e){}lblBtn();renderCanvas()};

$('#b-sam').onclick=()=>{change(()=>{const u=S.svcs;S=sample();S.svcs=u;tidy();sel=null;trace=htrace=null});fit()};
const TH_ICON={auto:'<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 4a8 8 0 0 1 0 16z" fill="currentColor"/></svg>',
 light:'<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
 dark:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" fill="currentColor"/></svg>'};
const thBtn=()=>{const t=document.documentElement.dataset.theme||'auto',b=$('#b-theme'),l='Theme: '+t+(t==='auto'?' (follows your system)':'');b.innerHTML=TH_ICON[t];b.title=l;b.setAttribute('aria-label',l)};thBtn();
$('#b-theme').onclick=()=>{const r=document.documentElement,n={auto:'light',light:'dark',dark:'auto'}[r.dataset.theme||'auto'];if(n==='auto')delete r.dataset.theme;else r.dataset.theme=n;try{n==='auto'?localStorage.removeItem('zonemap.theme'):localStorage.setItem('zonemap.theme',n)}catch(e){}thBtn();renderCanvas()};
$('#b-new').onclick=()=>{change(()=>{S=norm({svcs:S.svcs});sel=null;trace=htrace=null});flash('Blank canvas. Ctrl+Z brings the last design back.')};
const M=$('#modal');
$('#b-exp').onclick=()=>{$('#mt').textContent='Export design';$('#mmsg').textContent='JSON you can save, diff in git, or share. Paste it into Import to load it again.';$('#mx').value=JSON.stringify(S,null,2);$('#mcopy').hidden=false;$('#mload').hidden=true;M.hidden=false};
$('#b-imp').onclick=()=>{$('#mt').textContent='Import design';$('#mmsg').textContent='Paste exported JSON. This replaces the current design (Ctrl+Z brings it back).';$('#mx').value='';$('#mcopy').hidden=true;$('#mload').hidden=false;M.hidden=false;$('#mx').focus()};
$('#mclose').onclick=()=>M.hidden=true;
$('#mcopy').onclick=async()=>{try{await navigator.clipboard.writeText($('#mx').value);$('#mmsg').textContent='Copied.'}catch(e){$('#mx').select();$('#mmsg').textContent='Press Ctrl+C to copy the selected text.'}};
const loadDesign=o=>{if(!o||!Array.isArray(o.zones))throw 0;change(()=>{const u=S.svcs;S=norm(o);S.svcs.push(...u.filter(d=>!S.svcs.some(x=>x.id===d.id||x.n===d.n)));sel=null;trace=htrace=null});fit()};
$('#mload').onclick=()=>{try{loadDesign(JSON.parse($('#mx').value));M.hidden=true}catch(e){$('#mmsg').textContent='That doesn\u2019t look like an exported design.'}};
$('#b-openfile').onclick=()=>$('#file-in').click();
$('#file-in').onchange=async e=>{const f=e.target.files[0];e.target.value='';if(!f)return;
 try{if(f.size>5e6)throw 0;loadDesign(JSON.parse(await f.text()));flash(`Opened ${f.name}. Ctrl+Z brings back what you had.`)}catch(x){flash('That file isn\u2019t a design saved from '+APP+'.')}};
/* PDF export: the canvas drawn in light colours, rasterised, plus the findings as text. Written by hand, no library. */
$('#b-dl').onclick=()=>{const u=URL.createObjectURL(new Blob([JSON.stringify(S,null,2)+'\n'],{type:'application/json'})),a=document.createElement('a');a.href=u;a.download=`${APP_SLUG}-${today()}.json`;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1e4);flash('Design file downloaded.')};
const today=()=>{const d=new Date();return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`};
const ptx=s=>String(s??'').replace(/→|⇄/g,'->').replace(/←/g,'<-').replace(/[‘’]/g,"'").replace(/[“”]/g,'"').replace(/[–—]/g,'-').replace(/…/g,'...').replace(/[^\x20-\x7e\xa0-\xff]/g,'?').replace(/[\\()]/g,'\\$&');
const wrapT=(s,size,w)=>{const max=Math.max(8,Math.floor(w/(size*.53))),out=[];let l='';for(const x of String(s).split(/\s+/)){if(l&&(l+' '+x).length>max){out.push(l);l=x}else l=l?l+' '+x:x}if(l)out.push(l);return out};
async function snapCanvas(){
 const root=document.documentElement,th=root.getAttribute('data-theme'),os=sel;
 root.setAttribute('data-theme','light');sel=null;renderCanvas();
 try{
  const w=$('#w'),bb=w.getBBox(),pad=24,x=bb.x-pad,y=bb.y-pad,W=bb.width+pad*2,H=bb.height+pad*2;
  const P=['fill','stroke','stroke-width','stroke-dasharray','stroke-opacity','fill-opacity','opacity','font-family','font-size','font-weight','font-style','text-anchor','dominant-baseline','stroke-linejoin','stroke-linecap','visibility','display','paint-order'];
  const cl=svg.cloneNode(true),a=[svg,...svg.querySelectorAll('*')],b=[cl,...cl.querySelectorAll('*')];
  a.forEach((el,i)=>{const cs=getComputedStyle(el);b[i].setAttribute('style',P.map(p=>`${p}:${cs.getPropertyValue(p)}`).join(';'))});
  cl.querySelectorAll('.dot,.dp,.rs,.hit,.tmp').forEach(e=>e.remove());
  const s=Math.min(3,5200/Math.max(W,H));
  cl.querySelector('#w').removeAttribute('transform');
  cl.setAttribute('viewBox',`${x} ${y} ${W} ${H}`);cl.setAttribute('width',Math.round(W*s));cl.setAttribute('height',Math.round(H*s));cl.style.background='#fff';
  const bg=document.createElementNS('http://www.w3.org/2000/svg','rect');Object.entries({x,y,width:W,height:H,fill:'#fff'}).forEach(([k,v])=>bg.setAttribute(k,v));cl.insertBefore(bg,cl.firstChild);
  const url=URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(cl)],{type:'image/svg+xml'}));
  try{const im=new Image();await new Promise((ok,no)=>{im.onload=ok;im.onerror=no;im.src=url});
   const cv=document.createElement('canvas');cv.width=Math.round(W*s);cv.height=Math.round(H*s);const g=cv.getContext('2d');g.fillStyle='#fff';g.fillRect(0,0,cv.width,cv.height);g.drawImage(im,0,0,cv.width,cv.height);
   const jb=await new Promise(r=>cv.toBlob(r,'image/jpeg',.92));return {w:cv.width,h:cv.height,bytes:new Uint8Array(await jb.arrayBuffer())}}
  finally{URL.revokeObjectURL(url)}
 }finally{th==null?root.removeAttribute('data-theme'):root.setAttribute('data-theme',th);sel=os;renderCanvas()}}
function makePdf(pages,img){
 const enc=s=>{const u=new Uint8Array(s.length);for(let i=0;i<s.length;i++)u[i]=s.charCodeAt(i)&255;return u};
 const parts=[],offs=[];let len=0;const push=v=>{const u=typeof v==='string'?enc(v):v;parts.push(u);len+=u.length};
 const obj=(n,...body)=>{offs[n]=len;push(`${n} 0 obj\n`);body.forEach(push);push('\nendobj\n')};
 push('%PDF-1.4\n%\xe2\xe3\xcf\xd3\n');
 const ni=5+pages.length*2;
 obj(1,'<< /Type /Catalog /Pages 2 0 R >>');
 obj(2,`<< /Type /Pages /Kids [${pages.map((p,i)=>`${5+i*2} 0 R`).join(' ')}] /Count ${pages.length} >>`);
 obj(3,'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
 obj(4,'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
 pages.forEach((p,i)=>{const n=5+i*2;
  obj(n,`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${p.w} ${p.h}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >>${p.img?` /XObject << /Im1 ${ni} 0 R >>`:''} >> /Contents ${n+1} 0 R >>`);
  obj(n+1,`<< /Length ${p.ops.length} >>\nstream\n`,p.ops,'\nendstream')});
 obj(ni,`<< /Type /XObject /Subtype /Image /Width ${img.w} /Height ${img.h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${img.bytes.length} >>\nstream\n`,img.bytes,'\nendstream');
 obj(ni+1,`<< /Title (${ptx(APP)}) /Creator (${ptx(APP)}) >>`);
 const xr=len,N=ni+2;let t=`xref\n0 ${N}\n0000000000 65535 f \n`;for(let i=1;i<N;i++)t+=String(offs[i]).padStart(10,'0')+' 00000 n \n';
 push(t+`trailer\n<< /Size ${N} /Root 1 0 R /Info ${ni+1} 0 R >>\nstartxref\n${xr}\n%%EOF\n`);
 return new Blob(parts,{type:'application/pdf'})}
async function buildPdf(){
 const img=await snapCanvas(),fd=check(),cnt=[3,2,1].map(v=>fd.filter(d=>d.sev===v).length);
 const view=hv?`Hosts in ${Z(hv)?.name||''}`:'All zones',tr=htrace?` - attack path from ${epLab(htrace)}`:trace?` - attack path from ${Z(trace)?.name||''}`:'';
 const T=(f,sz,x,y,s)=>`BT /${f} ${sz} Tf ${x} ${y} Td (${ptx(s)}) Tj ET\n`,K='0.043 0.071 0.125 rg\n',G='0.294 0.333 0.396 rg\n';
 const land=img.w>=img.h,pw=land?1191:842,ph=land?842:1191,m=36,top=ph-m;
 let o=K+T('F2',18,m,top-14,APP+': '+view+tr)+G+T('F1',10,m,top-32,`${today()}  -  ${S.zones.length} zones, ${S.flows.length} flows  -  ${cnt[0]} fail, ${cnt[1]} warn, ${cnt[2]} advice`);
 const aw=pw-m*2,ah=top-48-m,k=Math.min(aw/img.w,ah/img.h),dw=img.w*k,dh=img.h*k;
 o+=`q ${dw.toFixed(2)} 0 0 ${dh.toFixed(2)} ${(m+(aw-dw)/2).toFixed(2)} ${(m+ah-dh).toFixed(2)} cm /Im1 Do Q\n`;
 const pages=[{w:pw,h:ph,ops:o,img:1}],SC={3:'0.85 0.18 0.13',2:'0.72 0.38 0',1:'0.294 0.333 0.396'};
 const fw=595,fh=842,fm=48,tw=fw-fm*2-16;let y=0,ops='';
 const np=()=>{if(ops)pages.push({w:fw,h:fh,ops});y=fh-fm;ops=K+T('F2',16,fm,y-12,pages.length===1?`Findings (${fd.length})`:'Findings, continued');y-=36};
 np();
 if(!fd.length)ops+=G+T('F1',11,fm,y,'No findings.');
 for(const d of fd){const L=wrapT(d.msg,10,tw),need=18+L.length*13+8;if(y-need<fm)np();
  ops+=`${SC[d.sev]} rg ${fm} ${y-1} 8 8 re f\n`+K+T('F2',11,fm+16,y,`${SEV[d.sev]}: ${d.r.name}`)+G;y-=16;
  for(const l of L){ops+=T('F1',10,fm+16,y,l);y-=13}y-=10}
 pages.push({w:fw,h:fh,ops});
 return makePdf(pages,img)}
$('#b-pdf').onclick=async()=>{const b=$('#b-pdf');if(b.disabled)return;b.disabled=true;b.textContent='Making PDF\u2026';
 try{const blob=await buildPdf(),a=document.createElement('a'),u=URL.createObjectURL(blob);a.href=u;a.download=`${APP_SLUG}-${today()}.pdf`;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1e4);flash('PDF saved.')}
 catch(e){console.error(e);flash('Couldn\u2019t build the PDF.')}
 finally{b.disabled=false;b.textContent='Download PDF'}};
addEventListener('keydown',e=>{if(/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName))return;
 if(e.key==='Escape'&&hv&&!pending&&!htrace&&!trace&&M.hidden){closeHosts();return}
 if(e.key==='Escape'){pending=null;trace=htrace=null;hint();M.hidden=true;draw()}
 else if((e.key==='Delete'||e.key==='Backspace')&&sel){e.preventDefault();delSel()}
 else if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='z'){e.preventDefault();e.shiftKey?redo():undo()}
 else if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='y'){e.preventDefault();redo()}});

const load=()=>{try{const o=JSON.parse(localStorage.getItem('zonemap.v1'));return o&&Array.isArray(o.zones)?norm(o):null}catch(e){return null}};
S=load();if(!S){S=sample();tidy()}
draw();requestAnimationFrame(fit);
/* The small surface other scripts (github-ui.js) may use. */
globalThis.Blastmap={APP,esc,today,flash,get design(){return S},
 replace(o){change(()=>{S=norm(o);sel=null;trace=htrace=null});fit()},
 edit(fn){change(()=>fn(S))}};
}
