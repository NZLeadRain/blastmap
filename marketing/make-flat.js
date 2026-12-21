// Builds the "before" design for the launch image: a typical flat network.
// node marketing/make-flat.js > marketing/flat.json
const E=require('../public/engine.js');
const s=n=>{const k=E.SVC.find(x=>x.n===n);if(!k)throw new Error('no service '+n);return{n:k.n,p:k.p,port:k.port}};
let i=0;const id=p=>p+(++i).toString(36).padStart(5,'0');
const z=(id,name,role,trust,w,cidr,vlan,fw,notes='',x={})=>({id,name,role,trust,x:0,y:0,w,h:90,cidr,vlan,fw,notes,...x});
const f=(from,to,sv,why)=>({id:id('f'),from,to,svc:sv.map(s),why}),c=(from,to,sv,why)=>({id:id('c'),from,to,svc:sv.map(s),why}),H=(id,name,ip)=>({id,name,ip,notes:''});
const d=E.norm({
 zones:[
  z('inet','Internet','internet',0,260,'0.0.0.0/0','','edge'),
  z('lan','Office LAN','users',2,340,'192.168.1.0/24','1','','Everything lives here',{hosts:[
    H('dc1','dc-01','192.168.1.10'),H('sql1','sql-01','192.168.1.20'),H('fs1','files-01','192.168.1.30'),
    H('app1','app-01','192.168.1.40'),H('pc1','pc-reception','192.168.1.101'),H('pc2','pc-accounts','192.168.1.102'),
    H('cam','cctv-nvr','192.168.1.200')]}),
  z('wifi','Wi-Fi','guest',0,240,'192.168.1.0/24','1','','Same network as the office, one password for everyone')],
 conns:[c('inet','app1',['RDP'],'Port forward for vendor support'),c('inet','cam',['HTTP'],'View cameras from phone'),c('pc2','sql1',['SQL Server'],'Accounts app')],
 fws:[{id:'edge',name:'ISP router',notes:'Default settings'}],
 flows:[f('inet','lan',['RDP','HTTP'],''),f('lan','inet',['Any'],''),f('wifi','lan',['Any'],''),f('lan','wifi',['Any'],''),f('wifi','inet',['Any'],'')]
});
process.stdout.write(JSON.stringify(d,null,1)+'\n');
const r=E.check(d);const n=[0,0,0,0];r.forEach(x=>n[x.sev]++);console.error(`findings: ${r.length} (fail ${n[3]}, warn ${n[2]}, advice ${n[1]})`);
r.forEach(x=>console.error(' ',E.SEV[x.sev],'|',x.msg));
