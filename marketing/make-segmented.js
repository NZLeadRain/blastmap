// Builds the "after" design for the launch image: the same office as flat.json, segmented.
// node marketing/make-segmented.js > marketing/segmented.json
const E=require('../public/engine.js');
const s=n=>{const k=E.SVC.find(x=>x.n===n);if(!k)throw new Error('no service '+n);return{n:k.n,p:k.p,port:k.port}};
let i=0;const id=p=>p+(++i).toString(36).padStart(5,'0');
const z=(id,name,role,trust,w,cidr,vlan,fw,notes='',x={})=>({id,name,role,trust,x:0,y:0,w,h:90,cidr,vlan,fw,notes,...x});
const f=(from,to,sv,why)=>({id:id('f'),from,to,svc:sv.map(s),why}),H=(id,name,ip)=>({id,name,ip,notes:''});
const d=E.norm({
 zones:[
  z('inet','Internet','internet',0,240,'0.0.0.0/0','','edge'),
  z('wifi','Guest Wi-Fi','guest',0,220,'192.168.50.0/24','50','edge','Internet only'),
  z('vpn','Remote access','remote',1,230,'10.10.0.0/24','10','edge','Replaces the RDP port forward'),
  z('staff','Staff','users',2,230,'10.20.0.0/24','20','core','',{hosts:[H('pc1','pc-reception','10.20.0.101'),H('pc2','pc-accounts','10.20.0.102')]}),
  z('srv','Servers','servers',2,230,'10.30.0.0/24','30','core','',{hosts:[H('app1','app-01','10.30.0.40'),H('fs1','files-01','10.30.0.30')]}),
  z('cctv','CCTV','ot',3,210,'10.60.0.0/24','60','core','Cameras and recorder',{hosts:[H('cam','cctv-nvr','10.60.0.200')]}),
  z('data','Databases','data',3,210,'10.40.0.0/24','40','core','',{hosts:[H('sql1','sql-01','10.40.0.20')]}),
  z('idm','Identity','identity',3,230,'10.50.0.0/24','50','core','Domain controller',{impact:'high',ctl:['staff','srv','data'],pol:{in:'list',inFrom:['staff','srv','mgmt'],inPorts:'',out:'any',outTo:[],outPorts:''},hosts:[H('dc1','dc-01','10.50.0.10')]}),
  z('mgmt','Management','mgmt',3,250,'10.99.0.0/24','99','core','Jump host',{impact:'high',pol:{in:'none',inFrom:[],inPorts:'',out:'list',outTo:['srv','data','idm','cctv'],outPorts:''},hosts:[H('jp1','jump-01','10.99.0.11')]})],
 conns:[],
 fws:[{id:'edge',name:'FW-EDGE',notes:''},{id:'core',name:'FW-CORE',notes:'Segmentation'}],
 flows:[
  f('inet','vpn',['HTTPS'],'Staff and vendor remote access'),
  f('vpn','staff',['HTTPS'],'Remote staff to the intranet'),
  f('wifi','inet',['HTTPS','DNS'],'Guest internet'),
  f('staff','inet',['HTTPS','DNS'],'Web browsing'),
  f('staff','srv',['HTTPS','SMB'],'Line-of-business app and file shares'),
  f('staff','idm',['Kerberos','LDAPS','DNS'],'Sign-in'),
  f('staff','cctv',['HTTPS'],'View cameras'),
  f('srv','data',['SQL Server'],'App database'),
  f('srv','idm',['Kerberos','LDAPS','DNS'],'Service sign-in'),
  f('mgmt','srv',['RDP','SSH'],'Server admin'),
  f('mgmt','data',['RDP'],'Database admin'),
  f('mgmt','idm',['RDP'],'Domain admin'),
  f('mgmt','cctv',['HTTPS'],'Recorder admin')]
});
process.stdout.write(JSON.stringify(d,null,1)+'\n');
const r=E.check(d);const n=[0,0,0,0];r.forEach(x=>n[x.sev]++);console.error(`findings: ${r.length} (fail ${n[3]}, warn ${n[2]}, advice ${n[1]})`);
r.forEach(x=>console.error(' ',E.SEV[x.sev],'|',x.msg));
