// Builds tests/fixtures/coverage.json: a design that exercises every rule,
// custom tiers, policies, custom traffic types and host connections.
const fs=require('fs'),path=require('path');
const s=(n,p,port,x={})=>({n,p,port,...x});
const HTTPS=s('HTTPS','tcp','443'),HTTP=s('HTTP','tcp','80'),SMB=s('SMB','tcp','445'),RDP=s('RDP','tcp','3389'),SSH=s('SSH','tcp','22'),
 SMTP=s('SMTP','tcp','25'),LDAP=s('LDAP','tcp','389'),KRB=s('Kerberos','tcp','88'),DNS=s('DNS','udp','53'),NTP=s('NTP','udp','123'),
 SYSLOG=s('Syslog','udp','514'),WAZ=s('Wazuh agent','tcp','1514'),ENROL=s('Wazuh enrol','tcp','1515'),SQL=s('SQL Server','tcp','1433'),ANY=s('Any','any','any'),
 TELNET=s('Telnet','tcp','23'),BACKUP=s('Veeam','tcp','9392',{ref:'u1'}),AGENT=s('Agent push','tcp','8443',{ref:'u2'}),
 LEGACY=s('Legacy app','tcp','7000',{ref:'u3'}),ODD=s('Custom 5555','tcp','5555');
const tiers=[{id:'a',name:'Outside',c:'red'},{id:'b',name:'Edge',c:'amber'},{id:'c',name:'Workplace',c:'blue'},{id:'d',name:'Core',c:'teal'},{id:'e',name:'Vault',c:'purple'}];
const z=(id,name,role,tier,x={})=>({id,name,role,tier,fw:'fw1',hosts:[],...x});
const H=(id,name)=>({id,name,ip:'',notes:''});
const zones=[
 z('inet','Internet','internet','a',{fw:''}),z('partner','Partner','partner','a'),
 z('dmz','DMZ','dmz','b',{hosts:[H('relay','mail-relay'),H('web','web-01')]}),z('vpn','VPN','remote','b'),
 z('users','Users','users','c',{hosts:[H('pc1','pc-01'),H('pc2','pc-02')]}),z('apps','Apps','servers','c',{fw:'',hosts:[H('a1','app-01'),H('a2','app-02')]}),
 z('idm','Identity','servers','d',{impact:'high',hosts:[H('dc1','dc-01')]}),
 z('siem','SIEM','security','d',{ctl:['users','apps','dmz'],pol:{in:'list',inFrom:['users','apps','dmz'],inPorts:'1514/tcp, 514/udp',out:'any',outTo:[],outPorts:''}}),
 z('db','Databases','data','e',{impact:'high',pol:{in:'list',inFrom:['apps','vpn'],inPorts:'1433/tcp',out:'list',outTo:['inet'],outPorts:'443/tcp'}}),
 z('mgmt','Management','mgmt','e',{impact:'high',hosts:[H('jmp','jump-01')]}),
 z('ot','Plant','ot','e',{pol:{in:'none',inFrom:[],inPorts:'',out:'none',outTo:[],outPorts:''}})];
let n=0;const f=(from,to,svc,why='reason')=>({id:'f'+(++n),from,to,svc,why});
const flows=[
 f('inet','dmz',[HTTPS,HTTP,SMTP]),f('inet','users',[HTTPS],''),f('partner','db',[SQL]),f('inet','vpn',[HTTPS]),
 f('dmz','apps',[HTTPS,SMTP]),f('dmz','db',[SQL]),f('vpn','db',[SQL]),f('vpn','users',[ANY]),
 f('users','idm',[LDAP,KRB,SMB,DNS]),f('users','apps',[HTTPS,RDP,TELNET]),f('users','inet',[HTTPS,DNS]),
 f('apps','db',[SQL,BACKUP]),f('apps','siem',[WAZ,ENROL,SYSLOG]),f('users','siem',[WAZ]),f('dmz','siem',[WAZ]),
 f('apps','mgmt',[SYSLOG,NTP]),f('users','mgmt',[HTTPS]),f('siem','mgmt',[AGENT]),f('apps','users',[LEGACY]),
 f('mgmt','apps',[SSH,RDP]),f('mgmt','idm',[RDP]),f('mgmt','inet',[HTTPS]),f('db','inet',[HTTPS]),f('ot','inet',[HTTPS]),
 f('idm','ot',[ODD]),f('db','apps',[SQL]),f('siem','inet',[HTTPS])];
const conns=[
 {id:'c1',from:'inet',to:'relay',svc:[SMTP],why:''},{id:'c2',from:'pc1',to:'pc2',svc:[SMB,RDP],why:''},{id:'c3',from:'a1',to:'a2',svc:[SSH],why:''},
 {id:'c4',from:'pc1',to:'dc1',svc:[LDAP,KRB],why:''},{id:'c5',from:'pc1',to:'a1',svc:[HTTPS,SQL],why:''},{id:'c6',from:'jmp',to:'a1',svc:[SSH],why:''},
 {id:'c7',from:'pc2',to:'jmp',svc:[RDP],why:''},{id:'c8',from:'jmp',to:'jmp',svc:[SSH],why:''},{id:'c9',from:'web',to:'a2',svc:[ANY],why:''}];
const svcs=[{id:'u1',n:'Veeam',ports:'9392/tcp',admin:false,clear:false,log:false},{id:'u2',n:'Agent push',ports:'8443/tcp',admin:true,clear:false,log:true},
 {id:'u3',n:'Legacy app',ports:'7000/tcp',admin:false,clear:true,log:false}];
const out={tiers,zones,flows,conns,svcs,fws:[{id:'fw1',name:'FW-1',notes:''}],off:{},peer:true};
fs.writeFileSync(path.join(__dirname,'fixtures','coverage.json'),JSON.stringify(out,null,1));
console.log('wrote coverage.json:',zones.length,'zones,',flows.length,'flows,',conns.length,'conns');
