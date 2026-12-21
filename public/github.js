/* GitHub storage for Blastmap: sign-in, choosing a repository, and reading and writing designs.
   No UI here; github-ui.js draws the panel.

   Sign-in uses the BlastmapApp GitHub App with PKCE. The one step that needs the app's client
   secret (code for token) goes through this site's Worker at /api/github/*; everything else talks
   to api.github.com directly with the user's token, so designs never pass through the Worker.
   Tokens are kept in sessionStorage: they last as long as the tab, and expire after 8 hours anyway.

   Repository layout:
     designs/<name>/design.json   the design, in the same format as Export
     designs/<name>/FINDINGS.md   the findings at the time of saving, for reading on GitHub */
(function(){
'use strict';
const CLIENT_ID='Iv23lizwMvuWBGPPGD7z';
const APP_SLUG='blastmapapp';
const API='https://api.github.com';
const TOKENS='blastmap.gh.tokens',PENDING='blastmap.gh.pending',LINK='blastmap.gh.link';
const DIR='designs';

/* ---------- pure helpers (also used by the tests) ---------- */

// A design name as a folder name: lower case letters, digits and dashes.
const slug=s=>String(s||'').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g,'')
  .replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,60);

// UTF-8 safe base64, which the GitHub contents API uses for file bodies.
function toB64(text){const b=new TextEncoder().encode(text);let s='';for(let i=0;i<b.length;i+=0x8000)s+=String.fromCharCode.apply(null,b.subarray(i,i+0x8000));return btoa(s)}
function fromB64(b64){const s=atob(String(b64).replace(/\s/g,''));const b=new Uint8Array(s.length);for(let i=0;i<s.length;i++)b[i]=s.charCodeAt(i);return new TextDecoder().decode(b)}

const mdCell=s=>String(s??'').replace(/\\/g,'\\\\').replace(/\|/g,'\\|').replace(/\r?\n/g,' ');

// FINDINGS.md: what Blastmap found in the design when it was saved.
function findingsMarkdown(E,S,name,app,date){
  const found=E.check(S).slice().sort((a,b)=>b.sev-a.sev);
  const n=[0,0,0,0];for(const d of found)n[d.sev]++;
  const L=[`# ${name}: findings`,'',
    `Checked by ${app} on ${date}. ${S.zones.length} zones, ${S.flows.length} flows.`,'',
    `**${n[3]} fail, ${n[2]} warn, ${n[1]} advice.**`,''];
  if(!found.length)L.push('No findings.');
  else{L.push('| Severity | Rule | Finding |','|---|---|---|');
    for(const d of found)L.push(`| ${E.SEV[d.sev]} | ${mdCell(d.r.name)} | ${mdCell(d.msg)} |`)}
  L.push('',`Open \`design.json\` in ${app} to change the design. This file is rewritten on every save.`,'');
  return L.join('\n');
}

/* ---------- browser-only from here ---------- */
if(typeof window==='undefined'){module.exports={slug,toB64,fromB64,findingsMarkdown,CLIENT_ID,APP_SLUG};return}

const ss={get:k=>{try{return JSON.parse(sessionStorage.getItem(k))}catch(e){return null}},
  set:(k,v)=>{try{v==null?sessionStorage.removeItem(k):sessionStorage.setItem(k,JSON.stringify(v))}catch(e){}}};
const ls={get:k=>{try{return JSON.parse(localStorage.getItem(k))}catch(e){return null}},
  set:(k,v)=>{try{v==null?localStorage.removeItem(k):localStorage.setItem(k,JSON.stringify(v))}catch(e){}}};

const b64url=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const random=n=>b64url(crypto.getRandomValues(new Uint8Array(n)));
const redirectUri=()=>location.origin+'/';

class GitHubError extends Error{constructor(status,message,kind){super(message);this.status=status;this.kind=kind||''}}

/* ----- sign-in ----- */

async function signIn(){
  const verifier=random(48),state=random(24);
  const challenge=b64url(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier))));
  ss.set(PENDING,{state,verifier,at:Date.now()});
  const u=new URL('https://github.com/login/oauth/authorize');
  for(const [k,v] of Object.entries({client_id:CLIENT_ID,redirect_uri:redirectUri(),state,code_challenge:challenge,code_challenge_method:'S256'}))u.searchParams.set(k,v);
  location.assign(u);
}

function keep(t){
  const now=Date.now();
  ss.set(TOKENS,{access:t.access_token,refresh:t.refresh_token||null,
    expires:t.expires_in?now+(t.expires_in-120)*1000:null,
    refreshExpires:t.refresh_token_expires_in?now+t.refresh_token_expires_in*1000:null});
}

async function worker(path,body){
  let r;
  try{r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'})}
  catch(e){throw new GitHubError(0,'Could not reach the sign-in service.','network')}
  let d=null;try{d=await r.json()}catch(e){}
  if(!r.ok||!d||!d.access_token)throw new GitHubError(r.status,d?.error_description||'Sign-in failed.',d?.error||'signin');
  return d;
}

/* Called on page load. If GitHub just sent the user back with ?code=, finish signing in.
   Returns 'signed-in', 'installed', 'error:<message>' or ''. Always removes GitHub's
   parameters from the address bar. */
async function handleRedirect(){
  const q=new URLSearchParams(location.search);
  const clean=()=>{for(const k of ['code','state','error','error_description','error_uri','installation_id','setup_action','github'])q.delete(k);
    const s=q.toString();history.replaceState(null,'',location.pathname+(s?'?'+s:'')+location.hash)};
  if(q.get('github')==='installed'||q.has('installation_id')){clean();return 'installed'}
  if(q.has('error')){const m=q.get('error_description')||q.get('error');clean();ss.set(PENDING,null);return 'error:'+m}
  if(!q.has('code'))return '';
  const p=ss.get(PENDING),code=q.get('code'),state=q.get('state');
  clean();ss.set(PENDING,null);
  if(!p||!state||p.state!==state||Date.now()-p.at>15*60e3)return 'error:Sign-in could not be confirmed. Please try again.';
  try{keep(await worker('/api/github/token',{code,code_verifier:p.verifier,redirect_uri:redirectUri()}));return 'signed-in'}
  catch(e){return 'error:'+e.message}
}

function signOut(){ss.set(TOKENS,null);ss.set(PENDING,null);me=null}
const signedIn=()=>!!ss.get(TOKENS)?.access;

let refreshing=null;
async function refresh(){
  const t=ss.get(TOKENS);
  if(!t?.refresh||(t.refreshExpires&&Date.now()>t.refreshExpires)){signOut();throw new GitHubError(401,'Your GitHub sign-in has expired. Sign in again.','auth')}
  refreshing=refreshing||worker('/api/github/refresh',{refresh_token:t.refresh}).then(keep).catch(e=>{signOut();throw new GitHubError(401,'Your GitHub sign-in has expired. Sign in again.','auth')}).finally(()=>{refreshing=null});
  return refreshing;
}

/* ----- REST calls ----- */

async function api(method,path,body,retried){
  let t=ss.get(TOKENS);
  if(!t?.access)throw new GitHubError(401,'Sign in to GitHub first.','auth');
  if(t.expires&&Date.now()>t.expires&&!retried){await refresh();t=ss.get(TOKENS)}
  let r;
  try{r=await fetch(API+path,{method,cache:'no-store',headers:{Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28',Authorization:'Bearer '+t.access,...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined})}
  catch(e){throw new GitHubError(0,'Could not reach GitHub. Check your connection.','network')}
  if(r.status===401&&!retried){await refresh();return api(method,path,body,true)}
  if(r.status===204)return null;
  let d=null;try{d=await r.json()}catch(e){}
  if(!r.ok){
    const kind=r.status===409||r.status===422&&/sha/i.test(d?.message||'')?'conflict':r.status===404?'missing':r.status===403||r.status===401?'denied':'github';
    throw new GitHubError(r.status,d?.message||`GitHub returned ${r.status}.`,kind);
  }
  return d;
}
const enc=s=>s.split('/').map(encodeURIComponent).join('/');

let me=null;
async function user(){return me=me||await api('GET','/user')}

// Repositories the user has given BlastmapApp access to.
async function repos(){
  const out=[];
  const inst=await api('GET','/user/installations?per_page=100');
  for(const i of inst.installations||[]){
    for(let page=1;page<=10;page++){
      const d=await api('GET',`/user/installations/${i.id}/repositories?per_page=100&page=${page}`);
      for(const r of d.repositories||[])if(r.permissions?.push!==false)out.push({full:r.full_name,private:r.private,branch:r.default_branch,url:r.html_url});
      if(!d.repositories||d.repositories.length<100)break;
    }
  }
  return out.sort((a,b)=>a.full.localeCompare(b.full));
}

// Design folders in a repository. An empty repository or no designs folder gives [].
async function list(repo){
  try{
    const d=await api('GET',`/repos/${enc(repo)}/contents/${DIR}`);
    return (Array.isArray(d)?d:[]).filter(x=>x.type==='dir').map(x=>x.name).sort();
  }catch(e){if(e.status===404)return [];throw e}
}

async function getFile(repo,path){
  try{const d=await api('GET',`/repos/${enc(repo)}/contents/${enc(path)}`);return {sha:d.sha,text:fromB64(d.content||'')}}
  catch(e){if(e.status===404)return null;throw e}
}

async function open(repo,name){
  const f=await getFile(repo,`${DIR}/${name}/design.json`);
  if(!f)throw new GitHubError(404,`No design called ${name} in ${repo}.`,'missing');
  let o;try{o=JSON.parse(f.text)}catch(e){throw new GitHubError(0,`${name}/design.json is not valid JSON.`,'format')}
  if(!o||!Array.isArray(o.zones))throw new GitHubError(0,`${name}/design.json is not a Blastmap design.`,'format');
  ls.set(LINK,{repo,name,sha:f.sha});
  return o;
}

/* Save the design and its findings. `expectSha` is the design.json version this tab last saw:
   if GitHub has a different one, someone else saved in between and a 'conflict' error is thrown.
   Pass force=true to overwrite anyway. A new name must not exist yet. */
async function save(repo,name,json,findings,{expectSha=null,force=false,isNew=false}={}){
  const who=await user();
  const path=`${DIR}/${name}/design.json`;
  const cur=await getFile(repo,path);
  if(isNew&&cur)throw new GitHubError(409,`A design called ${name} already exists in ${repo}.`,'exists');
  if(!force&&!isNew&&cur&&expectSha&&cur.sha!==expectSha)throw new GitHubError(409,'This design was changed on GitHub since you opened it.','conflict');
  if(cur&&cur.text===json&&!force){ls.set(LINK,{repo,name,sha:cur.sha});return {sha:cur.sha,unchanged:true}}
  const msg=`${cur?'Update':'Add'} ${name} design\n\nSaved from Blastmap by ${who.login}.`;
  const r=await api('PUT',`/repos/${enc(repo)}/contents/${enc(path)}`,{message:msg,content:toB64(json),...(cur?{sha:cur.sha}:{})});
  const sha=r.content.sha;
  ls.set(LINK,{repo,name,sha});
  // Findings go in a second commit. If it fails the design itself is still saved.
  try{
    const fp=`${DIR}/${name}/FINDINGS.md`,fc=await getFile(repo,fp);
    if(!fc||fc.text!==findings)await api('PUT',`/repos/${enc(repo)}/contents/${enc(fp)}`,{message:`Update ${name} findings`,content:toB64(findings),...(fc?{sha:fc.sha}:{})});
  }catch(e){return {sha,findingsError:e.message}}
  return {sha};
}

const link=()=>ls.get(LINK);
const unlink=()=>ls.set(LINK,null);

const urls={
  install:`https://github.com/apps/${APP_SLUG}/installations/new`,
  newRepo:'https://github.com/new?name=blastmap-designs&visibility=private&description='+encodeURIComponent('Network designs saved by Blastmap'),
  file:(repo,name)=>`https://github.com/${repo}/tree/HEAD/${DIR}/${encodeURIComponent(name)}`,
};

globalThis.GitHub={signIn,signOut,signedIn,handleRedirect,user,repos,list,open,save,link,unlink,slug,findingsMarkdown,urls,GitHubError};
})();
