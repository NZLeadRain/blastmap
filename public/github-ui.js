/* The GitHub panel: sign in, pick a repository, open and save designs.
   Loaded after app.js, and uses only the globalThis.Blastmap interface it exposes. */
(function(){
'use strict';
const G=globalThis.GitHub,E=globalThis.Engine,B=globalThis.Blastmap,{APP,esc,today}=B;
const $=s=>document.querySelector(s);
const P=$('#ghm'),body=$('#gh-body');
let st={repos:null,repo:null,designs:null,busy:'',msg:'',err:'',conflict:null,me:null};

const set=o=>{Object.assign(st,o);render()};
const fail=e=>{if(e?.kind==='auth'){st.repos=st.designs=null;st.me=null}set({busy:'',err:e?.message||String(e)})};
const fname=()=>(G.link()?.repo===st.repo&&G.link()?.name)||'';

function render(){
  const L=G.link(),linked=L&&L.repo===st.repo;
  let h='';
  if(st.err)h+=`<p class="err" role="alert">${esc(st.err)}</p>`;
  if(st.msg)h+=`<p class="ok" role="status">${esc(st.msg)}</p>`;
  if(!G.signedIn()){
    h+=`<p class="tip">Keep your designs in a repository in your own GitHub account: every save is a commit, so you get history, diffs and pull requests for free.</p>
<p class="tip">${esc(APP)} can only read and write the repositories you choose. Your designs go straight from this browser to GitHub.</p>
<div class="row"><button id="gh-in" class="pri">Sign in with GitHub</button></div>`;
  }else{
    h+=`<p class="tip">${st.me?`Signed in as <b>${esc(st.me.login)}</b>. `:''}<button id="gh-out" class="lk">Sign out</button></p>`;
    if(st.repos===null)h+=`<p class="tip">Loading your repositories\u2026</p>`;
    else if(!st.repos.length){
      h+=`<h3>Choose where to save</h3><ol class="tip gh-steps">
<li><a href="${esc(G.urls.newRepo)}" target="_blank" rel="noopener">Create a private repository</a> for your designs, or use one you have.</li>
<li><a href="${esc(G.urls.install)}" target="_blank" rel="noopener">Give ${esc(APP)} access to it</a>. Choose <i>Only select repositories</i> and pick it.</li>
<li>Come back here and refresh.</li></ol>
<div class="row"><button id="gh-reload" class="pri">Refresh</button></div>`;
    }else{
      h+=`<label>Repository<select id="gh-repo">${st.repos.map(r=>`<option value="${esc(r.full)}"${r.full===st.repo?' selected':''}>${esc(r.full)}${r.private?'':' (public)'}</option>`).join('')}</select></label>
<p class="tip" style="margin-top:4px"><a href="${esc(G.urls.install)}" target="_blank" rel="noopener">Add or remove repositories</a>, then <button id="gh-reload" class="lk">refresh</button>.</p>`;
      const pub=st.repos.find(r=>r.full===st.repo&&!r.private);
      if(pub)h+=`<p class="warn-t">This repository is public: anyone can read designs saved here.</p>`;
      if(st.conflict)h+=`<div class="gh-box"><p><b>${esc(st.conflict.name)}</b> was changed on GitHub since you opened it.</p>
<div class="row"><button id="gh-theirs">Open their version</button><button id="gh-force" class="danger">Overwrite with mine</button></div></div>`;
      if(linked)h+=`<h3>This design</h3><p class="tip">Saved as <b>${esc(L.name)}</b>. <a href="${esc(G.urls.file(st.repo,L.name))}" target="_blank" rel="noopener">View on GitHub</a></p>
<div class="row"><button id="gh-save" class="pri"${st.busy?' disabled':''}>Save</button></div>`;
      h+=`<h3>${linked?'Save a copy':'Save this design'}</h3><div class="row gh-new"><input id="gh-name" placeholder="Name, e.g. head-office" maxlength="60" value="${esc(st.newName||'')}"><button id="gh-saveas"${linked?'':' class="pri"'}${st.busy?' disabled':''}>Save</button></div>
<p class="tip" style="margin-top:4px">Saved as <code>designs/${esc(G.slug(st.newName)||'name')}/design.json</code>, with its findings in <code>FINDINGS.md</code>.</p>`;
      h+=`<h3>Open</h3>`;
      if(st.designs===null)h+=`<p class="tip">Loading\u2026</p>`;
      else if(!st.designs.length)h+=`<p class="tip">No designs in this repository yet.</p>`;
      else h+=`<ul class="gh-list">${st.designs.map(n=>`<li class="li"><span>${esc(n)}${linked&&L.name===n?' <small class="tip">(open)</small>':''}</span><button data-gh-open="${esc(n)}"${st.busy?' disabled':''}>Open</button></li>`).join('')}</ul>`;
    }
  }
  if(st.busy)h+=`<p class="tip" role="status">${esc(st.busy)}\u2026</p>`;
  body.innerHTML=h;
  wire();
  chip();
}

function wire(){
  const on=(id,f)=>{const b=document.getElementById(id);if(b)b.onclick=f};
  on('gh-in',()=>{set({busy:'Going to GitHub',err:''});G.signIn().catch(fail)});
  on('gh-out',()=>{G.signOut();set({repos:null,designs:null,me:null,msg:'Signed out.',err:'',conflict:null})});
  on('gh-reload',()=>loadRepos(true));
  on('gh-save',()=>{const L=G.link();doSave(L.name,{expectSha:L.sha})});
  on('gh-saveas',()=>{const n=G.slug($('#gh-name').value);if(!n)return set({err:'Give the design a name.'});doSave(n,{isNew:true})});
  on('gh-force',()=>doSave(st.conflict.name,{force:true}));
  on('gh-theirs',()=>doOpen(st.conflict.name));
  const nm=$('#gh-name');if(nm){nm.oninput=()=>{st.newName=nm.value;const c=body.querySelector('code');if(c)c.textContent=`designs/${G.slug(nm.value)||'name'}/design.json`};nm.onkeydown=e=>{if(e.key==='Enter')$('#gh-saveas').click()}}
  const rs=$('#gh-repo');if(rs)rs.onchange=()=>{st.repo=rs.value;st.conflict=null;loadDesigns()};
  body.querySelectorAll('[data-gh-open]').forEach(b=>b.onclick=()=>doOpen(b.dataset.ghOpen));
}

async function loadRepos(force){
  if(!G.signedIn())return render();
  if(force)st.repos=null;
  set({err:'',msg:''});
  try{
    st.me=await G.user();
    const repos=await G.repos();
    const L=G.link();
    set({repos,repo:repos.some(r=>r.full===st.repo)?st.repo:(L&&repos.some(r=>r.full===L.repo)?L.repo:repos[0]?.full||null)});
    if(st.repo)loadDesigns();
  }catch(e){fail(e)}
}

async function loadDesigns(){
  set({designs:null});
  try{set({designs:await G.list(st.repo)})}catch(e){fail(e)}
}

async function doSave(name,opts){
  set({busy:'Saving',err:'',msg:''});
  try{
    const json=JSON.stringify(B.design,null,2)+'\n';
    const md=G.findingsMarkdown(E,B.design,name,APP,today());
    const r=await G.save(st.repo,name,json,md,opts);
    st.conflict=null;st.newName='';
    const m=r.unchanged?'No changes to save.':`Saved ${name} to ${st.repo}.`+(r.findingsError?` The findings file could not be updated: ${r.findingsError}`:'');
    set({busy:'',msg:m});
    loadDesigns();
    return {ok:true,msg:m};
  }catch(e){
    if(e.kind==='conflict')set({busy:'',conflict:{name},err:''});
    else fail(e);
    return {ok:false};
  }
}

// Save > Save to GitHub, and Ctrl+S. With a linked design and a live sign-in this saves straight
// away and says so in the status bar; anything that needs a decision opens the panel.
async function quickSave(){
  const L=G.link();
  if(!G.signedIn()||!L)return show(true);
  B.flash('Saving to GitHub\u2026');
  st.repo=L.repo;
  const r=await doSave(L.name,{expectSha:L.sha});
  if(r.ok)B.flash(r.msg);else show();
}

// The header button shows who is signed in.
function chip(){
  const b=$('#b-gh'),on=G.signedIn();
  b.textContent=on&&st.me?st.me.login:'GitHub';
  b.classList.toggle('on',on);
  b.title=on?(st.me?`Signed in to GitHub as ${st.me.login}`:'Signed in to GitHub'):'Save and open designs in your own GitHub repository';
}

async function doOpen(name){
  set({busy:'Opening',err:'',msg:''});
  try{
    const o=await G.open(st.repo,name);
    B.replace(o);
    st.conflict=null;
    set({busy:'',msg:`Opened ${name}. Ctrl+Z brings back what you had before.`});
  }catch(e){fail(e)}
}

function show(focusName){
  P.hidden=false;render();
  if(G.signedIn()&&st.repos===null)loadRepos().then(()=>focusName&&$('#gh-name')?.focus());
  else if(focusName)$('#gh-name')?.focus();
}
$('#b-gh').onclick=()=>show();
$('#b-ghopen').onclick=()=>show();
$('#b-ghsave').onclick=quickSave;
$('#b-ghsaveas').onclick=()=>show(true);
// Before the Save menu opens, name the linked design in its first item.
$('#b-savemenu').addEventListener('menuopen',()=>{
  const L=G.link(),linked=G.signedIn()&&L;
  $('#b-ghsave').textContent=linked?`Save to GitHub (${L.name})`:'Save to GitHub\u2026';
  $('#b-ghsaveas').hidden=!linked;
});
addEventListener('keydown',e=>{
  if((e.ctrlKey||e.metaKey)&&!e.altKey&&e.key.toLowerCase()==='s'){
    e.preventDefault();
    if(G.signedIn()&&G.link())quickSave();else globalThis.Menus.open('b-savemenu');
  }
});
$('#gh-close').onclick=()=>{P.hidden=true;st.msg='';st.err=''};
P.addEventListener('keydown',e=>{if(e.key==='Escape'){e.stopPropagation();P.hidden=true}});
P.addEventListener('click',e=>{if(e.target===P)P.hidden=true});

chip();
if(G.signedIn())G.user().then(u=>{st.me=u;chip()}).catch(()=>{});

// Coming back from GitHub (sign-in or app install): finish up and reopen the panel.
G.handleRedirect().then(r=>{
  if(!r)return;
  if(r==='signed-in'){st.msg='Signed in.';show()}
  else if(r==='installed'){st.msg=`${APP} has access. Pick the repository below.`;st.repos=null;show()}
  else if(r.startsWith('error:')){st.err=r.slice(6);show()}
});
})();
