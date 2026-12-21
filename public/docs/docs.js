/* Fills the generated parts of the user guide from engine.js, so the docs always match the rules. */
(function(){
const E=window.Engine,APP=window.APP_NAME||'Network zones';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $=id=>document.getElementById(id);
const pill=v=>`<span class="pill p${v}">${E.SEV[v]}</span>`;
const sevOf=r=>pill(r.sev)+(r.minSev?' to '+pill(r.minSev):'');
const label=(list,id)=>(list.find(x=>x[0]===id)||[id,id])[1];

document.title=`${APP} user guide`;
document.querySelectorAll('[data-app]').forEach(e=>e.textContent=APP);
document.querySelectorAll('[data-stage]').forEach(e=>{const t=globalThis.APP_STAGE;if(t)e.textContent=t;else e.remove()});

$('purposes').textContent=E.PURPOSES.map(p=>p[1]).join(', ');
$('encs').textContent=E.ENC.map(p=>p[1]).join(', ');

$('sevs').innerHTML='<dl class="sevs">'+[3,2,1].map(v=>`<dt>${pill(v)}</dt><dd>${esc(E.SEV_MEANING[v])}</dd>`).join('')+'</dl>';

const refLine=r=>{const p=Object.entries(r.refs||{}).filter(([,v])=>v.length).map(([k,v])=>`<span class="fw">${esc(E.FRAMEWORKS[k])}</span> ${esc(v.join(', '))}`);return p.length?`<p class="refs">Related: ${p.join(' · ')}</p>`:''};
$('rule-list').innerHTML=E.CATS.map(c=>`<h3 id="cat-${c.id}">${esc(c.name)}</h3><p>${esc(c.blurb)}</p>`+
 E.RULES.filter(r=>r.cat===c.id).map(r=>`<article class="rule" id="r-${r.id}"><h4>${esc(r.name)}</h4>
 <p class="meta">${sevOf(r)}${r.waive?'<span class="tag">relaxed by policy</span>':''}<code>${r.id}</code></p><p>${esc(r.why)}</p>${refLine(r)}</article>`).join('')).join('');

const fws=Object.keys(E.FRAMEWORKS).filter(k=>k!=='other');
$('xref').innerHTML=`<thead><tr><th>Rule</th>${fws.map(k=>`<th>${esc(E.FRAMEWORKS[k])}</th>`).join('')}</tr></thead><tbody>`+
 E.RULES.map(r=>`<tr><td><a href="#r-${r.id}">${esc(r.name)}</a></td>${fws.map(k=>`<td>${esc((r.refs?.[k]||[]).join(', '))||'<span class="none">–</span>'}</td>`).join('')}</tr>`).join('')+'</tbody>';

$('svc-table').innerHTML='<thead><tr><th>Service</th><th>Port</th><th>Purpose</th><th>Encryption</th></tr></thead><tbody>'+
 E.SVC.map(s=>`<tr><td>${esc(s.n)}</td><td><code>${esc(E.ptxt(s))}</code></td><td>${s.any?'Any':esc(label(E.PURPOSES,s.purpose))}</td><td>${s.any?'–':esc(label(E.ENC,s.enc))}</td></tr>`).join('')+'</tbody>';

if(location.hash){const t=document.querySelector(location.hash);if(t)t.scrollIntoView()}
})();
