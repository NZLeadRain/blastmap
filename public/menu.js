/* Drop-down menus in the header. A button with aria-haspopup="menu" and aria-controls opens the
   [role=menu] it names; items are buttons with role="menuitem" whose own click handlers do the work.
   Keyboard: Enter, Space or Down opens; Up/Down/Home/End move; Esc closes; Tab leaves. */
(function(){
'use strict';
const buttons=[...document.querySelectorAll('[aria-haspopup="menu"]')];
const menuOf=b=>document.getElementById(b.getAttribute('aria-controls'));
const items=m=>[...m.querySelectorAll('[role=menuitem]')].filter(i=>!i.disabled&&!i.hidden);
const isOpen=b=>b.getAttribute('aria-expanded')==='true';
function close(b,focus){menuOf(b).hidden=true;b.setAttribute('aria-expanded','false');if(focus)b.focus()}
function closeAll(){for(const b of buttons)if(isOpen(b))close(b)}
function open(b,focusFirst){
  closeAll();
  b.dispatchEvent(new CustomEvent('menuopen'));   // lets other scripts refresh item labels first
  menuOf(b).hidden=false;b.setAttribute('aria-expanded','true');
  if(focusFirst)items(menuOf(b))[0]?.focus();
}
for(const b of buttons){
  const m=menuOf(b);
  b.addEventListener('click',()=>isOpen(b)?close(b):open(b,false));
  b.addEventListener('keydown',e=>{if(['ArrowDown','Enter',' '].includes(e.key)){e.preventDefault();open(b,true)}});
  // An item's own handler runs first (it is the target); then the menu closes.
  m.addEventListener('click',e=>{if(e.target.closest('[role=menuitem]'))close(b)});
  m.addEventListener('keydown',e=>{
    const l=items(m),i=l.indexOf(document.activeElement);
    if(e.key==='ArrowDown'){e.preventDefault();l[(i+1)%l.length]?.focus()}
    else if(e.key==='ArrowUp'){e.preventDefault();l[(i-1+l.length)%l.length]?.focus()}
    else if(e.key==='Home'){e.preventDefault();l[0]?.focus()}
    else if(e.key==='End'){e.preventDefault();l[l.length-1]?.focus()}
    else if(e.key==='Escape'){e.preventDefault();e.stopPropagation();close(b,true)}
    else if(e.key==='Tab')close(b);
  });
}
document.addEventListener('click',e=>{if(!e.target.closest('.menu'))closeAll()});
globalThis.Menus={open:id=>{const b=document.getElementById(id);if(b)open(b,true)},closeAll};
})();
