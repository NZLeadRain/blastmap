/* Applies a saved light/dark choice before the page paints. Loaded in <head>. */
try{const t=localStorage.getItem('zonemap.theme');if(t==='light'||t==='dark')document.documentElement.dataset.theme=t}catch(e){}
