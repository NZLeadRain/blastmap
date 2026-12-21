const t=new URLSearchParams(location.search).get('theme')||'light';document.documentElement.dataset.theme=t;
document.getElementById('a').src=`flat-${t}.png`;document.getElementById('b').src=`segmented-${t}.png`;
