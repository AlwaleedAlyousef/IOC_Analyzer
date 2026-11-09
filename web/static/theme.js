/* Apply a local-only preference before the page is painted. */
(function(){
'use strict';
let saved=null;try{saved=localStorage.getItem('ioc-theme');}catch{}
const system=window.matchMedia&&window.matchMedia('(prefers-color-scheme: dark)').matches;
document.documentElement.dataset.theme=saved==='light'||saved==='dark'?saved:system?'dark':'light';
})();
