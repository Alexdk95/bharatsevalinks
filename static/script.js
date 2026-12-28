/* Visibility-aware heartbeat: background tabs do no polling. */
(()=>{'use strict';
 let timer,inFlight=false;
 const ping=async()=>{
  if(document.hidden||!navigator.onLine||inFlight)return;
  inFlight=true;
  try{await fetch('/api/ping',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',credentials:'same-origin',signal:AbortSignal.timeout(6000)})}catch(_){}finally{inFlight=false}
 };
 const schedule=()=>{clearInterval(timer);if(!document.hidden){ping();timer=setInterval(ping,60000)}};
 document.addEventListener('visibilitychange',schedule);window.addEventListener('pageshow',schedule);window.addEventListener('pagehide',()=>clearInterval(timer));window.addEventListener('online',ping);schedule();
 document.addEventListener('click',e=>{const a=e.target.closest('a[href]');if(!a)return;const href=a.getAttribute('href')||'';if(/^https?:\/\//i.test(href)&&!a.hasAttribute('rel'))a.setAttribute('rel','noopener noreferrer')});
})();
