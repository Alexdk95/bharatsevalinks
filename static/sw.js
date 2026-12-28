/* Only cache the public shell. Never substitute HTML for a failed JS/CSS request. */
const CACHE='bharat-seva-shell-v5';
const ASSETS=['/static/style.css?v=stable-5','/static/mobile.css?v=stable-5','/static/features.js?v=stable-5','/static/script.js?v=stable-5','/static/manifest.webmanifest'];
self.addEventListener('install',event=>event.waitUntil(caches.open(CACHE).then(cache=>cache.addAll(ASSETS)).then(()=>self.skipWaiting())));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('bharat-seva-shell-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{
 const req=event.request,url=new URL(req.url);
 if(req.method!=='GET'||url.origin!==location.origin)return;
 if(ASSETS.includes(url.pathname+url.search)){
  event.respondWith(caches.open(CACHE).then(async cache=>{
   const cached=await cache.match(req);if(cached)return cached;
   const response=await fetch(req);if(response.ok)await cache.put(req,response.clone());return response;
  }));return;
 }
 if(req.mode==='navigate'&&url.pathname==='/'){
  event.respondWith(fetch(req).then(response=>{
   if(response.ok){const copy=response.clone();event.waitUntil(caches.open(CACHE).then(cache=>cache.put('/',copy)))}return response;
  }).catch(async()=>await caches.match('/')||new Response('आप ऑफलाइन हैं। कनेक्शन आने पर फिर कोशिश करें।',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}})));
 }
});
