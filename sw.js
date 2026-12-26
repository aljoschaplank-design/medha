"use strict";
const scope=self.registration.scope;
const prefix='medha-shell:'+encodeURIComponent(scope)+':';
const version=prefix+'ef013e33c76a25a7';
const files={
 "DMSans_400Regular.woff": "731167cb938dc1755c9ebf49138fc42014962a4de8113b83d67e902f780c28bd",
 "DMSans_700Bold.woff": "acc54f382deed29a335d2df59b19a776c8875bb515767df243232ffe37ada357",
 "SpaceGrotesk_400Regular.woff": "2471523f82755f0a1770dccd1170b7cb765f416173e93b08fc5872a9a7e8fa45",
 "SpaceGrotesk_700Bold.woff": "49e612c88ff7002a70b724f9a12182cdd215e9af49624d78bf76a6753dd4d712",
 "app-c8248c811289.js": "c8248c811289af8a6a44cea227667b1611cbf0070fa48968573f9bcf7d621cbb",
 "bowl.webp": "513fde43bd87aa33f43bf2bf0640d2bca1a48d590ad17192b7326eed6f80d7fb",
 "desert.webp": "135c9b09af832a0fcd6d9d8d8b40fd3781691626c9aee6b083abdcfc3ddc32a6",
 "icon-180.png": "e530d43560f6c7bb4ef5c7c3edd110fc894614207a22644fc3dea639124dd9da",
 "icon-192.png": "16a6749c32970df002be15643aea8df5f05c98f1e4d4138727a65353b82187e0",
 "icon-512.png": "add930bb4ce5eecd25c26ac271ea343473aac0425093dd996fdca87df97f03e9",
 "icon-64.png": "a0cde9659c3b1fc8091eb44c02a3c5d032e4ca3324a0a8d369b2605081dc4eec",
 "index.html": "a7495a0ae5cb3db791f027c47a4337f847fd31938a3c06d930b6695344b4a764",
 "island.webp": "448ef2cca209d140d417a5f84d561f31307e00b37bc33c4ba5232b5c9b85e0c7",
 "manifest.webmanifest": "c01477304cde7f2ef63a800c4ac51d99a4c4771f43fbac584e4711ced833ce1e",
 "maskable-512.png": "d4e3fc837f7bf89bd2753e70644fe42c23eb33277aa7177e9b861bc4c3749681",
 "meal0.webp": "1773c6546409dc9d01cd4d7c79ed394f1a73dba315530f941c4fc4284444244b",
 "meal1.webp": "6597b4f90e4d2973ab0b1b599a8979d292d2257faa10753926f1fbd51fcb96f0",
 "meal10.webp": "56e22620362fe332d5f18622e73f8b84a71237c760688ad6b11dbcfc4a3b3c03",
 "meal11.webp": "2852c13071726e44c8a2fe744d9376ca7437464527870baf2423224275cccf2c",
 "meal12.webp": "e0c4bf95f7449b928ba9a8b136d0de07c063ffe684513d0fe512e3b9c6180c14",
 "meal13.webp": "a254904776b2e4ed3ca973398bc46010f425fff30ce5468c8cd79d5a9a1ca70f",
 "meal14.webp": "b862c05d55c59bf24510945d732470be38b77d57c3f2dc0394588576aea13b7d",
 "meal2.webp": "44cc51e215b0f44028ed45f699e0f8219371c690514db514c9782d97ea7d12cd",
 "meal3.webp": "60686eee454094e11c133948e7db6945600525cb140ec5a8d10d852824d06823",
 "meal5.webp": "606ddd22d364181772ac9db9d92ceed9698a812b55981460e9db81f578225c99",
 "meal6.webp": "b42909ddc7b8d2a6625762e93df3d254804f1c2142a95adda29c630946a3ce31",
 "meal7.webp": "f2ea0e9fe9de59b25e4579c4977ee99a3c1b8cc7f91cb7aadccbee2277296579",
 "meal8.webp": "6cd6528678a00e567bb6d613ab83d36f46a0e2f6f84a281bd3ddca6fb9755270",
 "meal9.webp": "04c4a0d0187f59ed5134bbcf57e32392efb97873f312c91fad789e832ed93bde",
 "night.webp": "ba709f5b88844bfcda09e2ad30153516cb3efb29157ffefc3cf3b5495b2becdd",
 "style-053088e3e56c.css": "053088e3e56cb4177f6d7bfa6f28da65142df5e9421faee1b3e8465a637c0626",
 "zen.webp": "bfd153c4d66ba3c831259449e63110a37b51ba3332697fc6219ca1f1af6f3ea7"
};
const urls=new Map(Object.keys(files).map(name=>[new URL(name,scope).href,files[name]]));
const indexURL=new URL('index.html',scope).href;
async function verified(url){
 const response=await fetch(url,{cache:'no-store',credentials:'omit',redirect:'error'});
 if(!response.ok)throw Error('HTTP '+response.status);
 const bytes=await response.clone().arrayBuffer();
 const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
 const hex=Array.from(digest,b=>b.toString(16).padStart(2,'0')).join('');
 if(hex!==urls.get(url))throw Error('Dateiversion stimmt nicht überein');
 return response
}
async function fromShell(cache,url){
 const hit=await cache.match(url);
 if(hit)return hit;
 const file=await verified(url);
 await cache.put(url,file.clone());
 return file
}
async function completeShell(){
 const cache=await caches.open(version);
 await Promise.all([...urls.keys()].map(url=>fromShell(cache,url)));
 return true
}
self.addEventListener('install',event=>event.waitUntil(completeShell()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 await Promise.all((await caches.keys()).filter(k=>k.startsWith(prefix)&&k!==version).map(k=>caches.delete(k)));
 await self.clients.claim()
})()));
self.addEventListener('message',event=>{
 if(event.data==='check'&&event.ports[0])event.waitUntil(completeShell().then(()=>event.ports[0].postMessage(true),()=>event.ports[0].postMessage(false)))
});
self.addEventListener('fetch',event=>{
 if(event.request.method!=='GET')return;
 const url=new URL(event.request.url);
 if(url.origin!==self.location.origin)return;
 url.hash='';url.search='';
 const target=url.href===scope?indexURL:url.href;
 if(!urls.has(target))return;
 event.respondWith(caches.open(version).then(cache=>fromShell(cache,target)).catch(()=>fetch(event.request)))
});

