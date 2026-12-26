"use strict";
const medhaScope=new URL('./',location.href).pathname;
const pwaFormat='MedhaProfile1';
let session=null,profileRecord,writeQueue=Promise.resolve(),queuedWrites=0,gateBusy=false,locking=false;
let offlineMessage='Offline-Dateien werden geprüft …',lastActivity=Date.now(),rescue=null;
function offlineStatus(msg){
 offlineMessage=msg;
 document.querySelectorAll('.offlineMessage').forEach(el=>el.textContent=msg)
}
async function installMedha(){
 if(!navigator.serviceWorker||!window.isSecureContext){offlineStatus('Offline-Installation benötigt HTTPS und Service Worker.');return}
 try{
 let reg;
 try{reg=await navigator.serviceWorker.register('./sw.js',{scope:'./',updateViaCache:'none'})}
 catch{
  reg=await navigator.serviceWorker.getRegistration('./');
  if(reg?.scope!==new URL('./',location.href).href||!reg.active)throw Error()
 }
 const status=async()=>{
  if(reg.waiting&&reg.active){offlineStatus('Update bereit · Alle Medha-Fenster schließen und erneut öffnen.');return}
  if(!reg.active)return;
 if(reg.active.state==='activating'){reg.active.addEventListener('statechange',status,{once:true});return}
 if(reg.active.state!=='activated')return;
  const channel=new MessageChannel();
  channel.port1.onmessage=e=>{
   if(reg.waiting)return;
   offlineStatus(e.data===true?'Offline bereit':'Download unvollständig · Online erneut öffnen.');
   channel.port1.close()
  };
  reg.active.postMessage('check', [channel.port2])
 };
 const watch=()=>{
  const worker=reg.installing||reg.waiting;
  if(!worker)return;
  worker.addEventListener('statechange',()=>{
   if(worker.state==='redundant'&&!reg.active)offlineStatus('Offline-Download fehlgeschlagen · Dateien und Verbindung prüfen.');
   else status()
  })
 };
 reg.addEventListener('updatefound',watch);watch();
 navigator.serviceWorker.ready.then(status);
 if(!reg.active&&!reg.installing&&!reg.waiting)offlineStatus('Offline-Download fehlgeschlagen · Online erneut öffnen.');
 navigator.serviceWorker.addEventListener('controllerchange',status);
 await status()
 }catch{offlineStatus('Offline-Modus nicht verfügbar · HTTPS, Speicher und sw.js prüfen.')}
}
async function persistProfile(){
 try{
 if(!navigator.storage?.persist)throw Error();
 const ok=await navigator.storage.persist();
 toast(ok?'Dauerhafter Speicher gewährt. Backups bleiben wichtig.':'Browser hat den Speicherschutz nicht gewährt. Bitte sichere deine Daten regelmäßig.')
 }catch{toast('Dieser Browser verwaltet den Speicher selbst. Bitte regelmäßig sichern.')}
}
const profileAAD=()=>new TextEncoder().encode(pwaFormat);
async function sealProfile(json,s){
 const iv=vaultRandom(12);
 const bytes=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:profileAAD()},s.key,new TextEncoder().encode(json));
 return {format:pwaFormat,salt:encodeVault(s.salt),iv:encodeVault(iv),data:encodeVault(new Uint8Array(bytes))}
}
async function readProfile(record,pass){
 if(record?.format!==pwaFormat||typeof record.data!=='string'||record.salt?.length!==24||record.iv?.length!==16)throw Error();
 const salt=decodeVault(record.salt),iv=decodeVault(record.iv);
 if(salt.length!==16||iv.length!==12)throw Error();
 const key=await vaultKey(pass,salt);
 const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:profileAAD()},key,decodeVault(record.data));
 const data=JSON.parse(new TextDecoder().decode(bytes));
 if(!checkData(data))throw Error();
 return {data:upgrade(data),key,salt}
}
function storageStatus(){
 const el=$('#storageWarning');
 el.hidden=persistent&&!queuedWrites;
 el.innerHTML=persistent?'Speichert …':'Änderungen nicht gespeichert. '+btn('export','Jetzt sichern','link')+' '+btn('lockProfile','Sperren','link');
 el.classList.toggle('saving',persistent);
}
function scheduleWrite(json){
 const s=session;
 if(!s)return;
 queuedWrites++;storageStatus();
 writeQueue=writeQueue.then(async()=>{
  let next;
  try{
   next=await sealProfile(json,s);
   await vaultRecord(next,profileRecord,'profile');
   profileRecord=next;persistent=true;rescue=null
  }catch{
   persistent=false;
   rescue=next||null;
   toast('Speicher voll oder anderes Fenster geändert. Sichere deinen Stand vor dem Schließen.')
  }finally{queuedWrites--;storageStatus()}
 });
 return writeQueue
}
async function exportData(){
 try{
 const record=await sealProfile(JSON.stringify(db),session);
 vaultDownload(JSON.stringify(record),'Medha-'+today+'.medhabackup','application/octet-stream');
 toast('Download angefordert · Prüfe deine Dateien.')
 }catch{toast('Sicherung fehlgeschlagen. Medha geöffnet lassen und erneut versuchen.')}
}
function restoreDialog(){
 imported=null;
 modal('Sicherung einlesen',form('restoreData',
 '<label>Medha-Sicherung oder bisherige JSON-Datei<input required type="file" name="backup" accept=".medhabackup,.json,application/json,application/octet-stream"></label>'+
 field('pass','Passwort der Sicherung','','password','autocomplete="off"')+
 '<small>Bei alten JSON-Dateien leer lassen. Verwende nur eigene Sicherungen. Deine Daten werden nach Bestätigung mit dem aktuellen App-Passwort gespeichert. Der Dokumententresor bleibt unverändert.</small>','Datei prüfen'))
}
async function restoreData(f,v){
 const s=session;
 try{
 if(!v.backup?.size)throw Error();
 const raw=JSON.parse(await v.backup.text());
 const data=raw.format===pwaFormat?(await readProfile(raw,v.pass)).data:raw;
 if(!checkData(data)||!checkData(upgrade(clone(data))))throw Error();
 if(s!==session||!dialog.open||f.isConnected===false)return;
 imported=data;
 confirmOp('Daten ersetzen?', 'Die Sicherung für '+data.name+' ersetzt deine aktuellen App-Daten auf diesem Gerät. Sichere vorher den aktuellen Stand.','doImport','Ersetzen')
 }catch{if(s===session)toast('Datei oder Passwort ungültig. Deine Daten bleiben unverändert.')}
}
function privateSettings(){
 return '<h3>Privatsphäre & Offline-Modus</h3><p class="offlineMessage">'+esc(offlineMessage)+'</p><small>Lokales Profil · Keine Synchronisierung. Nach 15 Minuten ohne Bedienung wird Medha gesperrt. Offene Eingaben vorher speichern.</small>'+
 menu([['lockProfile','CircleCheck','Jetzt sperren'],...(navigator.storage?.persist?[['persistProfile','Archive','Speicherschutz anfragen']]:[])])+
 '<h3>Meine Daten</h3><small>Das Backup ist mit deinem App-Passwort verschlüsselt. Sichere Dokumente zusätzlich im Tresor. Browserdaten können gelöscht werden.</small>'+
 menu([['export','Download','Verschlüsselte Sicherung'],['import','Upload','Sicherung importieren','Auch für bisherige JSON-Dateien'],...([...groups,'workouts','timeLogs'].some(t=>db[t].some(x=>x.demo))?[['removeDemo','Trash2','Beispieldaten entfernen']]:[])])
}
function showGate(error=''){
 const create=!profileRecord&&!rescue;
 document.body.classList.toggle('gated',true);
 document.body.dataset.scene='3';
 for(const c of ['wallActive','wallDark','compactHome','inner'])document.body.classList.toggle(c,false);
 $('header').innerHTML='';
 main.innerHTML=`<section class="gateway"><div class="gateCard">
 <div class="gateIdentity"><img alt="" width="58" height="58" src="./icon-180.png"><div><h1>Medha</h1><span>${create?'Dein privater Bereich':'Profil gesperrt'}</span></div></div>
 ${error?'<p role="alert">'+esc(error)+'</p>':`<form id="gateForm">
 ${create?field('username','Dein Name','','text','required maxlength="28" autocomplete="given-name"'):''}
 ${field('pass',create?'App-Passwort · mindestens 12 Zeichen':'App-Passwort','','password',create?'required minlength="12" autocomplete="new-password"':'required autocomplete="current-password"')}
 ${create?field('repeat','Passwort wiederholen','','password','required autocomplete="new-password"'):''}
 <small>${create?'Deine Einträge bleiben verschlüsselt auf diesem Gerät. Bewahre das Passwort sicher auf. Es lässt sich nicht zurücksetzen. Bestehende Daten kannst du danach im Profil importieren.':rescue?'Ungesicherte Änderungen · Nach dem Entsperren sofort ein Backup erstellen.':'Deine Daten werden auf diesem Gerät entschlüsselt.'}</small>
 <p id="gateError" role="alert"></p>
 <button type="submit" class="primary">${create?'Profil einrichten':'Entsperren'} ${icon('ChevronRight',18)}</button>
 </form>`}
 <div class="offlineMessage" role="status">${esc(offlineMessage)}</div>
 </div></section>`
}
async function openProfile(f){
 if(gateBusy||db||locking)return;
 const v=Object.fromEntries(new FormData(f)),create=!profileRecord&&!rescue;
 const err=$('#gateError'),button=f.querySelector('button');
 err.textContent='';
 if(create&&(!v.username.trim()||v.pass.trim().length<12||v.pass!==v.repeat)){err.textContent='Namen und zwei gleiche Passwörter mit mindestens 12 Zeichen eingeben.';return}
 gateBusy=true;button.disabled=true;
 try{
 let data;
 if(create){
  const salt=vaultRandom(16),key=await vaultKey(v.pass,salt);
  data=emptyDb();data.name=v.username.trim();data.recipe=demo().recipe.map(({demo,...recipe})=>recipe);
  if(!checkData(data))throw Error();
  const next=await sealProfile(JSON.stringify(data),{salt,key});
  await vaultRecord(next,undefined,'profile');
  profileRecord=next;session={key,salt}
 }else{
  const current=rescue||await vaultRecord(null,null,'profile');
  const opened=await readProfile(current,v.pass);
  if(!rescue)profileRecord=current;
  session={key:opened.key,salt:opened.salt};data=opened.data
 }
 f.reset();db=data;lastSaved=JSON.stringify(db);lastActivity=Date.now();
 document.body.classList.toggle('gated',false);
 page=prefersWall()?'wall':'home';
 render();storageStatus();scrollTo(0,0)
 }catch{
  session=null;db=undefined;
  err.textContent=create?'Einrichtung fehlgeschlagen. Speicher prüfen und Seite neu laden.':'Passwort oder gespeicherte Daten ungültig. Deine Einträge wurden nicht überschrieben.'
 }finally{gateBusy=false;button.disabled=false}
}
async function lockProfile(){
 if(!db||locking)return;
 locking=true;
 document.body.classList.toggle('locking',true);
 if(document.fullscreenElement)document.exitFullscreen?.();
 lockVault(false);dialog.close();dialog.innerHTML='';
 await writeQueue;
 if(!persistent&&!rescue){
  try{rescue=await sealProfile(JSON.stringify(db),session)}
  catch{document.body.classList.toggle('locking',false);locking=false;toast('Sperren fehlgeschlagen. Bitte sichere zuerst deine Daten.');return}
 }
 session=null;db=undefined;lastSaved='';undoStack.length=0;imported=null;draft=null;
 page='home';$('#storageWarning').hidden=true;$('#toast').textContent='';
 showGate();locking=false;
 document.body.classList.toggle('locking',false);
 scrollTo(0,0)
}
function checkIdle(active=false){
 if(!db||locking)return;
 if(Date.now()-lastActivity>=900000){lockProfile();return}
 if(active===true)lastActivity=Date.now()
}
async function startMedha(){
 installMedha();
 if(!window.isSecureContext||!vaultReady()){showGate('Öffne die HTTPS-Adresse von Medha mit aktiviertem Browserspeicher. Eine lokale Dateivorschau reicht nicht aus.');return}
 try{
 profileRecord=await vaultRecord(null,null,'profile');
 showGate()
 }catch{showGate('Der Gerätespeicher ist nicht verfügbar. Prüfe die Browser-Einstellungen und lade Medha neu.')}
}
for(const ev of ['pointerdown','keydown','input','wheel','touchmove'])document.addEventListener(ev,()=>checkIdle(true),{passive:true,capture:true});
setInterval(checkIdle,10000);
function privacyScreen(){
 document.body.classList.toggle('obscured',!!document.hidden&&!!db);
 if(!document.hidden)checkIdle()
}
document.addEventListener('visibilitychange',privacyScreen);
window.addEventListener('pagehide',()=>{if(db)document.body.classList.toggle('obscured',true)});
window.addEventListener('pageshow',privacyScreen);

window.addEventListener('beforeunload',e=>{if(queuedWrites||!persistent){e.preventDefault();e.returnValue=''}});


;
const paths={"House":"<path d=\"M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8\"/><path d=\"M3 10a2 2 0 0 1 .709-1.528l7-6a2 2 0 0 1 2.582 0l7 6A2 2 0 0 1 21 10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z\"/>","LayoutGrid":"<rect width=\"7\" height=\"7\" x=\"3\" y=\"3\" rx=\"1\"/><rect width=\"7\" height=\"7\" x=\"14\" y=\"3\" rx=\"1\"/><rect width=\"7\" height=\"7\" x=\"14\" y=\"14\" rx=\"1\"/><rect width=\"7\" height=\"7\" x=\"3\" y=\"14\" rx=\"1\"/>","CalendarDays":"<path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M3 10h18\"/><path d=\"M8 14h.01\"/><path d=\"M12 14h.01\"/><path d=\"M16 14h.01\"/><path d=\"M8 18h.01\"/><path d=\"M12 18h.01\"/><path d=\"M16 18h.01\"/>","CalendarPlus":"<path d=\"M16 19h6\"/><path d=\"M16 2v4\"/><path d=\"M19 16v6\"/><path d=\"M21 12.598V6a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h8.5\"/><path d=\"M3 10h18\"/><path d=\"M8 2v4\"/>","CalendarClock":"<path d=\"M16 14v2.2l1.6 1\"/><path d=\"M16 2v4\"/><path d=\"M21 7.5V6a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h3.5\"/><path d=\"M3 10h5\"/><path d=\"M8 2v4\"/><circle cx=\"16\" cy=\"16\" r=\"6\"/>","ListChecks":"<path d=\"M13 5h8\"/><path d=\"M13 12h8\"/><path d=\"M13 19h8\"/><path d=\"m3 17 2 2 4-4\"/><path d=\"m3 7 2 2 4-4\"/>","CheckCheck":"<path d=\"M18 6 7 17l-5-5\"/><path d=\"m22 10-7.5 7.5L13 16\"/>","Check":"<path d=\"M20 6 9 17l-5-5\"/>","CircleCheck":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"m9 12 2 2 4-4\"/>","CircleDot":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><circle cx=\"12\" cy=\"12\" r=\"1\"/>","CookingPot":"<path d=\"M2 12h20\"/><path d=\"M20 12v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8\"/><path d=\"m4 8 16-4\"/><path d=\"m8.86 6.78-.45-1.81a2 2 0 0 1 1.45-2.43l1.94-.48a2 2 0 0 1 2.43 1.46l.45 1.8\"/>","ChefHat":"<path d=\"M17 21a1 1 0 0 0 1-1v-5.35c0-.457.316-.844.727-1.041a4 4 0 0 0-2.134-7.589 5 5 0 0 0-9.186 0 4 4 0 0 0-2.134 7.588c.411.198.727.585.727 1.041V20a1 1 0 0 0 1 1Z\"/><path d=\"M6 17h12\"/>","ShoppingCart":"<circle cx=\"8\" cy=\"21\" r=\"1\"/><circle cx=\"19\" cy=\"21\" r=\"1\"/><path d=\"M2.05 2.05h2l2.66 12.42a2 2 0 0 0 2 1.58h9.78a2 2 0 0 0 1.95-1.57l1.65-7.43H5.12\"/>","ShoppingBasket":"<path d=\"m15 11-1 9\"/><path d=\"m19 11-4-7\"/><path d=\"M2 11h20\"/><path d=\"m3.5 11 1.6 7.4a2 2 0 0 0 2 1.6h9.8a2 2 0 0 0 2-1.6l1.7-7.4\"/><path d=\"M4.5 15.5h15\"/><path d=\"m5 11 4-7\"/><path d=\"m9 11 1 9\"/>","Refrigerator":"<path d=\"M5 6a4 4 0 0 1 4-4h6a4 4 0 0 1 4 4v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6Z\"/><path d=\"M5 10h14\"/><path d=\"M15 7v6\"/>","PackageOpen":"<path d=\"M12 22v-9\"/><path d=\"M15.17 2.21a1.67 1.67 0 0 1 1.63 0L21 4.57a1.93 1.93 0 0 1 0 3.36L8.82 14.79a1.655 1.655 0 0 1-1.64 0L3 12.43a1.93 1.93 0 0 1 0-3.36z\"/><path d=\"M20 13v3.87a2.06 2.06 0 0 1-1.11 1.83l-6 3.08a1.93 1.93 0 0 1-1.78 0l-6-3.08A2.06 2.06 0 0 1 4 16.87V13\"/><path d=\"M21 12.43a1.93 1.93 0 0 0 0-3.36L8.83 2.2a1.64 1.64 0 0 0-1.63 0L3 4.57a1.93 1.93 0 0 0 0 3.36l12.18 6.86a1.636 1.636 0 0 0 1.63 0z\"/>","Package":"<path d=\"M11 21.73a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73z\"/><path d=\"M12 22V12\"/><polyline points=\"3.29 7 12 12 20.71 7\"/><path d=\"m7.5 4.27 9 5.15\"/>","Boxes":"<path d=\"M2.97 12.92A2 2 0 0 0 2 14.63v3.24a2 2 0 0 0 .97 1.71l3 1.8a2 2 0 0 0 2.06 0L12 19v-5.5l-5-3-4.03 2.42Z\"/><path d=\"m7 16.5-4.74-2.85\"/><path d=\"m7 16.5 5-3\"/><path d=\"M7 16.5v5.17\"/><path d=\"M12 13.5V19l3.97 2.38a2 2 0 0 0 2.06 0l3-1.8a2 2 0 0 0 .97-1.71v-3.24a2 2 0 0 0-.97-1.71L17 10.5l-5 3Z\"/><path d=\"m17 16.5-5-3\"/><path d=\"m17 16.5 4.74-2.85\"/><path d=\"M17 16.5v5.17\"/><path d=\"M7.97 4.42A2 2 0 0 0 7 6.13v4.37l5 3 5-3V6.13a2 2 0 0 0-.97-1.71l-3-1.8a2 2 0 0 0-2.06 0l-3 1.8Z\"/><path d=\"M12 8 7.26 5.15\"/><path d=\"m12 8 4.74-2.85\"/><path d=\"M12 13.5V8\"/>","Carrot":"<path d=\"M2.27 21.7s9.87-3.5 12.73-6.36a4.5 4.5 0 0 0-6.36-6.37C5.77 11.84 2.27 21.7 2.27 21.7zM8.64 14l-2.05-2.04M15.34 15l-2.46-2.46\"/><path d=\"M22 9s-1.33-2-3.5-2C16.86 7 15 9 15 9s1.33 2 3.5 2S22 9 22 9z\"/><path d=\"M15 2s-2 1.33-2 3.5S15 9 15 9s2-1.84 2-3.5C17 3.33 15 2 15 2z\"/>","Apple":"<path d=\"M12 6.528V3a1 1 0 0 1 1-1h0\"/><path d=\"M18.237 21A15 15 0 0 0 22 11a6 6 0 0 0-10-4.472A6 6 0 0 0 2 11a15.1 15.1 0 0 0 3.763 10 3 3 0 0 0 3.648.648 5.5 5.5 0 0 1 5.178 0A3 3 0 0 0 18.237 21\"/>","Milk":"<path d=\"M8 2h8\"/><path d=\"M9 2v2.789a4 4 0 0 1-.672 2.219l-.656.984A4 4 0 0 0 7 10.212V20a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2v-9.789a4 4 0 0 0-.672-2.219l-.656-.984A4 4 0 0 1 15 4.788V2\"/><path d=\"M7 15a6.472 6.472 0 0 1 5 0 6.47 6.47 0 0 0 5 0\"/>","Wheat":"<path d=\"M2 22 16 8\"/><path d=\"M3.47 12.53 5 11l1.53 1.53a3.5 3.5 0 0 1 0 4.94L5 19l-1.53-1.53a3.5 3.5 0 0 1 0-4.94Z\"/><path d=\"M7.47 8.53 9 7l1.53 1.53a3.5 3.5 0 0 1 0 4.94L9 15l-1.53-1.53a3.5 3.5 0 0 1 0-4.94Z\"/><path d=\"M11.47 4.53 13 3l1.53 1.53a3.5 3.5 0 0 1 0 4.94L13 11l-1.53-1.53a3.5 3.5 0 0 1 0-4.94Z\"/><path d=\"M20 2h2v2a4 4 0 0 1-4 4h-2V6a4 4 0 0 1 4-4Z\"/><path d=\"M11.47 17.47 13 19l-1.53 1.53a3.5 3.5 0 0 1-4.94 0L5 19l1.53-1.53a3.5 3.5 0 0 1 4.94 0Z\"/><path d=\"M15.47 13.47 17 15l-1.53 1.53a3.5 3.5 0 0 1-4.94 0L9 15l1.53-1.53a3.5 3.5 0 0 1 4.94 0Z\"/><path d=\"M19.47 9.47 21 11l-1.53 1.53a3.5 3.5 0 0 1-4.94 0L13 11l1.53-1.53a3.5 3.5 0 0 1 4.94 0Z\"/>","Beef":"<path d=\"M16.4 13.7A6.5 6.5 0 1 0 6.28 6.6c-1.1 3.13-.78 3.9-3.18 6.08A3 3 0 0 0 5 18c4 0 8.4-1.8 11.4-4.3\"/><path d=\"m18.5 6 2.19 4.5a6.48 6.48 0 0 1-2.29 7.2C15.4 20.2 11 22 7 22a3 3 0 0 1-2.68-1.66L2.4 16.5\"/><circle cx=\"12.5\" cy=\"8.5\" r=\"2.5\"/>","Egg":"<path d=\"M12 2C8 2 4 8 4 14a8 8 0 0 0 16 0c0-6-4-12-8-12\"/>","Leaf":"<path d=\"M11 20A7 7 0 0 1 9.8 6.1C15.5 5 17 4.48 19 2c1 2 2 4.18 2 8 0 5.5-4.78 10-10 10Z\"/><path d=\"M2 21c0-3 1.85-5.36 5.08-6C9.5 14.52 12 13 13 12\"/>","Fish":"<path d=\"M6.5 12c.94-3.46 4.94-6 8.5-6 3.56 0 6.06 2.54 7 6-.94 3.47-3.44 6-7 6s-7.56-2.53-8.5-6Z\"/><path d=\"M18 12v.5\"/><path d=\"M16 17.93a9.77 9.77 0 0 1 0-11.86\"/><path d=\"M7 10.67C7 8 5.58 5.97 2.73 5.5c-1 1.5-1 5 .23 6.5-1.24 1.5-1.24 5-.23 6.5C5.58 18.03 7 16 7 13.33\"/><path d=\"M10.46 7.26C10.2 5.88 9.17 4.24 8 3h5.8a2 2 0 0 1 1.98 1.67l.23 1.4\"/><path d=\"m16.01 17.93-.23 1.4A2 2 0 0 1 13.8 21H9.5a5.96 5.96 0 0 0 1.49-3.98\"/>","Snowflake":"<path d=\"m10 20-1.25-2.5L6 18\"/><path d=\"M10 4 8.75 6.5 6 6\"/><path d=\"m14 20 1.25-2.5L18 18\"/><path d=\"m14 4 1.25 2.5L18 6\"/><path d=\"m17 21-3-6h-4\"/><path d=\"m17 3-3 6 1.5 3\"/><path d=\"M2 12h6.5L10 9\"/><path d=\"m20 10-1.5 2 1.5 2\"/><path d=\"M22 12h-6.5L14 15\"/><path d=\"m4 10 1.5 2L4 14\"/><path d=\"m7 21 3-6-1.5-3\"/><path d=\"m7 3 3 6h4\"/>","CupSoda":"<path d=\"m6 8 1.75 12.28a2 2 0 0 0 2 1.72h4.54a2 2 0 0 0 2-1.72L18 8\"/><path d=\"M5 8h14\"/><path d=\"M7 15a6.47 6.47 0 0 1 5 0 6.47 6.47 0 0 0 5 0\"/><path d=\"m12 8 1-6h2\"/>","BottleWine":"<path d=\"M10 3a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v2a6 6 0 0 0 1.2 3.6l.6.8A6 6 0 0 1 17 13v8a1 1 0 0 1-1 1H8a1 1 0 0 1-1-1v-8a6 6 0 0 1 1.2-3.6l.6-.8A6 6 0 0 0 10 5z\"/><path d=\"M17 13h-4a1 1 0 0 0-1 1v3a1 1 0 0 0 1 1h4\"/>","Croissant":"<path d=\"M10.2 18H4.774a1.5 1.5 0 0 1-1.352-.97 11 11 0 0 1 .132-6.487\"/><path d=\"M18 10.2V4.774a1.5 1.5 0 0 0-.97-1.352 11 11 0 0 0-6.486.132\"/><path d=\"M18 5a4 3 0 0 1 4 3 2 2 0 0 1-2 2 10 10 0 0 0-5.139 1.42\"/><path d=\"M5 18a3 4 0 0 0 3 4 2 2 0 0 0 2-2 10 10 0 0 1 1.42-5.14\"/><path d=\"M8.709 2.554a10 10 0 0 0-6.155 6.155 1.5 1.5 0 0 0 .676 1.626l9.807 5.42a2 2 0 0 0 2.718-2.718l-5.42-9.807a1.5 1.5 0 0 0-1.626-.676\"/>","Cherry":"<path d=\"M2 17a5 5 0 0 0 10 0c0-2.76-2.5-5-5-3-2.5-2-5 .24-5 3Z\"/><path d=\"M12 17a5 5 0 0 0 10 0c0-2.76-2.5-5-5-3-2.5-2-5 .24-5 3Z\"/><path d=\"M7 14c3.22-2.91 4.29-8.75 5-12 1.66 2.38 4.94 9 5 12\"/><path d=\"M22 9c-4.29 0-7.14-2.33-10-7 5.71 0 10 4.67 10 7Z\"/>","Salad":"<path d=\"M7 21h10\"/><path d=\"M12 21a9 9 0 0 0 9-9H3a9 9 0 0 0 9 9Z\"/><path d=\"M11.38 12a2.4 2.4 0 0 1-.4-4.77 2.4 2.4 0 0 1 3.2-2.77 2.4 2.4 0 0 1 3.47-.63 2.4 2.4 0 0 1 3.37 3.37 2.4 2.4 0 0 1-1.1 3.7 2.51 2.51 0 0 1 .03 1.1\"/><path d=\"m13 12 4-4\"/><path d=\"M10.9 7.25A3.99 3.99 0 0 0 4 10c0 .73.2 1.41.54 2\"/>","Wallet":"<path d=\"M19 7V4a1 1 0 0 0-1-1H5a2 2 0 0 0 0 4h15a1 1 0 0 1 1 1v4h-3a2 2 0 0 0 0 4h3a1 1 0 0 0 1-1v-2a1 1 0 0 0-1-1\"/><path d=\"M3 5v14a2 2 0 0 0 2 2h15a1 1 0 0 0 1-1v-4\"/>","WalletCards":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\"/><path d=\"M3 9a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2\"/><path d=\"M3 11h3c.8 0 1.6.3 2.1.9l1.1.9c1.6 1.6 4.1 1.6 5.7 0l1.1-.9c.5-.5 1.3-.9 2.1-.9H21\"/>","ChartNoAxesCombined":"<path d=\"M12 16v5\"/><path d=\"M16 14v7\"/><path d=\"M20 10v11\"/><path d=\"m22 3-8.646 8.646a.5.5 0 0 1-.708 0L9.354 8.354a.5.5 0 0 0-.707 0L2 15\"/><path d=\"M4 18v3\"/><path d=\"M8 14v7\"/>","NotebookPen":"<path d=\"M13.4 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-7.4\"/><path d=\"M2 6h4\"/><path d=\"M2 10h4\"/><path d=\"M2 14h4\"/><path d=\"M2 18h4\"/><path d=\"M21.378 5.626a1 1 0 1 0-3.004-3.004l-5.01 5.012a2 2 0 0 0-.506.854l-.837 2.87a.5.5 0 0 0 .62.62l2.87-.837a2 2 0 0 0 .854-.506z\"/>","NotebookText":"<path d=\"M2 6h4\"/><path d=\"M2 10h4\"/><path d=\"M2 14h4\"/><path d=\"M2 18h4\"/><rect width=\"16\" height=\"20\" x=\"4\" y=\"2\" rx=\"2\"/><path d=\"M9.5 8h5\"/><path d=\"M9.5 12H16\"/><path d=\"M9.5 16H14\"/>","StickyNote":"<path d=\"M21 9a2.4 2.4 0 0 0-.706-1.706l-3.588-3.588A2.4 2.4 0 0 0 15 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2z\"/><path d=\"M15 3v5a1 1 0 0 0 1 1h5\"/>","Search":"<path d=\"m21 21-4.34-4.34\"/><circle cx=\"11\" cy=\"11\" r=\"8\"/>","Bell":"<path d=\"M10.268 21a2 2 0 0 0 3.464 0\"/><path d=\"M3.262 15.326A1 1 0 0 0 4 17h16a1 1 0 0 0 .74-1.673C19.41 13.956 18 12.499 18 8A6 6 0 0 0 6 8c0 4.499-1.411 5.956-2.738 7.326\"/>","Settings":"<path d=\"M9.671 4.136a2.34 2.34 0 0 1 4.659 0 2.34 2.34 0 0 0 3.319 1.915 2.34 2.34 0 0 1 2.33 4.033 2.34 2.34 0 0 0 0 3.831 2.34 2.34 0 0 1-2.33 4.033 2.34 2.34 0 0 0-3.319 1.915 2.34 2.34 0 0 1-4.659 0 2.34 2.34 0 0 0-3.32-1.915 2.34 2.34 0 0 1-2.33-4.033 2.34 2.34 0 0 0 0-3.831A2.34 2.34 0 0 1 6.35 6.051a2.34 2.34 0 0 0 3.319-1.915\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>","Settings2":"<path d=\"M14 17H5\"/><path d=\"M19 7h-9\"/><circle cx=\"17\" cy=\"17\" r=\"3\"/><circle cx=\"7\" cy=\"7\" r=\"3\"/>","SlidersHorizontal":"<path d=\"M10 5H3\"/><path d=\"M12 19H3\"/><path d=\"M14 3v4\"/><path d=\"M16 17v4\"/><path d=\"M21 12h-9\"/><path d=\"M21 19h-5\"/><path d=\"M21 5h-7\"/><path d=\"M8 10v4\"/><path d=\"M8 12H3\"/>","Plus":"<path d=\"M5 12h14\"/><path d=\"M12 5v14\"/>","Minus":"<path d=\"M5 12h14\"/>","ChevronLeft":"<path d=\"m15 18-6-6 6-6\"/>","ChevronDown":"<path d=\"m6 9 6 6 6-6\"/>","ChevronRight":"<path d=\"m9 18 6-6-6-6\"/>","X":"<path d=\"M18 6 6 18\"/><path d=\"m6 6 12 12\"/>","Ellipsis":"<circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/><circle cx=\"5\" cy=\"12\" r=\"1\"/>","Pencil":"<path d=\"M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z\"/><path d=\"m15 5 4 4\"/>","Trash2":"<path d=\"M10 11v6\"/><path d=\"M14 11v6\"/><path d=\"M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6\"/><path d=\"M3 6h18\"/><path d=\"M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2\"/>","Timer":"<line x1=\"10\" x2=\"14\" y1=\"2\" y2=\"2\"/><line x1=\"12\" x2=\"15\" y1=\"14\" y2=\"11\"/><circle cx=\"12\" cy=\"14\" r=\"8\"/>","RotateCcw":"<path d=\"M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8\"/><path d=\"M3 3v5h5\"/>","Repeat2":"<path d=\"m2 9 3-3 3 3\"/><path d=\"M13 18H7a2 2 0 0 1-2-2V6\"/><path d=\"m22 15-3 3-3-3\"/><path d=\"M11 6h6a2 2 0 0 1 2 2v10\"/>","Flag":"<path d=\"M4 22V4a1 1 0 0 1 .4-.8A6 6 0 0 1 8 2c3 0 5 2 7.333 2q2 0 3.067-.8A1 1 0 0 1 20 4v10a1 1 0 0 1-.4.8A6 6 0 0 1 16 16c-3 0-5-2-8-2a6 6 0 0 0-4 1.528\"/>","MapPin":"<path d=\"M20 10c0 4.993-5.539 10.193-7.399 11.799a1 1 0 0 1-1.202 0C9.539 20.193 4 14.993 4 10a8 8 0 0 1 16 0\"/><circle cx=\"12\" cy=\"10\" r=\"3\"/>","Clock":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 6v6l4 2\"/>","Clock3":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 6v6h4\"/>","AlarmClock":"<circle cx=\"12\" cy=\"13\" r=\"8\"/><path d=\"M12 9v4l2 2\"/><path d=\"M5 3 2 6\"/><path d=\"m22 6-3-3\"/><path d=\"M6.38 18.7 4 21\"/><path d=\"M17.64 18.67 20 21\"/>","Sun":"<circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 2v2\"/><path d=\"M12 20v2\"/><path d=\"m4.93 4.93 1.41 1.41\"/><path d=\"m17.66 17.66 1.41 1.41\"/><path d=\"M2 12h2\"/><path d=\"M20 12h2\"/><path d=\"m6.34 17.66-1.41 1.41\"/><path d=\"m19.07 4.93-1.41 1.41\"/>","Moon":"<path d=\"M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401\"/>","SunMoon":"<path d=\"M12 2v2\"/><path d=\"M14.837 16.385a6 6 0 1 1-7.223-7.222c.624-.147.97.66.715 1.248a4 4 0 0 0 5.26 5.259c.589-.255 1.396.09 1.248.715\"/><path d=\"M16 12a4 4 0 0 0-4-4\"/><path d=\"m19 5-1.256 1.256\"/><path d=\"M20 12h2\"/>","Sunrise":"<path d=\"M12 2v8\"/><path d=\"m4.93 10.93 1.41 1.41\"/><path d=\"M2 18h2\"/><path d=\"M20 18h2\"/><path d=\"m19.07 10.93-1.41 1.41\"/><path d=\"M22 22H2\"/><path d=\"m8 6 4-4 4 4\"/><path d=\"M16 18a4 4 0 0 0-8 0\"/>","Image":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\" ry=\"2\"/><circle cx=\"9\" cy=\"9\" r=\"2\"/><path d=\"m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21\"/>","Play":"<path d=\"M5 5a2 2 0 0 1 3.008-1.728l11.997 6.998a2 2 0 0 1 .003 3.458l-12 7A2 2 0 0 1 5 19z\"/>","Pause":"<rect x=\"14\" y=\"3\" width=\"5\" height=\"18\" rx=\"1\"/><rect x=\"5\" y=\"3\" width=\"5\" height=\"18\" rx=\"1\"/>","RotateCw":"<path d=\"M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8\"/><path d=\"M21 3v5h-5\"/>","CircleHelp":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3\"/><path d=\"M12 17h.01\"/>","Download":"<path d=\"M12 15V3\"/><path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/><path d=\"m7 10 5 5 5-5\"/>","Upload":"<path d=\"M12 3v12\"/><path d=\"m17 8-5-5-5 5\"/><path d=\"M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4\"/>","Copy":"<rect width=\"14\" height=\"14\" x=\"8\" y=\"8\" rx=\"2\" ry=\"2\"/><path d=\"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2\"/>","Utensils":"<path d=\"M3 2v7c0 1.1.9 2 2 2h4a2 2 0 0 0 2-2V2\"/><path d=\"M7 2v20\"/><path d=\"M21 15V2a5 5 0 0 0-5 5v6c0 1.1.9 2 2 2h3Zm0 0v7\"/>","Pin":"<path d=\"M12 17v5\"/><path d=\"M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z\"/>","PinOff":"<path d=\"M12 17v5\"/><path d=\"M15 9.34V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H7.89\"/><path d=\"m2 2 20 20\"/><path d=\"M9 9v1.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h11\"/>","BookOpen":"<path d=\"M12 7v14\"/><path d=\"M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z\"/>","Text":"<path d=\"M21 5H3\"/><path d=\"M15 12H3\"/><path d=\"M17 19H3\"/>","Heart":"<path d=\"M2 9.5a5.5 5.5 0 0 1 9.591-3.676.56.56 0 0 0 .818 0A5.49 5.49 0 0 1 22 9.5c0 2.29-1.5 4-3 5.5l-5.492 5.313a2 2 0 0 1-3 .019L5 15c-1.5-1.5-3-3.2-3-5.5\"/>","CircleUserRound":"<path d=\"M17.925 20.056a6 6 0 0 0-11.851.001\"/><circle cx=\"12\" cy=\"11\" r=\"4\"/><circle cx=\"12\" cy=\"12\" r=\"10\"/>","UserRound":"<circle cx=\"12\" cy=\"8\" r=\"5\"/><path d=\"M20 21a8 8 0 0 0-16 0\"/>","TriangleAlert":"<path d=\"m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3\"/><path d=\"M12 9v4\"/><path d=\"M12 17h.01\"/>","CalendarCheck":"<path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M3 10h18\"/><path d=\"m9 16 2 2 4-4\"/>","ListFilter":"<path d=\"M2 5h20\"/><path d=\"M6 12h12\"/><path d=\"M9 19h6\"/>","Banknote":"<rect width=\"20\" height=\"12\" x=\"2\" y=\"6\" rx=\"2\"/><circle cx=\"12\" cy=\"12\" r=\"2\"/><path d=\"M6 12h.01M18 12h.01\"/>","Euro":"<path d=\"M4 10h12\"/><path d=\"M4 14h9\"/><path d=\"M19 6a7.7 7.7 0 0 0-5.2-2A7.9 7.9 0 0 0 6 12c0 4.4 3.5 8 7.8 8 2 0 3.8-.8 5.2-2\"/>","Sprout":"<path d=\"M14 9.536V7a4 4 0 0 1 4-4h1.5a.5.5 0 0 1 .5.5V5a4 4 0 0 1-4 4 4 4 0 0 0-4 4c0 2 1 3 1 5a5 5 0 0 1-1 3\"/><path d=\"M4 9a5 5 0 0 1 8 4 5 5 0 0 1-8-4\"/><path d=\"M5 21h14\"/>","Coffee":"<path d=\"M10 2v2\"/><path d=\"M14 2v2\"/><path d=\"M16 8a1 1 0 0 1 1 1v8a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4V9a1 1 0 0 1 1-1h14a4 4 0 1 1 0 8h-1\"/><path d=\"M6 2v2\"/>","Dumbbell":"<path d=\"M17.596 12.768a2 2 0 1 0 2.829-2.829l-1.768-1.767a2 2 0 0 0 2.828-2.829l-2.828-2.828a2 2 0 0 0-2.829 2.828l-1.767-1.768a2 2 0 1 0-2.829 2.829z\"/><path d=\"m2.5 21.5 1.4-1.4\"/><path d=\"m20.1 3.9 1.4-1.4\"/><path d=\"M5.343 21.485a2 2 0 1 0 2.829-2.828l1.767 1.768a2 2 0 1 0 2.829-2.829l-6.364-6.364a2 2 0 1 0-2.829 2.829l1.768 1.767a2 2 0 0 0-2.828 2.829z\"/><path d=\"m9.6 14.4 4.8-4.8\"/>","Car":"<path d=\"M19 17h2c.6 0 1-.4 1-1v-3c0-.9-.7-1.7-1.5-1.9C18.7 10.6 16 10 16 10s-1.3-1.4-2.2-2.3c-.5-.4-1.1-.7-1.8-.7H5c-.6 0-1.1.4-1.4.9l-1.4 2.9A3.7 3.7 0 0 0 2 12v4c0 .6.4 1 1 1h2\"/><circle cx=\"7\" cy=\"17\" r=\"2\"/><path d=\"M9 17h6\"/><circle cx=\"17\" cy=\"17\" r=\"2\"/>","Bus":"<path d=\"M8 6v6\"/><path d=\"M15 6v6\"/><path d=\"M2 12h19.6\"/><path d=\"M18 18h3s.5-1.7.8-2.8c.1-.4.2-.8.2-1.2 0-.4-.1-.8-.2-1.2l-1.4-5C20.1 6.8 19.1 6 18 6H4a2 2 0 0 0-2 2v10h3\"/><circle cx=\"7\" cy=\"18\" r=\"2\"/><path d=\"M9 18h5\"/><circle cx=\"16\" cy=\"18\" r=\"2\"/>","TrainFront":"<path d=\"M8 3.1V7a4 4 0 0 0 8 0V3.1\"/><path d=\"m9 15-1-1\"/><path d=\"m15 15 1-1\"/><path d=\"M9 19c-2.8 0-5-2.2-5-5v-4a8 8 0 0 1 16 0v4c0 2.8-2.2 5-5 5Z\"/><path d=\"m8 19-2 3\"/><path d=\"m16 19 2 3\"/>","Popcorn":"<path d=\"M18 8a2 2 0 0 0 0-4 2 2 0 0 0-4 0 2 2 0 0 0-4 0 2 2 0 0 0-4 0 2 2 0 0 0 0 4\"/><path d=\"M10 22 9 8\"/><path d=\"m14 22 1-14\"/><path d=\"M20 8c.5 0 .9.4.8 1l-2.6 12c-.1.5-.7 1-1.2 1H7c-.6 0-1.1-.4-1.2-1L3.2 9c-.1-.6.3-1 .8-1Z\"/>","Lightbulb":"<path d=\"M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5\"/><path d=\"M9 18h6\"/><path d=\"M10 22h4\"/>","Sparkle":"<path d=\"M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z\"/>","CirclePlus":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M8 12h8\"/><path d=\"M12 8v8\"/>","SquarePen":"<path d=\"M12 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7\"/><path d=\"M18.375 2.625a1 1 0 0 1 3 3l-9.013 9.014a2 2 0 0 1-.853.505l-2.873.84a.5.5 0 0 1-.62-.62l.84-2.873a2 2 0 0 1 .506-.852z\"/>","Tag":"<path d=\"M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z\"/><circle cx=\"7.5\" cy=\"7.5\" r=\".5\" fill=\"currentColor\"/>","Store":"<path d=\"M15 21v-5a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v5\"/><path d=\"M17.774 10.31a1.12 1.12 0 0 0-1.549 0 2.5 2.5 0 0 1-3.451 0 1.12 1.12 0 0 0-1.548 0 2.5 2.5 0 0 1-3.452 0 1.12 1.12 0 0 0-1.549 0 2.5 2.5 0 0 1-3.77-3.248l2.889-4.184A2 2 0 0 1 7 2h10a2 2 0 0 1 1.653.873l2.895 4.192a2.5 2.5 0 0 1-3.774 3.244\"/><path d=\"M4 10.95V19a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8.05\"/>","GlassWater":"<path d=\"M5.116 4.104A1 1 0 0 1 6.11 3h11.78a1 1 0 0 1 .994 1.105L17.19 20.21A2 2 0 0 1 15.2 22H8.8a2 2 0 0 1-2-1.79z\"/><path d=\"M6 12a5 5 0 0 1 6 0 5 5 0 0 0 6 0\"/>","PackageCheck":"<path d=\"M12 22V12\"/><path d=\"m16 17 2 2 4-4\"/><path d=\"M21 11.127V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.729l7 4a2 2 0 0 0 2 .001l1.32-.753\"/><path d=\"M3.29 7 12 12l8.71-5\"/><path d=\"m7.5 4.27 8.997 5.148\"/>","Inbox":"<polyline points=\"22 12 16 12 14 15 10 15 8 12 2 12\"/><path d=\"M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z\"/>","Archive":"<rect width=\"20\" height=\"5\" x=\"2\" y=\"3\" rx=\"1\"/><path d=\"M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8\"/><path d=\"M10 12h4\"/>","ArchiveRestore":"<rect width=\"20\" height=\"5\" x=\"2\" y=\"3\" rx=\"1\"/><path d=\"M4 8v11a2 2 0 0 0 2 2h2\"/><path d=\"M20 8v11a2 2 0 0 1-2 2h-2\"/><path d=\"m9 15 3-3 3 3\"/><path d=\"M12 12v9\"/>","ScanLine":"<path d=\"M3 7V5a2 2 0 0 1 2-2h2\"/><path d=\"M17 3h2a2 2 0 0 1 2 2v2\"/><path d=\"M21 17v2a2 2 0 0 1-2 2h-2\"/><path d=\"M7 21H5a2 2 0 0 1-2-2v-2\"/><path d=\"M7 12h10\"/>","PanelTop":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\"/><path d=\"M3 9h18\"/>","Focus":"<circle cx=\"12\" cy=\"12\" r=\"3\"/><path d=\"M3 7V5a2 2 0 0 1 2-2h2\"/><path d=\"M17 3h2a2 2 0 0 1 2 2v2\"/><path d=\"M21 17v2a2 2 0 0 1-2 2h-2\"/><path d=\"M7 21H5a2 2 0 0 1-2-2v-2\"/>","Maximize":"<path d=\"M8 3H5a2 2 0 0 0-2 2v3\"/><path d=\"M21 8V5a2 2 0 0 0-2-2h-3\"/><path d=\"M3 16v3a2 2 0 0 0 2 2h3\"/><path d=\"M16 21h3a2 2 0 0 0 2-2v-3\"/>","Expand":"<path d=\"m15 15 6 6\"/><path d=\"m15 9 6-6\"/><path d=\"M21 16v5h-5\"/><path d=\"M21 8V3h-5\"/><path d=\"M3 16v5h5\"/><path d=\"m3 21 6-6\"/><path d=\"M3 8V3h5\"/><path d=\"M9 9 3 3\"/>","Minimize":"<path d=\"M8 3v3a2 2 0 0 1-2 2H3\"/><path d=\"M21 8h-3a2 2 0 0 1-2-2V3\"/><path d=\"M3 16h3a2 2 0 0 1 2 2v3\"/><path d=\"M16 21v-3a2 2 0 0 1 2-2h3\"/>","Mountain":"<path d=\"m8 3 4 8 5-5 5 15H2L8 3z\"/>","Palette":"<path d=\"M12 22a1 1 0 0 1 0-20 10 9 0 0 1 10 9 5 5 0 0 1-5 5h-2.25a1.75 1.75 0 0 0-1.4 2.8l.3.4a1.75 1.75 0 0 1-1.4 2.8z\"/><circle cx=\"13.5\" cy=\"6.5\" r=\".5\" fill=\"currentColor\"/><circle cx=\"17.5\" cy=\"10.5\" r=\".5\" fill=\"currentColor\"/><circle cx=\"6.5\" cy=\"12.5\" r=\".5\" fill=\"currentColor\"/><circle cx=\"8.5\" cy=\"7.5\" r=\".5\" fill=\"currentColor\"/>"};Object.assign(paths,{"Luggage":"<path d=\"M6 20a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2\"/><path d=\"M8 18V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v14\"/><path d=\"M10 20h4\"/><circle cx=\"16\" cy=\"20\" r=\"2\"/><circle cx=\"8\" cy=\"20\" r=\"2\"/>","Plane":"<path d=\"M17.8 19.2 16 11l3.5-3.5C21 6 21.5 4 21 3c-1-.5-3 0-4.5 1.5L13 8 4.8 6.2c-.5-.1-.9.1-1.1.5l-.3.5c-.2.5-.1 1 .3 1.3L9 12l-2 3H4l-1 1 3 2 2 3 1-1v-3l3-2 3.5 5.3c.3.4.8.5 1.3.3l.5-.2c.4-.3.6-.7.5-1.2z\"/>","BriefcaseBusiness":"<path d=\"M12 12h.01\"/><path d=\"M16 6V4a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2\"/><path d=\"M22 13a18.15 18.15 0 0 1-20 0\"/><rect width=\"20\" height=\"14\" x=\"2\" y=\"6\" rx=\"2\"/>","CalendarRange":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"4\" rx=\"2\"/><path d=\"M16 2v4\"/><path d=\"M3 10h18\"/><path d=\"M8 2v4\"/><path d=\"M17 14h-6\"/><path d=\"M13 18H7\"/><path d=\"M7 14h.01\"/><path d=\"M17 18h.01\"/>","Flower2":"<path d=\"M12 5a3 3 0 1 1 3 3m-3-3a3 3 0 1 0-3 3m3-3v1M9 8a3 3 0 1 0 3 3M9 8h1m5 0a3 3 0 1 1-3 3m3-3h-1m-2 3v-1\"/><circle cx=\"12\" cy=\"8\" r=\"2\"/><path d=\"M12 10v12\"/><path d=\"M12 22c4.2 0 7-1.667 7-5-4.2 0-7 1.667-7 5Z\"/><path d=\"M12 22c-4.2 0-7-1.667-7-5 4.2 0 7 1.667 7 5Z\"/>","Torus":"<ellipse cx=\"12\" cy=\"11\" rx=\"3\" ry=\"2\"/><ellipse cx=\"12\" cy=\"12.5\" rx=\"10\" ry=\"8.5\"/>","Orbit":"<path d=\"M20.341 6.484A10 10 0 0 1 10.266 21.85\"/><path d=\"M3.659 17.516A10 10 0 0 1 13.74 2.152\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/><circle cx=\"19\" cy=\"5\" r=\"2\"/><circle cx=\"5\" cy=\"19\" r=\"2\"/>","Soup":"<path d=\"M12 21a9 9 0 0 0 9-9H3a9 9 0 0 0 9 9Z\"/><path d=\"M7 21h10\"/><path d=\"M19.5 12 22 6\"/><path d=\"M16.25 3c.27.1.8.53.75 1.36-.06.83-.93 1.2-1 2.02-.05.78.34 1.24.73 1.62\"/><path d=\"M11.25 3c.27.1.8.53.74 1.36-.05.83-.93 1.2-.98 2.02-.06.78.33 1.24.72 1.62\"/><path d=\"M6.25 3c.27.1.8.53.75 1.36-.06.83-.93 1.2-1 2.02-.05.78.34 1.24.74 1.62\"/>","WandSparkles":"<path d=\"m21.64 3.64-1.28-1.28a1.21 1.21 0 0 0-1.72 0L2.36 18.64a1.21 1.21 0 0 0 0 1.72l1.28 1.28a1.2 1.2 0 0 0 1.72 0L21.64 5.36a1.2 1.2 0 0 0 0-1.72\"/><path d=\"m14 7 3 3\"/><path d=\"M5 6v4\"/><path d=\"M19 14v4\"/><path d=\"M10 2v2\"/><path d=\"M7 8H3\"/><path d=\"M21 16h-4\"/><path d=\"M11 3H9\"/>","RefreshCw":"<path d=\"M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8\"/><path d=\"M21 3v5h-5\"/><path d=\"M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16\"/><path d=\"M8 16H3v5\"/>","UtensilsCrossed":"<path d=\"m16 2-2.3 2.3a3 3 0 0 0 0 4.2l1.8 1.8a3 3 0 0 0 4.2 0L22 8\"/><path d=\"M15 15 3.3 3.3a4.2 4.2 0 0 0 0 6l7.3 7.3c.7.7 2 .7 2.8 0L15 15Zm0 0 7 7\"/><path d=\"m2.1 21.8 6.4-6.3\"/><path d=\"m19 5-7 7\"/>","CookingPot":"<path d=\"M2 12h20\"/><path d=\"M20 12v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8\"/><path d=\"m4 8 16-4\"/><path d=\"m8.86 6.78-.45-1.81a2 2 0 0 1 1.45-2.43l1.94-.48a2 2 0 0 1 2.43 1.46l.45 1.8\"/>","BaggageClaim":"<path d=\"M22 18H6a2 2 0 0 1-2-2V7a2 2 0 0 0-2-2\"/><path d=\"M17 14V4a2 2 0 0 0-2-2h-1a2 2 0 0 0-2 2v10\"/><rect width=\"13\" height=\"8\" x=\"8\" y=\"6\" rx=\"1\"/><circle cx=\"18\" cy=\"20\" r=\"2\"/><circle cx=\"9\" cy=\"20\" r=\"2\"/>","ListPlus":"<path d=\"M16 5H3\"/><path d=\"M11 12H3\"/><path d=\"M16 19H3\"/><path d=\"M18 9v6\"/><path d=\"M21 12h-6\"/>","ListRestart":"<path d=\"M21 5H3\"/><path d=\"M7 12H3\"/><path d=\"M7 19H3\"/><path d=\"M12 18a5 5 0 0 0 9-3 4.5 4.5 0 0 0-4.5-4.5c-1.33 0-2.54.54-3.41 1.41L11 14\"/><path d=\"M11 10v4h4\"/>","NotebookPen":"<path d=\"M13.4 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-7.4\"/><path d=\"M2 6h4\"/><path d=\"M2 10h4\"/><path d=\"M2 14h4\"/><path d=\"M2 18h4\"/><path d=\"M21.378 5.626a1 1 0 1 0-3.004-3.004l-5.01 5.012a2 2 0 0 0-.506.854l-.837 2.87a.5.5 0 0 0 .62.62l2.87-.837a2 2 0 0 0 .854-.506z\"/>","Cherry":"<path d=\"M2 17a5 5 0 0 0 10 0c0-2.76-2.5-5-5-3-2.5-2-5 .24-5 3Z\"/><path d=\"M12 17a5 5 0 0 0 10 0c0-2.76-2.5-5-5-3-2.5-2-5 .24-5 3Z\"/><path d=\"M7 14c3.22-2.91 4.29-8.75 5-12 1.66 2.38 4.94 9 5 12\"/><path d=\"M22 9c-4.29 0-7.14-2.33-10-7 5.71 0 10 4.67 10 7Z\"/>","ArrowLeftRight":"<path d=\"M8 3 4 7l4 4\"/><path d=\"M4 7h16\"/><path d=\"m16 21 4-4-4-4\"/><path d=\"M20 17H4\"/>","ListTodo":"<path d=\"M13 5h8\"/><path d=\"M13 12h8\"/><path d=\"M13 19h8\"/><path d=\"m3 17 2 2 4-4\"/><rect x=\"3\" y=\"4\" width=\"6\" height=\"6\" rx=\"1\"/>","CircleDashed":"<path d=\"M10.1 2.182a10 10 0 0 1 3.8 0\"/><path d=\"M13.9 21.818a10 10 0 0 1-3.8 0\"/><path d=\"M17.609 3.721a10 10 0 0 1 2.69 2.7\"/><path d=\"M2.182 13.9a10 10 0 0 1 0-3.8\"/><path d=\"M20.279 17.609a10 10 0 0 1-2.7 2.69\"/><path d=\"M21.818 10.1a10 10 0 0 1 0 3.8\"/><path d=\"M3.721 6.391a10 10 0 0 1 2.7-2.69\"/><path d=\"M6.391 20.279a10 10 0 0 1-2.69-2.7\"/>","ShoppingBag":"<path d=\"M16 10a4 4 0 0 1-8 0\"/><path d=\"M3.103 6.034h17.794\"/><path d=\"M3.4 5.467a2 2 0 0 0-.4 1.2V20a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6.667a2 2 0 0 0-.4-1.2l-2-2.667A2 2 0 0 0 17 2H7a2 2 0 0 0-1.6.8z\"/>","BadgeCheck":"<path d=\"M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1-4.78-4.77 4 4 0 0 1 0-6.76Z\"/><path d=\"m9 12 2 2 4-4\"/>","JapaneseYen":"<path d=\"M12 9.5V21m0-11.5L6 3m6 6.5L18 3\"/><path d=\"M6 15h12\"/><path d=\"M6 11h12\"/>","Compass":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"m16.24 7.76-1.804 5.411a2 2 0 0 1-1.265 1.265L7.76 16.24l1.804-5.411a2 2 0 0 1 1.265-1.265z\"/>"});;Object.assign(paths,{"Activity":"<path d=\"M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2\"/>","Trophy":"<path d=\"M10 14.66v1.626a2 2 0 0 1-.976 1.696A5 5 0 0 0 7 21.978\"/><path d=\"M14 14.66v1.626a2 2 0 0 0 .976 1.696A5 5 0 0 1 17 21.978\"/><path d=\"M18 9h1.5a1 1 0 0 0 0-5H18\"/><path d=\"M4 22h16\"/><path d=\"M6 9a6 6 0 0 0 12 0V3a1 1 0 0 0-1-1H7a1 1 0 0 0-1 1z\"/><path d=\"M6 9H4.5a1 1 0 0 1 0-5H6\"/>","Goal":"<path d=\"M12 13V2l8 4-8 4\"/><path d=\"M20.561 10.222a9 9 0 1 1-12.55-5.29\"/><path d=\"M8.002 9.997a5 5 0 1 0 8.9 2.02\"/>","Footprints":"<path d=\"M4 16v-2.38C4 11.5 2.97 10.5 3 8c.03-2.72 1.49-6 4.5-6C9.37 2 10 3.8 10 5.5c0 3.11-2 5.66-2 8.68V16a2 2 0 1 1-4 0Z\"/><path d=\"M20 20v-2.38c0-2.12 1.03-3.12 1-5.62-.03-2.72-1.49-6-4.5-6C14.63 6 14 7.8 14 9.5c0 3.11 2 5.66 2 8.68V20a2 2 0 1 0 4 0Z\"/><path d=\"M16 17h4\"/><path d=\"M4 13h4\"/>","PersonStanding":"<circle cx=\"12\" cy=\"5\" r=\"1\"/><path d=\"m9 20 3-6 3 6\"/><path d=\"m6 8 6 2 6-2\"/><path d=\"M12 10v4\"/>","Bike":"<circle cx=\"18.5\" cy=\"17.5\" r=\"3.5\"/><circle cx=\"5.5\" cy=\"17.5\" r=\"3.5\"/><circle cx=\"15\" cy=\"5\" r=\"1\"/><path d=\"M12 17.5V14l-3-3 4-3 2 3h2\"/>","HeartPulse":"<path d=\"M2 9.5a5.5 5.5 0 0 1 9.591-3.676.56.56 0 0 0 .818 0A5.49 5.49 0 0 1 22 9.5c0 2.29-1.5 4-3 5.5l-5.492 5.313a2 2 0 0 1-3 .019L5 15c-1.5-1.5-3-3.2-3-5.5\"/><path d=\"M3.22 13H9.5l.5-1 2 4.5 2-7 1.5 3.5h5.27\"/>","TimerReset":"<path d=\"M10 2h4\"/><path d=\"M12 14v-4\"/><path d=\"M4 13a8 8 0 0 1 8-7 8 8 0 1 1-5.3 14L4 17.6\"/><path d=\"M9 17H4v5\"/>","ChartSpline":"<path d=\"M3 3v16a2 2 0 0 0 2 2h16\"/><path d=\"M7 16c.5-2 1.5-7 4-7 2 0 2 3 4 3 2.5 0 4.5-5 5-7\"/>","Weight":"<circle cx=\"12\" cy=\"5\" r=\"3\"/><path d=\"M6.5 8a2 2 0 0 0-1.905 1.46L2.1 18.5A2 2 0 0 0 4 21h16a2 2 0 0 0 1.925-2.54L19.4 9.5A2 2 0 0 0 17.48 8Z\"/>","Medal":"<path d=\"M7.21 15 2.66 7.14a2 2 0 0 1 .13-2.2L4.4 2.8A2 2 0 0 1 6 2h12a2 2 0 0 1 1.6.8l1.6 2.14a2 2 0 0 1 .14 2.2L16.79 15\"/><path d=\"M11 12 5.12 2.2\"/><path d=\"m13 12 5.88-9.8\"/><path d=\"M8 7h8\"/><circle cx=\"12\" cy=\"17\" r=\"5\"/><path d=\"M12 18v-2h-.5\"/>","Target":"<circle cx=\"12\" cy=\"12\" r=\"10\"/><circle cx=\"12\" cy=\"12\" r=\"6\"/><circle cx=\"12\" cy=\"12\" r=\"2\"/>","CalendarCheck2":"<path d=\"M8 2v4\"/><path d=\"M16 2v4\"/><path d=\"M21 14V6a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h8\"/><path d=\"M3 10h18\"/><path d=\"m16 20 2 2 4-4\"/>","CircleGauge":"<path d=\"M15.6 2.7a10 10 0 1 0 5.7 5.7\"/><circle cx=\"12\" cy=\"12\" r=\"2\"/><path d=\"M13.4 10.6 19 5\"/>","MoveDiagonal":"<path d=\"M11 19H5v-6\"/><path d=\"M13 5h6v6\"/><path d=\"M19 5 5 19\"/>","Waves":"<path d=\"M2 6c.6.5 1.2 1 2.5 1C7 7 7 5 9.5 5c2.6 0 2.4 2 5 2 2.5 0 2.5-2 5-2 1.3 0 1.9.5 2.5 1\"/><path d=\"M2 12c.6.5 1.2 1 2.5 1 2.5 0 2.5-2 5-2 2.6 0 2.4 2 5 2 2.5 0 2.5-2 5-2 1.3 0 1.9.5 2.5 1\"/><path d=\"M2 18c.6.5 1.2 1 2.5 1 2.5 0 2.5-2 5-2 2.6 0 2.4 2 5 2 2.5 0 2.5-2 5-2 1.3 0 1.9.5 2.5 1\"/>","Flame":"<path d=\"M12 3q1 4 4 6.5t3 5.5a1 1 0 0 1-14 0 5 5 0 0 1 1-3 1 1 0 0 0 5 0c0-2-1.5-3-1.5-5q0-2 2.5-4\"/>","Scale":"<path d=\"M12 3v18\"/><path d=\"m19 8 3 8a5 5 0 0 1-6 0zV7\"/><path d=\"M3 7h1a17 17 0 0 0 8-2 17 17 0 0 0 8 2h1\"/><path d=\"m5 8 3 8a5 5 0 0 1-6 0zV7\"/><path d=\"M7 21h10\"/>","Watch":"<path d=\"M12 10v2.2l1.6 1\"/><path d=\"m16.13 7.66-.81-4.05a2 2 0 0 0-2-1.61h-2.68a2 2 0 0 0-2 1.61l-.78 4.05\"/><path d=\"m7.88 16.36.8 4a2 2 0 0 0 2 1.61h2.72a2 2 0 0 0 2-1.61l.81-4.05\"/><circle cx=\"12\" cy=\"12\" r=\"6\"/>","Cloud":"<path d=\"M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z\"/>","CheckCheck":"<path d=\"M18 6 7 17l-5-5\"/><path d=\"m22 10-7.5 7.5L13 16\"/>"});;Object.assign(paths,{"GripVertical":"<circle cx=\"9\" cy=\"12\" r=\"1\"/><circle cx=\"9\" cy=\"5\" r=\"1\"/><circle cx=\"9\" cy=\"19\" r=\"1\"/><circle cx=\"15\" cy=\"12\" r=\"1\"/><circle cx=\"15\" cy=\"5\" r=\"1\"/><circle cx=\"15\" cy=\"19\" r=\"1\"/>","Grip":"<circle cx=\"12\" cy=\"5\" r=\"1\"/><circle cx=\"19\" cy=\"5\" r=\"1\"/><circle cx=\"5\" cy=\"5\" r=\"1\"/><circle cx=\"12\" cy=\"12\" r=\"1\"/><circle cx=\"19\" cy=\"12\" r=\"1\"/><circle cx=\"5\" cy=\"12\" r=\"1\"/><circle cx=\"12\" cy=\"19\" r=\"1\"/><circle cx=\"19\" cy=\"19\" r=\"1\"/><circle cx=\"5\" cy=\"19\" r=\"1\"/>","EyeOff":"<path d=\"M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49\"/><path d=\"M14.084 14.158a3 3 0 0 1-4.242-4.242\"/><path d=\"M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143\"/><path d=\"m2 2 20 20\"/>","Eye":"<path d=\"M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>","ArrowUp":"<path d=\"m5 12 7-7 7 7\"/><path d=\"M12 19V5\"/>","ArrowDown":"<path d=\"M12 5v14\"/><path d=\"m19 12-7 7-7-7\"/>","ChevronsUp":"<path d=\"m17 11-5-5-5 5\"/><path d=\"m17 18-5-5-5 5\"/>","ChevronUp":"<path d=\"m18 15-6-6-6 6\"/>","ChevronDown":"<path d=\"m6 9 6 6 6-6\"/>","Columns2":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\"/><path d=\"M12 3v18\"/>","LayoutDashboard":"<rect width=\"7\" height=\"9\" x=\"3\" y=\"3\" rx=\"1\"/><rect width=\"7\" height=\"5\" x=\"14\" y=\"3\" rx=\"1\"/><rect width=\"7\" height=\"9\" x=\"14\" y=\"12\" rx=\"1\"/><rect width=\"7\" height=\"5\" x=\"3\" y=\"16\" rx=\"1\"/>","Undo2":"<path d=\"M9 14 4 9l5-5\"/><path d=\"M4 9h10.5a5.5 5.5 0 0 1 5.5 5.5a5.5 5.5 0 0 1-5.5 5.5H11\"/>","Minimize2":"<path d=\"m14 10 7-7\"/><path d=\"M20 10h-6V4\"/><path d=\"m3 21 7-7\"/><path d=\"M4 14h6v6\"/>","Maximize2":"<path d=\"M15 3h6v6\"/><path d=\"m21 3-7 7\"/><path d=\"m3 21 7-7\"/><path d=\"M9 21H3v-6\"/>","PanelTopOpen":"<rect width=\"18\" height=\"18\" x=\"3\" y=\"3\" rx=\"2\"/><path d=\"M3 9h18\"/><path d=\"m15 14-3 3-3-3\"/>"});
;
"use strict";
const $=s=>document.querySelector(s), dialog=$('dialog'), main=$('main');
const esc=s=>String(s??'').replace(/[<>&"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon=(n,size=20)=>`<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${paths[n]||''}</svg>`;
const btn=(a,html,cl='',label='')=>`<button type="button" class="${cl}" data-a="${a}" ${label?'aria-label="'+esc(label)+'" title="'+esc(label)+'"':''}>${html}</button>`;
const ib=(a,n,l,c='ib',z=19)=>btn(a,icon(n,z),c,l);
const pad=n=>String(n).padStart(2,'0'),key=d=>d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate());
const date=s=>new Date(s+'T12:00:00'), move=(s,n)=>{let d=date(s);d.setDate(d.getDate()+n);return key(d)};
const fmt=(s,o)=>date(s).toLocaleDateString('de-DE',o);
let today=key(new Date()), selected=today,month=today.slice(0,7), page='home', filter='',taskFilter='Offen', kitchen='shop';
const de=s=>s?fmt(s,{day:'2-digit',month:'2-digit',year:'numeric'}):'';
const when=s=>s===today?'Heute':s===move(today,1)?'Morgen':de(s);
const cash=v=>Number(v).toLocaleString('de-DE',{style:'currency',currency:'EUR'}), uid=()=>Math.random().toString(36).slice(2,12);
const categories=['Lebensmittel','Wohnen','Mobilität','Freizeit','Gesundheit','Shopping','Sonstiges'],locations=['Kühlschrank','Vorratsschrank','Gefrierfach','Obstkorb','Haushalt','Sonstiges'];
const repeats=['Einmalig','Täglich','Wöchentlich','Monatlich'];
const types={event:['Kalender','Termin','CalendarDays'],task:['Aufgaben','Aufgabe','CircleCheck'],shop:['Einkaufsliste','Artikel','ShoppingCart'],stock:['Vorräte','Vorrat','Refrigerator'],recipe:['Rezepte','Rezept','ChefHat'],expense:['Ausgaben','Ausgabe','Wallet'],note:['Notizen','Notiz','NotebookText']};
const groups=Object.keys(types), byDate=(a,b)=>((a.day||'9999')+(a.time||'')).localeCompare((b.day||'9999')+(b.time||''));
function demo(){
 const insert=items=>items.map(x=>({...x,id:uid(),demo:true}));
 const recipe=insert([
 {name:'Spaghetti mit Kirschtomaten',mins:25,serves:2,items:'Spaghetti, 200 g\nKirschtomaten, 250 g\nVegetarischer Hartkäse, 50 g\nBasilikum, 1 Bund\nOlivenöl, 2 EL',body:'Spaghetti in Salzwasser al dente kochen. Etwas Kochwasser aufheben.\n\nKirschtomaten halbieren und in Olivenöl etwa 6 Minuten schmoren. Mit Salz und Pfeffer würzen.\n\nPasta und etwas Kochwasser unterheben. Mit Basilikum und vegetarischem Hartkäse servieren.',pic:0},
 {name:'Avocado-Toast mit Ei',mins:15,serves:2,items:'Avocados, 1 Stück\nVollkornbrot, 2 Scheiben\nEier, 2 Stück\nZitrone, 1 Stück',body:'Brot rösten. Avocado zerdrücken und mit etwas Zitronensaft, Salz und Pfeffer abschmecken. Eier pochieren. Avocadocreme auf das Brot streichen, Eier darauflegen und mit Chili bestreuen.',pic:1},
 {name:'Kichererbsen-Curry',mins:30,serves:2,items:'Kichererbsen, 1 Dose\nBabyspinat, 150 g\nKokosmilch, 400 ml\nVegane Currypaste, 1 EL',body:'Vegane Currypaste kurz anrösten. Kichererbsen abspülen und mit Kokosmilch zugeben. 15 Minuten köcheln. Den Spinat unterheben und weitere 3 Minuten garen. Mit Salz abschmecken.',pic:2},
 {name:'Bananen-Porridge',mins:10,serves:2,items:'Haferflocken, 100 g\nMilch, 400 ml\nBananen, 1 Stück\nBlaubeeren, 100 g\nWalnüsse, 30 g',body:'Haferflocken mit der Milch unter Rühren aufkochen und 5 Minuten quellen lassen. Banane in Scheiben schneiden. Porridge auf zwei Schüsseln verteilen und mit Obst und gehackten Nüssen garnieren.',pic:3}]);
 return {recipe};
}
let db;
let toastId;
function toast(msg){let node=$('#toast');if(dialog.open){if(!dialog.querySelector('#message'))dialog.insertAdjacentHTML('beforeend','<div id="message" role="status"></div>');node=$('#message')}node.textContent=msg;node.classList.add('visible');clearTimeout(toastId);toastId=setTimeout(()=>node.classList.remove('visible'),3200)}
const get=(t,id)=>db[t].find(x=>x.id===id);
const colors={Cyan:'#71f5f2',Violett:'#c79bff',Orange:'#ffb56e',Grün:'#92e99e'};
const scenes=['Alpennacht','Wüstensonne','Insellicht','Abendrot'];
const urgent=()=>db.stock.filter(v=>v.day&&v.day<=move(today,3)).sort(byDate);
const due=()=>db.task.filter(v=>!v.done&&v.day&&v.day<=today);
const openShop=()=>db.shop.filter(v=>!v.done);
const empty=text=>`<div class="empty">${text}</div>`;
const week=['Mo','Di','Mi','Do','Fr','Sa','So'];
function header(){
 let nav=[['home','Übersicht','LayoutGrid'],['event','Kalender','CalendarDays'],['task','Aufgaben','CircleCheck'],['kitchen','Küche','CookingPot'],['fitness','Fitness','Activity'],['balance','Balance','Scale'],['expense','Finanzen','Wallet'],['note','Notizen','NotebookText'],['travel','Reisen','Luggage']];
 $('header').innerHTML=`<div class="wrap bar">
 ${btn('go:home','<svg width="44" height="44" viewBox="0 0 52 52" fill="currentColor"><path d="M47 22C49 40 31 52 16 42 1 32 10 8 28 9 37 10 42 15 44 20 44 14 38 7 30 6 36 6 42 10 45 14 42 7 33 2 24 3A23 23 0 1 0 48 30Q49 25 47 22Z"/><circle cx="27" cy="26" r="8"/></svg><b>Medha</b>','brand','Medha Übersicht')}
 <nav>${nav.map(([p,n,i])=>btn('go:'+p,icon(i,18)+n,(p===page||p==='fitness'&&['checks','moves','rounds','insights'].includes(page)||p==='task'&&['habits','chores'].includes(page)||p==='kitchen'&&['plan','ideas'].includes(page))?'active':'')).join('')}${btn('moreNav',icon('Ellipsis',20)+'Mehr','moreNav '+(['note','expense','travel','balance','books','contracts','bucket','care','scents','materials','aromas','mixes','vault','brief'].includes(page)?'active':''))}</nav>
 <div class="row tools">${ib('search','Search','Suchen (Strg + K)','ib',21)}${ib('alerts','Bell','Hinweise','ib '+(urgent().length+due().length+dailyAlerts().length?'glow':''),21)}
 ${btn('settings',esc(db.name.trim().split(/\s+/).slice(0,2).map(s=>Array.from(s)[0]).join('').toUpperCase()),'avatar','Profil und Einstellungen')}</div></div>`;
}
const digits=[
'M26 3H44Q65 3 65 24V72Q65 93 44 93H26Q5 93 5 72V24Q5 3 26 3Z',
'M6 19L29 3V93',
'M5 23Q5 3 26 3H44Q65 3 65 23V26Q65 41 48 46L20 54Q5 58 5 75V93H65',
'M5 3H45Q64 3 64 22V28Q64 47 45 47H23H45Q65 47 65 66V73Q65 93 45 93H5',
'M54 93V3L5 62V66H66',
'M65 3H7V45H44Q65 45 65 65V73Q65 93 44 93H5',
'M61 3H26Q5 3 5 24V73Q5 93 25 93H45Q65 93 65 73V64Q65 45 45 45H25Q5 45 5 64',
'M4 3H65L25 93',
'M24 47Q5 47 5 65V74Q5 93 25 93H45Q65 93 65 74V65Q65 47 46 47H24Q7 47 7 28V22Q7 3 26 3H44Q63 3 63 22V28Q63 47 46 47',
'M8 93H44Q65 93 65 72V23Q65 3 45 3H25Q5 3 5 23V32Q5 51 25 51H45Q65 51 65 32'];
function clock(){
 const d=new Date(), time=pad(d.getHours())+':'+pad(d.getMinutes());
 if(!$('#clock')||$('#clock').ariaLabel===time&&$('#greet').dataset.profile===db.name&&$('#greet').innerHTML)return;
 $('#greet').dataset.profile=db.name;
 $('#clock').ariaLabel=time;
 $('#clock').innerHTML=[...time].map(n=>n===':'?'<span></span>':`<svg viewBox="0 0 ${n==='1'?35:70} 96"><path d="${digits[n]}" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-width="5.6"/></svg>`).join('');
 let h=d.getHours();$('#greet').innerHTML=(h<5?'Gute Nacht':h<11?'Guten Morgen':h<18?'Guten Tag':'Guten Abend')+', '+btn('settings',esc(db.name)+icon('Pencil',16),'editName','Profil bearbeiten');
}
function hero(){return `<section class="hero"><div>
 <div class="date">${fmt(today,{weekday:'long',day:'numeric',month:'long',year:'numeric'})}</div>
 <div id="clock" role="img"></div><h1 id="greet"></h1>
 <div class="row actions">${btn('quick',icon('Plus')+'Hinzufügen','primary')}${btn('editHome',icon('Pencil',17)+'Bearbeiten','glass editHome')}${btn('timer',icon('Focus')+'<span class="timeText">Fokus</span>','glass focusAction','Fokus-Timer')}</div></div>
 <div class="scenes row">${scenes.map((n,i)=>btn('scene:'+i,'',db.scene===i?'on':'',n)).join('')}${ib('scenes','Image','Hintergrund wechseln','ib glass',18)}${btn('layout',icon('SlidersHorizontal',17)+'<span>Anpassen</span>','glass layoutAction','Startseite anpassen')}</div></section>`}
const addBtn=t=>ib('new:'+t,'Plus',types[t][1]+' hinzufügen','ib plus');
const heading=(t,title,extra='')=>`<div class="heading">${btn('go:'+t,icon(types[t][2],22)+'<h2>'+(title||types[t][0])+'</h2>','title')}${extra||addBtn(t)}</div>`;
function timeline(items){
 return items.length?`<div class="timeline">${items.map(x=>btn('edit:event:'+x.id,`<time>${x.time}</time><i style="--dot:${colors[x.color]}"></i><div class="grow"><b>${esc(x.name)}</b>${x.place?'<small>'+esc(x.place)+'</small>':''}</div>${icon('Pencil',15)}`,'item',x.name+' bearbeiten')).join('')}</div>`:empty('Keine Termine an diesem Tag')
}
function check(x,t){return btn('toggle:'+t+':'+x.id,x.done?icon('Check',14):'','check '+(x.done?'checked':''),(x.done?'Wieder öffnen – ':'Erledigen – ')+x.name)}
function listRow(x,t,compact=false){
 const task=t==='task';
 return `<div class="listrow ${x.done?'done':''}">${check(x,t)}
 ${btn('edit:'+t+':'+x.id,`<span class="grow">${esc(x.name)}${x.forPlan&&!compact?'<small>Wochenplan</small>':''}</span>${x.important?'<em class="orange">'+icon('Flag',16)+'</em>':''}${x.repeat&&x.repeat!=='Einmalig'?icon('Repeat2',17):''}${!task?'<small>'+esc(x.qty)+'</small>':!compact&&x.day?'<small class="'+(x.day<today&&!x.done?'orange':'')+'">'+when(x.day)+'</small>':''}${icon('Pencil',15)}`,'entry',x.name+' bearbeiten')}
 </div>`;
}
function stockRow(x){
 let delta=Math.round((date(x.day)-date(today))/86400000);
 return btn('edit:stock:'+x.id,`<div class="grow"><b>${esc(x.name)}</b><small>${esc(x.qty)} · ${esc(x.place)}</small></div>${x.day?`<span class="tag ${delta<=1?'orange':delta<=3?'yellow':''}">${delta<0?'Seit '+(-delta)+' T.':delta===0?'Heute':delta===1?'Morgen':delta<=7?'In '+delta+' Tagen':de(x.day)}</span>`:''}${icon('Pencil',15)}`,'stockrow',x.name+' bearbeiten')
}
const monthly=()=>db.expense.filter(v=>v.day.startsWith(month)).sort(byDate);
const sum=list=>list.reduce((a,x)=>a+Number(x.amount),0);
const daysIn=m=>new Date(+m.slice(0,4),+m.slice(5),0).getDate();
function finance(){
 let items=monthly(),total=sum(items),rest=db.budget-total,days=daysIn(month);
 let len=month===today.slice(0,7)?Number(today.slice(-2)):days;
 len=Math.max(len,...items.map(x=>+x.day.slice(-2)));
 let values=Array.from({length:len},(_,i)=>sum(items.filter(x=>+x.day.slice(-2)===i+1)));
 let max=Math.max(...values,1),points=values.map((v,i)=>[i*320/Math.max(1,len-1),81-v*72/max]);
 let path='M'+points[0].join(' ');
 for(let i=1;i<points.length;i++){
 const [x,y]=points[i], [prev,h]=points[i-1],m=(x+prev)/2;
 path+=' C'+m+' '+h+' '+m+' '+y+' '+x+' '+y;
 }
 let last=points.at(-1),ticks=Array.from({length:Math.min(5,len)},(_,i)=>1+Math.round(i*(len-1)/Math.max(1,Math.min(4,len-1))));
 return `<div class="total">${cash(total)}</div><button type="button" data-a="budget" class="balance ${rest<0?'orange':''}" title="Budget ändern">${rest<0?cash(-rest)+' über Budget':cash(rest)+' übrig'} <span>von ${cash(db.budget)}</span>${icon('Pencil',14)}</button>
 <div class="chart" aria-label="Tagesausgaben">
 <svg viewBox="0 0 320 88" preserveAspectRatio="none">
 <defs><linearGradient id="fill" x2="0" y2="1"><stop stop-color="var(--a)" stop-opacity=".34"/><stop offset="1" stop-color="var(--a)" stop-opacity=".01"/></linearGradient></defs>
 <path d="M0 10H320M0 45H320M0 81H320" stroke="#ffffff25" stroke-dasharray="3 5"/>
 <path d="${path} L${last[0]} 87H0Z" fill="url(#fill)"/>
 <path d="${path}" stroke="var(--a)" stroke-width="2.3" vector-effect="non-scaling-stroke" fill="none"/>
 </svg><i style="left:${len===1?0:100}%;top:${last[1]/88*100}%"></i>
 ${values.map((v,i)=>`<span style="left:${i*100/values.length}%;width:${100/values.length}%"><small>${i+1}. · ${cash(v)}</small></span>`).join('')}</div>
 <div class="ticks">${ticks.map(n=>'<span>'+pad(n)+'.</span>').join('')}</div>`;
}
function progress(done,count){
 return `<span class="progress"><svg viewBox="0 0 36 36"><circle cx="18" cy="18" r="15"/><circle cx="18" cy="18" r="15" stroke-dasharray="${count?Math.min(done/count,1)*94:0} 95"/></svg>${done}/${count}</span>`
}
function food(x){return btn('show:'+x.id,`<b>${esc(x.name)}</b><small>${icon('Clock',16)}${x.mins} Min. · ${x.serves} Portion${+x.serves===1?'':'en'}</small>`,'food pic'+x.pic)}
function dashboard(){
 let tasks=db.task.filter(x=>!x.day||x.day<=today).sort((a,b)=>a.done-b.done||byDate(a,b)),events=db.event.filter(x=>x.day===today).sort(byDate);
 let overview=(t,text)=>btn('go:'+t,text,'link');
 return board({
 event:`<article>${heading('event','Tagesplan')}${timeline(events.slice(0,3))}${events.length>3?overview('event','Alle '+events.length+' Termine'):''}</article>`,
 fitness:`${fitnessCard()}`,
 balance:balanceCard(),
 task:`<article>${heading('task','Aufgaben',progress(tasks.filter(x=>x.done).length,tasks.length)+addBtn('task'))}<div class="rows">${tasks.slice(0,4).map(x=>listRow(x,'task',true)).join('')||empty('Heute ist alles erledigt.')}</div>${tasks.length>4?overview('task','Alle Aufgaben'):''}</article>`,
 shop:`<article>${heading('shop',null,'<span class="count">'+openShop().length+'</span>'+addBtn('shop'))}${openShop().slice(0,4).map(x=>listRow(x,'shop')).join('')||empty('Deine Liste ist leer.')}${overview('shop','Zur Einkaufsliste')}</article>`,
 plan:`${kitchenCard()}`,
 stock:`<article>${heading('stock')}${(urgent().length?urgent():db.stock.slice().sort(byDate)).slice(0,3).map(stockRow).join('')||empty('Deine Vorräte sind leer.')}${overview('stock','Alle Vorräte ('+db.stock.length+')')}</article>`,
 expense:`<article>${heading('expense',null,btn('chooseMonth',fmt(month+'-01',{month:'long'})+icon('ChevronDown',15),'selectMonth'))}${finance()}</article>`,
 note:`<article>${heading('note')}${db.note.slice().sort((a,b)=>Number(!!b.pin)-Number(!!a.pin)||byDate(b,a)).slice(0,3).map(x=>btn('edit:note:'+x.id,'<span class="grow">'+esc(x.name)+'<small>'+de(x.day)+'</small></span>'+icon(x.pin?'Pin':'Pencil',16),'stockrow')).join('')||empty('Noch keine Notizen.')}${overview('note','Alle Notizen')}</article>`,
 travel:`<article><div class="heading">${btn('go:travel',icon('Luggage',22)+'<h2>Reisen</h2>','title')}${ib('newTrip','Plus','Reise anlegen','ib plus')}</div>${db.trips.length?db.trips.slice().sort(byDate).slice(0,3).map(x=>btn('openTrip:'+x.id,'<span class="grow">'+esc(x.name)+'<small>'+de(x.day)+'</small></span>'+progress(tripCount(x),x.items.length),'stockrow')).join(''):['Kurztrip','Fernreise'].map((n,i)=>btn('newTrip:'+i,icon(i?'Plane':'Luggage',19)+'<span class="grow">'+n+'<small>'+templateItems(i).length+' Punkte in der Vorlage</small></span>','stockrow')).join('')}${overview('travel','Alle Reisen')}</article>`
 });
}
let idea=0;
function render(){
 document.body.classList.toggle('wallActive',page==='wall');
 document.body.classList.toggle('wallDark',page==='wall'&&(wallOverride?wallOverride==='Nacht':currentMinute()>=1320||currentMinute()<420));
 document.body.dataset.scene=db.scene;document.body.classList.toggle('compactHome',page==='home'&&!!(draft||db.layout)?.compact);document.body.classList.toggle('inner',page!=='home');header();
 main.innerHTML=(persistent?'':btn('export',icon('Download',16)+'Speicherfehler · Sicherung herunterladen','saveNotice'))+(page==='home'?dashboard():[...extraKeys,'brief','wall','vault','mixes','aromas'].includes(page)?extraPage():page==='insights'?insightsView():page==='moves'?libraryView():page==='rounds'?roundView():page==='balance'?balanceView():page==='fitness'?fitnessView():page==='travel'?travelView():page==='plan'?planView():page==='ideas'?ideasView():views())+roundMini();
 updateRound();clock();tick();
}


;
"use strict";
const tabs=(list,a,active,labels=list)=>`<div class="tabs">${list.map((v,i)=>btn(a+':'+i,esc(labels[i]),active===v?'active':'')).join('')}</div>`;
const monthSwitch=(m,t)=>`<div class="row switch">${ib('shift:'+t+':-1','ChevronLeft','Voriger Monat')}<h2>${fmt(m+'-01',{month:'long',year:'numeric'})}</h2>${ib('shift:'+t+':1','ChevronRight','Nächster Monat')}</div>`;
function calendar(){
 let m=selected.slice(0,7),first=m+'-01',start=move(first,-((date(first).getDay()+6)%7)),days=daysIn(m),length=Math.ceil((days+(date(first).getDay()+6)%7)/7)*7;
 return `<div class="split"><article><div class="between">${monthSwitch(m,'calendar')}${btn('today','Heute','link')}</div>
 <div class="cal">${week.map(v=>'<small>'+v+'</small>').join('')}
 ${Array.from({length},(_,i)=>{
 const s=move(start,i),dots=db.event.filter(x=>x.day===s).slice(0,3).map(x=>'<i style="background:'+colors[x.color]+'"></i>').join('');
 return btn('day:'+s,Number(s.slice(-2))+'<span>'+dots+(db.workouts.some(x=>x.day===s)?'<i style="border:1px solid var(--a);border-radius:1px"></i>':'')+'</span>',[s===today?'today':'',s===selected?'selected':'',s.startsWith(m)?'':'faint'].join(' '),de(s))
 }).join('')}</div></article>
 <article><div class="heading"><h2>${fmt(selected,{weekday:'long',day:'numeric',month:'long'})}</h2>${addBtn('event')}</div>
 ${timeline(db.event.filter(x=>x.day===selected).sort(byDate))}
 ${db.task.some(x=>x.day===selected)?'<h3>Aufgaben</h3>'+db.task.filter(x=>x.day===selected).map(x=>listRow(x,'task',true)).join(''):''}
 ${selected<=today?calendarBalance(selected):''}
 ${selected<=today?'<h3 class="between">Training'+ib('onDay:'+selected,'Plus','Training eintragen','ib plus')+'</h3>'+workoutRows(db.workouts.filter(x=>x.day===selected)):''}</article></div>`;
}
const filters=['Offen','Erledigt','Alle'],places=['Alle',...locations],sub=['shop','stock','recipe'];
function tasks(){
 let list=db.task.filter(x=>taskFilter==='Alle'||x.done===(taskFilter==='Erledigt')).sort(byDate);
 return `<article>${tabs(filters,'taskfilter',taskFilter)}
 ${['Überfällig','Heute','Später','Ohne Termin','Erledigt'].map((n,i)=>{
 let rows=list.filter(x=>(x.done?4:!x.day?3:x.day<today?0:x.day===today?1:2)===i);
 return rows.length?'<h3>'+n+'</h3>'+rows.map(x=>listRow(x,'task')).join(''):'';
 }).join('')||empty('Keine Aufgaben in dieser Ansicht.')}</article>`
}
function foodViews(){
 if(kitchen==='shop'){
 const bought=db.shop.filter(x=>x.done);
 return `<article><div class="between"><h2>Noch zu kaufen · ${openShop().length}</h2>${ib('copy','Copy','Liste kopieren')}</div>
 ${openShop().map(x=>listRow(x,'shop')).join('')||empty('Alles eingekauft.')}
 ${bought.length?`<h3>Gekauft · ${bought.length}</h3>${bought.map(x=>listRow(x,'shop')).join('')}
 <div class="row end">${btn('clearBought','Gekaufte entfernen','muted')}${btn('transfer',icon('PackageCheck')+'In Vorräte übernehmen','glass')}</div>`:''}</article>`;
 }
 if(kitchen==='stock'){
 let list=db.stock.filter(x=>!filter||x.place===filter).sort(byDate);
 return `<article>${tabs(places,'place',filter||'Alle')}<div class="between"><h3>Bestand · ${list.length}</h3><small>Haltbar bis</small></div>${list.map(stockRow).join('')||empty('Hier sind noch keine Vorräte eingetragen.')}</article>`;
 }
 return recipeShelf();
}
const norm=s=>s.trim().toLocaleLowerCase('de');
const parts=x=>x.items.split('\n').filter(v=>v.trim()).map(s=>{let [name,...q]=s.split(',');return {name:name.trim(),qty:q.join(',').trim()}});
const inStock=y=>db.stock.find(x=>foodKey(x.name)===foodKey(y.name)&&role(x)!=='omit');
const present=x=>matchDish(x,+x.serves).have;
function recipe(id){
 let x=get('recipe',id),dish=matchDish(x,+x.serves);
 modal(x.name,`<div class="food pic${x.pic}"></div>
 <p>${x.mins} Minuten · ${x.serves} Portion${+x.serves===1?'':'en'}</p>
 ${!veggieRecipe(x)?'<p class="orange">Unbekannte oder nicht vegetarische Zutaten. Dieses Rezept wird bei den Vorschlägen ausgelassen.</p>':''}
 ${tagLine(x)}
 ${dishIngredients(dish,'missing:'+id)}
 <h3>Zubereitung</h3><p class="pre">${esc(x.body)}</p>
 <div class="row end">${btn('edit:recipe:'+id,icon('Pencil',18)+'Bearbeiten','glass')}${btn('schedule:'+id,icon('CalendarPlus',18)+'Einplanen','primary')}</div>`)
}
function finances(){
 let items=monthly().reverse(),total=sum(items);
 return `<div class="split"><div class="stack"><article>${monthSwitch(month,'finance')}${finance()}<div class="between margin">${btn('budget','Monatsbudget ändern','link')}${btn('current','Aktueller Monat','muted')}</div></article>
 <article><h2>Kategorien</h2>${categories.map(n=>[n,sum(items.filter(x=>x.category===n))]).filter(v=>v[1]).sort((a,b)=>b[1]-a[1]).map(([n,v])=>`<div class="category"><div class="between">${n}<b>${cash(v)}</b></div><div><i style="width:${v/total*100}%"></i></div></div>`).join('')||empty('Noch keine Ausgaben.')}</article></div>
 <article><div class="heading"><h2>Buchungen</h2>${addBtn('expense')}</div>${items.map(x=>btn('edit:expense:'+x.id,`<span class="grow"><b>${esc(x.name)}</b><small>${de(x.day)} · ${esc(x.category)}</small></span>${cash(x.amount)}`,'stockrow')).join('')||empty('In diesem Monat gibt es noch keine Buchungen.')}</article></div>`;
}
function notes(){
 return '<section class="grid notes">'+db.note.slice().sort((a,b)=>Number(!!b.pin)-Number(!!a.pin)||byDate(b,a)).map(x=>btn('edit:note:'+x.id,`<div class="between"><h2>${esc(x.name)}</h2>${x.pin?'<em>'+icon('Pin',19)+'</em>':icon('Pencil',17)}</div><p class="pre">${esc(x.body)}</p><small>${de(x.day)}</small>`,'note')).join('')+(db.note.length?'':empty('Hier ist Platz für deine Ideen.'))+'</section>';
}
function views(){
 let t=page==='kitchen'?kitchen:page;
 return `<div class="sub ${['task','stock','shop'].includes(t)?'narrow':''}">
 <div class="between pageTitle"><h1>${page==='kitchen'?'Küche':page==='expense'?'Finanzen':types[t][0]}</h1>${btn('new:'+t,icon('Plus')+types[t][1]+' hinzufügen','primary')}</div>
 ${page==='kitchen'?kTabs(kitchen):sectionTabs(t)}
 ${({event:calendar,task:tasks,kitchen:foodViews,expense:finances,note:notes})[page]()}</div>`;
}
function modal(title,html){
 dialog.innerHTML=`<div class="between modalTitle"><h2>${esc(title)}</h2>${ib('close','X','Schließen')}</div>${html}`;
 if(!dialog.open)dialog.showModal();
 dialog.scrollTop=0;dialog.querySelector('[autofocus]')?.focus();
}
function menu(list){return '<div class="menu">'+list.map(([a,i,n,detail])=>btn(a,icon(i,21)+'<span class="grow">'+esc(n)+(detail?'<small>'+esc(detail)+'</small>':'')+'</span>')).join('')+'</div>'}
function field(name,title,v='',type='text',extra='required'){
 return `<label>${title}<input type="${type}" name="${name}" value="${esc(v)}" ${extra} ${type==='text'&&!extra.includes('maxlength')?'maxlength="100"':''}></label>`;
}
const box=(n,title,checked)=>`<label class="row"><input type="checkbox" name="${n}" ${checked?'checked':''}>${title}</label>`;
const area=(n,title,v,ph='')=>`<label>${title}<textarea name="${n}" placeholder="${ph}" required maxlength="20000">${esc(v)}</textarea></label>`;
const select=(n,title,opts,v)=>`<label>${title}<select name="${n}">${opts.map(o=>'<option '+(o===v?'selected':'')+'>'+o+'</option>').join('')}</select></label>`;
const amount=(n,title,v,min='0.01')=>field(n,title,v,'number','step=".01" min="'+min+'" max="99999999" required');
const dateField=(d,label='Datum',optional=false)=>field('day',label,d,'date','min="1000-01-01" max="9999-12-31" '+(optional?'':'required'));
const form=(a,html,submit='Speichern',left='')=>`<form data-submit="${a}">${html}<div class="row end">${left}<button type="button" class="primary" data-a="applyEdit">${submit}</button></div></form>`;
function editor(t,id,init={}){
 const x=id?get(t,id):init;
 let html=field('name',({event:'Termin',task:'Aufgabe',shop:'Artikel',stock:'Artikel',recipe:'Rezeptname',expense:'Bezeichnung',note:'Titel'})[t],x.name,'text','required autofocus');
 if(t==='event')html+='<div class="pair">'+dateField(x.day||(page==='event'?selected:today))+field('time','Uhrzeit',x.time||'12:00','time')+'</div>'+simpleNum('duration','Dauer in Minuten',x.duration||60,1,1440)+field('place','Ort (optional)',x.place,'text','')+select('color','Farbe',Object.keys(colors),x.color);
 if(t==='event'&&id&&x.day<=today)html+=eventTimeButton(x);
 if(t==='task')html+=dateField(x.day??today,'Fällig am (optional)',true)+select('repeat','Wiederholung',repeats,x.repeat)+box('important','Wichtig',x.important);
 if(t==='shop'||t==='stock')html+=field('qty','Menge · z. B. 250 g, 1 l oder 3 Stück',x.qty||'1 Stück');
 if(t==='stock')html+=select('place','Lagerort',locations,x.place)+select('role','Für Vorschläge',ingredientRoles,x.role)+dateField(x.day,'Haltbar bis (optional)',true)+(id?btn('restock:'+id,icon('ShoppingCart',17)+'Auf die Einkaufsliste','link'):'');
 if(t==='expense')html+=amount('amount','Betrag in €',x.amount)+dateField(x.day||(month===today.slice(0,7)?today:month+'-01'))+select('category','Kategorie',categories,x.category);
 if(t==='recipe')html+='<div class="pair">'+field('mins','Minuten',x.mins||30,'number','required min="1" max="9999"')+field('serves','Portionen',x.serves||2,'number','required min="1" max="999"')+'</div>'+area('items','Zutaten · eine pro Zeile, Menge nach Komma',x.items,'Tomaten, 300 g&#10;Basilikum, 1 Bund')+area('body','Zubereitung',x.body)+categoryFields(x)+box('vegetarian','Auch unbekannte Zutaten als vegetarisch geprüft',x.vegetarian===true)+'<input type="hidden" name="pic" value="'+esc(x.pic??4)+'">';
 if(t==='note')html+=area('body','Inhalt',x.body)+box('pin','Oben anheften',x.pin);
 modal(types[t][1]+(id?' bearbeiten':' hinzufügen'),form('save:'+t+':'+(id||''),html,'Speichern',id?ib('delete:'+t+':'+id,'Trash2','Löschen','ib danger'):''));
}
function settings(){
 modal('Profil & Einstellungen',form('settings',field('name','Dein Name',db.name,'text','required autofocus maxlength="28"')+amount('budget','Monatsbudget in €',db.budget,'0'))+
 menu([['go:wall','Maximize','Wandtablet'],['go:vault','Archive','Dokumententresor']])+'<h3>Hintergrund</h3>'+sceneOptions()+privateSettings());
}
function sceneOptions(){return '<div class="options">'+scenes.map((n,i)=>btn('pick:'+i,'<span></span>'+n,'option sc'+i+(db.scene===i?' chosen':''))).join('')+'</div>'}
function results(query){
 let q=norm(query),hits=moreRoutes.filter(x=>norm(x[2]).includes(q));
 if(q)for(const [p,label,ic] of [['materials','Kosmetikbestand · Kosmetische Rohstoffe','Leaf'],['aromas','Duftbestand · Duftstoffe','Flower2']])if(norm(label).includes(q))hits.push(['go:'+p,ic,label,'Atelier']);
 if(q)for(const k of ['scents'])if(norm(extraTypes[k][0]).includes(q))hits.push(['go:'+k,extraTypes[k][2],extraTypes[k][0],'Atelier']);
 for(const k of extraKeys)for(const x of db[k])if(norm([x.name,x.author,x.room,x.notes,collectionText(x)].join(' ')).includes(q))hits.push(['editDaily:'+k+':'+x.id,extraTypes[k][2],x.name,k==='materials'?bottleSummary(x):extraTypes[k][0]]);
 for(let t of groups)for(let x of db[t])if([x.name,x.body,x.place,x.items,x.category,x.qty,...(t==='recipe'?dishTags(x):[])].some(v=>v&&norm(v).includes(q)))hits.push([t==='recipe'?'show:'+x.id:'edit:'+t+':'+x.id,types[t][2],x.name,types[t][0]+(x.day?' · '+de(x.day):'')]);
 if('work-life-balance'.includes(q))hits.push(['go:balance','Scale','Work-Life-Balance']);
 for(const x of db.timeLogs)if(norm(x.name+' '+x.category).includes(q))hits.push(['timeEdit:'+x.id,'Clock',x.name,x.category+' · '+de(x.day)+' · '+durationText(x.minutes)]);
 for(const x of db.workouts)if([x.name,x.notes,disciplines[x.kind],...activities(x)].some(v=>norm(v).includes(q)))hits.push(['log:'+x.id,fitIcons[x.kind],x.name,disciplines[x.kind]+' · '+de(x.day)]);
 $('#results').innerHTML=q?(menu(hits)||'')+(hits.length?'':empty('Keine Treffer')):menu([...newRoutes,['go:balance','Scale','Work-Life-Balance'],['go:fitness','Activity','Fitness'],['go:plan','ChefHat','Wochenplan'],['go:travel','Luggage','Reisen'],...groups.map(t=>['go:'+t,types[t][2],types[t][0]])]);
}
function alerts(){
 const list=[...dailyAlerts(),...due().map(x=>['edit:task:'+x.id,'CircleCheck',x.name,'Fällig · '+when(x.day)]),...urgent().map(x=>['edit:stock:'+x.id,'Refrigerator',x.name,'Haltbar bis · '+when(x.day)])];
 modal('Hinweise',list.length?menu(list):empty('Alles im Blick. Keine offenen Hinweise.'));
}


;
"use strict";
const kTabs=active=>tabs(['ideas',...sub,'plan'],'kTab',active,['Vorschläge',...sub.map(t=>types[t][0]),'Wochenplan']);
function kitchenCard(){
 const best=rankedDishes()[0],p=db.plan,meal=p?.rows.find(x=>x.day===today),n=urgent().filter(x=>role(x)!=='omit').length;
 return `<article><div class="heading">${btn('go:ideas',icon('ChefHat',22)+'<h2>Küchenassistent</h2>','title')}${ib('planSetup',p?'RotateCw':'Plus',p?'Neu planen':'Woche planen','ib plus')}</div>
 ${btn('go:plan',icon('CalendarRange',19)+'<span class="grow">'+(meal?esc(meal.name):p?'Wochenplan':'Woche planen')+'<small>'+(meal?'Heute · '+meal.mins+' Min.':p?de(p.start)+' – '+de(move(p.start,6)):'7 Gerichte aus deinen Vorräten')+'</small></span>','stockrow')}
 ${btn('go:stock',icon('Clock',19)+'<span class="grow">Bald fällig<small>In den nächsten drei Tagen</small></span><em>'+n+'</em>','stockrow')}
 ${btn('go:ideas',icon('Leaf',19)+'<span class="grow">'+(best?esc(best.r.name)+'<small>'+proText(best.nut)+' · '+(best.ready?'Alles da':'Rezeptidee')+'</small>':'Vegetarische Vorschläge')+'</span>','stockrow')}
 ${btn('go:ideas','Alle Vorschläge','link')}</article>`
}
const basic=[
 ['Spinat-Omelett',15,'Eier, 4 Stück|Babyspinat, 150 g|Butter, 15 g|Vegetarischer Hartkäse, 30 g','Spinat in Butter zusammenfallen lassen. Die Eier mit geriebenem vegetarischem Hartkäse verquirlen und über den Spinat geben. Zugedeckt bei kleiner Hitze vollständig stocken lassen.'],
 ['Kartoffeln mit Kräuterjoghurt',30,'Kartoffeln, 500 g|Naturjoghurt, 250 g|Schnittlauch, 1 Bund','Kartoffeln gründlich waschen und in Salzwasser gar kochen. Schnittlauch fein schneiden, mit Joghurt verrühren und würzen. Kartoffeln aufbrechen und mit dem Dip anrichten.'],
 ['Kichererbsen-Taler mit Joghurt',25,'Kichererbsen, 1 Dose|Naturjoghurt, 200 g|Haferflocken, 50 g|Eier, 1 Stück|Olivenöl, 15 ml','Abgetropfte Kichererbsen zerdrücken. Mit Haferflocken und Ei mischen, würzen und kleine Taler formen. In Öl beidseitig durchbraten. Joghurt dazu reichen.'],
 ['Miso-Tofu mit Reis',25,'Reis, 150 g|Tofu, 250 g|Misopaste, 20 g|Brokkoli, 300 g','Reis nach Packungsangabe garen. Tofu würfeln und in einer beschichteten Pfanne anrösten. Brokkoli mit etwas Wasser dazugeben und bissfest garen. Miso in warmem Wasser lösen und unterheben. Auf Reis servieren.'],
 ['Schnelle Tomatenpasta',20,'Spaghetti, 200 g|Tomaten, 350 g|Knoblauch, 1 Zehe|Olivenöl, 20 ml','Nudeln bissfest kochen. Gehackten Knoblauch in Öl andünsten. Tomaten würfeln, 10 Minuten mitgaren und mit den Nudeln vermengen.'],
 ['Japanischer Eierreis',25,'Reis, 160 g|Eier, 3 Stück|Frühlingszwiebeln, 2 Stück|Sojasauce, 25 ml','Reis garen. Frühlingszwiebeln in Ringe schneiden und mit Reis in einer beschichteten Pfanne rösten. Eier verquirlen, zugeben und unter Rühren durchgaren. Mit Sojasauce würzen.'],
 ['Rote Linsensuppe',30,'Rote Linsen, 160 g|Karotten, 2 Stück|Zwiebeln, 1 Stück|Kokosmilch, 200 ml','Gemüse würfeln. Zusammen mit den gewaschenen Linsen in 500 ml Wasser weich kochen. Kokosmilch dazugeben, pürieren und abschmecken.'],
 ['Pilzrisotto',35,'Risottoreis, 180 g|Champignons, 250 g|Butter, 30 g|Vegetarischer Hartkäse, 40 g|Gemüsebrühe, 600 ml','Pilze in Butter anbraten. Reis zugeben und kurz anschwitzen. Heiße Brühe portionsweise unter Rühren zugießen, bis der Reis cremig ist. Mit geriebenem vegetarischem Hartkäse abschließen.'],
 ['Sesamnudeln mit Gurke',15,'Udon, 300 g|Gurke, 1 Stück|Sesam, 20 g|Sojasauce, 30 ml','Udon nach Packungsangabe garen und abspülen. Gurke in dünne Streifen hobeln, Sesam trocken rösten und alles mit Sojasauce mischen.'],
 ['Ofenkartoffeln mit vegetarischem Feta',40,'Kartoffeln, 500 g|Vegetarischer Feta, 150 g|Paprika, 2 Stück|Olivenöl, 20 ml','Kartoffeln in Spalten und Paprika in Streifen schneiden. Mit Öl und Gewürzen bei 200 °C etwa 30 Minuten backen. Feta darüberbröseln und weitere 5 Minuten rösten.'],
 ['Haferpfannkuchen mit Banane',20,'Haferflocken, 120 g|Milch, 180 ml|Bananen, 2 Stück|Eier, 2 Stück|Butter, 10 g','Alle Zutaten außer der Butter fein pürieren. 5 Minuten ruhen lassen. Kleine Pfannkuchen in Butter bei mittlerer Hitze auf beiden Seiten durchbacken.'],
 ['Spinat-Kichererbsen-Curry',25,'Kichererbsen, 1 Dose|Babyspinat, 150 g|Kokosmilch, 400 ml|Vegane Currypaste, 15 ml','Vegane Currypaste anrösten. Kichererbsen und Kokosmilch dazugeben und 15 Minuten köcheln. Den Spinat darin zusammenfallen lassen.']
];
const aliases=new Map();
for(const names of ['Eier Ei','Kartoffeln Kartoffel','Tomaten Tomate','Bananen Banane','Äpfel Apfel','Avocados Avocado','Zwiebeln Zwiebel','Karotten Karotte Möhre Möhren','Gurke Gurken','Babyspinat Spinat','Naturjoghurt Joghurt','Zucchini Zucchinis','Champignons Champignon','Zitronen Zitrone','Paprika Paprikaschote Paprikaschoten','Kirschtomaten Cherrytomaten','Reis Basmatireis','Blaubeeren Heidelbeeren'].map(s=>s.toLowerCase().split(' ')))for(const name of names)aliases.set(name,names[0]);
const foodKey=n=>aliases.get(cleanFood(n))||cleanFood(n);
const unitMap={kg:['g',1000],g:['g',1],gramm:['g',1],l:['ml',1000],liter:['ml',1000],ml:['ml',1],cl:['ml',10],el:['ml',15],tl:['ml',5],st:['Stück',1],stk:['Stück',1],stück:['Stück',1],dosen:['Dose',1],dose:['Dose',1],scheibe:['Scheiben',1],scheiben:['Scheiben',1],packung:['Packung',1],packungen:['Packung',1],bund:['Bund',1],zehe:['Zehe',1],zehen:['Zehe',1],becher:['Becher',1]};
function quantity(v=''){
 const multi=String(v).trim().match(/^(\d+)\s*[x×]\s*(\d+(?:[.,]\d+)?\s*[^\d]*)$/i);
 if(multi&&+multi[1]>0){let one=quantity(multi[2]);return one?{...one,n:one.n*(+multi[1])}:null}
 let m=String(v).trim().match(/^(\d+(?:[.,]\d+)?)\s*([^\d]*)$/);
 if(!m||Number(m[1].replace(',','.'))<=0)return null;
 let unit=m[2].trim().toLowerCase().replace(/\.$/,'')||'stück';
 let [u,mult]=Object.hasOwn(unitMap,unit)?unitMap[unit]:[unit,1];
 return {u,n:Number(m[1].replace(',','.'))*mult}
}
const qtyText=x=>x.u==='?'?'Menge prüfen':(Math.ceil(x.n*100-1e-7)/100).toLocaleString('de-DE',{useGrouping:false})+' '+x.u;
function foodQuantity(name,value){
 const q=quantity(value);
 return foodKey(name)==='kichererbsen'&&q?.u==='Dose'?{u:'g',n:240*q.n}:q
}
function catalog(extra=[],prefer=[]){
 const base=basic.map(([name,mins,s,body])=>({name,mins,items:s.replaceAll('|','\n'),body,serves:2}));
 const recipes=new Map();
 for(const x of [...extra,...db.recipe,...classics(),...freestyle(prefer),...quickProtein,...base,...regionalRecipes]){
 if(recipes.has(norm(x.name))||!parts(x).length||!(+x.serves>0)||!(+x.mins>0)||!veggieRecipe(x))continue;
 const saved=classicIdeas.find(y=>y[0]===x.name&&y[2].replaceAll('|','\n')===x.items);
 recipes.set(norm(x.name),{name:x.name,items:x.items,serves:+x.serves,mins:+x.mins,body:x.body,ai:!!x.ai,pic:x.pic??4,tags:dishTags(x),kind:isSweet(x)?'Süß':x.kind||saved?.[6]||'Hauptgericht',swap:x.swap||saved?.[4]||'',vegetarian:true,customDish:!!x.customDish,produce:!!x.produce});
 }
 return [...recipes.values()]
}
function scale(x,people){
 return parts(x).map(y=>{
 const q=foodQuantity(y.name,y.qty)||{n:1,u:'?'};
 q.n*=people/x.serves;
 if(q.u==='Stück'&&foodKey(y.name)==='eier')q.n=Math.ceil(q.n);
 return {...q,name:y.name,k:foodKey(y.name)}
 })
}
function inventory(){return db.stock.filter(x=>role(x)!=='omit').sort(byDate).map(x=>({...foodQuantity(x.name,x.qty),name:x.name,k:foodKey(x.name),day:x.day||''}))}
function allocate(stock,needs,day){
 let used=[],missing=[],score=0,unclear=[];
 for(let need of needs){
 let left=need.n;
 for(let v of stock){
 if(v.k!==need.k||v.day&&v.day<day||v.n===0)continue;
 if(need.u!==v.u){unclear.push(v.name);continue}
 const take=Math.min(v.n,left);left-=take;v.n-=take;
 used.push({...v,n:take});
 const life=v.day?(date(v.day)-date(today))/86400000:99;
 score+=(take/need.n)*(5+(life<=7?(9-life)*4/(1+Math.max(0,(date(day)-date(today))/86400000)*.3):0));
 if(left<.00001)break;
 }
 if(left>.00001){missing.push({...need,n:left});score-=3*left/need.n}
 }
 return {used,missing,score,unclear}
}
// Begrenzte Breitensuche über sieben Tage. Jeder Zweig hat seinen eigenen Restbestand.
function optimize(recipes,start,people,limit,proteinOnly=false,preferred=''){
 const opts=recipes.filter(x=>x.mins<=limit&&!isSweet(x)&&!isTreat(x)&&veggieRecipe(x)).map(r=>({r,needs:scale(r,people),nut:nutrition(r,people)})).filter(o=>!proteinOnly||o.nut.protein>=25);
 if(!opts.length)return [];
 let beam=[{stock:inventory(),rows:[],score:0}];
 for(let i=0;i<7;i++){
 const day=move(start,i),options=[];
 for(const b of beam){
 const seen=new Set(b.rows.map(r=>r.name));
 for(const {r,needs,nut} of opts){
 if(seen.has(r.name)&&seen.size<opts.length)continue;
 const stock=b.stock.map(x=>({...x})),a=allocate(stock,needs,day);
 const urgentFirst=i===0?new Set(a.used.filter(x=>x.day&&x.day<=move(start,1)).map(x=>x.k)).size*32:0;
 const repeats=nut.main?b.rows.filter(x=>x.mainSource===nut.main).length:0;
 const variation=(nut.main&&nut.main===b.main?13:0)+repeats*4+(b.rows.at(-1)?.customDish&&r.customDish?6:0);
 const cuisineBonus=preferred&&r.tags?.includes(preferred)?22:0;
 const score=b.score+a.score+urgentFirst+nut.boost+cuisineBonus-variation-r.mins*.025-(b.rows.at(-1)?.name===r.name?20:0);
 options.push({stock,rows:[...b.rows,{...r,day,mainSource:nut.main}],main:nut.main,score});
 // Nur die besten Zweige mit ihrem Restbestand im Speicher halten.
 if(options.length>=60){options.sort((a,b)=>b.score-a.score);options.length=14}
 }
 }
 beam=options.sort((a,b)=>b.score-a.score).slice(0,14)
 }
 return beam[0].rows
}
function analyze(p){
 const stock=inventory(),needs=new Map(),unclear=new Set();
 const days=p.rows.map(x=>{
 if(x.day<today)return {used:[],missing:[],past:true};
 const a=allocate(stock,scale(x,p.people),x.day);
 a.unclear.forEach(n=>unclear.add(n));
 for(let q of a.missing){
 let key=q.k+'|'+q.u;
 if(needs.has(key))needs.get(key).n+=q.n;
 else needs.set(key,{...q});
 }
 return a
 });
 const missing=[];
 for(let y of needs.values()){
 let n=y.n;
 for(const x of db.shop){
 if((x.forPlan&&!x.done)||foodKey(x.name)!==y.k)continue;
 let q=foodQuantity(x.name,x.qty);
 if(!q||q.u!==y.u){unclear.add(y.name);continue}
 n-=q.n;
 }
 if(n>.00001)missing.push({name:y.name,qty:qtyText({...y,n})});
 if(y.u==='?')unclear.add(y.name)
 }
 return {days,missing,unclear:[...unclear]}
}
function syncPlan(){
 const result=analyze(db.plan);
 db.shop=db.shop.filter(x=>!x.forPlan||x.done);
 for(const x of result.missing)db.shop.push({...x,id:uid(),forPlan:true,done:false});
 return result.missing.length;
}
function planSetup(){
 const p=db.plan;
 modal('Woche planen',form('plan',
 '<p>Ein Gericht pro Tag. Ich plane zuerst mit dem, was bald abläuft, und ergänze die Einkaufsliste um fehlende Mengen.</p>'+
 '<div class="pair">'+field('start','Erster Tag',p?.start>=today?p.start:today,'date','required min="'+today+'" max="9998-12-24"')+field('people','Personen',p?.people||2,'number','min="1" max="12" required')+'</div>'+
 select('limit','Maximale Kochzeit',['20 Min.','30 Min.','45 Min.','60 Min.','120 Min.'],(p?.limit||45)+' Min.')+
 select('preferred','Bevorzugte Küche',categoryChoices,(page==='ideas'&&categoryChoices.includes(dishCategory)?dishCategory:p?.preferred)||categoryChoices[0])+
 '<small>Passende Gerichte haben Vorrang. Ich ergänze andere Gerichte für Abwechslung. Cheatday und Desserts wählst du bei Bedarf selbst aus.</small>'+
 box('proteinOnly','Nur Gerichte ab ca. 25 g Protein pro Portion',!!p?.proteinOnly)+
 '<small>Vegetarisch mit Ei und Milchprodukten. Ich bevorzuge Gemüse, Obst, Vollkorn und wechselnde Eiweißquellen.</small>'+
 (p?'<small>Ersetzt den aktuellen Plan und dessen offene automatische Einkaufspositionen. Eigene Einträge bleiben erhalten.</small>':''),'Plan & Einkauf erstellen'))
}
function createPlan(v){
 const start=v.start,people=+v.people,limit=parseInt(v.limit);
 const preferred=categoryChoices.slice(1).includes(v.preferred)?v.preferred:'';
 const extra=[],proteinOnly=!!v.proteinOnly,rows=optimize(catalog(),start,people,limit,proteinOnly,preferred);
 if(!rows.length){toast('Bitte erhöhe das Zeitlimit.');return}
 db.plan={start,people,limit,rows,extra,proteinOnly,preferred};
 const n=syncPlan();commit('Woche geplant · '+n+' Einkaufspositionen ergänzt');go('plan');

}
function planView(){
 const p=db.plan;
 let head=`<section class="sub"><div class="between pageTitle"><h1>Wochenplan</h1>${p?btn('planSetup',icon('RotateCw',17)+'Neu planen','primary'):''}</div>${kTabs('plan')}`;
 if(!p){
 const list=urgent().filter(x=>role(x)!=='omit');
 return head+`<div class="split"><article class="zenCard large"><div class="heading"><em>${icon('ChefHat',24)}</em><h2>Küchenassistent</h2></div><strong>Sieben Tage.<br>Weniger Reste.</strong>
 <p>Ich plane ein Gericht pro Tag und setze fehlende Zutaten direkt auf deine Einkaufsliste.</p>
 ${btn('planSetup',icon('CalendarRange')+'Woche planen','primary')}</article>
 <article><div class="heading"><h2>Zuerst verbrauchen</h2>${addBtn('stock')}</div>${list.map(stockRow).join('')||empty('Keine Vorräte mit Fälligkeit in den nächsten drei Tagen.')}
 ${btn('go:stock','Vorräte prüfen ('+db.stock.length+')','link')}</article></div></section>`
 }
 const report=analyze(p);
 return head+`<div class="planGrid"><article><div class="between"><h2>${de(p.start)} – ${de(move(p.start,6))}</h2><small>${p.people} Pers.</small></div>
 ${p.rows.map((x,i)=>{
 const a=report.days[i],fresh=a.used.filter(y=>y.day&&y.day<=move(today,7)).map(y=>y.name);
 return '<div class="meal">'+btn('meal:'+i,`<time class="${x.day===today?'now':''}">${fmt(x.day,{weekday:'short'})}<b>${x.day.slice(-2)}</b></time><span class="grow">${esc(x.name)}<small>${x.mins} Min. · ${proText(nutrition(x,p.people))} pro Portion${x.ai?' · Ollama':''}${fresh.length?' · <em>'+esc([...new Set(fresh)].join(', '))+' zuerst</em>':''}</small></span>`,'mealEntry')+(a.past?'':ib('swap:'+i,'RefreshCw','Gericht tauschen'))+'</div>'
 }).join('')}</article>
 <div class="stack"><article><div class="heading"><em>${icon('ShoppingCart')}</em><h2>Wocheneinkauf</h2></div>
 <small>Zusätzlich zu deinen eigenen Einträgen, nach Abzug der Vorräte und bereits abgehakter Artikel.</small>
 ${report.missing.map(y=>'<div class="ingredient"><span class="grow">'+esc(y.name)+'</span>'+esc(y.qty)+'</div>').join('')||empty('Keine weiteren Zutaten nötig.')}
 ${report.unclear.length?'<p class="orange">Einheiten prüfen · '+esc(report.unclear.join(', '))+'</p>':''}
 <div class="row end">${btn('syncPlan','Liste abgleichen','link')}${btn('go:shop','Zur Einkaufsliste','primary')}</div></article>
 <article><h2>So plane ich</h2><p class="muted">${p.preferred?'Bevorzugte Küche · '+esc(p.preferred)+'. ':''}${p.proteinOnly?'Diese Woche enthält Gerichte ab geschätzten 25 g Protein pro Portion. ':''}Ich reserviere Mengen nur im Plan. Vorräte mit überschrittenem Datum lasse ich aus. Nach Änderungen an Vorräten oder Liste kannst du die Mengen neu abgleichen.</p>
 ${btn('discardPlan','Plan entfernen','link')}</article></div></div></section>`
}
function planClick(a,t,id){
 const p=db.plan;
 if(a==='planSetup')planSetup();
 if(a==='syncPlan'){syncPlan();commit('Einkaufsliste abgeglichen')}
 if(a==='discardPlan')confirmOp('Plan entfernen?','Offene automatische Einkaufspositionen des Plans werden ebenfalls entfernt.','removePlan','Entfernen');
 if(a==='removePlan'){delete db.plan;db.shop=db.shop.filter(x=>!x.forPlan||x.done);commit('Plan entfernt')}
 if(a==='meal'){
 const x=p.rows[t];
 modal(x.name,'<small>'+de(x.day)+' · '+p.people+' Pers. · '+x.mins+' Min.</small>'+tagLine(x)+proteinDetails(nutrition(x,p.people))+swapLine(x)+'<h3>Zutaten</h3>'+scale(x,p.people).map(q=>'<div class="ingredient"><span class="grow">'+esc(q.name)+'</span>'+esc(qtyText(q))+'</div>').join('')+'<h3>Zubereitung</h3><p class="pre">'+esc(x.body)+'</p><div class="row end">'+btn('planEvent:'+t,icon('CalendarPlus',17)+'Einplanen','glass')+btn('saveMeal:'+t,'Als Rezept sichern','primary')+'</div>')
 }
 if(a==='planEvent')editor('event',null,{name:p.rows[t].name,day:p.rows[t].day,time:'18:00',place:'Küche',color:'Orange'});
 if(a==='saveMeal'){const {day,...r}=p.rows[t];editor('recipe',null,r)}
 if(a==='swap'){const choices=catalog(p.extra);modal('Gericht tauschen','<p>Beim Tausch wird die Einkaufsliste neu berechnet.</p>'+menu(choices.map((x,i)=>['replaceMeal:'+t+':'+i,'Soup',x.name,x.mins+' Min. · '+proText(nutrition(x,p.people))]).filter((x,i)=>x[2]!==p.rows[t].name&&choices[i].mins<=p.limit&&!isSweet(choices[i])&&(!p.proteinOnly||nutrition(choices[i],p.people).protein>=25))));}
 if(a==='replaceMeal'){const dish=catalog(p.extra)[id];if(!dish||dish.mins>p.limit||isSweet(dish)||p.proteinOnly&&nutrition(dish,p.people).protein<25)return;p.rows[t]={...dish,day:p.rows[t].day};syncPlan();commit('Gericht und Einkauf angepasst')}
}


;
"use strict";
// Die Rezeptideen werden im Browser aus dem gerade sichtbaren Bestand berechnet.
const ingredientRoles=['Automatisch','Gemüse zum Garen','Obst für Bowls','Gegarte Hülsenfrüchte','Nicht verwenden'];
const ideaModes=['Empfohlen','Alles da','Proteinreich','Fitness-Klassiker'];
let portions=1,ideaMode=0,focusFoods=[],shortList=6,openIdeas=[],currentDish=null;
const cleanFood=s=>norm(String(s)).replace(/\s+/g,' ').replace(/^(bio[- ]|tk[- ]|frische[rns]? |tiefgekühlte[rns]? )/,'').trim();
for(const words of [
 ['skyr','skyr natur','natur skyr','skyr naturell'],['magerquark','speisequark magerstufe','quark magerstufe','magerquark natur'],
 ['tofu','naturtofu','tofu natur','natur tofu'],['räuchertofu','tofu geräuchert'],
 ['kichererbsen','kichererbsen gekocht','kichererbsen aus der dose','kichererbsen (dose)'],
 ['haferflocken','zarte haferflocken','haferflocken zart','kernige haferflocken'],
 ['vollkornnudeln','vollkornspaghetti','vollkornpasta','vollkornpenne'],['spaghetti','nudeln','pasta','penne','fusilli'],
 ['rote linsen','rote linsen trocken'],['linsen gekocht','gekochte linsen','linsen aus der dose'],
 ['kidneybohnen','kidney bohnen','kidneybohnen gekocht'],['weiße bohnen','weisse bohnen'],
 ['beeren','beerenmix','beerenmischung'],['erdbeeren','erdbeere'],['himbeeren','himbeere'],
 ['vollkornbrot','vollkorn-toast','vollkorntoast'],['skyr','skyr natur fettarm'],['quark','speisequark'],
 ['wirsing','wirsingkohl'],['rote bete','rote beete'],['pak choi','pak choy','pakchoi'],['blumenkohl','karfiol'],['kürbis','hokkaido','hokkaidokürbis'],
 ['zwiebeln','rote zwiebeln','rote zwiebel'],['champignons','braune champignons'],['milch','kuhmilch','vollmilch'],
 ['brokkoli','broccoli'],['süßkartoffeln','süßkartoffel'],['aubergine','auberginen'],
 ['kakao','backkakao','kakaopulver'],['reis','jasminreis'],['vollkornreis','naturreis'],['körniger frischkäse','hüttenkäse','körniger frischkäse vegetarisch'],
 ['passierte tomaten','passata'],['rohkakao','kakao ungesüßt'],['zartbitterschokolade','dunkle schokolade']
])for(const w of words)aliases.set(w,words[0]);
const prohibited=/kalbs|kaninchen|ziegenbraten|\bente\b|\bgans\b|gänse|wildschwein|hirsch|\breh\b|honigschinken|hähnchenbrühe|bratensoße|fett vom tier|knochenbrühe|leberwurst|kraken|tintenfisch|calamari|matjes|makrele|hummer|krebsfleisch|worcestersauce|fleisch|schinken|hähn|huhn|hühner|pute(n|$)|schwein|rind(er|fleisch|hack|$)|geflügel|lamm|wildschwein|ente(nbrust|nfleisch)|gans|wurst|salami|speck|bacon|hack(fleisch)?\b|chorizo|bratwurst|fisch|lachs|thunfisch|tunfisch|hering|sardell|sardine|forelle|kabeljau|krabbe|garnel|shrimp|scampi|muschel|meeresfr|gelatine|kollagen|parmesan|parmigiano|grana padano|pecorino|tierische[smnr]? lab|schmalz|surimi|bonito|dashi|austernsauce|chicken|beef|pork|tuna\b|anchov/i;
const excludeFood=s=>prohibited.test(String(s));
const vegKeys='wirsing|pastinaken|sellerie|frühlingszwiebeln|paprika|zucchini|karotten|brokkoli|champignons|babyspinat|lauch|aubergine|kürbis|tomaten|kirschtomaten|blumenkohl|erbsen|pak choi|spargel|fenchel|süßkartoffeln|mangold|rosenkohl|grünkohl|spitzkohl|weißkohl|porree|zuckerschoten|mais|gemüsemix|mischgemüse|gemüse|rotkohl|kohlrabi|pilze|rote bete|zwiebeln'.split('|');
const fruitKeys='bananen|äpfel|blaubeeren|himbeeren|erdbeeren|beeren|mango|birnen|birne|pfirsich|kiwi|aprikosen|kirschen|trauben|orangen|ananas|johannisbeeren|brombeeren|pflaumen'.split('|');
const pulseKeys=['kichererbsen','linsen gekocht','kidneybohnen','weiße bohnen','schwarze bohnen'];
const grainKeys=['reis','vollkornreis','quinoa','bulgur','couscous','vollkornnudeln','spaghetti','kartoffeln','hirse','buchweizen'];
const proteinKeys=['tempeh','tofu','räuchertofu','eier','skyr','magerquark','rote linsen',...pulseKeys];
const dairyKeys=['skyr','magerquark','quark','naturjoghurt'];
const knownVeg=new Set([...vegKeys,...fruitKeys,...grainKeys,...proteinKeys,...dairyKeys,...'frühlingszwiebeln|risottoreis|gurke|haferflocken|avocados|milch|walnüsse|sojasauce|sesam|gemüsebrühe|vollkornbrot|olivenöl|rapsöl|knoblauch|butter|schnittlauch|basilikum|veganer hartkäse|vegetarischer hartkäse|veganer reibekäse|vegetarischer feta|vegane currypaste|kokosmilch|passierte tomaten|zitronen|kaffee|espresso|kakao|zimt|tomatenmark|erdnussmus|sojamilch|hafermilch|mandeln|leinsamen|petersilie|rucola|salz|pfeffer|wasser|mehl|honig|udon|misopaste|vollkornmehl|edamame|salat|dinkelmehl|vollkornwraps|zartbitterschokolade'.split('|')]);
const veggieRecipe=r=>!excludeFood([r.name,r.items,r.body].join(' '))&&(r.vegetarian===true||parts(r).every(y=>knownVeg.has(foodKey(y.name))));
function role(x){
 const k=foodKey(x.name);
 if(excludeFood(x.name)||x.place==='Haushalt'||x.role===ingredientRoles[4]||x.day&&x.day<today)return 'omit';
 const explicit=ingredientRoles.indexOf(x.role);
 if(explicit>0)return ['','veg','fruit','pulse'][explicit];
 if(vegKeys.includes(k))return 'veg';
 if(fruitKeys.includes(k))return 'fruit';
 if(pulseKeys.includes(k))return 'pulse';
 if(grainKeys.includes(k))return 'grain';
 if(proteinKeys.includes(k)||dairyKeys.includes(k))return 'protein';
 return knownVeg.has(k)?'other':'unknown'
}
// Näherungswerte der gezählten Quellen pro 100 g bzw. pro Ei. Trockenware vor dem Kochen wiegen.
const proteinRates=new Map(Object.entries({
 'skyr':10,'magerquark':12,'tofu':15,'räuchertofu':15,'haferflocken':13,'kichererbsen':7.5,'spaghetti':13,'vollkornnudeln':13,'rote linsen':26,'linsen gekocht':9,'milch':3.4,'erbsen':7,'naturjoghurt':3.5
}));
function countedProtein(q){
 if(q.k==='eier'&&q.u==='Stück')return q.n*7;
 if(q.k==='kichererbsen'&&q.u==='Dose')return q.n*2.4*7.5;
 if(q.u!==(q.k==='milch'?'ml':'g'))return 0;
 return (proteinRates.get(q.k)||0)*q.n/100
}
function nutrition(r,n=1){
 const ingredients=scale(r,n),keys=ingredients.map(q=>q.k);
 const sources=ingredients.map(q=>({...q,g:countedProtein(q)/n})).filter(q=>q.g>0).sort((a,b)=>b.g-a.g);
 const protein=sources.reduce((sum,y)=>sum+y.g,0);
 const produce=keys.some(k=>vegKeys.includes(k)||fruitKeys.includes(k)||k==='gurke')||r.produce===true;
 const fiber=keys.some(k=>pulseKeys.includes(k)||k.includes('vollkorn')||['haferflocken','rote linsen','walnüsse','quinoa','bulgur'].includes(k));
 return {protein,produce,fiber,sources,main:sources[0]?.k||'',boost:Math.min(protein/25,1)*19+(produce?5:0)+(fiber?5:0)}
}
function proText(n){return n.protein>=1?'≈ '+Math.round(n.protein)+' g Protein':'Protein offen'}
const quickProtein=[
 ['Knuspertofu mit Erbsen & Couscous','Tofu, 160 g|Erbsen, 100 g|Couscous, 65 g|Zitronen, 0.5 Stück|Olivenöl, 5 ml','Couscous nach Packungsangabe quellen lassen. Erbsen in Wasser gar kochen. Tofu würfeln und in Öl rundum anbraten. Mit Couscous und Erbsen vermengen, mit Zitronensaft abschmecken.'],
 ['Kräuterquark auf Vollkornbrot','Magerquark, 220 g|Gurke, 0.5 Stück|Vollkornbrot, 2 Scheiben|Schnittlauch, 0.5 Bund','Quark mit etwas Wasser glatt rühren. Gurke waschen und fein würfeln. Schnittlauch schneiden, mit Gurke und Quark verrühren, abschmecken und auf geröstetes Brot streichen.'],
 ['Spinat-Rührei mit Bohnencreme','Eier, 3 Stück|Babyspinat, 100 g|Kichererbsen, 120 g|Olivenöl, 5 ml','Gegarte Kichererbsen abspülen, abtropfen lassen und mit Wasser und einer Prise Salz pürieren. Spinat in Öl dünsten. Eier verquirlen und unter Rühren vollständig stocken lassen. Mit dem Püree servieren.'],
 ['Räuchertofu mit Pak Choi','Räuchertofu, 180 g|Pak Choi, 200 g|Udon, 150 g|Sojasauce, 10 ml','Udon nach Packungsangabe kochen. Pak Choi waschen, Stiele und Blätter separat schneiden. Tofu würfeln und in einer beschichteten Pfanne anrösten. Erst Stiele, dann Blätter mit wenig Wasser mitgaren. Nudeln und Sojasauce unterheben.']
].map(([name,s,body])=>({name,mins:20,serves:1,items:s.replaceAll('|','\n'),body}));
const classicIdeas=[
 ['Skyr-Pancakes mit Banane',15,'Skyr, 200 g|Haferflocken, 60 g|Eier, 1 Stück|Bananen, 1 Stück|Blaubeeren, 50 g',
 'Haferflocken fein mahlen. Banane zerdrücken und mit Ei, der Hälfte des Skyrs und den Flocken verrühren. Fünf Minuten ruhen lassen. Kleine Pfannkuchen in einer beschichteten Pfanne bei mittlerer Hitze durchbacken. Mit restlichem Skyr und Beeren servieren.',
 'Skyr ersetzt einen Teil der Milch und dient als Topping. Haferflocken ersetzen Weißmehl.',5],
 ['Cremige Spinatpasta mit Skyr',20,'Spaghetti, 90 g|Skyr, 170 g|Babyspinat, 100 g|Kirschtomaten, 100 g|Olivenöl, 10 ml',
 'Pasta bissfest kochen und etwas Nudelwasser auffangen. Tomaten halbieren, in Öl schmoren und den Spinat zusammenfallen lassen. Die Pfanne vom Herd nehmen. Skyr mit etwas abgekühltem Nudelwasser cremig rühren und unter die Nudeln heben. Danach nicht mehr aufkochen.',
 'Skyr bindet die Sauce anstelle von Sahne. Spinat und Tomaten ergänzen das Gericht.',6],
 ['Tiramisu-Oats',10,'Skyr, 150 g|Magerquark, 100 g|Haferflocken, 50 g|Kaffee, 60 ml|Kakao, 5 g|Bananen, 1 Stück',
 'Kaffee aufbrühen und abkühlen lassen. Flocken mit dem Kaffee mischen. Banane zerdrücken und mit Quark und Skyr verrühren. Abwechselnd ins Glas schichten, mit Kakao bestäuben und mindestens 30 Minuten kalt stellen.',
 'Skyr und Magerquark ersetzen Mascarpone. Die Haferflocken übernehmen die Rolle der Löffelbiskuits.',7,'Süß'],
 ['Linsen-Bolognese',30,'Rote Linsen, 75 g|Vollkornnudeln, 80 g|Karotten, 1 Stück|Passierte Tomaten, 200 g|Olivenöl, 10 ml',
 'Karotte fein würfeln und in Öl anschwitzen. Gewaschene rote Linsen und Tomaten zugeben. Mit Wasser nach Bedarf aufgießen und etwa 20 Minuten weich köcheln. Pasta separat garen und mit der Sauce servieren.',
 'Rote Linsen geben der Bolognese Biss und ersetzen die klassische Fleischeinlage. Dazu gibt es Vollkornpasta.',8],
 ['Ofenkartoffel mit Skyr-Tzatziki',45,'Kartoffeln, 300 g|Skyr, 250 g|Gurke, 0.5 Stück|Knoblauch, 1 Zehe|Olivenöl, 10 ml',
 'Kartoffeln waschen, halbieren, mit Öl bestreichen und bei 200 °C je nach Größe etwa 35–40 Minuten weich backen. Gurke grob raspeln und ausdrücken. Mit Skyr und fein geriebenem Knoblauch vermengen. Auf den heißen Kartoffeln anrichten.',
 'Der Dip aus Skyr und Gurke ersetzt Sour Cream.'],
 ['Schoko-Creme mit Banane',5,'Skyr, 150 g|Magerquark, 100 g|Bananen, 1 Stück|Kakao, 10 g',
 'Eine reife Banane fein zerdrücken. Mit Kakao und Quark glattrühren, den Skyr unterziehen und gekühlt servieren.',
 'Die Süße kommt von der Banane. Quark und Skyr ersetzen die Sahne einer klassischen Schokocreme.',4,'Süß'],
 ['Rührtofu auf Vollkornbrot',15,'Tofu, 180 g|Vollkornbrot, 2 Scheiben|Babyspinat, 80 g|Olivenöl, 10 ml',
 'Tofu abtupfen, grob zerkrümeln und in Öl goldbraun braten. Den Spinat kurz mitgaren. Abschmecken und auf geröstetem Brot servieren.',
 'Zerbröselter Naturtofu bildet die Basis anstelle von Rührei.'],
 ['Mac & Cream mit Kürbis',30,'Vollkornnudeln, 90 g|Kürbis, 200 g|Magerquark, 150 g|Milch, 50 ml',
 'Kürbis würfeln und weich dünsten. Nudeln garen. Kürbis mit Milch pürieren und leicht abkühlen lassen. Quark unterrühren, kräftig würzen und mit den Nudeln mischen.',
 'Kürbis und Quark machen die Sauce auch ohne Schmelzkäse cremig.'],
 ['Kichererbsen-Wrap mit Kräuterdip',15,'Vollkornwraps, 2 Stück|Kichererbsen, 120 g|Skyr, 170 g|Gurke, 0.5 Stück|Schnittlauch, 0.5 Bund',
 'Gegarte Kichererbsen abtropfen lassen und grob zerdrücken. Gurke würfeln. Schnittlauch schneiden und unter den Skyr rühren. Wraps erwärmen, bestreichen, belegen und fest aufrollen.',
 'Skyr ersetzt die Mayonnaise im Wrap. Kichererbsen sorgen für eine sättigende Füllung.'],
 ['Pfannenpizza mit Quarkboden',25,'Magerquark, 200 g|Vollkornmehl, 100 g|Passierte Tomaten, 80 g|Paprika, 1 Stück|Babyspinat, 50 g|Olivenöl, 5 ml',
 'Mehl mit der Hälfte des Quarks und einer Prise Salz verkneten. Bei Bedarf etwas Wasser zugeben. Dünn ausrollen und in wenig Öl von beiden Seiten durchbacken. Gemüse klein schneiden und separat mit den Tomaten garen. Auf dem Boden verteilen und mit dem restlichen Quark abschließen.',
 'Magerquark steckt im Pizzaboden und wird nach dem Backen als cremiger Belag verwendet.']
];
function classics(){return classicIdeas.map(([name,mins,s,body,swap,pic=4,kind='Hauptgericht'])=>({name,mins,serves:1,items:s.replaceAll('|','\n'),body,swap,pic,kind}))}


// Pro Kombination wird ein eigenes Rezept mit überprüfbaren Mengen erzeugt.
function pantryFoods(){
 const foods=new Map();
 for(const x of db.stock.slice().sort(byDate)){
  const k=foodKey(x.name),type=role(x);
  if(type==='omit'||foods.has(k))continue;
  foods.set(k,{...x,k,type})
 }
 return [...foods.values()]
}
function freestyle(prefer=[]){
 const all=pantryFoods().filter(x=>!x.name.includes(',')&&x.type!=='unknown').sort((x,y)=>Number(prefer.includes(y.k))-Number(prefer.includes(x.k)));
 const find=k=>all.find(x=>x.k===k),ofType=t=>all.filter(x=>x.type===t);
 const fruit=ofType('fruit'),greens=ofType('veg'),grains=ofType('grain'),dairy=ofType('protein').filter(x=>dairyKeys.includes(x.k));
 const proteins=all.filter(x=>['protein','pulse'].includes(x.type)),out=[];
 const line=(x,g,pieces=1)=>x.name+', '+(quantity(x.qty)?.u==='Stück'?pieces+' Stück':g+' g');
 function add(name,mins,lines,body,kind='Hauptgericht'){
  out.push({name:name.slice(0,100),serves:1,items:lines.join('\n'),body,kind,mins,pic:4,vegetarian:true,customDish:true,produce:lines.some(l=>['veg','fruit'].includes(find(foodKey(l.split(',')[0]))?.type))})
 }
 const oats=find('haferflocken');
 for(const milk of dairy){
  for(const f of fruit){
   const fruits=[f,...fruit.filter(y=>y!==f&&prefer.includes(y.k))].slice(0,3);
   const extras=['walnüsse','mandeln','leinsamen','zimt','kakao','erdnussmus'].map(find).filter(x=>x&&prefer.includes(x.k));
   const ingredients=[milk.name+', 200 g',...fruits.map(x=>line(x,100))];
   const prep='Obst waschen, bei Bedarf schälen, entkernen und klein schneiden. Tiefkühlbeeren gründlich erhitzen und abkühlen lassen. ';
   const label=milk.name+' mit '+fruits.map(x=>x.name).join(' & ');
   add(label,5,ingredients,prep+milk.name+' cremig rühren und das Obst darauf verteilen.','Frühstück');
   if(oats||extras.length)add('Frühstücksbowl · '+label,10,[...ingredients,...(oats?[oats.name+', 55 g']:[]),...extras.map(x=>x.name+(x.k==='zimt'?', 1 g':', 10 g'))],prep+milk.name+' mit etwas Wasser verrühren. '+(oats?'Haferflocken unterheben und 5 Minuten quellen lassen. ':'')+'Obst'+(extras.length?' und Toppings':'')+' darauf verteilen.','Frühstück')
  }
 }
 if(oats)for(const milk of dairy)add('Overnight Oats mit '+milk.name,5,[oats.name+', 60 g',milk.name+', 200 g'],'Flocken mit der Creme und 80 ml Wasser verrühren. Abgedeckt über Nacht im Kühlschrank ziehen lassen.','Frühstück');
 const fresh=all.filter(x=>['gurke','tomaten','kirschtomaten','paprika','salat','rucola','avocados'].includes(x.k));
 for(const milk of dairy){
  if(!fresh.length)break;
  const veg=fresh.slice(0,4),pulses=ofType('pulse'),pulse=pulses[0];
  const base=[milk.name+', 200 g',...veg.map(x=>line(x,100))];
  const prep='Gemüse waschen, putzen und klein schneiden. '+milk.name+' mit etwas Wasser cremig rühren und kräftig abschmecken. ';
  const name=veg.map(x=>x.name).join(' & ')+' mit '+milk.name;
  add('Salat · '+name,10,base,prep+'Dressing unter das Gemüse heben.');
  if(pulse)add(pulse.name+'-Salat mit '+milk.name,10,[...base,pulse.name+', 150 g'],prep+pulse.name+' gegart und abgetropft mit dem Gemüse und Dressing mischen.')
 }
 function hot(p,v,g){
  const dip=dairyKeys.includes(p.k),egg=p.k==='eier',pulse=p.type==='pulse',lentil=p.k==='rote linsen';
  const lines=[p.name+', '+(dip?'250 g':egg?'3 Stück':pulse?'180 g':lentil?'80 g':'180 g')];
  let body='';
  if(g){lines.push(g.name+(g.k==='kartoffeln'?', 250 g':', 75 g'));body+=g.name+' in Salzwasser garen und abgießen. '}
  if(lentil)body+='Rote Linsen waschen, nach Packungsangabe weich kochen und abgießen. ';
  if(v.length){
   lines.push(...v.map(x=>line(x,x.k==='zwiebeln'?50:v.length>1?100:180)));
   body+='Gemüse putzen, klein schneiden und in der beschichteten Pfanne mit etwas Wasser zugedeckt vollständig garen. Festes Gemüse zuerst zugeben. '
  }
  if(dip)body+=p.name+' mit etwas Wasser, Salz und Pfeffer zu einem Dip verrühren und separat dazu reichen.';
  else if(egg)body+='Eier verquirlen und in der Pfanne unter Rühren vollständig stocken lassen.';
  else if(pulse||lentil)body+=p.name+' gegart und abgetropft in der Pfanne mit erhitzen. Abschmecken.';
  else body+=p.name+' würfeln, in einer zweiten beschichteten Pfanne rundum anrösten. Alles zusammen anrichten und würzen.';
  const first=g?g.name:v.map(x=>x.name).join(' & ');
  const name=first+(g&&v.length?' & '+v[0].name:'')+' mit '+(egg?'Rührei':p.name+(dip?'-Dip':''));
  add(name,g||lentil?30:20,lines,body)
 }
 for(const p of proteins){
   if(greens.length){
    const selectedGreens=greens.filter(x=>prefer.includes(x.k));
    if(selectedGreens.length>1)hot(p,selectedGreens,grains.find(x=>prefer.includes(x.k)));
    hot(p,[greens[0]],null);
    if(grains.length||greens.length>1)hot(p,greens.slice(0,3),grains[0]);
    if(grains.length&&greens.length>1)hot(p,greens.slice(0,3),null)
   }
   if(grains.length&&(!greens.length||prefer.includes(grains[0].k)))hot(p,[],grains[0])
 }
 if(proteins.length){
  for(const v of greens.slice(1))hot(proteins[0],[v],null);
  for(const g of grains.slice(1))hot(proteins[0],greens.slice(0,3),g)
 }
 if(!proteins.length&&greens.length){
  for(const v of greens){
   let veggies=[v,...greens.filter(x=>x!==v)].slice(0,3);
   if(grains.length||veggies.length>1)add('Gemüsepfanne mit '+v.name,25,[...veggies.map(x=>line(x,130)),...(grains.length?[grains[0].name+(grains[0].k==='kartoffeln'?', 250 g':', 75 g')]:[])],(grains.length?grains[0].name+' separat in Salzwasser gar kochen. ':'')+'Gemüse putzen, würfeln und zugedeckt mit etwas Wasser in der Pfanne vollständig durchgaren. Alles vermengen und würzen.')
  }
 }
 return out
}
function matchDish(r,n,stock=inventory()){
 const needs=scale(r,n),nut=nutrition(r,n),a=allocate(stock.map(x=>({...x})),needs,today);
 const ready=!a.missing.length,have=needs.length-a.missing.length;
 const soon=[...new Set(a.used.filter(x=>x.day&&x.day<=move(today,3)).map(x=>x.name))];
 const score=(ready?80:0)+have/needs.length*42+nut.boost*1.6+Math.min(a.score,65)*.45+soon.length*5+(r.swap?6:0);
 return {r,needs,nut,a,ready,have,soon,score}
}
function rankedDishes(n=1,mode=0,focus=[],category=''){
 const stock=inventory();
 const choices=catalog([],focus).filter(r=>!category||r.tags.includes(category)).map(r=>matchDish(r,n,stock)).filter(x=>
  (!mode||[false,x.ready,x.nut.protein>=25,!!x.r.swap][mode])&&focus.every(k=>x.needs.some(q=>q.k===k)));
 const matched=choices.filter(x=>x.a.used.length);
 const sorted=(!category&&mode===0&&matched.length?matched:choices).sort((a,b)=>b.score-a.score);
 // Ähnliche Varianten einer Pfanne erst nach unterschiedlichen Gerichten zeigen.
 const seen=new Set(),later=[],first=[];
 for(const dish of sorted){
   const key=dish.ready+'|'+dish.r.name.split(' mit ')[0];
   if(dish.r.customDish&&seen.has(key))later.push(dish);
   else {seen.add(key);first.push(dish)}
 }
 return [...first.filter(x=>x.ready),...later.filter(x=>x.ready),...first.filter(x=>!x.ready),...later.filter(x=>!x.ready)]
}
function shoppingDelta(missing,unclear=[]){
 const pending=new Map(),unresolved=new Set(unclear.map(foodKey));
 for(const q of missing){
  const k=q.k+'|'+q.u;
  if(!pending.has(k))pending.set(k,{...q,n:0});
  pending.get(k).n+=q.n;
 }
 for(const item of db.shop){
  const k=foodKey(item.name),q=foodQuantity(item.name,item.qty);
  if(!q||!pending.has(k+'|'+q.u)){unresolved.add(k);continue}
  pending.get(k+'|'+q.u).n-=q.n;
 }
 const list=[...pending.values()].filter(q=>q.n>.00001);
 return {list:list.filter(q=>q.u!=='?'&&!unresolved.has(q.k)),check:list.filter(q=>q.u==='?'||unresolved.has(q.k))}
}
function addShortage(r,n){
 const {a}=matchDish(r,n),{list,check}=shoppingDelta(a.missing,a.unclear);
 for(const q of list)db.shop.push({name:q.name,qty:qtyText(q),done:false,id:uid()});
 commit((list.length?list.length+' Einkaufspositionen ergänzt':'Keine weiteren Positionen')+(check.length?' · Mengen prüfen':''))
}


const swapLine=r=>r.swap?'<div class="swapHint"><b>Fitness-Tausch</b> '+esc(r.swap)+'</div>':'';
const portionName=n=>n+' Portion'+(n>1?'en':'');
function proteinDetails(nut){
 return '<details class="proInfo"><summary>'+proText(nut)+' pro Portion</summary><p class="muted">'+(nut.sources.length?nut.sources.map(x=>esc(x.name)+' ≈ '+(+x.g.toFixed(1)).toLocaleString('de-DE')+' g').join(' · '):'Für diese Zutaten liegen keine passenden Werte vor.')+'</p><small>Schätzung aus den aufgeführten Quellen. Weitere Zutaten sind nicht eingerechnet. Je nach Produkt und Größe weichen die Werte ab. Nudeln und rote Linsen werden trocken gewogen, Kichererbsen abgetropft (240 g pro Dose). Richtwerte nach DGE und Produktangaben, z. B. Arla Skyr Natur.</small></details>'
}
function dishIngredients(d,action){
 const {a,needs,nut}=d,{list,check}=shoppingDelta(a.missing,a.unclear);
 const used=inventory();
 return proteinDetails(nut)+'<h3>Zutaten · '+d.have+' von '+needs.length+' da</h3>'+needs.map(q=>{
  const result=allocate(used,[q],today),m=result.missing[0];
  const info=m?(result.unclear.length?'Einheit prüfen':m.u==='?'?'Menge prüfen':'Es fehlen '+qtyText(m)):'Vorrätig';
  return '<div class="ingredient">'+(m?icon('ShoppingCart',17):'<em>'+icon('CircleCheck',17)+'</em>')+'<span class="grow">'+esc(q.name)+'<small class="'+(m?'orange':'')+'">'+esc(info)+'</small></span>'+esc(qtyText(q))+'</div>'
 }).join('')+(a.unclear.length?'<p class="orange">Andere Einheiten im Vorrat · '+esc([...new Set(a.unclear)].join(', '))+'</p>':'')+
 (list.length?'<p class="muted">Zusätzlich zur Liste · '+list.map(x=>esc(x.name+' '+qtyText(x))).join(' · ')+'</p>'+btn(action,icon('ShoppingCart',17)+'Fehlmengen ergänzen ('+list.length+')','glass wide'):a.missing.length&&!check.length?'<p>Schon auf der Einkaufsliste oder abgehakt.</p>':'')+
 (check.length?'<p class="orange">Einheiten vor dem Einkauf prüfen · '+check.map(x=>esc(x.name)).join(', ')+'</p>'+btn('go:shop','Einkaufsliste öffnen','link'):'')
}
function ideaTile(d,i){
 const {r,a,needs,nut,ready,have,soon}=d;
 const subline=r.tags.length?r.tags.join(' · '):r.swap?'Fitness-Klassiker':r.customDish?'Vorratsidee':'Rezeptidee';
 const hasPic=dishHasPic(r.pic);
 return '<article class="dish">'+btn('dish:'+i,
 '<span class="food pic'+(hasPic?r.pic:4)+'">'+(hasPic?'':'<span class="dishGlyph">'+icon(categoryIcons[dishCategories.indexOf(r.tags[0])]||(r.kind==='Frühstück'?'Coffee':r.kind==='Süß'?'Cherry':r.customDish?'Salad':'CookingPot'),54)+'</span>')+
 '<small>'+subline+' · '+r.mins+' Min.</small><b>'+esc(r.name)+'</b></span>'+
 '<span class="between dishStats"><em>'+proText(nut)+(nut.protein>=1?'<small>pro Portion</small>':'')+'</em><span class="tag '+(ready?'ready':'')+'">'+(ready?'Alles da':have+'/'+needs.length+' da')+'</span></span>'+
 '<span class="dishMeta">'+(soon.length?'<span class="yellow">'+icon('Clock',15)+' Zuerst verbrauchen · '+esc(soon.join(', '))+'</span>':'')+
 (ready?'<small>'+esc(needs.map(q=>q.name).join(' · '))+'</small>':'<small>Fehlt · '+esc(a.missing.map(q=>q.name).join(', '))+'</small>')+
 (r.swap?'<small class="tip">'+esc(r.swap)+'</small>':'')+'</span>'+
 '<span class="between dishLink">Rezept öffnen '+icon('ChevronRight',16)+'</span>','dishOpen')+'</article>'
}
let expandedFoods=false;
function ideasView(){
 const foods=pantryFoods(),unknown=foods.filter(x=>x.type==='unknown'),omitted=db.stock.filter(x=>role(x)==='omit').length;
 focusFoods=focusFoods.filter(k=>foods.some(x=>x.k===k));
 openIdeas=rankedDishes(portions,ideaMode,focusFoods,dishCategory);
 const chips=foods.map((x,i)=>btn('pickFood:'+i,(focusFoods.includes(x.k)?icon('Check',14):'')+esc(x.name)+(x.type==='unknown'?' ?':''),'chip'+(focusFoods.includes(x.k)?' picked':'')+(x.day&&x.day<=move(today,3)?' soon':''))).filter((s,i)=>expandedFoods||i<9||focusFoods.includes(foods[i].k));
 const ready=openIdeas.filter(x=>x.ready).length;
 return `<section class="sub kitchenIdeas"><div class="between pageTitle"><h1>Küche</h1>${btn('planSetup',icon('CalendarRange',17)+'Woche planen','primary')}</div>${kTabs('ideas')}
 <article class="pantryPanel"><div class="between pantryHeader"><div><em class="vegLabel">${icon('Leaf',16)} Vegetarisch · mit Ei & Milchprodukten</em><h2>Was möchtest du verwerten?</h2></div>
 <div class="row portionPicker">${ib('portions:-1','Minus','Eine Portion weniger','ib glass',16)}<b>${portionName(portions)}</b>${ib('portions:1','Plus','Eine Portion mehr','ib glass',16)}</div></div>
 <div class="chips">${btn('allFood','Alle Vorräte · '+foods.length,'chip'+(!focusFoods.length?' picked':''))}${chips.join('')}${foods.length>9&&(expandedFoods||chips.length<foods.length)?btn('expandFood',expandedFoods?'Weniger':'+ '+(foods.length-chips.length)+' weitere','chip'):''}${btn('new:stock',icon('Plus',15)+'Vorrat','chip addStock')}</div>
 <small>${focusFoods.length?'Alle ausgewählten Zutaten müssen enthalten sein.':'Wähle Zutaten, die ins Gericht sollen. Gold markiert, was bald fällig ist.'} ${omitted?omitted+' Einträge ausgelassen.':''}</small>
 ${unknown.length?'<div class="unassigned"><small>Unbekannte Zutaten für eigene Kombinationen zuordnen</small>'+unknown.map(x=>btn('edit:stock:'+x.id,esc(x.name)+icon('Pencil',13),'link')).join('')+'</div>':''}
 <details class="how"><summary>Wie werden die Vorschläge berechnet?</summary><p>Ich prüfe deine Mengen für die gewählten Portionen. Zeitnah fällige Zutaten, Eiweißquellen, Obst, Gemüse, Hülsenfrüchte und Vollkorn bekommen Vorrang. „Proteinreich“ filtert ab geschätzten 25 g Eiweiß je Portion. Wasser, Salz und Pfeffer gelten als Grundausstattung.</p><p>Abgelaufene Vorräte, Haushaltsartikel und ausgeschlossene Lebensmittel werden nicht angerechnet. Unbekannte Zutaten lassen sich im Vorrat zuordnen oder in einem geprüften eigenen Rezept nutzen. Bitte prüfe zusammengesetzte Produkte auf tierische Bestandteile. Bei Käse auf mikrobielles Lab achten.</p></details>
 </article>
 ${categoryPicker()}
 <div class="between ideaControls">${tabs(ideaModes,'ideaFilter',ideaModes[ideaMode])}<small aria-live="polite">${dishCategory?dishCategory+' · ':''}${openIdeas.length} ${openIdeas.length===1?'Idee':'Ideen'} · ${ready} direkt machbar</small></div>
 ${openIdeas.length?'<section class="grid">'+openIdeas.slice(0,shortList).map(ideaTile).join('')+'</section>':ideaNotice()}
 ${openIdeas.length>shortList?'<div class="row end">'+btn('moreIdeas','Mehr Gerichte anzeigen '+icon('ChevronDown',17),'glass')+'</div>':''}
 </section>`
}
function dishView(d){
 currentDish=d;
 const {r}=d,saved=db.recipe.find(x=>norm(x.name)===norm(r.name));
 modal(r.name,(dishHasPic(r.pic)?'<div class="food pic'+r.pic+'"></div>':'')+
 '<p class="row">'+icon('Clock',16)+r.mins+' Min. · '+portionName(portions)+' · vegetarisch</p>'+tagLine(r)+swapLine(r)+dishIngredients(d,'dishShop')+
 '<h3>Zubereitung</h3><p class="pre">'+esc(r.body)+'</p><div class="row end">'+btn('dishEvent',icon('CalendarPlus',17)+'Kalender','glass')+
 (saved?btn('edit:recipe:'+saved.id,icon('Pencil',17)+'Bearbeiten','glass'):btn('dishSave',icon('BookOpen',17)+'Rezept sichern','glass'))+
 (db.plan?.rows.some(x=>x.day>=today)&&(!db.plan.proteinOnly||nutrition(r,db.plan.people).protein>=25)?btn('dishPlan','In den Wochenplan','primary'):'')+'</div>')
}
function ideaClick(a,t){
 switch(a){
 case 'pickCategory':{const chosen=dishCategories[t]||'';dishCategory=chosen===dishCategory?'':chosen;break}
 case 'shelfFilter':shelfCategory=dishCategories[+t-1]||'';render();return;
 case 'shelfIdeas':dishCategory=shelfCategory;ideaMode=0;focusFoods=[];shortList=6;go('ideas');return;
 case 'ideaFilter':ideaMode=+t;break;
 case 'portions':portions=Math.max(1,Math.min(12,portions+(+t)));break;
 case 'expandFood':expandedFoods=!expandedFoods;break;
 case 'pickFood':{const k=pantryFoods()[t]?.k;if(k)focusFoods=focusFoods.includes(k)?focusFoods.filter(x=>x!==k):[...focusFoods,k];break}
 case 'resetIdeas':dishCategory='';ideaMode=0;portions=1;focusFoods=[];break;
 case 'allFood':focusFoods=[];break;
 case 'moreIdeas':shortList+=6;render();return;
 case 'dish':dishView(openIdeas[t]);return;
 case 'dishShop':addShortage(currentDish.r,portions);return;
 case 'dishSave':editor('recipe',null,currentDish.r);return;
 case 'dishEvent':editor('event',null,{name:currentDish.r.name,day:today,time:'18:00',place:'Küche',color:'Orange'});return;
 case 'dishPlan':modal('Gericht ersetzen','<p>'+esc(currentDish.r.name)+' wird für '+db.plan.people+' Personen eingeplant. Wähle das bisherige Gericht aus. Die Einkaufsliste wird neu berechnet.</p>'+menu(db.plan.rows.flatMap((x,i)=>x.day<today?[]:[['insertDish:'+i,'CalendarRange',when(x.day),x.name]])));return;
 case 'insertDish':{const day=db.plan.rows[t].day;db.plan.rows[t]={...currentDish.r,day};syncPlan();commit('Gericht und Einkauf angepasst');go('plan');return}
 default:return
 }
 shortList=6;render()
}


;
"use strict";
const dishCategories=['Cheatday','Asiatisch','Gut bürgerlich','Mediterran','Mexikanisch','Fitnessdessert'];
const [treat,asian,hearty,mediterranean,mexican,dessert]=dishCategories;
const categoryIcons=['Flame','Soup','CookingPot','Leaf','Sun','Cherry'];
const categoryChoices=['Keine Präferenz',asian,hearty,mediterranean,mexican];
let dishCategory='',shelfCategory='';
const dishHasPic=n=>Number.isInteger(n)&&n>=0&&n<=14&&n!==4;
for(const group of [
 ['limetten','limette'],['maistortillas','maistortilla','mais-tortillas'],['schwarze bohnen','schwarze bohnen gekocht'],
 ['kidneybohnen','kidneybohnen aus der dose'],['sojasauce','sojasoße'],['frühlingszwiebeln','frühlingszwiebel','lauchzwiebeln'],
 ['makkaroni','hörnchennudeln'],['paniermehl','semmelbrösel'],['puderzucker','staubzucker'],['ahornsirup','ahornsirup natur'],
 ['ingwer','ingwerwurzel'],['reisessig','japanischer reisessig'],['koriander','koriandergrün']
])for(const word of group)aliases.set(word,group[0]);
for(const item of 'makkaroni|vegetarischer cheddar|paniermehl|burgerbrötchen|ketchup|gewürzgurken|ahornsirup|reisessig|ingwer|limetten|koriander|maistortillas|paprikapulver|kreuzkümmel|senf|muskat|zucker|puderzucker|saure sahne|vegetarischer mozzarella|oregano|chili|schwarze oliven|vanille|sahne|sesamöl|sauerkraut|weichweizengrieß|seidentofu|tortillachips|weizenmehl|erdnüsse|apfelmus'.split('|'))knownVeg.add(item);

// Mengen für eine Portion. Kategorien sind unabhängig von der berechneten Proteinmenge.
const regionalRecipes=[
 [[treat],'Mac & Cheese mit Knusperkruste',30,9,
 'Makkaroni, 100 g|Milch, 150 ml|Vegetarischer Cheddar, 70 g|Butter, 15 g|Mehl, 10 g|Paniermehl, 15 g',
 'Makkaroni knapp bissfest kochen. In der Hälfte der Butter das Mehl anschwitzen. Milch langsam unter Rühren zugeben und drei Minuten köcheln. Den geriebenen Cheddar darin schmelzen. Mit den Nudeln mischen und in eine kleine Auflaufform füllen. Paniermehl mit der übrigen Butter darübergeben und bei 220 °C etwa zehn Minuten goldbraun backen.'],
 [[treat],'Crispy-Tofu-Burger',25,4,
 'Tofu, 180 g|Burgerbrötchen, 1 Stück|Eier, 1 Stück|Paniermehl, 35 g|Gewürzgurken, 1 Stück|Salat, 30 g|Ketchup, 20 ml|Rapsöl, 15 ml',
 'Tofu trocken tupfen, in breite Scheiben schneiden und würzen. In verquirltem Ei und anschließend in Paniermehl wenden. In Öl auf beiden Seiten knusprig durchbraten. Brötchen anrösten. Mit Ketchup, Salat, Gurkenscheiben und Tofu belegen.'],
 [[treat,mexican],'Nachos mit Bohnen und Käse',20,4,
 'Tortillachips, 90 g|Schwarze Bohnen, 120 g|Mais, 60 g|Vegetarischer Cheddar, 60 g|Tomaten, 1 Stück|Saure Sahne, 40 g|Limetten, 0.5 Stück',
 'Tortillachips in einer kleinen Form verteilen. Gegarte, abgetropfte Bohnen, Mais und geriebenen Käse daraufgeben. Bei 200 °C acht bis zehn Minuten überbacken. Mit Tomatenwürfeln, einem Klecks saurer Sahne und Limettensaft servieren.'],
 [[treat,hearty],'Kaiserschmarrn mit Apfelmus',25,4,
 'Eier, 2 Stück|Milch, 100 ml|Mehl, 65 g|Zucker, 10 g|Butter, 15 g|Puderzucker, 5 g|Apfelmus, 100 g',
 'Eier trennen. Eigelb, Milch und Mehl glatt rühren. Eiweiß mit Zucker steif schlagen und unterheben. In Butter bei mittlerer Hitze zugedeckt stocken lassen. Vierteln, wenden, mit zwei Gabeln zerteilen und vollständig durchbacken. Mit Puderzucker bestäuben und mit Apfelmus anrichten.','Süß'],
 [[asian],'Teriyaki-Tofu mit Brokkoli',25,10,
 'Tofu, 180 g|Reis, 70 g|Brokkoli, 160 g|Sojasauce, 20 ml|Ahornsirup, 10 ml|Reisessig, 10 ml|Sesam, 5 g|Frühlingszwiebeln, 1 Stück',
 'Reis nach Packungsangabe garen. Brokkoli in Röschen teilen und bissfest dämpfen. Tofu würfeln und in einer beschichteten Pfanne goldbraun anrösten. Sojasauce, Ahornsirup und Reisessig mischen, zum Tofu geben und kurz glasieren. Mit Reis und Brokkoli anrichten. Sesam und feine Frühlingszwiebelringe darüberstreuen.'],
 [[asian],'Erdnuss-Udon mit Räuchertofu',20,4,
 'Udon, 180 g|Räuchertofu, 170 g|Karotten, 1 Stück|Erdnussmus, 25 g|Sojasauce, 15 ml|Limetten, 0.5 Stück|Ingwer, 5 g',
 'Udon garen. Erdnussmus mit geriebenem Ingwer, Sojasauce, Limettensaft und etwas heißem Nudelwasser verrühren. Tofustreifen in einer Pfanne rösten. Dünne Karottenstreifen zugeben und kurz mitgaren. Udon und Sauce untermischen und sofort servieren.'],
 [[asian],'Dal mit roten Linsen und Spinat',30,4,
 'Rote Linsen, 100 g|Babyspinat, 100 g|Kokosmilch, 100 ml|Zwiebeln, 1 Stück|Knoblauch, 1 Zehe|Kreuzkümmel, 2 g|Ingwer, 5 g|Rapsöl, 5 ml',
 'Zwiebel, Knoblauch und Ingwer fein würfeln und im Öl anschwitzen. Kreuzkümmel kurz mitrösten. Gewaschene Linsen und ungefähr die dreifache Menge Wasser zugeben und nach Packungsangabe weich kochen. Kokosmilch und Spinat unterziehen und noch einige Minuten köcheln lassen.'],
 [[hearty],'Kartoffelpuffer mit Kräuterquark',30,11,
 'Kartoffeln, 300 g|Magerquark, 180 g|Eier, 1 Stück|Zwiebeln, 0.5 Stück|Mehl, 15 g|Schnittlauch, 0.5 Bund|Rapsöl, 15 ml',
 'Kartoffeln und Zwiebel schälen, fein reiben und gründlich ausdrücken. Mit Ei, Mehl, Salz und Pfeffer vermengen. Flache Puffer formen und in heißem Öl bei mittlerer Hitze auf beiden Seiten goldbraun durchbraten. Quark mit etwas Wasser cremig rühren und mit fein geschnittenem Schnittlauch würzen.'],
 [[hearty],'Linseneintopf mit Räuchertofu',35,4,
 'Linsen gekocht, 160 g|Räuchertofu, 100 g|Kartoffeln, 180 g|Karotten, 1 Stück|Lauch, 80 g|Gemüsebrühe, 350 ml|Senf, 10 g',
 'Kartoffeln und Karotten schälen und würfeln. Lauch putzen, gründlich waschen und in Ringe schneiden. Gemüse in der Brühe etwa 20 Minuten garen. Räuchertofu separat anrösten, mit den gegarten Linsen in den Eintopf geben und erhitzen. Mit Senf und Pfeffer abschmecken.'],
 [[hearty],'Senfeier mit Kartoffelstampf',30,4,
 'Kartoffeln, 250 g|Eier, 3 Stück|Milch, 150 ml|Senf, 20 g|Butter, 15 g|Mehl, 10 g|Petersilie, 0.25 Bund',
 'Kartoffeln schälen, würfeln und weich kochen. Eier hart kochen und pellen. Die Hälfte der Butter mit dem Mehl anschwitzen. Zwei Drittel der Milch einrühren und einige Minuten köcheln lassen. Senf unterrühren. Kartoffeln mit der übrigen Milch und Butter stampfen. Mit Eiern, Sauce und Petersilie anrichten.'],
 [[mediterranean],'Vollkornpenne mit Zucchini und Kichererbsen',25,12,
 'Vollkornnudeln, 90 g|Kichererbsen, 180 g|Zucchini, 150 g|Passierte Tomaten, 180 g|Knoblauch, 1 Zehe|Basilikum, 0.25 Bund|Olivenöl, 10 ml',
 'Penne bissfest kochen. Zucchini würfeln und in Olivenöl anbraten. Gehackten Knoblauch zugeben und mit passierten Tomaten ablöschen. Abgetropfte gegarte Kichererbsen dazugeben und acht Minuten köcheln lassen. Mit der Pasta vermengen und frisches Basilikum darüberzupfen.'],
 [[mediterranean],'Zitronen-Spaghetti mit Spinat und Tofu',20,4,
 'Spaghetti, 85 g|Tofu, 120 g|Babyspinat, 100 g|Zitronen, 0.5 Stück|Knoblauch, 1 Zehe|Olivenöl, 10 ml',
 'Spaghetti kochen und etwas Nudelwasser aufheben. Tofu zerbröseln und in Olivenöl kräftig anbraten. Knoblauch fein hacken, kurz mitbraten und den Spinat zusammenfallen lassen. Pasta, Zitronensaft und etwas Kochwasser untermischen. Mit schwarzem Pfeffer abschmecken.'],
 [[mediterranean],'Griechischer Bauernsalat',15,4,
 'Gurke, 0.5 Stück|Tomaten, 2 Stück|Paprika, 1 Stück|Vegetarischer Feta, 100 g|Schwarze Oliven, 35 g|Olivenöl, 10 ml|Zitronen, 0.5 Stück|Oregano, 1 g',
 'Gurke, Tomaten und Paprika waschen und in grobe Stücke schneiden. Oliven und gewürfelten Feta mit mikrobiellem Lab dazugeben. Olivenöl, Zitronensaft und Oregano verrühren und kurz vor dem Servieren unterheben.'],
 [[mexican],'Bohnen-Tacos mit Avocado',15,13,
 'Maistortillas, 2 Stück|Schwarze Bohnen, 150 g|Avocados, 0.5 Stück|Tomaten, 1 Stück|Mais, 60 g|Limetten, 0.5 Stück|Koriander, 0.25 Bund|Kreuzkümmel, 1 g',
 'Gegarte Bohnen abtropfen lassen und mit Mais und Kreuzkümmel erhitzen. Tomate und Avocado würfeln und mit Limettensaft und gehacktem Koriander mischen. Tortillas einzeln in der Pfanne erwärmen, füllen und zusammenklappen.'],
 [[mexican],'Tofu-Fajitas mit Paprika',20,4,
 'Tofu, 180 g|Paprika, 1 Stück|Zwiebeln, 0.5 Stück|Vollkornwraps, 2 Stück|Limetten, 0.5 Stück|Paprikapulver, 2 g|Kreuzkümmel, 2 g|Rapsöl, 10 ml',
 'Tofu, Paprika und Zwiebel in Streifen schneiden. Tofu in Öl goldbraun anbraten. Gemüse dazugeben und bissfest braten. Paprikapulver, Kreuzkümmel und Limettensaft untermischen. In warmen Wraps servieren.'],
 [[mexican],'Chili sin Carne mit roten Linsen',30,4,
 'Rote Linsen, 100 g|Kidneybohnen, 100 g|Mais, 60 g|Passierte Tomaten, 200 g|Zwiebeln, 0.5 Stück|Chili, 1 g|Kreuzkümmel, 2 g|Rapsöl, 5 ml',
 'Zwiebel fein würfeln und in Öl anschwitzen. Gewürze und gewaschene rote Linsen dazugeben. Mit den Tomaten und etwa der doppelten Linsenmenge Wasser aufgießen. Sanft köcheln, bis die Linsen weich sind. Bei Bedarf Wasser ergänzen. Gegarte Kidneybohnen und Mais unterrühren und gut erhitzen.'],
 [[mexican],'Burrito-Bowl mit Limetten-Skyr',25,4,
 'Reis, 70 g|Räuchertofu, 120 g|Skyr, 100 g|Kidneybohnen, 100 g|Mais, 60 g|Limetten, 0.5 Stück|Koriander, 0.25 Bund',
 'Reis kochen. Gewürfelten Räuchertofu anrösten. Gegarte Bohnen und Mais zugeben und erhitzen. Skyr mit Limettensaft, Salz und gehacktem Koriander verrühren. Alles nebeneinander in einer Schale anrichten.'],
 [[dessert],'Himbeer-Cheesecake im Glas',15,14,
 'Skyr, 150 g|Magerquark, 100 g|Himbeeren, 100 g|Haferflocken, 30 g|Zitronen, 0.25 Stück|Honig, 10 g',
 'Haferflocken in der Pfanne rösten, mit der Hälfte des Honigs mischen und im Glas leicht andrücken. Skyr und Quark mit Zitronensaft und dem übrigen Honig glatt rühren. Himbeeren kurz aufkochen und abkühlen lassen. Creme und Himbeeren auf den Haferboden schichten.','Süß'],
 [[dessert],'Bananen-Skyr mit heißer Blaubeersauce',10,4,
 'Skyr, 250 g|Bananen, 1 Stück|Blaubeeren, 100 g|Haferflocken, 20 g',
 'Blaubeeren mit wenig Wasser aufkochen und einige Minuten köcheln lassen. Haferflocken in einer trockenen Pfanne rösten. Banane mit Skyr pürieren. Die warme Sauce darübergeben und mit Haferknusper bestreuen.','Süß'],
 [[dessert],'Schoko-Quark mit Erdnusskern',10,4,
 'Magerquark, 220 g|Kakao, 10 g|Erdnussmus, 15 g|Zartbitterschokolade, 15 g|Milch, 30 ml',
 'Quark mit Kakao und Milch luftig rühren. Die Hälfte in eine Schale geben, das Erdnussmus in die Mitte setzen und mit der übrigen Creme bedecken. Schokolade fein hobeln und darüberstreuen.','Süß']
].map(([tags,name,mins,pic,lines,body,kind='Hauptgericht'])=>({tags,name,mins,pic,items:lines.replaceAll('|','\n'),body,kind,serves:1}));

const traditionalTags=new Map([
 [asian,['Räuchertofu mit Pak Choi','Miso-Tofu mit Reis','Japanischer Eierreis','Sesamnudeln mit Gurke','Spinat-Kichererbsen-Curry','Kichererbsen-Curry']],
 [hearty,['Kartoffeln mit Kräuterjoghurt','Spinat-Omelett','Kräuterquark auf Vollkornbrot']],
 [mediterranean,['Spaghetti mit Kirschtomaten','Schnelle Tomatenpasta','Pilzrisotto','Ofenkartoffeln mit vegetarischem Feta','Linsen-Bolognese','Cremige Spinatpasta mit Skyr','Ofenkartoffel mit Skyr-Tzatziki','Pfannenpizza mit Quarkboden']],
 [dessert,['Tiramisu-Oats','Schoko-Creme mit Banane']]
].flatMap(([tag,names])=>names.map(name=>[name,[tag]])));
for(const r of regionalRecipes)traditionalTags.set(r.name,r.tags);
function dishTags(r){
 if(Array.isArray(r.tags))return dishCategories.filter(c=>r.tags.includes(c));
 return traditionalTags.get(r.name)||[]
}
function tagLine(r){
 const names=dishTags(r);
 return names.length?'<div class="dishTags">'+names.map(c=>'<span>'+icon(categoryIcons[dishCategories.indexOf(c)],14)+c+'</span>').join('')+'</div>':''
}
function categoryFields(r){
 const selected=dishTags(r);
 return '<fieldset class="categoryFields"><legend>Kategorien · Mehrfachauswahl</legend><div>'+dishCategories.map((label,i)=>box('foodTag'+i,label,selected.includes(label))).join('')+'</div></fieldset>'
}
function categoryPicker(){
 return `<div class="categoryHeading between"><h2>Worauf hast du Lust?</h2>${dishCategory?btn('pickCategory:all','Alle Kategorien '+icon('X',15),'link'):''}</div>
 <div class="categoryGrid" role="group" aria-label="Rezeptkategorien">${dishCategories.map((label,i)=>`<button type="button" class="cuisineTile pic${9+i}" data-a="pickCategory:${i}" aria-pressed="${dishCategory===label}"><span>${label}</span>${dishCategory===label?'<i>'+icon('Check',14)+'</i>':''}</button>`).join('')}</div>`
}
function recipeShelf(){
 const recipes=db.recipe.filter(x=>!shelfCategory||dishTags(x).includes(shelfCategory));
 return tabs(['Alle',...dishCategories],'shelfFilter',shelfCategory||'Alle')+
 '<section class="grid recipes">'+(recipes.map(x=>'<article>'+food(x)+tagLine(x)+'<div class="between"><small>'+present(x)+' von '+parts(x).length+' Zutaten im Vorrat · '+(veggieRecipe(x)?proText(nutrition(x,+x.serves)):'Für Vorschläge gesperrt')+'</small>'+ib('edit:recipe:'+x.id,'Pencil','Rezept bearbeiten')+'</div></article>').join('')||
 '<article><h2>Noch keine Rezepte</h2><p class="muted">Sichere eine Idee aus den Vorschlägen oder lege ein eigenes Rezept an.</p>'+btn('shelfIdeas','Vorschläge entdecken','link')+'</article>')+'</section>'
}
function isTreat(x){return dishTags(x).includes(treat)}
function isSweet(x){return x.kind==='Süß'||dishTags(x).includes(dessert)}
function ideaNotice(){
 const reason=focusFoods.length?'Nicht alle ausgewählten Zutaten passen zu dieser Auswahl.':ideaMode===1?'Für die gewählte Portionszahl fehlen noch Zutaten.':'Für diese Kombination gibt es gerade keine passenden Gerichte.';
 return '<article class="ideaNotice"><h2>Keine passenden Gerichte</h2><p>'+reason+'</p><div class="row">'+
  (focusFoods.length?btn('allFood','Zutaten abwählen','glass'):'')+
  (ideaMode?btn('ideaFilter:0','Ohne Zusatzfilter','glass'):'')+
  btn('resetIdeas','Alle Vorschläge','link')+'</div></article>'
}


;
"use strict";
const templates=['Kurztrip','Fernreise','Leere Liste'];
const packGroups=['Vor der Abreise','Dokumente & Geld','Kleidung','Pflege & Gesundheit','Technik','Unterwegs','Zuhause','Sonstiges'];
const shortTrip=[
 ['Unterkunft bestätigen','Anreise und Rückfahrt prüfen','Wetterbericht ansehen'],
 ['Ausweis','Tickets und Buchungen offline speichern','Bankkarte und Bargeld','Versichertenkarte'],
 ['Unterwäsche und Socken','Oberteile zum Wechseln','Hose und Schlafsachen','Jacke für Regen oder Wind','Bequeme Schuhe'],
 ['Zahnbürste und Zahnpasta','Deo und Pflegeprodukte','Persönliche Medikamente','Brille oder Kontaktlinsen'],
 ['Handy und Ladegerät','Kopfhörer'],
 ['Trinkflasche und Snacks','Tagesrucksack'],
 ['Verderbliche Lebensmittel aufbrauchen','Pflanzen gießen','Müll rausbringen','Herd, Fenster und Türen prüfen','Schlüssel mitnehmen']
];
const longTrip=[
 ['Einreise- und Transitbestimmungen prüfen','Reiseversicherung prüfen','Reiseberatung und Impfschutz klären','Gepäckbestimmungen prüfen','Transfer vom Flughafen planen'],
 ['Reisepass und Gültigkeit prüfen','Visum oder Einreisegenehmigung prüfen','Dokumentenkopien sicher ablegen','Notfallkontakte und Versicherungsnummer','Zweite Zahlungsmöglichkeit'],
 ['Kleidung für verschiedene Temperaturen','Badesachen','Waschbeutel und Reisewaschmittel'],
 ['Reiseapotheke','Sonnenschutz','Insektenschutz','Einfuhrregeln für Medikamente prüfen'],
 ['Reiseadapter','Powerbank','Roaming oder eSIM einrichten','Offline-Karten herunterladen'],
 ['Nackenkissen und Schlafmaske','Ohrstöpsel','Wechselkleidung im Handgepäck','Gepäckanhänger'],
 ['Post und Pflanzenbetreuung organisieren','Haustierbetreuung klären','Ersatzschlüssel hinterlegen','Heizung und Geräte prüfen']
];
let activeTrip='',onlyOpen=false;
const tripById=id=>db.trips.find(x=>x.id===id);
const tripCount=x=>x.items.filter(y=>y.done).length;
function templateItems(base){
 if(base===2)return [];
 const items=db.custom?.[base]||shortTrip.flatMap((list,i)=>[...list,...(base===1?longTrip[i]:[])].map(name=>({name,group:packGroups[i]})));
 return items.map(({name,group})=>({id:uid(),name,group,done:false}))
}
function travelCard(i){
 return btn('newTrip:'+i,`<em>${icon(i?'Plane':'Luggage',30)}</em><h2>${templates[i]}</h2><small>${i?'International & länger unterwegs':'Für ein langes Wochenende'} · ${templateItems(i).length} Punkte</small>`,'tripCard sc'+(i?2:1))
}
function travelView(){
 const x=tripById(activeTrip)||db.trips[0];
 let body=`<section class="sub"><div class="between pageTitle"><h1>Reisen</h1>${btn('newTrip',icon('Plus')+'Neue Reise','primary')}</div>`;
 if(!x)return body+`<div class="split">${travelCard(0)}${travelCard(1)}</div><p class="travelHint">Wähle eine Vorlage oder beginne mit einer ${btn('newTrip:2','leeren Liste','link')}. Du kannst alle Punkte ändern, eigene hinzufügen und deine Liste als Vorlage speichern.</p></section>`;
 activeTrip=x.id;
 const done=tripCount(x),n=x.items.length;
 const sections=packGroups.map((g,i)=>{
 let entries=x.items.filter(y=>y.group===g&&(!onlyOpen||!y.done));
 if(!entries.length)return '';
 return '<h3 class="between">'+esc(g)+ib('newPack:'+x.id+':'+i,'Plus','Punkt in „'+g+'“ hinzufügen')+'</h3>'+entries.map(y=>`<div class="listrow ${y.done?'done':''}">${btn('checkPack:'+x.id+':'+y.id,y.done?icon('Check',14):'','check '+(y.done?'checked':''),(y.done?'Öffnen – ':'Erledigen – ')+y.name)}${btn('checkPack:'+x.id+':'+y.id,'<span class="grow">'+esc(y.name)+'</span>','entry')}${ib('editPack:'+x.id+':'+y.id,'Pencil','Bearbeiten – '+y.name,'ib',16)}</div>`).join('')
 }).join('');
 return body+`<div class="tripGrid"><div class="stack"><article class="tripList"><h2>Meine Reisen</h2>${db.trips.map(y=>btn('trip:'+y.id,`<span class="grow">${esc(y.name)}<small>${y.day?de(y.day)+' · ':''}${tripCount(y)} / ${y.items.length} erledigt</small></span>${progress(tripCount(y),y.items.length).replace(/<\/svg>.*<\/span>/,'</svg></span>')}`,x.id===y.id?'current':'')).join('')}</article>
 ${tripPanel(x)}<article class="tripTools">${btn('cloneTrip:'+x.id,icon('Copy',18)+'Reise duplizieren')}${btn('tpl:'+x.id,icon('NotebookPen',18)+'Als Vorlage speichern')}${btn('resetTrip:'+x.id,icon('ListRestart',18)+'Häkchen zurücksetzen')}${btn('delTrip:'+x.id,icon('Trash2',18)+'Reise löschen','orange')}</article></div>
 <article><div class="between"><div><h2>${esc(x.name)}</h2><small>${x.day?de(x.day)+' · ':''}${done} von ${n} erledigt</small></div>${ib('editTrip:'+x.id,'Pencil','Reise bearbeiten')}</div>
 <div class="barTrip"><div style="width:${n?done/n*100:0}%"></div></div>
 <div class="between"><label class="row"><input type="checkbox" id="pending" ${onlyOpen?'checked':''}>Nur offene</label>${btn('newPack:'+x.id,icon('Plus',17)+'Punkt hinzufügen','link')}</div>
 ${sections||empty(n?'Alles erledigt. Gute Reise!':'Füge den ersten Punkt hinzu.')}</article></div></section>`
}
function tripEditor(x,base=0,clone=false){
 modal(clone?'Reise duplizieren':x?'Reise bearbeiten':'Neue Reise',form('trip:'+(x?.id||'')+':'+(clone?'clone':''),field('name','Reisename',clone?x.name+' – Kopie':x?.name||'','text','required autofocus placeholder="z. B. Kyoto im Herbst"')+dateField(clone?'':x?.day||'','Abreise (optional)',true)+simpleDay('back','Rückkehr (optional)',clone?'':x?.back||'',false)+(x?'':select('base','Checkliste',templates,templates[base]))))
}
function packEditor(x,y,i){
 modal(y?'Punkt bearbeiten':'Punkt hinzufügen',form('pack:'+x.id+':'+(y?.id||''),field('name','Eintrag',y?.name,'text','required autofocus')+select('group','Kategorie',packGroups,y?.group||packGroups[i]||'Sonstiges'),'Speichern',y?ib('delPack:'+x.id+':'+y.id,'Trash2','Punkt löschen','ib danger'):''))
}
function saveTrip(a,t,id,v){
 let x=tripById(t);
 if(a==='trip'){
 if(v.back&&(!v.day||v.back<v.day||!okayDate(v.back))){toast('Bitte Abreise und Rückkehr prüfen.');return}
 if(!x||id==='clone'){
 x={id:uid(),items:x?x.items.map(y=>({...y,id:uid(),done:false})):templateItems(templates.indexOf(v.base))};
 db.trips.unshift(x)
 }
 x.name=v.name;x.day=v.day;x.back=v.back||'';activeTrip=x.id;onlyOpen=false;
 }else if(id)Object.assign(x.items.find(y=>y.id===id),v);
 else x.items.push({id:uid(),...v,done:false});
 commit('Gespeichert');if(page!=='travel')go('travel')
}
document.addEventListener('change',e=>{if(e.target.id==='pending'){onlyOpen=e.target.checked;render()}});
function travelClick(a,t,id){
 const x=tripById(t);
 if(a==='newTrip')tripEditor(null,Number(t)||0);
 if(!x)return;
 const y=x.items.find(y=>y.id===id);
 switch(a){
 case 'editTrip':tripEditor(x);break;
 case 'cloneTrip':tripEditor(x,0,true);break;
 case 'trip':activeTrip=t;onlyOpen=false;render();break;
 case 'checkPack':y.done=!y.done;save();render();break;
 case 'newPack':case 'editPack':packEditor(x,y,id);break;
 case 'delPack':x.items=x.items.filter(item=>item!==y);commit('Punkt entfernt');break;
 case 'delTrip':confirmOp('Reise löschen?',x.name+' und alle zugehörigen Einträge werden entfernt.','removeTrip:'+t,'Löschen');break;
 case 'removeTrip':if(db.travelMode===t)db.travelMode='';db.trips=db.trips.filter(v=>v!==x);activeTrip='';onlyOpen=false;commit('Reise entfernt');break;
 case 'resetTrip':confirmOp('Alle Häkchen entfernen?','Deine Einträge bleiben erhalten.','resetChecks:'+t,'Zurücksetzen');break;
 case 'resetChecks':x.items.forEach(y=>y.done=false);commit('Checkliste zurückgesetzt');break;
 case 'tpl':modal('Als Vorlage speichern','<p>Für welche neuen Reisen soll diese Liste gelten? Die ausgewählte Vorlage wird ersetzt. Häkchen werden nicht übernommen.</p>'+menu([['saveTpl:'+t+':0','Luggage','Kurztrip'],['saveTpl:'+t+':1','Plane','Fernreise']]));break;
 case 'saveTpl':db.custom??={};db.custom[id]=x.items.map(({name,group})=>({name,group}));commit('Vorlage gespeichert');break;
 }
}
function validExtras(d){
 const id=v=>typeof v==='string'&&/^[a-z0-9]{1,15}$/.test(v);
 const named=x=>x&&typeof x.name==='string'&&!!x.name.trim();
 const packed=y=>named(y)&&packGroups.includes(y.group);
 const trip=x=>named(x)&&id(x.id)&&(!x.day||typeof x.day==='string'&&key(date(x.day))===x.day)&&Array.isArray(x.items)&&x.items.every(y=>packed(y)&&id(y.id)&&typeof y.done==='boolean');
 if(d.trips!==undefined&&(!Array.isArray(d.trips)||!d.trips.every(trip)))return false;
 if(d.custom!==undefined&&(!d.custom||typeof d.custom!=='object'||!Object.values(d.custom).every(a=>Array.isArray(a)&&a.every(packed))))return false;
 let p=d.plan;
 const recipe=x=>named(x)&&typeof x.items==='string'&&typeof x.body==='string'&&Number.isInteger(x.mins)&&x.mins>0&&Number.isInteger(x.serves)&&x.serves>0;
 return !p||(typeof p.start==='string'&&key(date(p.start))===p.start&&Number.isInteger(p.people)&&p.people>0&&p.people<=12&&Number.isInteger(p.limit)&&Array.isArray(p.rows)&&p.rows.length===7&&p.rows.every((x,i)=>recipe(x)&&x.day===move(p.start,i))&&Array.isArray(p.extra)&&p.extra.every(recipe));
}


;
"use strict";
const movementGroups=[
 [
 ['Brust','Bankdrücken|Kurzhantel-Bankdrücken|Schrägbankdrücken|Kurzhantel-Schrägbankdrücken|Negativbankdrücken|Brustpresse|Butterfly|Fliegende mit Kurzhanteln|Kabelzug-Flys|Überzüge|Dips mit Zusatzgewicht|Floor Press'],
 ['Rücken','Kreuzheben|Sumo-Kreuzheben|Trap-Bar-Kreuzheben|Rack Pulls|Rudern|Langhantelrudern|Kurzhantelrudern|Kabelrudern|T-Bar-Rudern|Rudern an der Maschine|Rudern brustgestützt|Pendlay Rows|Latzug breit|Latzug eng|Latzug im Untergriff|Klimmzüge mit Zusatzgewicht|Überzüge am Kabel|Hyperextensions|Shrugs'],
 ['Beine & Gesäß','Kniebeugen|Frontkniebeugen|Goblet Squats|Hackenschmidt-Kniebeugen|Kniebeugen an der Multipresse|Bulgarian Split Squats|Beinpresse|Beinstrecker|Beinbeuger sitzend|Beinbeuger liegend|Rumänisches Kreuzheben|Einbeiniges Kreuzheben|Good Mornings|Ausfallschritte|Reverse Lunges|Step-ups|Hip Thrusts|Glute Bridge|Kickbacks am Kabel|Abduktorenmaschine|Adduktorenmaschine|Wadenheben stehend|Wadenheben sitzend|Tibialis Raises'],
 ['Schultern','Schulterdrücken|Military Press|Kurzhantel-Schulterdrücken|Arnold Press|Landmine Press|Seitheben|Seitheben am Kabel|Frontheben|Reverse Flys|Face Pulls|Aufrechtes Rudern|Außenrotation am Kabel'],
 ['Arme','Bizepscurls|Langhantelcurls|SZ-Curls|Hammercurls|Konzentrationscurls|Preacher Curls|Schrägbankcurls|Kabelcurls|Reverse Curls|Trizepsdrücken am Kabel|Trizepsstrecken über Kopf|Skull Crushers|Enges Bankdrücken|Trizeps-Kickbacks|Handgelenkcurls'],
 ['Rumpf & Ganzkörper','Kabelcrunches|Bauchmaschine|Ab Wheel Rollouts|Russian Twists|Pallof Press|Woodchoppers|Farmer’s Walk|Suitcase Carry|Kettlebell Swings|Turkish Get-up|Thrusters|Power Clean|Clean and Jerk|Snatch|Schlitten schieben']
 ],
 [
 ['Ziehen','Klimmzüge|Chin-ups|Neutrale Klimmzüge|Breite Klimmzüge|Negative Klimmzüge|Bandunterstützte Klimmzüge|Scapula Pull-ups|Archer Pull-ups|Typewriter Pull-ups|L-Sit Pull-ups|Chest-to-Bar Pull-ups|Explosive Klimmzüge|Einarmige Klimmzüge|Australian Pull-ups|Inverted Rows|Ring Rows|Dead Hang|Active Hang|Muscle-ups|Ring Muscle-ups|Negative Muscle-ups|High Pull-ups'],
 ['Drücken','Liegestütze|Knie-Liegestütze|Erhöhte Liegestütze|Negative Liegestütze|Decline Push-ups|Diamond Push-ups|Breite Liegestütze|Archer Push-ups|Einarmige Liegestütze|Pseudo Planche Push-ups|Pike Push-ups|Elevated Pike Push-ups|Hindu Push-ups|Clapping Push-ups|Scapula Push-ups|Ring Push-ups|Dips|Bench Dips|Straight Bar Dips|Ring Dips|Korean Dips|Handstand Push-ups|Wall Handstand Push-ups|Sphinx Push-ups'],
 ['Skills & Halten','Handstand|Wandhandstand|Handstand Walk|Handstand Shoulder Taps|Frog Stand|Elbow Lever|L-Sit|Tuck L-Sit|V-Sit|Front Lever|Tuck Front Lever|Advanced Tuck Front Lever|Straddle Front Lever|Front Lever Raises|Front Lever Rows|Back Lever|Tuck Back Lever|Skin the Cat|German Hang|Planche Lean|Tuck Planche|Advanced Tuck Planche|Straddle Planche|Full Planche|Human Flag|Ring Support Hold|RTO Support Hold|Iron Cross'],
 ['Core','Plank|Side Plank|Reverse Plank|Hollow Body Hold|Hollow Rocks|Arch Hold|Superman|Dead Bug|Bird Dog|Dragon Flag|Negative Dragon Flag|Hanging Knee Raises|Hanging Leg Raises|Toes to Bar|Beinheben liegend|Windshield Wipers|Sit-ups|Crunches|Reverse Crunches|Bicycle Crunches|Flutter Kicks|V-Ups|Mountain Climbers|Shoulder Taps'],
 ['Beine & Dynamik','Kniebeugen|Pistol Squats|Assistierte Pistol Squats|Shrimp Squats|Cossack Squats|Sissy Squats|Bulgarian Split Squats|Jump Squats|Ausfallschritte|Reverse Lunges|Jumping Lunges|Nordic Hamstring Curls|Reverse Nordics|Glute Bridge|Einbeinige Glute Bridge|Wandsitz|Wadenheben|Step-ups|Box Jumps|Burpees|Bear Crawl|Jumping Jacks|High Knees']
 ]
].map(groups=>groups.map(([name,items])=>[name,items.split('|')]));
const movements=movementGroups.map(gs=>gs.flatMap(g=>g[1]));
let libraryKind=1,librarySearch='',libraryGroup=-1;
const synonyms={'Klimmzüge':'pull ups pull-ups','Liegestütze':'push ups push-ups','Dips':'barrenstütz','Kniebeugen':'squats','Kreuzheben':'deadlift','Bankdrücken':'bench press','Schulterdrücken':'overhead press','Rudern':'rows','Ausfallschritte':'lunges','Handstand Push-ups':'handstand liegestütze','Muscle-ups':'muscle ups','Plank':'unterarmstütz','Hanging Leg Raises':'hängendes beinheben','Hanging Knee Raises':'knieheben','Australian Pull-ups':'australische klimmzüge'};
const motionKey=s=>norm(s).normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]/g,'');
function motionList(kind,search='',group=-1,row=''){
 const query=motionKey(search);
 return movementGroups[kind].map(([label,list],g)=>{
 if(group!==-1&&g!==group)return '';
 const matches=list.filter(n=>motionKey([n,synonyms[n]||'',label].join(' ')).includes(query));
 if(!matches.length)return '';
 return '<div class="motionGroup"><h3>'+label+'</h3><div class="motions">'+matches.map(n=>btn('useMove:'+kind+':'+movements[kind].indexOf(n)+(row?':'+row:''),esc(n)+icon('Plus',14),'chip')).join('')+'</div></div>'
 }).join('')||empty('Keine Treffer. Eigene Übungen kannst du beim Training frei eintragen.')
}
function libraryView(){
 const groups=['Alle',...movementGroups[libraryKind].map(g=>g[0])];
 return `<section class="sub daily"><div class="between pageTitle"><h1>Übungen</h1>${btn('log',icon('Plus',17)+'Training','primary')}</div>${sectionTabs('moves')}
 <article class="movePanel"><div class="between moveTools">${tabs([0,1],'moveKind',libraryKind,['Kraft · '+movements[0].length,'Calisthenics · '+movements[1].length])}<input type="search" id="exerciseFinder" value="${esc(librarySearch)}" placeholder="Übung suchen …" aria-label="Übung suchen"></div>
 ${tabs(groups,'moveGroup',groups[libraryGroup+1])}<div id="moveResults">${motionList(libraryKind,librarySearch,libraryGroup)}</div></article></section>`
}
document.addEventListener('toggle',event=>{
 const d=event.target;
 if(!d.open||!d.classList?.contains?.('motionPicker'))return;
 const query=d.querySelector('.findMotion');
 if(!query.nextElementSibling.childElementCount)query.nextElementSibling.innerHTML=motionList(+query.dataset.kind,'',-1,query.dataset.row)
},true);
function pickerRow(i,kind){
 return '<details class="motionPicker"><summary>Aus '+movements[kind].length+' Übungen wählen</summary><input type="search" class="findMotion" data-kind="'+kind+'" data-row="'+i+'" placeholder="Übung oder Muskelgruppe" aria-label="Übungen durchsuchen"><div class="motionChoices"></div></details>'
}
const elapsedText=seconds=>{
 const s=Math.floor(Math.max(0,seconds)),h=Math.floor(s/3600);
 return (h?pad(h)+':':'')+pad(Math.floor(s/60)%60)+':'+pad(s%60)
};
function cardioControls(x){
 const seconds=Math.round((x?.minutes||0)*60);
 return '<div class="pair">'+field('minutes','Laufzeit · Minuten',x?.minutes?Math.floor(seconds/60):'','number','required min="0" max="1440" step="1"')+simpleNum('runSeconds','Sekunden',seconds%60,0,59)+'</div>'+
 '<div class="pair">'+field('distance','Strecke (km)',x?.inferredDistance?'':x?.distance||'','number','min="0" step="any" max="10000" placeholder="Optional"')+
 field('kmh','Ø Geschwindigkeit (km/h)',x?.kmh??'','number','min="0.01" max="500" step="any" placeholder="Automatisch"')+'</div>'+
 field('incline','Ø Steigung in % (optional)',x?.incline??'','number','min="-100" max="100" step="any" placeholder="z. B. 3,5"')+
 '<small id="cardioLive" aria-live="polite">'+cardioFeedback(x?.minutes||0,x?.inferredDistance?0:x?.distance,x?.kmh)+'</small>'
}
function cardioFeedback(minutes,dist,kmh){
 if(!(minutes>0&&(dist>0||kmh>0)))return 'Gib die Dauer und wahlweise Strecke oder Geschwindigkeit ein.';
 const v=dist>0?dist*60/minutes:+kmh;
 return (dist>0?'Ø '+decimal(v)+' km/h':'Strecke ≈ '+decimal(v*minutes/60)+' km')+' · '+speed(60/v)+' min/km'+(dist>0&&kmh>0&&Math.abs(v-kmh)>.1?' · Geschwindigkeit weicht von der Strecke ab. Bitte einen Wert leeren oder korrigieren.':'')
}
function cardioMinutes(v){return +v.minutes+(+v.runSeconds||0)/60}
function cardioStats(x){
 if(x.kind!==3)return {};
 return {kmh:x.kmh??(x.distance>0?x.distance*60/x.minutes:0),incline:x.incline}
}
document.addEventListener('input',e=>{
 const t=e.target;
 if(t.id==='exerciseFinder'){librarySearch=t.value;$('#moveResults').innerHTML=motionList(libraryKind,librarySearch,libraryGroup)}
 if(t.classList?.contains?.('findMotion'))t.nextElementSibling.innerHTML=motionList(+t.dataset.kind,t.value,-1,t.dataset.row);
 if(t.form?.dataset.submit?.startsWith('workout:')&&t.form.querySelector('#cardioLive')){
 const v=Object.fromEntries(new FormData(t.form));
 t.form.querySelector('#cardioLive').textContent=cardioFeedback(cardioMinutes(v),+v.distance,+v.kmh)
 }
});
function trainingClick(a,t,id,b){
 switch(a){
 case 'moveKind':libraryKind=+t;libraryGroup=-1;librarySearch='';break;
 case 'moveGroup':libraryGroup=+t-1;break;
 case 'useMove':{
 const name=movements[t][id],row=b.dataset.a.split(':')[3];
 if(row){
 const input=dialog.querySelector('[name="ex'+row+'"]');
 input.value=name;b.closest('details').open=false;input.focus()
 }else modal(name,menu([['startMove:'+t+':'+id,'Plus','Training eintragen'],['timeMove:'+t+':'+id,'Timer','Mit Stoppuhr trainieren']]));
 return}
 case 'startMove':workoutEditor({name:movements[t][id],kind:+t,details:[{name:movements[t][id]}]});return;
 case 'timeMove':
 if(roundClock.sets.length&&roundClock.kind!==+t){toast('Übernimm zuerst die Sätze der anderen Sportart.');return}
 if(roundClock.phase==='work'&&(roundClock.running||roundClock.elapsed)){go('rounds');toast('Beende zuerst den aktuellen Satz.');return}
 roundClock.name=movements[t][id];roundClock.kind=+t;go('rounds');return;
 default:return
 }
 render()
}

;
"use strict";
const disciplines=['Kraft','Calisthenics','Mobilität','Kardio'];
const fitIcons=['Dumbbell','PersonStanding','Flower2','HeartPulse'];
const fitColors=['#ff9b80','#a4baff','#89debb','#fdce83'];
const suggestions=[
 ...movements,
 ['Dehnen','Hüftmobilität','Schultermobilität','Sprunggelenke','Yoga','Spagat','Brücke'],
 ['Laufen','Radfahren','Schwimmen','Rudern','Seilspringen','Wandern','Crosstrainer']
];
const ranges=['Woche','30 Tage','90 Tage','Jahr','Alle'];
const measures={minutes:['Dauer','min'],distance:['Strecke','km'],pace:['Tempo','min/km'],kmh:['Geschwindigkeit','km/h'],incline:['Steigung','%'],kg:['Gewicht','kg'],volume:['Volumen','kg'],best:['Bester Satz','Wdh.'],reps:['Wiederholungen','Wdh.'],hold:['Längster Satz','s'],totalHold:['Satzzeiten gesamt','s']};
const decimal=n=>Number(n).toLocaleString('de-DE',{maximumFractionDigits:2});
const speed=n=>Math.floor(Math.round(n*60)/60)+':'+pad(Math.round(n*60)%60);
const showMeasure=(n,m)=>(m==='pace'?speed(n):decimal(n))+' '+measures[m][1];
const totalOf=(xs,k)=>xs.reduce((s,x)=>s+x[k],0);
const daysOf=xs=>new Set(xs.map(x=>x.day)).size;
const monday=s=>move(s,-((date(s).getDay()+6)%7));
const byRecent=(a,b)=>b.day.localeCompare(a.day)||b.stamp-a.stamp;
let fitRange=1,fitKind=-1,fitActivity='',fitMetric='',fitPage=1,editSerial=0;
function demoWorkouts(){
 const events=[];
 for(let w=0;w<6;w++){
 const n=5-w;
 for(const [offset,kind,name,minutes,distance,details] of [
 [0,2,'Dehnen',12+n,0,[['Dehnen',3,0,0,25+n*5]]],
 [1,3,'Laufen',29+n,4.4+n*.32,[]],
 [3,1,'Klimmzüge',30,0,[['Klimmzüge',3,4+n,0,0],['L-Sit',3,0,0,10+n*2]]],
 [5,0,'Kniebeugen',45,0,[['Kniebeugen',4,8,50+5*n,0]]]
 ])events.push({id:uid(),demo:true,stamp:w,day:move(today,-7*w-offset),kind,name,minutes,distance:+distance.toFixed(2),details:details.map(([name,sets,reps,kg,seconds])=>({name,sets,reps,kg,seconds})),notes:''})
 }
 return events
}
function validFitness(d){
 const number=n=>Number.isFinite(n)&&n>=0&&n<=100000;
 const text=x=>typeof x==='string'&&x.trim().length>0&&x.length<=100;
 const seen=new Set();
 if(d.weekTarget!==undefined&&(!Number.isInteger(d.weekTarget)||d.weekTarget<1||d.weekTarget>7))return false;
 return d.workouts===undefined||Array.isArray(d.workouts)&&d.workouts.every(x=>{
 if(!x||!text(x.name)||typeof x.id!=='string'||!/^[a-z0-9]{1,15}$/.test(x.id)||seen.has(x.id))return false;
 seen.add(x.id);
 if(x.kmh!==undefined&&(!Number.isFinite(x.kmh)||x.kmh<=0||x.kmh>500)||x.incline!==undefined&&(!Number.isFinite(x.incline)||Math.abs(x.incline)>100)||x.inferredDistance!==undefined&&typeof x.inferredDistance!=='boolean')return false;
 return Number.isInteger(x.kind)&&x.kind>=0&&x.kind<=3&&Number.isFinite(x.stamp)&&typeof x.notes==='string'&&typeof x.day==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(x.day)&&key(date(x.day))===x.day&&number(x.minutes)&&x.minutes>0&&number(x.distance)&&Array.isArray(x.details)&&x.details.every(y=>y&&text(y.name)&&[y.sets,y.reps,y.seconds,y.kg].every(number)&&y.sets>=1&&Number.isInteger(y.sets)&&Number.isInteger(y.reps))
 })
}
function stats(x,activity=''){
 const matching=x.details.filter(y=>!activity||norm(y.name)===activity||x.kind===2&&activity===norm(x.name));
 const s={...cardioStats(x),minutes:x.minutes,distance:x.distance,pace:x.distance?x.minutes/x.distance:0,volume:0,kg:0,reps:0,best:0,hold:0,totalHold:0};
 for(const y of matching){
 s.volume+=y.sets*y.reps*y.kg;s.reps+=y.sets*y.reps;s.best=Math.max(s.best,y.reps);
 s.kg=Math.max(s.kg,y.kg);s.hold=Math.max(s.hold,y.seconds);s.totalHold+=y.sets*y.seconds;
 }
 return s
}
const activityList=x=>x.kind===2?[x,...x.details]:x.details.length?x.details:[x];
const activities=x=>[...new Set(activityList(x).map(y=>norm(y.name)))];
const fitStart=()=>[monday(today),move(today,-29),move(today,-89),today.slice(0,4)+'-01-01',''][fitRange];
function weekBars(){
 const start=monday(today);
 const data=week.map((label,i)=>{
 let day=move(start,i),rows=db.workouts.filter(x=>x.day===day);
 return {day,label,minutes:totalOf(rows,'minutes'),rows}
 });
 const peak=Math.max(30,...data.map(d=>d.minutes));
 return '<div class="weekBars">'+data.map(d=>btn('logDay:'+d.day,'<span class="track">'+d.rows.map(x=>'<i style="height:'+100*x.minutes/peak+'%;background:'+fitColors[x.kind]+'"></i>').join('')+'</span><span>'+d.label+'</span>',d.day===today?'now':'',de(d.day)+' · '+decimal(d.minutes)+' min')).join('')+'</div>'
}
function thisWeek(){return db.workouts.filter(x=>x.day>=monday(today)&&x.day<=today)}
function fitnessCard(){
 const rows=thisWeek(),n=daysOf(rows);
 return `<article class="fitCard"><div class="heading">${btn('go:fitness',icon('Activity',23)+'<h2>Fitness</h2>','title')}${progress(n,db.weekTarget)}${ib('log','Plus','Training eintragen','ib plus')}</div>
 <div class="between"><div><strong>${rows.length}</strong> ${rows.length===1?'Einheit':'Einheiten'}</div><em>${decimal(totalOf(rows,'minutes'))} min</em></div>
 ${weekBars()}${btn('go:fitness','Fortschritt ansehen','link')}</article>`
}
function sessionSummary(x){
 const s=stats(x),v=[x.kind===3?'Dauer '+elapsedText(Math.round(x.minutes*60))+(x.minutes<60?' min':' h'):decimal(x.minutes)+' min'];
 if(s.kmh)v.push(decimal(s.kmh)+' km/h');
 if(s.incline!=null)v.push(decimal(s.incline)+' % Steigung');
 if(x.distance)v.push((x.inferredDistance?'≈ ':'')+decimal(x.distance)+' km',speed(s.pace)+' min/km');
 if(s.reps)v.push(s.reps+' Wdh.');
 if(s.kg)v.push(decimal(s.kg)+' kg max.');
 if(s.hold)v.push(decimal(s.hold)+' s max.');
 return v.join(' · ')
}
function workoutRows(rows){
 return rows.map(x=>`<div class="workRow">${btn('log:'+x.id,`<span style="color:${fitColors[x.kind]}">${icon(fitIcons[x.kind],21)}</span><div class="grow"><small>${when(x.day)} · ${disciplines[x.kind]}</small>${esc(x.name)}<small>${sessionSummary(x)}</small></div>`,'mealEntry')}${ib('again:'+x.id,'Copy','Für heute kopieren')}</div>`).join('')
}
function activityOptions(rows){
 const names=new Map();
 for(const x of rows){
 const list=activityList(x);
 for(const d of list)names.set(norm(d.name),d.name)
 }
 return [...names].sort((a,b)=>a[0].localeCompare(b[0],'de'))
}
function compactSelect(id,options,current,label){
 return '<select aria-label="'+label+'" id="'+id+'">'+options.map(([k,v])=>'<option value="'+esc(k)+'" '+(k===current?'selected':'')+'>'+esc(v)+'</option>').join('')+'</select>'
}
function fitnessTrend(rows){
 const data=rows.slice().reverse().map(x=>({...stats(x,fitActivity),day:x.day,id:x.id}));
 let keys=Object.keys(measures).filter(k=>data.some(d=>k==='incline'?Number.isFinite(d[k]):d[k]>0));
 if(!keys.includes(fitMetric))fitMetric=(fitActivity&&['distance','kg','best','hold'].find(k=>keys.includes(k)))||'minutes';
 const pts=data.filter(x=>fitMetric==='incline'?Number.isFinite(x.incline):x[fitMetric]>0);
 if(!pts.length)return empty('Für diesen Zeitraum gibt es noch keine Einträge.');
 const values=pts.map(x=>x[fitMetric]),peak=Math.max(...values),low=Math.min(...values),best=fitMetric==='pace'?low:peak;
 const last=values.at(-1),first=values[0],change=last-first;
 let xy=pts.map((x,i)=>[pts.length===1?150:8+284*i/(pts.length-1),peak===low?56:95-77*(x[fitMetric]-low)/(peak-low)]);
 const path=xy.map(([x,y],i)=>(i?'L':'M')+x+' '+y).join(' ');
 const caption=fitMetric==='minutes'?'Dauer der ganzen Einheit':fitMetric==='pace'?'Kleinere Zeiten sind schneller.':'Pro Trainingseinheit';
 return `<div class="between fitHead"><h2>Verlauf</h2>${compactSelect('fitMetric',keys.map(k=>[k,measures[k][0]]),fitMetric,'Messwert')}</div>
 <div class="between records"><div><small>Zuletzt</small><strong>${showMeasure(last,fitMetric)}</strong></div><div><small>${fitMetric==='pace'?'Schnellste Pace':'Höchstwert'}</small><strong>${showMeasure(best,fitMetric)}</strong></div></div>
 <svg class="trend" viewBox="0 0 300 110" role="img" aria-label="Verlauf über ${pts.length} Einheiten">
 <defs><linearGradient id="tint" x2="0" y2="1"><stop stop-color="var(--a)" stop-opacity=".3"/><stop offset="1" stop-color="var(--a)" stop-opacity="0"/></linearGradient></defs>
 <path d="M5 18H295M5 56H295M5 95H295" stroke="#ffffff21" stroke-dasharray="3 4"/>
 <path d="${path} L${xy.at(-1)[0]} 108H${xy[0][0]}Z" fill="url(#tint)"/>
 <path d="${path}" fill="none" stroke="var(--a)" stroke-linejoin="round" stroke-width="2"/>
 ${xy.map(([x,y],i)=>'<circle cx="'+x+'" cy="'+y+'" r="'+(pts.length>40?1.5:3.3)+'" fill="var(--a)"><title>'+de(pts[i].day)+' · '+showMeasure(values[i],fitMetric)+'</title></circle>').join('')}</svg>
 <div class="between"><small>${de(pts[0].day)}</small><small>${de(pts.at(-1).day)}</small></div>
 <p class="muted">${pts.length===1?'Ein weiterer Eintrag zeigt deine Entwicklung.':(Math.abs(change)<.00001?'Unverändert':(change>0?'+':'−')+showMeasure(Math.abs(change),fitMetric))+' seit dem ersten Wert im Zeitraum. '+caption}</p>`
}
function fitnessView(){
 const all=db.workouts.filter(x=>x.day<=today).sort(byRecent);
 const choices=activityOptions(all.filter(x=>fitKind<0||x.kind===fitKind));
 if(!choices.some(([key])=>key===fitActivity))fitActivity='';
 const span=all.filter(x=>x.day>=fitStart());
 const rows=span.filter(x=>(fitKind===-1||x.kind===fitKind)&&(!fitActivity||activities(x).includes(fitActivity)));
 const n=daysOf(thisWeek());
 const attrs=activityOptions(span).map(([k,name])=>[k,name,span.filter(x=>activities(x).includes(k)).length]).sort((a,b)=>b[2]-a[2]);
 return `<section class="sub"><div class="between pageTitle"><h1>Fitness</h1>${btn('log',icon('Plus')+'Training eintragen','primary')}</div>
 ${sectionTabs('fitness')}<div class="fitFilters">${tabs(ranges,'range',ranges[fitRange])}${compactSelect('fitKind',[['-1','Alle Sportarten'],...disciplines.map((d,i)=>[String(i),d])],String(fitKind),'Sportart')}${compactSelect('fitActivity',[['','Alle Übungen'],...choices],fitActivity,'Übung oder Aktivität')}</div>
 <div class="fitKpis">${[[rows.length,'Einheiten'],[daysOf(rows),'Aktive Tage'],[decimal(totalOf(rows,'minutes')),'Minuten'],[decimal(totalOf(rows,'distance')),'Kilometer']].map(([n,s])=>'<article><small>'+s+'</small><strong>'+n+'</strong></article>').join('')}</div>
 <div class="split"><div class="stack"><article>${fitnessTrend(rows)}</article>
 <article><div class="between"><h2>Wochenziel</h2>${ib('target','Pencil','Wochenziel ändern')}</div><p><em>${n} von ${db.weekTarget} Tagen</em> · ${n>=db.weekTarget?'Ziel erreicht':'diese Woche'}</p>${weekBars()}<small>Alle Sportarten · Montag bis Sonntag</small></article>
 <article><div class="between"><h2>Häufigkeit</h2><small>${ranges[fitRange]}</small></div>
 <div class="frequencies">${disciplines.map((name,i)=>btn('kind:'+i,icon(fitIcons[i],18)+name+'<b>'+span.filter(x=>x.kind===i).length+'×</b>',fitKind===i?'on':'')).join('')}</div>
 ${attrs.map(([k,name,count],i)=>btn('activity:'+i,'<span class="grow">'+esc(name)+'</span><span class="miniTrack"><i style="width:'+count*100/attrs[0][2]+'%"></i></span>'+count+'×','freqRow')).join('')}
 <p class="muted">Alle Einheiten im Zeitraum. Jede Übung zählt pro Einheit einmal.</p></article></div>
 <article><div class="between"><h2>Trainingstagebuch</h2>${ib('log','Plus','Neues Training','ib plus')}</div>${workoutRows(rows.slice(0,fitPage*12))||empty('Noch keine Einheiten für diese Auswahl.')}${rows.length>fitPage*12?btn('moreLogs','Weitere anzeigen','link'):''}</article></div></section>`
}
function setRow(y={},kind=0){
 const i=++editSerial;
 return `<div class="setRow" data-i="${i}"><div class="between">${field('ex'+i,'Übung',y.name,'text','required list="fitList"')}${ib('dropSet','X','Übung entfernen')}</div>
 ${kind<2?pickerRow(i,kind):''}<div class="setValues">${field('sets'+i,'Sätze',y.sets??1,'number','min="1" max="200" required')}${field('reps'+i,'Wdh.',y.reps||'','number','min="0" max="5000"')}${field('kg'+i,kind===1?'+ kg':'kg',y.kg||'','number','min="0" step=".01" max="2000"')}${field('sec'+i,'Sek.',y.seconds||'','number','min="0" max="20000" step=".1"')}</div></div>`
}
function workoutEditor(x,day=today,dup=false,kind=x?.kind??0){
 const isEdit=!!x?.id&&!dup;
 const history=activityOptions(db.workouts.filter(w=>w.kind===kind)).map(e=>e[1]);
 const exercises=kind!==3;
 const prev=x?.details||[];
 const initial=prev.length?prev:kind<2?[{}]:[];
 const formHtml=(x?.roundToken?'<input type="hidden" name="roundToken" value="'+esc(x.roundToken)+'">':'')+select('kind','Sportart',disciplines,disciplines[kind])+
 '<datalist id="fitList">'+[...new Set([...suggestions[kind],...history])].map(n=>'<option value="'+esc(n)+'"></option>').join('')+'</datalist>'+
 field('name',kind<2?'Trainingstitel (optional)':'Aktivität',x?.name??(kind===3?'Laufen':kind===2?'Dehnen':''),'text',(kind>=2?'required ':'')+'list="fitList" placeholder="z. B. Oberkörper"')+
 field('day','Datum',isEdit?x.day:day,'date','required min="1900-01-01" max="'+today+'"')+(kind===3?cardioControls(x):field('minutes','Dauer in Minuten',x?.minutes,'number','required min=".01" step=".01" max="1440"'))+
 (exercises?'<small>Werte pro Satz. Gib Wiederholungen, Dauer in Sekunden oder beides an. Für unterschiedliche Sätze dieselbe Übung erneut hinzufügen.</small><div id="setGroup">'+initial.map(y=>setRow(y,kind)).join('')+'</div>'+btn('addSet',icon('Plus',17)+'Übung hinzufügen','link'):'')+
 box('skipBalance','Dieses Training aus der Zeitbilanz ausnehmen',!!x?.skipBalance)+
 '<label>Notizen (optional)<textarea name="notes" maxlength="1500" placeholder="Technik, Belastung, persönliche Ziele …">'+esc(x?.notes)+'</textarea></label>';
 modal(isEdit?'Training bearbeiten':dup&&x?.id?'Training übernehmen':'Training eintragen',form('workout:'+(isEdit?x.id:''),formHtml,'Speichern',isEdit?ib('delWorkout:'+x.id,'Trash2','Training löschen','ib danger'):''))
}
function submitWorkout(id,v){
 const kind=disciplines.indexOf(v.kind);
 const details=Object.keys(v).filter(k=>/^ex\d+$/.test(k)).map(k=>{
 const i=k.slice(2);
 return {name:v[k],sets:+v['sets'+i],reps:+v['reps'+i],kg:+v['kg'+i],seconds:+v['sec'+i]}
 });
 if(kind<2&&!details.length){toast('Bitte mindestens eine Übung eintragen.');return}
 if(details.some(x=>!x.reps&&!x.seconds)){toast('Je Übung Wiederholungen oder Satzdauer eingeben.');return}
 const name=v.name||details[0]?.name||disciplines[kind];
 const row={id:id||uid(),day:v.day,stamp:db.workouts.find(x=>x.id===id)?.stamp||Date.now(),kind,name,skipBalance:!!v.skipBalance,minutes:+v.minutes,distance:+v.distance||0,details,notes:v.notes||''};
 if(kind===3){
 row.minutes=cardioMinutes(v);
 if(row.minutes>1440||!(row.minutes>0)||v.runSeconds&&(!Number.isInteger(+v.runSeconds)||+v.runSeconds<0||+v.runSeconds>59)){toast('Prüfe die Dauer und gib 0 bis 59 Sekunden ein.');return}
 if(v.kmh){
  row.kmh=+v.kmh;
  if(row.distance&&Math.abs(row.distance*60/row.minutes-row.kmh)>.100001){toast('Strecke und Geschwindigkeit passen nicht zusammen. Leere oder korrigiere einen Wert.');return}
  if(!row.distance){row.distance=row.kmh*row.minutes/60;row.inferredDistance=true}
 }
 if(v.incline!=null&&v.incline!=='')row.incline=+v.incline;
 }
 if(!validFitness({workouts:[row]})||row.day>today){toast('Bitte Eingaben prüfen.');return}
 if(!row.skipBalance&&!v.extraTime&&db.timeLogs.some(x=>x.category==='Sport'&&x.day===row.day&&x.minutes===row.minutes)){sportWarning();return}
 if(!row.skipBalance&&!fitsDay(row.day,row.minutes,null,id)){toast('Mehr als 24 Stunden erfasst. Prüfe den Tag oder nimm das Training aus der Zeitbilanz aus.');return}
 if(id)db.workouts=db.workouts.map(w=>w.id===id?row:w);else db.workouts.unshift(row);
 fitActivity='';fitKind=-1;fitMetric='';fitPage=1;
 if(row.day<fitStart())fitRange=4;
 if(v.roundToken&&v.roundToken===roundClock.token)clearSets();
 commit('Training gespeichert')
}
function fitnessClick(a,t,b){
 const row=db.workouts?.find(x=>x.id===t);
 switch(a){
 case 'log':workoutEditor(row);return;
 case 'again':workoutEditor(row,today,true);return;
 case 'delWorkout':confirmOp('Training löschen?',row.name+' vom '+de(row.day)+' entfernen?','removeWorkout:'+t,'Löschen');return;
 case 'removeWorkout':db.workouts=db.workouts.filter(y=>y!==row);commit('Training entfernt');return;
 case 'addSet':$('#setGroup').insertAdjacentHTML('beforeend',setRow({},disciplines.indexOf(dialog.querySelector('[name=kind]').value)));$('#setGroup').lastElementChild.querySelector('input').focus();return;
 case 'dropSet':b.closest('.setRow').remove();return;
 case 'target':modal('Wochenziel',form('target',field('days','Aktive Tage pro Woche',db.weekTarget,'number','min="1" max="7" required')));return;
 case 'logDay':{
 if(t>today){toast('Training nach dem Abschluss eintragen.');return}
 modal(fmt(t,{weekday:'long',day:'numeric',month:'long'}),workoutRows(db.workouts.filter(x=>x.day===t))+btn('onDay:'+t,icon('Plus')+'Training eintragen','primary'));return}
 case 'onDay':workoutEditor(null,t);return;
 case 'range':fitRange=+t;break;
 case 'kind':fitKind=+t;fitActivity='';break;
 case 'activity':{
 const span=db.workouts.filter(x=>x.day>=fitStart()&&x.day<=today).sort(byRecent);
 fitActivity=activityOptions(span).map(([k])=>[k,span.filter(x=>activities(x).includes(k)).length]).sort((a,b)=>b[1]-a[1])[t][0];fitKind=-1;break}
 case 'moreLogs':fitPage++;render();return;
 default:return;
 }
 fitPage=1;fitMetric='';render();if(['activity','kind'].includes(a))$('.fitFilters').scrollIntoView({block:'start'})
}
document.addEventListener('change',e=>{
 let target=e.target;
 if(target.name==='kind'&&target.form?.dataset.submit?.startsWith('workout:')){
 const f=target.form,old=db.workouts.find(x=>x.id===f.dataset.submit.split(':')[1]);
 const v=Object.fromEntries(new FormData(f)),kind=disciplines.indexOf(v.kind);
 const initial={id:old?.id,day:v.day,notes:v.notes,skipBalance:!!v.skipBalance,minutes:v.runSeconds?+cardioMinutes(v).toFixed(2):v.minutes,kind,name:kind===3?'Laufen':kind===2?'Dehnen':''};
 workoutEditor(old?initial:{...initial,id:''},v.day,!old,kind);
 }
 if(['fitKind','fitActivity','fitMetric'].includes(target.id)){
 if(target.id==='fitKind'){fitKind=+target.value;fitActivity=''}
 if(target.id==='fitActivity')fitActivity=target.value;
 fitMetric=target.id==='fitMetric'?target.value:'';fitPage=1;render()
 }
});


;
"use strict";
const timeKinds=['Arbeit','Hobbys','Sport','Freunde','Familie','Erholung'];
const timeIcons=['BriefcaseBusiness','Palette','Activity','Coffee','Heart','Flower2'];
const timeTints=['#ffa488','#e8c68a','#86e3cb','#afaaff','#f3a5bf','#94c6ff'];
const privateTint='#8ce1ca';
let balanceStart=monday(today),balanceDay='',balanceGroup=-1;
const timeId=s=>typeof s==='string'&&/^[a-z0-9]{1,15}$/.test(s);
const validTime=s=>typeof s==='string'&&/^([01]\d|2[0-3]):[0-5]\d$/.test(s);
const minuteAt=s=>+s.slice(0,2)*60+(+s.slice(3));
const clockEnd=s=>s==='00:00'?1440:minuteAt(s);
const dateOK=s=>typeof s==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(s)&&key(date(s))===s;
const durationText=m=>{
 const n=Math.round(m*100)/100,h=Math.floor(n/60),part=Math.round((n-h*60)*100)/100;
 return h?h+' h'+(part?' '+decimal(part)+' min':''):decimal(part)+' min'
};
function demoBalance(){
 const rows=[];
 for(let i=0;i<14;i++){
  const day=move(today,-i),wd=date(day).getDay();
  function add(name,k,minutes){rows.push({id:uid(),name,category:timeKinds[k],minutes,day,demo:true})}
  if(wd>=1&&wd<=5)add('Büro',0,[0,465,480,450,495,390][wd]-(i>6?15:0));
  const [title,cat,duration]=[['Familienessen',4,150],['Gitarre',1,60],['Abend mit Freunden',3,90],['Lesen',5,45],['Fotografie',1,75],['Spieleabend',3,120],['Familienbesuch',4,180]][wd];
  add(title,cat,duration);if(i%2===0)add('Auszeit',5,25);
 }
 return rows
}
function validBalance(d){
 const g=d.balanceGoals;
 if(g!==undefined&&(!g||![g.work,g.life].every(v=>Number.isFinite(v)&&v>=0&&v<=168)))return false;
 if(d.timeLogs===undefined)return true;
 const seen=new Set(),sources=new Set();
 return Array.isArray(d.timeLogs)&&d.timeLogs.every(x=>{
  if(!x||!timeId(x.id)||seen.has(x.id)||typeof x.name!=='string'||!x.name.trim()||x.name.length>100||!timeKinds.includes(x.category)||!dateOK(x.day)||!Number.isInteger(x.minutes)||x.minutes<1||x.minutes>1440)return false;
  seen.add(x.id);
  if(x.source!==undefined){
   if(!timeId(x.source)||sources.has(x.source))return false;
   sources.add(x.source)
  }
  if(x.from||x.to||x.pause)return validTime(x.from)&&validTime(x.to)&&Number.isInteger(x.pause)&&x.pause>=0&&clockEnd(x.to)-minuteAt(x.from)-x.pause===x.minutes;
  return true
 })
}
// Training bleibt im Fitness-Tagebuch. Hier wird es nur für die Anzeige abgerufen.
function balanceRows(start,end){
 const relevant=x=>x.day>=start&&x.day<=end&&x.day<=today;
 const logs=db.timeLogs.filter(relevant).map(x=>({...x,fitness:false}));
 const sports=db.workouts.filter(x=>relevant(x)&&!x.skipBalance).map(x=>({...x,category:'Sport',fitness:true}));
 return [...logs,...sports].sort((a,b)=>b.day.localeCompare(a.day)||(a.from||'99').localeCompare(b.from||'99'))
}
function fitsDay(day,minutes,skipLog,skipWorkout){
 return totalOf(balanceRows(day,day).filter(x=>x.id!==(x.fitness?skipWorkout:skipLog)),'minutes')+minutes<=1440.00001
}
function summarizeTime(rows){
 const amounts=timeKinds.map(k=>totalOf(rows.filter(x=>x.category===k),'minutes'));
 const work=amounts[0],life=amounts.slice(1).reduce((a,b)=>a+b,0),total=work+life;
 return {rows,amounts,work,life,total,share:total?life/total:0,demo:rows.some(x=>x.demo)}
}
const weekTime=start=>summarizeTime(balanceRows(start,move(start,6)));
function balanceDial(s){
 const pct=100*s.share;
 const arc=(a,b,c)=>b>0?`<circle cx="90" cy="90" r="72" pathLength="100" fill="none" stroke="${c}" stroke-width="10" stroke-dasharray="${Math.max(b*.6,b-(b<100 ? .95 : 0))} 100" stroke-dashoffset="-${a}" transform="rotate(-90 90 90)"/>`:'';
 return `<div class="timeDial" role="img" aria-label="${s.total?Math.round(pct)+' Prozent persönliche Zeit':'Keine Zeit erfasst'}">
 <svg viewBox="0 0 180 180" aria-hidden="true"><circle cx="90" cy="90" r="84" fill="none" stroke="#c9f4ef66" stroke-width="4" stroke-dasharray="0.9 7.896"/>
 <circle cx="90" cy="90" r="72" fill="none" stroke="#ffffff0e" stroke-width="10"/>
 <circle cx="90" cy="90" r="62" fill="none" stroke="#ffffff1f"/>
 ${s.total?arc(0,pct,privateTint)+arc(pct,100-pct,timeTints[0]):''}</svg>
 <div><strong>${s.total?Math.round(pct)+' %':'–'}</strong><small>für dich</small></div></div>`
}
const timeMetrics=s=>`<div class="timeMetrics">${[['Arbeit',s.work,timeTints[0]],['Zeit für dich',s.life,privateTint]].map(([label,n,c])=>`<div><small><i style="background:${c}"></i>${label}</small><strong>${durationText(n)}</strong></div>`).join('')}</div>`;
function balanceCard(){
 const s=weekTime(monday(today));
 return `<article class="lifeCard"><div class="heading">${btn('go:balance',icon('Scale',22)+'<h2>Work-Life-Balance</h2>','title')}${ib('timeNew','Plus','Zeit erfassen','ib plus')}</div>
 ${btn('go:balance',balanceDial(s)+timeMetrics(s),'timeSummary','Wochenbilanz öffnen')}
 <small>Diese Woche · ${s.total?durationText(s.total)+' erfasst':'Noch keine Einträge'}${s.demo?' · mit Beispielen':''}</small>
 ${btn('go:balance','Wochenbilanz ansehen','link')}</article>`
}
function compareTime(s,start){
 const prev=move(start,-7),last=summarizeTime(balanceRows(prev,move(start===monday(today)?today:move(start,6),-7)));
 if(!s.total||!last.total)return '<small>Der Vergleich erscheint, sobald in beiden Wochen Zeiten erfasst sind.</small>';
 const diff=(v,w)=>Math.abs(v-w)<.005?'gleich viel':durationText(Math.abs(v-w))+(v>w?' mehr':' weniger');
 return `<small>Gleiche Wochentage der Vorwoche</small><p>${diff(s.work,last.work)} Arbeit · ${diff(s.life,last.life)} Zeit für dich</p>`
}
function timeBars(s){
 const days=week.map((label,i)=>{
  const day=move(balanceStart,i);
  return {...summarizeTime(s.rows.filter(x=>x.day===day)),label,day}
 });
 const peak=Math.max(60,...days.map(x=>x.total));
 return '<div class="timeBars">'+days.map(x=>{
  const bar=`<span class="timeBarLabel">${x.total?Math.floor(Math.round(x.total)/60)+':'+pad(Math.round(x.total)%60):'–'}</span><span class="timeTrack"><i style="height:${100*x.work/peak}%;background:${timeTints[0]}"></i><i style="height:${100*x.life/peak}%;background:${privateTint}"></i></span><b>${x.label}</b><small>${x.day.slice(-2)}.</small>`;
  return x.day>today?'<span class="timeFuture">'+bar+'</span>':btn('timeDay:'+x.day,bar,(balanceDay===x.day?'chosen ':'')+(x.day===today?'now':''),de(x.day)+' · Arbeit '+durationText(x.work)+' · Zeit für dich '+durationText(x.life))
 }).join('')+'</div>'
}
function timeBreakdown(s){
 return timeKinds.map((name,i)=>{
  const min=s.amounts[i],ratio=(i?s.life:s.total)?100*min/(i?s.life:s.total):0;
  if(!i)return '';
  return btn('timeGroup:'+i,`<span class="timeBadge" style="color:${timeTints[i]}">${icon(timeIcons[i],18)}</span><span class="grow">${name}<span class="timeLine"><i style="width:${ratio}%;background:${timeTints[i]}"></i></span></span><b>${durationText(min)}</b>${icon('ChevronRight',15)}`,'timeSplit'+(balanceGroup===i?' picked':''),name+' filtern · '+durationText(min))
 }).join('')
}
function timeTargets(s){
 const g=db.balanceGoals||{},parts=[];
 for(const [v,target,work] of [[s.work,g.work,true],[s.life,g.life,false]]){
  if(!target)continue;
  const left=target*60-v,percent=Math.min(100,v/target/60*100);
  parts.push(`<div class="timeTarget"><div class="between"><b>${work?'Arbeitslimit':'Zeit für dich'}</b><small>${durationText(v)} / ${decimal(target)} h</small></div><div class="timeLine"><i style="background:${work?timeTints[0]:privateTint};width:${percent}%"></i></div><small>${work?(left<0?durationText(-left)+' über dem Limit':left?durationText(left)+' unter dem Limit':'Limit erreicht'):(left>0?'Noch '+durationText(left)+' bis zum Ziel':'Ziel erreicht')}</small></div>`)
 }
 return parts.join('')
}
function timeRow(x){
 const k=timeKinds.indexOf(x.category);
 return btn((x.fitness?'log:':'timeEdit:')+x.id,`<span class="timeBadge" style="color:${timeTints[k]}">${icon(timeIcons[k],18)}</span><span class="grow">${esc(x.name)}<small>${x.category}${x.fitness?' · Fitness':x.source?' · Kalender':''}${x.from?' · '+esc(x.from)+'–'+esc(x.to):''}${x.pause?' · '+x.pause+' min Pause':''}${x.demo?' · Beispiel':''}</small></span><b>${durationText(x.minutes)}</b>${icon('Pencil',15)}`,'stockrow timeRow',x.name+' bearbeiten')
}
function balanceEntries(rows){
 let prev='';
 return rows.map(x=>{
  const head=prev!==x.day?'<h3>'+fmt(x.day,{weekday:'long',day:'numeric',month:'long'})+'</h3>':'';
  prev=x.day;return head+timeRow(x)
 }).join('')||empty('Keine Einträge für diese Auswahl.')
}
function balanceView(){
 const s=weekTime(balanceStart),end=move(balanceStart,6),current=balanceStart===monday(today),targets=timeTargets(s);
 const rows=s.rows.filter(x=>(!balanceDay||balanceDay===x.day)&&(balanceGroup<0||x.category===timeKinds[balanceGroup]));
 return `<section class="sub lifeView">
 <div class="between pageTitle"><h1>Work-Life-Balance</h1>${btn('timeNew',icon('Plus',18)+'Zeit erfassen','primary')}</div>
 <div class="between lifeNav"><div class="row">${ib('timeWeek:-1','ChevronLeft','Vorige Woche','ib glass')}<h2>${fmt(balanceStart,{day:'2-digit',month:'2-digit'})} – ${de(end)}</h2>${current?'<span class="ib"></span>':ib('timeWeek:1','ChevronRight','Nächste Woche','ib glass')}</div>
 <div class="row">${current?'<small>Diese Woche</small>':btn('timeWeek:0','Diese Woche','link')}${btn('timeGoals',icon('Target',17)+'Wochenziele','glass')}</div></div>
 <div class="lifeGrid">
 <article class="timeOverview"><div class="between"><h2>Deine Bilanz</h2>${s.demo?'<span class="tag">Mit Beispielen</span>':''}</div>
 <div class="timeSummary">${balanceDial(s)}${timeMetrics(s)}</div>
 <small>${s.total?durationText(s.total)+' erfasst · '+daysOf(s.rows)+' von 7 Tagen':'Erfasse deinen ersten Zeitblock.'}</small>
 <div class="timeCompare">${compareTime(s,balanceStart)}</div>${btn('balanceInsights','Life Insights '+icon('ChevronRight',16),'link')}</article>
 <article><div class="between"><h2>Wochenverlauf</h2>${balanceDay?btn('timeDay','Alle Tage','link'):''}</div>
 ${timeBars(s)}<small class="timeHelp">Stunden und Minuten · Tippe auf einen Tag, um die Einträge zu filtern.</small></article>
 <div class="stack"><article><div class="between"><h2>Zeit für dich</h2><em>${durationText(s.life)}</em></div><div class="timeBreakdown">${timeBreakdown(s)}</div>
 ${targets?'<div class="between"><h3>Wochenziele</h3>'+ib('timeGoals','Pencil','Ziele bearbeiten')+'</div>'+targets:btn('timeGoals',icon('Target',16)+'Eigene Wochenziele setzen','link')}</article>
 <article class="timeNote"><h2>Was zählt mit?</h2><p>Die Bilanz zeigt den Anteil deiner persönlichen Zeit an allen erfassten Stunden. Pausen und offene Zeit bleiben außen vor.</p><p>Trainings zählen automatisch als Sport. Aus dem Kalender übernimmst du Termine einzeln mit ihrer tatsächlichen Dauer.</p>${btn('timeCalendar','Termin übernehmen','link')}</article></div>
 <article class="timeJournal" id="timeJournal"><div class="between"><h2>Zeiteinträge</h2>${ib('timeNew','Plus','Zeit erfassen','ib plus')}</div>
 <div class="timeFilters">${balanceDay?btn('timeDay',when(balanceDay)+icon('X',13),'chip picked'):''}${balanceGroup>=0?btn('timeGroup:-1',timeKinds[balanceGroup]+icon('X',13),'chip picked'):btn('timeGroup:0','Arbeit filtern','chip')}<small>${durationText(totalOf(rows,'minutes'))}</small></div>
 ${balanceEntries(rows)}${btn('timeNew',icon('Plus',16)+'Zeit erfassen','link')}</article></div></section>`
}

const timeSource=event=>db.timeLogs.find(x=>x.source===event.id);
function eventTimeButton(x){
 const old=timeSource(x);
 return btn(old?'timeEdit:'+old.id:'timeEvent:'+x.id,icon('Clock',16)+(old?'Erfasste Zeit bearbeiten':'Gespeicherten Termin übernehmen'),'link')
}
function calendarBalance(day){
 const rows=db.timeLogs.filter(x=>x.day===day);
 return '<h3 class="between">Work-Life-Balance'+ib('timeNew:'+day,'Plus','Zeit erfassen','ib plus')+'</h3>'+rows.map(timeRow).join('')+(db.event.some(x=>x.day===day)?btn('timeCalendar:'+day,icon('CalendarClock',16)+'Aus Termin übernehmen','link'):'')
}
const timeModes=['Dauer','Beginn, Ende und Pause'];
function timeEditor(x,day,event){
 const clock=!!(x?.from||event),m=x?.minutes||60;
 const d=x?.day||event?.day||day||today;
 const num=(n,label,v,max)=>field(n,label,v,'number','required min="0" max="'+max+'" step="1"');
 const initFrom=event?.time||'08:00',initTo=event?pad(Math.min(24,Math.floor(minuteAt(initFrom)/60)+1)%24)+':'+(minuteAt(initFrom)>=1380?'00':initFrom.slice(-2)):'16:30';
 const fields=select('category','Bereich',timeKinds,x?.category||(page==='balance'&&timeKinds[balanceGroup])||'Arbeit')+
 field('name','Aktivität (optional)',x?.name||event?.name||'','text','placeholder="z. B. Büro, Lesen oder Spieleabend"')+
 field('day','Datum',d,'date','required min="1900-01-01" max="'+today+'"')+
 select('timeMode','Erfassung',timeModes,timeModes[+clock])+
 '<fieldset class="timeInputs" data-clock="0" '+(clock?'disabled hidden':'')+'><div class="pair">'+num('hours','Stunden',Math.floor(m/60),24)+num('mins','Minuten',m%60,59)+'</div></fieldset>'+
 '<fieldset class="timeInputs" data-clock="1" '+(clock?'':'disabled hidden')+'><div class="pair">'+field('from','Von',x?.from||initFrom,'time')+field('to','Bis',x?.to||initTo,'time')+'</div>'+num('pause','Pause in Minuten',x?.pause??(event?0:30),1439)+'<small>Für einen Tag bis maximal Mitternacht. Schichten über Nacht bitte auf zwei Tage aufteilen.</small></fieldset>'+
 '<small class="timeSportHint">Trainings aus Fitness zählen automatisch. Trage hier nur zusätzliche Sportzeit ein.</small>';
 modal(x?'Zeit bearbeiten':event?'Termin übernehmen':'Zeit erfassen',form('timeLog:'+(x?.id||'')+':'+(x?.source||event?.id||''),fields,'Speichern',x?ib('timeDelete:'+x.id,'Trash2','Eintrag löschen','ib danger'):''))
}
document.addEventListener('change',e=>{
 if(e.target.name!=='timeMode')return;
 e.target.form.querySelectorAll('.timeInputs').forEach(el=>{
  el.hidden=el.disabled=Number(el.dataset.clock)!==e.target.selectedIndex
 })
});
function sportWarning(){
 const form=dialog.querySelector('form');
 if(form&&!form.querySelector('[name=extraTime]')){
  form.querySelector('.end').insertAdjacentHTML('beforebegin','<div class="extraWarning"><p>Es gibt bereits gleich viel Sportzeit am selben Tag im anderen Bereich.</p>'+box('extraTime','Die Zeiten getrennt zählen',false)+'</div>')
 }
 toast('Mögliche Doppelzählung. Bitte Sportzeit prüfen.');
 form?.querySelector('[name=extraTime]')?.focus()
}
function saveTime(id,source,v){
 const timed=v.timeMode===timeModes[1],pause=timed?Number(v.pause):0;
 const minutes=timed&&validTime(v.from)&&validTime(v.to)?clockEnd(v.to)-minuteAt(v.from)-pause:60*Number(v.hours)+Number(v.mins);
 const item={id:id||uid(),day:v.day,category:v.category,name:v.name?.trim()||v.category,minutes};
 if(timed)Object.assign(item,{from:v.from,to:v.to,pause});
 if(source)item.source=source;
 if(!timed&&(!Number.isInteger(+v.mins)||+v.mins<0||+v.mins>=60||!Number.isInteger(+v.hours)||+v.hours<0)||!validBalance({timeLogs:[item]})||v.day>today||v.day<'1900-01-01'||timed&&v.from===v.to){
  toast('Bitte prüfe Datum, Dauer und Pause. Die Nettozeit muss positiv sein.');return
 }
 const others=db.timeLogs.filter(x=>x.id!==id);
 if(source&&others.some(x=>x.source===source)){toast('Dieser Termin ist bereits erfasst.');return}
 if(timed&&others.some(x=>x.day===item.day&&x.from&&minuteAt(x.from)<clockEnd(item.to)&&minuteAt(item.from)<clockEnd(x.to))){
  toast('Dieser Zeitraum überschneidet sich mit einem anderen Eintrag.');return
 }
 if(!fitsDay(item.day,minutes,id)){toast('An diesem Tag wären mehr als 24 Stunden erfasst.');return}
 const duplicate=item.category==='Sport'&&db.workouts.some(x=>x.day===item.day&&x.minutes===item.minutes&&!x.skipBalance);
 if(duplicate&&!v.extraTime){sportWarning();return}
 db.timeLogs=[item,...others];
 if(page==='balance'){
  balanceStart=monday(item.day);balanceDay=balanceDay?item.day:'';
  if(timeKinds[balanceGroup]!==item.category)balanceGroup=-1
 }
 commit('Zeit gespeichert · '+durationText(minutes))
}
function saveBalanceGoals(v){
 const goals={work:Number(v.work)||0,life:Number(v.life)||0};
 if(!validBalance({balanceGoals:goals})){toast('Bitte Stunden zwischen 0 und 168 eintragen.');return}
 db.balanceGoals=goals;commit('Wochenziele gespeichert')
}
function balanceClick(a,t){
 switch(a){
  case 'timeWeek':{
   const next=+t?move(balanceStart,+t*7):monday(today);
   if(next>monday(today)||next<'1900-01-01')return;
   balanceStart=next;balanceDay='';balanceGroup=-1;render();return
  }
  case 'timeDay':case 'timeGroup':
   if(a==='timeDay')balanceDay=balanceDay===t?'':t||'';
   else balanceGroup=balanceGroup===+t?-1:+t;
   render();
   if(t&&t!=='-1'&&(balanceDay||balanceGroup>=0))$('#timeJournal')?.scrollIntoView?.({block:'nearest'});
   return;
  case 'timeNew':timeEditor(null,t||(page==='balance'?balanceDay||(balanceStart===monday(today)?today:move(balanceStart,6)):today));return;
  case 'timeEdit':timeEditor(get('timeLogs',t));return;
  case 'timeDelete':confirmOp('Zeit entfernen?',get('timeLogs',t).name+' vom '+de(get('timeLogs',t).day)+' entfernen?','timeRemove:'+t,'Entfernen');return;
  case 'timeRemove':db.timeLogs=db.timeLogs.filter(x=>x.id!==t);commit('Zeit entfernt');return;
  case 'timeCalendar':{
   const events=db.event.filter(x=>x.day<=today&&(t?x.day===t:x.day>=balanceStart&&x.day<=move(balanceStart,6))).sort(byDate);
   modal('Aus dem Kalender',events.length?menu(events.map(x=>{
    const old=timeSource(x);
    return [old?'timeEdit:'+old.id:'timeEvent:'+x.id,'CalendarClock',x.name,when(x.day)+' · '+x.time+(old?' · Bereits erfasst':'')]
   })):empty('Keine vergangenen oder heutigen Termine in dieser Woche.'));return
  }
  case 'timeEvent':{const event=get('event',t);if(event&&event.day<=today)timeEditor(timeSource(event),event.day,event);return}
  case 'timeGoals':{
   const g=db.balanceGoals||{};
   modal('Wochenziele',form('balanceGoals','<small>Für jede Woche. Leere Felder deaktivieren das jeweilige Ziel.</small>'+
    field('work','Arbeit · höchstens so viele Stunden',g.work||'','number','min="0" max="168" step="0.25" placeholder="z. B. 40"')+
    field('life','Zeit für dich · mindestens so viele Stunden',g.life||'','number','min="0" max="168" step="0.25" placeholder="z. B. 14"')));return
  }
 }
}


;
"use strict";

const clone=o=>JSON.parse(JSON.stringify(o));
let persistent=true,lastSaved='';
const undoStack=[];
function upgrade(x){
 x.profileNamed=true;
 if(!x.trips){x.trips=[];x.scene=3}
 x.timeLogs??=[];
 for(const k of extraKeys)x[k]??=[];
 for(const book of x.books)if(book.status===undefined){
  book.status=book.read===book.pages?'Gelesen':'Wunschliste';
  book.year=null;
 }
 if(x.layout&&!x.layout.order.includes('balance'))x.layout.order.push('balance');
 x.workouts??=[];x.weekTarget??=4;
 return x;
}
function emptyDb(){
 return upgrade({name:'Medha',budget:0,scene:3,trips:[],...Object.fromEntries(groups.map(t=>[t,[]]))});
}
function undoChange(){
 if(!undoStack.length)return;
 db=JSON.parse(undoStack.pop());lastSaved=JSON.stringify(db);
 month=today.slice(0,7);selected=today;fitActivity='';fitKind=-1;fitMetric='';
 commit('Änderung rückgängig gemacht')
}
function save(){
 const json=JSON.stringify(db);
 if(lastSaved&&json!==lastSaved){
 undoStack.push(lastSaved);
 if(undoStack.length>10)undoStack.shift()
 }
 lastSaved=json;
 return scheduleWrite(json)
}

;
"use strict";
const widgets={
 event:['Tagesplan','CalendarDays'],fitness:['Fitness','Activity'],balance:['Work-Life-Balance','Scale'],task:['Aufgaben','CircleCheck'],
 shop:['Einkaufsliste','ShoppingCart'],plan:['Küchenassistent','ChefHat'],stock:['Vorräte','Refrigerator'],
 expense:['Ausgaben','Wallet'],note:['Notizen','NotebookText'],travel:['Reisen','Luggage']
};
const widgetIds=Object.keys(widgets);
const defaults=()=>({order:widgetIds.slice(),hidden:[],compact:false});
const activeWidgets=p=>p.order.filter(id=>!p.hidden.includes(id));
function validLayout(p){
 if(p===undefined)return true;
 if(!p||!Array.isArray(p.order))return false;
 const expected=p.order.includes('balance')?widgetIds:widgetIds.filter(id=>id!=='balance');
 return p.order.length===expected.length&&expected.every(id=>p.order.includes(id))&&Array.isArray(p.hidden)&&p.hidden.every(id=>expected.includes(id))&&activeWidgets(p).length>0&&typeof p.compact==='boolean'
}
let draft=null,dragWidget='';
function board(cards){
 const p=draft||db.layout||defaults();
 const shown=activeWidgets(p),active=draft||allWidgets?shown:shown.slice(0,6);
 return hero()+homeStrip()+'<section class="grid board count'+active.length+'">'+active.map(id=>cards[id]).join('')+'</section>'+(shown.length>6&&!draft?'<div class="moreBoard">'+btn('moreWidgets',icon(allWidgets?'ChevronUp':'ChevronDown',16)+(allWidgets?'Weniger anzeigen':(shown.length-6)+' weitere Widgets'),'glass')+'</div>':'')
}
function layoutRows(){
 const active=activeWidgets(draft);
 return active.map((id,i)=>{
 const [name,ico]=widgets[id];
 return `<div class="layoutRow" draggable="true" data-widget="${id}">
 <span class="grip">${icon('GripVertical',18)}</span><em>${icon(ico,19)}</em><span class="grow">${name}</span>
 ${i?ib('earlier:'+id,'ChevronUp',name+' nach vorne'):'<span class="ib"></span>'}
 ${i<active.length-1?ib('later:'+id,'ChevronDown',name+' nach hinten'):'<span class="ib"></span>'}
 ${ib('hideWidget:'+id,'Eye',name+' ausblenden')}</div>`
 }).join('')+
 (draft.hidden.length?'<h3>Ausgeblendet</h3><div class="hiddenWidgets">'+draft.hidden.map(id=>btn('showWidget:'+id,icon('Plus',16)+widgets[id][0],'glass')).join('')+'</div>':'')
}
function layoutEditor(){
 draft=clone(db.layout||defaults());
 modal('Startseite anpassen',`<div class="density">${btn('density:0',icon('Image',17)+'Panorama')}${btn('density:1',icon('LayoutGrid',17)+'Kompakt')}</div>
 <p class="muted">Ziehe die Widgets in deine Reihenfolge oder verwende die Pfeile. Mit dem Auge blendest du ein Widget aus.</p>
 <div id="layoutRows"></div>
 <div class="layoutEnd">${btn('resetLayout','Standard','link')}${btn('close','Abbrechen','muted')}${btn('saveLayout',icon('Check',18)+'Übernehmen','primary')}</div>`);
 redrawLayout()
}
function redrawLayout(){
 const el=$('#layoutRows');
 if(el)el.innerHTML=layoutRows();
 document.querySelectorAll('.density button').forEach((b,i)=>{b.setAttribute('aria-pressed',String(i===Number(draft.compact)))});
 render()
}
function moveWidget(from,to){
 const order=activeWidgets(draft),i=order.indexOf(from),j=order.indexOf(to);
 if(i===-1||j===-1||i===j)return;
 order.splice(i,1);order.splice(j,0,from);
 draft.order=[...order,...draft.hidden]
}
function layoutClick(a,id){
 if(a==='layout'){layoutEditor();return}
 if(!draft)return;
 const active=activeWidgets(draft),i=active.indexOf(id);
 switch(a){
 case 'density':draft.compact=id==='1';break;
 case 'earlier':case 'later':moveWidget(id,active[i+(a==='later'?1:-1)]);break;
 case 'hideWidget':if(active.length===1){toast('Ein Widget bleibt auf der Startseite.');return}if(i!==-1)draft.hidden.push(id);break;
 case 'showWidget':draft.hidden=draft.hidden.filter(x=>x!==id);break;
 case 'resetLayout':draft=defaults();break;
 case 'saveLayout':db.layout=clone(draft);draft=null;commit('Startseite angepasst');return;
 default:return
 }
 redrawLayout()
}
function cancelLayout(){
 if(draft){draft=null;dragWidget='';render()}
}
document.addEventListener('dragstart',e=>{
 const item=e.target.closest('[data-widget]');
 if(item&&draft){dragWidget=item.dataset.widget;e.dataTransfer.setData('text/plain',dragWidget);e.dataTransfer.effectAllowed='move'}
});
document.addEventListener('dragover',e=>{
 const item=e.target.closest('[data-widget]');
 if(item&&dragWidget&&draft){
 e.preventDefault();
 document.querySelectorAll('.dropMark').forEach(x=>x.classList.remove('dropMark'));
 item.classList.add('dropMark')
 }
});
document.addEventListener('drop',e=>{
 const item=e.target.closest('[data-widget]');
 if(item&&dragWidget&&draft){e.preventDefault();moveWidget(dragWidget,item.dataset.widget);dragWidget='';redrawLayout()}
});
document.addEventListener('dragend',()=>{dragWidget='';document.querySelectorAll('.dropMark').forEach(x=>x.classList.remove('dropMark'))});
dialog.addEventListener?.('close',cancelLayout);

;
"use strict";
const collectionTypes={
 books:['Bücher','Buch','BookOpen'],bucket:['Bucketlist','Erlebnis','Compass'],
 care:['Pflege','Pflegerezept','Leaf'],scents:['Parfums','Parfum','Flower2'],materials:['Atelierbestand','Bestandsartikel','Boxes']
};
const bookStates=['Wunschliste','Gelesen'],stars=['Noch offen','1 Stern','2 Sterne','3 Sterne','4 Sterne','5 Sterne'];
const dreamKinds=['Reisen','Natur','Sport','Kreativität','Menschen','Genuss','Sonstiges'];
const dreamSeeds=[
 ['Die Kirschblüte in Kyoto erleben',0],['Polarlichter unter freiem Himmel sehen',1],
 ['Einen freien Handstand halten',2],['Ein eigenes Parfum komponieren',3],
 ['Einen Tag mit drei Generationen meiner Familie verbringen',4],['Einen vegetarischen Kochkurs in Thailand machen',5],
 ['Mit dem Nachtzug ans Meer fahren',0],['Einen Sonnenaufgang auf einem Berg erleben',1],
 ['Meinen ersten Halbmarathon laufen',2],['Eine eigene Pflegeserie verschenken',3],
 ['Mit Freunden ein Wochenende ohne Handy verbringen',4],['An einer japanischen Teezeremonie teilnehmen',5]
];
const atelierKinds={care:['Hyalurongel','Lippenbalsam','Creme','Serum','Öl','Seife','Lotion','Sonstiges'],scents:['Parfum','Eau de Parfum','Eau de Toilette','Eau de Cologne','Parfumöl','Duftidee','Sonstiges']};
const supplies=['Rohstoff','Fertiges Produkt','Zubehör'],stockUnits=['g','ml','mg','Tropfen','Stück'],formulaUnits=[...stockUnits,'%'];
const studioText=x=>typeof x==='string';
const atelierAmount=(n,lo=0)=>Number.isFinite(n)&&n>=lo&&n<=1000000;
const validFormula=(x,k)=>atelierKinds[k].includes(x.category)&&typeof x.favorite==='boolean'&&
 ['brand','top','heart','base','method','notes'].every(f=>studioText(x[f]))&&
 atelierAmount(x.batch)&&Array.isArray(x.parts)&&x.parts.every(p=>p&&studioText(p.name)&&p.name.trim()&&formulaUnits.includes(p.unit)&&atelierAmount(p.qty,.000001)&&(p.unit!=='%'||p.qty<=100));
const collectionRules={
 books:x=>studioText(x.author)&&intRange(x.rating,0,5)&&(x.status===undefined?intRange(x.pages,1,99999)&&intRange(x.read,0,x.pages):bookStates.includes(x.status)&&(x.year==null||intRange(x.year,1000,9999))),
 bucket:x=>dreamKinds.includes(x.category)&&studioText(x.place)&&studioText(x.notes)&&typeof x.done==='boolean'&&[x.target,x.achieved].every(d=>d===''||okayDate(d)),
 care:x=>validFormula(x,'care'),scents:x=>validFormula(x,'scents'),
 materials:x=>validInventoryFields(x)&&supplies.includes(x.category)&&stockUnits.includes(x.unit)&&atelierAmount(x.qty)&&studioText(x.place)&&studioText(x.notes)&&(x.expires===''||okayDate(x.expires))
};
let bucketMode=0,dreamFilter='',partId=0;
const studioModes={care:0,scents:0},studioSearch={care:'',scents:''};
const roundedQty=x=>Math.round(x*1e6)/1e6;
const atelierQuantity=(x,u)=>x.toLocaleString('de-DE',{maximumFractionDigits:6})+' '+u;
const bookNumber=x=>bookStates.indexOf(x.status)+1;
const joinHint=fields=>fields.filter(Boolean).join(' · ');
function collectionHint(k,x){
 if(k==='books')return joinHint([x.status,x.author,x.year,x.rating?stars[x.rating]:'']);
 if(k==='bucket')return joinHint([x.done?'Erlebt':'Offen',x.category,x.place,de(x.done?x.achieved:x.target)]);
 if(k==='materials')return bottleSummary(x);
 return joinHint([x.category,x.brand,x.favorite?'Favorit':'',x.parts.length?x.parts.length+(x.parts.length===1?' Bestandteil':' Bestandteile'):''])
}
const collectionText=x=>[x.family,x.pyramid,x.inci,x.lot,x.author,x.year,x.status,x.place,x.brand,x.top,x.heart,x.base,x.method,x.category,...(Array.isArray(x.parts)?x.parts.map(p=>p.name):[])].filter(Boolean).join(' ');
function booksView(){
 const choices=['Alle',...bookStates],list=db.books.filter(x=>!bookMode||bookNumber(x)===bookMode);
 const filters=tabs(choices,'bookMode',choices[bookMode],choices.map((s,i)=>s+' · '+db.books.filter(x=>!i||bookNumber(x)===i).length));
 return headerDaily('books','Bücher','editDaily:books','Buch')+'<div class="shelfFilters">'+filters+'</div><div class="grid">'+(list.map(x=>`
 <article class="readingCard"><div class="between"><span class="bookSpine">${icon('BookOpen',22)}</span><small>${x.status}</small>${ib('editDaily:books:'+x.id,'Pencil','Buch bearbeiten')}</div>
 <h2>${esc(x.name)}</h2><small>${esc(joinHint([x.author,x.year]))}</small>
 ${x.rating?'<em aria-label="'+stars[x.rating]+'">'+'★'.repeat(x.rating)+'</em>':btn('editDaily:books:'+x.id,'Bewerten','link')}
 ${x.notes?'<p class="pre">'+esc(x.notes)+'</p>':''}
 <div class="shelfFoot">${btn('flipBook:'+x.id,icon(x.status==='Gelesen'?'Undo2':'Check',16)+(x.status==='Gelesen'?'Auf die Wunschliste':'Als gelesen markieren'),'link')}</div></article>`).join('')||
 '<article><h2>Dein Bücherregal</h2>'+empty(bookMode===1?'Deine Wunschliste ist noch leer.':bookMode===2?'Hier siehst du deine gelesenen Bücher.':'Hier sind noch keine Bücher.')+btn('editDaily:books','Buch hinzufügen','link')+'</article>')+'</div>'
}
function bucketView(){
 const done=db.bucket.filter(x=>x.done).length,total=db.bucket.length;
 const list=db.bucket.filter(x=>(!bucketMode||x.done===(bucketMode===2))&&(!dreamFilter||x.category===dreamFilter))
 .sort((a,b)=>a.done-b.done||(a.done?b.achieved.localeCompare(a.achieved):(a.target||'9999').localeCompare(b.target||'9999')));
 const ideas=dreamSeeds.flatMap(([label,i],n)=>db.bucket.some(x=>norm(x.name)===norm(label))||dreamFilter&&dreamKinds[i]!==dreamFilter?[]:[btn('dreamSeed:'+n,icon('Plus',15)+esc(label),'seedButton')]);
 return headerDaily('bucket','Bucketlist','editDaily:bucket','Erlebnis')+`
 <div class="dreamGrid"><div class="stack"><article class="dreamIntro">
 <div class="horizon" aria-hidden="true"><i></i><i></i></div><div><small>Deine Erlebnisse</small><h2>${total?done+' von '+total+' erlebt':'Was möchtest du einmal erleben?'}</h2>
 ${total?dailyProgress(done,total):'<p>Halte deinen ersten Wunsch fest oder wähle eine Idee aus.</p>'}</div></article>
 <article class="dreamRows"><div class="shelfFilters">${tabs(['Alle','Offen','Erlebt'],'dreamMode',['Alle','Offen','Erlebt'][bucketMode])}${compactSelect('dreamFilter',[['','Alle Bereiche'],...dreamKinds.map(k=>[k,k])],dreamFilter,'Bereich')}</div>
 ${list.map(x=>`<div class="dreamRow"><div class="row">${btn('dreamDone:'+x.id,x.done?icon('Check',14):'','check '+(x.done?'checked':''),x.done?'Wieder öffnen':'Als erlebt markieren')}
 ${btn('editDaily:bucket:'+x.id,'<span class="grow"><small>'+esc(joinHint([x.category,x.place]))+'</small><b>'+esc(x.name)+'</b></span>'+icon('Pencil',16),'entry')}</div>
 ${x.notes?'<p class="pre">'+esc(x.notes)+'</p>':''}<div class="dreamMeta"><small>${x.done?'Erlebt'+(x.achieved?' am '+de(x.achieved):''):x.target?'Geplant für '+de(x.target):'Noch offen'}</small>
 ${x.done?'':btn('dreamEvent:'+x.id,icon('CalendarPlus',15)+'Termin planen','link')}</div></div>`).join('')||empty(total?'Keine Erlebnisse in dieser Auswahl.':'Deine persönlichen Wünsche erscheinen hier.')}
 </article></div>
 <article class="seedIdeas"><div class="row">${icon('Sparkle',20)}<h2>Inspiration</h2></div><p class="muted">Wähle eine Idee und passe sie an, bevor du sie speicherst.</p>
 ${ideas.join('')||btn('editDaily:bucket','Eigene Idee hinzufügen','link')}</article></div>`
}
const namedField=(label,value)=>field('name',label,value,'text','required autofocus');
function collectionEditor(k,id,init={}){
 const x=get(k,id)||init,meta=collectionTypes[k];
 let html='';
 if(k==='books'){
 html=namedField('Titel',x.name)+select('status','Status',bookStates,x.status||bookStates[bookMode-1]||bookStates[0])+
 pair(select('rating','Bewertung',stars,stars[x.rating||0]),field('year','Jahr (optional)',x.year??'','number','min="1000" max="9999" step="1" inputmode="numeric" placeholder="JJJJ"'))+
 '<details class="moreFields" '+(x.notes||x.author?'open':'')+'><summary>Autor und Notizen</summary>'+field('author','Autor oder Autorin',x.author,'text','')+noteField(x)+'</details>'
 }else if(k==='bucket'){
 html=namedField('Das möchte ich erleben',x.name)+select('category','Bereich',dreamKinds,x.category||dreamFilter)+field('place','Ort (optional)',x.place,'text','')+
 field('target','Wunschdatum (optional)',x.target,'date','min="1900-01-01" max="9998-12-31"')+
 box('done','Schon erlebt',!!x.done)+field('achieved','Erlebt am (optional)',x.achieved,'date','min="1900-01-01" max="'+today+'"')+noteField(x)
 }else if(k==='materials'){
 html=inventoryFields(x);
 }else html=formulaFields(k,x);
 modal(meta[1]+(id?' bearbeiten':' hinzufügen'),form('daily:'+k+':'+(id||''),html,'Speichern',id?ib('dropDaily:'+k+':'+id,'Trash2',meta[1]+' löschen','ib danger'):''))
}
function saveCollection(k,id,v){
 const old=get(k,id);
 if(id&&!old){toast('Eintrag nicht mehr vorhanden.');return}
 const x={name:v.name,id:id||uid(),day:old?.day||today,notes:v.notes||''};
 if(k==='books')Object.assign(x,{status:v.status,year:v.year?+v.year:null,rating:parseInt(v.rating)||0,author:v.author||''});
 if(k==='bucket'){
 if(v.achieved>today){toast('Das Erlebnisdatum liegt in der Zukunft.');return}
 Object.assign(x,{category:v.category,place:v.place||'',target:v.target||'',achieved:v.achieved||'',done:!!(v.done||v.achieved)})
 }
 if(k==='materials')Object.assign(x,inventoryValues(v,old));
 if(atelierKinds[k]){
 const parts=Object.keys(v).filter(key=>/^partName[0-9]+$/.test(key)).map(key=>({name:v[key],qty:+v['partQty'+key.slice(8)],unit:v['partUnit'+key.slice(8)]}));
 Object.assign(x,{category:v.category,favorite:!!v.favorite,brand:v.brand||'',top:v.top||'',heart:v.heart||'',base:v.base||'',method:v.method||'',batch:+v.batch||0,parts});
 if(k==='scents'&&(v.paperStudy||old?.paper))x.paper=true;
 if(parts.some(p=>p.unit==='%'&&p.qty>100)){toast('Ein Anteil kann höchstens 100 % betragen.');return}
 }
 if(!validDaily({[k]:[x]})){toast('Bitte die Eingaben prüfen.');return}
 if(old)Object.assign(old,x);else db[k].unshift(x);
 if(k==='books'&&bookMode&&bookNumber(x)!==bookMode)bookMode=0;
 if(k==='bucket'){bucketMode=0;dreamFilter=''}
 if(k==='materials'&&inventoryScreen(page)){
 const scope=x.scope==='both'?inventoryKind():x.scope;
 clearInventory(scope);
 if(scope!==inventoryKind())page=stockRoutes[scope]
 }
 if(k in studioModes){studioModes[k]=0;studioSearch[k]=''}
 commit(collectionTypes[k][1]+' gespeichert')
}

// Formeln und Vorrat sind vom Lebensmittelbestand getrennt.
const studioNumber=(n,label,v,min=.000001,required=true)=>field(n,label,v??'','number',(required?'required ':'')+'min="'+min+'" step="0.000001" max="1000000" inputmode="decimal"');
function partFields(p={}){
 const i=++partId;
 return '<div class="partLine"><div class="between">'+field('partName'+i,'Rohstoff',p.name,'text','required list="materialNames" placeholder="Aus Bestand oder eigener Name"')+
 ib('dropPart','X','Rohstoff entfernen')+'</div>'+pair(studioNumber('partQty'+i,'Menge',p.qty),select('partUnit'+i,'Einheit',formulaUnits,p.unit))+'</div>'
}
function formulaFields(k,x){
 const perfume=k==='scents',labels=atelierKinds[k];
 const known=[...new Set(inventoryRows(k).filter(m=>m.category==='Rohstoff').map(m=>m.name))];
 return (x.paper?'<input type="hidden" name="paperStudy" value="1"><small>Duftstudie · nur für Papier</small>':'')+namedField(perfume?'Duftname':'Rezeptname',x.name)+
 select('category',perfume?'Duftart':'Produktart',labels,x.category)+
 box('favorite','Als Favorit markieren',x.favorite??(perfume||studioModes[k]===1))+
 (perfume?field('brand','Marke oder Parfümeur (optional)',x.brand,'text','')+
 '<details class="moreFields" '+(x.top||x.heart||x.base?'open':'')+'><summary>Duftnoten</summary>'+
 [['top','Kopfnote'],['heart','Herznote'],['base','Basisnote']].map(([n,label])=>field(n,label,x[n],'text','')).join('')+'</details>':'')+
 '<div class="formulaInput"><h3>Rezeptur (optional)</h3><small>Du kannst nur den Namen speichern, die Rezeptur als Text notieren oder Mengen für den Bestandsabgleich eintragen.</small>'+
 '<datalist id="materialNames">'+known.map(n=>'<option value="'+esc(n)+'"></option>').join('')+'</datalist>'+
 '<div id="partsArea">'+(x.parts||[]).map(partFields).join('')+'</div>'+btn('newPart',icon('Plus',16)+'Rohstoff hinzufügen','link')+
 '<div id="batchArea" '+(x.parts?.some(p=>p.unit==='%')?'':'hidden')+'>'+studioNumber('batch','Gesamtmenge in g (optional)',x.batch||'',.000001,false)+
 '<small>Prozentangaben sind Gewichtsanteile. Für den Bestandsabgleich müssen sie zusammen 100 % ergeben.</small></div></div>'+
 '<label>Rezeptur und Herstellung<textarea name="method" maxlength="16000" placeholder="Zutaten, Verhältnisse, Arbeitsschritte …">'+esc(x.method)+'</textarea></label>'+noteField(x)
}
const pastDate=m=>!!m.expires&&m.expires<today;
function atelierView(){
 const k=page,scent=k==='scents',rows=db[k];
 const labels=['Alle','Favoriten','Mit Rezeptur'];
 const intro=scent?
 ['Meine Parfums','Sammle Lieblingsdüfte und halte eigene Kompositionen fest.','Parfum']:
 ['Meine Pflege','Vom Hyalurongel bis zum Lippenbalsam. Bewahre Rezepte hier auf und prüfe deinen Vorrat.','Pflegerezept'];
 const favorites=rows.filter(x=>x.favorite).length;
 const options=atelierKinds[k].slice(0,4);
 return headerDaily(k,'Atelier','editDaily:'+k,intro[2])+`
 <article class="atelierCover ${k}"><div><small>${favorites+(favorites===1?' Favorit':' Favoriten')}</small><h2>${intro[0]}</h2><p>${intro[1]}</p>
 <div class="chips">${btn('go:'+stockRoutes[k],icon('Boxes',16)+(scent?'Duftbestand':'Kosmetikbestand'),'chip picked')}${btn('mixOpen:'+k,icon('WandSparkles',16)+'Vorschläge','chip picked')}${options.map((name,i)=>btn('studioSeed:'+k+':'+i,icon('Plus',14)+name,'chip')).join('')}</div></div>
 <div class="atelierArt" aria-hidden="true"><div class="artOrbit"><div class="vessel"><i></i><b>${icon(scent?'Flower2':'Leaf',26)}</b></div></div></div></article>
 <div class="shelfFilters atelierTools">${tabs(labels,'studioFilter',labels[studioModes[k]])}<input id="studioFind" type="search" aria-label="Atelier durchsuchen" placeholder="${scent?'Duft, Marke oder Note …':'Rezept oder Rohstoff …'}" value="${esc(studioSearch[k])}"></div>
 <div id="studioList">${atelierItems(k)}</div>`
}
function atelierItems(k){
 const mode=studioModes[k],query=norm(studioSearch[k]);
 const rows=db[k].filter(x=>{
 if(!norm([x.name,x.notes,collectionText(x)].join(' ')).includes(query))return false;
 if(!mode)return true;
 return (mode===1?x.favorite:x.parts.length>0||!!x.method)
 });
 if(!rows.length)return '<article class="studioEmpty">'+icon(collectionTypes[k][2],29)+'<h2>'+(mode||query?'Keine Treffer':k==='scents'?'Welchen Duft magst du?':'Dein erstes Pflegerezept')+'</h2>'+
 (mode||query?btn('studioClear','Alle anzeigen','link'):btn('editDaily:'+k,collectionTypes[k][1]+' hinzufügen','link'))+'</article>';
 return '<div class="grid">'+rows.sort((a,b)=>Number(b.favorite)-Number(a.favorite)).map(x=>{
 const p=formulaPlan(x,k),status=p.ready?'Rohstoffe vorhanden':p.rows.length?p.missing.length+(p.missing.length===1?' Rohstoff fehlt':' Rohstoffe fehlen'):x.parts.length?'Angaben ergänzen':x.method?'Rezeptur als Text':'Ohne Rezeptur';
 return `<article class="brewCard"><div class="between"><div class="row">${icon(k==='care'?'Leaf':'Flower2',20)}<small>${esc(x.category)}</small></div>${ib('studioHeart:'+k+':'+x.id,'Heart',x.favorite?'Aus Favoriten entfernen':'Als Favorit markieren','ib '+(x.favorite?'isFav':''),22)}</div>
 <h2>${esc(x.name)}</h2>${x.brand?'<small>'+esc(x.brand)+'</small>':''}
 <p>${esc(k==='scents'?joinHint([x.top,x.heart,x.base])||x.notes||x.method:x.parts.map(r=>r.name).join(' · ')||x.method||x.notes)}</p>
 <div class="brewStatus ${p.ready?'ready':''}">${icon(p.ready?'CircleCheck':'NotebookText',16)}${status}</div>
 <div class="between shelfFoot">${btn('formula:'+k+':'+x.id,'Details und Rezeptur'+icon('ChevronRight',15),'link')}${ib('editDaily:'+k+':'+x.id,'Pencil','Bearbeiten')}</div></article>`
 }).join('')+'</div>'
}
function updateBatchArea(){
 const batch=$('#batchArea');
 if(!batch)return;
 batch.hidden=![...document.querySelectorAll('#partsArea select')].some(s=>s.value==='%');
 if(batch.hidden)batch.querySelector('input').value=''
}
document.addEventListener('change',e=>{
 const el=e.target;
 if(el.id==='dreamFilter'){dreamFilter=el.value;render();return}
 const sub=el.form?.dataset.submit||'';
 if(sub.startsWith('daily:bucket:')){
 if(el.name==='done'&&!el.checked)el.form.elements.namedItem('achieved').value='';
 if(el.name==='achieved'&&el.value)el.form.elements.namedItem('done').checked=true
 }
 if(!sub.startsWith('daily:care:')&&!sub.startsWith('daily:scents:'))return;
 if(el.name.startsWith('partName')){
 const units=new Set(inventoryRows(sub.split(':')[1]).filter(m=>m.category==='Rohstoff'&&norm(m.name)===norm(el.value)).map(m=>m.unit));
 const choice=el.closest('.partLine').querySelector('select');
 if(units.size===1&&choice.value!=='%'&&!choice.dataset.chosen)choice.value=[...units][0]
 }
 if(el.name.startsWith('partUnit')){el.dataset.chosen='1';updateBatchArea()}
});
document.addEventListener('input',e=>{
 if(e.target.id!=='studioFind')return;
 studioSearch[page]=e.target.value;
 $('#studioList').innerHTML=atelierItems(page)
});
function collectionClick(a,k,id,b){
 switch(a){
 case 'flipBook':{
 const x=get('books',k);x.status=x.status==='Gelesen'?'Wunschliste':'Gelesen';
 bookMode=0;commit(x.status==='Gelesen'?'Als gelesen markiert':'Auf der Wunschliste');return}
 case 'dreamSeed':{
 const [name,n]=dreamSeeds[+k];collectionEditor('bucket',null,{name,category:dreamKinds[n]});return}
 case 'dreamMode':bucketMode=+k;break;
 case 'dreamDone':{
 const x=get('bucket',k);x.done=!x.done;x.achieved=x.done?today:'';
 commit(x.done?'Erlebnis festgehalten':'Wieder geöffnet');return}
 case 'dreamEvent':{
 const x=get('bucket',k);editor('event',null,{name:x.name,place:x.place,day:x.target>=today?x.target:today,time:'10:00'});return}
 case 'studioFilter':studioModes[page]=+k;break;
 case 'studioClear':studioModes[page]=0;studioSearch[page]='';break;
 case 'studioSeed':collectionEditor(k,null,{category:atelierKinds[k][id]});return;
 case 'studioHeart':{
 const x=get(k,id);x.favorite=!x.favorite;commit(x.favorite?'Als Favorit gespeichert':'Aus Favoriten entfernt');return}
 case 'newPart':{
 const zone=$('#partsArea');
 const unit=zone.lastElementChild?.querySelector('select').value;
 zone.insertAdjacentHTML('beforeend',partFields({unit:unit==='%'?'%':'g'}));
 zone.lastElementChild.querySelector('input').focus();return}
 case 'dropPart':b.closest('.partLine').remove();updateBatchArea();return;
 case 'formula':formulaDetail(k,id);return;
 case 'studioClone':{
 const x=get(k,id);collectionEditor(k,null,{...x,name:x.name.slice(0,89)+' · Variante',favorite:false});return}
 case 'makeReview':reviewBatch(k,id);return;
 default:return
 }
 render()
}

;
"use strict";
// Die Vorlagen bleiben außerhalb der persönlichen Daten, bis eine Variante gespeichert wird.
const atelierTemplates={care:[],scents:[]};
const pureOil='Kosmetische Öle abmessen und in einem sauberen, trockenen Gefäß gleichmäßig vermengen. Wasserfrei abfüllen.';
const butterStep='Fette im Wasserbad vorsichtig schmelzen. Herausnehmen, gleichmäßig verrühren und in einen sauberen, trockenen Tiegel füllen. Vor dem Verschließen erkalten lassen.';
const perfumeNote='Nur die genannten Herstellerprodukte verwenden. Aktuelle Dosierungsgrenzen für das fertige Parfum prüfen. Alkohol fern von Hitze und Zündquellen verarbeiten.';
const paperNote='Nur zur Duftprobe auf Papier, nicht für Haut oder Kleidung. Nur für Riechstreifen geeignete, gebrauchsfertig verdünnte Duftstoffe verwenden. In einem geschlossenen Probenfläschchen mischen und mit einem Duftstreifen beurteilen.';
const sourceMix=(k,name,category,unit,values,method,notes='',batch=0,extra={})=>{
 const list=atelierTemplates[k];
 list.push({name,category,id:'T'+list.length,day:'',favorite:false,brand:'',top:'',heart:'',base:'',method,notes,batch,
 parts:Object.entries(values).map(([name,qty])=>({name,qty,unit})),...extra})
};
for(const [name,values] of [
 ['Abendlicht · Körperöl',{'Mandelöl':7,'Jojobaöl':3}],
 ['Nebel · Gesichtsöl',{'Jojobaöl':6,'Squalan':4}],
 ['Glanz · Haarspitzenöl',{'Arganöl':4,'Jojobaöl':6}],
 ['Haru · Nagelöl',{'Aprikosenkernöl':5,'Mandelöl':5}],
 ['Reisfeld · Körperöl',{'Reiskeimöl':7,'Mandelöl':3}],
 ['Seide · Pflegeöl',{'Traubenkernöl':6,'Arganöl':4}]
])for(const u of ['g','ml'])sourceMix('care',name,'Öl',u,values,pureOil,'Wasserfreie Rezeptidee nach '+(u==='ml'?'Volumen':'Gewicht')+'. Nur für die Anwendung geeignete Öle verwenden.');
sourceMix('care','Kokos & Shea','Lippenbalsam','g',{'Kokosöl':2.5,'Sheabutter':2.5,'Bienenwachs':2.5},butterStep,'Nur für Lippenprodukte geeignete Rohstoffe. Nach Spinnrad · Coconut Lip Balm.',0,{ref:'https://spinnrad.de/rezept-coconut-lip-balm-002100267'});
sourceMix('care','Mandel & Mango','Lippenbalsam','g',{'Mandelöl':11,'Beerenwachs':3,'Mangobutter':10,'Sheabutter':10},butterStep,'Nur für Lippenprodukte geeignete Rohstoffe. Nach Spinnrad · Lippengold.',0,{ref:'https://spinnrad.de/rezept-lippengold-lip-balm-002100287'});
sourceMix('care','Winterruhe · Körperbutter','Sonstiges','g',{'Sheabutter':7,'Mandelöl':3},butterStep,'Wasserfreie Körperbutter. Nur kosmetische Rohstoffe verwenden.');
sourceMix('care','Kakao · Massagebar','Sonstiges','g',{'Kakaobutter':6,'Sheabutter':3,'Jojobaöl':1},butterStep,'Wasserfreie Rezeptidee für eine feste Körperpflege.');
sourceMix('care','Hyaluron & Aloe','Hyalurongel','%',{'Aroma-Zone Aloe Vera Gel Bio':98.7,'Hyaluronsäure':.3,'Aroma-Zone Aqua’zen':1},'Gemäß Originalrezept verrühren, 20 Minuten ruhen lassen und anschließend glatt rühren.','Nur mit der vorformulierten Originalbasis und den genannten Aroma-Zone-Rohstoffen. Hygiene, Konservierung und Herstellerhinweise beachten.',30,{ref:'https://www.aroma-zone.com/recipe/serum-repulpant-lacide-hyaluronique'});
sourceMix('care','Jeunesse & Bisabolol','Creme','%',{'Aroma-Zone Creme Jeunesse':99.5,'Bisabolol':.5},'Wirkstoff in die fertige Cremebasis einarbeiten und gemäß Originalanleitung gründlich vermischen.','Nur mit den Originalprodukten von Aroma-Zone. Vorgaben zu Hygiene, pH und Konservierung beachten.',50,{ref:'https://www.aroma-zone.com/recipe/creme-visage-jeunesse-douceur'});
sourceMix('scents','Sublime','Eau de Parfum','ml',{'Aroma-Zone Base Parfum 90°':45,'Aroma-Zone Sublime':5},'Die Duftkomposition in der vorgesehenen Parfumbasis mischen. Die Schritte des Originalrezepts beachten.',perfumeNote,0,{brand:'Aroma-Zone',heart:'Weiße Blüten',ref:'https://www.aroma-zone.com/recipe/eau-de-parfum-sublime'});
sourceMix('scents','Miss AZ','Eau de Parfum','%',{'Aroma-Zone Base Parfum 90°':80,'Aroma-Zone Divine Vanille':10,'Aroma-Zone Trésor ambré':4,'Aroma-Zone La fée Muguet':2,'Bergamotte FCF Kalabrien Bio':2,'Benzoe Siam Absolue':1,'Aroma-Zone Pfirsicharoma Bio':1},'Duftkomponenten nach Gewicht abmessen und nach Originalanleitung mit der Basis mischen.',perfumeNote,40,{brand:'Aroma-Zone',top:'Bergamotte und Pfirsich',heart:'Maiglöckchen',base:'Vanille und Benzoe',ref:'https://www.aroma-zone.com/recipe/eau-de-parfum-miss-az'});
for(const unit of ['g','ml'])sourceMix('scents','Johannisbeere & Vanille','Parfum',unit,{'Weingeist 96,5 % unvergällt':unit==='g'?18:22.5,'Destilliertes Wasser':5,'Spinnrad Parfümöl Johannisbeere/Vanille':5},'Die abgemessene Alkohol-Wasser-Basis mit der dafür vorgesehenen Duftkomposition nach Originalanleitung mischen.',perfumeNote,0,{brand:'Spinnrad',ref:'https://spinnrad.de/productpdf/download/file/id/2481/name/Grundrezept_f%C3%BCr_die_Parf%C3%BCm-Herstellung.pdf/'});
for(const [name,top,heart,base] of [
 ['Regenwald','Bergamotte','Lavendel','Zedernholz'],
 ['Mondgarten','Mandarine','Jasmin','Sandelholz'],
 ['Morgentee','Zitrone','Grüner Tee','Moschus'],
 ['Abendrot','Orange','Rose','Vanille'],
 ['Kyoto','Yuzu','Neroli','Hinoki'],
 ['Dämmerung','Bergamotte','Jasmin','Vanille'],
 ['Holz & Licht','Zitrone','Lavendel','Sandelholz'],
 ['Nachtblüte','Mandarine','Rose','Zedernholz']
])for(const unit of ['ml','g'])sourceMix('scents',name+' · Papierstudie','Duftidee',unit,{[top]:3,[heart]:4,[base]:3},paperNote,'Duftskizze mit gebrauchsfertig verdünnten Proben. Keine Hautanwendung.',0,{top,heart,base,paper:true});

const materialAlias=new Map();
const rawName=s=>norm(s).replace(/ä/g,'ae').replace(/ö/g,'oe').replace(/ü/g,'ue').replace(/ß/g,'ss').normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[-’'\s]+/g,'');
for(const [name,...others] of [
 ['Mandelöl','Süßmandelöl','Mandelöl süß','Mandelöl süss','Sweet almond oil'],
 ['Jojobaöl','Jojobawachs','Jojoba oil'],['Sheabutter','Shea Butter','Karitébutter','Shea'],['Bienenwachs','Bienenwachs weiß','Beeswax'],
 ['Kokosöl','Kokosfett','Coconut oil'],['Kakaobutter','Cocoa butter'],['Mangobutter','Mango butter'],['Arganöl','Argan oil'],
 ['Squalan','Squalane'],['Hyaluronsäure','Hyaluronsäure Pulver'],['Bisabolol','Alpha-Bisabolol'],
 ['Bergamotte','Bergamotteöl','Bergamot'],['Zedernholz','Zedernholzöl'],['Lavendel','Lavendelöl'],['Rose','Rosenöl'],
 ['Sandelholz','Sandelholzöl'],['Jasmin','Jasminöl'],['Orange','Orangenöl'],['Zitrone','Zitronenöl'],['Mandarine','Mandarinenöl'],
 ['Vanille','Vanilleduft'],['Aroma-Zone Aqua’zen',"Aroma-Zone Aqua'zen"]
])for(const label of [name,...others])materialAlias.set(rawName(label),rawName(name));
const studioKey=s=>materialAlias.get(rawName(s))||rawName(s)||norm(s);
const usableLot=m=>m.category==='Rohstoff'&&m.qty>0&&!pastDate(m);
const weightUnit=u=>u==='mg'?'g':u;
const unitMass=u=>u==='mg'?0.001:1;
const materialKey=(name,unit)=>JSON.stringify([studioKey(name),weightUnit(unit)]);
function formulaScope(x){
 if(atelierKinds.scents.includes(x.category)&&!atelierKinds.care.includes(x.category))return 'scents';
 if(db.scents.includes(x)||atelierTemplates.scents.includes(x))return 'scents';
 return 'care'
}
function formulaPlan(x,k=formulaScope(x)){
 const pct=x.parts.filter(p=>p.unit==='%');
 if(!x.parts.length)return {rows:[],info:'Noch keine Mengen erfasst.'};
 if(pct.length){
 const sum=roundedQty(totalOf(pct,'qty'));
 if(pct.length!==x.parts.length)return {rows:[],info:'Für den Abgleich entweder nur Prozentanteile oder nur absolute Mengen verwenden.'};
 if(sum!==100||!x.batch)return {rows:[],info:'Anteile zusammen '+atelierQuantity(sum,'%')+'. Für den Abgleich sind 100 % und die Gesamtmenge in g nötig.'}
 }
 const amounts=new Map(),cuts=[];
 for(const p of x.parts){
 const unit=p.unit==='%'?'g':weightUnit(p.unit),key=materialKey(p.name,unit);
 const row=amounts.get(key)||{name:p.name,unit,need:0};
 const q=roundedQty(p.unit==='%'?p.qty*x.batch/100:p.qty*unitMass(p.unit));
 if(!q)return {rows:[],info:'Mindestens eine Menge ist zu klein. Bitte einen größeren Ansatz wählen.'};
 row.need=roundedQty(row.need+q);amounts.set(key,row)
 }
 for(const [key,r] of amounts){
 const same=activeIngredients(k).filter(m=>studioKey(m.name)===studioKey(r.name));
 const lots=same.filter(m=>materialKey(m.name,m.unit)===key).sort((a,b)=>(a.expires||'9999').localeCompare(b.expires||'9999'));
 r.other=[...new Set(same.filter(m=>materialKey(m.name,m.unit)!==key).map(m=>m.unit))];
 r.have=roundedQty(lots.reduce((sum,m)=>sum+(m.unit==='mg'?Math.floor(m.qty*1000)/1000:m.qty)*unitMass(m.unit),0));
 let left=r.need;
 for(const m of lots){
 if(left<=0)break;
 const used=roundedQty(Math.min(m.unit==='mg'?Math.floor(m.qty*1000)/1000:m.qty,left/unitMass(m.unit)));
 if(!used)continue;
 cuts.push({id:m.id,name:m.name,qty:used,unit:m.unit,place:m.place,expires:m.expires});
 left=roundedQty(left-used*unitMass(m.unit))
 }
 r.missing=Math.max(0,left)
 }
 const rows=[...amounts.values()],missing=rows.filter(r=>r.missing>0);
 return {rows,missing,cuts,ready:!missing.length}
}
function recipeBasis(x){
 const units=[...new Set(x.parts.map(p=>weightUnit(p.unit)))];
 if(units.length===1&&units[0]==='%')return {qty:x.batch||30,unit:'g',percent:true};
 if(units.length===1&&['g','ml'].includes(units[0]))return {unit:units[0],qty:roundedQty(x.parts.reduce((n,p)=>n+p.qty*unitMass(p.unit),0))};
 return {qty:1,unit:'×'}
}
function sizeRecipe(x,q){
 const basis=recipeBasis(x);
 if(!atelierAmount(q,.000001)||roundedQty(q)!==q||!basis.qty)return null;
 if(basis.percent)return {...x,batch:q};
 const parts=x.parts.map(p=>({...p,qty:roundedQty(p.qty*q/basis.qty)}));
 if(parts.some(p=>!atelierAmount(p.qty,.000001)||['Tropfen','Stück'].includes(p.unit)&&!Number.isInteger(p.qty)))return null;
 if(['ml','g'].includes(basis.unit)){
 const total=parts.reduce((sum,p)=>sum+p.qty*unitMass(p.unit),0);
 const largest=parts.reduce((a,b)=>a.qty*unitMass(a.unit)>=b.qty*unitMass(b.unit)?a:b);
 largest.qty=roundedQty(largest.qty+(q-total)/unitMass(largest.unit));
 if(!atelierAmount(largest.qty,.000001))return null
 }
 return {...x,parts}
}
function availableBatch(x,k=formulaScope(x)){
 const base=recipeBasis(x);
 const p=formulaPlan(base.percent?{...x,batch:100}:x,k);
 if(!p.rows.length||!base.qty)return 0;
 const ratio=Math.min(...p.rows.map(r=>r.have/r.need));
 const value=Math.min(1000000,ratio*(base.percent?100:base.qty));
 const max=Math.floor(value*1000000+1e-7)/1000000;
 let valueToTest=x.parts.some(p=>['Stück','Tropfen'].includes(p.unit))?Math.floor(max):max;
 for(let i=0;i<5&&valueToTest>0;i++){
 const trial=sizeRecipe(x,valueToTest);
 if(trial&&formulaPlan(trial,k).ready)return valueToTest;
 valueToTest=roundedQty(valueToTest-0.000001)
 }
 return 0
}
const lookupMix=(k,id)=>id==='Tpair'?pairedRecipe:id.startsWith('T')?atelierTemplates[k].find(x=>x.id===id):get(k,id);
const mixSettings={kind:'care',goal:{care:30,scents:10},mode:0,query:'',focus:'',unit:''};
function matchMixes(s=mixSettings){
 const k=s.kind,own=db[k].filter(x=>x.parts.length),built=atelierTemplates[k],q=s.goal[k];
 const ranked=[];
 for(const x of [...own,...built]){
 const basis=recipeBasis(x);
 const unit=basis.unit,custom=!x.id.startsWith('T');
 if((s.unit&&unit!==s.unit)||(s.mode===2&&!custom))continue;
 if(s.query&&!norm([x.name,collectionText(x)].join(' ')).includes(norm(s.query)))continue;
 if(s.focus&&!x.parts.some(r=>studioKey(r.name)===s.focus))continue;
 const target=unit==='×'?1:q,scaled=sizeRecipe(x,target);
 if(!scaled)continue;
 const plan=formulaPlan(scaled,k);
 if(!plan.rows.length||s.mode===1&&!plan.ready)continue;
 const have=plan.rows.filter(r=>r.have>0).length,missing=plan.missing.length,matched=plan.rows.length-missing;
 const near=plan.cuts.filter(c=>c.expires&&c.expires<=move(today,30)).sort((a,b)=>a.expires.localeCompare(b.expires))[0];
 const coverage=plan.rows.reduce((n,r)=>n+Math.min(1,r.have/r.need),0)/plan.rows.length;
 const score=(plan.ready?10000:0)+(have?1000:0)+coverage*100+(near?12:0)+(x.favorite?5:0)+(custom?3:0)-missing;
 ranked.push({x,unit,custom,plan,missing,matched,have,score,near,target})
 }
 ranked.sort((a,b)=>b.score-a.score);
 const seen=new Set();
 return ranked.filter(r=>{
 if(r.custom)return true;
 const key=r.x.name;
 if(seen.has(key))return false;
 seen.add(key);return true
 })
}

function mixAssistant(){
 const s=mixSettings,k=s.kind,goal=s.goal[k];
 const choices=new Map(activeIngredients(k).map(m=>[studioKey(m.name),m.name]));
 if(!choices.has(s.focus))s.focus='';
 return headerDaily('mixes','Atelier','editDaily:materials','Rohstoff')+`
 <article class="dailyGlow blendIntro"><div class="between"><div><small>${icon('WandSparkles',17)} Rezeptur-Assistent</small><h2>Was lässt sich herstellen?</h2></div>
 ${tabs(['care','scents'],'mixKind',k,['Pflege','Parfums'])}</div>
 <div class="blendForm"><label>Wunschmenge<input type="number" id="mixGoal" min="0.000001" max="1000000" step="0.000001" required inputmode="decimal" value="${goal}"></label>
 <label>Einheit${compactSelect('mixUnit',[['','g oder ml je Rezept'],['g','Gramm'],['ml','Milliliter']],s.unit,'Einheit')}</label>
 <label>Rohstoff verwenden${compactSelect('mixFocus',[['','Alle Rohstoffe'],...[...choices].sort((a,b)=>a[1].localeCompare(b[1],'de'))],s.focus,'Rohstoff verwenden')}</label>
 <label>Suche<input type="search" id="mixQuery" placeholder="Rezept oder Zutat …" value="${esc(s.query)}"></label></div>
 <div class="mixPresets">${[5,10,30,50,100].map(n=>btn('mixPreset:'+n,String(n),'chip')).join('')}${btn('mixReset','Zurücksetzen','link')}</div>
 <small>Gewichte und Volumen werden separat berechnet. Gemischte Einheiten bleiben beim Originalansatz und lassen sich im Detail per Faktor anpassen.</small>
 ${k==='scents'?customPerfume():''}
 </article>
 <div class="shelfFilters mixFilter">${tabs([0,1,2],'mixMode',s.mode,['Alle Ideen','Vorrat reicht','Meine Rezepte'])}${btn('go:'+stockRoutes[k],icon('Boxes',17)+(k==='care'?'Kosmetikbestand':'Duftbestand'),'link')}</div>
 <div id="mixResults">${mixResults()}</div>`
}
const haveEnough=plan=>plan.rows.every(r=>r.have>0);
const blendNotice='Die Mengenprüfung betrifft nur den Vorrat. Eignung, Reinheit, Dosierung, Allergene und Hygiene vor der Verwendung prüfen.';
function mixResults(){
 const s=mixSettings,k=s.kind;
 if(!atelierAmount(s.goal[k],.000001)||roundedQty(s.goal[k])!==s.goal[k])return '<article>'+empty('Gib eine positive Wunschmenge bis 1.000.000 mit bis zu sechs Nachkommastellen ein.')+'</article>';
 const cards=matchMixes(),ready=cards.filter(r=>r.plan.ready).length,found=cards.filter(r=>r.have).length;
 const notes=k==='scents'?'Papierstudien sind reine Geruchsproben mit vorverdünnten Duftstoffen. Nicht auf der Haut verwenden. Für Parfums die produktspezifischen IFRA-Grenzen prüfen.':'Bei wasserhaltiger Pflege sind geeignete Konservierung und geprüfte Grundlagen erforderlich.';
 const title=!cards.length?'Keine passenden Rezepturen':!found?'Keine passenden Rohstoffe im Bestand':ready+' von '+cards.length+' Rezepturen mit ausreichend Vorrat';
 return `<div class="blendSummary"><h2 aria-live="polite">${title}</h2><small>${!cards.length?'Prüfe die Filter oder ergänze Mengen bei deinen Rezepturen.':found?'Zuerst siehst du verfügbare Rezepturen. Bald ablaufende Rohstoffe werden bevorzugt.':'Hier sind Ideen zum Einstieg. Trage deine Rohstoffe für persönliche Treffer ein.'}</small></div>
 ${cards.length?'<div class="grid">'+cards.map(r=>{
 const {x,unit,custom,plan,missing,matched,target,near}=r;
 const snip=plan.missing.map(a=>a.name+' · '+atelierQuantity(a.missing,a.unit)).join(', ');
 const smaller=missing&&haveEnough(plan)?availableBatch(x,k):0;
 return `<article class="brewCard blendCard"><div class="between"><small>${esc(x.paper?'Nur für Papier':custom?'Eigene Rezeptur':x.category)}</small><b>${atelierQuantity(target,unit)}</b></div>
 <h2>${esc(x.name)}</h2><p>${esc(x.parts.map(p=>p.name).join(' · '))}</p>
 <div class="blendCount"><span>${matched} / ${plan.rows.length} ausreichend</span>${plan.ready?icon('CircleCheck',18):''}</div>${dailyProgress(matched,plan.rows.length)}
 <small class="blendMissing">${plan.ready?'Vorrat reicht':esc('Fehlt noch · '+snip)}</small>
 ${smaller?'<small>Vorrat reicht für '+measureGoal(smaller,unit)+'</small>':''}
 ${near?'<small class="blendExpiry">'+esc(near.name)+' bis '+de(near.expires)+'</small>':''}
 <div class="shelfFoot">${btn('openMix:'+k+':'+x.id,'Mengen und Rezeptur'+icon('ChevronRight',16),'link')}</div></article>`
 }).join('')+'</div>':''}
 <p class="blendNote">${blendNotice} ${notes}</p>`
}
let mixView=null,confirmedMix=null;
const measureGoal=(q,u)=>u==='×'?'Faktor '+q.toLocaleString('de-DE',{maximumFractionDigits:6}):atelierQuantity(q,u);
function formulaDetail(k,id,goal){
 const x=lookupMix(k,id);
 if(!x)return;
 const b=recipeBasis(x),target=goal??b.qty,editable=!id.startsWith('T');
 mixView={k,id,target};confirmedMix=null;
 const notes=k==='scents'?[['Kopf',x.top],['Herz',x.heart],['Basis',x.base]].filter(y=>y[1]):[];
 const cap=availableBatch(x,k);
 modal(x.name,`<div class="between"><small>${esc(joinHint([x.brand,x.category]))}</small>${editable?btn('editDaily:'+k+':'+id,icon('Pencil',15)+'Bearbeiten','link'):x.ref?'<a class="link" href="'+x.ref+'" rel="noreferrer noopener" target="_blank">Originalrezept ↗</a>':'<small>Medha · Idee</small>'}</div>
 ${x.paper?'<p class="paperWarn">Nur auf Papier und nur mit vorverdünnten Duftproben. Keine Hautanwendung.</p>':''}
 ${x.parts.length?`<div class="scaleHead"><label>${b.unit==='×'?'Faktor für den Originalansatz':'Herstellungsmenge in '+b.unit}<input id="batchGoal" type="number" required min="0.000001" max="1000000" step="0.000001" inputmode="decimal" value="${target}"></label>
 <div class="mixPresets">${btn('scaleTo:'+b.qty,'Ausgangswert','chip')}${cap?btn('scaleTo:'+cap,'Max. '+measureGoal(cap,b.unit),'chip picked'):''}</div>
 <small>${b.unit==='×'?'Gemischte Einheiten oder Stückzahlen. Faktor 2 verdoppelt alle Mengen.':b.unit==='ml'?'Summe der Einzelvolumina. Das tatsächliche Endvolumen kann abweichen.':'Alle Mengen werden proportional angepasst.'}</small></div>`:''}
 ${notes.length?'<h3>Duftnoten</h3>'+notes.map(([n,v])=>'<p class="scentNote"><em>'+n+'</em>'+esc(v)+'</p>').join(''):''}
 <div id="mixCalc">${mixDetailRows()}</div>
 ${x.method?'<h3>Rezeptur und Herstellung</h3><p class="pre">'+esc(x.method)+'</p>':''}${x.notes?'<h3>Notizen</h3><p class="pre">'+esc(x.notes)+'</p>':''}
 ${x.parts.length?'<small>'+blendNotice+' Nur die eingetragenen Mengen werden skaliert. Angaben im Freitext bleiben unverändert.</small>':''}`)
}
function mixDetailRows(){
 const {k,id,target}=mixView,orig=lookupMix(k,id),x=sizeRecipe(orig,target);
 if(!x)return '<p role="status">Bitte die Menge prüfen. Tropfen und Stück müssen ganze Zahlen ergeben.</p>';
 const p=formulaPlan(x,k),existing=!id.startsWith('T');
 return `${x.parts.length?'<h3>Rezeptur</h3>'+x.parts.map(r=>'<div class="brewRow"><span class="grow">'+esc(r.name)+'</span>'+atelierQuantity(r.qty,r.unit)+(r.unit==='%'?' · '+atelierQuantity(roundedQty(r.qty*x.batch/100),'g'):'')+'</div>').join(''):''}
 ${x.parts.length?'<h3>Bestandsabgleich</h3>':''}${p.info?'<p class="muted">'+esc(p.info)+'</p>':''}
 ${p.rows.map(r=>'<div class="brewRow"><span class="grow">'+esc(r.name)+'<small>Benötigt '+atelierQuantity(r.need,r.unit)+' · Vorrat '+atelierQuantity(r.have,r.unit)+(r.other.length?' · Separat in '+esc(r.other.join(', ')):'')+'</small></span>'+(r.missing?'<em>Fehlt '+atelierQuantity(r.missing,r.unit)+'</em>':icon('Check',18))+'</div>').join('')}
 ${p.rows.length?'<p class="muted" role="status">'+(p.ready?'Vorrat reicht für diesen Ansatz.':'Rohstoffe oder Mengen fehlen.')+' Abgelaufene Einträge zählen nicht.</p>':''}
 <div class="studioButtons">${p.ready?btn('makeReview:'+k+':'+id,'Herstellung erfassen','primary'):''}${p.missing?.length?btn('go:'+stockRoutes[k],k==='scents'?'Duftbestand':'Kosmetikbestand','glass'):''}${btn('copyMix:'+k+':'+id,icon('Copy',16)+(existing?'Variante anlegen':'Als Rezept übernehmen'),p.ready?'glass':'primary')}</div>`
}
function refreshMix(){
 const root=$('#mixResults');
 if(root)root.innerHTML=mixResults()
}
function adjustBatch(q){
 mixView.target=q;
 $('#mixCalc').innerHTML=mixDetailRows()
}
document.addEventListener('input',e=>{
 const t=e.target,s=mixSettings;
 if(t.id==='mixGoal'){s.goal[s.kind]=+t.value;refreshMix()}
 if(t.id==='mixQuery'){s.query=t.value;refreshMix()}
 if(t.id==='batchGoal')adjustBatch(+t.value)
});
document.addEventListener('change',e=>{
 const t=e.target;
 if(t.id==='mixFocus'||t.id==='mixUnit'){mixSettings[t.id==='mixFocus'?'focus':'unit']=t.value;refreshMix()}
});
function mixClick(a,k,id){
 const s=mixSettings;
 switch(a){
 case 'mixOpen':s.kind=k;s.focus=s.query=s.unit='';s.mode=0;go('mixes');return;
 case 'mixKind':s.kind=+k?'scents':'care';s.focus=s.query='';break;
 case 'mixMode':s.mode=+k;break;
 case 'mixPreset':s.goal[s.kind]=+k;$('#mixGoal').value=k;refreshMix();return;
 case 'mixReset':s.focus=s.query=s.unit='';s.mode=0;s.goal[s.kind]=s.kind==='scents'?10:30;break;
 case 'openMix':formulaDetail(k,id,recipeBasis(lookupMix(k,id)).unit==='×'?1:s.goal[k]);return;
 case 'scaleTo':$('#batchGoal').value=k;adjustBatch(+k);return;
 case 'backMix':formulaDetail(k,id,mixView.target);return;
 case 'copyMix':{
 const x=sizeRecipe(lookupMix(k,id),mixView.target);
 if(!x)return;
 const name=id.startsWith('T')?x.name:x.name.slice(0,89)+' · Variante';
 const notes=id.startsWith('T')&&x.ref?x.notes+'\nQuelle · '+x.ref:x.notes;
 collectionEditor(k,null,{...x,name,notes,favorite:k==='scents'});return}
 default:return
 }
 render()
}
function reviewBatch(k,id){
 const x=lookupMix(k,id),b=recipeBasis(x);
 const target=mixView?.id===id&&mixView.k===k?mixView.target:b.qty;
 mixView={k,id,target};
 const scaled=sizeRecipe(x,target),p=scaled&&formulaPlan(scaled,k);
 if(!p?.ready)return formulaDetail(k,id,target);
 confirmedMix={k,id,target,trace:JSON.stringify([x,p.cuts])};
 const preset=b.unit==='×'?'':target;
 modal('Herstellung erfassen',form('craft:'+k+':'+id,'<div><h2>'+esc(x.name)+'</h2><p>'+measureGoal(target,b.unit)+' · Diese Mengen werden erst beim Speichern abgezogen.</p>'+
 p.cuts.map(c=>'<div class="brewRow"><span class="grow">'+esc(c.name)+'<small>'+esc(joinHint([c.place,de(c.expires)]))+'</small></span>− '+atelierQuantity(c.qty,c.unit)+'</div>').join('')+
 '</div>'+(x.paper?box('paperOK','Ich verwende vorverdünnte Duftproben nur für Papier.',false).replace('type="checkbox"','type="checkbox" required'):'')+
 '<small>Die fertige Menge wird als Produkt gespeichert. Korrigiere sie nach dem Abfüllen oder leere das Feld, um nur Rohstoffe abzuziehen.</small>'+
 pair(studioNumber('output','Fertige Menge (optional)',preset,.000001,false),select('outputUnit','Einheit',stockUnits,b.unit==='ml'?'ml':'g'))+
 field('expires','Produkt haltbar bis (optional)','','date','min="1900-01-01" max="9998-12-31"'),'Bestand aktualisieren',btn('backMix:'+k+':'+id,'Zurück','link')))
}
function recordBatch(k,id,v){
 const confirmed=confirmedMix,x=lookupMix(k,id);
 if(!x||!confirmed||confirmed.k!==k||confirmed.id!==id){toast('Bitte den Ansatz erneut prüfen.');return}
 const scaled=sizeRecipe(x,confirmed.target),p=scaled&&formulaPlan(scaled,k);
 if(!p?.ready||JSON.stringify([x,p.cuts])!==confirmed.trace){toast('Der Bestand oder die Rezeptur hat sich geändert. Bitte den Ansatz erneut prüfen.');return}
 if(x.paper&&!v.paperOK){toast('Nur für Duftproben auf Papier.');return}
 if(v.expires&&!v.output){toast('Für das fertige Produkt bitte eine Menge angeben.');return}
 if(v.output){
 const product={id:uid(),day:today,scope:k,category:'Fertiges Produkt',name:x.name,qty:+v.output,unit:v.outputUnit,place:'',notes:'Hergestellt am '+de(today)+(x.paper?' · Nur für Papier':''),expires:v.expires||''};
 if(!validDaily({materials:[product]})||product.qty<=0){toast('Bitte die fertige Menge und Einheit prüfen.');return}
 db.materials.unshift(product)
 }
 for(const cut of p.cuts){const m=get('materials',cut.id);m.qty=roundedQty(m.qty-cut.qty)}
 confirmedMix=null;mixView=null;commit('Herstellung erfasst · Bestand aktualisiert')
}

function customPerfume(){
 const valid=activeIngredients('scents');
 const unique=[...new Map(valid.map(m=>[studioKey(m.name),m])).values()];
 const choices=[['','Bitte auswählen'],...unique.map(m=>[m.id,m.name])];
 if(unique.length<2)return '<details class="moreFields"><summary>Eigene Parfumbasis und Duftkonzentrat</summary><p>Trage zuerst eine passende Basis und ein dafür vorgesehenes Duftkonzentrat als Rohstoffe ein.</p>'+btn('editDaily:materials','Rohstoff hinzufügen','link')+'</details>';
 const picker=(name,label,rx)=>'<label>'+label+compactSelect('blend'+name,choices,unique.find(m=>rx.test(norm(m.name)))?.id||'',label).replace('<select ','<select required name="'+name+'" ')+'</label>';
 return '<details class="moreFields"><summary>Eigene Parfumbasis und Duftkonzentrat</summary>'+
 form('mixPair','<small>Für ein fertiges Duftkonzentrat mit passender Basis. Trage den vorgesehenen Gewichtsanteil gemäß Herstellerangaben ein und beachte den IFRA-Grenzwert für das Endprodukt. Kein pauschaler Einsatzwert. Für den Abgleich werden Gewichte in g oder mg benötigt.</small>'+
 pair(picker('carrier','Basis',/parfümalkohol|parfumalkohol|parfumbasis|base parfum|jojoba/),picker('aroma','Duftkonzentrat',/duftkonzentrat|parfümöl|parfumöl|fragrance/))+
 pair(field('rate','Duftanteil in Gewichts-%','','number','required min="0.000001" max="99.999999" step="0.000001" inputmode="decimal"'),studioNumber('grams','Ansatz in g',mixSettings.unit==='ml'?'':mixSettings.goal.scents))+
 box('verified','Eignung der Basis und zulässigen Duftanteil für dieses Produkt geprüft.',false).replace('type="checkbox"','type="checkbox" required'),'Rezeptur berechnen')+'</details>'
}
let pairedRecipe=null;
function preparePair(v){
 const carrier=get('materials',v.carrier),aroma=get('materials',v.aroma);
 if(!carrier||!aroma||!inStudio(carrier,'scents')||!inStudio(aroma,'scents')||!usableLot(carrier)||!usableLot(aroma)||studioKey(carrier.name)===studioKey(aroma.name)){toast('Zwei unterschiedliche Rohstoffe auswählen.');return}
 if(!v.verified||!atelierAmount(+v.grams,.000001)||!(+v.rate>0&&+v.rate<100)){toast('Bitte Menge, Anteil und Eignung prüfen.');return}
 pairedRecipe={id:'Tpair',name:('Duft · '+aroma.name).slice(0,100),category:'Parfum',brand:'',top:'',heart:'',base:'',favorite:false,method:'Nach den Verarbeitungshinweisen des Herstellers für die gewählte Kombination vorgehen.',notes:'Eigene Gewichtsanteile. Eignung und Grenzwerte bei jeder Änderung erneut prüfen.',parts:[{name:carrier.name,qty:roundedQty(100-v.rate),unit:'%'},{name:aroma.name,qty:+v.rate,unit:'%'}],batch:+v.grams};
 formulaDetail('scents','Tpair',+v.grams)
}

;
"use strict";
const stockScopes={care:'Kosmetik',scents:'Düfte',both:'Gemeinsam'};
const stockRoutes={care:'materials',scents:'aromas'};
const inventoryScreen=p=>p==='materials'||p==='aromas';
const inventoryKind=(p=page)=>p==='mixes'?mixSettings.kind:['scents','aromas'].includes(p)?'scents':'care';
const stockScope=m=>m.scope??'both';
const inStudio=(m,k)=>stockScope(m)==='both'||stockScope(m)===k;
const inventoryRows=k=>db.materials.filter(m=>inStudio(m,k));
const activeIngredients=k=>inventoryRows(k).filter(usableLot);
const scopeLabel=m=>stockScopes[stockScope(m)];
const itemLow=m=>!pastDate(m)&&m.qty<=(m.minimum||0);
const itemDue=m=>!!m.expires&&!pastDate(m)&&m.expires<=move(today,30)&&m.qty>0;
const validInventoryFields=m=>(m.scope===undefined||Object.keys(stockScopes).includes(m.scope))&&
 (m.minimum===undefined||atelierAmount(m.minimum))&&['brand','family','inci','pyramid','lot'].every(f=>m[f]===undefined||typeof m[f]==='string');
const materialFamilies={
 care:['Pflanzenöl','Butter','Wachs','Wirkstoff','Emulgator','Gelbildner','Tensid','Hydrolat','Konservierung','Grundlage'],
 scents:['Zitrisch','Blumig','Holzig','Grün','Fruchtig','Würzig','Harzig','Aquatisch','Gourmand','Moschus','Duftbasis','Träger']
};
const bottleSummary=m=>joinHint([scopeLabel(m),m.category,atelierQuantity(m.qty,m.unit),m.brand,m.family,m.place,m.expires?'Bis '+de(m.expires):'']);
const supplyText=m=>joinHint([m.name,m.category,m.brand,m.place,m.family,m.inci,m.pyramid,m.lot,m.notes,scopeLabel(m)]);
const inventoryState={care:{q:'',type:'',status:0,order:'date'},scents:{q:'',type:'',status:0,order:'date'}};
function clearInventory(k){Object.assign(inventoryState[k],{q:'',type:'',status:0})}
function inventoryFields(x){
 const scope=x.scope??(x.id?'both':inventoryKind()),k=scope==='both'?inventoryKind():scope;
 const opts=Object.entries(stockScopes).map(([v,label])=>'<option value="'+v+'" '+(scope===v?'selected':'')+'>'+label+'</option>').join('');
 const kind=x.category||inventoryState[k].type||supplies[0];
 return namedField('Bezeichnung',x.name)+
 pair('<label>Bestand<select name="scope" id="stockScope">'+opts+'</select></label>',select('category','Art',supplies,kind))+
 pair(studioNumber('qty','Vorhandene Menge',x.qty,0),select('unit','Einheit',stockUnits,x.unit||(k==='scents'?'ml':'g')))+
 pair(studioNumber('minimum','Mindestmenge',x.minimum||'',0,false),field('expires','Haltbar bis',x.expires,'date','min="1900-01-01" max="9998-12-31"'))+
 '<small>Die Mindestmenge gilt in derselben Einheit. Bei „Gemeinsam“ nutzen beide Bereiche denselben Vorrat.</small>'+
 field('place','Lagerort (optional)',x.place,'text','')+
 '<details class="moreFields" '+(x.family||x.brand||x.inci||x.pyramid||x.lot?'open':'')+'><summary>Hersteller, Gruppe und weitere Angaben</summary>'+
 field('brand','Hersteller oder Marke',x.brand,'text','')+
 field('family','Rohstoffgruppe oder Duftfamilie',x.family,'text','list="supplyFamilies" placeholder="'+(k==='scents'?'z. B. Holzig':'z. B. Wirkstoff')+'"')+
 '<datalist id="supplyFamilies">'+[...materialFamilies[k],...materialFamilies[k==='care'?'scents':'care']].map(n=>'<option value="'+n+'"></option>').join('')+'</datalist>'+
 field('inci','INCI-Bezeichnung',x.inci,'text','')+
 field('pyramid','Duftnote',x.pyramid,'text','list="supplyNotes" placeholder="Kopf-, Herz- oder Basisnote"')+
 '<datalist id="supplyNotes"><option value="Kopfnote"></option><option value="Herznote"></option><option value="Basisnote"></option></datalist>'+
 field('lot','Charge',x.lot,'text','')+'</details>'+noteField(x)
}
function inventoryValues(v,old){
 return {scope:v.scope??old?.scope??(old?'both':inventoryKind()),category:v.category,qty:v.qty===''?NaN:+v.qty,unit:v.unit,place:v.place||'',expires:v.expires||'',
 minimum:v.minimum?+v.minimum:0,brand:v.brand||'',family:v.family||'',inci:v.inci||'',pyramid:v.pyramid||'',lot:v.lot||''}
}
function inventoryView(){
 const k=inventoryKind(),s=inventoryState[k],scent=k==='scents',rows=inventoryRows(k);
 const shared=rows.filter(m=>stockScope(m)==='both').length;
 const stats=[['Alle',rows.length],['Knapp / leer',rows.filter(itemLow).length],['Bis 30 Tage',rows.filter(itemDue).length],['Abgelaufen',rows.filter(pastDate).length],['Gemeinsam',shared]];
 return headerDaily(page,'Atelier','editDaily:materials','Artikel')+`
 <article class="atelierCover inventoryCover ${scent?'scents':'care'}"><div><small>${scent?'Duftbestand':'Kosmetikbestand'}</small><h2>${scent?'Meine Düfte':'Kosmetische Rohstoffe'}</h2>
 <p>${scent?'Duftstoffe, Parfumbasen und fertige Düfte.':'Öle, Wirkstoffe und weitere Zutaten für deine Pflege.'}</p>
 <div class="chips">${btn('stockAdd:0',icon('Plus',15)+(scent?'Duftstoff':'Rohstoff'),'chip picked')}${btn('stockAdd:1',icon('Plus',15)+(scent?'Parfum':'Pflegeprodukt'),'chip')}${btn('stockAdd:2',icon('Plus',15)+'Zubehör','chip')}${btn('mixOpen:'+k,icon('WandSparkles',16)+'Vorschläge','chip')}</div></div>
 <div class="atelierArt" aria-hidden="true"><div class="artOrbit"><div class="vessel"><i></i><b>${icon(scent?'Flower2':'Leaf',26)}</b></div></div></div></article>
 <div class="inventoryStats">${stats.map(([label,count],i)=>btn('inventoryFilter:'+i,'<b>'+count+'</b><span>'+label+'</span>',s.status===i?'on':'')).join('')}</div>
 <article class="supplyPanel"><div class="supplyTools">
 <input id="supplyQuery" type="search" value="${esc(s.q)}" placeholder="${scent?'Duft, Marke, Note oder Lagerort …':'Name, INCI, Gruppe oder Lagerort …'}" aria-label="Bestand durchsuchen">
 ${compactSelect('supplyType',[['','Alle Arten'],...supplies.map((n,i)=>[n,i===1?(scent?'Fertige Düfte':'Pflegeprodukte'):i===0?(scent?'Duftrohstoffe':'Rohstoffe'):n])],s.type,'Art filtern')}
 ${compactSelect('supplySort',[['date','Haltbarkeit'],['name','Name A–Z'],['place','Lagerort'],['latest','Neueste zuerst']],s.order,'Sortieren')}</div>
 ${shared?'<small class="sharedCaption">Gemeinsame Einträge erscheinen in beiden Listen. Die Menge zählt einmal. Über den Stift kannst du die Zuordnung ändern.</small>':''}
 <div id="supplyResults">${supplyRows(k)}</div></article>`
}
function supplyRows(k){
 const s=inventoryState[k],q=norm(s.q);
 const rows=inventoryRows(k).filter(m=>(!s.type||s.type===m.category)&&
 (!s.status||[null,itemLow,itemDue,pastDate,m=>stockScope(m)==='both'][s.status](m))&&
 (!q||norm(supplyText(m)).includes(q)));
 const alpha=(a,b)=>a.name.localeCompare(b.name,'de');
 if(s.order==='date')rows.sort((a,b)=>(a.expires||'9999').localeCompare(b.expires||'9999')||alpha(a,b));
 if(s.order==='name')rows.sort(alpha);
 if(s.order==='place')rows.sort((a,b)=>a.place.localeCompare(b.place,'de')||alpha(a,b));
 if(s.order==='latest')rows.sort((a,b)=>b.day.localeCompare(a.day));
 if(!rows.length){
 const filtered=s.status||s.type||q;
 return '<div class="supplyEmpty">'+icon(k==='scents'?'Flower2':'Leaf',29)+'<h2>'+(filtered?'Keine Treffer':'Noch keine Einträge')+'</h2>'+
 (filtered?btn('inventoryClear','Alle anzeigen','link'):btn('stockAdd:0',k==='scents'?'Ersten Duftstoff hinzufügen':'Ersten Rohstoff hinzufügen','link'))+'</div>'
 }
 return rows.map(m=>{
 const label=joinHint([m.brand,m.family,m.pyramid,m.inci,m.lot?'Charge '+m.lot:'']);
 const freshness=joinHint([m.place,m.expires?(pastDate(m)?'Abgelaufen am ':'Haltbar bis ')+de(m.expires):'']);
 const tag=stockScope(m)==='both'?' · Gemeinsam':'';
 const quantityText=atelierQuantity(m.qty,m.unit);
 return `<div class="supplyRow">
 ${btn('editDaily:materials:'+m.id,icon(m.category===supplies[0]?k==='care'?'Leaf':'Flower2':m.category===supplies[1]?'Package':'Boxes',21)+
 '<span class="grow"><small>'+esc(m.category+tag)+'</small><b>'+esc(m.name)+'</b>'+(label?'<small>'+esc(label)+'</small>':'')+(freshness?'<small class="'+(itemDue(m)||pastDate(m)?'needsAttention':'')+'">'+esc(freshness)+'</small>':'')+'</span>','supplyName','Bearbeiten · '+m.name)}
 <div class="supplyQty ${itemLow(m)||pastDate(m)?'needsAttention':''}"><b>${quantityText}</b><small>${!m.qty?'Leer':itemLow(m)?'Knapp · ':''}${m.minimum?' Min. '+atelierQuantity(m.minimum,m.unit):''}</small></div>
 <div class="supplyActions">${ib('stockChange:'+m.id,'ArrowLeftRight','Zugang oder Verbrauch buchen','ib glass')}${ib('editDaily:materials:'+m.id,'Pencil','Artikel bearbeiten')}</div>
 </div>`
 }).join('')
}
function inventoryClick(a,id){
 const k=inventoryKind(),s=inventoryState[k];
 switch(a){
 case 'stockAdd':collectionEditor('materials',null,{scope:k,category:supplies[+id]});return;
 case 'inventoryFilter':s.status=+id;break;
 case 'inventoryClear':clearInventory(k);break;
 case 'stockChange':{
 const x=get('materials',id);
 modal(x.name,form('stockDelta:'+x.id,'<small>'+esc(joinHint([scopeLabel(x),x.place,'Aktuell '+atelierQuantity(x.qty,x.unit)]))+'</small>'+
 select('direction','Vorgang',['Verbrauch','Zugang'],x.qty?'Verbrauch':'Zugang')+
 studioNumber('delta','Menge in '+x.unit,'')+
 '<small>Für eine Lieferung mit anderem Haltbarkeitsdatum kannst du einen neuen Artikel anlegen.</small>','Menge aktualisieren',btn('editDaily:materials:'+x.id,'Bearbeiten','link')));return}
 default:return
 }
 render()
}
function adjustSupply(id,v){
 const m=get('materials',id);
 if(!m||!atelierAmount(+v.delta,.000001)||!['Verbrauch','Zugang'].includes(v.direction)){toast('Bitte die Menge prüfen.');return}
 const qty=roundedQty(m.qty+(v.direction==='Zugang'?+v.delta:-v.delta));
 if(!atelierAmount(qty)){toast(qty<0?'Der Verbrauch übersteigt den Bestand.':'Bitte die Menge prüfen.');return}
 m.qty=qty;commit('Neuer Bestand · '+atelierQuantity(qty,m.unit))
}
function updateSupplyList(){const el=$('#supplyResults');if(el)el.innerHTML=supplyRows(inventoryKind())}
document.addEventListener('input',e=>{
 if(e.target.id!=='supplyQuery')return;
 inventoryState[inventoryKind()].q=e.target.value;updateSupplyList()
});
document.addEventListener('change',e=>{
 if(!['supplyType','supplySort'].includes(e.target.id))return;
 inventoryState[inventoryKind()][e.target.id==='supplyType'?'type':'order']=e.target.value;
 updateSupplyList()
});

;
"use strict";
const extraTypes={
 habits:['Routinen','Gewohnheit','Repeat2'],chores:['Haushalt','Aufgabe','House'],checks:['Regeneration','Check-in','HeartPulse'],contracts:['Verträge & Abos','Vertrag','Wallet'],...collectionTypes
};
const extraKeys=Object.keys(extraTypes);
const dayPhases=['Morgens','Tagsüber','Abends'],periods=['Monatlich','Vierteljährlich','Halbjährlich','Jährlich'],periodMonths=[1,3,6,12];
const householdExamples=[['Pflanzen gießen',7],['Bettwäsche wechseln',14],['Kaffeemaschine entkalken',60],['Fenster putzen',90],['Bad reinigen',7],['Kühlschrank prüfen',7]];
const routineExamples=[['Meditieren',0],['Wasser trinken',0],['Spazieren gehen',1],['Dehnen',2],['Lesen',2]];
let habitDate=today,bookMode=0,allWidgets=false,wallOverride='',briefMinute='';
const newRoutes=[['go:brief','Sunrise','Tagesbriefing'],['go:insights','ChartSpline','Life Insights'],['go:habits','Repeat2','Routinen'],['go:chores','House','Haushalt'],['go:books','BookOpen','Bücher'],['go:bucket','Compass','Bucketlist'],['go:care','Flower2','Atelier · Pflege & Parfum'],['go:vault','Archive','Dokumententresor'],['go:wall','Maximize','Wandtablet']];
const moreRoutes=[...newRoutes,['go:balance','Scale','Work-Life-Balance'],['go:expense','Wallet','Finanzen'],['go:contracts','CalendarClock','Verträge & Abos'],['go:checks','HeartPulse','Regeneration'],['go:note','NotebookText','Notizen'],['go:travel','Luggage','Reisen'],['go:plan','ChefHat','Wochenplan'],['settings','Settings','Profil & Einstellungen']];
const intRange=(n,lo,hi)=>Number.isInteger(n)&&n>=lo&&n<=hi;
const okayDate=s=>dateOK(s)&&s>='1900-01-01'&&s<='9998-12-31';
const entryRules={
 habits:x=>dayPhases.includes(x.phase)&&Array.isArray(x.days)&&x.days.length&&x.days.every(n=>intRange(n,0,6))&&Array.isArray(x.done)&&x.done.every(okayDate),
 chores:x=>intRange(x.interval,1,3650)&&(!x.last||okayDate(x.last))&&typeof x.room==='string',
 checks:x=>Number.isFinite(x.sleep)&&x.sleep>=0&&x.sleep<=24&&['stress','energy','sore','mood'].every(k=>intRange(x[k],1,5)),
 contracts:x=>Number.isFinite(x.cost)&&x.cost>=0&&periods.includes(x.period)&&(!x.notice||okayDate(x.notice))&&typeof x.inactive==='boolean',
 ...collectionRules
};
function validDaily(d){
 if(d.travelMode!==undefined&&d.travelMode!==''&&!timeId(d.travelMode))return false;
 if(d.trips?.some(x=>x.back&&(!okayDate(x.back)||!x.day||x.back<x.day)))return false;
 if(d.event?.some?.(x=>x?.duration!==undefined&&!intRange(x.duration,1,1440)))return false;
 return extraKeys.every(k=>{
 const list=d[k];if(list===undefined)return true;
 return Array.isArray(list)&&new Set(list.map(x=>k==='checks'?x?.day:x?.id)).size===list.length&&list.every(x=>x&&timeId(x.id)&&typeof x.name==='string'&&x.name.trim()&&okayDate(x.day)&&entryRules[k](x))
 })
}
const simpleNum=(name,label,value,min,max,step=1)=>field(name,label,value,'number','required min="'+min+'" max="'+max+'" step="'+step+'"');
const simpleDay=(n,label,v,needed=true,past=false)=>field(n,label,v,'date',(needed?'required ':'')+'min="1900-01-01" max="'+(past?today:'9998-12-31')+'"');
const noteField=x=>'<label>Notizen (optional)<textarea name="notes" maxlength="4000">'+esc(x.notes)+'</textarea></label>';
const pair=(a,b)=>'<div class="pair">'+a+b+'</div>';
function extraEditor(k,id,init={}){
 if(collectionTypes[k])return collectionEditor(k,id,init);
 const x=get(k,id)||init,meta=extraTypes[k];
 let html=k==='checks'?'':field('name',meta[1],x.name,'text','required autofocus');
 if(k==='habits')html+=select('phase','Tageszeit',dayPhases,x.phase)+simpleDay('day','Ab wann?',x.day||habitDate)+
 '<fieldset class="dayPick"><legend>Wochentage</legend>'+week.map((d,i)=>box('dow'+i,d,!x.days||x.days.includes(i))).join('')+'</fieldset>';
 if(k==='chores')html+=field('room','Raum (optional)',x.room,'text','')+pair(simpleDay('day','Nächster Termin',x.day||today),simpleNum('interval','Alle … Tage',x.interval||7,1,3650))+'<small>Nach dem Abhaken beginnt das Intervall erneut.</small>';
 if(k==='checks')html+=pair(simpleDay('day','Datum',x.day||today,true,true),simpleNum('sleep','Schlaf in Stunden',x.sleep??'',0,24,.1))+'<small>1 steht für sehr niedrig, 5 für sehr hoch.</small>'+
 [['energy','Energie'],['mood','Wohlbefinden'],['sore','Muskelkater'],['stress','Stress']].map(([n,label])=>'<fieldset class="feel"><legend>'+label+'</legend>'+[1,2,3,4,5].map(i=>'<label><input required type="radio" name="'+n+'" value="'+i+'" '+(x[n]===i?'checked':'')+'><span>'+i+'</span></label>').join('')+'</fieldset>').join('');
 if(k==='contracts')html+=pair(amount('cost','Beitrag in €',x.cost,'0'),select('period','Zahlungsrhythmus',periods,x.period))+simpleDay('day','Erster oder nächster Zahlungstermin',x.day||today)+simpleDay('notice','Spätester Kündigungstermin (optional)',x.notice||'',false)+box('inactive','Vertrag beendet',x.inactive);

 modal(meta[1]+(id?' bearbeiten':' hinzufügen'),form('daily:'+k+':'+(id||''),html+noteField(x),'Speichern',id?ib('dropDaily:'+k+':'+id,'Trash2','Eintrag entfernen','ib danger'):''))
}
function saveDaily(k,id,v){
 if(collectionTypes[k])return saveCollection(k,id,v);
 const old=get(k,id),x={id:id||uid(),name:v.name,day:v.day,notes:v.notes||''};
 if(k==='habits')Object.assign(x,{phase:v.phase,days:week.flatMap((d,i)=>v['dow'+i]?[i]:[]),done:old?.done||[]});
 if(k==='chores')Object.assign(x,{interval:+v.interval,room:v.room||'',last:old?.last||''});
 if(k==='checks'){
 if(db.checks.some(a=>a.day===x.day&&a.id!==id)){toast('Für diesen Tag gibt es bereits einen Check-in.');return}
 Object.assign(x,{name:'Check-in',sleep:+v.sleep,energy:+v.energy,mood:+v.mood,sore:+v.sore,stress:+v.stress})
 }
 if(k==='contracts')Object.assign(x,{cost:+v.cost,period:v.period,notice:v.notice||'',inactive:!!v.inactive});

 if(!validDaily({[k]:[x]})||k==='checks'&&x.day>today){toast(k==='habits'?'Bitte mindestens einen Wochentag auswählen.':'Bitte Eingaben prüfen.');return}
 if(old)Object.assign(old,x);else db[k].unshift(x);

 commit(extraTypes[k][1]+' gespeichert')
}
function sectionTabs(k){
 const groupsOfPages=[['task','habits','chores'],['fitness','rounds','moves','checks','insights'],['expense','contracts'],['note','books','bucket','vault'],['care','materials','scents','aromas','mixes']];
 const list=groupsOfPages.find(g=>g.includes(k));
 return list?'<div class="tabs innerNav">'+list.map(p=>btn('go:'+p,({materials:'Kosmetikbestand',aromas:'Duftbestand',mixes:'Vorschläge',task:'Aufgaben',expense:'Ausgaben',fitness:'Training',rounds:'Timer',moves:'Übungen',insights:'Life Insights',note:'Notizen',vault:'Tresor'})[p]||extraTypes[p]?.[0],p===k?'active':'')).join('')+'</div>':''
}
const headerDaily=(k,title,action,text)=>'<div class="between pageTitle"><h1>'+title+'</h1>'+btn(action,icon('Plus',17)+text,'primary')+'</div>'+sectionTabs(k);
const dailyLink=(action,ic,title,detail,tail='')=>btn(action,icon(ic,19)+'<span class="grow">'+esc(title)+(detail?'<small>'+esc(detail)+'</small>':'')+'</span>'+tail+icon('ChevronRight',15),'stockrow dailyRow');
const dailyProgress=(value,total)=>'<div class="timeLine"><i style="background:var(--a);width:'+Math.min(100,total?100*value/total:0)+'%"></i></div>';
const habitPlanned=(x,d)=>x.day<=d&&x.days.includes((date(d).getDay()+6)%7);
const plannedHabits=d=>db.habits.filter(x=>habitPlanned(x,d));
const openHabits=d=>plannedHabits(d).filter(x=>!x.done.includes(d));
function habitStats(x){
 const completed=new Set(x.done);let streak=0,planned=0,hits=0,broken=false;
 for(let i=0,d=today;d>=x.day&&(i<30||!broken);i++,d=move(today,-i)){
  if(!habitPlanned(x,d))continue;
  const done=completed.has(d);
  if(i<30){planned++;if(done)hits++}
  if(!broken){if(done)streak++;else if(i>0)broken=true}
 }
 return {streak,planned,hits}
}
function actionRow(k,x,done,info,d=today){
 return '<div class="listrow '+(done?'done':'')+'">'+btn('markDaily:'+k+':'+x.id+':'+d,done?icon('Check',14):'','check '+(done?'checked':''),(done?'Wieder öffnen – ':'Erledigen – ')+x.name)+btn('editDaily:'+k+':'+x.id,'<span class="grow">'+esc(x.name)+'<small>'+esc(info)+'</small></span>'+icon('Pencil',16),'entry')+'</div>'
}
function routineView(){
 const d=habitDate,items=plannedHabits(d),completed=items.filter(x=>x.done.includes(d)).length;
 return headerDaily('habits','Routinen','editDaily:habits','Gewohnheit')+`<div class="split"><article><div class="between"><div class="row switch">${ib('habitShift:-1','ChevronLeft','Vortag')}<h2>${when(d)}</h2>${d<today?ib('habitShift:1','ChevronRight','Folgetag'):''}</div>${d<today?btn('habitShift:0','Heute','link'):progress(completed,items.length)}</div>
 ${dayPhases.map(phase=>{const group=items.filter(x=>x.phase===phase);return group.length?'<h3>'+phase+'</h3>'+group.map(x=>actionRow('habits',x,x.done.includes(d),phase,d)).join(''):''}).join('')||empty('Keine Routine für diesen Tag.')}
 ${templateButtons('habits')}</article><article><h2>Deine Gewohnheiten</h2><p class="muted">Letzte 30 Tage · Serie an geplanten Tagen</p>${db.habits.map(x=>{
 const a=habitStats(x);
 return dailyLink('editDaily:habits:'+x.id,'Repeat2',x.name,x.days.map(i=>week[i]).join(' · ')+' · '+a.hits+'/'+a.planned+' erledigt','<em>'+a.streak+'×</em>')+dailyProgress(a.hits,a.planned)
 }).join('')||empty('Wähle eine Vorlage oder erstelle deine eigene Routine.')}</article></div>`
}
function templateButtons(k){
 const items=(k==='habits'?routineExamples:householdExamples).map(([name],i)=>db[k].some(x=>norm(x.name)===norm(name))?'':btn('presetDaily:'+k+':'+i,icon('Plus',14)+name,'chip')).join('');
 return items?'<h3>Vorlagen</h3><div class="chips">'+items+'</div>':''
}
const sortedChores=()=>db.chores.slice().sort(byDate);
const dueChores=()=>sortedChores().filter(x=>x.day<=today);
const choreInfo=x=>[x.room,when(x.day),x.interval===1?'täglich':'alle '+x.interval+' Tage'].filter(Boolean).join(' · ');
function choresView(){
 const dueNow=dueChores();
 return headerDaily('chores','Haushalt','editDaily:chores','Aufgabe')+'<div class="split"><article><h2>Heute fällig · '+dueNow.length+'</h2>'+dueNow.map(x=>actionRow('chores',x,false,choreInfo(x))).join('')+(dueNow.length?'':empty('Heute ist alles erledigt.'))+templateButtons('chores')+'</article><article><h2>Demnächst</h2>'+sortedChores().filter(x=>x.day>today).map(x=>actionRow('chores',x,false,choreInfo(x)+(x.last?' · Zuletzt '+when(x.last):''))).join('')+(db.chores.length===dueNow.length?empty('Keine weiteren Termine.'):'')+(undoStack.length?btn('undoChange','Letzte Änderung rückgängig','link'):'')+'</article></div>'
}
function recoveryIdea(x){
 if(!x)return 'Wie fühlst du dich heute?';
 if(x.sore>=4||x.energy<=2||x.stress>=4||x.mood<=2)return 'Heute steht Erholung im Vordergrund. Wenn dir danach ist, plane einen ruhigen Spaziergang oder eine Pause ein.';
 if(x.energy>=4&&x.sore<=2&&x.stress<=2&&x.sleep>=7)return 'Du fühlst dich energiegeladen. Wenn es in deinen Plan passt, ist heute Zeit für deine nächste reguläre Einheit.';
 return 'Wie wäre es heute mit einer lockeren Einheit oder ein paar Minuten Mobilität?'
}
function recoveryView(){
 const rows=db.checks.slice().sort((a,b)=>byDate(b,a)),x=rows.find(y=>y.day===today),span=rows.filter(y=>y.day>=move(today,-6));
 const labels=[['sleep','Schlaf',' h'],['energy','Energie','/5'],['mood','Wohlbefinden','/5'],['sore','Muskelkater','/5'],['stress','Stress','/5']];
 return headerDaily('checks','Fitness','editDaily:checks:'+(x?.id||''),x?'Heute ändern':'Check-in')+'<div class="split"><div class="stack"><article class="dailyGlow"><h2>Regeneration</h2><p>'+recoveryIdea(x)+'</p>'+btn('editDaily:checks:'+(x?.id||''),x?'Check-in bearbeiten':'Heute eintragen','link')+'</article><article><h2>Letzte 7 Tage</h2><small>Durchschnitt aus '+span.length+' Einträgen</small>'+labels.map(([k,label,unit])=>{
 const avg=span.length?totalOf(span,k)/span.length:0;
 return '<div class="recLine"><span>'+label+'</span><span class="recSpark">'+week.map((_,i)=>{const a=span.find(y=>y.day===move(today,i-6));return '<i style="height:'+(a?Math.min(100,a[k]*100/(k==='sleep'?12:5)):0)+'%" title="'+(a?de(a.day)+' · '+decimal(a[k])+unit:'')+'"></i>'}).join('')+'</span><b>'+(span.length?decimal(avg)+unit:'–')+'</b></div>'
 }).join('')+'</article></div><article><div class="between"><h2>Tagebuch</h2>'+btn('pastCheck','Nachtragen','link')+'</div>'+rows.map(a=>dailyLink('editDaily:checks:'+a.id,'HeartPulse',when(a.day),decimal(a.sleep)+' h Schlaf · Energie '+a.energy+'/5 · '+decimal(totalOf(db.workouts.filter(w=>w.day===a.day),'minutes'))+' min Sport'+(a.notes?' · '+a.notes:''))).join('')+(rows.length?'':empty('Dein erster Check-in erscheint hier.'))+'</article></div>'
}
const monthsFor=x=>periodMonths[periods.indexOf(x.period)];
function paymentDate(x){
 const start=date(x.day),gap=(date(today).getFullYear()-start.getFullYear())*12+date(today).getMonth()-start.getMonth(),period=monthsFor(x);
 const n=Math.max(0,Math.floor(gap/period))*period,d=shiftMonth(x.day,n);
 return d<today?shiftMonth(x.day,n+period):d
}
const liveContracts=()=>db.contracts.filter(x=>!x.inactive);
const deadlines=()=>liveContracts().filter(x=>x.notice&&x.notice<=move(today,30)).sort((a,b)=>a.notice.localeCompare(b.notice));
function contractsView(){
 const live=liveContracts(),perMonth=live.reduce((s,x)=>s+x.cost/monthsFor(x),0);
 return headerDaily('contracts','Finanzen','editDaily:contracts','Vertrag')+'<div class="split"><div class="stack"><article class="dailyGlow"><small>Aktive Verträge · pro Monat im Schnitt</small><div class="total">'+cash(perMonth)+'</div><em>'+cash(perMonth*12)+' im Jahr</em><p class="muted">Die Beiträge dienen der Planung. Deine Ausgaben buchst du separat.</p></article><article><h2>Kündigungstermine</h2>'+live.filter(x=>x.notice).sort((a,b)=>a.notice.localeCompare(b.notice)).map(x=>dailyLink('editDaily:contracts:'+x.id,'Bell',x.name,(x.notice<today?'Termin verstrichen · ':'Bis ')+when(x.notice))).join('')+(live.some(x=>x.notice)?'':empty('Keine Fristen hinterlegt.'))+'</article></div><article><h2>Verträge & Abos</h2>'+db.contracts.slice().sort((a,b)=>Number(a.inactive)-Number(b.inactive)||paymentDate(a).localeCompare(paymentDate(b))).map(x=>dailyLink('editDaily:contracts:'+x.id,'Wallet',x.name,x.inactive?'Beendet':x.period+' · Nächste Zahlung '+when(paymentDate(x)),'<em>'+cash(x.cost)+'</em>')).join('')+(db.contracts.length?'':empty('Füge deinen ersten Vertrag hinzu.'))+'</article></div>'
}
const currentMinute=()=>{const d=new Date();return d.getHours()*60+d.getMinutes()};
const asClock=n=>pad(Math.floor(n/60))+':'+pad(n%60);
const todayEvents=()=>db.event.filter(x=>x.day===today).sort(byDate);
function freeSlots(events,now=currentMinute()){
 let at=Math.max(480,now),list=[];
 for(const x of events.concat({time:'21:00'})){
  const start=Math.min(minuteAt(x.time),1260);
  if(start-at>=30)list.push([at,start]);
  at=Math.max(at,start+(x.duration||60))
 }
 return list
}
const pendingTrip=()=>tripById(db.travelMode)||db.trips.filter(x=>x.day&&x.day<=move(today,7)&&(x.back||x.day)>=today).sort(byDate)[0];
const briefCheck=()=>db.checks.find(x=>x.day===today);
function dailyAlerts(){
 const trip=pendingTrip();
 return [...(trip?[['openTrip:'+trip.id,'Luggage',trip.name,trip.day<today?'Unterwegs':'Abreise · '+when(trip.day)]]:[]),
 ...deadlines().map(x=>['editDaily:contracts:'+x.id,'Wallet',x.name,(x.notice<today?'Frist prüfen · ':'Kündigung bis ')+when(x.notice)]),
 ...dueChores().map(x=>['editDaily:chores:'+x.id,'House',x.name,'Haushalt · '+when(x.day)]),
 ...openHabits(today).map(x=>['go:habits','Repeat2',x.name,x.phase])]
}
function briefLine(){
 const next=todayEvents().find(x=>minuteAt(x.time)+(x.duration||60)>currentMinute()),n=due().length+dueChores().length,hab=openHabits(today).length;
 return [next?next.time+' · '+next.name:'Keine weiteren Termine',n?n+' '+(n===1?'Aufgabe':'Aufgaben'):'',hab?hab+' '+(hab===1?'Routine':'Routinen'):'',pendingTrip()?.name].filter(Boolean).join('   ·   ')
}
function homeStrip(){
 return '<div class="briefStrip">'+btn('go:brief',icon('Sunrise',22)+'<span class="grow"><b>Tagesbriefing</b><small id="todayLine">'+esc(briefLine())+'</small></span>'+icon('ChevronRight',16),'briefOpen')+ib('go:wall','Maximize','Wandtablet öffnen','ib glass')+'</div>'
}
function briefView(){
 const events=todayEvents(),gaps=freeSlots(events),check=briefCheck(),work=thisWeek(),n=daysOf(work),a=db.plan?.rows.find(x=>x.day===today),best=a||rankedDishes()[0]?.r;
 const left=due().sort((x,y)=>Number(y.important)-Number(x.important)||byDate(x,y)),food=urgent().filter(x=>role(x)!=='omit'),trip=pendingTrip();
 return `<section class="sub daily"><div class="between pageTitle"><h1>Tagesbriefing</h1>${btn('go:wall',icon('Maximize',17)+'Wandtablet','glass')}</div>
 <div class="split"><div class="stack"><article class="dailyGlow"><small>${fmt(today,{weekday:'long',day:'numeric',month:'long'})}</small><h2>${esc(briefLine())}</h2>
 ${timeline(events)}<h3>Freie Zeit im Kalender</h3>${gaps.length?gaps.map(([start,end])=>dailyLink('freeEvent:'+start+':'+end,'CalendarPlus',asClock(start)+' – '+asClock(end),durationText(end-start))).join(''):empty('Heute kein freier Block ab 30 Minuten.')}
 <small>Von 8 bis 21 Uhr · Ältere Termine ohne Dauer zählen als eine Stunde.</small></article>
 <article><h2>Heute im Blick</h2>${left.map(x=>listRow(x,'task')).join('')||empty('Keine fälligen Aufgaben.')}${dailyLink('go:habits','Repeat2','Routinen',openHabits(today).length+' offen')}${dailyLink('go:chores','House','Haushalt',dueChores().length+' fällig')}</article></div>
 <div class="stack">${trip||deadlines().length?'<article><h2>Reisen & Fristen</h2>'+menu(dailyAlerts().filter(x=>['Wallet','Luggage'].includes(x[1])))+'</article>':''}
 <article><h2>Bewegung & Erholung</h2>${dailyLink('go:fitness','Activity',n+' von '+db.weekTarget+' Trainingstagen',work.filter(x=>x.day===today).map(x=>x.name).join(' · ')||'Heute noch kein Training eingetragen')}${dailyLink('go:checks','HeartPulse',check?'Dein Check-in':'Regeneration erfassen',recoveryIdea(check))}${dailyLink('go:insights','ChartSpline','Life Insights','Dein persönlicher Wochenrückblick')}</article>
 <article><h2>In der Küche</h2>${best?dailyLink(a?'go:plan':'go:ideas','ChefHat',best.name,(a?'Heute geplant':'Vorschlag')+' · '+best.mins+' Min.'):''}${food.length?'<h3>Zuerst verbrauchen</h3>'+food.map(stockRow).join(''):''}${dailyLink('go:shop','ShoppingCart','Einkaufsliste',openShop().length+' offen')}</article></div></div></section>`
}
function tripPanel(x){
 const active=db.travelMode===x.id,back=x.back||x.day;
 const food=x.day?db.stock.filter(v=>role(v)!=='omit'&&v.day&&v.day<=back).sort(byDate):[];
 const chores=x.day?sortedChores().filter(c=>c.day<=back):[];
 const list=x.items.filter(y=>y.group==='Zuhause'||y.group==='Vor der Abreise');
 const departure=x.day?(today<x.day?'Abreise '+when(x.day):back<today?'Reise vorbei':today===x.day?'Heute geht es los':'Unterwegs'):'Reisedaten ergänzen';
 return `<article class="prepPanel"><div class="between"><h2>Reisemodus</h2>${ib('editTrip:'+x.id,'Pencil','Reisedaten bearbeiten')}</div>
 <p>${departure}${x.back?' · Rückkehr '+de(x.back):''}</p>
 ${btn('tripMode:'+x.id,icon(active?'Check':'Luggage',17)+(active?'Reisemodus beenden':'Reisemodus aktivieren'),'glass wide')}
 ${active?`<h3>Zuhause vorbereiten</h3>${list.map(y=>btn('checkPack:'+x.id+':'+y.id,icon(y.done?'CircleCheck':'CircleDashed',18)+'<span class="grow">'+esc(y.name)+'</span>','stockrow '+(y.done?'done':''))).join('')}
 ${btn('newPack:'+x.id+':6',icon('Plus',15)+'Punkt ergänzen','link')}
 ${x.day?'<h3>Bis '+de(back)+' fällig</h3>'+food.map(stockRow).join('')+chores.map(c=>dailyLink('editDaily:chores:'+c.id,'House',c.name,when(c.day))).join('')+(!food.length&&!chores.length?empty('Keine fälligen Vorräte oder Hausarbeiten.'):''):btn('editTrip:'+x.id,'Zeitraum angeben','link')}
 ${food.length?btn('useTripFood:'+x.id,'Rezeptideen zum Aufbrauchen','link'):''}`:''}</article>`
}
function showMoreMenu(){
 modal('Mehr', '<div class="dailyMenu">'+moreRoutes.map(([a,i,n])=>btn(a,icon(i,20)+'<span>'+n+'</span>')).join('')+'</div>')
}
function prefersWall(){
 try{return localStorage.getItem(medhaScope+'medha-wall-start')==='yes'}catch{return false}
}
function wallView(){
 const items=[...openHabits(today).map(x=>actionRow('habits',x,false,x.phase)),...dueChores().map(x=>actionRow('chores',x,false,when(x.day))),...due().map(x=>listRow(x,'task',true))];
 const events=todayEvents().filter(x=>minuteAt(x.time)+(x.duration||60)>currentMinute());
 return `<section class="wallView"><div class="wallTop"><div><small>${fmt(today,{weekday:'long',day:'numeric',month:'long'})}</small><div id="wallClock">${asClock(currentMinute())}</div></div>
 <div class="row">${btn('wallNight',icon('Moon',20)+(wallOverride||'Auto'),'glass')}${ib('wallFull','Maximize','Vollbild','ib glass')}${btn('go:home',icon('X',19)+'Beenden','glass')}</div></div>
 <div class="wallGrid"><article><div class="heading"><h2>Als Nächstes</h2>${addBtn('event')}</div>${timeline(events.slice(0,4))}${btn('go:brief','Tagesbriefing','link')}</article>
 <article><div class="heading"><h2>Heute · ${items.length}</h2>${addBtn('task')}</div>${items.join('')||empty('Alles erledigt.')}</article>
 <article><div class="heading"><h2>Einkauf · ${openShop().length}</h2>${addBtn('shop')}</div>${openShop().map(x=>listRow(x,'shop')).join('')||empty('Die Liste ist leer.')}</article></div>
 <div class="wallTools">${[['go:habits','Repeat2','Routinen'],['go:chores','House','Haushalt'],['go:ideas','ChefHat','Küche'],['log','Activity','Training'],['timer','Focus','Fokus'],['moreNav','LayoutGrid','Mehr']].map(([a,i,n])=>btn(a,icon(i,23)+n,'glass')).join('')}</div>
 <div class="wallFoot"><small>Automatischer Nachtmodus von 22 bis 7 Uhr</small>${btn('wallStart',icon(prefersWall()?'CircleCheck':'CircleDashed',20)+'Hier immer im Wandmodus starten',prefersWall()?'link':'muted')}</div></section>`
}
function wallTick(){
 if(page==='wall'){
  const night=wallOverride?wallOverride==='Nacht':currentMinute()>=1320||currentMinute()<420;
  document.body.classList.toggle('wallDark',night)
 }
 const stamp=today+asClock(currentMinute());
 if(briefMinute!==stamp){
  briefMinute=stamp;
  if(page==='home'&&$('#todayLine'))$('#todayLine').textContent=briefLine();
  if(page==='wall'&&$('#wallClock'))$('#wallClock').textContent=asClock(currentMinute());
  if(['wall','brief'].includes(page)&&!dialog.open){
   const scroll=Array.from(document.querySelectorAll('.wallGrid article'),a=>a.scrollTop);
   render();document.querySelectorAll('.wallGrid article').forEach((a,i)=>a.scrollTop=scroll[i]||0)
  }
 }
}
function extraPage(){
 if(page==='brief')return briefView();
 if(page==='wall')return wallView();
 if(page==='vault')return vaultView();
 return '<section class="sub daily">'+({habits:routineView,chores:choresView,books:booksView,bucket:bucketView,mixes:mixAssistant,care:atelierView,scents:atelierView,materials:inventoryView,aromas:inventoryView,checks:recoveryView,contracts:contractsView})[page]()+'</section>'
}
function dailyClick(a,k,id,b){
 switch(a){
 case 'pastCheck':{let d=move(today,-1);while(db.checks.some(x=>x.day===d))d=move(d,-1);extraEditor('checks',null,{day:d});return}
 case 'editDaily':extraEditor(k,id);return;
 case 'dropDaily':confirmOp('Eintrag löschen?',get(k,id).name+' entfernen?','removeDaily:'+k+':'+id,'Entfernen');return;
 case 'removeDaily':db[k]=db[k].filter(x=>x.id!==id);commit('Eintrag gelöscht');return;
 case 'presetDaily':{const [name,n]=(k==='habits'?routineExamples:householdExamples)[id];extraEditor(k,null,{name,phase:dayPhases[n],interval:n});return}
 case 'markDaily':{
 const x=get(k,id),d=b.dataset.a.split(':')[3]||today;
 if(k==='chores'){x.last=today;x.day=move(today,x.interval);commit('Erledigt · Nächster Termin '+de(x.day))}
 else if(habitPlanned(x,d)&&d<=today){x.done=x.done.includes(d)?x.done.filter(y=>y!==d):[...x.done,d];commit()}
 return}
 case 'habitShift':habitDate=+k?move(habitDate,+k):today;if(habitDate<'1900-01-01')habitDate='1900-01-01';break;

 case 'bookMode':bookMode=+k;break;
 case 'tripMode':db.travelMode=db.travelMode===k?'':k;commit(db.travelMode?'Reisemodus aktiviert':'Reisemodus beendet');return;
 case 'useTripFood':{const x=tripById(k),foods=db.stock.filter(v=>role(v)!=='omit'&&v.day&&v.day<=(x.back||x.day)).sort(byDate);
 modal('Zutat auswählen',menu(foods.map(v=>['tripIngredient:'+v.id,'Leaf',v.name,when(v.day)])));return}
 case 'tripIngredient':focusFoods=[foodKey(get('stock',k).name)];ideaMode=0;dishCategory='';shortList=6;go('ideas');return;
 case 'freeEvent':editor('event',null,{day:today,time:asClock(+k),duration:Math.min(60,id-k)});return;
 case 'moreWidgets':allWidgets=!allWidgets;break;
 case 'wallStart':{
 try{localStorage.setItem(medhaScope+'medha-wall-start',prefersWall()?'no':'yes');toast(prefersWall()?'Wandmodus beim Start aktiviert':'Medha startet mit der Übersicht')}catch{toast('Dieser Browser lässt die Einstellung nicht speichern.')}
 break}
 case 'wallNight':wallOverride=wallOverride===''?'Nacht':wallOverride==='Nacht'?'Tag':'';break;
 case 'wallFull':if(document.fullscreenElement)document.exitFullscreen();else if(document.documentElement?.requestFullscreen)document.documentElement.requestFullscreen().catch(()=>toast('Vollbild ist hier gesperrt.'));else toast('Dieser Browser bietet kein Vollbild an.');return;
 default:return
 }
 render()
}


;
"use strict";
const editTypes=['event','task','shop','stock','recipe','expense','note','workouts','timeLogs','trips',...extraKeys];
const editMeta={...types,...extraTypes,timeLogs:['Work-Life-Balance','Zeit','Scale'],workouts:['Fitness','Training','Activity'],trips:['Reisen','Reise','Luggage']};
const addRecord=t=>extraKeys.includes(t)?'editDaily:'+t:t==='timeLogs'?'timeNew':t==='workouts'?'log':t==='trips'?'newTrip':'new:'+t;
const editRecord=(t,id)=>extraKeys.includes(t)?'editDaily:'+t+':'+id:t==='timeLogs'?'timeEdit:'+id:t==='workouts'?'log:'+id:t==='trips'?'editTrip:'+id:'edit:'+t+':'+id;
function editHome(){
 let list=editTypes.map(t=>[t,editMeta[t][0],editMeta[t][2],db[t].length]);
 modal('Bearbeiten',
 '<input id="findEntry" type="search" aria-label="Eintrag finden" placeholder="Eintrag suchen …">'+
 '<div id="entryOptions">'+editOptions(list)+'</div>')
}
function editOptions(list=editTypes.map(t=>[t,editMeta[t][0],editMeta[t][2],db[t].length])){
 return '<div class="editShortcuts">'+
 btn('settings',icon('CircleUserRound',18)+'<span class="grow">'+esc(db.name)+'<small>Profil</small></span>','editShortcut')+
 btn('budget',icon('Wallet',18)+'<span class="grow">'+esc(cash(db.budget))+'<small>Monatsbudget</small></span>','editShortcut')+
 btn('target',icon('Goal',18)+'<span class="grow">'+db.weekTarget+' '+(db.weekTarget===1?'Tag':'Tage')+'<small>Wochenziel</small></span>','editShortcut')+
 btn('layout',icon('SlidersHorizontal',18)+'<span class="grow">Startseite<small>Widgets</small></span>','editShortcut')+'</div>'+
 (undoStack.length?btn('undoChange',icon('Undo2',17)+'Letzte Änderung rückgängig machen','link undoLink'):'')+
 '<div class="editSections">'+list.map(([t,title,ic,n])=>btn('editList:'+t,icon(ic,19)+'<span class="grow">'+title+'</span><small>'+n+'</small>'+icon('ChevronRight',16),'stockrow')).join('')+'</div>'
}
function recordHint(t,x){
 switch(t){
 case 'habits':return x.phase+' · '+x.days.map(i=>week[i]).join(', ');
 case 'checks':return de(x.day)+' · Energie '+x.energy+'/5';
 case 'chores':return choreInfo(x);
 case 'contracts':return x.inactive?'Beendet':cash(x.cost)+' · '+x.period;
 case 'books':case 'bucket':case 'care':case 'scents':case 'materials':return collectionHint(t,x);
 case 'timeLogs':return de(x.day)+' · '+x.category+' · '+durationText(x.minutes);
 case 'task':return [x.done?'Erledigt':'Offen',x.day?when(x.day):''].filter(Boolean).join(' · ');
 case 'event':return when(x.day)+' · '+x.time;
 case 'workouts':return when(x.day)+' · '+sessionSummary(x);
 case 'expense':return de(x.day)+' · '+cash(x.amount);
 case 'trips':return (x.day?de(x.day)+' · ':'')+tripCount(x)+'/'+x.items.length+' erledigt';
 case 'stock':return x.qty+' · '+x.place;
 case 'shop':return x.qty+(x.done?' · Gekauft':'');
 case 'recipe':return x.mins+' Min.';
 default:return de(x.day)
 }
}
function recordList(t,query=''){
 const terms=norm(query).split(/\s+/).filter(Boolean);
 const result=[];
 for(const category of t?[t]:editTypes){
 const rows=db[category].slice();
 if(['expense','note','workouts','timeLogs'].includes(category))rows.sort((a,b)=>byDate(b,a));
 if(['event','task','stock','trips'].includes(category))rows.sort(byDate);
 for(const x of rows){
 const detail=recordHint(category,x);
 const text=norm([editMeta[category][0],x.name,x.place,x.category,x.body,x.notes,detail,collectionText(x),...(x.details||[]).map(d=>d.name)].filter(Boolean).join(' '));
 if(!terms.every(q=>text.includes(q)))continue;
 result.push(btn(editRecord(category,x.id),'<span class="grow">'+esc(x.name)+'<small>'+esc((t?'':editMeta[category][0]+' · ')+detail)+'</small></span>'+icon('Pencil',16),'stockrow',x.name+' bearbeiten'));
 }
 }
 return result.join('')||empty(query?'Keine passenden Einträge.':'Hier gibt es noch keine Einträge.')
}
function chooseRecord(t){
 modal(editMeta[t][0]+' bearbeiten','<div class="between returnEdit">'+btn('editHome',icon('ChevronLeft',16)+'Alle Bereiche','link')+btn(addRecord(t),icon('Plus',17)+'Hinzufügen','glass')+'</div>'+
 '<input type="search" id="findEntry" data-group="'+t+'" aria-label="Eintrag suchen" placeholder="Eintrag suchen …"><div id="entryOptions">'+recordList(t)+'</div>')
}
document.addEventListener('input',e=>{
 if(e.target.id!=='findEntry')return;
 const t=e.target.dataset.group,query=e.target.value.trim();
 $('#entryOptions').innerHTML=(!query&&!t)?editOptions():recordList(t,query);
});

;
"use strict";
// Der Tresor hat einen eigenen Speicher. Weder Schlüssel noch Dokumente gelangen in db oder die Undo-Historie.
const vaultGroups=['Rechnungen','Garantien','Anleitungen','Verträge','Ausweise','Sonstiges'];
const vaultLimit=30*1024*1024;
let vaultSession=null,vaultEpoch=0,vaultBusy=false,vaultLast=0,vaultQuery='',vaultDB=null;
const vaultReady=()=>!!globalThis.crypto?.subtle&&!!globalThis.indexedDB;
function openVaultDB(){
 if(vaultDB)return Promise.resolve(vaultDB);
 return new Promise((resolve,reject)=>{
  const req=indexedDB.open('medha-private-v1:'+medhaScope,1);
  req.onupgradeneeded=()=>req.result.createObjectStore('vault');
  req.onsuccess=()=>{vaultDB=req.result;vaultDB.onversionchange=()=>{vaultDB?.close();vaultDB=null};resolve(vaultDB)};
  req.onerror=()=>reject(Error('Speicher nicht verfügbar.'))
 })
}
async function vaultRecord(next,previous,slot="data"){
 const con=await openVaultDB();
 return new Promise((resolve,reject)=>{
 const tr=con.transaction('vault',next?'readwrite':'readonly'),bucket=tr.objectStore('vault'),req=bucket.get(slot);
 let conflict=false;
 req.onsuccess=()=>{
  if(!next)return;
  if(req.result?.iv!==previous?.iv){conflict=true;tr.abort();return}
  bucket.put(next,slot)
 };
 tr.oncomplete=()=>resolve(next||req.result);
 tr.onabort=()=>reject(Error(conflict?'Der Tresor wurde geändert. Bitte neu öffnen.':'Speichern fehlgeschlagen. Prüfe den freien Browserspeicher.'))
 })
}
function encodeVault(bytes){
 let text='';
 for(let i=0;i<bytes.length;i+=16384)text+=String.fromCharCode(...bytes.subarray(i,i+16384));
 return btoa(text)
}
function decodeVault(s){
 const raw=atob(s),arr=new Uint8Array(raw.length);
 for(let i=0;i<raw.length;i++)arr[i]=raw.charCodeAt(i);
 return arr
}
const vaultRandom=n=>crypto.getRandomValues(new Uint8Array(n));
async function vaultKey(pass,salt){
 const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
async function sealVault(files,key,salt){
 const iv=vaultRandom(12),bytes=new TextEncoder().encode(JSON.stringify(files));
 const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,bytes);
 return {format:'MedhaVault1',salt:encodeVault(salt),iv:encodeVault(iv),data:encodeVault(new Uint8Array(cipher))}
}
async function unlockBundle(record,pass){
 if(record?.format!=='MedhaVault1'||typeof record.data!=='string'||record.data.length>65000000)throw Error();
 const salt=decodeVault(record.salt),iv=decodeVault(record.iv);
 if(salt.length!==16||iv.length!==12)throw Error();
 const key=await vaultKey(pass,salt),bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,decodeVault(record.data));
 const files=JSON.parse(new TextDecoder().decode(bytes));
 if(!Array.isArray(files)||files.some(x=>!x||!timeId(x.id)||!vaultGroups.includes(x.group)||typeof x.name!=='string'||!x.name.trim()||typeof x.notes!=='string'||typeof x.filename!=='string'||!/[.](pdf|jpe?g|png|webp)$/i.test(x.filename)||typeof x.data!=='string'||!intRange(x.size,1,vaultLimit)||x.day&&!okayDate(x.day))||totalOf(files,'size')>vaultLimit)throw Error();
 return {key,salt,files,record}
}
function lockVault(refresh=true){
 vaultEpoch++;vaultSession=null;vaultQuery='';vaultLast=0;
 if(page==='vault'){dialog.close();dialog.innerHTML='';if(refresh)render()}
}
function vaultTick(){if(vaultSession&&Date.now()-vaultLast>=300000)lockVault()}
for(const ev of ['pointerdown','keydown','input'])document.addEventListener(ev,()=>{vaultTick();if(vaultSession)vaultLast=Date.now()},{passive:true});
window.addEventListener('pagehide',()=>lockVault());
function vaultList(){
 if(!vaultSession)return '';
 const rows=vaultSession.files.filter(x=>norm([x.name,x.filename,x.notes,x.group].join(' ')).includes(norm(vaultQuery))).sort(byDate);
 return rows.map(x=>dailyLink('vault:edit:'+x.id,'Archive',x.name,x.group+' · '+x.filename+(x.day?' · '+(x.day<today?'Abgelaufen am ':'Gültig bis ')+de(x.day):''),x.day&&x.day<=move(today,30)?'<em>'+icon('Bell',16)+'</em>':'')).join('')||empty(vaultQuery?'Keine Treffer.':'Noch keine Dokumente hinterlegt.')
}
document.addEventListener('input',e=>{if(e.target.id==='vaultSearch'&&vaultSession){vaultQuery=e.target.value;$('#vaultItems').innerHTML=vaultList()}});
function vaultView(){
 const header='<section class="sub daily narrow"><div class="between pageTitle"><h1>Dokumententresor</h1>'+(vaultSession?btn('vault:lock','Sperren','glass'):'')+'</div>'+sectionTabs('vault');
 if(!vaultReady())return header+'<article>Der Tresor benötigt Web Crypto und IndexedDB. Öffne Medha in einem Browser, der beides lokal unterstützt.</article></section>';
 if(!vaultSession)return header+'<article class="dailyGlow safeIntro">'+icon('Archive',36)+'<h2>Privat auf diesem Gerät</h2><p>Dokumente und Titel werden mit deinem Passwort verschlüsselt. Der Tresor sperrt sich beim Verlassen des Bereichs und nach fünf Minuten Inaktivität.</p>'+btn('vault:open','Öffnen oder einrichten','primary')+'<div>'+btn('vault:restore','Tresorsicherung laden','link')+'</div><small>Die normale Medha-Sicherung enthält keine Dokumente. Sichere den Tresor separat, bevor du den Browser wechselst oder seine Daten löschst.</small></article></section>';
 return header+'<article><div class="between"><h2>'+vaultSession.files.length+' Dokumente</h2>'+btn('vault:add',icon('Plus',17)+'Ablegen','primary')+'</div><small>'+decimal(totalOf(vaultSession.files,'size')/1048576)+' von 30 MB · Lokal verschlüsselt</small><input type="search" id="vaultSearch" aria-label="Dokumente suchen" placeholder="Titel, Dateiname, Kategorie, Notiz …" value="'+esc(vaultQuery)+'"><div id="vaultItems">'+vaultList()+'</div>'+btn('vault:backup',icon('Download',16)+'Verschlüsselte Sicherung speichern','link')+'</article></section>'
}
function vaultDownload(bytes,filename,type){
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([bytes],{type}));a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000)
}
function vaultPassword(mode){
 const create=mode==='create',restore=mode==='restore';
 modal(create?'Tresor einrichten':restore?'Tresor wiederherstellen':'Tresor öffnen',form('vaultForm:'+mode,
 (restore?'<label>Verschlüsselte Sicherung<input name="backup" type="file" accept=".medha" required></label>':'')+
 field('pass','Tresorpasswort','','password','autofocus required autocomplete="'+(create?'new':'current')+'-password"'+(create?' minlength="12"':''))+
 (create?field('repeat','Passwort wiederholen','','password','required autocomplete="new-password"')+'<small>Mindestens 12 Zeichen. Ohne das Passwort gibt es keine Wiederherstellung.</small>':'')+
 (restore?'<label class="row"><input type="checkbox" name="replace" required>Vorhandenen Tresor durch die Sicherung ersetzen</label><small>Erstelle vorher eine aktuelle Tresorsicherung.</small>':''),create?'Einrichten':restore?'Wiederherstellen':'Öffnen'))
}
function vaultEditor(x){
 modal(x?'Dokument bearbeiten':'Dokument ablegen',form('vaultForm:edit:'+(x?.id||''),
 (x?btn('vault:download:'+x.id,icon('Download',16)+esc(x.filename),'link')+'<small>Der Download enthält die unverschlüsselte Originaldatei.</small>':'<label>PDF oder Bild · bis 10 MB<input type="file" name="doc" accept=".pdf,.png,.jpg,.jpeg,.webp" required></label>')+
 field('name','Titel',x?.name)+select('group','Kategorie',vaultGroups,x?.group)+simpleDay('day','Gültig bis (optional)',x?.day||'',false)+noteField(x||{}),
 'Verschlüsselt speichern',x?ib('vault:drop:'+x.id,'Trash2','Dokument entfernen','ib danger'):''))
}
async function vaultUpdate(files,epoch){
 const s=vaultSession;
 const record=await sealVault(files,s.key,s.salt);
 if(epoch!==vaultEpoch)return;
 await vaultRecord(record,s.record);
 if(epoch!==vaultEpoch)return;
 vaultSession={...s,files,record};vaultQuery='';vaultLast=Date.now();dialog.close();dialog.innerHTML='';render();toast('Tresor aktualisiert')
}
async function vaultClick(mode,id){
 if(mode==='lock'){lockVault();return}
 if(vaultBusy)return;
 const epoch=vaultEpoch;
 try{
 if(mode==='open'||mode==='restore'){
  const stored=await vaultRecord();
  if(page==='vault'&&epoch===vaultEpoch)vaultPassword(mode==='restore'?mode:stored?'open':'create');return
 }
 const s=vaultSession;if(!s)return;
 const x=s.files.find(f=>f.id===id);
 if(mode==='add'||mode==='edit')vaultEditor(x);
 if(mode==='download')vaultDownload(decodeVault(x.data),x.filename,'application/octet-stream');
 if(mode==='backup')vaultDownload(JSON.stringify(s.record),'Medha-Tresor-'+today+'.medha','application/octet-stream');
 if(mode==='drop')confirmOp('Dokument löschen?',x.name+' dauerhaft aus diesem Tresor entfernen?','vault:remove:'+id,'Löschen');
 if(mode==='remove'){vaultBusy=true;await vaultUpdate(s.files.filter(f=>f.id!==id),epoch)}
 }catch{toast('Zugriff fehlgeschlagen. Prüfe den Browserspeicher und öffne den Tresor erneut.')}finally{vaultBusy=false}
}
async function submitVault(mode,id,v,f){
 if(vaultBusy||page!=='vault')return;
 const epoch=vaultEpoch;vaultBusy=true;
 try{
 if(mode==='edit'){
  const old=vaultSession.files.find(x=>x.id===id),file=v.doc,others=vaultSession.files.filter(x=>x.id!==id);
  if(!v.name.trim()||!vaultGroups.includes(v.group)||v.day&&!okayDate(v.day)){toast('Bitte Titel und Datum prüfen.');return}
  if(!old&&(!file?.size||file.size>10485760||!/[.](pdf|jpe?g|png|webp)$/i.test(file.name)||totalOf(others,'size')+file.size>vaultLimit)){toast('PDF oder Bild bis 10 MB wählen. Insgesamt sind 30 MB möglich.');return}
  const doc=old||{id:uid(),filename:file.name,size:file.size,data:encodeVault(new Uint8Array(await file.arrayBuffer()))};
  if(epoch!==vaultEpoch)return;
  await vaultUpdate([{...doc,name:v.name.trim(),group:v.group,day:v.day,notes:v.notes||''},...others],epoch);return
 }
 const prev=await vaultRecord();let next;
 if(mode==='create'){
  if(prev||v.pass.length<12||v.pass!==v.repeat){toast('Bitte beide Passwörter und die Länge prüfen.');return}
  const salt=vaultRandom(16),key=await vaultKey(v.pass,salt),record=await sealVault([],key,salt);
  next={record,key,salt,files:[]}
 }else{
  if(mode==='restore'&&(!v.replace||!v.backup?.size||v.backup.size>66000000)){toast('Bitte Sicherung und Bestätigung prüfen.');return}
  next=await unlockBundle(mode==='restore'?JSON.parse(await v.backup.text()):prev,v.pass)
 }
 if(epoch!==vaultEpoch||!dialog.open||f.isConnected===false)return;
 if(mode!=='open')await vaultRecord(next.record,prev);
 if(epoch!==vaultEpoch)return;
 vaultSession=next;vaultLast=Date.now();dialog.close();dialog.innerHTML='';render()
 }catch{toast('Vorgang fehlgeschlagen. Prüfe Passwort, Sicherung und verfügbaren Speicher.')}
 finally{vaultBusy=false}
}

;
"use strict";
const roundClock={name:'',kind:1,phase:'work',ready:false,running:false,elapsed:0,since:0,rest:90,sets:[],token:'',sound:true};
try{
 const pref=+localStorage.getItem(medhaScope+'medha-rest');
 if(Number.isInteger(pref)&&pref>=1&&pref<=3600)roundClock.rest=pref;
 roundClock.sound=localStorage.getItem(medhaScope+'medha-beep')!=='off'
}catch{}
let roundAudio;
function enableBeep(){
 if(!roundClock.sound)return;
 try{
 const Audio=window.AudioContext||window.webkitAudioContext;
 if(!Audio)return;
 roundAudio??=new Audio();
 if(roundAudio.state==='suspended')roundAudio.resume().catch(()=>{})
 }catch{}
}
function roundBeep(){
 if(!roundAudio||!roundClock.sound)return;
 try{
 for(let i=0;i<2;i++){
 const start=roundAudio.currentTime+.22*i,osc=roundAudio.createOscillator(),gain=roundAudio.createGain();
 osc.frequency.value=660+i*220;gain.gain.setValueAtTime(.001,start);gain.gain.linearRampToValueAtTime(.16,start+.015);gain.gain.exponentialRampToValueAtTime(.001,start+.19);
 osc.connect(gain);gain.connect(roundAudio.destination);osc.start(start);osc.stop(start+.2)
 }
 }catch{}
}
const roundElapsed=(now=Date.now())=>roundClock.elapsed+(roundClock.running?Math.max(0,now-roundClock.since):0);
function roundDisplay(now=Date.now()){
 const c=roundClock,n=roundElapsed(now);
 return c.phase==='rest'?elapsedText(Math.ceil((c.rest*1000-n)/1000)):elapsedText(n/1000)+','+Math.floor(n/100)%10
}
function resetPhase(ready=false){
 Object.assign(roundClock,{phase:'work',running:false,elapsed:0,since:0,ready})
}
function clearSets(){roundClock.sets=[];roundClock.token='';resetPhase()}
function roundMini(){
 const c=roundClock;
 if(page==='rounds'||page==='wall'||!c.running&&!c.elapsed&&!c.ready&&!c.sets.length)return '';
 return btn('go:rounds',icon('Timer',17)+'<span id="roundMini"></span>','glass roundMini')
}
function updateRound(now=Date.now()){
 const c=roundClock,rest=c.phase==='rest',elapsed=roundElapsed(now);
 if(rest&&elapsed>=c.rest*1000){
 resetPhase(true);roundBeep();toast('Pause vorbei · Bereit für den nächsten Satz');
 if(page==='rounds'){render();return}
 }
 if(page==='rounds'){
 const face=$('#roundDigits'),ring=$('#roundDial');
 if(face)face.textContent=roundDisplay(now);
 if(ring?.style)ring.style.setProperty('--sweep',360*(rest?1-elapsed/(c.rest*1000):(elapsed%60000)/60000)+'deg')
 }else{
 const mini=$('#roundMini');
 if(mini)mini.textContent=c.ready?'Pause vorbei':(c.phase==='rest'?'Pause ':c.running||c.elapsed?'Satz ':'Training ')+(c.running||c.elapsed?roundDisplay(now):c.sets.length+'×')
 }
}
setInterval(()=>{if(roundClock.running)updateRound()},100);
document.addEventListener('visibilitychange',()=>{if(roundClock.running)updateRound()});
function roundView(){
 const c=roundClock,rest=c.phase==='rest',busy=c.running||c.elapsed>0,sets=c.sets,seconds=totalOf(sets,'seconds');
 const status=rest?'Satzpause':c.ready?'Pause vorbei':busy?'Übungsdauer':'Stoppuhr';
 const names=[...new Set([...suggestions[c.kind],...activityOptions(db.workouts.filter(x=>x.kind===c.kind)).map(a=>a[1])])];
 return `<section class="sub daily roundPage"><div class="between pageTitle"><h1>Trainingstimer</h1>${btn('go:moves',icon('Dumbbell',17)+'Übungen','glass')}</div>${sectionTabs('rounds')}
 <div class="split"><article class="dailyGlow roundMain">
 <div class="roundSetup"><label>Sportart${compactSelect('roundKind',disciplines.slice(0,3).map((v,i)=>[String(i),v]),String(c.kind),'Sportart').replace('<select ',sets.length||busy&&!rest?'<select disabled ':'<select ')}</label>
 <label>Übung<input id="roundName" list="roundNames" maxlength="100" placeholder="z. B. L-Sit" value="${esc(c.name)}" ${busy&&!rest?'disabled':''}></label>
 <datalist id="roundNames">${names.map(n=>'<option value="'+esc(n)+'"></option>').join('')}</datalist></div>
 <div id="roundDial" class="${rest?'cooldown':''}"><div><span role="status">${status}${busy&&!c.running?' · pausiert':''}</span><strong id="roundDigits" role="timer">${roundDisplay()}</strong><small>${rest?'von '+elapsedText(c.rest):'Satz '+(sets.length+1)}</small></div></div>
 <div class="roundActions">${btn('roundPlay',icon(c.running?'Pause':'Play',18)+(c.running?'Anhalten':busy?'Fortsetzen':'Satz starten'),'primary')}
 ${rest?btn('roundSkip','Pause beenden','glass'):ib('roundReset','RotateCcw','Stoppuhr zurücksetzen','ib glass')}</div>
 ${rest?'':busy?'<div class="roundActions">'+btn('roundFinish:rest','Satz + '+c.rest+' s Pause','glass')+btn('roundFinish','Nur Satz beenden','link')+'</div>':btn('roundRest',icon('Timer',17)+'Nur Pause starten · '+c.rest+' s','link')}
 </article><div class="stack">
 <article><div class="between"><h2>Pausenzeit</h2>${btn('roundSound','Ton '+(c.sound?'an':'aus'),'chip '+(c.sound?'picked':''))}</div>
 <div class="restChoices">${[15,30,45,60,90,120,180].map(n=>btn('roundPreset:'+n,n+' s','chip '+(c.rest===n?'picked':''))).join('')}</div>
 <label>Eigene Pause in Sekunden<input type="number" id="roundCustom" value="${c.rest}" min="1" max="3600" step="1" required ${rest?'disabled':''}></label>
 <small>${rest?'Beende die Pause, um die Dauer zu ändern.':'1 bis 3.600 Sekunden. Lass den Tab für das Signal geöffnet. Speichere deine Sätze vor dem Schließen.'}</small></article>
 <article><div class="between"><h2>Deine Sätze</h2><em>${decimal(seconds)} s aktiv</em></div>
 ${sets.length?sets.map((x,i)=>'<div class="roundLine"><small>'+pad(i+1)+'</small><span class="grow">'+esc(x.name)+'</span><b>'+decimal(x.seconds)+' s</b>'+ib('roundRemove:'+i,'X','Satz entfernen')+'</div>').join('')+'<p class="muted">Nur die aktive Zeit wird übernommen. Im Training kannst du Dauer, Wiederholungen und Gewicht ergänzen.</p>'+btn('roundLog',icon('Check',17)+'Ins Training übernehmen','primary'):empty('Beende deinen ersten Satz, um seine Dauer hier zu sehen.')}
 </article></div></div></section>`
}
document.addEventListener('input',e=>{if(e.target.id==='roundName')roundClock.name=e.target.value});
document.addEventListener('change',e=>{
 const t=e.target,c=roundClock;
 if(t.id==='roundKind'){c.kind=+t.value;c.name='';render()}
 if(t.id==='roundCustom'){
 if(!t.checkValidity()){t.value=c.rest;toast('Bitte 1 bis 3.600 ganze Sekunden eingeben.');return}
 setRest(+t.value);
 document.querySelectorAll('.restChoices button').forEach(b=>b.classList.toggle('picked',b.dataset.a==='roundPreset:'+c.rest))
 }
});
function setRest(n){
 roundClock.rest=n;
 try{localStorage.setItem(medhaScope+'medha-rest',String(n))}catch{}
}
function roundClick(a,t){
 const c=roundClock;
 switch(a){
 case 'roundSound':c.sound=!c.sound;enableBeep();if(c.sound)roundBeep();try{localStorage.setItem(medhaScope+'medha-beep',c.sound?'on':'off')}catch{}break;
 case 'roundPreset':if(c.phase==='rest'){toast('Beende zuerst die laufende Pause.');return}setRest(+t);break;
 case 'roundPlay':
 if(c.running){c.elapsed=roundElapsed();c.running=false}
 else{enableBeep();c.ready=false;c.running=true;c.since=Date.now()}
 break;
 case 'roundSkip':case 'roundReset':resetPhase();break;
 case 'roundFinish':{
 const seconds=Math.round(roundElapsed()/100)/10;
 if(seconds<=0||seconds>20000){toast('Erfasse 0,1 bis 20.000 Sekunden je Satz.');return}
 c.sets.push({name:c.name.trim()||disciplines[c.kind],sets:1,seconds});c.token=uid();resetPhase();
 if(t!=='rest')break
 }
 case 'roundRest':enableBeep();resetPhase();c.phase='rest';c.since=Date.now();c.running=true;break;
 case 'roundRemove':c.sets.splice(+t,1);c.token=uid();break;
 case 'roundLog':
 if(c.running||c.elapsed||c.phase==='rest'){toast('Bitte zuerst den Satz oder die Pause beenden.');return}
 workoutEditor({roundToken:c.token,kind:c.kind,name:new Set(c.sets.map(s=>s.name)).size===1?c.sets[0].name:disciplines[c.kind],minutes:Math.max(.01,+(totalOf(c.sets,'seconds')/60).toFixed(2)),details:c.sets});return;
 default:return
 }
 render()
}

;
"use strict";
let reviewWeek='';
const insightMean=(days,read)=>days.length?days.reduce((sum,d)=>sum+read(d),0)/days.length:null;
function reviewData(start,count=7){
 const end=move(start,count-1);
 const rows=balanceRows(start,end).filter(x=>!x.demo),times=summarizeTime(rows);
 const sport=db.workouts.filter(x=>!x.demo&&x.day>=move(start,-1)&&x.day<=end);
 const days=week.slice(0,count).map((label,i)=>{
 const day=move(start,i),check=db.checks.find(c=>c.day===day&&!c.demo);
 const habits=plannedHabits(day).filter(x=>!x.demo),done=habits.filter(x=>x.done.includes(day)).length;
 const sessions=sport.filter(x=>x.day===day);
 return {day,label,check,sessions,minutes:totalOf(sessions,'minutes'),afterSport:sport.some(x=>x.day===move(day,-1)),habits,planned:habits.length,done,...summarizeTime(rows.filter(x=>x.day===day))}
 });
 const checked=days.filter(d=>d.check),sessions=days.flatMap(d=>d.sessions);
 return {start,end,days,checked,sessions,active:daysOf(sessions),minutes:totalOf(days,'minutes'),sleep:insightMean(checked,d=>d.check.sleep),energy:insightMean(checked,d=>d.check.energy),done:totalOf(days,'done'),planned:totalOf(days,'planned'),...times}
}
function patterns(w){
 const list=[];
 function compare(title,rows,split,read,names,unit,lowTip,highTip){
 const left=rows.filter(split),right=rows.filter(x=>!split(x));
 if(Math.min(left.length,right.length)<2)return;
 const a=insightMean(left,read),b=insightMean(right,read);
 const fmtN=v=>(unit===' %'?Math.round(v):decimal(v))+unit;
 list.push({title,groups:[left,right].map((xs,i)=>({text:names[i],n:xs.length,value:fmtN(i?b:a)})),tip:Math.abs(a-b)<(unit===' %'?5:.2)?'Die Werte liegen nah beieinander. Vergleiche beide Gruppen nächste Woche erneut.':a<b?lowTip:highTip})
 }
 compare('Energie am Tag nach dem Sport',w.checked,d=>d.afterSport,d=>d.check.energy,['Vortag mit Training','Vortag ohne Trainingseintrag'],'/5',
 'Plane nach der nächsten Einheit einen ruhigen Abend und vergleiche deine Energie am Folgetag.','Behalte den Rhythmus eine Woche bei und beobachte, ob der Unterschied bestehen bleibt.');
 compare('Stress und Arbeitszeit',w.checked.filter(d=>d.work>0),d=>d.work>=480,d=>d.check.stress,['Ab 8 Stunden Arbeit','Unter 8 Stunden Arbeit'],'/5',
 'Notiere beim nächsten kurzen Arbeitstag im Check-in, welche Termine dich besonders beschäftigen.','Reserviere nach dem nächsten langen Arbeitstag 20 Minuten ohne Termine und bewerte danach deinen Stress.');
 compare('Routinen und Energie',w.checked.filter(d=>d.planned),d=>d.check.energy>=4,d=>100*d.done/d.planned,['Energie 4 bis 5','Energie 1 bis 3'],' %',
 'Schau nach, welche festen Zeiten dir an ruhigeren Tagen helfen. Übernimm eine davon für aktive Tage.','Probier an Tagen mit wenig Energie eine Fünf-Minuten-Version deiner ersten Routine aus.');
 compare('Routinen und Arbeitszeit',w.days.filter(d=>d.work&&d.planned),d=>d.work>=480,d=>100*d.done/d.planned,['Ab 8 Stunden Arbeit','Unter 8 Stunden Arbeit'],' %',
 'Teste an langen Arbeitstagen eine kurze Routine vor Arbeitsbeginn.','Setze dir auch für kürzere Arbeitstage eine feste Uhrzeit für deine Routine.');
 compare('Schlaf und Training',w.checked,d=>d.minutes>0,d=>d.check.sleep,['Tage mit Training','Tage ohne Trainingseintrag'],' h',
 'Vergleiche bei der nächsten Einheit die Schlafdauer mit deinem Energiegefühl vor dem Start.','Halte vor der nächsten Einheit deine Schlafdauer und Energie wieder fest.');
 return list
}
function insightSteps(w){
 const result=[],g=db.balanceGoals||{},full=w.days.length===7;
 const add=(name,body,action,label)=>result.push({name,body,action,label});
 const tired=w.checked.filter(x=>x.check.energy<=2||x.check.sore>=4);
 if(tired.length>=2)add('Erholung einplanen','An '+tired.length+' von '+w.checked.length+' Check-in-Tagen war deine Energie niedrig oder dein Muskelkater stark. Halte dir nach der nächsten Einheit 20 Minuten zur Erholung frei.','planInsight:rest','Erholung planen');
 if(g.work&&w.work>g.work*60)add('Feierabend schützen','Du hast '+durationText(w.work-60*g.work)+' über deinem Wochenlimit erfasst. Blockiere im Kalender den nächsten Feierabend für dich.','planInsight:life','Auszeit planen');
 else if(g.life&&full&&w.life>0&&w.life<g.life*60)add('Zeit für dich','Zu deinem Wochenziel fehlen in der Bilanz '+durationText(g.life*60-w.life)+'. Reserviere als ersten Schritt 30 Minuten für ein Hobby.','planInsight:life','Auszeit planen');
 else if(w.work&&w.days.filter(d=>d.work&&d.life).length>=2){
 const busy=w.days.filter(d=>d.work&&d.life).sort((a,b)=>b.work-a.work)[0];
 add('Ausgleich nach der Arbeit','Am '+fmt(busy.day,{weekday:'long'})+' stehen '+durationText(busy.work)+' Arbeit und '+durationText(busy.life)+' private Zeit in deiner Bilanz. Plane für den nächsten langen Arbeitstag eine halbe Stunde für dich ein.','planInsight:life','Auszeit planen')
 }
 const weak=db.habits.filter(h=>!h.demo).map(h=>{
 const days=w.days.filter(d=>d.habits.includes(h)&&d.day<today);
 return {h,n:days.length,open:days.filter(d=>!h.done.includes(d.day)).length}
 }).filter(r=>r.open).sort((a,b)=>b.open-a.open)[0];
 if(weak)add('Eine Routine vereinfachen','„'+weak.h.name+'“ blieb an '+weak.open+' von '+weak.n+' abgeschlossenen Tagen offen. Verknüpfe die nächste Wiederholung mit einer festen Alltagshandlung, etwa dem Frühstück.','editDaily:habits:'+weak.h.id,'Routine anpassen');
 if(tired.length<2&&w.active>0&&w.active<db.weekTarget)add('Training vormerken','Du hast '+w.active+' von '+db.weekTarget+' Trainingstagen erfasst. Trage eine kurze Einheit für den nächsten freien Tag ein.','planInsight:sport','Training planen');
 if(w.checked.length<4)add('Energie vergleichen','Erfasse Schlaf und Energie nach dem Training und an weiteren Tagen, möglichst immer zur gleichen Uhrzeit.','go:checks','Zur Regeneration');
 if(!w.planned)add('Mit einer Routine starten','Wähle eine kleine Gewohnheit, etwa fünf Minuten Dehnen nach der Arbeit. Hake sie an den geplanten Tagen ab.','go:habits','Routinen öffnen');
 if(!w.work||!w.life)add('Zeitbilanz ergänzen','Trage Arbeitsblöcke und persönliche Zeit ein. Gespeicherte Trainings zählen automatisch als Sport, sofern du sie einbeziehst.','go:balance','Zeit erfassen');
 if(w.active&&w.active>=db.weekTarget&&!tired.length&&!w.sessions.some(s=>s.kind===2))add('Mobilität ergänzen','Dein Trainingsziel ist erreicht. In der Woche fehlt noch ein Eintrag zur Mobilität. Probiere fünf Minuten Dehnen nach einer Einheit aus.','planInsight:mobility','Mobilität planen');
 if(!w.active)add('Bewegung festhalten','Halte beim nächsten Training die aktive Zeit fest. Mit dem Timer kannst du die Sätze direkt übernehmen.','go:rounds','Timer öffnen');
 if(!result.length)add('Deinen Rhythmus festhalten','Schau auf deinen energiereichsten Tag. Reserviere dir nächste Woche wieder Zeit für etwas, das dir an diesem Tag gutgetan hat.','planInsight:life','Zeit reservieren');
 return result
}
function insightMetrics(w,p){
 const score=x=>x.planned?Math.round(x.done*100/x.planned)+' %':'';
 const sleep=x=>x.checked.length?decimal(x.sleep)+' h':'';
 const prior=x=>x?'Vorwoche · '+x:'Kein Vergleichswert';
 const min=x=>x?durationText(x):'';
 const metric=(route,ic,label,value,detail,old)=>btn('go:'+route,icon(ic,19)+'<b>'+label+'</b><strong>'+(value||'–')+'</strong><span>'+detail+'</span><small>'+prior(old)+'</small>','insightMetric');
 return '<div class="insightMetrics">'+
 metric('fitness','Activity','Training',min(w.minutes),w.active?w.active+' von '+db.weekTarget+' Trainingstagen':'Noch kein Eintrag',min(p.minutes))+
 metric('checks','Moon','Ø Schlaf',sleep(w),w.checked.length?'Energie '+decimal(w.energy)+'/5 · '+w.checked.length+(w.checked.length===1?' Check-in':' Check-ins'):'Check-in ergänzen',sleep(p))+
 metric('habits','Repeat2','Routinen',score(w),w.planned?w.done+' von '+w.planned+' abgehakt':'Keine geplant',score(p))+
 metric('balance','Scale','Private Zeit',min(w.life),w.work?'Arbeit · '+min(w.work):'Keine Arbeitszeit erfasst',[p.life?'Privat '+min(p.life):'',p.work?'Arbeit '+min(p.work):''].filter(Boolean).join(' · '))+'</div>'
}
function insightMatrix(w){
 const cell=(label,read,shade,level)=>'<div class="senseLine"><span>'+label+'</span>'+week.map((_,i)=>{
 const d=w.days[i],v=d&&read(d);
 return '<span '+(v!=null?'style="background:rgba('+shade+','+(.06+.22*Math.max(0,Math.min(1,level(d))))+')" ':'class="noEntry"')+'>'+(v??(d?'–':''))+'</span>'
 }).join('')+'</div>';
 return '<div class="senseMatrix"><div class="senseLine"><span></span>'+week.map((day,i)=>w.days[i]?btn('insightDay:'+w.days[i].day,day,w.days[i].day===today?'now':'',de(w.days[i].day)+' ansehen'):'<span>'+day+'</span>').join('')+'</div>'+
 cell('Sport · min',d=>d.minutes?decimal(d.minutes):null,'255,155,128',d=>d.minutes/90)+
 cell('Schlaf · h',d=>d.check?.sleep!=null?decimal(d.check.sleep):null,'164,186,255',d=>d.check.sleep/10)+
 cell('Energie',d=>d.check?.energy,'137,222,187',d=>d.check.energy/5)+
 cell('Routinen',d=>d.planned?d.done+'/'+d.planned:null,'253,206,131',d=>d.done/d.planned)+
 cell('Arbeit · h',d=>d.work?decimal(d.work/60):null,'255,155,128',d=>d.work/600)+
 cell('Privat · h',d=>d.life?decimal(d.life/60):null,'137,222,187',d=>d.life/360)+'</div>'
}
function insightsView(){
 const start=reviewWeek||monday(today),current=start===monday(today);
 const count=current?(date(today).getDay()+6)%7+1:7;
 const w=reviewData(start,count),p=reviewData(move(start,-7),count);
 const links=patterns(w),tips=insightSteps(w);
 const heading=esc(db.name)+', '+(w.active>=db.weekTarget?'du hast dein Trainingsziel erreicht.':w.planned&&w.done===w.planned?'alle geplanten Routinen sind abgehakt.':w.checked.length||w.rows.length||w.sessions.length||w.planned?'so lief deine Woche.':'hier entsteht dein Wochenrückblick.');
 return `<section class="sub daily insights"><div class="between pageTitle"><h1>Medha Life Insights</h1>${current?'':btn('review:0','Diese Woche','glass')}</div>${sectionTabs('insights')}
 <article class="dailyGlow insightHero"><div class="between reviewRange"><small>${current?'Bisherige Woche':'Wochenrückblick'}</small><div class="row">${ib('review:-1','ChevronLeft','Vorige Woche','ib glass')}<b>${fmt(start,{day:'2-digit',month:'2-digit'})} – ${de(w.end)}</b>${current?'':ib('review:1','ChevronRight','Nächste Woche','ib glass')}</div></div>
 <h2>${heading}</h2>${insightMetrics(w,p)}<small>Vergleich mit ${de(p.start)} – ${de(p.end)} · Nur eigene Einträge · Fehlende Angaben erscheinen als Strich.</small></article>
 <div class="split"><div class="stack"><article><h2>Dein Wochenrhythmus</h2>${insightMatrix(w)}<small>Wähle einen Wochentag für Details. Kräftigere Farben markieren höhere Werte innerhalb einer Zeile. Private Zeit enthält angerechnete Trainings. Energie wird auf einer Skala von 1 bis 5 erfasst.</small></article>
 <article><h2>Zusammenhänge</h2>${links.map(l=>'<div class="sensePair"><h3>'+l.title+'</h3>'+l.groups.map(g=>'<div class="between"><span>'+g.text+' · '+g.n+' Tage</span><em>Ø '+g.value+'</em></div>').join('')+'<p>'+l.tip+'</p></div>').join('')||'<p class="muted">Für einen Vergleich braucht Medha mindestens zwei Tage je Gruppe, etwa zwei Check-ins nach einem Training und zwei nach Tagen ohne Trainingseintrag. Du kannst auch frühere Wochen ansehen.</p>'}
 <small>Verglichen werden Tagesdurchschnitte. Fehlende Einträge können das Bild verändern. Die Beobachtungen zeigen keine Ursache.</small></article></div>
 <article><h2>Deine nächsten Schritte</h2>${tips.map((step,i)=>'<div class="senseTip"><span>'+pad(i+1)+'</span><div><b>'+esc(step.name)+'</b><p>'+esc(step.body)+'</p>'+btn(step.action,step.label+icon('ChevronRight',15),'link')+'</div></div>').join('')}</article></div></section>`
}
function insightClick(a,t){
 if(a==='balanceInsights'){reviewWeek=balanceStart===monday(today)?'':balanceStart;go('insights')}
 if(a==='review'){
 const start=+t?move(reviewWeek||monday(today),7*Number(t)):monday(today);
 if(start<'1900-01-01'||start>monday(today))return;
 reviewWeek=start===monday(today)?'':start;render()
 }
 if(a==='insightDay'){
 const d=reviewData(t,1).days[0],x=d.check;
 modal(fmt(t,{weekday:'long',day:'numeric',month:'long'}),workoutRows(d.sessions)+
 dailyLink('onDay:'+t,'Plus','Training eintragen','')+
 dailyLink('reviewCheck:'+t,'HeartPulse',x?decimal(x.sleep)+' h Schlaf · Energie '+x.energy+'/5':'Check-in ergänzen',x?'Stress '+x.stress+'/5 · Muskelkater '+x.sore+'/5':'')+
 dailyLink('reviewHabits:'+t,'Repeat2',d.done+' von '+d.planned+' Routinen',d.habits.map(h=>(h.done.includes(t)?'✓ ':'○ ')+h.name).join(' · '))+
 dailyLink('reviewBalance:'+t,'Scale','Zeitbilanz',[(d.work?durationText(d.work)+' Arbeit':''),(d.life?durationText(d.life)+' privat':'')].filter(Boolean).join(' · ')||'Noch keine Zeit erfasst'))
 }
 if(a==='reviewCheck')extraEditor('checks',db.checks.find(x=>x.day===t)?.id,{day:t});
 if(a==='reviewHabits'){go('habits');habitDate=t;render()}
 if(a==='reviewBalance'){go('balance');balanceStart=monday(t);balanceDay=t;render()}
 if(a==='planInsight'){
 const [name,duration]={rest:['Zeit zur Erholung',20],life:['Zeit für mich',30],sport:['Kurzes Training',20],mobility:['Mobilität und Dehnen',5]}[t];
 for(let i=1;i<=7;i++){
 const day=move(today,i),events=db.event.filter(x=>x.day===day).sort(byDate);
 const slot=freeSlots(events,1020)[0]||freeSlots(events,480)[0];
 if(slot){editor('event',null,{name,duration,day,time:asClock(slot[0])});return}
 }
 toast('In den nächsten sieben Tagen ist kein freier Block von 30 Minuten eingetragen.');go('event')
 }
}

;
"use strict";
function go(p){
 if(page==='vault'&&p!=='vault')lockVault(false);
 if(page==='wall'&&p!=='wall'&&document.fullscreenElement)document.exitFullscreen?.();
 if(p==='habits')habitDate=today;
 if(p==='mixes'&&['care','scents','materials','aromas'].includes(page)&&mixSettings.kind!==inventoryKind()){
 mixSettings.kind=inventoryKind();mixSettings.mode=0;mixSettings.focus=mixSettings.query=mixSettings.unit=''
 }
 if(p==='travel'&&!tripById(activeTrip)&&tripById(db.travelMode))activeTrip=db.travelMode;
 dialog.close();filter='';taskFilter='Offen';
 if(p==='kitchen')p='ideas';
 if(sub.includes(p)){kitchen=p;page='kitchen'}else page=p;
 if(p==='event')selected=today;
 if(p==='balance'){balanceStart=monday(today);balanceDay='';balanceGroup=-1}
 if(p==='expense'&&month!==today.slice(0,7)&&!monthly().length)month=today.slice(0,7);
 render();scrollTo(0,0);
}
function commit(msg){dialog.close();if(msg)toast(msg);save();render()}
function shiftMonth(s,n){
 let d=date(s.slice(0,7)+'-01');d.setMonth(d.getMonth()+n);
 if(d.getFullYear()<1000||d.getFullYear()>9999)return s;
 return key(d).slice(0,8)+pad(Math.min(daysIn(key(d).slice(0,7)),+s.slice(-2)));
}
function toggle(t,id){
 const x=get(t,id);x.done=!x.done;x.demo=false;
 if(t==='task'&&x.repeat!=='Einmalig'){
 if(x.done){
 let day=x.day||today;
 do{day=x.repeat==='Monatlich'?shiftMonth(day,1):move(day,x.repeat==='Täglich'?1:7)}while(day<=today);
 let next={...x,id:uid(),day,done:false};delete next.next;
 x.next=next.id;db.task.push(next);toast('Nächste Aufgabe am '+de(day));
 }else{db.task=db.task.filter(y=>y.id!==x.next||y.done);delete x.next}
 }
 save();render()
}
function buy(list){
 let count=0;
 for(let {name,qty} of list)if(!openShop().some(x=>norm(x.name)===norm(name))){
 db.shop.push({name,qty:qty||'1 Stück',done:false,id:uid()});count++
 }
 commit(count?count+' Artikel hinzugefügt':'Bereits auf der Einkaufsliste')
}
function confirmOp(title,body,a,label){
 modal(title,`<p>${esc(body)}</p><div class="row end">${btn('close','Abbrechen','glass')}${btn(a,label,'primary')}</div>`)
}
function transfer(){
 let bought=db.shop.filter(x=>x.done);
 modal('Einkauf einräumen',form('transfer',bought.map(x=>'<h3>'+esc(x.name)+' · '+esc(x.qty)+'</h3><div class="pair">'+select('place'+x.id,'Lagerort',locations)+field('day'+x.id,'Haltbar bis','', 'date','')+'</div>').join(''),'Übernehmen'))
}
let imported;
function checkData(d){
 if(!d||typeof d.name!=='string'||!d.name.trim()||!Number.isFinite(d.budget)||d.budget<0||![0,1,2,3].includes(d.scene)||!validLayout(d.layout)||!validFitness(d)||!validExtras(d)||!validBalance(d)||!validDaily(d))return false;
 let ids=new Set();
 return groups.every(t=>Array.isArray(d[t])&&d[t].every(x=>{
 if(!x||typeof x.id!=='string'||!/^[a-z0-9]{1,15}$/.test(x.id)||ids.has(x.id)||typeof x.name!=='string'||!x.name.trim())return false;
 ids.add(x.id);
 if((x.day||['event','expense','note'].includes(t))&&(!/^\d{4}-\d{2}-\d{2}$/.test(x.day)||key(date(x.day))!==x.day))return false;
 if(t==='event')return /^([01]\d|2[0-3]):[0-5]\d$/.test(x.time)&&Object.keys(colors).includes(x.color);
 if(t==='task')return repeats.includes(x.repeat);
 if(t==='stock')return locations.includes(x.place);
 if(t==='recipe')return typeof x.items==='string'&&typeof x.body==='string'&&Number.isInteger(x.pic)&&x.pic>=0&&x.pic<=14&&(x.tags===undefined||Array.isArray(x.tags)&&x.tags.every(t=>dishCategories.includes(t)))&&Number.isInteger(+x.mins)&&Number.isInteger(+x.serves);
 if(t==='expense')return categories.includes(x.category)&&Number.isFinite(+x.amount)&&+x.amount>0;
 return true
 }))
}
const timer={duration:25*60,left:25*60,until:0};
const showTime=()=>pad(Math.floor(timer.left/60))+':'+pad(timer.left%60);
function tick(){
 if(timer.until){
 timer.left=Math.max(0,Math.ceil((timer.until-Date.now())/1000));
 if(timer.left===0){
 timer.until=0;toast('Fokuszeit beendet.');
 if(dialog.open&&$('#countdown'))timerView();
 }
 }
 if($('#countdown'))$('#countdown').textContent=showTime();
 document.querySelectorAll('.timeText').forEach(el=>el.textContent=timer.until||timer.left!==timer.duration?showTime():'Fokus');
 document.title=(timer.until?showTime()+' · ':'')+'Medha · Mein Zuhause';
}
function timerView(){
 modal('Fokus-Timer',`<div class="timer"><div id="countdown">${showTime()}</div>
 <div class="row">${[10,25,45,60].map(n=>btn('minutes:'+n,n+' Min.',timer.duration===n*60?'active':'')).join('')}</div>
 <div class="row">${btn('play',timer.until?icon('Pause')+'Pause':icon('Play')+(timer.left&&timer.left!==timer.duration?'Fortsetzen':'Starten'),'primary')}${ib('reset','RotateCcw','Zurücksetzen','ib glass')}</div></div><p class="muted">Lass den Tab geöffnet. Du kannst währenddessen in Medha weiterarbeiten.</p>`)
}
document.addEventListener('input',e=>{if(e.target.id==='query')results(e.target.value);e.target.setCustomValidity?.('')});
document.addEventListener('submit',e=>{
 e.preventDefault();
 if(e.target.id==='gateForm')return openProfile(e.target);
 if(db)saveForm(e.target);
});
function saveForm(f){
 if(f.reportValidity&&!f.reportValidity())return;
 const [a,t,id]=f.dataset.submit.split(':'),v=Object.fromEntries(new FormData(f));
 if(a==='restoreData')return restoreData(f,v);
 if(a==='vaultForm'){return submitVault(t,id,v,f)}
 for(let k in v){v[k]=v[k].trim();if(!v[k]&&f.elements.namedItem(k).required){f.elements.namedItem(k).setCustomValidity('Bitte ausfüllen.');f.reportValidity();return}}
 switch(a){
 case 'daily':saveDaily(t,id,v);break;
 case 'stockDelta':adjustSupply(t,v);break;
 case 'mixPair':preparePair(v);break;
 case 'craft':recordBatch(t,id,v);break;
 case 'timeLog':saveTime(t,id,v);break;
 case 'balanceGoals':saveBalanceGoals(v);break;
 case 'workout':submitWorkout(t,v);break;
 case 'target':db.weekTarget=+v.days;commit('Wochenziel gespeichert');break;
 case 'plan':createPlan(v);break;
 case 'trip':case 'pack':saveTrip(a,t,id,v);break;
 case 'save':{
 let x=id?get(t,id):{id:uid(),done:false};
 if(t==='note'){v.pin=!!v.pin;v.day=today}
 if(t==='recipe'){
 v.pic=x.pic??(dishHasPic(+v.pic)?+v.pic:4);v.vegetarian=!!v.vegetarian;
 v.tags=dishCategories.filter((tag,i)=>!!v['foodTag'+i]);
 dishCategories.forEach((tag,i)=>delete v['foodTag'+i]);
 if(v.tags.includes(dessert)||regionalRecipes.some(r=>r.kind==='Süß'&&r.name===v.name))v.kind='Süß';
 else if(x.kind==='Süß')v.kind='Hauptgericht';
 if(page==='kitchen'&&kitchen==='recipe'&&!v.tags.includes(shelfCategory))shelfCategory='';
 if(parts(v).some(y=>!y.name)){toast('Bitte jede Zutat mit ihrem Namen beginnen.');return}
 }
 if(t==='task'){v.important=!!v.important;taskFilter=x.done?'Erledigt':'Offen'}
 if(t==='event'){selected=v.day;v.duration=+(v.duration||x.duration||60)}
 if(t==='expense'){v.amount=Number(v.amount);month=v.day.slice(0,7)}
 if(t==='stock'&&filter)filter=v.place;
 if(t==='shop')delete x.forPlan;Object.assign(x,v,{demo:false});if(!id)db[t].unshift(x);
 commit(types[t][1]+' gespeichert');break}
 case 'settings':db.profileNamed=true;db.name=v.name;db.budget=Number(v.budget);commit('Profil gespeichert');break;
 case 'budget':db.budget=Number(v.budget);commit('Budget aktualisiert');break;
 case 'transfer':
 for(let x of db.shop.filter(x=>x.done))db.stock.unshift({id:uid(),name:x.name,qty:x.qty,place:v['place'+x.id],day:v['day'+x.id]});
 db.shop=openShop();commit('In die Vorräte übernommen');go('stock');break;
 case 'month':month=v.month;dialog.close();render();break;
 }
}
document.addEventListener('keydown',e=>{
 if(!db)return;
 if(e.key==='Enter'&&e.target.classList?.contains?.('findMotion')){e.preventDefault();return}
 if(e.key==='Enter'&&e.target.matches?.('form[data-submit] input:not([type="checkbox"])')&&!e.isComposing){
 e.preventDefault();saveForm(e.target.form);return
 }
 if(db&&!draft&&(e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();search()}
});
function search(){modal('Medha durchsuchen','<input type="search" aria-label="Suche" placeholder="Termine, Rezepte, Notizen …" id="query" autofocus><div id="results"></div>');results('')}
document.addEventListener('click',async e=>{
 const b=e.target.closest('button[data-a]');
 if(!b){if(e.target===dialog){let r=dialog.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dialog.close()}return}
 if(!db)return;
 const [a,t,id]=b.dataset.a.split(':');
 switch(a){
 case 'applyEdit':saveForm(b.form);break;
 case 'editHome':editHome();break;
 case 'editList':chooseRecord(t);break;
 case 'undoChange':undoChange();break;
 case 'close':cancelLayout();dialog.close();break;
 case 'moreNav':showMoreMenu();break;
 case 'openTrip':activeTrip=t;onlyOpen=false;go('travel');break;
 case 'go':go(t);break;
 case 'quick':modal('Hinzufügen',menu([...extraKeys.map(k=>['editDaily:'+k,extraTypes[k][2],extraTypes[k][1]]),['timeNew','Clock','Zeit erfassen'],['log','Activity','Training'],['go:plan','ChefHat','Wochenplan'],['newTrip','Luggage','Reise'],...groups.map(t=>['new:'+t,types[t][2],types[t][1]])]));break;
 case 'new':editor(t);break;
 case 'edit':editor(t,id);break;
 case 'delete':confirmOp('Eintrag löschen?','„'+get(t,id).name+'“ wird dauerhaft entfernt.','remove:'+t+':'+id,'Löschen');break;
 case 'remove':db[t]=db[t].filter(x=>x.id!==id);commit('Eintrag entfernt');break;
 case 'toggle':toggle(t,id);break;
 case 'day':selected=t;render();break;
 case 'today':selected=today;render();break;
 case 'current':month=today.slice(0,7);render();break;
 case 'shift':if(t==='calendar')selected=shiftMonth(selected,+id);else month=shiftMonth(month+'-01',+id).slice(0,7);render();break;
 case 'chooseMonth':modal('Ausgaben anzeigen',form('month',field('month','Monat',month,'month','required min="1000-01" max="9999-12"'),'Anzeigen'));break;
 case 'taskfilter':taskFilter=filters[t];render();break;
 case 'kTab':go(['ideas',...sub,'plan'][t]);break;
 case 'place':filter=+t?places[t]:'';render();break;
 case 'show':recipe(t);break;
 case 'another':if(db.recipe.length>1){idea++;render()}else go('recipe');break;
 case 'schedule':editor('event',null,{name:get('recipe',t).name,time:'18:00',place:'Küche',color:'Orange'});break;
 case 'restock':buy([get('stock',t)]);break;
 case 'missing':addShortage(get('recipe',t),+get('recipe',t).serves);break;
 case 'copy':{let text=openShop().map(x=>x.name+' · '+x.qty).join('\n');if(!text){toast('Die Einkaufsliste ist leer.');break}try{await navigator.clipboard.writeText(text);toast('Liste kopiert')}catch{modal('Liste kopieren','<textarea readonly>'+esc(text)+'</textarea>');dialog.querySelector('textarea').select()}break}
 case 'clearBought':confirmOp('Einkauf abschließen?','Alle abgehakten Artikel werden aus der Liste entfernt.','clear','Entfernen');break;
 case 'clear':db.shop=openShop();commit('Liste aktualisiert');break;
 case 'transfer':transfer();break;
 case 'budget':modal('Monatsbudget',form('budget',amount('budget','Budget für jeden Monat in €',db.budget,'0')));break;
 case 'alerts':alerts();break;
 case 'settings':settings();break;
 case 'scenes':modal('Hintergrund',sceneOptions());break;
 case 'scene':case 'pick':db.scene=+t;save();render();if(dialog.querySelector('form[data-submit=settings]')&&dialog.open)dialog.querySelector('.options').outerHTML=sceneOptions();else dialog.close();break;
 case 'search':search();break;
 case 'export':exportData();break;
 case 'import':restoreDialog();break;
 case 'lockProfile':await lockProfile();break;
 case 'persistProfile':await persistProfile();break;
 case 'doImport':if(imported){db=upgrade(imported);imported=null;commit('Sicherung übernommen');go('home')}break;
 case 'removeDemo':confirmOp('Beispieldaten entfernen?','Alle unveränderten Beispiele werden gelöscht. Eigene und bearbeitete Einträge bleiben erhalten.','clean','Entfernen');break;
 case 'clean':for(let t of [...groups,'workouts','timeLogs'])db[t]=db[t].filter(x=>!x.demo);commit('Beispiele entfernt');break;
 case 'timer':timerView();break;
 default:inventoryClick(a,t);mixClick(a,t,id);collectionClick(a,t,id,b);trainingClick(a,t,id,b);roundClick(a,t);insightClick(a,t);dailyClick(a,t,id,b);if(a==='vault')await vaultClick(t,id);balanceClick(a,t,id,b);ideaClick(a,t,id);layoutClick(a,t);fitnessClick(a,t,b);planClick(a,t,id);travelClick(a,t,id);break;
 case 'play':if(timer.until)timer.until=0;else{if(!timer.left)timer.left=timer.duration;timer.until=Date.now()+timer.left*1000}timerView();tick();break;
 case 'minutes':case 'reset':if(t)timer.duration=+t*60;timer.left=timer.duration;timer.until=0;timerView();tick();break;
 }
});
setInterval(()=>{
 if(!db)return;
 if(today!==key(new Date())){let old=today;today=key(new Date());if(selected===old)selected=today;if(habitDate===old)habitDate=today;if(balanceStart===monday(old)&&monday(today)!==balanceStart){balanceStart=monday(today);balanceDay=''}if(month===old.slice(0,7))month=today.slice(0,7);render()}
 clock();tick();wallTick();vaultTick()
},1000);
startMedha();
