'use strict';
// Felipe V11 local vault. No remote storage; passwords are never persisted.
window.felipeVault = (() => {
 const OLD='felipe.pwa.tasks.v1', NEW='felipe.pwa.tasks.enc.v11';
 const te=new TextEncoder(), td=new TextDecoder('utf-8',{fatal:true});
 let key=null, queue=Promise.resolve(), failed=false, last=Date.now(), locking=false;
 const enc=b=>{let s='';for(let i=0;i<b.length;i+=8192)s+=String.fromCharCode(...b.subarray(i,i+8192));return btoa(s)};
 const dec=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 async function derive(password,salt){const material=await crypto.subtle.importKey('raw',te.encode(password),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:250000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
 async function encrypt(data,k){const iv=crypto.getRandomValues(new Uint8Array(12));const cipher=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,te.encode(JSON.stringify(data))));return {iv:enc(iv),data:enc(cipher)}}
 async function decrypt(record,k){return JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:dec(record.iv)},k,dec(record.data))))}
 async function start(){
  if(!crypto.subtle)throw Error('Aquest navegador no admet el xifratge necessari.');
  const stored=localStorage.getItem(NEW);
  if(stored){
   const record=JSON.parse(stored);if(record.version!==11||record.iterations!==250000||record.salt==null)throw Error('Dades xifrades no reconegudes. Conserva la còpia de seguretat.');
   for(let attempt=0;attempt<3;attempt++){
    const pw=prompt('Felipe V11 bloquejat. Introdueix la contrasenya:');if(pw===null)throw Error('Desbloqueig cancel·lat.');
    try{const candidate=await derive(pw,dec(record.salt));const data=await decrypt(record,candidate);if(!Array.isArray(data))throw Error('Format de dades incorrecte');key=candidate;watch();return data}
    catch{alert('Contrasenya incorrecta o dades danyades. Queden '+(2-attempt)+' intents.');}
   }throw Error('No s’ha pogut desbloquejar. No s’ha eliminat cap dada.');
  }
  const oldRaw=localStorage.getItem(OLD);
  if(!confirm('Felipe V11 xifrarà les tasques locals. Has comprovat que tens una còpia xifrada .felipe i en recordes la contrasenya? Si no, prem Cancel·lar i torna a V10.1.'))throw Error('Migració cancel·lada. Les dades antigues continuen intactes.');
  const pw=prompt('Crea la contrasenya d’accés a Felipe (mínim 12 caràcters). Si l’oblides, només podràs recuperar les tasques amb una còpia de seguretat:');
  if(pw===null)throw Error('Configuració cancel·lada.');if(pw.length<12)throw Error('Cal una contrasenya de 12 caràcters com a mínim.');
  if(prompt('Repeteix la nova contrasenya:')!==pw)throw Error('Les contrasenyes no coincideixen.');
  let data=[];if(oldRaw!==null){data=JSON.parse(oldRaw);if(!Array.isArray(data))throw Error('Dades antigues invàlides. No s’ha modificat res.');}
  const salt=crypto.getRandomValues(new Uint8Array(16)),candidate=await derive(pw,salt);
  const payload=await encrypt(data,candidate);const record={version:11,iterations:250000,salt:enc(salt),...payload};
  localStorage.setItem(NEW,JSON.stringify(record));
  const check=await decrypt(JSON.parse(localStorage.getItem(NEW)),candidate);
  if(JSON.stringify(check)!==JSON.stringify(data))throw Error('No s’ha pogut verificar el xifratge. Les dades originals continuen intactes.');
  key=candidate;
  if(oldRaw!==null)localStorage.removeItem(OLD);
  watch();return data;
 }
 function persist(data){
  if(!key||failed)return Promise.reject(Error('Felipe està bloquejat o hi ha hagut un error de desament.'));
  const snapshot=JSON.stringify(data);
  queue=queue.then(async()=>{
   const old=JSON.parse(localStorage.getItem(NEW));const payload=await encrypt(JSON.parse(snapshot),key);
   localStorage.setItem(NEW,JSON.stringify({...old,...payload}));
  }).catch(e=>{failed=true;alert('ERROR: no s’han pogut desar les tasques xifrades. No tanquis Felipe. Exporta una còpia abans de continuar. '+e.message);throw e});
  return queue;
 }
 function watch(){
  const main=document.querySelector('main');let timer;
  const lock=()=>{if(locking)return;locking=true;main.hidden=true;Promise.resolve(queue).finally(()=>location.reload())};
  const check=()=>{if(Date.now()-last>=300000)lock()};
  const touch=()=>{check();if(!locking)last=Date.now()};
  ['pointerdown','keydown','touchstart'].forEach(type=>document.addEventListener(type,touch,{passive:true}));
  timer=setInterval(check,15000);
  document.addEventListener('visibilitychange',()=>{if(document.hidden){main.hidden=true}else{check();if(!locking)main.hidden=false}});
  window.addEventListener('pageshow',check);
 }
 return {start,persist};
})();
