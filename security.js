'use strict';
// Còpies xifrades: PBKDF2-SHA-256 (250.000 iteracions) + AES-256-GCM.
// La contrasenya no es desa. Les dades locals NO estan xifrades.
(() => {
  const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', {fatal:true});
  const b64 = bytes => { let out=''; for(let i=0;i<bytes.length;i+=8192)out+=String.fromCharCode(...bytes.subarray(i,i+8192)); return btoa(out); };
  const unb64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
  async function key(password, salt) {
    const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:250000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }
  window.felipeEncrypt = async plaintext => {
    if (!crypto.subtle || !crypto.getRandomValues) throw Error('Aquest navegador no admet xifratge segur.');
    const password=prompt('Contrasenya per a la còpia xifrada (mínim 12 caràcters). No es pot recuperar si l’oblides:');
    if(password===null)return null;
    if(password.length<12)throw Error('La contrasenya ha de tenir 12 caràcters com a mínim.');
    const confirmPassword=prompt('Repeteix la contrasenya:');
    if(confirmPassword!==password)throw Error('Les contrasenyes no coincideixen.');
    const salt=crypto.getRandomValues(new Uint8Array(16));
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},await key(password,salt),encoder.encode(plaintext)));
    return JSON.stringify({format:'felipe-encrypted-backup',version:1,kdf:'PBKDF2-SHA256',iterations:250000,cipher:'AES-256-GCM',salt:b64(salt),iv:b64(iv),data:b64(ciphertext)});
  };
  window.felipeDecrypt = async contents => {
    if(contents.length>7000000)throw Error('Còpia massa gran.');
    const d=JSON.parse(contents);
    if(d.format!=='felipe-encrypted-backup'||d.version!==1||d.kdf!=='PBKDF2-SHA256'||d.iterations!==250000||d.cipher!=='AES-256-GCM')throw Error('Format de còpia xifrada no admès.');
    const salt=unb64(d.salt),iv=unb64(d.iv),data=unb64(d.data);
    if(salt.length!==16||iv.length!==12||data.length<16||data.length>5000000)throw Error('Còpia invàlida.');
    const password=prompt('Contrasenya de la còpia xifrada:');
    if(password===null)throw Error('Importació cancel·lada.');
    try{return decoder.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv},await key(password,salt),data));}
    catch{throw Error('Contrasenya incorrecta o còpia modificada.');}
  };
})();
