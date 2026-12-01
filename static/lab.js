const out=document.getElementById('output');
function show(x){out.textContent=typeof x==='string'?x:JSON.stringify(x,null,2);}
async function post(path,data={}){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});const x=await r.json();if(!r.ok)throw new Error(x.error || r.statusText);return x;}
function bind(id,fn){document.getElementById(id).onclick=async()=>{try{show(await fn());}catch(e){show('Rejected / error: '+e.name+': '+e.message);}};}
function b64buf(s){s=s.replace(/-/g,'+').replace(/_/g,'/');s+='='.repeat((4-s.length%4)%4);return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
function b64(v){let s='';new Uint8Array(v).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function prepare(o,registration){o.challenge=b64buf(o.challenge);if(registration)o.user.id=b64buf(o.user.id);for(const k of ['allowCredentials','excludeCredentials'])if(o[k])o[k].forEach(c=>c.id=b64buf(c.id));return o;}
function serialize(c){const r=c.response, o={id:c.id,rawId:b64(c.rawId),type:c.type,clientExtensionResults:c.getClientExtensionResults(),response:{clientDataJSON:b64(r.clientDataJSON)}};if(r.attestationObject){o.response.attestationObject=b64(r.attestationObject);o.response.transports=r.getTransports?r.getTransports():[];}else{o.response.authenticatorData=b64(r.authenticatorData);o.response.signature=b64(r.signature);o.response.userHandle=r.userHandle?b64(r.userHandle):null;}return o;}
function credentials(){return {username:document.getElementById('username').value,password:document.getElementById('password').value};}
bind('setup',()=>post('/api/setup',credentials()));bind('passwordLogin',()=>post('/api/password',credentials()));
bind('showQr',async()=>{let r=await fetch('/api/qr');if(!r.ok)throw new Error((await r.json()).error);let img=document.getElementById('qr');img.src=URL.createObjectURL(await r.blob());img.hidden=false;return 'Scan QR privately; do not share it.';});
bind('totp',()=>post('/api/totp',{code:document.getElementById('code').value}));
bind('register',async()=>{const o=prepare(await post('/api/passkey/register/options'),true);return post('/api/passkey/register/verify',serialize(await navigator.credentials.create({publicKey:o})));});
async function login(bad=false){const o=prepare(await post('/api/passkey/login/options'),false);const c=await navigator.credentials.get({publicKey:o});return post('/api/passkey/login/verify'+(bad?'?wrong_origin=1':''),serialize(c));}
bind('passkeyLogin',()=>login());bind('badOrigin',()=>login(true));
bind('badRp',async()=>{const o=prepare(await post('/api/passkey/login/options'),false);o.rpId='example.invalid';await navigator.credentials.get({publicKey:o});return 'Unexpectedly accepted invalid RP ID';});
bind('status',async()=>await (await fetch('/api/status')).json());bind('logout',()=>post('/api/logout'));
