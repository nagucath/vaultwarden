const fs=require('node:fs'),assert=require('node:assert/strict'),cp=require('node:child_process');
const base='http://localhost:18111';
const auth=JSON.parse(cp.execFileSync('ssh',['dev@incus','python3 /develop/workspaces/roxy/repos/vaultwarden-prf/tools/staging-auth.py'],{encoding:'utf8'}));
const port=fs.readFileSync('/tmp/roxy-prf-e2e-profile/DevToolsActivePort','utf8').split('\n')[0];
async function main(){
 const targets=await fetch(`http://127.0.0.1:${port}/json/list`).then(r=>r.json());
 const target=targets.find(x=>x.type==='page');
 const ws=new WebSocket(target.webSocketDebuggerUrl);let seq=0;
 const pending=new Map();
 ws.onmessage=event=>{const msg=JSON.parse(event.data);if(msg.id){const p=pending.get(msg.id);pending.delete(msg.id);msg.error?p.reject(new Error(JSON.stringify(msg.error))):p.resolve(msg.result);}};
 await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject});
 const command=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
 const evaluate=async(expression)=>{const r=await command('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(r.exceptionDetails)throw new Error(r.exceptionDetails.exception?.description||r.exceptionDetails.text);return r.result.value;};
 try{
  await command('Page.enable');
  await command('Page.navigate',{url:base+'/alive'});
  for(let i=0;i<30;i++){
   if(await evaluate('location.origin')===base)break;
   await new Promise(r=>setTimeout(r,100));
  }
  await command('WebAuthn.enable');
  const {authenticatorId}=await command('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',ctap2Version:'ctap2_1',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true,hasPrf:true}});
  const context=await evaluate(`(async()=>{const auth=${JSON.stringify(auth)};globalThis.testAuth=auth;globalThis.callApi=async(method,path,body,token=auth.accessToken)=>{const r=await fetch(path,{method,headers:{'Content-Type':'application/json','Bitwarden-Client-Version':'2026.11.0',Authorization:'Bearer '+token},body:body==null?undefined:JSON.stringify(body)});const text=await r.text();let data;try{data=JSON.parse(text)}catch{data=text};if(!r.ok)throw new Error(r.status+': '+JSON.stringify(data));return data;};return {profile: (await callApi('GET','/api/accounts/profile')).email,capabilities:await PublicKeyCredential.getClientCapabilities()};})()`);
  assert.equal(context.profile,'roxy-passkey-e2e@example.invalid');
  const created=await evaluate(String.raw`(async()=>{
   const response=await callApi('POST','/api/webauthn/attestation-options',{otp:testAuth.otp});
   const decode=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),x=>x.charCodeAt(0));
   const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/g,'');
   globalThis.testEncode=b64;globalThis.testDecode=decode;
   const options=response.options;options.challenge=decode(options.challenge);options.user.id=decode(options.user.id);for(const item of options.excludeCredentials||[])item.id=decode(item.id);
   const salt=new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('passwordless-login')));globalThis.testSalt=salt;
   options.extensions={prf:{eval:{first:salt}}};
   const credential=await navigator.credentials.create({publicKey:options});
   const prf=credential.getClientExtensionResults().prf;
   globalThis.testPrf=prf.results.first;
   const clientData=JSON.parse(new TextDecoder().decode(credential.response.clientDataJSON));
   globalThis.testCredential=credential;
   globalThis.testCreateRequest={deviceResponse:{id:credential.id,rawId:b64(credential.rawId),type:credential.type,response:{attestationObject:b64(credential.response.attestationObject),clientDataJson:b64(credential.response.clientDataJSON)}},token:response.token,name:'E2E Test Passkey',supportsPrf:true};
   return {enabled:prf.enabled,prfBytes:prf.results.first.byteLength,origin:clientData.origin};
  })()`);
  assert.equal(created.enabled,true);assert.equal(created.prfBytes,32);assert.equal(created.origin,base);
  const stored=await evaluate(String.raw`(async()=>{
   const b64=testEncode;
   const hkdf=async(info)=>{const key=await crypto.subtle.importKey('raw',testPrf,{name:'HMAC',hash:'SHA-256'},false,['sign']);const result=await crypto.subtle.sign('HMAC',key,new Uint8Array([...new TextEncoder().encode(info),1]));return new Uint8Array(result);};
   const enc=await hkdf('enc'),mac=await hkdf('mac');globalThis.testPrfKey={enc,mac};
   const userKey=crypto.getRandomValues(new Uint8Array(64));globalThis.testUserKey=userKey;
   const pair=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-1'},true,['encrypt','decrypt']);
   const privateBytes=await crypto.subtle.exportKey('pkcs8',pair.privateKey),publicBytes=await crypto.subtle.exportKey('spki',pair.publicKey);
   const standard=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
   const wrap=async(value,e,m)=>{const iv=crypto.getRandomValues(new Uint8Array(16)),k=await crypto.subtle.importKey('raw',e,'AES-CBC',false,['encrypt']);const data=new Uint8Array(await crypto.subtle.encrypt({name:'AES-CBC',iv},k,value));const mk=await crypto.subtle.importKey('raw',m,{name:'HMAC',hash:'SHA-256'},false,['sign']);const tag=await crypto.subtle.sign('HMAC',mk,new Uint8Array([...iv,...data]));return '2.'+standard(iv)+'|'+standard(data)+'|'+standard(tag);};
   const encryptedPrivateKey=await wrap(privateBytes,enc,mac);
   const encryptedPublicKey=await wrap(publicBytes,userKey.slice(0,32),userKey.slice(32));
   const encryptedUserKey='4.'+standard(await crypto.subtle.encrypt('RSA-OAEP',pair.publicKey,userKey));
   const result=await callApi('POST','/api/webauthn',{...testCreateRequest,encryptedPrivateKey,encryptedPublicKey,encryptedUserKey});
   const sync=await callApi('GET','/api/sync');globalThis.testStored=result;globalThis.testSync=sync;
   return {prfStatus:result.prfStatus,options:sync.userDecryption.webAuthnPrfOptions.length,credentialMatches:sync.userDecryption.webAuthnPrfOptions[0].credentialId===testCredential.id};
  })()`);
  assert.equal(stored.prfStatus,0);assert.equal(stored.options,1);assert.equal(stored.credentialMatches,true);
  const login=await evaluate(String.raw`(async()=>{
   const options=await fetch('/identity/accounts/webauthn/assertion-options').then(r=>r.json());
   const request=options.options;request.challenge=testDecode(request.challenge);for(const item of request.allowCredentials||[])item.id=testDecode(item.id);request.extensions={prf:{eval:{first:testSalt}}};
   const credential=await navigator.credentials.get({publicKey:request});
   const samePrf=testEncode(credential.getClientExtensionResults().prf.results.first)===testEncode(testPrf);
   const deviceResponse={id:credential.id,rawId:testEncode(credential.rawId),type:credential.type,response:{authenticatorData:testEncode(credential.response.authenticatorData),clientDataJson:testEncode(credential.response.clientDataJSON),signature:testEncode(credential.response.signature),userHandle:testEncode(credential.response.userHandle)},extensions:{}};
   const form=new URLSearchParams({grant_type:'webauthn',scope:'api offline_access',client_id:'browser',token:options.token,deviceResponse:JSON.stringify(deviceResponse),deviceIdentifier:testAuth.deviceId,deviceName:'Roxy E2E',deviceType:'2'});
   const send=()=>fetch('/identity/connect/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','Bitwarden-Client-Version':'2026.11.0'},body:form});
   const response=await send(),data=await response.json();if(!response.ok)throw new Error(response.status+':'+JSON.stringify(data));
   const replay=await send();globalThis.testLogin=data;
   const prfOption=data.UserDecryptionOptions.WebAuthnPrfOption;
   const decode=value=>Uint8Array.from(atob(value),x=>x.charCodeAt(0));
   const [iv,dataBytes,tag]=prfOption.EncryptedPrivateKey.slice(2).split('|').map(decode);
   const macKey=await crypto.subtle.importKey('raw',testPrfKey.mac,{name:'HMAC',hash:'SHA-256'},false,['verify']);
   const macValid=await crypto.subtle.verify('HMAC',macKey,tag,new Uint8Array([...iv,...dataBytes]));
   const aes=await crypto.subtle.importKey('raw',testPrfKey.enc,'AES-CBC',false,['decrypt']);
   const privateBytes=await crypto.subtle.decrypt({name:'AES-CBC',iv},aes,dataBytes);
   const rsa=await crypto.subtle.importKey('pkcs8',privateBytes,{name:'RSA-OAEP',hash:'SHA-1'},false,['decrypt']);
   const userKey=await crypto.subtle.decrypt('RSA-OAEP',rsa,decode(prfOption.EncryptedUserKey.slice(2)));
   return {samePrf,macValid,userKeyMatches:testEncode(userKey)===testEncode(testUserKey),loginHasToken:!!data.access_token,replayRejected:!replay.ok,credentialMatches:prfOption.CredentialId===testCredential.id};
  })()`);
  for(const [key,value]of Object.entries(login))assert.equal(value,true,key);
  console.log(JSON.stringify({registration:created,storage:stored,loginAndUnlock:login},null,2));
  await command('WebAuthn.removeVirtualAuthenticator',{authenticatorId});
 }finally{ws.close();}
}
main().catch(error=>{console.error(error);process.exitCode=1;});
