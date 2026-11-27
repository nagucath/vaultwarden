const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');

const code=fs.readFileSync(path.join(__dirname,'../extension/roxy-passkey-background.js'),'utf8');
const origin='https://vault.example.invalid';
const observable=value=>({subscribe({next}){next(value);return {unsubscribe(){}}}});
function environment(){
 let listener;
 const requests=[];
 class Key {constructor(bytes){this.bytes=bytes}toEncoded(){return this.bytes}}
 const key=new Key(new Uint8Array(64).fill(1));
 const enc=value=>({toJSON:()=>value});
 const app={
  accountService:{activeAccount$:observable({id:'user-a',email:'owner@example.invalid'})},
  environmentService:{getEnvironment$:()=>observable({getWebVaultUrl:()=>origin})},
  keyService:{userKey$:()=>observable(key)},
  cryptoFunctionService:{hkdfExpand:async()=>new Uint8Array(32),rsaGenerateKeyPair:async()=>[new Uint8Array(8),new Uint8Array(8)]},
  encryptService:{wrapDecapsulationKey:async()=>enc('2.private'),wrapEncapsulationKey:async()=>enc('2.public'),encapsulateKeyUnsigned:async()=>enc('4.user'),unwrapDecapsulationKey:async()=>new Uint8Array(8),decapsulateKeyUnsigned:async()=>key},
  apiService:{async send(method,url,body){requests.push({method,url,body});return method==='GET'?{data:[{id:'key-a',name:'Passkey',prfStatus:0,encryptedPrivateKey:'PRIVATE_DO_NOT_EXPOSE'}]}:{prfStatus:0}}},
  syncService:{fullSync:async()=>false},
 };
 const context={globalThis:null,URL,Date,Promise,setTimeout,Uint8Array,TextDecoder,atob,bitwardenMain:{ossMain:app},ROXY_PASSKEY_TRUSTED_ORIGIN:origin,chrome:{runtime:{onMessage:{addListener:fn=>listener=fn,removeListener(){}}}}};
 context.globalThis=context;
 vm.runInNewContext(code,context);
 const call=(action,payload={},sender={url:origin+'/passkey-unlock-setup',frameId:0})=>new Promise(resolve=>listener({type:'roxy-passkey-prf',action,payload},sender,resolve));
 return {call,context,requests};
}

test('only exact setup origin and top-level frame can access metadata',async()=>{
 const {call,requests}=environment();
 assert.equal((await call('list',{}, {url:'https://other.example/passkey-unlock-setup',frameId:0})).ok,false);
 assert.equal((await call('list',{}, {url:origin+'/passkey-unlock-setup',frameId:1})).ok,false);
 assert.equal(requests.length,0);
 const allowed=await call('list');
 assert.equal(allowed.ok,true);
 assert.equal(JSON.stringify(allowed).includes('PRIVATE_DO_NOT_EXPOSE'),false);
});

test('renewing a challenge preserves the matching token for an in-flight registration',async()=>{
 const {call,context,requests}=environment();
 context.__roxyPasskeyEnrollment={userId:'user-a',expiresAt:Date.now()+60000,options:{challenge:'new'},token:'new-token'};
 context.__roxyPasskeyPreviousEnrollments=[{userId:'user-a',expiresAt:Date.now()+60000,options:{challenge:'old'},token:'old-token'}];
 const response=await call('register',{
  deviceResponse:{id:'credential-a',response:{clientDataJson:Buffer.from(JSON.stringify({challenge:'old'})).toString('base64url')}},
  prfOutput:Buffer.alloc(32).toString('base64url'),
 });
 assert.equal(response.ok,true);
 assert.equal(response.result.prfStatus,0);
 const request=requests.find(request=>request.method==='POST');
 assert.equal(request.body.token,'old-token');
 assert.equal(request.body.encryptedPrivateKey,'2.private');
 assert.equal(request.body.encryptedUserKey,'4.user');
 assert.equal(request.body.prfOutput,undefined);
 assert.equal(context.__roxyPasskeyEnrollment,null);
});

test('an unknown challenge cannot submit a credential',async()=>{
 const {call,context,requests}=environment();
 context.__roxyPasskeyEnrollment={userId:'user-a',expiresAt:Date.now()+60000,options:{challenge:'expected'},token:'token'};
 const response=await call('register',{
  deviceResponse:{id:'credential-a',response:{clientDataJson:Buffer.from(JSON.stringify({challenge:'different'})).toString('base64url')}},
  prfOutput:Buffer.alloc(32).toString('base64url'),
 });
 assert.equal(response.ok,false);
 assert.equal(requests.length,0);
});
