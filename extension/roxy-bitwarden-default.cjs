'use strict';
// Default, authenticated Bitwarden state. Existing extension state always wins.
const fs=require('node:fs'),path=require('node:path');
const base=path.join(require('node:os').homedir(),'.roxy/vaultwarden/extension-seed');
const cache=path.join(require('node:os').homedir(),'Library/Application Support/RoxyBrowser-local/browser-cache');
const extensionRoot=path.join(cache,'RoxyExtensions/w_42071/nngceckbapebfimnlniiiahkandclblb');
const autofillBundle=path.join(extensionRoot,'popup/main.js');
const passkeyAssets=path.join(__dirname,'roxy-bitwarden-passkey');
function patchPasskeySetup(root=extensionRoot,assets=passkeyAssets,serverUrl){
 if(!fs.existsSync(root)||!fs.existsSync(assets))return false;
 const configuredUrl=serverUrl||JSON.parse(fs.readFileSync(path.join(path.dirname(base),'roxy-user-api.json'),'utf8')).server;
 const server=new URL(configuredUrl);
 if(server.protocol!=='https:')throw Error('Passkey setup requires an HTTPS server');
 const origin=server.origin;
 let changed=false;
 function write(file,content){
  if(fs.existsSync(file)&&fs.readFileSync(file,'utf8')===content)return;
  const temporary=file+'.roxy-prf-tmp';
  fs.writeFileSync(temporary,content,{mode:fs.existsSync(file)?fs.statSync(file).mode&0o777:0o600});
  fs.renameSync(temporary,file);changed=true;
 }
 for(const name of ['roxy-passkey-background.js','roxy-passkey-bridge.js','roxy-passkey-native.js']){
  const destination=name.includes('background')?path.join(root,name):path.join(root,'content',name);
  write(destination,'globalThis.ROXY_PASSKEY_TRUSTED_ORIGIN='+JSON.stringify(origin)+';\n'+fs.readFileSync(path.join(assets,name),'utf8'));
 }
 const manifestFile=path.join(root,'manifest.json');
 const manifest=JSON.parse(fs.readFileSync(manifestFile,'utf8'));
 const nativeFix={all_frames:false,matches:['https://'+server.hostname+'/*'],js:['content/roxy-passkey-native.js'],run_at:'document_start',world:'MAIN'};
 const existingNative=manifest.content_scripts.findIndex(entry=>entry.js?.includes('content/roxy-passkey-native.js'));
 if(existingNative<0||JSON.stringify(manifest.content_scripts[existingNative])!==JSON.stringify(nativeFix)){
  if(existingNative<0)manifest.content_scripts.push(nativeFix);else manifest.content_scripts[existingNative]=nativeFix;
  write(manifestFile,JSON.stringify(manifest,null,2)+'\n');
 }
 const bridge={all_frames:false,matches:['https://'+server.hostname+'/*'],js:['content/roxy-passkey-bridge.js'],run_at:'document_start'};
 const existingBridge=manifest.content_scripts.findIndex(entry=>entry.js?.includes('content/roxy-passkey-bridge.js'));
 if(existingBridge<0||JSON.stringify(manifest.content_scripts[existingBridge])!==JSON.stringify(bridge)){
  if(existingBridge<0)manifest.content_scripts.push(bridge);else manifest.content_scripts[existingBridge]=bridge;
  write(manifestFile,JSON.stringify(manifest,null,2)+'\n');
 }
 const backgroundFile=path.join(root,'background.js');
 const marker='\n// ROXY_PASSKEY_PRF_SETUP_V1\n';
 const background=fs.readFileSync(backgroundFile,'utf8').split(marker)[0];
 write(backgroundFile,background+marker+'importScripts("roxy-passkey-background.js");\n');
 return changed;
}
const upstreamSort='sortCiphersForAutofill(e,t){const i={[jy.gC.Login]:1,[jy.gC.Card]:2,[jy.gC.Identity]:3,[jy.gC.SecureNote]:4,[jy.gC.SshKey]:5},n=Zg.n.getType(e),r=Zg.n.getType(t);return i[n]<i[r]?-1:i[n]>i[r]?1:this.cipherService.sortCiphersByLastUsedThenName(e,t)}';
const usernameSort='sortCiphersForAutofill(e,t){const i={[jy.gC.Login]:1,[jy.gC.Card]:2,[jy.gC.Identity]:3,[jy.gC.SecureNote]:4,[jy.gC.SshKey]:5},n=Zg.n.getType(e),r=Zg.n.getType(t);if(i[n]<i[r])return -1;if(i[n]>i[r])return 1;if(n===jy.gC.Login){const a=(Zg.n.getLogin(e)?.username||"").trim(),s=(Zg.n.getLogin(t)?.username||"").trim();if(a!==s){if(!a)return 1;if(!s)return -1;const o=a.localeCompare(s,undefined,{sensitivity:"base"});if(o)return o}}return this.cipherService.sortCiphersByLastUsedThenName(e,t)}';
function patchAutofillSort(file=autofillBundle){
 if(!fs.existsSync(file))return false;
 const source=fs.readFileSync(file,'utf8');
 if(source.includes(usernameSort))return false;
 const count=source.split(upstreamSort).length-1;
 if(count!==1)throw Error(`Expected one Bitwarden autofill sorter, found ${count}`);
 const temporary=file+'.roxy-sort-tmp';
 fs.writeFileSync(temporary,source.replace(upstreamSort,usernameSort),{mode:fs.statSync(file).mode&0o777});
 fs.renameSync(temporary,file);
 return true;
}
function compareUsernameThenRecent(a,b,recentCompare=()=>0){
 const username=item=>(item.login?.username??item.type?.login?.username??'').trim();
 const left=username(a),right=username(b);
 if(left!==right){if(!left)return 1;if(!right)return -1;const order=left.localeCompare(right,undefined,{sensitivity:'base'});if(order)return order;}
 return recentCompare(a,b);
}
function seed(profile){
 const manifest=JSON.parse(fs.readFileSync(path.join(base,'manifest.json'),'utf8'));
 const destination=path.join(profile,'Default/Local Extension Settings',manifest.extensionId);
 if(fs.existsSync(destination))return false;
 const staging=destination+'.roxy-seed';
 fs.mkdirSync(path.dirname(destination),{recursive:true,mode:0o700});
 try{
  fs.cpSync(path.join(base,manifest.extensionId),staging,{recursive:true,errorOnExist:true,force:false});
  fs.renameSync(staging,destination);return true;
 }catch(error){fs.rmSync(staging,{recursive:true,force:true});if(error.code==='EEXIST')return false;throw error;}
}
module.exports={seed,patchAutofillSort,patchPasskeySetup,compareUsernameThenRecent,upstreamSort,usernameSort};
if(require.main===module){
 try{patchAutofillSort();}catch(error){console.error('Bitwarden autofill sort patch failed: '+error.message);}
 try{patchPasskeySetup();}catch(error){console.error('Bitwarden passkey setup patch failed: '+error.message);}
 let provisioned=0;
 function scan(){for(const name of fs.readdirSync(cache))if(/^[a-f0-9]{32}$/.test(name)&&fs.statSync(path.join(cache,name)).isDirectory())if(seed(path.join(cache,name)))provisioned++;}
 scan();console.log('Bitwarden defaults provisioned: '+provisioned);
 if(process.argv.includes('--watch')){
  fs.watch(cache,(_event,name)=>{if(name&&/^[a-f0-9]{32}$/.test(name.toString())){const p=path.join(cache,name.toString());if(fs.existsSync(p)&&fs.statSync(p).isDirectory())try{seed(p);}catch(error){console.error('Bitwarden default provisioning failed: '+error.message);}}});
  if(fs.existsSync(extensionRoot))fs.watch(extensionRoot,{recursive:true},(_event,name)=>{
   if(!name||['popup/main.js','background.js','manifest.json'].includes(name.toString()))setTimeout(()=>{try{patchAutofillSort();patchPasskeySetup();}catch(error){console.error('Bitwarden extension patch failed: '+error.message);}},100);
  });
 }
}
