'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { stripTypeScriptTypes } = require('node:module');
const WEB = ['index.html','manifest.webmanifest','icon-192.png','icon-512.png','apple-touch-icon.png'];
const PROJECT = 'rlztzgrtembshxlykpcl';
function checkSecrets(s, label) {
  // This is a limited guard, not a complete secret scanner. Public Supabase keys are allowed.
  if (/\bsb_secret_[A-Za-z0-9_-]{10,}|\bsbp_[a-f0-9]{20,}|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:ghp_|github_pat_|gho_)[A-Za-z0-9_]{20,}/i.test(s)) throw Error(`${label}: possible private credential; refusing to publish.`);
  for (const m of s.matchAll(/\beyJ[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+/g)) {
    try { if (JSON.parse(Buffer.from(m[1],'base64url')).role === 'service_role') throw Error('SERVICE_ROLE'); }
    catch(e) { if(e.message==='SERVICE_ROLE') throw Error(`${label}: service-role credential; refusing to publish.`); }
  }
}
function versionOf(html) {
  const m=html.match(/<title>\s*PantryPilot\s+(\d+(?:\.\d+){1,3})\b/i);
  if (!m) throw Error('Could not identify PantryPilot version in the HTML title.');
  return m[1];
}
function validateWeb(files) {
  for (const name of WEB) if (!Buffer.isBuffer(files[name]) || !files[name].length) throw Error(`Missing release asset: ${name}`);
  const html=files['index.html'].toString('utf8');
  const version=versionOf(html);
  if (!html.includes('pantrypilot-v1')) throw Error('Existing local-storage key not found. A storage migration needs separate review.');
  checkSecrets(html,'index.html');
  let count=0;
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    const attrs=m[1];
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const type=attrs.match(/\btype\s*=\s*["']([^"']+)["']/i)?.[1];
    if (type && !/^(?:text\/javascript|application\/javascript)$/i.test(type)) {
      if (type==='module') throw Error('Module scripts need a separate validation update.');
      continue;
    }
    new vm.Script(m[2],{filename:`index.html:inline-${++count}`});
  }
  if(!count) throw Error('No inline application JavaScript found.');
  const manifest=JSON.parse(files['manifest.webmanifest'].toString('utf8'));
  if(manifest.name!=='PantryPilot' || manifest.start_url!=='./' || manifest.scope!=='./' || manifest.id!=='./') throw Error('Manifest identity or scope changed; review before deployment.');
  for(const name of ['icon-192.png','icon-512.png','apple-touch-icon.png']) {
    const b=files[name];
    if(b.length<24 || b.subarray(0,8).toString('hex')!=='89504e470d0a1a0a' || b.toString('ascii',12,16)!=='IHDR') throw Error(`${name}: invalid PNG.`);
    const expected=name==='icon-192.png'?192:name==='icon-512.png'?512:180;
    if(b.readUInt32BE(16)!==expected||b.readUInt32BE(20)!==expected) throw Error(`${name}: expected ${expected}x${expected} PNG.`);
  }
  for(const icon of manifest.icons||[]) if(!WEB.includes(icon.src)) throw Error('Manifest references an unexpected icon: '+icon.src);
  return {version,scripts:count};
}
function validateReader(buf) {
  if(!Buffer.isBuffer(buf)||!buf.length) throw Error('Empty recipe-reader source.');
  const ts=buf.toString('utf8'); checkSecrets(ts,'recipe-reader.ts');
  if(!ts.includes('Deno.serve')||!ts.includes('/auth/v1/user')) throw Error('Recipe reader is missing expected entry point or Auth verification reference. Manual review required.');
  if(typeof stripTypeScriptTypes!=='function') throw Error('Use Node.js 22.16+ (or current LTS) for TypeScript syntax validation.');
  new vm.Script(stripTypeScriptTypes(ts,{mode:'strip'}),{filename:'recipe-reader.ts'});
}
function validateDirectory(dir) {
  const files=Object.fromEntries(WEB.map(n=>[n,fs.readFileSync(path.join(dir,n))]));
  const info=validateWeb(files);
  const reader=path.join(dir,'supabase','functions','recipe-reader','index.ts');
  if(fs.existsSync(reader)) validateReader(fs.readFileSync(reader));
  console.log(`PantryPilot ${info.version}: ${info.scripts} inline script(s), manifest, icons${fs.existsSync(reader)?', reader syntax':''} passed.`);
  return info;
}
module.exports={WEB,PROJECT,validateWeb,validateReader,validateDirectory,versionOf};
if(require.main===module){try{validateDirectory(path.resolve(process.argv[2]||'.'));}catch(e){console.error(e.message);process.exitCode=1;}}
