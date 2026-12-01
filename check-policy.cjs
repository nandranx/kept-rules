// Run in the public feed checkout. A reviewed withdrawal must also reach clients on the legacy channel.
'use strict';
const fs=require('node:fs'),crypto=require('node:crypto');
require('./legacy-channel.js');
const {authenticate}=require('./delivery.cjs'),{prepare}=require('./reports/promote.cjs');
const key=crypto.createPublicKey({key:KeptChannel.publicKey,format:'jwk'});
const read=file=>JSON.parse(fs.readFileSync(file));
const envelope=read('patch-v1.json'),head=read('v2/head.json');
authenticate(envelope,key);authenticate(head,key);
const patch=KeptPatch.validate(JSON.parse(envelope.payload),read('adapter-slots.json')),pointer=JSON.parse(head.payload);
if(patch.schema!==1 || pointer.kind!=='kept-head-v2' || patch.revision!==pointer.revision ||
   crypto.createHash('sha256').update(envelope.payload).digest('hex')!==pointer.sha256)
  throw Error('Legacy feed head differs from the snapshot');
if(prepare([],patch.entries,read('withdrawals.json')).rules.length!==patch.entries.length)
  throw Error('Include a signed removal for legacy clients in this withdrawal');
if(fs.existsSync('scoped-signer.json')){
  const cert=read('scoped-signer.json');authenticate(cert,key);
  const data=JSON.parse(cert.payload);
  if(data.url!==KeptChannel.scopedUrl || data.kind!=='kept-scoped-signer-v1' || data.publicKey?.crv!=='P-256' ||
    !Array.isArray(data.legacyEntries) || !data.legacyAdapters)throw Error('Invalid signer delegation');
}
