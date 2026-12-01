'use strict';
const crypto=require('node:crypto');
const {authenticate}=require('./delivery.cjs');
// Only the offline root can authorize unscoped records. The online key can retain or remove them.
function delegation(channel,publicKey,baseline){
  authenticate(baseline,crypto.createPublicKey({key:channel.publicKey,format:'jwk'}));
  const patch=JSON.parse(baseline.payload);
  if(patch.schema!==1)throw Error('Expected signed legacy baseline');
  const hash=value=>crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');
  return {kind:'kept-scoped-signer-v1',url:channel.scopedUrl,publicKey,
    legacyEntries:patch.entries.map(hash),legacyAdapters:hash(patch.adapters)};
}
function publicationKey(pem,certificate,channel) {
  const root=crypto.createPublicKey({key:channel.publicKey,format:'jwk'});
  authenticate(certificate,root);
  const policy=JSON.parse(certificate.payload);
  if(policy.kind!=='kept-scoped-signer-v1' || policy.url!==channel.scopedUrl || policy.publicKey?.d ||
     policy.publicKey?.kty!=='EC' || policy.publicKey.crv!=='P-256')throw Error('Invalid scoped signer delegation');
  const expected=crypto.createPublicKey({key:policy.publicKey,format:'jwk'});
  if(expected.equals(root))throw Error('The legacy root cannot be the publishing key');
  if(!pem)throw Error('Missing scoped signing key');
  const key=crypto.createPrivateKey(pem);
  if(!crypto.createPublicKey(key).equals(expected))throw Error('Signing key differs from the reviewed delegation');
  return key;
}
module.exports={delegation,publicationKey};
