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
module.exports={delegation};
