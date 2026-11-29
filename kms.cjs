'use strict';
const crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
function aws(operation,args) {
  return JSON.parse(execFileSync('aws',['kms',operation,...args,'--output','json','--no-cli-pager'],{encoding:'utf8'}));
}
// KMS returns ASN.1 DER; WebCrypto expects two unsigned 32-byte coordinates.
function rawSignature(der) {
  if(der[0]!==0x30 || der[1]!==der.length-2)throw Error('Invalid KMS signature');
  let offset=2;
  const values=[];
  for(let i=0;i<2;i++){
    if(der[offset++]!==2)throw Error('Invalid signature integer');
    const size=der[offset++], bytes=der.subarray(offset,offset+size);
    offset+=size;
    if(!size || bytes.length!==size || bytes[0]>=128 || size>33 || (size===33 && bytes[0]!==0))throw Error('Invalid signature width');
    const n=bytes[0]===0?bytes.subarray(1):bytes;
    values.push(Buffer.concat([Buffer.alloc(32-n.length),n]));
  }
  if(offset!==der.length)throw Error('Unexpected signature data');
  return Buffer.concat(values);
}
function kmsSigner(keyId){
  const args=['--key-id',keyId];
  const {KeyMetadata:m}=aws('describe-key',args);
  if(m.Arn!==keyId || m.Origin!=='AWS_KMS' || m.KeySpec!=='ECC_NIST_P256' || m.KeyUsage!=='SIGN_VERIFY' || m.KeyState!=='Enabled')
    throw Error('Expected an enabled KMS-generated P-256 signing key ARN');
  const publicKey=crypto.createPublicKey({key:Buffer.from(aws('get-public-key',args).PublicKey,'base64'),format:'der',type:'spki'});
  return {publicKey,sign(payload){
    const digest=crypto.createHash('sha256').update(payload).digest('base64');
    const result=aws('sign',[...args,'--message-type','DIGEST','--message',digest,'--signing-algorithm','ECDSA_SHA_256','--cli-binary-format','base64']);
    if(result.KeyId!==keyId)throw Error('Unexpected signer');
    const sig=rawSignature(Buffer.from(result.Signature,'base64'));
    if(!crypto.verify('sha256',Buffer.from(payload),{key:publicKey,dsaEncoding:'ieee-p1363'},sig))throw Error('KMS signature verification failed');
    return sig;
  }};
}
module.exports={kmsSigner,rawSignature};
