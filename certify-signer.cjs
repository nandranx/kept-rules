// Run on the offline root key custodian's machine with the reviewed public feed checkout.
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {sign,authenticate}=require('./delivery.cjs'),{delegation}=require('./delegation.cjs');
require('./legacy-channel.js');
const publicKey=crypto.createPublicKey({key:fs.readFileSync(process.argv[2]),format:'der',type:'spki'}).export({format:'jwk'});
if(publicKey.kty!=='EC'||publicKey.crv!=='P-256')throw Error('Expected a P-256 public key');
const baseline=JSON.parse(fs.readFileSync(path.join(__dirname,'patch-v1.json')));
const cert=sign(JSON.stringify(delegation(KeptChannel,publicKey,baseline)),fs.readFileSync(process.env.KEPT_OFFLINE_KEY_FILE));
authenticate(cert,crypto.createPublicKey({key:KeptChannel.publicKey,format:'jwk'}));
fs.writeFileSync('scoped-signer.json',JSON.stringify(cert)+'\n',{flag:'wx'});
