// This process executes reviewed code. The separate output checkout holds data only.
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {publishVerified}=require('./build.cjs');
const {publicationKey}=require('./delegation.cjs');
require('./legacy-channel.js');
const read=file=>JSON.parse(fs.readFileSync(file,'utf8'));
const [output,reportFile,receiptFile]=process.argv.slice(2);
const legacyKey=crypto.createPublicKey({key:KeptChannel.publicKey,format:'jwk'});
const cert=read(path.join(__dirname,'scoped-signer.json'));
const signer=publicationKey(process.env.KEPT_SCOPED_SIGNING_KEY,cert,KeptChannel);
delete process.env.KEPT_SCOPED_SIGNING_KEY;
const outputCert=path.join(output,'signer.json');
if(fs.existsSync(outputCert)!==fs.existsSync(path.join(output,'snapshot.json')))throw Error('Incomplete scoped feed');
if(fs.existsSync(outputCert) && JSON.stringify(read(outputCert))!==JSON.stringify(cert))throw Error('Unexpected existing signer');
const result=publishVerified(path.join(output,'snapshot.json'),signer,read(path.join(__dirname,'adapter-slots.json')),read(reportFile),
  read(path.join(__dirname,'withdrawals.json')),{envelope:read(path.join(__dirname,'patch-v1.json')),publicKey:legacyKey});
fs.writeFileSync(outputCert,JSON.stringify(cert)+'\n');
fs.writeFileSync(receiptFile,JSON.stringify(result));
