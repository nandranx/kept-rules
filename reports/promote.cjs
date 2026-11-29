'use strict';
const fs=require('node:fs'), path=require('node:path');
const p=require('./patterns.js');
require(fs.existsSync(path.join(__dirname,'../patch-format.js'))?'../patch-format.js':'../../extension/patch-format.js');
const readers=new Set(['CookieYes','Cookiebot','Complianz','OneTrust']);

function prepare(rows,existing) {
  const rules=new Map(existing.map(r=>[r.host,r])), ids=[];
  for(const {id,host,evidence} of rows) {
    if(!Number.isSafeInteger(id) || id<=0 || evidence?.state!=='verified' ||
       evidence.reason!=='paired-controls-and-persisted-minimum' || !p.negative.includes(evidence.minimumLabel) ||
       !p.positive.includes(evidence.allLabel) || !Array.isArray(evidence.receipts) || !evidence.receipts.length ||
       !evidence.receipts.every(name=>readers.has(name))) throw Error('Invalid verification evidence');
    const rule=p.build(host,evidence.parts);
    if(!rule || !KeptPatch.validEntry(rule))throw Error('Invalid verified rule');
    rules.set(host,rule);ids.push(id);
  }
  return {rules:[...rules.values()].sort((a,b)=>a.host.localeCompare(b.host)),ids};
}
module.exports={prepare};
if(require.main===module){
  const [action,file,target]=process.argv.slice(2),read=f=>JSON.parse(fs.readFileSync(f));
  if(action==='prepare'){
    const previous=JSON.parse(read('patch-v1.json').payload);
    const {rules,ids}=prepare(read(file),previous.entries.filter(r=>r.source==='reported-consent'));
    fs.writeFileSync('reported-rules.json',JSON.stringify(rules,null,2)+'\n');
    fs.writeFileSync(target,JSON.stringify({ids}));
    console.log(ids.length ? 'true' : 'false');
  } else if(action==='receipt'){
    const ack=read(file), patch=JSON.parse(read('patch-v1.json').payload);
    for(const rule of read('reported-rules.json'))if(!patch.entries.some(r=>JSON.stringify(r)===JSON.stringify(rule)))throw Error('Published snapshot lacks a verified rule');
    fs.writeFileSync(file,JSON.stringify({...ack,revision:patch.revision}));
  } else throw Error('Unknown operation');
}
