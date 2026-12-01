'use strict';
const patterns=require('./patterns.js');
const fs=require('node:fs'),path=require('node:path');
require(fs.existsSync(path.join(__dirname,'../patch-format.js'))?'../patch-format.js':'../../extension/patch-format.js');
const readerIds={CookieYes:'cookieyes',Cookiebot:'cookiebot',Complianz:'complianz',OneTrust:'onetrust'};
const identity=rule=>JSON.stringify([rule.source,rule.host,rule.path]);

function prepare(rows,existing,withdrawals=[]) {
  const removed=new Set();
  for(const rule of withdrawals){
    if(typeof rule.reason!=='string' || !rule.reason.trim() || !KeptPatch.exactPath(rule.path) ||
       !KeptPatch.validEntry({source:rule.source,host:rule.host,path:rule.path,root:'.notice',signature:'.notice',minimum:'.reject',all:'.accept'}))
      throw Error('Invalid withdrawal identity or reason');
    removed.add(identity(rule));
  }
  const rules=new Map(existing.filter(rule=>!removed.has(identity(rule))).map(rule=>[identity(rule),rule]));
  const ids=[],held=[];
  for(const {id,host,evidence} of rows){
    if(!Number.isSafeInteger(id) || id<=0)throw Error('Invalid queue identity');
    if(evidence?.state!=='verified' || evidence.reason!=='paired-controls-and-persisted-minimum' ||
       !patterns.negative.includes(evidence.minimumLabel) || !patterns.positive.includes(evidence.allLabel) ||
       evidence.receipts?.length!==1 || !Object.hasOwn(readerIds,evidence.receipts[0]) ||
       !URL.canParse(evidence.route) || evidence.verifiedMode!=='minimum'){held.push(id);continue;}
    const url=new URL(evidence.route), selectors=patterns.build(host,evidence.parts);
    if(url.origin!=='https://'+host || url.href!==url.origin+url.pathname || !KeptPatch.exactPath(url.pathname) ||
       !selectors){held.push(id);continue;}
    const rule={...selectors,path:url.pathname,scope:{pathMatch:'exact',verifiedModes:['minimum'],receiptReader:readerIds[evidence.receipts[0]]}};
    if(!KeptPatch.validEntry(rule,2)){held.push(id);continue;}
    if(removed.has(identity(rule))){held.push(id);continue;}
    rules.set(identity(rule),rule);
    ids.push(id);
  }
  return {rules:[...rules.values()],ids,held};
}
module.exports={prepare};
