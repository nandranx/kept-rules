// Import the directly paired subset of Autoconsent. Upstream files are read as JSON only.
const fs=require("node:fs");
const path=require("node:path");
const {publish,authenticate}=require("./delivery.cjs");
const {prepare}=require("./reports/promote.cjs");
const schema=fs.existsSync(path.join(__dirname,"patch-format.js"))?"./patch-format.js":"../extension/patch-format.js";
require(schema);
const read=file=>JSON.parse(fs.readFileSync(file,"utf8"));
function field(steps,names,check=false){
  if(!Array.isArray(steps) || steps.length!==1 || !steps[0] || typeof steps[0]!=="object")return null;
  const s=steps[0], key=names.find(k=>Object.hasOwn(s,k));
  if(!key || !Object.keys(s).every(k=>k===key || (check && k==="check" && s[k]==="any")))return null;
  return KeptPatch.selector(s[key])?s[key]:null;
}
function entries(upstream){
  const dir=path.join(upstream,"rules/autoconsent"), found=new Map();
  for(const file of fs.readdirSync(dir).sort()){
    if(!file.endsWith(".json"))continue;
    const r=read(path.join(dir,file)), fixture=path.join(upstream,"tests/sites",file);
    if(r.runContext || r.cosmetic || r.intermediate || !fs.existsSync(fixture))continue;
    const root=field(r.detectPopup,["visible"],true), signature=field(r.detectCmp,["exists"]);
    const min=field(r.optOut,["click","waitForThenClick"]), all=field(r.optIn,["click","waitForThenClick"]);
    if(!root || !signature || !min || !all)continue;
    // Ambiguous hooks do not establish that a button rejects or accepts cookies.
    if(!/(reject|decline|refus|deny|necessary|essential|ablehn)/i.test(min) || !/(accept|allow|agree|akzept)/i.test(all))continue;
    const fixtureData=read(fixture);
    if(fixtureData.cmp!==r.name)continue;
    for(const group of fixtureData.tests){
      if(Object.entries(group.options||{}).some(([k,v])=>!["testSelfTest","testOptIn","testOptOut","expectPopupOpen"].includes(k) || (k!=="testSelfTest" && v!==true)))continue;
      for(const raw of group.sites){
        const u=new URL(raw);
        if(u.protocol!=="https:" || u.search || u.hash || u.username || u.password || u.port)continue;
        const item={source:file.slice(0,-5),host:u.hostname,path:u.pathname,root,signature,minimum:min,all};
        if(KeptPatch.validEntry(item))found.set(JSON.stringify([item.source,item.host,item.path]),item);
      }
    }
  }
  return [...found.values()];
}
// Candidate selectors are advisory. Only scanner evidence can reach the signing path.
function reviewCandidates(upstream,previous,adapters,maintained){
  const imported=entries(upstream);
  if(!imported.length)throw Error("Upstream returned no eligible rules");
  const existing=previous.entries.filter(r=>r.source!=="reported-consent");
  const key=r=>JSON.stringify([r.source,r.host,r.path]);
  const oldByKey=new Map(existing.map(r=>[key(r),r]));
  const proposed=[...imported,...maintained], proposedKeys=new Set(proposed.map(key));
  const changes=[];
  for(const rule of proposed){
    const old=oldByKey.get(key(rule));
    if(JSON.stringify(old)!==JSON.stringify(rule))
      changes.push({kind:old?"changed":"new",source:rule.source,host:rule.host,path:rule.path});
  }
  for(const old of existing)if(!proposedKeys.has(key(old)))
    changes.push({kind:"withdrawn",source:old.source,host:old.host,path:old.path});
  for(const id of new Set([...Object.keys(previous.adapters),...Object.keys(adapters)]))
    if(JSON.stringify(previous.adapters[id])!==JSON.stringify(adapters[id]))changes.push({kind:"adapter",id});
  return changes;
}
function publishVerified(dest,key,rules,rows) {
  const envelope=read(dest);
  authenticate(envelope,key);
  const previous=KeptPatch.validate(JSON.parse(envelope.payload),rules);
  const reported=previous.entries.filter(entry=>entry.source==="reported-consent");
  const verified=prepare(rows,reported);
  if(!verified.ids.length)return false;
  const updated=previous.entries.filter(entry=>entry.source!=="reported-consent").concat(verified.rules);
  if(JSON.stringify(updated)===JSON.stringify(previous.entries))return false;
  const next={...previous,revision:previous.revision+1,entries:updated};
  KeptPatch.validate(next,rules);
  return publish(dest,key,envelope,next);
}
if(require.main===module){
  const [mode,input,dest]=process.argv.slice(2);
  if(mode==="--review"){
    const changes=reviewCandidates(input,JSON.parse(read(dest).payload),read(path.join(__dirname,"adapters.json")),read(path.join(__dirname,"site-rules.json")));
    console.log(JSON.stringify({candidatesForReview:changes},null,2));
  }else if(mode==="--publish-verified"){
    const key=process.env.KEPT_SIGNING_KEY || fs.readFileSync(process.env.KEPT_SIGNING_KEY_FILE);
    const rules=read(fs.existsSync(path.join(__dirname,"adapter-slots.json"))?path.join(__dirname,"adapter-slots.json"):path.join(__dirname,"../extension/data/rules.json"));
    const changed=publishVerified(dest,key,rules,read(input));
    console.log(changed?"Signed verified rules":"No verified rule changes");
  }else throw Error("Use --review or --publish-verified");
}
module.exports={entries,reviewCandidates,publishVerified};
