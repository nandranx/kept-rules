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
function publishVerified(dest,key,rules,rows,withdrawals=[],bootstrap=null) {
  const exists=fs.existsSync(dest);
  const envelope=exists?read(dest):bootstrap?.envelope;
  if(!envelope)throw Error("Missing signed baseline");
  authenticate(envelope,exists?key:bootstrap.publicKey);
  const previous=KeptPatch.validate(JSON.parse(envelope.payload),rules);
  if(previous.schema!==(exists?2:1))throw Error("Wrong baseline schema");
  const {rules:entries,ids,held}=prepare(rows,previous.entries,withdrawals);
  const changed=!exists || JSON.stringify(entries)!==JSON.stringify(previous.entries);
  const next=changed?{...previous,schema:2,revision:previous.revision+1,entries}:previous;
  KeptPatch.validate(next,rules);
  const written=publish(dest,key,exists?envelope:null,next);
  return {changed:written,ids,held,revision:next.revision};
}
// Legacy clients can represent removals. Never place scoped additions in their feed.
function withdrawLegacy(dest,key,rules,withdrawals){
  const envelope=read(dest);
  authenticate(envelope,key);
  const previous=KeptPatch.validate(JSON.parse(envelope.payload),rules);
  if(previous.schema!==1)throw Error("Expected legacy channel");
  const {rules:entries}=prepare([],previous.entries,withdrawals);
  if(entries.length===previous.entries.length)return false;
  return publish(dest,key,envelope,{...previous,revision:previous.revision+1,entries});
}
if(require.main===module){
  const [mode,input,dest]=process.argv.slice(2);
  if(mode==="--review"){
    const changes=reviewCandidates(input,JSON.parse(read(dest).payload),read(path.join(__dirname,"adapters.json")),read(path.join(__dirname,"site-rules.json")));
    console.log(JSON.stringify({candidatesForReview:changes},null,2));
  }else if(mode==="--withdraw-legacy"){
    const key=fs.readFileSync(process.env.KEPT_OFFLINE_KEY_FILE);
    withdrawLegacy(dest,key,read(path.join(__dirname,"adapter-slots.json")),read(input));
  }else throw Error("Unknown publisher command");
}
module.exports={entries,reviewCandidates,publishVerified,withdrawLegacy};
