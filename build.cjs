// Import the directly paired subset of Autoconsent. Upstream files are read as JSON only.
const fs=require("node:fs");
const path=require("node:path");
const {publish,authenticate}=require("./delivery.cjs");
const {execFileSync}=require("node:child_process");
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
function build(upstream,dest,key,adapters,rules){
  const siteRules=entries(upstream);
  if(!siteRules.length)throw Error("Upstream returned no eligible rules");
  siteRules.push(...read(path.join(__dirname,"site-rules.json")));
  const reported=path.join(__dirname,"reported-rules.json");
  if(fs.existsSync(reported))siteRules.push(...read(reported));
  const commit=execFileSync("git",["-C",upstream,"rev-parse","HEAD"],{encoding:"utf8"}).trim();
  const envelope=fs.existsSync(dest)?read(dest):null;
  let old=null;
  if(envelope){
    authenticate(envelope,key);
    old=KeptPatch.validate(JSON.parse(envelope.payload),rules);
  }
  if(old && JSON.stringify([old.entries,old.adapters])===JSON.stringify([siteRules,adapters]))
    return publish(dest,key,envelope,old);
  const patch={schema:1,revision:(old?.revision||0)+1,upstream:commit,entries:siteRules,adapters};
  KeptPatch.validate(patch,rules);
  return publish(dest,key,envelope,patch);
}
function publishReported(dest,key,rules,reported) {
  const envelope=read(dest);
  authenticate(envelope,key);
  const previous=KeptPatch.validate(JSON.parse(envelope.payload),rules);
  const entries=previous.entries.filter(entry=>entry.source!=="reported-consent").concat(reported);
  if(JSON.stringify(entries)===JSON.stringify(previous.entries))return false;
  const next={...previous,revision:previous.revision+1,entries};
  KeptPatch.validate(next,rules);
  return publish(dest,key,envelope,next);
}
if(require.main===module){
  const [upstream,dest]=process.argv.slice(2);
  const key=process.env.KEPT_SIGNING_KEY || fs.readFileSync(process.env.KEPT_SIGNING_KEY_FILE);
  const adapters=read(path.join(__dirname,"adapters.json")), rules=read(fs.existsSync(path.join(__dirname,"adapter-slots.json"))?path.join(__dirname,"adapter-slots.json"):path.join(__dirname,"../extension/data/rules.json"));
  const changed=upstream==="--reports-only"
    ? publishReported(dest,key,rules,read(path.join(__dirname,"reported-rules.json")))
    : build(upstream,dest,key,adapters,rules);
  console.log(changed?"Signed updated rules":"No rule changes");
}
module.exports={entries,build,publishReported};
