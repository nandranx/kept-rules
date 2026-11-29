// Feed v1 describes DOM selectors and fixed slots in the shipped engine.
globalThis.KeptPatch = (() => {
  const token = "[A-Za-z_][A-Za-z0-9_-]*";
  const value = "(?:" + token + "|'[^'\\\\\\x00-\\x1f,]*'|\"[^\"\\\\\\x00-\\x1f,]*\")";
  const attr = "\\[" + token + "(?:[~^$*|]?=" + value + ")?\\]";
  const hook = "(?:[.#]" + token + "|" + attr + ")";
  const compound = "(?:" + token + "(?:" + hook + ")*|" + hook + "+)";
  const branch = new RegExp("^" + compound + "(?:(?:\\s*>\\s*|\\s+)" + compound + ")*$");
  function selector(value) {
    return typeof value === "string" && value.split(",").every(s=>branch.test(s.trim()));
  }
  function object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }
  function keys(value,allowed) {return object(value) && Object.keys(value).every(k=>allowed.includes(k));}
  function host(value) {
    if(typeof value!=="string" || !value.includes(".") || !value.split(".").every(v=>/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(v)))return false;
    try {return new URL("https://"+value).hostname===value;}catch{return false;}
  }
  const readerIds = ["cookieyes","cookiebot","complianz","onetrust"];
  function exactPath(path) {
    if(typeof path!=="string" || !path.startsWith("/") || path.startsWith("//") || /[?#\\\s]/.test(path))return false;
    try{return new URL(path,"https://example.org").pathname===path;}catch{return false;}
  }
  function validEntry(e, schema=1) {
    if (object(e) && Object.hasOwn(e,"scope")) {
      const {scope,...legacy}=e;
      return schema===2 && e.source==="reported-consent" && exactPath(e.path) &&
        keys(scope,["pathMatch","verifiedModes","receiptReader"]) && scope.pathMatch==="exact" &&
        Array.isArray(scope.verifiedModes) && scope.verifiedModes.length===1 && scope.verifiedModes[0]==="minimum" &&
        readerIds.includes(scope.receiptReader) && validEntry(legacy);
    }
    return keys(e,["source","host","path","root","signature","minimum","all"]) &&
      typeof e.source==="string" && /^[\w.-]+$/.test(e.source) && host(e.host) &&
      typeof e.path==="string" && e.path.startsWith("/") && !/[?#\\]/.test(e.path) &&
      [e.root,e.signature,e.minimum,e.all].every(selector) && !e.root.includes(",") &&
      /[.#\[]/.test(e.root) && e.minimum!==e.all;
  }
  // Adapter identities, scopes, workflow lengths and action order are compiled into Kept.
  function adapt(rule,edit) {
    if (!object(edit))throw Error("Invalid adapter update");
    const next=structuredClone(rule);
    for(const [key,v] of Object.entries(edit)){
      if(!Object.hasOwn(rule,key))throw Error("Unknown adapter field");
      if(["root","all","minimum","manage","save","toggle","confirm","shadow","embedded","exclude"].includes(key) && selector(v))next[key]=v;
      else if(["settingsMessage","noticeMessage"].includes(key) && typeof v==="string" && /^\d+$/.test(v))next[key]=v;
      else if(key==="switches" && Array.isArray(v) && v.length===rule.switches.length && v.every(selector))next.switches=v;
      else if(key==="workflow" && keys(v,["entry","signature","minimum","all"])){
        for(const [slot,val] of Object.entries(v)){
          if(["entry","signature"].includes(slot) && selector(val))next.workflow[slot]=val;
          else if(["minimum","all"].includes(slot) && Array.isArray(val) && val.length===rule.workflow[slot].length &&
            val.every(step=>keys(step,["panel","control","labels"]) && selector(step.panel) && selector(step.control) &&
              (!Object.hasOwn(step,"labels") || (Array.isArray(step.labels) && step.labels.length && step.labels.every(s=>typeof s==="string" && s.trim())))) &&
            val.every((step,i)=>!rule.workflow[slot][i].labels || step.labels?.length))next.workflow[slot]=val;
          else throw Error("Invalid workflow slot");
        }
      } else throw Error("Invalid adapter field");
    }
    return next;
  }
  function validate(patch,rules) {
    if(!keys(patch,["schema","revision","upstream","entries","adapters"]) || ![1,2].includes(patch.schema) ||
        !Number.isSafeInteger(patch.revision) || patch.revision<1 || !/^[a-f0-9]{40}$/.test(patch.upstream) ||
        !Array.isArray(patch.entries) || !patch.entries.every(e=>validEntry(e,patch.schema)) || !object(patch.adapters))throw Error("Unsupported rule patch");
    const ids=new Set();
    for(const e of patch.entries) {
      const id=JSON.stringify([e.host,e.path,e.source]);
      if(ids.has(id))throw Error("Duplicate site rule");
      ids.add(id);
    }
    for(const [id,edit] of Object.entries(patch.adapters)){
      const rule=rules.find(r=>r.id===id);
      if(!rule)throw Error("Unknown adapter");
      adapt(rule,edit);
    }
    return patch;
  }
  return {selector,validEntry,validate,adapt,exactPath};
})();
