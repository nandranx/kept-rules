const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"), os=require("node:os"), path=require("node:path"), crypto=require("node:crypto");
const {execFileSync}=require("node:child_process");
const {build}=require("./build.cjs");
test("daily build reflects selector changes and removals, and preserves an unchanged revision",()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"kept-upstream-"));
  try{
    const dir=path.join(tmp,"rules/autoconsent"),sites=path.join(tmp,"tests/sites");
    for(const d of [dir,sites])fs.mkdirSync(d,{recursive:true});
    function write(id,reject) {
      const rule={name:id,detectCmp:[{exists:".notice"}],detectPopup:[{visible:".notice"}],
        optOut:[{click:reject}], optIn:[{click:".accept-all"}]};
      fs.writeFileSync(path.join(dir,id+".json"),JSON.stringify(rule));
      fs.writeFileSync(path.join(sites,id+".json"),JSON.stringify({cmp:id,tests:[{sites:["https://"+id+".example/"]}]}));
    }
    write("first",".reject");write("second",".deny");
    execFileSync("git",["init","-q",tmp]);
    execFileSync("git",["-C",tmp,"-c","user.name=Fixture","-c","user.email=fixture@example.test","commit","--allow-empty","-qm","fixture"]);
    const {privateKey,publicKey}=crypto.generateKeyPairSync("ec",{namedCurve:"prime256v1"});
    const dest=path.join(tmp,"patch.json");
    const reviewed=[...require("./site-rules.json"),...require("./reported-rules.json")];
    assert.ok(build(tmp,dest,privateKey,{},[]));
    assert.equal(build(tmp,dest,privateKey,{},[]),false);
    write("first",".reject-new");fs.unlinkSync(path.join(dir,"second.json"));
    assert.ok(build(tmp,dest,privateKey,{},[]));
    const env=JSON.parse(fs.readFileSync(dest)),patch=JSON.parse(env.payload);
    assert.equal(patch.revision,2);assert.equal(patch.entries[0].minimum,".reject-new");
    assert.deepEqual(patch.entries.slice(1),reviewed);
    assert.ok(crypto.verify("sha256",Buffer.from(env.payload),{key:publicKey,dsaEncoding:"ieee-p1363"},Buffer.from(env.signature,"base64")));
  }finally{fs.rmSync(tmp,{force:true,recursive:true});}
});

test("adapter patches preserve scope and the shipped sequence of privacy choices",()=>{
  const rule={id:"sample",root:".old",domains:["example.com"],workflow:{entry:"form",signature:".first",
    minimum:[{panel:".panel",control:".reject",labels:["Reject all"]}],all:[{panel:".panel",control:".allow"}]}};
  const updated=KeptPatch.adapt(rule,{root:".new",workflow:{minimum:[{panel:".panel",control:".refuse",labels:["Refuse all"]}]}});
  assert.equal(updated.root,".new");assert.equal(updated.workflow.minimum[0].control,".refuse");
  for(const invalid of [{domains:["other.example"]},{workflow:{minimum:[]}},{workflow:{minimum:[{panel:".panel",control:".any"}]}},{js:"alert(1)"}]){
    assert.throws(()=>KeptPatch.adapt(rule,invalid));
  }
  assert.equal(rule.root,".old");
});

test("transport preserves the legacy envelope, publishes a stable head and encodes retained runs",()=>{
  const {publish}=require("./delivery.cjs");
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"kept-diff-publisher-"));
  const read=name=>JSON.parse(fs.readFileSync(path.join(tmp,name),"utf8"));
  const patch={schema:1,revision:1,upstream:"b".repeat(40),entries:[],adapters:{sample:{root:".old"}}};
  for(const host of ["a","b","c","d"])patch.entries.push({host:host+".example",path:"/",root:".notice",minimum:".no",all:".yes",signature:".notice",source:"sample"});
  const {privateKey}=crypto.generateKeyPairSync("ec",{namedCurve:"prime256v1"});
  try{
    const dest=path.join(tmp,"patch-v1.json");
    publish(dest,privateKey,null,patch);
    const old=read("patch-v1.json"), head=read("v2/head.json");
    fs.rmSync(path.join(tmp,"v2"),{recursive:true});
    assert.ok(publish(dest,privateKey,old,patch));
    assert.deepEqual(read("v2/snapshots/1.json"),old);assert.deepEqual(read("patch-v1.json"),old);
    const migratedHead=read("v2/head.json");assert.equal(migratedHead.payload,head.payload);
    assert.equal(publish(dest,privateKey,old,patch),false);assert.deepEqual(read("v2/head.json"),migratedHead);
    const edit={...patch.entries[1],minimum:".reject-new"};
    const target={...patch,revision:2,entries:[patch.entries[2],patch.entries[3],edit],adapters:{}};
    publish(dest,privateKey,old,target);
    const diff=JSON.parse(read("v2/diffs/2.json").payload);
    assert.deepEqual(diff.entries,[[2,2],edit]);
    assert.deepEqual(KeptDiff.apply(patch,diff).entries,target.entries);
    assert.equal(JSON.stringify(KeptDiff.apply(patch,diff)),read("patch-v1.json").payload);
    assert.throws(()=>KeptDiff.apply(patch,{...diff,entries:[[0,2],[1,2]]}),/Repeated/);
    assert.throws(()=>KeptDiff.apply(patch,{...diff,entries:[[2,3]]}),/range/);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});
