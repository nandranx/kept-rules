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
    assert.ok(build(tmp,dest,privateKey,{},[]));
    assert.equal(build(tmp,dest,privateKey,{},[]),false);
    write("first",".reject-new");fs.unlinkSync(path.join(dir,"second.json"));
    assert.ok(build(tmp,dest,privateKey,{},[]));
    const env=JSON.parse(fs.readFileSync(dest)),patch=JSON.parse(env.payload);
    assert.equal(patch.revision,2);assert.deepEqual(patch.entries.map(e=>e.minimum),[".reject-new"]);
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
