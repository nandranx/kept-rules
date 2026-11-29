const {test}=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"), os=require("node:os"), path=require("node:path"), crypto=require("node:crypto");
const {execFileSync}=require("node:child_process");
const {entries,reviewCandidates}=require("./build.cjs");
test("daily upstream and adapter changes produce an unsigned review only",()=>{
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
    const previous={schema:1,revision:1,upstream:"a".repeat(40),entries:entries(tmp),adapters:{}};
    const dest=path.join(tmp,"patch-v1.json"), original=JSON.stringify({payload:JSON.stringify(previous)});
    fs.writeFileSync(dest,original);
    assert.deepEqual(reviewCandidates(tmp,previous,{},[]),[]);
    write("first",".reject-new");write("third",".reject");fs.unlinkSync(path.join(dir,"second.json"));
    assert.deepEqual(reviewCandidates(tmp,previous,{sample:{root:".new"}},[]).map(c=>c.kind),["changed","new","withdrawn","adapter"]);
    const output=execFileSync(process.execPath,[path.join(__dirname,"build.cjs"),"--review",tmp,dest],{encoding:"utf8"});
    assert.ok(JSON.parse(output).candidatesForReview.some(c=>c.host==="first.example"));
    assert.equal(fs.readFileSync(dest,"utf8"),original);
    assert.equal(fs.existsSync(path.join(tmp,"v2")),false);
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

test('the production KMS adapter signs digests, verifies the returned signature and rejects a mismatched key',t=>{
  const {kmsSigner}=require('./kms.cjs');
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'kept-kms-'));
  t.after(()=>fs.rmSync(tmp,{force:true,recursive:true}));
  const pair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const arn='arn:aws:kms:us-west-1:000000000000:key/test';
  const file=path.join(tmp,'aws');
  const publicData=pair.publicKey.export({type:'spki',format:'der'}).toString('base64');
  const key=path.join(tmp,'test.pem');
  fs.writeFileSync(key,pair.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  fs.writeFileSync(file,[
    '#!/usr/bin/env node',
    "const {execFileSync}=require('node:child_process');",
    'const args=process.argv.slice(2), value=k=>args[args.indexOf(k)+1];',
    'const arn='+JSON.stringify(arn)+';',
    'let result;',
    'if(args[1]==="describe-key")result={KeyMetadata:{Arn:arn,Origin:"AWS_KMS",KeySpec:"ECC_NIST_P256",KeyUsage:"SIGN_VERIFY",KeyState:"Enabled"}};',
    'else if(args[1]==="get-public-key")result={PublicKey:'+JSON.stringify(publicData)+'};',
    'else if(args[1]==="sign" && value("--key-id")===arn && value("--signing-algorithm")==="ECDSA_SHA_256" && value("--message-type")==="DIGEST"){',
    ' const digest=Buffer.from(value("--message"),"base64");if(digest.length!==32)process.exit(1);',
    ' result={KeyId:arn,Signature:execFileSync("openssl",["pkeyutl","-sign","-inkey",'+JSON.stringify(key)+'],{input:digest}).toString("base64")};',
    '}else process.exit(1);',
    'console.log(JSON.stringify(result));'
  ].join('\n'),{mode:0o700});
  const oldPath=process.env.PATH;process.env.PATH=tmp+path.delimiter+oldPath;
  try{
    const signer=kmsSigner(arn),payload='Kept publisher fixture';
    assert.ok(crypto.verify('sha256',Buffer.from(payload),{key:pair.publicKey,dsaEncoding:'ieee-p1363'},signer.sign(payload)));
    assert.throws(()=>kmsSigner(arn+'-other'),/key ARN/);
  }finally{process.env.PATH=oldPath;}
});
