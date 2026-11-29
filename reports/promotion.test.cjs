const fs=require('node:fs'),crypto=require('node:crypto'),os=require('node:os'),path=require('node:path');
const {test}=require('node:test'),assert=require('node:assert/strict');
const {prepare}=require('./promote.cjs'),{publish,authenticate}=require('../delivery.cjs');
const {publishVerified,withdrawLegacy}=require('../build.cjs');
const {rawSignature}=require('../kms.cjs');
const parts={root:{attr:'id',value:'cookie-consent'},minimum:{attr:'id',tag:'button',value:'reject-cookies'},all:{attr:'id',tag:'button',value:'accept-cookies'}};
const evidence={state:'verified',reason:'paired-controls-and-persisted-minimum',parts,minimumLabel:'reject all cookies',
  allLabel:'accept all cookies',receipts:['CookieYes'],route:'https://example.org/path',verifiedMode:'minimum'};
const row={id:1,host:'example.org',evidence};
const read=file=>JSON.parse(fs.readFileSync(file));
test('authenticated bootstrap, scoped promotion and withdrawal preserve the legacy channel',t=>{
  const rows=process.env.KEPT_FIXTURE_INPUT ? JSON.parse(fs.readFileSync(0,'utf8')) : [row];
  const entry=prepare(rows,[]).rules[0];
  assert.deepEqual(entry.scope,{pathMatch:'exact',verifiedModes:['minimum'],receiptReader:'cookieyes'});
  const {scope,...legacy}=entry;
  assert.equal(KeptPatch.validEntry(entry,1),false);
  const patch={schema:1,revision:4,upstream:'a'.repeat(40),entries:[{...legacy,source:'historical'}],adapters:{}};
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'kept-withdrawal-'));t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
  const file=path.join(tmp,'scoped/snapshot.json'), old=path.join(tmp,'legacy/patch-v1.json');
  const root=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}), online=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const signer={publicKey:online.publicKey,sign:payload=>rawSignature(crypto.sign('sha256',Buffer.from(payload),online.privateKey))};
  publish(old,root.privateKey,null,patch);
  const bootstrap={publicKey:root.publicKey,envelope:read(old)};
  assert.throws(()=>publishVerified(file,signer,[],[],[],{...bootstrap,publicKey:online.publicKey}),/signature/);
  assert.equal(publishVerified(file,signer,[],rows,[],bootstrap).revision,5);
  const first=read(file);authenticate(first,online.publicKey);
  assert.deepEqual(publishVerified(file,signer,[],rows),{changed:false,ids:[1],held:[],revision:5});
  const withdrawal={source:entry.source,host:entry.host,path:entry.path,reason:'Observed consent flow changed'};
  assert.deepEqual(publishVerified(file,signer,[],rows,[withdrawal]),{changed:true,ids:[],held:[1],revision:6});
  assert.deepEqual(read(old),bootstrap.envelope);
  const diff=read(path.join(tmp,'scoped/v2/diffs/6.json'));authenticate(diff,online.publicKey);
  assert.equal(JSON.stringify(KeptDiff.apply(JSON.parse(first.payload),JSON.parse(diff.payload))),read(file).payload);
  assert.deepEqual(JSON.parse(read(file).payload).entries,patch.entries);
  assert.ok(withdrawLegacy(old,root.privateKey,[],[{...withdrawal,source:'historical'}]));
  const oldDiff=read(path.join(tmp,'legacy/v2/diffs/5.json'));authenticate(oldDiff,root.publicKey);
  assert.deepEqual(KeptDiff.apply(patch,JSON.parse(oldDiff.payload)).entries,[]);
  assert.equal(JSON.parse(read(old).payload).schema,1);
});
test('hold ambiguous and out-of-scope reports while processing valid rows',()=>{
  for(const change of [{state:'review'},{route:null},{route:'https://other.org/'},{route:'https://example.org/?q=x'},
    {receipts:[]},{verifiedMode:'all'},{minimumLabel:'continue'},{parts:{...parts,minimum:{attr:'id',tag:'button',value:'invalid, button'}}}]){
    const result=prepare([{...row,id:2,evidence:{...evidence,...change}},row],[]);
    assert.deepEqual(result.ids,[1]);assert.deepEqual(result.held,[2]);
  }
  assert.throws(()=>prepare([],[],[{source:'x',host:'example.org',path:'/',reason:''}]),/withdrawal/);
});
