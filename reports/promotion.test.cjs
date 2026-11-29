const fs=require('node:fs'),crypto=require('node:crypto'),os=require('node:os'),path=require('node:path');
const {test}=require('node:test'),assert=require('node:assert/strict');
const {prepare}=require('./promote.cjs'),{publish,authenticate}=require('../delivery.cjs');
const {publishVerified}=require('../build.cjs');
const parts={root:{attr:'id',value:'cookie-consent'},minimum:{attr:'id',tag:'button',value:'reject-cookies'},all:{attr:'id',tag:'button',value:'accept-cookies'}};
const evidence={state:'verified',reason:'paired-controls-and-persisted-minimum',parts,minimumLabel:'reject all cookies',allLabel:'accept all cookies',receipts:['CookieYes']};
const row={id:1,host:'example.org',evidence};
test('publish a verified report as a signed, reconstructible diff',()=>{
  const rows=process.env.KEPT_FIXTURE_INPUT ? JSON.parse(fs.readFileSync(0,'utf8')) : [row];
  const {rules,ids}=prepare(rows,[]);
  assert.deepEqual(ids,[1]);assert.deepEqual(prepare(rows,rules).rules,rules);
  const patch={schema:1,revision:1,upstream:'a'.repeat(40),entries:[{...rules[0],source:'other',host:'other.example.org'}],adapters:{}};
  const next={...patch,revision:2,entries:[...patch.entries,...rules]};
  const {privateKey}=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'kept-reported-'));
  const file=path.join(tmp,'patch.json'), read=f=>JSON.parse(fs.readFileSync(f));
  try {
    publish(file,privateKey,null,patch);
    const initial=fs.readFileSync(file);
    assert.equal(publishVerified(file,privateKey,[],[]),false);
    assert.throws(()=>publishVerified(file,privateKey,[],rules));
    assert.throws(()=>publishVerified(file,privateKey,[],[{...row,evidence:{...evidence,receipts:[]}}]),/evidence/);
    assert.deepEqual(fs.readFileSync(file),initial);
    assert.equal(publishVerified(file,privateKey,[],rows),true);
    assert.equal(publishVerified(file,privateKey,[],rows),false);
    const diff=read(path.join(tmp,'v2/diffs/2.json'));
    authenticate(diff,privateKey);authenticate(read(file),privateKey);
    assert.equal(JSON.stringify(KeptDiff.apply(patch,JSON.parse(diff.payload))),JSON.stringify(next));
  } finally {fs.rmSync(tmp,{recursive:true,force:true});}
});
test('hold incomplete evidence and reject arbitrary selector input',()=>{
  for(const change of [{state:'review'},{receipts:[]},{minimumLabel:'continue'},{parts:{...parts,minimum:{attr:'id',tag:'button',value:'reject, button'}}}])
    assert.throws(()=>prepare([{...row,evidence:{...evidence,...change}}],[]));
});
