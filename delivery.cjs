const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
require(fs.existsSync(path.join(__dirname,"diff.js")) ? "./diff.js" : "../extension/diff.js");

function digest(payload) {
  return crypto.createHash("sha256").update(payload).digest("hex");
}
function sign(payload, key) {
  if(typeof key.sign==="function")return {payload,signature:key.sign(payload).toString("base64")};
  return {payload, signature:crypto.sign("sha256",Buffer.from(payload),{key,dsaEncoding:"ieee-p1363"}).toString("base64")};
}
function authenticate(envelope, key) {
  if (!crypto.verify("sha256",Buffer.from(envelope.payload),
      {key:key.publicKey || (key.type==="public" ? key : crypto.createPublicKey(key)),dsaEncoding:"ieee-p1363"},Buffer.from(envelope.signature,"base64"))) throw Error("Invalid published signature");
}
function encode(previous, next) {
  const indices = new Map(previous.map((row,i) => [JSON.stringify(row),i]));
  const parts = [];
  for (const row of next) {
    const i = indices.get(JSON.stringify(row));
    const last = parts.at(-1);
    if (i === undefined) parts.push(row);
    else if (Array.isArray(last) && last[0] + last[1] === i) last[1]++;
    else parts.push([i,1]);
  }
  return parts;
}
function write(file, envelope) {
  fs.mkdirSync(path.dirname(file),{recursive:true});
  fs.writeFileSync(file+".tmp",JSON.stringify(envelope)+"\n");
  fs.renameSync(file+".tmp",file);
}
function existing(file, key) {
  if (!fs.existsSync(file)) return null;
  const envelope = JSON.parse(fs.readFileSync(file,"utf8"));
  authenticate(envelope,key);
  return envelope;
}
// Staged files become public together in one Git commit.
function publish(dest, key, previous, patch) {
  const dir = path.join(path.dirname(dest),"v2");
  const file = path.join(dir,"snapshots",patch.revision+".json");
  const payload = JSON.stringify(patch);
  let target = existing(file,key);
  if (target && target.payload !== payload) throw Error("Immutable snapshot conflict");
  if (!target) {
    target = previous?.payload === payload ? previous : sign(payload,key);
    write(file,target);
  }
  if (previous && previous.payload !== payload) {
    const base = JSON.parse(previous.payload);
    const diff = {kind:"kept-diff-v2", from:base.revision, to:patch.revision, baseHash:digest(previous.payload),
      upstream:patch.upstream, entries:encode(base.entries,patch.entries),
      adapters:encode(KeptDiff.adapterRows(base),KeptDiff.adapterRows(patch)), targetSignature:target.signature};
    if (JSON.stringify(KeptDiff.apply(base,diff)) !== payload) throw Error("Diff failed to reconstruct snapshot");
    const diffFile = path.join(dir,"diffs",patch.revision+".json"), encoded = JSON.stringify(diff);
    const priorDiff = existing(diffFile,key);
    if (priorDiff && priorDiff.payload !== encoded) throw Error("Immutable diff conflict");
    if (!priorDiff) write(diffFile,sign(encoded,key));
  }
  const headFile = path.join(dir,"head.json"), oldHead = existing(headFile,key);
  const head = JSON.stringify({kind:"kept-head-v2",revision:patch.revision,sha256:digest(payload)});
  if (oldHead && oldHead.payload !== head && JSON.parse(oldHead.payload).revision >= patch.revision)
    throw Error("Feed head conflict");
  if (oldHead?.payload !== head) write(headFile,sign(head,key));
  if (previous?.payload !== payload) write(dest,target);
  return oldHead?.payload !== head || previous?.payload !== payload;
}
module.exports = {publish, authenticate, sign};
