// The scanner and the signing job share this closed set of selector shapes.
// A report supplies the domain only. A page cannot supply a CSS expression.
globalThis.KeptReportPatterns = (() => {
  const negative = ['reject all','reject all cookies','reject optional cookies','reject additional cookies','decline all','decline all cookies','accept essentials only','accept only necessary cookies','necessary cookies only'];
  const positive = ['accept all','accept all cookies','allow all','allow all cookies'];
  const normalize = s => String(s || '').normalize('NFKC').trim().toLowerCase().replace(/\s+/g,' ');
  const token = /^[A-Za-z_][\w-]*$/;
  const hooks = ['data-testid','data-cky-tag','data-role','data-action'];
  function allowed(kind, value) {
    if (typeof value !== 'string' || !token.test(value) || /[0-9]{6}|[a-f\d]{12}/i.test(value)) return false;
    const yes = /accept|allow|optin/i.test(value), no = /reject|decline|deny|refuse|necessary|essential/i.test(value);
    if (kind === 'root') return /cookie|consent|onetrust|didomi|cmpbox/i.test(value);
    return kind === 'minimum' ? no && (!yes || /necessary|essential/i.test(value)) : yes && !no;
  }
  function build(host,parts) {
    if (!parts || !['root','minimum','all'].every(k=>Object.hasOwn(parts,k))) return null;
    const selectors = {};
    for (const kind of ['root','minimum','all']) {
      const part = parts[kind];
      if (!part || !allowed(kind,part.value) || !['id','class',...hooks].includes(part.attr)) return null;
      if (kind!=='root' && !['button','input'].includes(part.tag)) return null;
      const hook = part.attr === 'id' ? '#'+part.value : part.attr === 'class' ? '.'+part.value : '['+part.attr+'="'+part.value+'"]';
      selectors[kind] = (kind==='root' ? '' : part.tag) + hook;
    }
    return {source:'reported-consent',host,path:'/',root:selectors.root,signature:selectors.root,minimum:selectors.minimum,all:selectors.all};
  }
  return {negative,positive,normalize,hooks,allowed,build};
})();
if (typeof module !== 'undefined') module.exports=globalThis.KeptReportPatterns;
