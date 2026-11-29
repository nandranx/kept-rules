'use strict';
const {chromium}=require('playwright-core');
const readline=require('node:readline');
const {openProbe}=require('./trees.cjs');
// The rendered-page audit measured 17.681 s and used 6.171 s between public navigations.
const observationMs=17681, spacingMs=6171;
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

function discover(trees,operation,expected) {
  const p=globalThis.KeptReportPatterns;
  function visible(el) {
    if(!el.isConnected || !el.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}) || !el.getClientRects().length)return false;
    for(let node=el;node;node=node.getRootNode().host)if(node.closest('[inert],[hidden],[aria-hidden=true]'))return false;
    return true;
  }
  if(operation==='hidden') {
    const selector=p.build(location.hostname,expected.parts).root;
    return trees.every(tree=>![...tree.querySelectorAll(selector)].some(visible));
  }
  const nodes='button,input[type=button]';
  function hook(el,kind,tree) {
    const pairs=[['id',el.id],...p.hooks.map(k=>[k,el.getAttribute(k)]),...[...el.classList].map(v=>['class',v])];
    for (const [attr,value] of pairs) {
      if (!value || !p.allowed(kind,value)) continue;
      const selector=(kind==='root'?'':el.localName)+(attr==='id'?'#'+value:attr==='class'?'.'+value:'['+attr+'="'+value+'"]');
      if (tree.querySelectorAll(selector).length===1) return {tag:el.localName,attr,value};
    }
  }
  function label(el) {
    if (!el || !visible(el) || el.disabled || el.form || el.closest('[aria-disabled=true]')) return '';
    const text=p.normalize(el.innerText || el.value), aria=p.normalize(el.getAttribute('aria-label'));
    return aria && text && aria!==text ? '' : text||aria;
  }
  const choices=trees.flatMap(tree=>[...tree.querySelectorAll(nodes)]);
  const found=[];
  for (const min of choices.filter(e=>p.negative.includes(label(e)))) {
    for(let root=min.parentElement;root && !root.matches('html,body,main,article,nav,form');root=root.parentElement){
      const rootHook=hook(root,'root',root.getRootNode());
      if (!rootHook || !visible(root)) continue;
      const words=p.normalize(root.innerText);
      if (!/\bcookies?\b/.test(words) || /subscribe|subscription|pay to|agree to (?:the|our) terms/.test(words) ||
          root.querySelector('form,textarea,select,input:not([type=button],[type=hidden]),[contenteditable=true]')) continue;
      const controls=choices.filter(e=>root.contains(e));
      const minimum=controls.filter(e=>p.negative.includes(label(e))), all=controls.filter(e=>p.positive.includes(label(e)));
      if(minimum.length!==1 || all.length!==1 || min===all[0])continue;
      const parts={root:rootHook,minimum:hook(min,'minimum',root),all:hook(all[0],'all',root)};
      const rule=p.build(location.hostname,parts);
      if(rule && trees.reduce((n,tree)=>n+[...tree.querySelectorAll(rule.root)].filter(visible).length,0)===1){
        found.push({min,candidate:{parts,minimumLabel:label(min),allLabel:label(all[0])}});break;
      }
    }
  }
  if(found.length!==1)return null;
  const {min,candidate}=found[0];
  if(operation==='find')return candidate;
  if(operation!=='click' || JSON.stringify(candidate)!==JSON.stringify(expected))return false;
  const box=min.getBoundingClientRect(), left=Math.max(0,box.left), right=Math.min(innerWidth,box.right);
  const top=Math.max(0,box.top), bottom=Math.min(innerHeight,box.bottom);
  if(right<=left || bottom<=top)return false;
  for(let node=min;node;node=node.getRootNode().host){
    if(node.closest('[aria-disabled=true]') || !node.contains(node.getRootNode().elementFromPoint((left+right)/2,(top+bottom)/2)))return false;
  }
  min.click();
  return true;
}

// Return consent categories only. A default without a decision marker cannot establish a saved choice.
function readConsent() {
  const cookies=document.cookie.split(/;\s*/);
  function cookie(name){
    const values=cookies.filter(v=>v.startsWith(name+'='));
    if(values.length!==1)return null;
    try{return decodeURIComponent(values[0].slice(name.length+1));}catch{return null;}
  }
  const receipts={};
  const yes=cookie('cookieyes-consent');
  if(yes){
    const rows=yes.split(',').map(s=>s.match(/^([^:]+):(.+)$/));
    const pairs=rows.filter(Boolean).map(([,key,value])=>[key,value]), map=Object.fromEntries(pairs);
    const flags=['functional','analytics','performance','advertisement'];
    const known=new Set(['consentid','consent','action','necessary','lastRenewedDate',...flags]);
    if(pairs.length===rows.length && pairs.length===Object.keys(map).length && pairs.every(([k])=>known.has(k)) && map.action==='yes' && map.necessary==='yes' && map.consent==='no' && flags.every(k=>map[k]==='no'))receipts.CookieYes=flags;
  }
  if(cookie('cmplz_banner-status')==='dismissed' && cookie('cmplz_functional')==='allow' &&
    ['preferences','statistics','marketing'].every(k=>cookie('cmplz_'+k)==='deny'))receipts.Complianz=['preferences','statistics','marketing'];
  const bot=window.Cookiebot;
  if(bot?.hasResponse===true && bot.consent?.necessary===true && ['preferences','statistics','marketing'].every(k=>bot.consent[k]===false))
    receipts.Cookiebot=['preferences','statistics','marketing'];
  const ot=cookie('OptanonConsent'), groups=window.OneTrust?.GetDomainData?.()?.Groups;
  if(ot && cookie('OptanonAlertBoxClosed') && Array.isArray(groups)){
    const data=new URLSearchParams(ot).get('groups')||'',pairs=data.split(',').map(s=>s.split(':')),flags=Object.fromEntries(pairs);
    const actual=groups.filter(g=>g.CustomGroupId&&(g.Cookies?.length||!g.IsIabPurpose));
    if(actual.length===pairs.length && pairs.length===Object.keys(flags).length &&
       actual.every(g=>g.Status && flags[g.CustomGroupId]===(g.Status.toLowerCase()==='always active'?'1':'0')) && actual.some(g=>g.Status.toLowerCase()!=='always active'))
      receipts.OneTrust=actual.filter(g=>g.Status.toLowerCase()!=='always active').map(g=>g.CustomGroupId).sort();
  }
  return receipts;
}
async function inspect(page,host,{delay=observationMs,spacing=spacingMs,path='/'}={}) {
  const url='https://'+host+path;
  if(new URL(url).hostname!==host || new URL(url).pathname!==path)throw Error('Invalid scan route');
  const start=Date.now();
  const response=await page.goto(url,{waitUntil:'domcontentloaded'}).catch(()=>null);
  if (!response?.ok() || page.url()!==url) return {state:'blocked',reason:'unavailable-route'};
  const probe=await openProbe(page,discover);
  try { return await verify(); } finally { await probe.close(); }
  async function verify(){
    const candidate=await probe.wait('find',null,delay);
    if(!candidate)return {state:'review',reason:'no-unambiguous-cookie-controls'};
    const before=await page.evaluate(readConsent);
    if(Object.keys(before).length)return {state:'review',reason:'minimum-already-recorded'};
    if(!await probe.inspect('click',candidate))return {state:'review',reason:'controls-changed'};
    if(page.url()!==url)return {state:'review',reason:'choice-navigated'};
    const signal=await page.waitForFunction('Object.keys(('+readConsent.toString()+')()).length > 0',null,{timeout:delay}).catch(()=>null);
    if(!signal)return {state:'review',reason:'no-minimum-receipt'};
    if(!await probe.wait('hidden',candidate,delay) || page.url()!==url)return {state:'review',reason:'banner-remained'};
    const after=await page.evaluate(readConsent);
    if(!Object.keys(after).length)return {state:'review',reason:'no-minimum-receipt'};
    await pause(Math.max(0,spacing-(Date.now()-start)));
    const reloaded=await page.reload({waitUntil:'domcontentloaded'}).catch(()=>null);
    if(!reloaded?.ok() || page.url()!==url)return {state:'blocked',reason:'reload-unavailable'};
    // No consent action runs on reload. Watch the full delayed-banner window.
    await probe.reset();
    await pause(delay);
    const final=await page.evaluate(readConsent);
    if(!await probe.inspect('hidden',candidate) || await probe.inspect('find') || JSON.stringify(after)!==JSON.stringify(final))return {state:'review',reason:'minimum-did-not-persist'};
    const readers=Object.keys(final);
    if(readers.length!==1)return {state:'review',reason:'ambiguous-consent-reader'};
    return {state:'verified',reason:'paired-controls-and-persisted-minimum',route:url,verifiedMode:'minimum',parts:candidate.parts,minimumLabel:candidate.minimumLabel,
      allLabel:candidate.allLabel,receipts:Object.keys(final).sort()};
  }
}
module.exports={inspect,discover,readConsent};

async function runBrowser(host) {
  const pending=new Map();
  let serial=0;
  const lines=readline.createInterface({input:process.stdin});
  lines.on('line',s=>{const r=JSON.parse(s);pending.get(r.id)?.(r);pending.delete(r.id);});
  const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_PATH||undefined});
  try {
    const ctx=await browser.newContext({serviceWorkers:'block',acceptDownloads:false});
    const page=await ctx.newPage();
    let stopped=false;
    await ctx.route('**/*',async route=>{
      const req=route.request(),url=new URL(req.url());
      if(stopped || req.method()!=='GET' || ['media','image','font','websocket'].includes(req.resourceType()) ||
         (req.isNavigationRequest() && (req.frame()!==page.mainFrame() || url.href!=='https://'+host+'/')))return route.abort();
      const id=++serial, promise=new Promise(resolve=>pending.set(id,resolve));
      process.stdout.write(JSON.stringify({type:'get',id,url:url.href})+'\n');
      const reply=await promise;
      if(reply.stop)stopped=true;
      if(reply.error || stopped) return route.abort().catch(()=>{});
      return route.fulfill({status:reply.status,headers:reply.headers,body:Buffer.from(reply.body,'base64')}).catch(()=>{});
    });
    const out=await inspect(page,host).catch(()=>({state:'review',reason:'scanner-interrupted'}));
    process.stdout.write(JSON.stringify({type:'result',result:stopped?{state:'blocked',reason:'access-denied-or-rate-limit'}:out})+'\n');
  } finally {lines.close();await browser.close();}
}
if(require.main===module)runBrowser(process.argv[2]).catch(()=>{process.exitCode=1;});
