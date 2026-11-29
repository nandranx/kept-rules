// Read author shadow roots through the local Chromium debugger in the isolated scan container.
// The page cannot access the probe or replace its DOM methods. Subframes keep their own scope.
const fs=require('node:fs'),path=require('node:path');

async function openProbe(page,discover) {
  const cdp=await page.context().newCDPSession(page);
  await cdp.send('DOM.enable');
  let dirty=true, controller, world;
  for(const change of ['documentUpdated','childNodeInserted','shadowRootPushed','shadowRootPopped'])
    cdp.on('DOM.'+change,()=>{dirty=true;});

  function value(reply) {
    if(reply.exceptionDetails)throw Error('Consent controls could not be inspected');
    return reply.result;
  }
  async function call(fn,args=[]) {
    const reply=await cdp.send('Runtime.callFunctionOn',{objectId:controller,functionDeclaration:fn.toString(),arguments:args,returnByValue:true});
    return value(reply).value;
  }
  async function reset() {
    const {frameTree}=await cdp.send('Page.getFrameTree');
    const context=await cdp.send('Page.createIsolatedWorld',{frameId:frameTree.frame.id,worldName:'Kept report check'});
    world=context.executionContextId;
    const patterns=fs.readFileSync(path.join(__dirname,'patterns.js'),'utf8');
    controller=value(await cdp.send('Runtime.evaluate',{contextId:world,expression:patterns+'\n;({trees:[document], discover:('+discover.toString()+')})'})).objectId;
    dirty=true;
  }
  async function refresh() {
    if(!dirty)return;
    dirty=false;
    const {root}=await cdp.send('DOM.getDocument',{depth:-1,pierce:true});
    const ids=[];
    function walk(node) {
      for(const shadow of node.shadowRoots||[]) {
        if(shadow.shadowRootType==='user-agent')continue;
        ids.push(shadow.backendNodeId);
        walk(shadow);
      }
      for(const child of node.children||[])walk(child);
    }
    walk(root);
    try {
      const handles=await Promise.all(ids.map(backendNodeId=>cdp.send('DOM.resolveNode',{backendNodeId,executionContextId:world,objectGroup:'kept-trees'})));
      await call(function(...roots){this.trees=[document,...roots];},handles.map(h=>({objectId:h.object.objectId})));
    } finally {await cdp.send('Runtime.releaseObjectGroup',{objectGroup:'kept-trees'});}
  }
  async function inspect(action,expected) {
    await refresh();
    return call(function(operation,previous){return this.discover(this.trees,operation,previous);},[{value:action},{value:expected??null}]);
  }
  async function wait(action,expected,timeout) {
    const end=Date.now()+timeout;
    do {
      const result=await inspect(action,expected);
      if(result)return result;
      await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>resolve())));
    } while(Date.now()<end);
    return null;
  }
  await reset();
  return {inspect,wait,reset,close:()=>cdp.detach()};
}
module.exports={openProbe};
