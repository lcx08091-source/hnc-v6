'use strict';
const path=require('path');
const repo=path.resolve(process.argv[2]||'.');
const {load}=require(path.join(repo,'test/js/extract_fns.js'));
function observe(){
  const S={};
  const c=load(path.join(repo,'webroot/js/core.js'),['num','noteCoreSnap','applyVectorSyncPayload'],{S,cleanVer:x=>x||''});
  const v=load(path.join(repo,'webroot/js/vector_v6.js'),['v6BulkheadHumanHtml','v6DataplaneTierZh'],{S,V6:{},escapeHtml:String});
  const bulkheads={dataplane:{healthy:true,wired:true},dpi_shm:{healthy:true,wired:true},android_bridge:{healthy:true,wired:true},storage:{healthy:true,wired:false}};
  function send(payload){
    c.applyVectorSyncPayload(payload);
    const r=v.v6BulkheadHumanHtml(true);
    return r.items.find(x=>x.key==='dataplane').state;
  }
  return {S,send,bulkheads,verdict:()=>v.v6BulkheadHumanHtml(true)};
}
function check(name,pass,data) {
  console.log(pass?'PASS':'FAIL',name,JSON.stringify(data));
  if(!pass) process.exitCode=1;
}
{
  const {S,send,bulkheads}=observe();
  const first=send({seq:1,bulkheads,healthy:true});
  S.coreSnap.observedAt=Date.now()-600000;
  const next=send({seq:2,healthy:false});
  check('missing bulkheads cannot refresh expired dataplane',first==='ok'&&next!=='ok',{first,next});
}
{
  const {send,bulkheads}=observe();
  bulkheads.dataplane={};
  const state=send({seq:1,bulkheads,healthy:true});
  check('empty component cannot be healthy',state!=='ok',{state});
}
{
  const {send,bulkheads}=observe();
  const first=send({seq:21,healthy:false,bulkheads:{...bulkheads,dataplane:{healthy:false,wired:true}}});
  const next=send({seq:20,healthy:true,bulkheads});
  check('late snapshot must not overwrite newer failure',first==='bad'&&next==='bad',{first,next});
}
{
  const {send,bulkheads,verdict}=observe();
  function report(seq,result){
    send({seq,healthy:true,bulkheads,work_lanes:{rules_store:{enabled:true,last_result:result}}});
    return verdict().items.find(x=>x.key==='storage').state;
  }
  const states=[report(1,''),report(2,'failed'),report(3,'ok')];
  check('storage requires actual write results and can recover',states.join(',')==='not_integrated,bad,ok',states);
}
{
  const {send,bulkheads}=observe();
  function report(seq,result){
    return send({seq,healthy:true,bulkheads,work_lanes:{dataplane_side_effects:{enabled:true,last_result:result}}});
  }
  const states=[report(1,'failed'),report(2,'ok')];
  check('failed sync is visible until recovery',states.join(',')==='bad,ok',states);
}
