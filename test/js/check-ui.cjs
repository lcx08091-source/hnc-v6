'use strict';
// Standalone behavioral probe for HNC v6.1.0. Only the extracted WebUI functions run.
// No server, Android device, network, root privileges or package install required.
const path = require('node:path');
const root = path.resolve(process.argv[2] || './hnc-v6');
const {load} = require(path.join(root,'test/js/extract_fns.js'));
const js = name => path.join(root,'webroot/js',name+'.js');
const mode = process.argv[3] || 'observe';
if(!['baseline','observe','fixed'].includes(mode)) throw Error('Expected baseline, observe or fixed');
const S = {caps:{tc_htb:true,uplink_supported:false,uplink_police_supported:false}};
const core=load(js('core'),['cap','htbOk','upOk','fmtRate','num','trim0','mbpsToMBs','rateIssue','delayIssue','controlOutcome','controlText'],{S});
const noop=()=>{};
let calls=[],messages=[], failures=0;
const action=async (op,args)=>{calls.push([op,args]);return {ok:true}};
const d=load(js('devices'),['limitParams','limitIssue','delayControlIssue','doLimit','applyTemplate','policyState','manualDeviceBlock','deviceBlockSources','effLine','effWhat','quotaFold','policyBadges'],{
  ...core, S, api:{action}, _tplApplying:false, toast:(m,k)=>messages.push([m,k]),
  freezeList:noop,setBusy:noop,loadDevices:async()=>{},templateDraft: () => noop, clearDevDirty:noop,resetCleanDevInputs:noop,
  esc:String,EFF_SRC:{quota:'流量配额'},seg:()=>'',dFold:(k,c,t,s,body)=>body
});
const h=load(js('vector_v6'),['v6BulkheadHumanHtml','v6DataplaneTierZh'],{S,V6:{},escapeHtml:String});
const plain=html=>html.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim();
function check(name,old,fixed,evidence){
  const pass=mode==='baseline'?old:mode==='fixed'?fixed:true;
  console.log(JSON.stringify({name,mode,pass,evidence}));
  if(!pass)failures++;
}
async function main(){
  const mac='02:00:00:00:00:01', target={mac,limitOn:true,down:10};
  await d.applyTemplate([target],{name:'仅上行',down:0,up:2,delay:0,jitter:0,loss:0});
  const clear=calls.some(([op])=>op==='rule_clear'), ok=messages.some(([s])=>s.includes('已应用 1/1'));
  check('03 unsupported uplink-only template',clear&&ok,calls.length===0&&!ok&&messages.some(([s,k])=>
      (k==='warn'||k==='err')&&/不支持|跳过|失败|不可用/.test(s)),{calls,messages});
  for(const [down,up,police,op] of [[0,0,false,'rule_clear'],[5,0,false,'rule_set'],[0,2,true,'rule_set'],[5,2,true,'rule_set']]){
    calls=[]; S.caps.uplink_police_supported=police;
    await d.doLimit(target,down,up);
    const args=calls[0]?.[1]||{};
    const same=calls.length===1&&calls[0][0]===op&&(!up||args.rate_up==='2mbit')&&(!down||args.rate_down==='5mbit');
    check('03 control '+[down,up,police].join('/'),same,same,calls);
  }
  const x={mac,atl:[],cblocks:[],quota:{state:'exceeded',applied:true,action:'block'},eff:{reason:'quota',blocked:true,apply_error:'mock failure'}};
  const words=plain(d.effLine(x)+' '+d.quotaFold(x).split('</div>')[0]+' '+d.policyBadges(x));
  check('04 contradictory old response',words.includes('已自动断网')&&words.includes('失败'),
    /失败|未生效/.test(words)&&!(/已自动断网|当前生效.{0,4}断网|超配额\s*·\s*断网/.test(words)),words);
  for(const [i,status] of [undefined,{}, {dataplane:{healthy:false}}].entries()){
    S.bulkheads=status;
    const words=plain(h.v6BulkheadHumanHtml()), good=(words.match(/：正常/g)||[]).length;
    check('05 missing telemetry #'+i,good===(i===2?3:4),good===0&&/未知|待检测|无数据|未接入|未上报|待确认|等待/.test(words)&&
      (i!==2||/降级|异常/.test(words)),words);
  }
  process.exitCode=failures?1:0;
}
main().catch(e=>{console.error(e);process.exitCode=2});
