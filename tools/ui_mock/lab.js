/* Offline review tools. Only the preview bundler loads this file. All model
   changes go through the same theme setters and mock clock as the app. */
(() => {
  'use strict';
  const schema = {
    blur:        ['微模糊半径',0,12,.1,2,'px'],
    opacity:     ['玻璃不透明度',0,2,.01,1],
    thickness:   ['玻璃厚度',0,3,.05,1],
    refraction:  ['光学折射',0,3,.05,1],
    dispersion:  ['色散',0,4,.05,1],
    highlight:   ['反射高光',0,3,.05,1],
    fresnel:     ['Fresnel 反射',0,3,.05,1],
    edge:        ['边缘折射范围',.1,3,.05,1],
    saturation:  ['背景饱和度',0,2.5,.05,1],
    brightness:  ['背景亮度',.25,2,.05,1],
    shadow:      ['阴影',0,3,.05,1],
    curvature:   ['玻璃曲率',.1,3,.05,1],
    radius:      ['圆角',.15,1.6,.05,1],
    speed:       ['动画速度',.25,2.5,.05,1],
    stiffness:   ['弹簧刚度',.3,2,.05,1],
    damping:     ['阻尼系数',.3,2,.05,1],
    stretch:     ['透镜形变',0,2,.05,1],
    zoom:        ['透镜放大',1,1.25,.01,HNCMotion.get().zoom]
  };
  const themes = {liquid:'液态玻璃',frosted:'经典毛玻璃',default:'极简精密',cyber:'赛博机甲',alpha2:'初代玻璃 · Alpha 2'};
  const recipes = {pure:'纯透无框',prism:'棱镜色散',dew:'凝脂水滴'};
  const modes = {light:'浅色',dark:'深色',auto:'跟随系统'};
  const scopes = {controls:'分层',full:'全域'};
  const engines = {webgl:'WebGL 2',webgpu:'WebGPU',native:'原生柔化',off:'光效已关闭'};
  const names = Object.keys(schema);
  const defaults = () => Object.fromEntries(names.map(k => [k, schema[k][4]]));
  const presets = 'hnc.preview.materials.v1';
  const html = document.documentElement, trigger = document.getElementById('mode-pill');
  const panel = document.createElement('aside');
  panel.id='visual-lab';
  panel.hidden=true;
  panel.setAttribute('aria-label','视觉调试');
  panel.setAttribute('role','dialog');
  const options = values=>Object.entries(values).map(([key,title])=>'<option value="'+key+'">'+title+'</option>').join('');
  function slider(k,title,min,max,step,unit='×') {
    return '<label class="lab-scale"><span>'+title+'</span><input type="range" min="'+min+'" max="'+max+'" step="'+step+'" data-adjust="'+k+'"><output id="val-'+k+'" data-unit="'+unit+'"></output></label>';
  }
  const parameter = k=>slider(k,...schema[k].slice(0,4),schema[k][5]);
  panel.innerHTML = `
    <header><strong>视觉调试</strong><small>离线演示<span id="lab-current"></span></small>
    <button id="lab-dock">移到顶部</button><button id="lab-close" aria-label="关闭调试">完成</button></header>
    <nav aria-label="调试分组">
      <button data-group="scene">预览</button><button data-group="optics">光学</button>
      <button data-group="motion">动效</button><button data-group="perf">性能</button>
      <button data-group="files">预设</button>
    </nav>
    <div id="lab-inside">
      <section id="lab-scene">
        <div class="lab-appearance">
          <select aria-label="界面风格" id="lab-style">${options(themes)}</select>
          <select aria-label="明暗" id="lab-mode">${options(modes)}</select>
          <button id="lab-invert" aria-label="切换明暗">
            <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M12 2.5v19a9.5 9.5 0 0 0 0-19" fill="currentColor" stroke="none"/></svg>
          </button>
        </div>
        <div class="lab-pair">
          <select aria-label="液态配方" id="lab-recipe">${options(recipes)}</select>
          <button id="lab-alpha2">切到初代玻璃</button>
          <button id="lab-liquid">切回液态玻璃</button>
        </div>
        <div id="lab-layout" class="lab-pair lab-choice" role="group" aria-label="液态玻璃布局">
          <button data-layout-pick="standard">标准布局</button>
          <button data-layout-pick="focus">聚焦布局</button>
          <button data-layout-pick="fusion">融合布局</button>
        </div>
        <div class="lab-pair lab-choice" id="lab-scope" role="group" aria-label="玻璃范围">
          <button data-scope="controls">分层玻璃<small>仅导航与控件</small></button>
          <button data-scope="full">全域玻璃<small>内容面板与控件</small></button>
        </div>
        <div class="wall-state" id="lab-wall-state" data-wall-state hidden>
          <span aria-live="polite"></span><button data-clear-wall></button>
        </div>
        <div id="lab-soften" hidden>
          <label for="lab-wall-blur">壁纸模糊 <output id="lab-wall-px" for="lab-wall-blur"></output><small>手动值各主题共用</small></label>
          <input id="lab-wall-blur" type="range" min="0" max="24" step="1">
          <button id="lab-wall-reset" title="清除所有主题共用的手动值，恢复各主题默认模糊">随主题</button>
        </div>
        ${slider('tint','玻璃浓度',0,100,1,'%')}
        <div class="lab-pair" id="lab-scenes" role="group" aria-label="内置壁纸" hidden></div>
        <div class="lab-pair">
          <button id="lab-upload">导入壁纸</button>
          <select id="lab-bg" aria-label="测试背景"><option value="" hidden disabled>更多背景</option>${options({none:'默认背景',custom:'本地图片',grid:'黑白网格',bands:'彩色边缘',flat:'纯灰底色',vivid:'高饱和度'})}</select>
        </div>
        <div class="lab-pair"><button id="lab-pause">暂停数据</button><button id="lab-clear">重置模拟数据</button></div>
        <p id="lab-risk" hidden>将清除本次模拟修改并重新载入。<button id="lab-confirm">确认重置</button></p>
        <button id="lab-fold">截图时收起调试按钮<small>回到页首，点 HNC 恢复</small></button>
      </section>
      <section id="lab-optics" hidden><button id="lab-inspect">在壁纸上拖动试镜</button>${names.slice(0,13).map(parameter).join('')}</section>
      <section id="lab-motion" hidden>${names.slice(13).map(parameter).join('')}</section>
      <section id="lab-perf" hidden>
        <div class="lab-pair lab-choice" role="group" aria-label="液态玻璃绘制模式">
          <button data-render="auto">自动<small>WebGL 2</small></button>
          <button data-render="gpu">实验<small>WebGPU</small></button>
          <button data-render="lite">轻量<small>原生柔化</small></button>
        </div>
        <div id="lab-path"></div>
        <p id="lab-gpu" role="status"></p>
        <p>计时期间请滚动列表或拖动底栏。结束后点「调试」查看结果，提前打开会取消本次自测。</p>
        <div class="lab-pair">
          <button id="lab-record">开始 8 秒自测</button>
          <button id="lab-report" disabled>导出结果</button>
        </div>
        <p id="lab-notice" role="status"></p>
        <table id="lab-timing" hidden>
          <thead><tr><th>模式</th><th>中位数</th><th>P95</th><th>超过 33 毫秒</th></tr></thead>
          <tbody></tbody>
        </table>
        <p>只测 rAF 动画回调间隔（毫秒），无法测量实际显示帧率。95% 的间隔不超过 P95。</p>
      </section>
      <section id="lab-files" hidden>
        <div class="lab-pair"><input aria-label="预设名" id="lab-name" maxlength="36" placeholder="预设名称"><button id="lab-save">保存预设</button></div>
        <div class="lab-pair"><select id="lab-list" aria-label="本地预设"></select><button id="lab-read">载入预设</button></div>
        <div class="lab-pair"><button id="lab-export">导出 JSON</button><button id="lab-import">导入 JSON</button></div>
        <input hidden type="file" id="lab-json" accept="application/json,.json,text/plain">
        <button id="lab-default">恢复视觉默认值</button>
        <p>预设包含主题、模式、配方、浓度和 18 个参数。临时浏览窗口可能无法保留数据，建议导出。</p>
      </section>
    </div>
    <footer aria-live="polite" id="lab-status"></footer>`;
  document.body.appendChild(panel);
  const el = id=>panel.querySelector('#lab-'+id);
  let values=defaults(),group='scene',library=[];
  try { const saved=JSON.parse(localStorage.getItem(presets)); if(Array.isArray(saved)) library=saved.filter(p=>p&&typeof p.name==='string').slice(0,32); } catch (_) {}
  const status = msg=>{ el('status').textContent=msg; };
  function updateList() {
    const list=el('list');
    list.options.length=0;
    library.forEach((p,i)=>list.add(new Option(p.name,i)));
    if (!library.length) list.add(new Option('暂无预设',''));
    el('read').disabled=!library.length;
  }
  function snapshot() {
    return {format:'HNC-visual/1',style:motionTheme(),mode:S.theme,recipe:S.lgVariant,tint:S.glassTint,values:{...values}};
  }
  function paint(key) {
    if (!key || names.indexOf(key)<13) {
      html.style.setProperty('--glass-opacity',values.opacity);
      html.style.setProperty('--shade-factor',values.shadow);
      html.style.setProperty('--radius-factor',values.radius);
      html.style.setProperty('--fr-saturation',values.saturation);
      html.style.setProperty('--fr-brightness',values.brightness);
      if (values.blur===2) html.style.removeProperty('--fr-blur');
      else html.style.setProperty('--fr-blur',Math.min(values.blur*14,100)+'px');
      HNCOptics.tune(values);
    }
    if (!key || names.indexOf(key)>=13) HNCMotion.set(values);
  }
  function read(p) {
    const owns=(dict,k)=>typeof k==='string'&&Object.prototype.hasOwnProperty.call(dict,k);
    if (!p || p.format!=='HNC-visual/1' || !owns(themes,p.style) || !owns(recipes,p.recipe) ||
      !owns(modes,p.mode) || !Number.isInteger(p.tint) || p.tint<0 || p.tint>100 || !p.values ||
      names.some(k=>!Number.isFinite(p.values[k]) || p.values[k]<schema[k][1] || p.values[k]>schema[k][2])) {
      status('参数不完整或超出可调范围，未应用');return false;
    }
    values=Object.fromEntries(names.map(k=>[k,p.values[k]]));
    setStyle(p.style);setTheme(p.mode);setLgVariant(p.recipe);setGlassTint(p.tint);
    paint();sync();status('已应用预设');return true;
  }
  function showValue(input) {
    const key=input.dataset.adjust,output=panel.querySelector('#val-'+key);
    if(key==='blur' && motionTheme()==='frosted') {
      output.value=(+input.value===2?'自动':Math.min(100,14*input.value).toFixed(1)+'px');
      return;
    }
    output.value=(+input.value).toFixed(key==='tint'?0:key==='blur'?1:2)+output.dataset.unit;
  }
  // No polling, layout reads or DOM writes during the timed section. The clock
  // measures rAF scheduling only. A hidden document invalidates the whole run.
  const reports=[];
  let frameId=null;
  const scope=()=>html.dataset.lgScope==='full'?'full':'controls';
  const optical=path=>path==='webgl'||path==='webgpu';
  function showScope() {
    const style=motionTheme();
    const name=style==='liquid'?scopes[scope()]+'玻璃':style==='alpha2'?'初代玻璃':themes[style];
    el('current').textContent=' · '+name;
    el('scope').hidden=el('layout').hidden=style!=='liquid';
    el('scope').querySelector('[data-scope="controls"] small').textContent=html.dataset.layout==='fusion'?'概览与控件':'仅导航与控件';
    panel.querySelectorAll('[data-layout-pick]').forEach(button=>{
      button.setAttribute('aria-pressed',String(button.dataset.layoutPick===html.dataset.layout));
    });
    syncWallState();
    for (const button of panel.querySelectorAll('[data-scope]')) {
      button.setAttribute('aria-pressed',String(button.dataset.scope===scope()));
    }
  }
  panel.querySelectorAll('[data-scope]').forEach(button=>{
    button.onclick=()=>{
      if(scope()===button.dataset.scope)return;
      // The file defines its opening scope. Comparisons do not alter a
      // saved HNC-visual/1 preset or overwrite the production preference.
      setLgScope(button.dataset.scope);
    };
  });
  let pathTimer=0;
  function showRenderer() {
    clearTimeout(pathTimer);
    if (panel.hidden || group!=='perf') return;
    const {mode,path,quality,outputScale,gpuStatus}=HNCOptics.info;
    const liquid=motionTheme()==='liquid';
    // This value weights dispersion and steers a few resolution tiers.
    // It is not the percentage of pixels rendered.
    const scale=Number.isFinite(outputScale)?' · 光学层宽高 '+Math.round(outputScale*100)+'%':'';
    const level=optical(path)&&Number.isFinite(quality)?' · 画质系数 '+quality.toFixed(2)+scale:'';
    const caption=liquid?scopes[scope()]+' · '+engines[path]+level:'绘制模式只用于液态玻璃。';
    const gpu=liquid&&mode==='gpu'&&gpuStatus||'';
    if (el('path').textContent!==caption) el('path').textContent=caption;
    if (el('gpu').textContent!==gpu) el('gpu').textContent=gpu;
    // Adapter selection can complete after the preview requested GPU mode.
    // Keep the displayed path in sync only while its readout is visible.
    if(liquid && mode!=='lite') pathTimer=setTimeout(showRenderer,250);
  }
  function rendererButtons(){
    for (const button of panel.querySelectorAll('[data-render]')) {
      button.setAttribute('aria-pressed',String(HNCOptics.info.mode===button.dataset.render));
      button.disabled=motionTheme()!=='liquid';
    }
    showRenderer();
  }
  panel.querySelectorAll('[data-render]').forEach(button=>{
    button.onclick=()=>{
      HNCOptics.mode(button.dataset.render);
      rendererButtons();
    };
  });
  function stopRecord(reason) {
    if(frameId===null)return;
    cancelAnimationFrame(frameId);
    frameId=null;
    trigger.removeAttribute('data-measuring');
    document.removeEventListener('visibilitychange',interrupted);
    window.removeEventListener('pagehide',interrupted);
    el('notice').textContent=reason;
  }
  function interrupted(){stopRecord('页面已切到后台，本次自测已取消。')}
  function finishRecord(meta,intervals,elapsed) {
    stopRecord('');
    const sorted=intervals.slice().sort((a,b)=>a-b);
    const pct=p=>sorted[Math.ceil(p*sorted.length)-1];
    reports.unshift({...meta,durationMs:Math.round(elapsed),samples:sorted.length,
      medianMs:pct(.5),p95Ms:pct(.95),maxMs:pct(1),above33ms:sorted.filter(v=>v>33).length,intervals});
    reports.length=Math.min(2,reports.length);
    const table=el('timing'), rows=table.tBodies[0];
    rows.textContent='';
    for(const r of reports) {
      const row=rows.insertRow();
      const path=r.render.endPath;
      const label=r.style==='liquid'?scopes[r.scope]+' · '+(r.render.mode==='lite'?'轻量':engines[path]):themes[r.style];
      const cells=[label,r.medianMs.toFixed(1),r.p95Ms.toFixed(1),r.above33ms+' / '+r.samples];
      cells.forEach(text=>{row.insertCell().textContent=text});
    }
    table.hidden=false;
    el('notice').textContent=reports.length===2?'第一行是本次结果，第二行是上次结果。':'本次自测结果';
    el('report').disabled=false;
    toast('自测完成');
  }
  el('record').onclick=()=>{
    if(frameId!==null)return;
    const intervals=[],scene=currentScene();
    const meta={...snapshot(),scope:scope(),render:{mode:HNCOptics.info.mode,path:HNCOptics.info.path},
      width:innerWidth,height:innerHeight,dpr:devicePixelRatio,paused:HNCMock.paused,
      scene:scene==='none'?'default':scene};
    close();
    trigger.setAttribute('data-measuring','');
    document.addEventListener('visibilitychange',interrupted);
    window.addEventListener('pagehide',interrupted);
    let start,last;
    function sample(now){
      if(start===undefined) start=now;
      else if(now>last) intervals.push(Math.round((now-last)*100)/100);
      last=now;
      if(now-start>=8000) {
        meta.render.endPath=HNCOptics.info.path;
        finishRecord(meta,intervals,now-start);
      }
      else frameId=requestAnimationFrame(sample);
    }
    frameId=requestAnimationFrame(sample);
  };
  el('report').onclick=()=>download('HNC-raf',{format:'HNC-raf/1',intervalUnit:'ms',reports});
  function currentScene(){
    return html.dataset.probe || (presetIds.has(S.wpId) || S.wpId==='custom' ? S.wpId : 'none');
  }
  function syncMode(){
    el('mode').value=S.theme;
    const target=html.dataset.theme==='dark'?'切到浅色':'切到深色';
    el('invert').title=target;
    el('invert').setAttribute('aria-label',target);
  }
  function syncBlur(){
    const disabled=S.wpId==='none';
    el('wall-blur').disabled=disabled;
    el('wall-blur').value=S.wpBlur;
    el('wall-px').value=disabled?'':S.wpBlur+' px';
    el('soften').querySelector('small').textContent=disabled?'请先选择壁纸':'手动值各主题共用';
    el('wall-reset').disabled=!S.wpBlurManual;
    el('wall-reset').textContent=S.wpBlurManual?'恢复默认':'随主题';
  }
  el('wall-blur').oninput=e=>{setWpBlur(e.target.value,true);syncBlur()};
  el('wall-reset').onclick=()=>{resetWpBlur();syncBlur()};
  function syncWallpaper(){
    if(!el('soften').hidden)syncBlur();
    const scene=currentScene();
    el('bg').value=presetIds.has(scene)?'':scene;
    for (const button of el('scenes').children) {
      button.setAttribute('aria-pressed',String(button.dataset.scene===scene));
    }
  }
  function sync() {
    const active=motionTheme(), liquid=active==='liquid';
    el('style').value=active;syncMode();el('recipe').value=S.lgVariant;
    el('recipe').hidden=el('recipe').disabled=!liquid;
    el('soften').hidden=false;
    el('alpha2').hidden=active==='alpha2';
    el('liquid').hidden=liquid;el('inspect').disabled=!liquid;
    syncWallpaper();
    html.style.setProperty('--scene-play',HNCMock.paused?'paused':'running');
    el('pause').textContent=HNCMock.paused?'恢复数据':'暂停数据';
    showScope();
    if(group==='perf') rendererButtons();
    else clearTimeout(pathTimer);
    panel.querySelectorAll('[data-adjust]').forEach(input=>{
      const key=input.dataset.adjust;
      input.value=key==='tint'?S.glassTint:values[key];
      const satin=active==='frosted' && ['blur','opacity','shadow','radius','saturation','brightness'].includes(key);
      input.disabled=key==='tint'?!['liquid','frosted','alpha2'].includes(active):!liquid && !satin && (names.indexOf(key)<13 || ['stretch','zoom'].includes(key));
      if(key==='tint')input.parentNode.hidden=input.disabled;
      showValue(input);
    });
    let msg='';
    if(!liquid && (group==='optics'||group==='motion'))msg=themes[active]+' · 折射与透镜参数仅液态玻璃可用';
    else if(group==='optics' && HNCOptics.info.mode==='lite')msg='轻量模式已关闭壁纸折射。可在「性能」中切回自动。';
    else if(group==='optics' && !optical(HNCOptics.info.path) && !Hyalite.supported())msg='当前浏览器仅支持背景柔化';
    status(msg);
  }
  function tab(next){
    group=next;
    for(const button of panel.querySelectorAll('[data-group]')){
      const active=button.dataset.group===group;
      button.setAttribute('aria-pressed',String(active));
      el(button.dataset.group).hidden=!active;
    }
    el('inside').scrollTop=0;sync();
  }
  function open() {
    stopRecord('面板提前打开，本次自测已取消。');
    panel.hidden=false;el('risk').hidden=true;tab(group);el('close').focus({preventScroll:true});
    appearanceObserver.observe(html,{attributes:true,attributeFilter:[
      'data-theme','data-theme-mode','data-lg-scope','data-layout','data-style','data-glass','data-wp-ready'
    ]});
  }
  const appearanceObserver=new MutationObserver(()=>{
    if(el('style').value!==motionTheme())sync();
    else{syncMode();showScope();syncWallpaper()}
  });
  function close() {
    clearTimeout(pathTimer);
    appearanceObserver.disconnect();
    panel.hidden=true;trigger.focus({preventScroll:true});trigger.blur();
  }
  trigger.addEventListener('click',open);
  // A temporary review aid. Keep the preview marker on the brand and
  // always start with an explicit Debug button on the next load.
  const logo = document.querySelector('.header .brand');
  el('fold').onclick = () => {
    close();
    trigger.dataset.folded = '1';
    logo.setAttribute('aria-label','HNC · 演示数据 · 恢复视觉调试');
    logo.setAttribute('title',trigger.title);
    logo.setAttribute('role','button');
    logo.tabIndex = 0;
    if (window.HNCOptics) HNCOptics.rebind(true);
  };
  function restoreDebug(e) {
    if (!trigger.dataset.folded || e.type==='keydown' && ![' ','Enter'].includes(e.key)) return;
    e.preventDefault();
    delete trigger.dataset.folded;
    for (const key of ['title','aria-label','role','tabindex']) logo.removeAttribute(key);
    if (window.HNCOptics) HNCOptics.rebind(true);
    open();
  }
  logo.addEventListener('click',restoreDebug);
  logo.addEventListener('keydown',restoreDebug);
  el('close').onclick=close;
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&!panel.hidden){ e.preventDefault();e.stopImmediatePropagation();close(); }
  },true);
  panel.addEventListener('click',e=>{
    e.stopPropagation();
    if(e.target.dataset.group) tab(e.target.dataset.group);
    if(e.target.dataset.layoutPick){setLgLayout(e.target.dataset.layoutPick);sync()}
    if(e.target.hasAttribute('data-clear-wall')){toggleClearLook();sync()}
  });
  const landscapeDock=matchMedia('(min-width:600px) and (max-height:540px)');
  function dockLabel(){
    const moved=panel.classList.contains('above');
    el('dock').textContent=landscapeDock.matches?(moved?'移到右侧':'移到左侧'):(moved?'移到底部':'移到顶部');
  }
  if (landscapeDock.addEventListener) landscapeDock.addEventListener('change',dockLabel);
  else landscapeDock.addListener(dockLabel);
  dockLabel();
  el('dock').onclick=()=>{ panel.classList.toggle('above');dockLabel(); };
  el('pause').onclick=()=>{ HNCMock.paused?HNCMock.resume():HNCMock.pause();sync(); };
  el('clear').onclick=()=>{ el('risk').hidden=!el('risk').hidden; };
  el('confirm').onclick=()=>HNCMock.reset();
  el('style').onchange=e=>{setStyle(e.target.value);sync()};
  el('mode').onchange=e=>{setTheme(e.target.value);sync()};
  el('invert').onclick=()=>{setTheme(html.dataset.theme==='dark'?'light':'dark');sync()};
  el('recipe').onchange=e=>{setLgVariant(e.target.value);sync()};
  el('liquid').onclick=()=>{setStyle('liquid');sync()};
  el('alpha2').onclick=()=>{setStyle('alpha2');sync()};
  // A single chart is displayed behind the page and supplied to the same
  // renderer as a wallpaper. It contains no precomputed optical effects.
  const charts=['flat','grid','bands','vivid'];
  let chart;
  function probeImage(kind,w,h,dpr=1) {
    if(!charts.includes(kind) || !(w>0 && h>0 && dpr>0))return null;
    const width=Math.round(w*dpr), height=Math.round(h*dpr);
    if(chart && chart.dataset.kind===kind && chart.width===width && chart.height===height)return chart;
    const image=document.createElement('canvas');
    image.width=width;image.height=height;image.dataset.kind=kind;
    const ctx=image.getContext('2d',{alpha:false});
    ctx.scale(width/w,height/h);
    function fill(paint) {
      ctx.fillStyle=paint;ctx.fillRect(0,0,w,h);
    }
    if(kind==='flat')fill('#969696');
    if(kind==='grid') {
      fill('#191919');
      ctx.fillStyle='#fff';
      for(let y=0;y<h;y+=44)for(let x=0;x<w;x+=44) {
        ctx.fillRect(x+22,y,22,22);
        ctx.fillRect(x,y+22,22,22);
      }
    }
    if(kind==='bands') {
      const angle=58*Math.PI/180, dx=Math.sin(angle), dy=Math.cos(angle);
      const n=Math.ceil((w*dx+h*dy)/82), stops=[[0,'#100d25'],[22,'#e84816'],[45,'#f8eacb'],[68,'#2954f3']];
      const bands=ctx.createLinearGradient(0,h,82*n*dx,h-82*n*dy);
      for(let i=0;i<n;i++)stops.forEach(([pos,color],j)=>{
        bands.addColorStop((82*i+pos)/(82*n),color);
        bands.addColorStop((82*i+(j<3?stops[j+1][0]:82))/(82*n),color);
      });
      fill(bands);
    }
    if(kind==='vivid') {
      const sweep=ctx.createConicGradient?ctx.createConicGradient(.58*Math.PI,w/2,h/2):ctx.createLinearGradient(0,0,w,h);
      ['#0488ff','#e115f2','#ffca00','#19e4b1','#0488ff'].forEach((v,i)=>sweep.addColorStop(i/4,v));
      fill(sweep);
      ctx.scale(w,h);
      const light=ctx.createRadialGradient(.2,0,.09,.2,0,.89);
      light.addColorStop(0,'#fa174e');light.addColorStop(1,'#fa174e00');
      ctx.fillStyle=light;ctx.fillRect(0,0,1,1);
    }
    return image;
  }
  function drawProbe() {
    const dpr=Math.min(2,devicePixelRatio||1,Math.sqrt(1800000/(innerWidth*innerHeight)));
    const next=probeImage(html.dataset.probe,innerWidth,innerHeight,dpr);
    if(next===chart)return;
    if(chart)chart.remove();
    chart=next;
    if(!chart)return;
    chart.id='lab-probe';
    chart.setAttribute('aria-hidden','true');
    document.body.prepend(chart);
  }
  function clearProbe() {
    delete html.dataset.probe;
    if(chart)chart.remove();
    chart=null;
    window.removeEventListener('resize',drawProbe);
  }
  const wp=document.getElementById('wp-file');
  const presetIds=new Set();
  for (const scene of window.__HNC_USER_WALLPAPERS || []) {
    el('bg').add(new Option(scene.label,scene.id));
    presetIds.add(scene.id);
    const btn=document.createElement('button'),img=document.createElement('img'),name=document.createElement('span');
    img.alt='';img.loading='lazy';img.src=scene.src;
    name.textContent=scene.label;
    btn.dataset.scene=scene.id;btn.title=scene.label;
    btn.append(img,name);
    btn.onclick=()=>probe(scene.id);
    el('scenes').appendChild(btn);
  }
  el('scenes').hidden=!presetIds.size;
  wp.addEventListener('change',()=>{if(wp.files.length){clearProbe();syncWallpaper()}});
  el('upload').onclick=()=>wp.click();
  function probe(value) {
    if(value==='custom'&&!S.wpCustom){sync();wp.click();return}
    if(value!==S.wpId)lastClearLook=null;
    clearProbe();
    if(value==='custom' || presetIds.has(value)) {
      S.wpId=value;
      if(value!=='custom'||!S.wpSessionOnly) LS.set('hnc6.wp_id',value);
      applyWallpaper();
    } else if(value==='none') {
      S.wpId='none';LS.set('hnc6.wp_id','none');applyWallpaper();
    } else if(charts.includes(value)) {
      // Clear the sampled scene and its luminance bands before a reference chart.
      S.wpId='none';applyWallpaper();html.dataset.probe=value;
      html.toggleAttribute('data-wp-texture',value==='grid'||value==='bands');
      drawProbe();
      window.addEventListener('resize',drawProbe);
    }
    sync();
  }
  el('bg').onchange=e=>probe(e.target.value);
  // A production wallpaper choice always takes precedence over test charts.
  document.addEventListener('click',e=>{if(e.target.closest('[data-wp-pick]'))clearProbe()},true);
  panel.addEventListener('input',e=>{
    const input=e.target,key=input.dataset.adjust;
    if(!key)return;
    if(key==='tint')setGlassTint(input.value,true);
    else{values[key]=+input.value;paint(key)}
    showValue(input);
  });
  el('save').onclick=()=>{
    const name=el('name').value.trim() || ('预设 '+(library.length+1));
    library=[{name,...snapshot()},...library.filter(p=>p.name!==name)].slice(0,32);
    updateList();
    try{localStorage.setItem(presets,JSON.stringify(library));status('已保存到本机')}
    catch(_){status('只能在本次打开期间保存，请导出 JSON')}
  };
  el('read').onclick=()=>read(library[+el('list').value]);
  function download(name,payload) {
    const blob=new Blob([JSON.stringify(payload,null,2)],{type:'application/json'});
    const a=document.createElement('a');
    a.href=URL.createObjectURL(blob);a.download=name+'.json';a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),15000);
  }
  el('export').onclick=()=>{
    const preset=snapshot();
    download('HNC-'+(preset.style==='liquid'?preset.recipe:preset.style),preset);
  };
  el('import').onclick=()=>el('json').click();
  el('json').onchange=async e=>{
    const file=e.target.files[0];if(!file)return;
    e.target.value='';
    if(file.size>65536){status('文件超过 64 KB');return}
    try{read(JSON.parse(await file.text()))}catch(_){status('无法读取，请选取导出的 JSON')}
  };
  el('default').onclick=()=>{
    values=defaults();setLgVariant(window.__HNC_PREVIEW_VARIANT__||'prism');
    setGlassTint(Number((window.__HNC_BOOT_PREFS__||{})['hnc6.glass_tint'] || '38'));
    paint();sync();status('已恢复光学与动效参数');
  };
  // Temporarily hide the app, keeping its actual wallpaper, optical program,
  // resolution, recipe, and parameter values. No extra context or image copy.
  const stage = document.createElement('section');
  stage.id='lab-study';stage.hidden=true;
  stage.setAttribute('role','dialog');
  stage.setAttribute('aria-modal','true');
  stage.setAttribute('aria-label','拖动试镜');
  stage.innerHTML=`
    <div class="study-head"><button id="study-back">返回调试</button><button id="study-shape">换成长条</button></div>
    <div id="study-lens" aria-hidden="true"></div>
    <div class="study-foot"><p id="study-help"></p><div role="group" aria-label="玻璃配方">
    ${Object.keys(recipes).map(k=>'<button data-recipe="'+k+'">'+recipes[k]+'</button>').join('')}
    </div></div>`;
  document.body.appendChild(stage);
  const specimen=stage.querySelector('#study-lens'), back=stage.querySelector('#study-back');
  const kind=stage.querySelector('#study-shape'),help=stage.querySelector('#study-help');
  let focusX,focusY,contactId=null,wide=false,pressure=0,last=0,demand=0,frame=0;
  function size(){
    const span=Math.min(innerWidth,innerHeight);
    const diameter=Math.round(Math.min(238,span*.49));
    specimen.style.width=(wide?Math.min(410,Math.round(innerWidth*.77)):diameter)+'px';
    specimen.style.height=(wide?Math.round(diameter*.46):diameter)+'px';
    focusX=innerWidth*.5;
    focusY=innerHeight*(innerWidth<innerHeight ? .36 : .44);
  }
  function animate(now) {
    frame=0;
    const k=1-Math.exp(-Math.max(1,Math.min(48,now-last))*(demand ? .031 : .019));
    last=now;
    pressure=motionOn()?pressure+(demand-pressure)*k:0;
    if (Math.abs(pressure-demand)<.005)pressure=demand;
    const grow=1+.065*pressure;
    specimen.style.transform='translate3d('+focusX+'px,'+focusY+'px,0) translate(-50%,-50%) scale('+grow+')';
    HNCOptics.isolate(specimen,pressure,now);
    if (motionOn() && Math.abs(pressure-demand)>.005)move();
  }
  function move(){if(!frame && !stage.hidden)frame=requestAnimationFrame(animate)}
  function point(e) {
    if (e.pointerId!==contactId) return;
    focusX=Math.min(innerWidth,Math.max(0,e.clientX));
    focusY=Math.min(innerHeight,Math.max(0,e.clientY));
    move();
  }
  function finish(e){
    if (e.pointerId!==contactId) return;
    contactId=null;demand=0;move();
  }
  function legends() {
    for (const btn of stage.querySelectorAll('[data-recipe]'))btn.setAttribute('aria-pressed',String(btn.dataset.recipe===S.lgVariant));
    kind.textContent=wide?'换成圆形':'换成长条';
    help.textContent=optical(HNCOptics.info.path)?'在壁纸上拖动，观察玻璃边缘':'当前只显示背景柔化';
  }
  function fit(){size();move()}
  function leave(){
    if(stage.hidden)return;
    cancelAnimationFrame(frame);
    frame=last=pressure=demand=0;
    contactId=null;
    window.removeEventListener('resize',fit);
    stage.hidden=true;
    delete html.dataset.studying;
    HNCOptics.isolate(null);
    open();
  }
  el('inspect').onclick=()=>{
    close();
    html.dataset.studying='';
    stage.hidden=false;
    legends();fit();
    window.addEventListener('resize',fit);
    back.focus({preventScroll:true});
  };
  back.onclick=leave;
  kind.onclick=()=>{wide=!wide;size();legends();move()};
  stage.addEventListener('pointerdown',e=>{
    if(!e.isPrimary || e.target.closest('button'))return;
    contactId=e.pointerId;
    stage.setPointerCapture(e.pointerId);
    demand=1;point(e);
  });
  stage.addEventListener('pointermove',point);
  for(const name of ['pointerup','pointercancel','lostpointercapture'])stage.addEventListener(name,finish);
  stage.addEventListener('click',e=>{
    e.stopPropagation();
    if (e.target.dataset.recipe){setLgVariant(e.target.dataset.recipe);legends();move()}
  });
  stage.addEventListener('keydown',e=>{
    if(e.key==='Escape'){e.preventDefault();leave();return}
    const offsets={ArrowUp:[0,-1],ArrowDown:[0,1],ArrowLeft:[-1,0],ArrowRight:[1,0]}[e.key];
    if(!offsets)return;
    e.preventDefault();
    focusX=Math.min(innerWidth,Math.max(0,focusX+offsets[0]*16));
    focusY=Math.min(innerHeight,Math.max(0,focusY+offsets[1]*16));move();
  });
  updateList();
  window.HNCLab=Object.freeze({open,close,read,snapshot,probe,probeImage});
})();
