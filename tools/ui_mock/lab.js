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
    zoom:        ['透镜放大',1,1.25,.01,1.08]
  };
  const themes = {liquid:'液态玻璃',frosted:'经典毛玻璃',default:'极简精密',cyber:'赛博机甲'};
  const recipes = {pure:'纯透无框',prism:'棱镜色散',dew:'凝脂水滴'};
  const modes = {light:'浅色',dark:'深色',auto:'跟随系统'};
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
    <header><strong>视觉调试</strong><small>离线演示</small>
    <button id="lab-dock">移到顶部</button><button id="lab-close" aria-label="关闭调试">完成</button></header>
    <nav aria-label="调试分组">
      <button data-group="scene">预览</button><button data-group="optics">光学</button>
      <button data-group="motion">动效</button><button data-group="files">预设</button>
    </nav>
    <div id="lab-inside">
      <section id="lab-scene">
        <div class="lab-pair">
          <select aria-label="界面风格" id="lab-style">${options(themes)}</select>
          <select aria-label="明暗" id="lab-mode">${options(modes)}</select>
        </div>
        <div class="lab-pair">
          <select aria-label="液态配方" id="lab-recipe">${options(recipes)}</select>
          <button id="lab-liquid">切换到液态玻璃</button>
        </div>
        ${slider('tint','玻璃浓度',0,100,1,'%')}
        <div class="lab-pair">
          <button id="lab-upload">导入壁纸</button>
          <select id="lab-bg" aria-label="测试背景">${options({none:'默认背景',custom:'本地图片',grid:'黑白网格',bands:'彩色边缘',flat:'纯灰底色',vivid:'高饱和度'})}</select>
        </div>
        <div class="lab-pair"><button id="lab-pause">暂停数据</button><button id="lab-clear">重置模拟数据</button></div>
        <p id="lab-risk" hidden>将清除本次模拟修改并重新载入。<button id="lab-confirm">确认重置</button></p>
      </section>
      <section id="lab-optics" hidden>${names.slice(0,13).map(parameter).join('')}</section>
      <section id="lab-motion" hidden>${names.slice(13).map(parameter).join('')}</section>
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
    el('list').replaceChildren(...(library.length ? library.map((p,i)=>new Option(p.name,i)) : [new Option('暂无预设','')]));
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
  function sync() {
    const liquid = motionTheme()==='liquid';
    el('style').value=motionTheme();el('mode').value=S.theme;el('recipe').value=S.lgVariant;
    el('recipe').disabled=!liquid;
    el('liquid').hidden=liquid;
    el('bg').value=html.dataset.probe || (S.wpId==='custom'?'custom':'none');
    html.style.setProperty('--scene-play',HNCMock.paused?'paused':'running');
    el('pause').textContent=HNCMock.paused?'恢复数据':'暂停数据';
    panel.querySelectorAll('[data-adjust]').forEach(input=>{
      const key=input.dataset.adjust;
      input.value=key==='tint'?S.glassTint:values[key];
      const satin=motionTheme()==='frosted' && ['blur','opacity','shadow','radius','saturation','brightness'].includes(key);
      input.disabled=key==='tint'?S.style!=='liquid':!liquid && !satin && (names.indexOf(key)<13 || ['stretch','zoom'].includes(key));
      showValue(input);
    });
    status(!liquid && (group==='optics'||group==='motion')?'折射与透镜参数仅液态玻璃可用':(group==='optics'&&!Hyalite.supported()?'当前浏览器仅支持背景柔化':''));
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
    panel.hidden=false;el('risk').hidden=true;tab(group);el('close').focus({preventScroll:true});
  }
  function close() {
    panel.hidden=true;trigger.focus({preventScroll:true});trigger.blur();
  }
  trigger.addEventListener('click',open);
  el('close').onclick=close;
  document.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&!panel.hidden){ e.preventDefault();e.stopImmediatePropagation();close(); }
  },true);
  panel.addEventListener('click',e=>{
    e.stopPropagation();
    if(e.target.dataset.group) tab(e.target.dataset.group);
  });
  el('dock').onclick=()=>{ el('dock').textContent=panel.classList.toggle('above')?'移到底部':'移到顶部'; };
  el('pause').onclick=()=>{ HNCMock.paused?HNCMock.resume():HNCMock.pause();sync(); };
  el('clear').onclick=()=>{ el('risk').hidden=!el('risk').hidden; };
  el('confirm').onclick=()=>HNCMock.reset();
  el('style').onchange=e=>{setStyle(e.target.value);sync()};
  el('mode').onchange=e=>{setTheme(e.target.value);sync()};
  el('recipe').onchange=e=>{setLgVariant(e.target.value);sync()};
  el('liquid').onclick=()=>{setStyle('liquid');sync()};
  const wp=document.getElementById('wp-file');
  wp.addEventListener('change',()=>{if(wp.files.length){delete html.dataset.probe;el('bg').value='custom'}});
  el('upload').onclick=()=>wp.click();
  function probe(value) {
    delete html.dataset.probe;
    if(value==='custom') {
      if (!S.wpCustom) {wp.click();return}
      S.wpId='custom';applyWallpaper();
    } else if(value==='none') {
      S.wpId='none';LS.set('hnc6.wp_id','none');applyWallpaper();
    } else if(['flat','grid','bands','vivid'].includes(value)) {
      // Clear the sampled scene and its luminance bands before a reference chart.
      S.wpId='none';applyWallpaper();html.dataset.probe=value;
      html.toggleAttribute('data-wp-texture',value==='grid'||value==='bands');
    }
    sync();
  }
  el('bg').onchange=e=>probe(e.target.value);
  // A production wallpaper choice always takes precedence over test charts.
  document.addEventListener('click',e=>{if(e.target.closest('[data-wp-pick]'))delete html.dataset.probe},true);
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
  el('export').onclick=()=>{
    const blob=new Blob([JSON.stringify(snapshot(),null,2)],{type:'application/json'});
    const a=document.createElement('a');
    a.href=URL.createObjectURL(blob);a.download='HNC-'+S.lgVariant+'.json';a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),15000);
  };
  el('import').onclick=()=>el('json').click();
  el('json').onchange=async e=>{
    const file=e.target.files[0];if(!file)return;
    e.target.value='';
    if(file.size>65536){status('文件超过 64 KB');return}
    try{read(JSON.parse(await file.text()))}catch(_){status('无法读取，请选取导出的 JSON')}
  };
  el('default').onclick=()=>{
    values=defaults();setLgVariant(window.__HNC_PREVIEW_VARIANT__||'prism');setGlassTint(38);
    paint();sync();status('已恢复光学与动效参数');
  };
  updateList();
  window.HNCLab=Object.freeze({open,close,read,snapshot,probe});
})();
