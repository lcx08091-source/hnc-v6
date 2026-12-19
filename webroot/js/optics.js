/* 光学分层。可控的壁纸在明确的几个窗口里折射。底栏与浮层前方可能有
 * 真实滚动内容，始终由浏览器合成。前景、文字和图表不进入纹理。 */
'use strict';
var lgOn = false;
var HNCOptics = (function () {
  var root = document.documentElement;
  var info = { path:'off', mode:'auto', draws:0, uploads:0, windows:0, quality:1, outputScale:1, gpuStatus:'' };
  var params = { blur:2, thickness:1, refraction:1, dispersion:1, highlight:1,
    fresnel:1, edge:1, saturation:1, brightness:1, curvature:1, opacity:1 };
  // CSS px: bevel, thickness, blur relative to 2px, channel split, light.
  var materials = {
    panel:[17,21,.79,.94,1.0], search:[12,15,.93,.86,1],
    round:[12,14,.67,.87,1], segment:[10,13,.88,.71,.91], menu:[13,15,2.12,.69,.87],
    control:[11,14,.78,.8,1], list:[13,14,1.23,.55,.76], readout:[14,16,1.16,.68,.81]
  };
  var shape = {
    pure:  [.54,.54,.63,.10,.49,.81,1.02],
    prism: [1,1,1,1,1,1,1.09],
    dew:   [1.35,1.39,1.68,.35,.88,1.05,1.04]
  };
  var routes = {
    devices: {'.net-overview':'panel','.device-query .search':'search','.device-query .dd-btn':'control','.quick-pills':'segment','#dev-list':'list','#dev-side':'readout','.device-actions':'control','#gops':'menu'},
    apps: {'.ahero':'panel','.seg':'segment','.app-cat-card':'readout','.search':'search'},
    vector: {'#v6-hero-card':'readout','.seg':'segment'},
    stats: {'.seg:not(.small)':'segment','.pu':'readout'},
    settings: {'.search':'search','.tool-rack':'readout','.seg':'segment','.scard-stack':'readout'}
  };
  var canvas, renderer, pending, attempts=0, failed=false;
  var surface, surfaceKey='', texture, src='', sourceImage, edge, edgeKey='';
  var frame=0, key='', lastTuning='', page, visible=[], ro, mo, sceneObserver;
  var gesture, lastMode, surfaceNodes=[], isolated=null, power=0;
  var reduced=typeof matchMedia==='function' ? matchMedia('(prefers-reduced-transparency: reduce)') : null;
  function eligible() {
    return lgOn && S.page!=='json-health' && info.mode!=='lite' && !(reduced && reduced.matches);
  }
  function path(value) {
    if (info.path!==value) info.path=value;
  }
  function request() {
    if (!frame && eligible() && !document.hidden) frame=requestAnimationFrame(paint);
  }
  function clear() {
    if (canvas) canvas.hidden=true;
    if (edge) edge.hidden=true;
    visible.forEach(function(el){el.removeAttribute('data-refract')});
    visible=[];
    info.windows=0;
    key='';
  }
  function dispose() {
    clear();
    if (renderer) renderer.destroy(true);
    if (canvas) canvas.remove();
    if (edge) { edge.remove(); edge=null; edgeKey=''; }
    gpuActive=false;
    renderer=canvas=texture=surface=null;
    surfaceKey='';
  }
  function fallback() {
    path(lgOn?'native':'off');
    clear();
  }
  // WebGPU is optional. Keep the WebGL scene alive until the replacement
  // has an adapter, a device and validated pipelines. Never reuse a canvas
  // with a different context type or install a late result from a prior mode.
  var generation=0, gpuPending=false, gpuFailed=false, gpuActive=false;
  function mount(node) {
    canvas=node;
    canvas.id='hnc-optics';
    canvas.hidden=true;
    canvas.setAttribute('aria-hidden','true');
    var behind=document.getElementById('hnc-wallpaper') || document.querySelector('.mesh');
    if (behind) behind.after(canvas); else document.body.prepend(canvas);
  }
  function gpuStart() {
    if (gpuPending || gpuFailed || gpuActive || !window.Hyalite) return;
    var token=++generation;
    var next=document.createElement('canvas');
    gpuPending=true;
    info.gpuStatus='正在检查 WebGPU 设备';
    function recover(error) {
      if (generation!==token) return;
      generation++;
      gpuPending=false;
      gpuFailed=true;
      info.gpuStatus='WebGPU 不可用，回退到兼容路径 · '+String(error.message || error).slice(0,90);
      if (gpuActive) {
        dispose();
        failed=false;
      }
      request();
    }
    if (!navigator.gpu || !Hyalite.createGPU) { recover('内核未提供接口'); return; }
    Hyalite.createGPU(next,recover).then(function(gpu){
      if (generation!==token || !eligible() || info.mode!=='gpu') { gpu.destroy(true); return; }
      gpuPending=false;
      dispose();
      failed=false;
      gpuActive=true;
      mount(next);
      renderer=gpu;
      info.gpuStatus='正在使用 WebGPU 多阶段渲染';
      request();
    }).catch(recover);
  }
  function engine() {
    if (!window.Hyalite) return false;
    if (info.mode==='gpu') gpuStart();
    if (renderer) return true;
    if (failed || !Hyalite.supported()) return false;
    mount(document.createElement('canvas'));
    canvas.addEventListener('webglcontextlost',function(e){
      if (canvas!==e.target) return;
      e.preventDefault();
      // GPU objects from the lost generation cannot be reused or deleted
      // on a restored context. Only keep the canvas for its restore event.
      renderer=texture=surface=null;
      surfaceKey='';
      fallback(); failed=true;
    });
    canvas.addEventListener('webglcontextrestored',function(e){
      if (canvas!==e.target) return;
      dispose(); failed=false; collect();
    });
    renderer=Hyalite.create(canvas);
    if (!renderer) { failed=true; dispose(); return false; }
    return true;
  }
  function wallpaper(url, decoded) {
    if (url===src) return;
    src=url;
    sourceImage=null;
    if (!url) { request(); return; }
    // The blurred wallpaper already exists in the inactive/active canvas
    // pair. Retain its identity on renderer remount without URL encoding.
    if (url instanceof HTMLCanvasElement) {
      texture=null; edgeKey='';
      if (eligible()) { sourceImage=url; request(); }
      return;
    }
    // Never fetch an external URL or retain superseded thumbnail rasters.
    if (!/^(?:data:image\/|blob:)/i.test(url)) { fallback(); return; }
    if (!eligible()) return;
    if (decoded && decoded.width && decoded.height) {
      sourceImage=decoded;
      request();
      return;
    }
    var img=new Image();
    img.onload=function(){if(eligible() && src===url){sourceImage=img;request()}};
    img.onerror=function(){if(src===url) fallback()};
    img.src=url;
  }
  function prepare() {
    var w=innerWidth,h=innerHeight;
    if (w<1 || h<1) return false;
    var dpr=Math.min(2,devicePixelRatio||1,Math.sqrt(1800000/(w*h)));
    var probe=root.dataset.probe;
    var paper=root.hasAttribute('data-wp-ready');
    var shade=root.dataset.theme==='dark' && S.lgNightDim!=null ? S.lgNightDim : +S.wpDim/100;
    var dim=paper && !probe ? Math.max(0,Math.min(.75,shade||0)) : 0;
    info.dim=dim;
    var stamp=[w,h,dpr,probe].join('/');
    if (probe && window.HNCLab && window.HNCLab.probeImage) {
      if (!surface || surfaceKey!==stamp) surface=window.HNCLab.probeImage(probe,w,h,dpr);
    } else surface=paper ? sourceImage : document.querySelector('.mesh .current');
    if (!surface || !surface.width || !surface.height || !engine()) return false;
    if (texture!==surface || surfaceKey!==stamp) {
      renderer.source(surface,w,h,dpr,dim);
      texture=surface; surfaceKey=stamp;
      info.uploads++; key='';
    }
    renderer.shade(dim);
    return true;
  }
  // Alpha lives in this 19 CSS px crop, never on an ancestor of a popover.
  // Match the exact wallpaper cover transform and scrim. No screen readback,
  // layout per scroll, clone of the DOM, or full-page intermediate texture.
  function backdropEdge(top) {
    var id=info.uploads+'/'+info.dim+'/'+top;
    if (edge && edgeKey===id) { if (edge.hidden) edge.hidden=false; return; }
    if (!edge) {
      var host=document.getElementById('pages');
      if (!host) return;
      edge=document.createElement('canvas');
      edge.id='lg-scroll-edge';
      edge.setAttribute('aria-hidden','true');
      host.appendChild(edge);
    }
    var dpr=Math.min(2,devicePixelRatio||1), w=innerWidth, h=innerHeight;
    var sw=surface.naturalWidth||surface.width, sh=surface.naturalHeight||surface.height;
    var fit=Math.max(w/sw,h/sh);
    edge.width=Math.round(w*dpr);
    edge.height=Math.round(19*dpr);
    var ctx=edge.getContext('2d');
    if (!ctx) { edge.hidden=true; return; }
    ctx.drawImage(surface,(sw-w/fit)/2,(sh-h/fit)/2+top/fit,w/fit,19/fit,0,0,edge.width,edge.height);
    ctx.fillStyle='rgba(0,0,0,'+info.dim+')';
    ctx.fillRect(0,0,edge.width,edge.height);
    var fade=ctx.createLinearGradient(0,0,0,edge.height);
    fade.addColorStop(0,'#000');fade.addColorStop(.08,'#000');
    fade.addColorStop(.86,'rgba(0,0,0,.04)');fade.addColorStop(1,'transparent');
    ctx.globalCompositeOperation='destination-in';
    ctx.fillStyle=fade;
    ctx.fillRect(0,0,edge.width,edge.height);
    edge.hidden=false;edgeKey=id;
  }
  function field(kind) {
    var a=materials[kind], b=shape[normLgVariant(S.lgVariant)] || shape.pure;
    var tint=glassTintVars(S.glassTint);
    return {bevel:a[0]*b[0]*params.edge,thickness:a[1]*b[1]*params.thickness,
      blur:params.blur*a[2]*b[2]*(1+tint.up*.55-tint.dn*.22),
      dispersion:a[3]*b[3]*params.dispersion,highlight:a[4]*b[4]*params.highlight,
      refraction:b[5]*params.refraction,curvature:params.curvature,fresnel:params.fresnel,
      saturation:b[6]*params.saturation,brightness:params.brightness};
  }
  // Solve only for the missing part of the local contrast. The existing
  // CSS pigment remains on top of the texture, including pressed states.
  // A clear window (zero CSS pigment) only bends the light behind it.
  // Don't add an exposure veil to unpainted surfaces.
  function exposure(kind,style) {
    if (isolated || !params.opacity || kind==='menu') return 0;
    var color=style.backgroundColor;
    var alpha=color.startsWith('rgba(') ? parseFloat(color.slice(color.lastIndexOf(',')+1)) : 1;
    if (alpha<=0 || alpha>=.73 || !Number.isFinite(alpha)) return 0;
    var dark=root.dataset.theme==='dark';
    var read=kind==='list'||kind==='readout';
    var need=read ? .535 : .49;
    if (root.hasAttribute('data-wp-texture')) need+=.039;
    if (dark) need+=.083;
    var gap=need*Math.min(1,params.opacity)-alpha*(dark ? .925 : 1);
    return (dark?-1:1)*Math.min(.61,Math.max(0,gap/(1-alpha)));
  }
  // Quality follows measured scroll speed in CSS px/ms. Long animation
  // frames increase the reduction on the next moving frame. Stationary
  // content never starts a quality feedback loop. Pressure uses the same
  // sampler as a still frame, with a moving contact in the shader.
  var motion={at:0, y:0, speed:0, lastFrame:0, cost:0, q:1};
  function resetMotion() {
    motion.at=motion.lastFrame=motion.speed=motion.cost=0;
    motion.y=page?page.scrollTop:0;
    info.quality=motion.q=1;
  }
  function fidelity(now,sliding) {
    if (!sliding && !motion.at && motion.q===1) return 1;
    if (sliding) motion.at=now;
    var dt=Math.max(1,now-motion.lastFrame);
    var age=Math.max(0,now-motion.at);
    var moving=sliding || (motion.at && age<55);
    if (moving && motion.lastFrame && dt<110) {
      var overload=Math.min(1,Math.max(0,(dt-19)/16));
      motion.cost+=(overload-motion.cost)*(overload>motion.cost ? .48 : .09);
    }
    var speed=sliding?1.5:motion.speed;
    var target=1;
    if (moving) {
      target=Math.max(.04, .84-1.07*speed/(.65+speed)-.48*motion.cost);
    }
    var gain=target<motion.q ? .78 : 1-Math.exp(-Math.min(dt,50)/50);
    motion.q+=(target-motion.q)*gain;
    // Both renderers have all their spectral taps from .76 and restore
    // native resolution at .94. The remaining recovery frames are identical.
    if (!moving && (motion.q>=.94 || age>360)) resetMotion();
    else {
      motion.lastFrame=now;
      // Revisit for a short, finite recovery after the last event.
      request();
    }
    info.quality=Math.round(motion.q*100)/100;
    return info.quality;
  }
  // During a continuous appearance edit, keep full spectral sampling and
  // only limit the output size of the large wallpaper windows. The slider,
  // text, the photograph itself and the native dock are compositor layers.
  var adjustTimer=0, editScale=1, tintInput=null, tintWindows=[];
  // Keep changing variables off :root during the gesture. Reading the
  // range's computed palette once per paint lets the same CSS expressions
  // drive these surfaces and the final document, including custom recipes.
  function startTint(input) {
    tintInput=input;
    function add(selector,token,soft) {
      document.querySelectorAll(selector).forEach(function(el) {
        tintWindows.push({el:el,token:token,soft:soft});
      });
    }
    add('.sample,.top-tools,#p-settings .settings-query,#p-settings .settings-anchor .set-top-meta>.seg',
        '--lg-control','--native-control');
    add('#p-settings .settings-anchor .set-top-meta>.linkish','--lg-control');
    add('.tabbar-bg','--rail-fill');
    add('#p-settings .scard-stack.glass,#p-settings .tool-rack.glass','--reading','--native-reading');
    add('#p-settings .set-lv-hd,#p-settings .wrap>.foot','--reading','--micro');
    add('#p-settings .focus-settings.focus-surface','--focus-tint','--read-blur');
    add('#p-settings .fd-hero','--clear','--native-control');
  }
  function paintTint() {
    if (!tintInput.isConnected || S.page!=='settings') return endAdjustment();
    var tint=glassTintVars(S.glassTint);
    tintInput.style.setProperty('--gx-up',tint.up.toFixed(3));
    tintInput.style.setProperty('--gx-dn',tint.dn.toFixed(3));
    tintInput.style.setProperty('--microblur',field('panel').blur.toFixed(2)+'px');
    tintInput.style.setProperty('--listblur',field('list').blur.toFixed(2)+'px');
    var style=getComputedStyle(tintInput), fills={};
    tintWindows.forEach(function(win) {
      if (!(win.token in fills)) fills[win.token]=style.getPropertyValue(win.token);
      if (win.soft && !(win.soft in fills)) fills[win.soft]=style.getPropertyValue(win.soft);
    });
    tintWindows.forEach(function(win) {
      win.el.style.setProperty('--edit-fill',fills[win.token]);
      if (win.soft) win.el.style.setProperty('--edit-micro',fills[win.soft]);
    });
  }
  function endAdjustment() {
    clearTimeout(adjustTimer);
    adjustTimer=0;
    editScale=1;
    if (!tintInput) return;
    ['--gx-up','--gx-dn','--microblur','--listblur'].forEach(function(k){tintInput.style.removeProperty(k)});
    tintWindows.forEach(function(win) {
      win.el.style.removeProperty('--edit-fill');
      if (win.soft) win.el.style.removeProperty('--edit-micro');
    });
    tintInput=null;
    tintWindows=[];
    applyGlassTint(S.glassTint);
  }
  function adjust(kind,continuous,input) {
    if (!eligible() || isolated || document.hidden) return false;
    var local=continuous && input && input.id==='appearance-tint' &&
      S.page==='settings' && window.CSS && CSS.registerProperty &&
      (info.path==='webgl'||info.path==='webgpu');
    if (tintInput && (!local || input!==tintInput)) endAdjustment();
    if (local && !tintInput) startTint(input);
    clearTimeout(adjustTimer);
    editScale=1;
    if (continuous && root.dataset.lgScope!=='controls') {
      // Blur additionally rebuilds the source texture at each radius.
      editScale=kind==='blur' ? .42 : .65;
    }
    if (editScale<1 || local) {
      adjustTimer=setTimeout(function(){endAdjustment();request()},150);
    }
    // Blurs request a paint when the raster changes. A discrete commit
    // of the same radius cancels the timer but still needs full resolution.
    if (kind!=='blur' || (!continuous && info.outputScale<1)) request();
    return !!local;
  }
  function paint(now) {
    frame=0;
    if (!eligible() || document.hidden) return;
    try {
      if (tintInput) paintTint();
      if (!isolated && surfaceNodes.some(function(pair){return !pair[0].isConnected})) collect();
      if (!prepare()) return fallback();
      var sliding=!isolated && page && page.hasAttribute('data-glide');
      var limit=isolated || root.dataset.lgScope==='controls' ? 1 : editScale;
      var items=[], nodes=[], signature=[lastTuning,info.dim,limit,S.glassTint];
      var clip=page && page.getBoundingClientRect();
      if (clip && !isolated) backdropEdge(clip.top);
      var pressure=0;
      if (gesture) {
        var t=Math.min(1,Math.max(0,now-gesture.time)/(gesture.release?230:95));
        pressure=gesture.release?gesture.from*Math.pow(1-t,3):1-Math.pow(1-t,3);
        gesture.energy=pressure;
        if (t<1) request();
        else if (gesture.release) gesture=null;
      }
      var targets=isolated?[[isolated,'panel',true]]:surfaceNodes;
      if (sliding) {
        targets=surfaceNodes.slice();
        document.querySelectorAll('.page[data-glide]').forEach(function(outgoing){
          if (outgoing!==page) routeWindows(outgoing,targets);
        });
      }
      targets.forEach(function(pair) {
        var el=pair[0], kind=pair[1], fixed=pair[2];
        if (!el.isConnected || el.hidden) return;
        var rect=el.getBoundingClientRect();
        var min=fixed||!clip ? 0 : clip.top;
        if (rect.width<4 || rect.height<4 || rect.right<=0 || rect.left>=innerWidth || rect.bottom<=min || rect.top>=innerHeight) return;
        var style=getComputedStyle(el);
        if (style.visibility==='hidden') return;
        var radius=style.borderTopLeftRadius;
        var half=Math.min(rect.width,rect.height)*.5;
        var r=Math.min(half,radius.includes('%')?half:parseFloat(radius)||0);
        if (r<3) return;
        // An accordion below the fold can change the full list height on
        // every transition frame. Do not redraw a stationary visible region.
        if (kind==='list') {
          var start=Math.max(min-r,rect.y), end=Math.min(innerHeight+r,rect.bottom);
          rect={x:rect.x,y:start,width:rect.width,height:end-start};
        }
        var touched=gesture && el===gesture.el;
        var item=Object.assign(field(kind),{x:rect.x,y:rect.y,w:rect.width,h:rect.height,
          r:r,exposure:exposure(kind,style),clipTop:min,clipBottom:innerHeight,energy:isolated?power:touched?pressure:0,
          px:touched?gesture.x-rect.x:rect.width/2,py:touched?gesture.y-rect.y:rect.height/2});
        signature.push(kind,rect.x,rect.y,rect.width,rect.height,r,min,item.exposure,item.energy,item.px,item.py);
        nodes.push(el);
        items.push(item);
      });
      if (!items.length) return fallback();
      // A long list can scroll underneath stationary glass. If all clipped
      // windows are unchanged we can keep the completed full-resolution
      // surface instead of downsampling, clearing and redrawing it.
      var geometry=signature.join(':');
      var cached=!sliding && geometry+'@1'===key;
      var quality=isolated || cached ? 1 : fidelity(now,sliding);
      // The lowest resolution tier uses a single ray throughout [0,.10].
      // Continue following the geometry even at maximum scroll speed.
      var sig=geometry+'@'+Math.max(.10,quality);
      if (sig!==key) {
        info.outputScale=renderer.draw(items,quality,limit);
        key=sig; info.draws++;
      }
      visible.forEach(function(el){if(nodes.indexOf(el)<0)el.removeAttribute('data-refract')});
      visible=nodes;
      items.forEach(function(item,i){
        if (!nodes[i].hasAttribute('data-refract')) nodes[i].setAttribute('data-refract','');
      });
      canvas.hidden=false;
      info.windows=items.length;
      path(gpuActive?'webgpu':'webgl');
    } catch (error) {
      console.warn('HNC optics',String(error));
      if (gpuActive) {
        gpuFailed=true;
        info.gpuStatus='WebGPU 绘制失败，回退到兼容路径';
        dispose(); request(); return;
      }
      failed=true; fallback(); dispose();
    }
  }

  // Sample only outer surfaces. Keep one continuous reading material
  // for the whole device list. Never turn individual rows into lenses.
  function routeWindows(host,out) {
    var map=routes[host.dataset.page || host.id.slice(2)] || {};
    var controls=root.dataset.lgScope==='controls';
    var fusion=root.dataset.layout==='fusion';
    var focus=fusion || root.dataset.layout==='focus';
    // Fusion keeps one optical summary above the reading plane. Any
    // segmented controls or buttons inside share that window.
    var hero=fusion && host.querySelector('.net-overview,.fd-hero');
    if (hero) out.push([hero,'panel',false]);
    if (focus && !controls) {
      host.querySelectorAll('.focus-surface').forEach(function (el) {
        if (!(hero && hero.contains(el)) && !el.parentElement.closest('.focus-surface')) out.push([el,'list',false]);
      });
    }
    Object.keys(map).forEach(function(q){
      var kind=map[q];
      if (controls && (kind==='panel'||kind==='readout'||kind==='list')) return;
      var el=host.querySelector(q);
      if (!el || (hero && hero.contains(el)) || (focus && el.closest('.focus-surface'))) return;
      out.push([el,kind,false]);
    });
  }
  function collect() {
    if (!eligible()) return;
    surfaceNodes=[];
    if (ro) ro.disconnect();
    ['.top-tools','.sample'].forEach(function(q){
      var el=document.querySelector(q);
      if (el) surfaceNodes.push([el,'round',true]);
    });
    if (page) routeWindows(page,surfaceNodes);
    if (ro) surfaceNodes.forEach(function(pair){ro.observe(pair[0])});
    if (ro && page) {
      ro.observe(page);
      var body=page.querySelector('.wrap');
      if (body) ro.observe(body);
    }
    request();
  }
  function scroll(e) {
    if (e.target!==page || !eligible() || isolated) return;
    var now=performance.now(), dt=now-motion.at, y=page.scrollTop;
    var velocity=Math.min(5,Math.abs(y-motion.y)/Math.max(5,dt>90?16:dt));
    if (velocity>0) {
      motion.speed=dt>90?velocity:motion.speed*.58+velocity*.42;
      motion.at=now;
      motion.y=y;
      gesture=null;
      request();
    }
  }
  function down(e) {
    if (e.isPrimary===false || e.button>0 || isolated || !eligible() || !motionOn() || !fxOn('press')) return;
    var el=e.target.closest && e.target.closest('[data-refract]');
    if (!el || el.id==='dev-list' || el.id==='dev-side' || visible.indexOf(el)<0 || e.target.closest('#spark')) return;
    gesture={el:el,x:e.clientX,y:e.clientY,id:e.pointerId,energy:0,time:performance.now()};
    request();
  }
  function up(e) {
    if (!gesture || gesture.id!==e.pointerId) return;
    gesture.release=true; gesture.from=Math.max(.20,gesture.energy); gesture.time=performance.now();
    request();
  }
  // Some Android hosts suspend the surface without dispatching pointercancel.
  // Clear optical pressure on loss of focus even if the app stays visible.
  function loseContact() {
    if (!gesture) return;
    gesture=null;
    request();
  }
  function visibility() {
    if (document.hidden) {
      endAdjustment();
      loseContact();
      if (frame) cancelAnimationFrame(frame);
      frame=0;
      resetMotion();
    } else request();
  }
  function watch() {
    if (typeof ResizeObserver!=='undefined') ro=new ResizeObserver(request);
    mo=new MutationObserver(collect);
    sceneObserver=new MutationObserver(function(changes) {
      if (changes.some(function(c){return c.attributeName==='data-lg-scope'||c.attributeName==='data-layout'})) collect();
      else request();
    });
    sceneObserver.observe(root,{attributes:true,attributeFilter:['data-probe','data-wp-ready','data-theme','data-lg-scope','data-layout']});
    var scene=document.querySelector('.mesh');
    if (scene) sceneObserver.observe(scene,{childList:true});
    window.addEventListener('resize',request);
    window.addEventListener('blur',loseContact);
    window.addEventListener('pagehide',loseContact);
    document.addEventListener('visibilitychange',visibility);
    document.addEventListener('scroll',scroll,{capture:true,passive:true});
    document.addEventListener('pointerdown',down,{capture:true,passive:true});
    document.addEventListener('pointerup',up,true);
    document.addEventListener('pointercancel',up,true);
  }
  function stop() {
    endAdjustment();
    if (frame) cancelAnimationFrame(frame);
    generation++; gpuFailed=gpuPending=false;
    info.gpuStatus='';
    resetMotion();
    frame=0;
    if (mo) mo.disconnect();
    if (ro) ro.disconnect();
    if (sceneObserver) sceneObserver.disconnect();
    window.removeEventListener('resize',request);
    window.removeEventListener('blur',loseContact);
    window.removeEventListener('pagehide',loseContact);
    document.removeEventListener('visibilitychange',visibility);
    document.removeEventListener('scroll',scroll,true);
    document.removeEventListener('pointerdown',down,true);
    document.removeEventListener('pointerup',up,true);
    document.removeEventListener('pointercancel',up,true);
    mo=ro=sceneObserver=page=gesture=null;
    surfaceNodes=[];
    lastTuning='';
    sourceImage=null;
    fallback(); dispose();
  }
  function rebind(refresh,retry) {
    lgOn=S.style==='liquid' && S.glassMode!=='frosted' && !(typeof lowFx==='function' && lowFx());
    var on=eligible();
    if (on!==lastMode) {
      lastMode=on;
      if (window.HNCDock) HNCDock.enable(on);
      if (on) {
        lastTuning='';
        watch();
        if (src && !sourceImage) {
          var selected=src;
          src='';
          wallpaper(selected);
        }
      } else {stop();failed=false}
    }
    if (!lgOn) {path('off');return}
    var signature=[S.lgVariant,S.glassTint,JSON.stringify(params)].join('/');
    var changed=signature!==lastTuning;
    if (changed) {
      lastTuning=signature;
      if (on && window.HNCDock) HNCDock.tune(S.lgVariant,params);
      if (on && window.HNCLiquid && HNCLiquid.tune) HNCLiquid.tune(S.lgVariant,params);
      var v=field('panel');
      root.style.setProperty('--microblur',v.blur.toFixed(2)+'px');
      root.style.setProperty('--listblur',field('list').blur.toFixed(2)+'px');
      root.style.setProperty('--glass-sat',v.saturation);
      root.style.setProperty('--glass-light',v.brightness);
    }
    if (!on) {path('native');return}
    if (!window.Hyalite && !pending && (!attempts || retry)) {
      var stub=document.querySelector('script[data-hnc-src^="hyalite.js?"]');
      if (stub) {
        pending=true;
        loadOptionalAsset(stub,attempts++,function(){return !!window.Hyalite},function(error){
          pending=false;
          if (!error) request();
        });
      }
    }
    var active=document.getElementById('p-'+S.page);
    if (active!==page) {
      gesture=null;
      page=active;
      resetMotion();
      mo.disconnect();
      if (page) mo.observe(page,{childList:true});
      collect();
    } else if (refresh) collect();
    else if (changed || !renderer || surfaceNodes.some(function(pair){return !pair[0].isConnected})) request();
  }
  function tune(values) {
    Object.keys(params).forEach(function(k){
      if (values && Number.isFinite(values[k])) params[k]=Math.max(0,Math.min(k==='blur'?32:5,values[k]));
    });
    rebind(true);
  }
  // A single surface can be inspected on the unmodified wallpaper. Its
  // owner supplies a frame timestamp so its transform and light stay in sync.
  function isolate(el,value,now) {
    isolated=el;
    gesture=null;
    power=Math.min(1,Math.max(0,+value||0));
    if (!eligible()) return;
    if (frame) cancelAnimationFrame(frame);
    resetMotion();
    paint(now||performance.now());
  }
  function mode(value) {
    if (value==='auto'||value==='lite'||value==='gpu') {
      if (info.mode!==value || (value==='gpu' && gpuFailed) || (value==='auto' && failed)) {
        generation++;
        gpuPending=gpuFailed=failed=false;
        // A lost WebGL canvas can still be waiting for a restore event.
        // Retire it before clearing the failure state and mounting a new one.
        if (gpuActive || (canvas && !renderer)) dispose();
        info.gpuStatus='';
      }
      info.mode=value;
      root.toggleAttribute('data-optics-lite',value==='lite');
      rebind(true,true);
    }
    return info.mode;
  }
  function lens(contact,center) {if (lastMode && window.HNCDock) HNCDock.update(contact,center)}
  if (reduced && reduced.addEventListener) reduced.addEventListener('change',function(){rebind(true)});
  return {tune:tune,lens:lens,adjust:adjust,rebind:rebind,wallpaper:wallpaper,mode:mode,info:info,isolate:isolate};
})();
function rebindHyaliteTargets(g,forceRefresh,retry) { HNCOptics.rebind(!!forceRefresh,retry); }
function refreshHyaliteTargets() { HNCOptics.rebind(true); }
function syncHyaliteTint() { HNCOptics.rebind(false); }
function liquidGlass() { HNCOptics.rebind(false,true); }
/* The moving thumb samples the actual scrolled DOM and a separate inert
   mirror of the tab strip. Both use the same curved section. The latter
   only bends at the two ends, leaving the center of a label sharp. */
var HNCDock = (function () {
  var thumb, rail, svg, observer, active = false;
  var range = 29, amplitude = range, split = 0;
  var currentMap, spareMap, nextSize, mapTimer = 0;

  function filterMarkup(amount, separation, mirror) {
    function sample(scale, middle) {
      return '<feDisplacementMap in="SourceGraphic" in2="normals" xChannelSelector="R" yChannelSelector="G" scale="' +
        scale.toFixed(3) + '"' + (middle ? ' result="ray"' : '') + '/>';
    }
    if (!separation) return sample(amount, true);
    return [-1, 0, 1].map(function (offset, i) {
      var channels = Array(20).fill(0);
      channels[i * 6] = channels[18] = 1;
      return sample(amount + offset * separation, !offset) +
        '<feColorMatrix values="' + channels.join(' ') + '" result="c' + i + '"/>';
    }).join('') +
      // Disjoint channels add in screen mode without summing the alpha
      // of antialiased strokes. Keep the center ray in the projection.
      '<feBlend in="c0" in2="c1" mode="screen" result="rg"/>' +
      '<feBlend in="rg" in2="c2" mode="screen"/>' +
      (mirror ? '<feComposite in2="ray" operator="arithmetic" k2=".69" k3=".31" result="sharp"/>' : '');
  }
  function applyMaps() {
    svg.querySelector('#dock-bend feImage').setAttribute('href', currentMap.backdrop);
    svg.querySelector('#dock-image feImage').setAttribute('href', currentMap.rim);
    // At low pixel ratios a fixed .26 CSS px can round to no sampling.
    // Smooth the displaced contour at subpixel scale. The central ray
    // stays sharp, as do the five original icons and their hit targets.
    var sigma = Math.min(.61, Math.max(.26, .74 / (window.devicePixelRatio || 1)));
    svg.querySelector('#dock-image feGaussianBlur').setAttribute('stdDeviation', sigma.toFixed(3));
  }
  function configure() {
    function stage(id, contents) {
      return '<filter id="' + id + '" x="0" y="0" width="1" height="1" filterUnits="objectBoundingBox" color-interpolation-filters="sRGB">' +
        '<feImage preserveAspectRatio="none" result="normals"/>' + contents + '</filter>';
    }
    var separate = Math.min(split * 1.95, amplitude * .22);
    // The unused blue channel of the second field marks high-curvature
    // pixels. Only these need anti-aliasing after the displacement pass.
    var rimAA = '<feGaussianBlur result="aa"/>' +
      '<feColorMatrix in="normals" values="0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 0" result="edge"/>' +
      '<feComposite in="' + (separate ? 'sharp' : 'ray') + '" in2="edge" operator="out" result="center"/>' +
      '<feComposite in="aa" in2="edge" operator="in"/>' +
      '<feComposite in2="center" operator="arithmetic" k2="1" k3="1"/>';
    svg.innerHTML = '<defs>' + stage('dock-bend', filterMarkup(amplitude, split)) +
      stage('dock-image', filterMarkup(amplitude, separate, true) + rimAA) + '</defs>';
    applyMaps();
  }
  function tune(variant, params) {
    var profile = variant === 'pure' ? .53 : variant === 'dew' ? 1.14 : 1;
    var strength = range * Math.min(1.55, profile * params.thickness * params.refraction);
    var separation = variant === 'prism' ? strength * .062 * params.dispersion : 0;
    if (strength === amplitude && separation === split) return;
    amplitude = strength;
    split = separation;
    if (svg) configure();
  }
  function renderMaps(size) {
    var dpr = size.dpr, w = Math.round(size.w * dpr), h = Math.round(size.h * dpr);
    var surface = document.createElement('canvas');
    surface.width = w; surface.height = h;
    var ctx = surface.getContext('2d');
    if (!ctx) return;
    var image = ctx.createImageData(w, h);
    var rim = ctx.createImageData(w, h);
    var unit = 255 / (range * dpr);
    var radius = Math.min(w, h) / 2, bevel = radius * .39;
    for (var y = 0; y < h; y++) {
      for (var x = 0; x < w; x++) {
        var u = x + .5 - w / 2, v = y + .5 - h / 2;
        var nx = Math.sign(u) * Math.max(0, Math.abs(u) + radius - w / 2);
        var ny = Math.sign(v) * Math.max(0, Math.abs(v) + radius - h / 2);
        var len = Math.sqrt(nx * nx + ny * ny);
        var t = Math.max(0, Math.min(1, (len - radius + bevel) / bevel));
        // Rounded section. A ray entering glass from air bends toward the normal.
        var angle = t * t * 1.4;
        var bend = 12 * dpr * Math.tan(angle - Math.asin(Math.sin(angle) / 1.48)) / (len || 1);
        var p = 4 * (y * w + x);
        image.data[p] = 127.5 - unit * (nx * bend + u * .09);
        image.data[p + 1] = 127.5 - unit * (ny * bend + v * .09);
        image.data[p + 3] = 255;
        // The regular zoom is handled by the DOM. Add curvature only
        // where the point is in the shoulder of a rounded end cap.
        var edge = .47 * bevel * t * t * Math.min(1, Math.abs(nx) * 2 / radius) / (len || 1);
        rim.data[p] = 127.5 - unit * nx * edge;
        rim.data[p + 1] = 127.5 - unit * ny * edge;
        rim.data[p + 2] = Math.min(220, t * 310);
        rim.data[p + 3] = 255;
      }
    }
    ctx.putImageData(image, 0, 0);
    var backdrop = surface.toDataURL();
    ctx.putImageData(rim, 0, 0);
    return {key: size.key, backdrop: backdrop, rim: surface.toDataURL()};
  }
  // Keep exactly two resting geometries, with and without search. An
  // interrupted resize continues stretching the previous normalized map.
  // No canvas allocation or filter replacement while dragging.
  function installMap() {
    mapTimer = 0;
    if (!thumb || !nextSize || active) return;
    var pair = spareMap && spareMap.key === nextSize.key ? spareMap : renderMaps(nextSize);
    nextSize = null;
    if (!pair) return;
    spareMap = currentMap;
    currentMap = pair;
    if (svg) return applyMaps();
    svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('width','0');
    svg.setAttribute('height','0');
    svg.setAttribute('aria-hidden','true');
    svg.style.position = 'absolute';
    document.body.appendChild(svg);
    configure();
  }
  function build(entries) {
    if (!thumb || entries[0].target !== thumb) return;
    clearTimeout(mapTimer);
    mapTimer = 0;
    nextSize = null;
    var rect = entries[0].contentRect;
    var w = Math.round(rect.width), h = Math.round(rect.height);
    if (!w || !h || w > 160 || h > 96) return;
    var dpr = Math.min(2, Math.max(1, window.devicePixelRatio || 1));
    var key = w + '/' + h + '/' + dpr;
    if (currentMap && currentMap.key === key) return;
    nextSize = {key: key, w: w, h: h, dpr: dpr};
    if (!svg) installMap();
    else if (!active) mapTimer = setTimeout(installMap, 100);
  }
  function update(contact, center) {
    var bend = !!svg && !!center && contact > (active ? .012 : .04);
    if (bend) {
      rail.style.setProperty('--focus-x', center.x.toFixed(2) + 'px');
      rail.style.setProperty('--focus-y', center.y.toFixed(2) + 'px');
      rail.style.setProperty('--focus-size', center.rx.toFixed(2) + 'px ' + center.ry.toFixed(2) + 'px');
      rail.style.setProperty('--transmission', (1 - .94 * contact).toFixed(2));
    }
    if (bend === active) return;
    thumb.toggleAttribute('data-bend', bend);
    rail.toggleAttribute('data-aperture', bend);
    active = bend;
    if (!active) {
      ['--focus-x','--focus-y','--focus-size','--transmission'].forEach(function (name) {
        rail.style.removeProperty(name);
      });
      if (nextSize && !mapTimer) mapTimer = setTimeout(installMap, 100);
    }
  }
  function enable(on) {
    if (!on) {
      update(0);
      if (observer) observer.disconnect();
      clearTimeout(mapTimer);
      mapTimer = 0;
      currentMap = spareMap = nextSize = null;
      if (svg) svg.remove();
      observer = svg = thumb = rail = null;
    } else if (!observer && window.ResizeObserver && window.CSS &&
               CSS.supports('backdrop-filter','url(#dock-bend)') && /Chrom(e|ium)/.test(navigator.userAgent)) {
      thumb = document.getElementById('lens');
      rail = document.querySelector('#tabbar > .tabbar-bg');
      if (!thumb || !rail) return;
      observer = new ResizeObserver(build);
      observer.observe(thumb);
    }
  }
  return { enable: enable, update: update, tune: tune };
})();
