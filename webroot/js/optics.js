/* 光学分层。可控的壁纸在明确的几个窗口里折射。底栏与浮层前方可能有
 * 真实滚动内容，始终由浏览器合成。前景、文字和图表不进入纹理。 */
'use strict';
var lgOn = false;
var HNCOptics = (function () {
  var root = document.documentElement;
  var info = { path:'off', mode:'auto', draws:0, uploads:0, windows:0 };
  var params = { blur:2, thickness:1, refraction:1, dispersion:1, highlight:1,
    fresnel:1, edge:1, saturation:1, brightness:1, curvature:1 };
  // CSS px: bevel, thickness, blur relative to 2px, channel split, light.
  var materials = {
    panel:[17,21,.79,.94,1.0], search:[12,15,.93,.86,1],
    round:[12,14,.67,.87,1], segment:[10,13,.88,.71,.91],
    control:[11,14,.78,.8,1], list:[13,14,1.23,.55,.76], readout:[14,16,1.16,.68,.81]
  };
  var shape = {
    pure:  [.54,.54,.63,.10,.49,.81,1.02],
    prism: [1,1,1,1,1,1,1.09],
    dew:   [1.35,1.39,1.68,.35,.88,1.05,1.04]
  };
  var routes = {
    devices: {'.net-overview':'panel','.device-query .search':'search','.device-query .dd-btn':'control','.quick-pills':'segment','#dev-list':'list','.device-actions':'control'},
    apps: {'.ahero':'panel','.seg':'segment','.app-cat-card':'readout','.search':'search'},
    vector: {'#v6-hero-card':'readout','.seg':'segment'},
    stats: {'.seg:not(.small)':'segment','.pu':'readout'},
    settings: {'.search':'search','.tool-rack':'readout','.seg':'segment','.scard-stack':'readout'}
  };
  var canvas, renderer, pending, attempts=0, failed=false;
  var surface, surfaceKey='', texture, src='', sourceImage;
  var frame=0, key='', lastTuning='', timer=0, page, visible=[], ro, mo, sceneObserver;
  var gesture, lastMode, surfaceNodes=[], isolated=null, power=0;
  var reduced=typeof matchMedia==='function' ? matchMedia('(prefers-reduced-transparency: reduce)') : null;
  function eligible() {
    return lgOn && S.page!=='json-health' && info.mode==='auto' && !(reduced && reduced.matches);
  }
  function path(value) {
    if (info.path!==value) info.path=value;
  }
  function request() {
    if (!frame && eligible() && !timer && !document.hidden) frame=requestAnimationFrame(paint);
  }
  function clear() {
    if (plate) plate.hidden=true;
    if (canvas) canvas.hidden=true;
    visible.forEach(function(el){el.removeAttribute('data-refract')});
    visible=[];
    info.windows=0;
    key='';
  }
  function dispose() {
    clear();
    releasePlate();
    if (renderer) renderer.destroy(true);
    if (canvas) canvas.remove();
    renderer=canvas=texture=surface=null;
    surfaceKey='';
  }
  function fallback() {
    path(lgOn?'native':'off');
    clear();
  }
  function engine() {
    if (failed || !window.Hyalite || !Hyalite.supported()) return false;
    if (renderer) return true;
    canvas=document.createElement('canvas');
    canvas.id='hnc-optics';
    canvas.hidden=true;
    canvas.setAttribute('aria-hidden','true');
    canvas.addEventListener('webglcontextlost',function(e){
      if (canvas!==e.target) return;
      e.preventDefault();
      // GPU objects from the lost generation cannot be reused or deleted
      // on a restored context. Only keep the canvas for its restore event.
      renderer=texture=surface=null;
      surfaceKey='';
      releasePlate(); fallback(); failed=true;
    });
    canvas.addEventListener('webglcontextrestored',function(e){
      if (canvas!==e.target) return;
      dispose(); failed=false; collect();
    });
    renderer=Hyalite.create(canvas);
    if (!renderer) { failed=true; dispose(); return false; }
    var behind=document.getElementById('hnc-wallpaper') || document.querySelector('.mesh');
    if (behind) behind.after(canvas); else document.body.prepend(canvas);
    return true;
  }
  function wallpaper(url) {
    if (url===src) return;
    src=url;
    releasePlate();
    sourceImage=null;
    if (!url) { request(); return; }
    // The CSS wallpaper is already decoded by commitTextureToScreen. Never
    // fetch an external URL or retain superseded thumbnail rasters.
    if (!/^(?:data:image\/|blob:)/i.test(url)) { fallback(); return; }
    if (!eligible()) return;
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
    var dim=paper && !probe ? Math.max(0,Math.min(.75,+S.wpDim/100||0)) : 0;
    var stamp=[w,h,dpr,probe].join('/');
    if (probe && window.HNCLab && HNCLab.probeImage) {
      if (!surface || surfaceKey!==stamp) surface=HNCLab.probeImage(probe,w,h,dpr);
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
  function field(kind) {
    var a=materials[kind], b=shape[normLgVariant(S.lgVariant)] || shape.pure;
    var tint=glassTintVars(S.glassTint);
    return {bevel:a[0]*b[0]*params.edge,thickness:a[1]*b[1]*params.thickness,
      blur:params.blur*a[2]*b[2]*(1+tint.up*.55-tint.dn*.13),
      dispersion:a[3]*b[3]*params.dispersion,highlight:a[4]*b[4]*params.highlight,
      refraction:b[5]*params.refraction,curvature:params.curvature,fresnel:params.fresnel,
      saturation:b[6]*params.saturation,brightness:params.brightness};
  }
  // Long lists can be many screenfuls high. Filtering a backdrop of this
  // size while moving it also rasterizes unseen rows in some WebViews.
  // Reuse one softened view of the wallpaper. Only its aperture scrolls.
  // The text, controls and any transient overlaid sheets are never copied.
  var plate, mask, raster, aperture, cachedSource, cachedFilter, cachedBounds;
  function releasePlate() {
    if (aperture) aperture.forEach(function(a){a.cancel()});
    if (plate) plate.remove();
    plate=mask=raster=aperture=cachedSource=cachedFilter=cachedBounds=null;
  }
  function preparePlate(el,clip,r) {
    if (!clip || !window.ScrollTimeline || !('filter' in CanvasRenderingContext2D.prototype)) return;
    var w=innerWidth, h=innerHeight, length=page.scrollHeight-page.clientHeight;
    if (length<=0) return releasePlate();
    if (!plate) {
      plate=document.createElement('div');
      plate.id='hnc-list-view';
      plate.hidden=true;
      plate.setAttribute('aria-hidden','true');
      raster=document.createElement('canvas');
      mask=document.createElement('div');
      mask.appendChild(raster);
      plate.appendChild(mask);
      canvas.before(plate);
    }
    var style=field('list'), dim=root.hasAttribute('data-wp-ready') && !root.dataset.probe ? Math.min(.75,+S.wpDim/100 || 0) : 0;
    var filter=[surfaceKey,style.blur,style.saturation,style.brightness,dim].join(':');
    if (cachedSource!==surface || cachedFilter!==filter) {
      var scale=Math.min(1.5,devicePixelRatio||1,Math.sqrt(650000/(w*h)),1.9/Math.max(1,style.blur));
      var sw=surface.naturalWidth||surface.width, sh=surface.naturalHeight||surface.height;
      var crop=Math.min(sw/w,sh/h);
      raster.width=Math.max(1,Math.round(w*scale));
      raster.height=Math.max(1,Math.round(h*scale));
      var ctx=raster.getContext('2d');
      ctx.filter='blur('+(style.blur*scale*.86)+'px) saturate('+style.saturation+') brightness('+(style.brightness*(1-dim))+')';
      ctx.drawImage(surface,(sw-w*crop)/2,(sh-h*crop)/2,w*crop,h*crop,0,0,raster.width,raster.height);
      cachedSource=surface;
      cachedFilter=filter;
    }
    var box=el.getBoundingClientRect();
    var top=box.top+page.scrollTop;
    var bounds=[top,box.left,box.width,box.height,r,length,clip.top,w,h].join(':');
    if (bounds!==cachedBounds) {
      plate.style.clipPath='inset('+clip.top+'px 0 0)';
      mask.style.cssText='position:absolute;overflow:hidden;top:'+top+'px;left:'+box.left+'px;width:'+box.width+'px;height:'+box.height+'px;border-radius:'+r+'px';
      raster.style.cssText='position:absolute;top:'+(-top)+'px;left:'+(-box.left)+'px;width:'+w+'px;height:'+h+'px';
      if (aperture) aperture.forEach(function(a){a.cancel()});
      var options={timeline:new ScrollTimeline({source:page,axis:'y'}),duration:'auto',fill:'both'};
      // Equal and opposite translations keep the wallpaper fixed in the
      // viewport while the rounded mask travels with the list.
      function slide(node,distance) {
        return node.animate([{transform:'translate3d(0,0,0)'},{transform:'translate3d(0,'+distance+'px,0)'}],options);
      }
      aperture=[slide(mask,-length),slide(raster,length)];
      cachedBounds=bounds;
    }
  }
  function paint(now) {
    frame=0;
    if (timer || !eligible() || document.hidden || (page && page.hasAttribute('data-glide'))) return;
    try {
      if (!isolated && surfaceNodes.some(function(pair){return !pair[0].isConnected})) collect();
      if (!prepare()) return fallback();
      var items=[], nodes=[], signature=[lastTuning,S.wpDim];
      var clip=page && page.getBoundingClientRect();
      var pressure=0;
      if (gesture) {
        var t=Math.min(1,Math.max(0,now-gesture.time)/(gesture.release?230:95));
        pressure=gesture.release?gesture.from*Math.pow(1-t,3):1-Math.pow(1-t,3);
        gesture.energy=pressure;
        if (t<1) request();
        else if (gesture.release) gesture=null;
      }
      var targets=isolated?[[isolated,'panel',true]]:surfaceNodes;
      targets.forEach(function(pair) {
        var el=pair[0], kind=pair[1], fixed=pair[2];
        if (!el.isConnected || el.hidden) return;
        var rect=el.getBoundingClientRect();
        var min=fixed||!clip ? 0 : clip.top;
        if (rect.width<4 || rect.height<4 || rect.bottom<=min || rect.top>=innerHeight) return;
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
          r:r,clipTop:min,clipBottom:innerHeight,energy:isolated?power:touched?pressure:0,
          px:touched?gesture.x-rect.x:rect.width/2,py:touched?gesture.y-rect.y:rect.height/2});
        signature.push(kind,rect.x,rect.y,rect.width,rect.height,r,min,item.energy,item.px,item.py);
        nodes.push(el);
        items.push(item);
      });
      if (plate && !plate.hidden) plate.hidden=true;
      if (!isolated && S.page==='devices') {
        var list=document.getElementById('dev-list');
        // A short landscape viewport can start with the list entirely
        // below the fold. Its first motion still needs the cached scene.
        if (list && list.offsetHeight) {
          try { preparePlate(list,clip,parseFloat(getComputedStyle(list).borderTopLeftRadius)||0) }
          catch (_) { releasePlate() }
        } else releasePlate();
      }
      if (!items.length) return fallback();
      var sig=signature.join(':');
      if (sig!==key) {
        renderer.draw(items);
        key=sig; info.draws++;
      }
      visible.forEach(function(el){if(nodes.indexOf(el)<0)el.removeAttribute('data-refract')});
      visible=nodes;
      items.forEach(function(item,i){
        if (!nodes[i].hasAttribute('data-refract')) nodes[i].setAttribute('data-refract','');
      });
      canvas.hidden=false;
      info.windows=items.length;
      path('webgl');
    } catch (error) {
      console.warn('HNC optics',String(error));
      failed=true; fallback(); dispose();
    }
  }

  // Observe a bounded number of windows, never every row, counter or glyph.
  function collect() {
    if (!eligible()) return;
    surfaceNodes=[];
    if (ro) ro.disconnect();
    function take(node,selector,kind,fixed) {
      var el=node && node.querySelector(selector);
      if (!el) return;
      surfaceNodes.push([el,kind,fixed]);
      if (ro) ro.observe(el);
    }
    take(document,'.top-tools','round',true);
    take(document,'.sample','round',true);
    var map=routes[S.page] || {};
    Object.keys(map).forEach(function(q){take(page,q,map[q],false)});
    if (ro && page) {
      ro.observe(page);
      var body=page.querySelector('.wrap');
      if (body) ro.observe(body);
    }
    request();
  }
  function settle(delay) {
    if (!eligible()) return;
    if (!timer) {
      gesture=null;
      if (canvas && !canvas.hidden) fallback();
    }
    clearTimeout(timer);
    timer=setTimeout(function(){timer=0;collect()},delay);
  }
  function scroll(e) {
    if (e.target!==page || !eligible()) return;
    settle(105);
    if (plate && plate.hidden && aperture && S.page==='devices' && !isolated) plate.hidden=false;
  }
  function down(e) {
    if (isolated || !eligible() || timer || !motionOn() || !fxOn('press')) return;
    var el=e.target.closest && e.target.closest('[data-refract]');
    if (!el || el.id==='dev-list' || visible.indexOf(el)<0 || e.target.closest('#spark')) return;
    gesture={el:el,x:e.clientX,y:e.clientY,id:e.pointerId,energy:0,time:performance.now()};
    request();
  }
  function up(e) {
    if (!gesture || gesture.id!==e.pointerId) return;
    gesture.release=true; gesture.from=gesture.energy; gesture.time=performance.now();
    request();
  }
  function watch() {
    if (typeof ResizeObserver!=='undefined') ro=new ResizeObserver(request);
    mo=new MutationObserver(collect);
    sceneObserver=new MutationObserver(request);
    sceneObserver.observe(root,{attributes:true,attributeFilter:['data-probe','data-wp-ready','data-theme']});
    var scene=document.querySelector('.mesh');
    if (scene) sceneObserver.observe(scene,{childList:true});
    window.addEventListener('resize',request);
    document.addEventListener('visibilitychange',request);
    document.addEventListener('scroll',scroll,{capture:true,passive:true});
    document.addEventListener('pointerdown',down,{capture:true,passive:true});
    document.addEventListener('pointerup',up,true);
    document.addEventListener('pointercancel',up,true);
  }
  function stop() {
    if (frame) cancelAnimationFrame(frame);
    clearTimeout(timer);
    timer=frame=0;
    if (mo) mo.disconnect();
    if (ro) ro.disconnect();
    if (sceneObserver) sceneObserver.disconnect();
    window.removeEventListener('resize',request);
    document.removeEventListener('visibilitychange',request);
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
      releasePlate();
      if (page) settle(motionOn() && fxOn('page') ? 120 : 0);
      page=active;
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
    clearTimeout(timer);
    timer=0;
    paint(now||performance.now());
  }
  function mode(value) {
    if (value==='auto'||value==='lite') {
      if (info.mode!==value) failed=false;
      info.mode=value;
      root.toggleAttribute('data-optics-lite',value==='lite');
      rebind(true,true);
    }
    return info.mode;
  }
  function lens(contact,center) {if (lastMode && window.HNCDock) HNCDock.update(contact,center)}
  if (reduced && reduced.addEventListener) reduced.addEventListener('change',function(){rebind(true)});
  return {tune:tune,lens:lens,rebind:rebind,wallpaper:wallpaper,mode:mode,info:info,isolate:isolate};
})();
function rebindHyaliteTargets(g,forceRefresh,retry) { HNCOptics.rebind(!!forceRefresh,retry); }
function refreshHyaliteTargets() { HNCOptics.rebind(true); }
function syncHyaliteTint() { HNCOptics.rebind(false); }
function liquidGlass() { HNCOptics.rebind(false,true); }
/* The dock sees actual scrolled DOM. Precompute one two-channel displacement
   field for its thumb. ResizeObserver reports untransformed CSS dimensions,
   so dragging only relocates and stretches the cached field. */
var HNCDock = (function () {
  var thumb, rail, svg, observer, active = false;
  var range = 29, amplitude = range, split = 0;

  // Only Prism takes three samples. The same displacement map drives all
  // three, so uniform regions stay neutral. The tab icons live above this
  // backdrop and never go through the channel filters.
  function filterMarkup() {
    function sample(scale) {
      return '<feDisplacementMap in="SourceGraphic" in2="normals" xChannelSelector="R" yChannelSelector="G" scale="' + scale.toFixed(3) + '"/>';
    }
    if (!split) return sample(amplitude);
    return [-1, 0, 1].map(function (offset, i) {
      var channels = Array(20).fill(0);
      channels[i * 6] = channels[18] = 1;
      return sample(amplitude + offset * split) +
        '<feColorMatrix values="' + channels.join(' ') + '" result="c' + i + '"/>';
    }).join('') +
      '<feComposite in="c0" in2="c1" operator="arithmetic" k2="1" k3="1" result="rg"/>' +
      '<feComposite in="rg" in2="c2" operator="arithmetic" k2="1" k3="1"/>';
  }
  function configure(uri) {
    svg.innerHTML = '<defs><filter id="dock-bend" x="0" y="0" width="1" height="1" filterUnits="objectBoundingBox" color-interpolation-filters="sRGB">' +
      '<feImage preserveAspectRatio="none" result="normals"/>' + filterMarkup() + '</filter></defs>';
    svg.querySelector('feImage').setAttribute('href',uri);
  }
  function tune(variant, params) {
    var profile = variant === 'pure' ? .53 : variant === 'dew' ? 1.14 : 1;
    var strength = range * Math.min(1.55, profile * params.thickness * params.refraction);
    var separation = variant === 'prism' ? strength * .062 * params.dispersion : 0;
    if (strength === amplitude && separation === split) return;
    amplitude = strength;
    split = separation;
    if (svg) configure(svg.querySelector('feImage').getAttribute('href'));
  }
  function build(entries) {
    if (!thumb || entries[0].target!==thumb) return;
    var rect = entries[0].contentRect;
    var w = Math.round(rect.width), h = Math.round(rect.height);
    if (!w || !h || w > 160 || h > 96) return;
    rail.style.setProperty('--focus-w', w * .68 + 'px');
    rail.style.setProperty('--focus-h', h * .69 + 'px');
    var dpr = Math.min(2, Math.max(1, window.devicePixelRatio || 1));
    w = Math.round(w * dpr); h = Math.round(h * dpr);
    var surface = document.createElement('canvas');
    surface.width = w; surface.height = h;
    var ctx = surface.getContext('2d');
    if (!ctx) return;
    var image = ctx.createImageData(w, h);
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
      }
    }
    ctx.putImageData(image, 0, 0);
    if (!svg) {
      svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
      svg.setAttribute('width','0');
      svg.setAttribute('height','0');
      svg.setAttribute('aria-hidden','true');
      svg.style.position = 'absolute';
      document.body.appendChild(svg);
      configure(surface.toDataURL());
    } else {
      svg.querySelector('feImage').setAttribute('href',surface.toDataURL());
    }
  }
  function update(contact, center) {
    var bend = !!svg && contact > (active ? .012 : .04);
    if (bend && Number.isFinite(center)) {
      rail.style.setProperty('--focus-x', center.toFixed(1) + 'px');
      rail.style.setProperty('--transmission', (1 - .94 * contact).toFixed(2));
    }
    if (bend === active) return;
    thumb.toggleAttribute('data-bend', bend);
    rail.toggleAttribute('data-aperture', bend && Number.isFinite(center));
    active = bend;
  }
  function enable(on) {
    if (!on) {
      update(0);
      if (observer) observer.disconnect();
      if (rail) ['--focus-x','--focus-w','--focus-h','--transmission'].forEach(function (name) {
        rail.style.removeProperty(name);
      });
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
