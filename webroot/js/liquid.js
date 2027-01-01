/* Liquid presentation. The viewport has a single wallpaper. Custom
   wallpapers take over via the normal two-layer wallpaper compositor. */
(function () {
  'use strict';
  const root = document.documentElement;
  const scene = document.querySelector('.mesh');
  // Store geometry once. References are local to this document, including
  // file: previews, and retain the text colour of each control.
  const symbols = document.createElementNS('http://www.w3.org/2000/svg','svg');
  symbols.setAttribute('width','0');
  symbols.setAttribute('height','0');
  symbols.setAttribute('aria-hidden','true');
  symbols.style.position='absolute';
  symbols.innerHTML='<defs>'+Object.entries(HNC_LIQUID_ICONS).map(([key,body]) =>
    '<g id="hnc-icon-'+key+'" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" fill="none" fill-opacity="1">'+body+'</g>'
  ).join('')+'</defs>';
  document.body.appendChild(symbols);
  // Header and shortcut template are static HTML rather than ico() callers.
  function addSymbol(svg, key) {
    if (svg) svg.innerHTML=iconLayers(key,svg.innerHTML);
  }
  addSymbol(document.querySelector('#v6-nav-btn svg'),'shield');
  addSymbol(document.querySelector('#bell svg'),'bell');
  addSymbol(document.querySelector('#theme-btn svg'),'theme');
  const rack = document.getElementById('tool-rack');
  if (rack) {
    const icons={radio:'radio', notify:'bell', hotspot:'gauge', look:'palette'};
    rack.content.querySelectorAll('[data-tool]').forEach(el=>{
      addSymbol(el.querySelector('svg'),icons[el.dataset.tool]);
      addSymbol(el.querySelector('.tool-arrow'),'right');
    });
  }

  // Two cached capsule profiles suffice for all the small controls. The
  // image is a field of offsets, never a snapshot of the wallpaper or UI.
  // Chromium resolves SourceGraphic against the moving track underneath.
  let lensDepth = 12;
  function tune(variant, params) {
    const rate = variant==='pure' ? .51 : variant==='dew' ? 1.18 : 1;
    const strength = 12*Math.min(1.45,rate*params.thickness*params.refraction);
    if (strength===lensDepth) return;
    lensDepth = strength;
    for (const layer of symbols.querySelectorAll('feDisplacementMap')) {
      layer.setAttribute('scale',lensDepth.toFixed(3));
    }
  }
  function contactFilter(type) {
    const id = 'hnc-fluid-' + type;
    if (document.getElementById(id)) return true;
    if (!window.CSS || !CSS.supports('backdrop-filter','url(#'+id+')') ||
        !/Chrom(e|ium)/.test(navigator.userAgent)) return false;
    const field = document.createElement('canvas');
    const w = field.width = type === 'segment' ? 192 : 60;
    const h = field.height = type === 'segment' ? 68 : 48;
    const ctx = field.getContext('2d');
    if (!ctx) return false;
    const map = ctx.createImageData(w,h);
    const radius = h/4, rim = radius*.43, half = w/4-radius;
    for (let y=0; y<h; y++) {
      for (let x=0; x<w; x++) {
        const u = (x+.5)/2-w/4, v = (y+.5)/2-radius;
        const nx = u-clamp(u,-half,half), length = Math.hypot(nx,v);
        const t = clamp((length-radius+rim)/rim,0,1);
        const incidence = t*t*1.26;
        const ray = 5*Math.tan(incidence-Math.asin(Math.sin(incidence)/1.46))/(length || 1);
        const p = 4*(y*w+x);
        map.data[p] = 127.5-(nx*ray+u*.047)*255/12;
        map.data[p+1] = 127.5-(v*ray+v*.047)*255/12;
        map.data[p+3] = 255;
      }
    }
    ctx.putImageData(map,0,0);
    const filter = document.createElementNS(symbols.namespaceURI,'filter');
    filter.id = id;
    filter.setAttribute('x','0'); filter.setAttribute('y','0');
    filter.setAttribute('width','1'); filter.setAttribute('height','1');
    filter.setAttribute('color-interpolation-filters','sRGB');
    filter.innerHTML = '<feImage preserveAspectRatio="none" result="normals"/>' +
      '<feDisplacementMap in="SourceGraphic" in2="normals" xChannelSelector="R" yChannelSelector="G" scale="'+lensDepth.toFixed(3)+'"/>';
    filter.firstElementChild.setAttribute('href',field.toDataURL());
    symbols.querySelector('defs').appendChild(filter);
    return true;
  }

  // Both kinds of rail move one piece of glass under stationary labels.
  // Read the currently presented bounds before cancelling the old trip,
  // then sample the same spring as the dock on the compositor. Keeping
  // the final width in layout avoids reflowing the track on every frame.
  const rolling = new Map(), interval = .018;
  const center = box => box.x + box.width / 2;
  function pose(base, dx, sx, sy) {
    return 'translate3d('+dx.toFixed(3)+'px,0,0) '+base+' scale('+sx.toFixed(4)+','+sy.toFixed(4)+')';
  }
  function takeVelocity(rail) {
    const prior = rail._sweep, speeds = rolling.get(prior);
    if (!prior) return 0;
    const velocity = speeds && speeds[Math.round(prior.currentTime/(interval*1000))] || 0;
    prior.cancel();
    rail._sweep = null;
    rolling.delete(prior);
    return velocity;
  }
  function sweep(rail, cap, before) {
    let v = takeVelocity(rail);
    if (drag && drag.spring && drag.rail === rail) v = drag.spring.v;
    const box = cap.getBoundingClientRect();
    if (!before.width || !box.width || !box.height) return box;
    // A quick filter has its own label/count width. Hand over the active
    // displacement map without restarting the press spring.
    if (cap !== contact && contact && rail.contains(contact)) {
      clearCap();
      contact = cap;
      activate('segment');
    }
    const base = cap.style.transform, dx = center(before)-center(box);
    const w = before.width / box.width, h = before.height / box.height;
    if (Math.abs(dx)<.2 && Math.abs(w-1)<.003 && Math.abs(h-1)<.003 && Math.abs(v)<4) return box;
    const {k,c} = themePhys().lens, dt = interval / motionParams.speed;
    const frames = [], velocities = [];
    let pos = {x:dx,v:clamp(v,-1250,1250)}, ratio = {x:1,v:0};
    // Lab presets can produce heavily overdamped motion. Keep sampling
    // to rest in that case too, so the last frame doesn't snap into place.
    for (let i=0; i<160; i++) {
      const rate = Math.tanh(Math.abs(pos.v) / (box.width * 14));
      const strain = i ? rate * .14 * motionParams.stretch : 0;
      const sx = 1 + (w-1)*ratio.x + strain, sy = 1 + (h-1)*ratio.x - .45*strain;
      frames.push({transform:pose(base,pos.x,sx,sy)});
      velocities.push(pos.v);
      if (i>10 && Math.abs(pos.x)<.2 && Math.abs(pos.v)<4 && Math.abs(ratio.x)<.003) break;
      pos = advanceSpring(pos.x,pos.v,0,k,c,dt);
      ratio = advanceSpring(ratio.x,ratio.v,0,k,c,dt);
      const stop = clamp(pos.x,Math.min(dx,0)-3,Math.max(dx,0)+3);
      if (pos.x!==stop) {
        pos = {x:stop,v:0};
        if (stop*dx<=0) ratio = {x:-.025,v:0};
      }
    }
    frames.push({transform:pose(base,0,1,1)});
    const travel = anim(cap,frames,{duration:velocities.length*interval*1000,easing:'linear'});
    if (travel) {
      rail._sweep = travel;
      rolling.set(travel,velocities);
      travel.oncancel = travel.onfinish = () => {
        rolling.delete(travel);
        if (rail._sweep === travel) rail._sweep = null;
      };
    }
    return box;
  }

  // If the filter row overflows, the native horizontal scroller takes
  // precedence. ResizeObserver also covers font and orientation changes.
  let filters, firstFilter;
  const filterSize = typeof ResizeObserver === 'function' && new ResizeObserver(() => {
    const first = filters.firstElementChild, last = filters.lastElementChild;
    if (!first) return;
    // offsetWidth excludes the travelling lens, which can briefly extend
    // past the end stop while the selected button changes its count.
    const width = last.offsetLeft+last.offsetWidth-first.offsetLeft;
    filters.toggleAttribute('data-slide',width>0 && width<=filters.clientWidth);
  });
  function observeFilters(rail) {
    if (!filterSize || (filters === rail && firstFilter===rail.firstElementChild)) return;
    filters = rail;
    firstFilter = rail.firstElementChild;
    filterSize.disconnect();
    filterSize.observe(rail);
    for (const btn of rail.children) filterSize.observe(btn);
  }
  // Sliding a navigation control changes a view once, through its normal
  // click handler. Configuration and network actions remain tap-only.
  const views = new Set(['apps-sub','aseg','range','hist','pu-period','dflt','dev-tab',
    'connv','fgdays','eval-days','set-lv','v6-tab','v6-host-mode','v6-host-period',
    'v6-host-net','v6-sc-scope']);
  let contact = null, pointer = null, drag = null, consumed = null;
  const blocked = el => !el || !!el.closest(':disabled,[aria-disabled=true],.pending,.busy,[inert]');
  function moveChoice(e, peek) {
    if (!drag || e.pointerId !== pointer) return;
    const d = drag, dx = e.clientX-d.x, dy = e.clientY-d.y;
    if (!d.rail) {
      // Native range dragging remains in control of its value. The lens
      // leans slightly under lateral pressure and straightens on release.
      const strain = Math.tanh((e.clientX-d.last)/9);
      d.last = e.clientX;
      lean.go(0,clamp(lean.v + strain*18,-30,30));
      return;
    }
    if (!peek && !d.dragged) {
      if (Math.abs(dx)<7 || Math.abs(dx)<Math.abs(dy)*1.25) return;
      d.dragged = true;
      try { d.rail.setPointerCapture(pointer); } catch (_) {}
    }
    if (!d.spring) {
      if (!contact.isConnected || blocked(d.rail) || !d.rail.hasAttribute('data-slide')) return;
      const initial = contact.getBoundingClientRect();
      const velocity = takeVelocity(d.rail);
      d.items = Array.from(d.rail.querySelectorAll('button'), btn => ({btn,box:btn.getBoundingClientRect()}))
        .filter(item => item.box.width);
      if (!d.items.length) return;
      d.box = contact.getBoundingClientRect();
      d.base = contact.style.transform;
      if (!d.box.width) return;
      d.rail.setAttribute('data-sliding','');
      d.spring = new Spring({k:3900,c:112}, x => {
        const speed = Math.tanh(Math.abs(d.spring.v)/1200)*motionParams.stretch;
        const i = d.items.findIndex(item => center(item.box)>=x);
        const right = d.items[i===-1 ? d.items.length-1 : i].box;
        const left = i>0 ? d.items[i-1].box : right;
        const t = (x-center(left))/Math.max(1,center(right)-center(left));
        const scale = (left.width+(right.width-left.width)*t)/d.box.width;
        contact.style.transform = pose(d.base,x-center(d.box),scale+.14*speed,1-.055*speed);
      });
      d.spring.x = center(initial);
      d.spring.v = clamp(velocity,-1250,1250);
      // Keep the exact presented frame until the next spring tick, even
      // when re-grabbing a lens halfway between unequal-width stops.
      contact.style.transform = pose(d.base,d.spring.x-center(d.box),
        initial.width/d.box.width, initial.height/d.box.height);
    }
    const last = d.items[d.items.length-1];
    const x = clamp(e.clientX,center(d.items[0].box),center(last.box));
    const slot = d.items.find(item => x<=item.box.right) || last;
    const next = slot.btn;
    d.spring.go(peek ? center(slot.box) : x);
    if (d.over !== next) {
      if (d.over) d.over.removeAttribute('data-over');
      d.over = next;
      d.over.setAttribute('data-over','');
    }
  }
  function finishChoice(e) {
    const d = drag;
    if (d && d.spring) {
      d.releasing = true;
      d.spring.stop();
      d.rail.removeAttribute('data-sliding');
      d.over.removeAttribute('data-over');
      const cap = contact;
      if (e && e.type==='pointerup' && d.dragged) {
        consumed = {rail:d.rail, id:e.pointerId};
        const r = d.rail.getBoundingClientRect();
        if (d.over.isConnected && !blocked(d.over) && !d.over.classList.contains('on') &&
            e.clientY>=r.top-10 && e.clientY<=r.bottom+10 && e.clientX>=r.left-10 && e.clientX<=r.right+10) {
          d.over.click();
        }
      }
      // A cancelled swipe or a return to the original slot has no click
      // to place the indicator. Restore its anchor and coast back to rest.
      if (d.on.classList.contains('on')) {
        const before = e && cap.getBoundingClientRect();
        cap.style.transform = d.base;
        if (before && cap.isConnected) sweep(d.rail,cap,before);
      } else if (cap.classList.contains('qpill-fill')) cap.style.transform = d.base;
    }
    drag = null;
  }
  window.addEventListener('click', e => {
    if (!consumed || !e.isTrusted || !e.detail || !consumed.rail.contains(e.target)) return;
    if (e.pointerId>0 && consumed.id!==e.pointerId) return;
    consumed = null;
    e.preventDefault();
    e.stopImmediatePropagation();
  },true);
  const lean = new Spring({k:750,c:32}, x => {
    if (!contact) return;
    const slip = clamp(x,-1,1)*motionParams.stretch;
    contact.style.setProperty('--lean',slip.toFixed(3));
    contact.style.setProperty('--strain',Math.abs(slip).toFixed(3));
  });
  lean.eps = .005;
  const press = { k:1050, c:48 }, release = { k:555, c:32 };
  const lift = new Spring(press, x => {
    if (contact) contact.style.setProperty('--lift',clamp(x,-.1,1.16).toFixed(3));
  }, () => {
    if (!lift.to) resetContact();
  });
  lift.eps = .003;
  // morphAttrs may replace the whole style attribute during a live poll.
  // Restore only the short-lived optical state, never a checked value.
  const lens = {sync() {
    if (lens.type) contact.setAttribute('data-contact',lens.type);
    lift.onFrame(lift.x);
    if (lean.x) lean.onFrame(lean.x);
    if (drag && drag.spring && !drag.releasing) {
      const d = drag;
      d.rail.setAttribute('data-sliding','');
      // Sibling label attributes are reconciled after the thumb.
      Promise.resolve().then(() => {
        if (drag===d && d.over) d.over.setAttribute('data-over','');
      });
    }
  }};
  function activate(type) {
    lens.type = contactFilter(type) ? type : '';
    contact._hncContact = lens;
    lens.sync();
  }
  function clearCap() {
    if (contact._hncContact === lens) delete contact._hncContact;
    contact.removeAttribute('data-contact');
    contact.style.removeProperty('--lift');
    contact.style.removeProperty('--lean');
    contact.style.removeProperty('--strain');
  }
  function resetContact() {
    if (!contact) return;
    finishChoice(null);
    lift.stop();
    lean.stop();
    lean.x = lean.v = 0;
    lift.x = lift.v = 0;
    clearCap();
    contact = pointer = null;
  }
  function releaseContact(e) {
    if (pointer !== e.pointerId) return;
    if (drag && drag.dragged && e.type==='pointerup') moveChoice(e);
    pointer = null;
    if (!contact.isConnected || !fxOn('press')) return resetContact();
    finishChoice(e);
    // A quick tap can finish before the first animation frame.
    if (e.type==='pointerup') lift.go(0,lift.x<.1 ? 25 : null,release);
    else lift.go(0,0,press);
  }
  const passive = {capture:true,passive:true};
  const reducedTransparency = matchMedia('(prefers-reduced-transparency: reduce)');
  const canLift = () => root.dataset.glass==='liquid' && !lowFx() && fxOn('press') &&
    !root.hasAttribute('data-optics-lite') && !reducedTransparency.matches;
  // Building the two normal fields can cost the first touch a frame. Use
  // spare time after first paint, with on-demand creation as the fallback.
  if (window.requestIdleCallback) {
    for (const shape of ['segment','knob']) {
      requestIdleCallback(deadline => {
        if (!document.hidden && deadline.timeRemaining()>5 && canLift()) contactFilter(shape);
      });
    }
  }
  document.addEventListener('pointerdown', e => {
    consumed = null;
    if (e.isPrimary===false || e.button!==0 || !canLift()) return;
    const el = evEl(e);
    const target = el && el.closest && el.closest('.toggle,.appearance-range,.seg button,.qpill');
    if (blocked(target)) return;
    const segment = target.closest('.seg,.quick-pills');
    const cap = segment ? segment.querySelector('.thumb,.qpill.on .qpill-fill') : target;
    if (!cap) return;
    if (cap !== contact || pointer!==null) resetContact();
    contact = cap;
    pointer = e.pointerId;
    const type = segment ? 'segment' : 'knob';
    activate(type);
    const on = segment && segment.querySelector('button.on');
    drag = !segment || (on && segment.hasAttribute('data-slide')) ?
      {x:e.clientX,y:e.clientY,last:e.clientX,rail:segment,on} : null;
    // Preview the touched option, not the old selection. The original
    // button still owns an ordinary tap, even with reduced frame rates.
    if (drag && on && on!==target) moveChoice(e,true);
    lift.go(1,null,press);
  }, passive);
  window.addEventListener('pointermove',moveChoice,passive);
  window.addEventListener('pointerup',releaseContact,passive);
  window.addEventListener('pointercancel',releaseContact,passive);
  window.addEventListener('blur',resetContact);
  function stopMotion() {
    consumed = null;
    resetContact();
    for (const effect of rolling.keys()) effect.cancel();
    rolling.clear();
  }
  document.addEventListener('visibilitychange',stopMotion);
  if (reducedTransparency.addEventListener) reducedTransparency.addEventListener('change',stopMotion);
  new MutationObserver(() => {
    if (!canLift()) stopMotion();
  }).observe(root,{attributes:true,attributeFilter:['class','data-glass','data-optics-lite']});

  // Paint the default scene at source resolution. One scene for the
  // viewport, independent of the number, positions or shapes of glass panels.
  function paintBackground() {
    const dark = root.dataset.theme==='dark';
    if (!scene || root.dataset.glass!=='liquid' || root.dataset.wpReady) return;
    const w=innerWidth, h=innerHeight;
    const key=[dark,w,h].join('/');
    if (scene.dataset.scene===key && scene.firstElementChild) return;
    const node=document.createElement('canvas'), ctx=node.getContext('2d');
    const resolution=Math.min(2,Math.max(1,devicePixelRatio),1900/Math.max(w,h));
    node.className='current';
    node.width=w*resolution;node.height=h*resolution;
    ctx.scale(node.width/w,node.height/h);
    // A handful of clipped, elliptical colour fields. The strongest bends
    // cross the equipment and search rows instead of sitting behind the type.
    ctx.scale(w/390,h/844);
    function paint(s, colors, angle, x,y,rx,ry) {
      ctx.save();
      if (s) ctx.clip(new Path2D(s));
      ctx.translate(x,y);
      ctx.rotate(angle);
      ctx.scale(rx,ry);
      const g=ctx.createRadialGradient(0,0,0,0,0,1);
      for(const [t,c] of colors)g.addColorStop(t,c);
      ctx.fillStyle=g;
      ctx.fillRect(-30,-30,60,60);
      ctx.restore();
    }
    // Broad arcs of daylight cross the middle band. Keep the top-left and
    // lower edge quiet so that title text and navigation have a stable value.
    const hue=(night,day)=>dark?night:day;
    paint('',[[0,hue('#344c51','#d8fffa')],[.62,hue('#20282f','#e5f0fc')],[1,hue('#101218','#f2f3f6')]],-.5,365,230,391,400);
    paint('',[[0,hue('#8e9e9b','#b3ebdb')],[.58,hue('#455466','#b8d8ed')],[1,hue('#4c5a6600','#adbee500')]],-1,89,402,338,144);
    const high='M-30 465C51 431 89 289 138 194C201 71 290 48 427 -24V868H-30Z';
    paint(high,[[0,hue('#0e171c','#c0d7f0')],[.72,hue('#253034','#b6e2eb')],[.86,hue('#497675','#8ed9da')],[1,hue('#7fb5b1','#cef4e7')]],-.65,387,334,342,251);
    paint(high,[[0,hue('#445950','#f7d4aa')],[1,hue('#3f444800','#fae1c300')]],-.6,337,55,220,172);
    const crest='M-35 372C48 380 127 360 181 288C235 215 288 147 433 138V873H-35Z';
    paint(crest,[[0,hue('#17181e','#c2c8e1')],[.49,hue('#3a3745','#c9bee4')],[.75,hue('#716477','#dfc4dd')],[1,hue('#cdada2','#ffe8d1')]],-.79,344,439,390,244);
    paint(crest,[[0,hue('#699798','#e0fcfc')],[.43,hue('#3c686e','#9de1e1')],[1,hue('#57868700','#91cfcd00')]],.52,6,378,297,123);
    const ridge='M-27 421C82 408 147 505 240 463C311 430 371 312 429 313V867H-27Z';
    paint(ridge,[[0,hue('#17181c','#d5d8f0')],[.48,hue('#26303a','#bfd6ee')],[.8,hue('#4b6675','#addfee')],[1,hue('#749799','#e3fbf5')]],-.44,273,683,414,231);
    paint(ridge,[[0,hue('#ba8c79','#fff0d8')],[.5,hue('#814f4085','#f6d4c5a9')],[1,hue('#76432400','#ffe8d100')]],-.38,423,322,350,246);
    const low='M-31 481C128 462 241 653 425 481V880H-31Z';
    paint(low,[[0,hue('#0d0e15','#d1ddf3')],[.52,hue('#171e27','#c0cfee')],[.91,hue('#42455b','#c8c7e3')],[1,hue('#a49297','#ffede1')]],.27,126,805,409,282);
    if (typeof scene.replaceChildren==='function') scene.replaceChildren(node);
    else {
      scene.textContent='';
      scene.appendChild(node);
    }
    scene.dataset.scene=key;
  }
  // 装饰画布不可用时仍要注册触控与图表。仅在绘制成功后缓存尺寸，允许重试。
  function background() {
    try { paintBackground(); }
    catch (e) { console.warn('液态背景绘制失败', e); }
  }
  let resizeFrame;
  window.addEventListener('resize',()=>{
    if (drag && drag.rail) resetContact();
    cancelAnimationFrame(resizeFrame);
    resizeFrame=requestAnimationFrame(background);
  });
  background();
  new MutationObserver(() => {
    background();
    requestAnimationFrame(() => { if (S.page === 'devices') drawSpark(); });
  }).observe(root,{attributes:true,attributeFilter:['data-theme','data-style','data-glass','data-wp-ready']});

  const fmt = value => { const p=bps(value); return p.v+' '+p.u; };
  let position = null, pointerOnPlot = null, hold = 0;
  function plot(el,hud,rx,tx) {
    const width=Math.max(el.clientWidth,60), height=Math.max(el.clientHeight,32), pad=5;
    const length=Math.max(rx.length,tx.length);
    const step=(width-2*pad)/Math.max(1,length-1);
    const peak=Math.max(...rx,...tx,1);
    const idx=position === null ? length-1 : Math.round((length-1)*position);
    const x=i=>+(pad+i*step).toFixed(2);
    const y=val=>+(height-pad-(height-2*pad)*val/peak).toFixed(2);
    function paint(data,channel) {
      if (!data.length) return '';
      const first=length-data.length;
      let path='M'+x(first)+' '+y(data[0]);
      // Monotone cubic interpolation. Flat tangents only at real extrema.
      function tangent(i) {
        const a=y(data[i])-y(data[Math.max(0,i-1)]);
        const b=y(data[Math.min(data.length-1,i+1)])-y(data[i]);
        return a*b<=0?0:2*a*b/(a+b);
      }
      for(let i=1;i<data.length;i++) {
        const a=x(first+i-1), b=x(first+i);
        path+=' C'+(a+step/3).toFixed(2)+' '+(y(data[i-1])+tangent(i-1)/3).toFixed(2)+
          ' '+(b-step/3).toFixed(2)+' '+(y(data[i])-tangent(i)/3).toFixed(2)+' '+b+' '+y(data[i]);
      }
      const dot = idx < first ? '' : '<circle cx="'+x(idx)+'" cy="'+y(data[idx-first])+'" r="3.5" stroke="var(--card-solid)" stroke-width="1.4" fill="currentColor"/>';
      return '<g class="line-'+channel+'"><linearGradient id="lg-'+channel+'" x1="0" x2="0" y1="0" y2="1"><stop stop-color="currentColor" stop-opacity="var(--plot-opacity,.25)"/><stop offset="1" stop-color="currentColor" stop-opacity=".015"/></linearGradient>'+
        '<path d="'+path+'V'+height+'H'+x(first)+'Z" fill="url(#lg-'+channel+')"/><path d="'+path+'" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>'+dot+'</g>';
    }
    const marker=position === null ? '' : '<path d="M'+x(idx)+' 0V'+height+'" stroke="var(--subtle)" stroke-dasharray="2 3"/>';
    el.setAttribute('viewBox','0 0 '+width+' '+height);
    el.setAttribute('preserveAspectRatio','none');
    el.toggleAttribute('data-scrub',position!==null);
    el.setAttribute('role','slider');
    el.setAttribute('aria-valuemin','1');
    el.setAttribute('aria-valuemax',length);
    el.setAttribute('aria-valuenow',idx+1);
    const point=data=>idx<length-data.length?'—':fmt(data[data.length-length+idx]);
    el.setAttribute('aria-valuetext','第 '+(idx+1)+' 次，共 '+length+' 次，下行 '+point(rx)+'，上行 '+point(tx)+'，下行峰值 '+fmt(Math.max(...rx)));
    const guides=[.13,.565,1].map(t=>'M5 '+Math.round(pad+(height-2*pad)*t)+'H'+(width-pad)).join('');
    el.innerHTML='<path d="'+guides+'" stroke="var(--divider)" stroke-dasharray="2 5"/>'+marker+paint(rx,'rx')+paint(tx,'tx');
    if (position===null) {
      hud.innerHTML='<span>最近 '+length+' 次采样</span><span>下行峰值 <b>'+fmt(Math.max(...rx))+'</b></span>';
    } else {
      hud.innerHTML='<span>'+(idx+1)+' / '+length+'</span><b>↓ '+point(rx)+'</b><b>↑ '+point(tx)+'</b>'+
        (el.closest('.focus-monitor')?'<span>峰值 '+fmt(Math.max(...rx))+'</span>':'');
    }
    return true;
  }
  // Track a normalized coordinate so polling and rotation keep the same cursor.
  function inspect(e) {
    if (root.dataset.glass!=='liquid'||e.target.id!=='spark'||pointerOnPlot!==e.pointerId) return;
    const box=e.target.getBoundingClientRect();
    const next=Math.min(1,Math.max(0,(e.clientX-box.left-5)/Math.max(1,box.width-10)));
    const n=Math.max(1,Number(e.target.getAttribute('aria-valuemax'))-1);
    if (position!==null && Math.round(position*n)===Math.round(next*n)) return;
    position=next;
    drawSpark();
  }
  function clearPlot() {
    clearTimeout(hold);
    pointerOnPlot=null;
    if (position!==null) {position=null;drawSpark()}
  }
  document.addEventListener('pointerdown',e=>{
    if (root.dataset.glass==='liquid'&&e.target.id==='spark'&&e.isPrimary&&e.target.firstElementChild) {
      clearTimeout(hold);
      pointerOnPlot=e.pointerId;
      e.target.setPointerCapture(e.pointerId);
      inspect(e);
    } else if (position!==null && e.isPrimary) clearPlot();
  });
  document.addEventListener('pointermove',e=>{if (pointerOnPlot!==null) inspect(e)},{passive:true});
  document.addEventListener('pointercancel',e=>{if(pointerOnPlot===e.pointerId) clearPlot()});
  document.addEventListener('lostpointercapture',e=>{
    if (pointerOnPlot!==e.pointerId) return;
    pointerOnPlot=null;
    hold=setTimeout(clearPlot,1600);
  });
  document.addEventListener('focusout',e=>{if(e.target.id==='spark') clearPlot()});
  document.addEventListener('keydown',e=>{
    if (root.dataset.glass!=='liquid'||e.target.id!=='spark'||!e.target.firstElementChild) return;
    if (e.key==='Escape'&&position!==null) {
      e.preventDefault();e.stopPropagation();clearPlot();return;
    }
    const n=Number(e.target.getAttribute('aria-valuemax'))-1;
    const i=position===null?n:Math.round(n*position);
    const next={ArrowLeft:i-1,ArrowRight:i+1,Home:0,End:n}[e.key];
    if (next===undefined||n<1) return;
    e.preventDefault();e.stopPropagation();
    clearTimeout(hold);
    position=Math.max(0,Math.min(1,next/n));
    drawSpark();
  },true);
  window.HNCLiquid={spark:plot,contactFilter,tune,sweep,observeFilters,canSlide:s=>views.has(s.dataset.seg)};
})();
