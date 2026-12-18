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
      '<feDisplacementMap in="SourceGraphic" in2="normals" xChannelSelector="R" yChannelSelector="G" scale="12"/>';
    filter.firstElementChild.setAttribute('href',field.toDataURL());
    symbols.querySelector('defs').appendChild(filter);
    return true;
  }

  // Keep the browser's range drag, keyboard operation and switch semantics.
  // This visual spring never captures a pointer or writes a control value.
  let contact = null, pointer = null;
  const press = { k:1050, c:48 }, release = { k:555, c:32 };
  const lift = new Spring(press, x => {
    if (contact) contact.style.setProperty('--lift',clamp(x,-.1,1.16).toFixed(3));
  }, () => {
    if (!lift.to) resetContact();
  });
  lift.eps = .003;
  function resetContact() {
    if (!contact) return;
    lift.stop();
    lift.x = lift.v = 0;
    contact.removeAttribute('data-contact');
    contact.style.removeProperty('--lift');
    contact = pointer = null;
  }
  function releaseContact(e) {
    if (pointer !== e.pointerId) return;
    pointer = null;
    if (!contact.isConnected || !fxOn('press')) return resetContact();
    // A quick tap can finish before the first animation frame.
    const kick = e.type==='pointerup' && lift.x<.1 ? 22 : null;
    lift.go(0,kick,release);
  }
  const passive = {capture:true,passive:true};
  const reducedTransparency = matchMedia('(prefers-reduced-transparency: reduce)');
  document.addEventListener('pointerdown', e => {
    if (root.dataset.glass!=='liquid' || e.isPrimary===false || e.button!==0 ||
        lowFx() || !fxOn('press') || root.hasAttribute('data-optics-lite') ||
        reducedTransparency.matches) return;
    const el = evEl(e);
    const target = el && el.closest && el.closest('.toggle,.appearance-range,.seg button');
    if (!target || target.matches(':disabled,[aria-disabled=true],.pending')) return;
    const segment = target.closest('.seg');
    const cap = segment ? segment.querySelector('.thumb') : target;
    if (!cap) return;
    if (cap !== contact) resetContact();
    contact = cap;
    pointer = e.pointerId;
    const type = segment ? 'segment' : 'knob';
    if (contactFilter(type)) contact.setAttribute('data-contact',type);
    lift.go(1,null,press);
  }, passive);
  window.addEventListener('pointerup',releaseContact,passive);
  window.addEventListener('pointercancel',releaseContact,passive);
  window.addEventListener('blur',resetContact);
  document.addEventListener('visibilitychange',resetContact);

  // Paint the default scene at source resolution. One scene for the
  // viewport, independent of the number, positions or shapes of glass panels.
  function background() {
    const dark = root.dataset.theme==='dark';
    if (!scene || root.dataset.glass!=='liquid' || root.dataset.wpReady) return;
    const w=innerWidth, h=innerHeight;
    const key=[dark,w,h].join('/');
    if (scene.dataset.scene===key) return;
    scene.dataset.scene=key;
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
    const mix=(night,day)=>dark?night:day;
    paint('',[[0,mix('#2a76b5','#6db4fc')],[.58,mix('#0e3c76','#bcdcfa')],[1,mix('#071c45','#e8f6ff')]],-.62,403,310,490,278);
    paint('',[[0,mix('#4dcdef','#b9fdff')],[.48,mix('#0c85d7','#92ecff')],[.79,mix('#1637a0a0','#72acff8e')],[1,'#1f6bda00']],-1.14,36,308,292,104);
    const top='M-30 354C10 354 96 290 125 229S162 93 225 36C288 -21 344 -58 440 -45V864H-30Z';
    paint(top,[[0,mix('#031532','#4583f4')],[.5,mix('#081f55','#699dfe')],[.8,mix('#183a8a','#c5e0ff')],[1,mix('#3f94d6','#edfdff')]],-.73,321,221,339,222);
    const sweep='M-15 426C72 409 117 340 184 238C218 187 285 101 418 74V864H-15Z';
    paint(sweep,[[0,mix('#0b1e51','#7a76e5')],[.29,mix('#173590','#9494fa')],[.68,mix('#4098eb','#abcafa')],[.91,mix('#9bd8fb','#fff3db')],[1,mix('#bcdafc','#fff5db')]],-.91,317,310,343,137);
    paint(sweep,[[0,mix('#ffa486','#ff9387')],[.37,mix('#ff806bbe','#ffb78fce')],[1,'#ff85cc00']],-.72,340,89,227,149);
    const arc='M-30 477C55 460 123 432 170 365C249 252 261 208 410 158L410 865H-30Z';
    paint(arc,[[0,mix('#061a51','#5587dc')],[.44,mix('#162a7e','#729ee5')],[.68,mix('#5552ae','#8ba8fc')],[.92,mix('#ee8a84','#ffbb9f')],[1,mix('#ffc59d','#ffeabf')]],-.83,287,448,349,161);
    const crest='M-25 397C91 365 218 461 317 346C348 310 384 300 414 295V873H-25Z';
    paint(crest,[[0,mix('#060e32','#2950c8')],[.56,mix('#101959','#467de4')],[.87,mix('#554788','#c2beff')],[1,mix('#e3a1b6','#ffe0e7')]],-.23,180,654,462,265);
    paint(crest,[[0,mix('#a5edf7','#dfffff')],[.41,mix('#389ae2','#87eafd')],[1,'#7c64ec00']],.36,-31,411,321,142);
    const sea='M-20 417C120 437 138 548 296 484C341 466 398 406 418 402V869H-20Z';
    paint(sea,[[0,mix('#060e3a','#639fff')],[.55,mix('#193d87','#afddff')],[.84,mix('#5d91d4','#d1fff9')],[1,mix('#728de7','#fff4fc')]],-.42,240,787,421,259);
    const base='M-25 495C71 511 167 681 445 519V882H-25Z';
    paint(base,[[0,mix('#051f50','#657ae6')],[.45,mix('#12377c','#7daafb')],[.74,mix('#1858b8','#99d0ff')],[1,mix('#d094ae','#e4edff')]],.42,160,756,365,221);
    paint(base,[[0,mix('#ff7c76','#ff9d89')],[.42,mix('#f57ec2a6','#fbcf93c4')],[1,'#9483f500']],-.84,394,539,242,162);
    scene.replaceChildren(node);
  }
  let resizeFrame;
  window.addEventListener('resize',()=>{
    cancelAnimationFrame(resizeFrame);
    resizeFrame=requestAnimationFrame(background);
  });
  background();
  new MutationObserver(() => {
    if (root.dataset.glass!=='liquid') resetContact();
    background();
    requestAnimationFrame(() => { if (S.page === 'devices') drawSpark(); });
  }).observe(root,{attributes:true,attributeFilter:['data-theme','data-style','data-glass','data-wp-ready']});

  const fmt = value => { const p=bps(value); return p.v+' '+p.u; };
  let position = null;
  function plot(el,hud,rx,tx) {
    const width=Math.max(el.clientWidth,60), height=72, pad=5;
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
      return '<g class="line-'+channel+'"><linearGradient id="lg-'+channel+'" x1="0" x2="0" y1="0" y2="1"><stop stop-color="currentColor" stop-opacity=".34"/><stop offset="1" stop-color="currentColor" stop-opacity=".015"/></linearGradient>'+
        '<path d="'+path+'V72H'+x(first)+'Z" fill="url(#lg-'+channel+')"/><path d="'+path+'" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>'+dot+'</g>';
    }
    const marker=position === null ? '' : '<path d="M'+x(idx)+' 0V72" stroke="var(--text-2)" stroke-dasharray="2 3"/>';
    el.setAttribute('viewBox','0 0 '+width+' 72');
    el.innerHTML='<path d="M5 13H'+(width-pad)+'M5 40H'+(width-pad)+'M5 67H'+(width-pad)+'" stroke="var(--divider)" stroke-dasharray="2 5"/>'+marker+paint(rx,'rx')+paint(tx,'tx');
    if (position===null) {
      hud.innerHTML='<span>最近 '+length+' 次采样</span><span>下行峰值 <b>'+fmt(Math.max(...rx))+'</b></span>';
    } else {
      const point=data=>idx<length-data.length?'—':fmt(data[data.length-length+idx]);
      hud.innerHTML='<span>'+(idx+1)+' / '+length+'</span><b>↓ '+point(rx)+'</b><b>↑ '+point(tx)+'</b>';
    }
    return true;
  }
  // Track a normalized coordinate so polling and rotation keep the same cursor.
  function inspect(e) {
    if (root.dataset.glass!=='liquid'||e.target.id!=='spark') return;
    const box=e.target.getBoundingClientRect();
    position=Math.min(1,Math.max(0,(e.clientX-box.left-5)/Math.max(1,box.width-10)));
    drawSpark();
  }
  document.addEventListener('pointerdown',e=>{
    if (root.dataset.glass==='liquid'&&e.target.id==='spark') {
      e.target.setPointerCapture(e.pointerId);
      inspect(e);
    }
  });
  document.addEventListener('pointermove',e=>{if (position!==null) inspect(e)});
  document.addEventListener('lostpointercapture',()=>{
    if (position!==null) {position=null;drawSpark()}
  });
  window.HNCLiquid={spark:plot};
})();
