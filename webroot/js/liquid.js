/* Liquid presentation. Keep a single landscape behind all surfaces. Custom
   wallpapers take over via the normal two-layer wallpaper compositor. */
(function () {
  'use strict';
  const root = document.documentElement;
  const scene = document.querySelector('.mesh');
  // Paint an original landscape at source resolution. One scene for the
  // viewport, independent of the number, positions or shapes of glass panels.
  function background() {
    const dark = root.dataset.theme==='dark';
    if (root.dataset.glass!=='liquid' || root.dataset.wpReady) return;
    const w=innerWidth, h=innerHeight;
    const key=[dark,w,h].join('/');
    if (scene.dataset.scene===key) return;
    scene.dataset.scene=key;
    const node=document.createElement('canvas'), ctx=node.getContext('2d');
    const resolution=Math.min(3,Math.max(1.5,devicePixelRatio),2400/Math.max(w,h));
    node.className='current';
    node.width=w*resolution;node.height=h*resolution;
    ctx.scale(node.width/w,node.height/h);
    let seed=283;
    const random=()=>((seed=Math.imul(seed,1664525)+1013904223>>>0)/4294967296);
    const water=h*.607, sunX=w*.77, sunY=h*.24;
    function gradient(start,end,colors) {
      const fade=ctx.createLinearGradient(0,start,0,end);
      colors.forEach((c,i)=>fade.addColorStop(i/(colors.length-1),c));
      return fade;
    }
    ctx.fillStyle=gradient(0,water,dark ?
      ['#09182e','#0e3462','#245998','#b17e99','#ff986e'] :
      ['#87b7ee','#b9dafa','#ffdfca','#ffd2b6','#faeefa']);
    ctx.fillRect(0,0,w,h);
    const halo=ctx.createRadialGradient(sunX,sunY,0,sunX,sunY,h*.35);
    halo.addColorStop(0,dark?'#ace2ff91':'#fff6d6');
    halo.addColorStop(1,'#ffede200');ctx.fillStyle=halo;ctx.fillRect(0,0,w,water);
    // A warm key light and a clearer reflection in the water below.
    ctx.fillStyle=dark?'#daeaffad':'#fffee3';
    ctx.beginPath();ctx.arc(sunX,sunY,Math.min(w,h)*.051,0,2*Math.PI);ctx.fill();
    if(dark) {
      for(let i=0;i<240;i++) {
        ctx.fillStyle='rgba(255,249,220,'+random()*.75+')';
        const r=random()*1.3;
        ctx.fillRect(random()*w,random()*h*.29,r,r);
      }
    }
    function ridge(y,amp,slope,top,bottom,roughness) {
      const ground=y*h;
      const outline=new Float32Array(Math.ceil(w)+1);
      for(let i=0;i<=w;i++) outline[i]=ground+h*slope*(i/w-.5);
      for(let k=0; k<10; k++){
        const period=w*.76/2**k, height=h*amp*(.56**k);
        let a=2*random()-1,b=2*random()-1,prev=0;
        for(let i=0;i<=w;i++) {
          const m=Math.floor(i/period);
          if(m!==prev){a=b;b=2*random()-1;prev=m}
          const t=i/period-m;
          outline[i]+=height*(a+(b-a)*t);
        }
      }
      ctx.beginPath();ctx.moveTo(-1,h);
      for(let i=0;i<=w;i++)ctx.lineTo(i,outline[i]-random()*roughness);
      ctx.lineTo(w+1,h);ctx.closePath();
      ctx.fillStyle=gradient(ground-(amp+Math.abs(slope)*.5)*h,ground+h*.13,[top,bottom]);
      ctx.fill();
    }
    const layers=dark ? ['#405681','#a68fa2','#263e68','#6b7391','#162e52','#516887','#102445','#203d63','#09172b','#132844'] :
      ['#a399b1','#ffd7c8','#7a91b7','#e1d8df','#4c729d','#b1d2e7','#31537e','#78a8cf','#223d61','#5888b0'];
    [[.32,.099,.185],[.39,.076,-.158],[.457,.049,.15],[.525,.054,-.116],[.573,.033,.115]]
      .forEach(([y,a,s],i)=>ridge(y,a,s,layers[i*2],layers[i*2+1],i*.62));
    ctx.save();ctx.beginPath();ctx.rect(0,water,w,h-water);ctx.clip();
    ctx.fillStyle=gradient(water,h,dark?['#627697','#204367','#142941','#0c1a32']:['#ceddef','#87b5d6','#4487b0','#164d73']);
    ctx.fillRect(0,water,w,h-water);
    // Reflect the actual ridgeline and break up its reflection in progressively
    // longer horizontal ripples. The waterline remains continuous.
    // A separate source avoids a read/write dependency for each scan line.
    const reflection=document.createElement('canvas');
    reflection.width=node.width;
    reflection.height=Math.ceil(water*node.height/h);
    reflection.getContext('2d').drawImage(node,0,0);
    for(let j=0;j<h-water;j+=1) {
      const t=j/(h-water), y=water+j;
      ctx.globalAlpha=.36*(1-t);
      const offset=(random()-.5)*w*(.009+t*.26);
      ctx.drawImage(reflection,0,(water-1-j*.84)*node.height/h,node.width,1,
        offset,y,w,1.16);
    }
    ctx.globalAlpha=1;
    const sheen=ctx.createLinearGradient(0,0,w,0);
    sheen.addColorStop(0,'#8997c400');sheen.addColorStop(.61,'#ffcbad00');
    sheen.addColorStop(.76,dark?'#f2a48b55':'#ffdaad93');sheen.addColorStop(1,'#ffcebd00');
    ctx.fillStyle=sheen;ctx.fillRect(0,water,w,h-water);
    for(let i=0;i<w*10;i++){
      const t=random(),x=random()*w,y=water+t*(h-water);
      const size=(.8+t*t*8)*(1+random()*3);
      const light=random();
      ctx.globalAlpha=.01+random()*.18;
      ctx.fillStyle=light<.45?'#102341':Math.abs(x-sunX)<w*(.03+random()*.16)?'#fff0c7':'#afdfee';
      ctx.beginPath();ctx.moveTo(x-size,y);ctx.lineTo(x,y-.45-t*t*2);ctx.lineTo(x+size,y);ctx.lineTo(x,y+.38+t);ctx.fill();
    }
    ctx.restore();
    scene.replaceChildren(node);
  }
  let resizeFrame;
  window.addEventListener('resize',()=>{
    cancelAnimationFrame(resizeFrame);
    resizeFrame=requestAnimationFrame(background);
  });
  background();
  new MutationObserver(() => {
    background();
    requestAnimationFrame(() => { if (S.page === 'devices') drawSpark(); });
  }).observe(root,{attributes:true,attributeFilter:['data-theme','data-style','data-glass','data-wp-ready']});

  const fmt = value => { const p=bps(value); return p.v+' '+p.u; };
  let position = null;
  function plot(el,hud,rx,tx) {
    const width=Math.max(el.clientWidth,60), height=72, pad=5;
    const length=Math.max(rx.length,tx.length);
    const step=(width-2*pad)/(length-1);
    const peak=Math.max(...rx,...tx,1);
    const idx=position === null ? length-1 : Math.round((length-1)*position);
    const x=i=>+(pad+i*step).toFixed(2);
    const y=val=>+(height-pad-(height-2*pad)*val/peak).toFixed(2);
    function paint(data,channel) {
      if (!data.length) return '';
      const first=length-data.length;
      let path='M'+x(first)+' '+y(data[0]);
      for(let i=1;i<data.length;i++) {
        const a=x(first+i-1), b=x(first+i), middle=(a+b)*.5;
        path+=' C'+middle+' '+y(data[i-1])+' '+middle+' '+y(data[i])+' '+b+' '+y(data[i]);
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
