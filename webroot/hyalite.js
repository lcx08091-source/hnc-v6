/* HNC · wallpaper optics for WebGL 2 and optional WebGPU.
 * The filename and the Hyalite global are compatibility points for the
 * optional script loader. This is an independent renderer. It never captures
 * DOM, runs a frame loop, or allocates a texture per surface.
 *
 * Input and output use top-left CSS coordinates. A source is uploaded only
 * when its pixels or viewport change. All rounded rectangles in a frame
 * share one mip chain and one instanced draw, in back-to-front order.
 */
(function (root) {
  'use strict';
  // A timed-out HTTP request may still finish after its retry succeeded.
  if (root.Hyalite) return;

  // Each instance occupies six vec4s. Expanding the quad by one device pixel
  // leaves room to antialias the analytic distance at fractional positions.
  const vertex = `#version 300 es
    layout(location=0) in vec4 box;
    layout(location=1) in vec4 geometry;
    layout(location=2) in vec4 optics;
    layout(location=3) in vec4 light;
    layout(location=4) in vec4 touch;
    layout(location=5) in vec4 clip;
    uniform vec3 viewport;       // width, height, pixel footprint
    out vec2 screen;
    flat out vec4 rect, shape, ray, lighting, finger;
    void main() {
      vec2 corner = vec2(gl_VertexID & 1, gl_VertexID >> 1);
      screen = box.xy + corner * box.zw + (2.0*corner-1.0)*viewport.z;
      screen.y = clamp(screen.y, clip.x, clip.y);
      gl_Position = vec4((screen / viewport.xy * 2.0 - 1.0)*vec2(1,-1), 0, 1);
      rect = vec4(box.xy + box.zw*.5, box.zw*.5);
      shape = geometry;
      ray = optics;
      lighting = light;
      finger = touch;
    }`;

  const fragment = `#version 300 es
    precision highp float;
    uniform sampler2D scene;
    uniform vec3 viewport;
    uniform float quality;
    uniform vec4 cover;         // CSS px -> source uv scale and offset
    in vec2 screen;
    flat in vec4 rect, shape, ray, lighting, finger;
    out vec4 color;
    const vec3 luma = vec3(.2126,.7152,.0722);

    vec4 sampleAt(vec2 pos, float level) {
      return textureLod(scene, pos*cover.xy+cover.zw, level);
    }

    void main() {
      vec2 p = screen - rect.xy;
      vec2 q = abs(p) - rect.zw + shape.x;
      vec2 arc = max(q,vec2(0));
      float radius = length(arc);
      float depth = shape.x - radius - min(max(q.x,q.y),0.0);
      float coverage = clamp(.5 + depth / viewport.z, 0.0, 1.0);
      if (coverage <= 0.0) discard;

      // A local change of optical power follows the contact, not the whole
      // rectangle. This also moves the sample at the rounded ends of a pill.
      float pressure = 0.0;
      // The shallow dome gives a little magnification before the rim.
      // For a wide pill the longitudinal shift stays bounded by thickness.
      vec2 norm = abs(p) / rect.zw;
      float lens = max(norm.x,norm.y);
      vec2 pos = screen - p*lighting.z*(.18+.82*lens*lens);
      if (finger.z > .001) {
        vec2 delta = screen - finger.xy;
        float d2 = dot(delta,delta) * finger.w;
        pressure = finger.z * max(0.0,1.0-d2);
        pressure *= max(0.0,1.0-d2);
        pos -= delta * (.083*pressure);
      }

      float bevel = shape.y * (1.0+.14*pressure);
      vec4 c;
      if (depth >= bevel || bevel < .01) {
        // Broad flat areas account for most fragments. One trilinear fetch.
        c = sampleAt(pos, shape.w);
      } else {
        vec2 axis = q.x > q.y ? vec2(1,0) : vec2(0,1);
        vec2 normal = sign(p) * (radius > .0001 ? arc / radius : axis);
        float t = clamp(depth / bevel, 0.0, 1.0);
        float s = .982 * pow((1.0-t)*(1.0+.82*t),ray.x);
        float co = sqrt(max(0.0,1.0-s*s));

        // Air -> glass, n = 1.46. s is the sine of the local incident
        // angle. The projected ray shift is thickness * tan(i-r).
        float sr = s*(1.0/1.46);
        float cr = sqrt(1.0-sr*sr);
        float bend = (s*cr-co*sr)/(co*cr+s*sr);
        pos -= normal * (bend*shape.z*(1.0+.23*pressure));

        // Keep more detail inside the bevel. Only the spectral components of
        // the transmitted ray split. A spatially constant field stays neutral.
        float lod = max(0.0,shape.w-1.17*s);
        c = sampleAt(pos,lod);
        // Keep the normal field and Snell displacement at every speed.
        // Lose the two extra channel reads only at the fastest tier.
        float chroma = ray.y * smoothstep(.10,.76,quality);
        if (chroma > 0.0) {
          vec2 split = normal * (chroma*s*(1.0+.28*pressure));
          c.r = sampleAt(pos+split,lod).r;
          c.b = sampleAt(pos-split,lod).b;
        }

        // The reflected field is a broader sample just outside this edge.
        // Lift highlights only where the environment has contrast; the
        // facing and opposing sides exchange light and shade as it changes.
        if (ray.w > 0.0 && ray.z > 0.0) {
          vec3 env = sampleAt(screen + normal*(bevel*.82),shape.w+.68).rgb;
          float contrast = dot(env-c.rgb,luma);
          float grazing = 1.0-co;
          float fresnel = .035+.965*grazing*grazing*grazing*grazing*grazing;
          float key = dot(normal,vec2(-.73,-.683));
          float lobe = key*key;
          lobe = lobe*(1.5-.5*lobe);
          float lip = exp2(-1.67*max(depth,0.0));
          float weight = (fresnel+.49*lip)*s*ray.z*ray.w;
          c.rgb += (env-c.rgb)*min(.48,weight*.72);
          float lum = dot(c.rgb,luma);
          float light = lobe*(1.13+key*.13)*(1.0-lum) - (.3+.33*lum)*(1.0-lobe);
          float energy = min(1.0,sqrt(abs(contrast)/(lum+.14))*2.65);
          float crest = s*(1.0-s);
          float focus = (crest*.46 - lip*(1.0-lip)*.46)*ray.w;
          c.rgb += (light*energy*weight*1.09+focus*lum*energy)*c.a;
        }
      }
      vec3 rgb = mix(vec3(dot(c.rgb,luma)), c.rgb, lighting.x)*lighting.y;
      // Tone-map only the background. Preserve midtone texture in the
      // opening, and let the curved outer lip pick up the room as-is.
      if (lighting.w != 0.) {
        float white = step(0.,lighting.w);
        float lum = clamp(dot(rgb,luma),0.,1.);
        float risk = mix(lum,1.-lum,white);
        float mask = smoothstep(.45,4.5,depth);
        // A bright sky already backs dark ink well, and vice versa for
        // night. Preserve those rays instead of tinting the whole sheet.
        float bias = abs(lighting.w)*mask*(.12+.88*smoothstep(.18,.90,risk));
        rgb = mix(rgb,vec3(white*c.a),bias);
        rgb += (rgb-vec3(dot(rgb,luma)))*(.58*bias);
      }
      color = vec4(clamp(rgb,vec3(0),vec3(c.a)),c.a)*coverage;
    }`;

  // The stock 2x box pyramid creates visible blocks on branches and
  // oblique edges. Prepare a binomial [1 3 3 1]/8 kernel in each dimension,
  // once per source change. Four linear reads cover all sixteen samples.
  const downVertex = `#version 300 es
    out vec2 uv;
    void main() {
      uv = vec2(gl_VertexID & 1, gl_VertexID >> 1);
      gl_Position = vec4(uv*2.0-1.0,0,1);
    }`;
  const downFragment = `#version 300 es
    precision highp float;
    uniform sampler2D scene;
    uniform vec3 stepSize;
    in vec2 uv;
    out vec4 color;
    void main() {
      vec2 d = stepSize.xy;
      vec2 f = vec2(d.x,-d.y);
      color = .25*(textureLod(scene,uv-d,stepSize.z)+textureLod(scene,uv+d,stepSize.z)
                  +textureLod(scene,uv-f,stepSize.z)+textureLod(scene,uv+f,stepSize.z));
    }`;

  const available = typeof root.WebGL2RenderingContext !== 'undefined';

  // Both engines share the exact CSS crop, pixel footprint and material layout.
  const stride = 24;
  // Hysteresis avoids reallocating the output when a finger hovers near
  // a speed threshold. Keep the full source and smooth mip chain intact.
  function opticalScale(quality, previous) {
    if (quality >= .94 || (previous === 1 && quality >= .80)) return 1;
    if (quality <= .39 || (previous === .42 && quality <= .55)) return .42;
    return .65;
  }
  function fitSource(drawable,w,h,dpr,maxSize) {
    let sw = drawable.naturalWidth || drawable.width, sh = drawable.naturalHeight || drawable.height;
    if (!(sw > 0 && sh > 0 && w > 0 && h > 0 && dpr > 0)) throw new RangeError('Invalid scene dimensions');
    dpr = Math.min(dpr, maxSize/w, maxSize/h);
    const pw = Math.max(1, Math.round(w*dpr)), ph = Math.max(1, Math.round(h*dpr));
    // Keep ordinary sources in their original resolution. A large phone
    // photograph otherwise uploads many megapixels that cover would crop.
    let scale = Math.max(w/sw,h/sh);
    if (sw > maxSize || sh > maxSize || sw*sh > 1.8*pw*ph) {
      const crop = document.createElement('canvas');
      crop.width = pw;
      crop.height = ph;
      const cw = w/scale, ch = h/scale;
      crop.getContext('2d').drawImage(drawable,(sw-cw)/2,(sh-ch)/2,cw,ch,0,0,pw,ph);
      drawable = crop;
      sw = pw;
      sh = ph;
      scale = 1/dpr;
    }
    return {drawable,sw,sh,pw,ph,scale,footprint:1/dpr};
  }
  function packInstances(data,items,width,height,footprint,texels,transmission) {
    let off = 0;
    for (const item of items) {
      const { x,y,w,h,r=0,bevel=12,thickness=14,blur=2,refraction=1,curvature=1,
        dispersion=.7,highlight=1,fresnel=1,saturation=1,brightness=1,exposure=0,
        energy=0,px=w/2,py=h/2,clipTop=0,clipBottom=height } = item;
      if (!(w>0 && h>0 && clipBottom>clipTop && x<width && x+w>0 && y<clipBottom && y+h>clipTop)) continue;
      const span = Math.min(w,h);
      const touchRadius = Math.max(50,Math.min(span*1.5,110));
      data[off++] = x;
      data[off++] = y;
      data[off++] = w;
      data[off++] = h;
      data[off++] = Math.min(span/2,Math.max(0,r));
      data[off++] = Math.min(span*.45,bevel);
      data[off++] = Math.min(span*.4,thickness*refraction);
      data[off++] = Math.max(0,Math.log2(Math.max(footprint,blur*1.44)*texels));
      data[off++] = 1.65/Math.max(.1,curvature);
      data[off++] = dispersion;
      data[off++] = fresnel;
      data[off++] = highlight;
      data[off++] = saturation;
      data[off++] = brightness*transmission;
      data[off++] = Math.min(.077,.88*thickness*refraction/Math.max(w,h));
      data[off++] = exposure;
      data[off++] = x+px;
      data[off++] = y+py;
      data[off++] = energy;
      data[off++] = 1/(touchRadius*touchRadius);
      data[off++] = clipTop;
      data[off++] = clipBottom;
      off += 2;
    }
    return off;
  }

  function create(canvas) {
    const gl = canvas.getContext('webgl2', {
      alpha: true, antialias: false, depth: false, stencil: false,
      premultipliedAlpha: true, preserveDrawingBuffer: false
    });
    // A context refusal can be transient. The owner suspends further
    // attempts until an explicit mode change or retry.
    if (!gl) return null;

    function link(v, f) {
      const p = gl.createProgram();
      function compile(type, code) {
        const shader = gl.createShader(type);
        gl.shaderSource(shader, code);
        gl.compileShader(shader);
        gl.attachShader(p, shader);
        gl.deleteShader(shader);
        return shader;
      }
      const vs = compile(gl.VERTEX_SHADER, v);
      const fs = compile(gl.FRAGMENT_SHADER, f);
      gl.linkProgram(p);
      if (!gl.getProgramParameter(p, gl.LINK_STATUS)) {
        const reason = gl.getShaderInfoLog(vs) || gl.getShaderInfoLog(fs) || gl.getProgramInfoLog(p);
        gl.deleteProgram(p);
        throw new Error('HNC optics: ' + reason);
      }
      return p;
    }
    const program = link(vertex,fragment);
    let down;
    try { down = link(downVertex,downFragment); }
    catch (error) { gl.deleteProgram(program); throw error; }
    const stepSize = gl.getUniformLocation(down,'stepSize');
    gl.useProgram(program);
    const viewport = gl.getUniformLocation(program, 'viewport');
    const fidelity = gl.getUniformLocation(program, 'quality');
    let resolution=1;
    const cover = gl.getUniformLocation(program, 'cover');
    const maxSize = gl.getParameter(gl.MAX_TEXTURE_SIZE);
    let texture, texW = 0, texH = 0;
    function allocate(w,h) {
      if (w === texW && h === texH) return;
      if (texture) gl.deleteTexture(texture);
      texture = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true);
      const levels = Math.min(7,Math.floor(Math.log2(Math.max(w,h))));
      gl.texStorage2D(gl.TEXTURE_2D, levels+1, gl.RGBA8, w,h);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAX_LEVEL, levels);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      texW = w;
      texH = h;
    }
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    for (let i = 0; i < stride / 4; i++) {
      gl.enableVertexAttribArray(i);
      gl.vertexAttribPointer(i, 4, gl.FLOAT, false, stride*4, i*16);
      gl.vertexAttribDivisor(i, 1);
    }
    let data = new Float32Array(16*stride);
    let width = 0, height = 0, footprint, texels, transmission, done = false;

    function smoothMips(sw,sh) {
      const target = gl.createFramebuffer();
      const temp = gl.createRenderbuffer();
      gl.bindFramebuffer(gl.FRAMEBUFFER, target);
      gl.bindRenderbuffer(gl.RENDERBUFFER, temp);
      gl.renderbufferStorage(gl.RENDERBUFFER,gl.RGBA8,Math.max(1,sw>>1),Math.max(1,sh>>1));
      gl.framebufferRenderbuffer(gl.FRAMEBUFFER,gl.COLOR_ATTACHMENT0,gl.RENDERBUFFER,temp);
      gl.useProgram(down);
      gl.disable(gl.BLEND);
      for (let l=0; l<7 && (sw>1 || sh>1); l++) {
        gl.uniform3f(stepSize,.75/sw,.75/sh,l);
        sw = Math.max(1,sw>>1);
        sh = Math.max(1,sh>>1);
        gl.viewport(0,0,sw,sh);
        gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
        gl.copyTexSubImage2D(gl.TEXTURE_2D,l+1,0,0,0,0,sw,sh);
      }
      gl.bindFramebuffer(gl.FRAMEBUFFER,null);
      gl.deleteRenderbuffer(temp);
      gl.deleteFramebuffer(target);
      gl.useProgram(program);
      gl.enable(gl.BLEND);
    }

    // Adjust wallpaper dimming without rebuilding its mip chain.
    function shade(value) {
      transmission = 1-Math.min(1,Math.max(0,value));
    }

    function source(drawable, w, h, dpr = 1, dim = 0) {
      if (done) throw new Error('HNC optics renderer disposed');
      const image = fitSource(drawable,w,h,dpr,maxSize);
      const {sw,sh,scale} = image;
      allocate(sw,sh);
      gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, image.drawable);
      smoothMips(sw,sh);
      width = w;
      height = h;
      // Upload and mip generation change the viewport. Restore it on
      // draw, once the actual output size is known. In particular a blur
      // scrub shouldn't resize the screen buffer twice for every texture.
      resolution=0;
      footprint = image.footprint;
      texels = 1/scale;
      shade(dim);
      gl.uniform4f(cover,texels/sw,texels/sh,.5*(1-w*texels/sw),.5*(1-h*texels/sh));
    }

    function draw(items,quality=1,maxScale=1) {
      if (done || !width) return;
      const next=Math.min(maxScale,opticalScale(quality,resolution));
      if (next!==resolution) {
        resolution=next;
        const pw=Math.max(1,Math.round(width*resolution/footprint));
        const ph=Math.max(1,Math.round(height*resolution/footprint));
        if (canvas.width!==pw) canvas.width=pw;
        if (canvas.height!==ph) canvas.height=ph;
        gl.viewport(0,0,canvas.width,canvas.height);
        gl.uniform3f(viewport,width,height,footprint/resolution);
      }
      gl.uniform1f(fidelity,quality);
      gl.clear(gl.COLOR_BUFFER_BIT);
      if (data.length < items.length*stride) data = new Float32Array(items.length*stride);
      const off = packInstances(data,items,width,height,footprint,texels,transmission);
      if (!off) return resolution;
      gl.bufferData(gl.ARRAY_BUFFER, data, gl.STREAM_DRAW, 0, off);
      gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, off/stride);
      return resolution;
    }

    function destroy(discardCanvas = false) {
      if (done) return;
      done = true;
      gl.useProgram(null);
      gl.deleteBuffer(buffer);
      if (texture) gl.deleteTexture(texture);
      gl.deleteProgram(program);
      gl.deleteProgram(down);
      canvas.width = canvas.height = 1;
      // A discarded canvas can outlive its DOM node until the next GC.
      // Release its context as well when the caller will never reuse it.
      if (discardCanvas && !gl.isContextLost()) {
        const ext = gl.getExtension('WEBGL_lose_context');
        if (ext) ext.loseContext();
      }
    }
    return { source, shade, draw, destroy };
  }

  // Opt-in WebGPU. The two compute stages are independent of motion.
  // Only the instanced presentation pass runs for a moving surface.
  const gpuShader = `
    const luma = vec3f(.2126,.7152,.0722);
    const sinMax = .982;
    struct Globals { viewport: vec4f, cover: vec4f }
    @group(0) @binding(0) var linearSampler: sampler;
    @group(0) @binding(1) var scene: texture_2d<f32>;
    @group(0) @binding(2) var optics: texture_2d<f32>;
    @group(0) @binding(3) var<uniform> globals: Globals;
    @group(0) @binding(4) var lower: texture_storage_2d<rgba8unorm, write>;
    @group(0) @binding(5) var table: texture_storage_2d<rgba16float, write>;

    // Once per device: project the refracted ray for three wavelengths.
    // Normalize the outer offsets at grazing incidence so the dispersion
    // slider remains in CSS px. The indices are artistic approximations.
    fn bend(s:f32, n:f32) -> f32 {
      let co = sqrt(1.0-s*s);
      let sr = s/n;
      let cr = sqrt(1.0-sr*sr);
      return (s*cr-co*sr)/(co*cr+s*sr);
    }
    fn projected(s:f32) -> vec3f {
      let middle = bend(s,1.46);
      return vec3f(middle, middle-bend(s,1.45), bend(s,1.47)-middle);
    }
    @compute @workgroup_size(64)
    fn profile(@builtin(global_invocation_id) id:vec3u) {
      let s = sinMax*f32(id.x)/f32(textureDimensions(table).x-1u);
      let r = projected(s);
      let f = .035+.965*pow(1.0-sqrt(1.0-s*s),5.0);
      textureStore(table,id.xy,vec4f(r.x,f,r.yz/projected(sinMax).yz));
    }

    // Once per image: each dispatch reads one level and writes the next.
    @compute @workgroup_size(8,8)
    fn pyramid(@builtin(global_invocation_id) id:vec3u) {
      let size = textureDimensions(lower);
      if (any(id.xy>=size)) { return; }
      let uv = (vec2f(id.xy)+.5)/vec2f(size);
      let d = .75/vec2f(textureDimensions(scene));
      let f = vec2f(d.x,-d.y);
      let c = textureSampleLevel(scene,linearSampler,uv-d,0.0)
            + textureSampleLevel(scene,linearSampler,uv+d,0.0)
            + textureSampleLevel(scene,linearSampler,uv-f,0.0)
            + textureSampleLevel(scene,linearSampler,uv+f,0.0);
      textureStore(lower,id.xy,c*.25);
    }

    struct Vertex {
      @builtin(position) position: vec4f,
      @location(0) screen: vec2f,
      @location(1) @interpolate(flat) rect: vec4f,
      @location(2) @interpolate(flat) shape: vec4f,
      @location(3) @interpolate(flat) ray: vec4f,
      @location(4) @interpolate(flat) light: vec4f,
      @location(5) @interpolate(flat) finger: vec4f
    }
    @vertex fn vs(@builtin(vertex_index) i:u32, @location(0) box:vec4f,
      @location(1) shape:vec4f, @location(2) ray:vec4f, @location(3) light:vec4f,
      @location(4) finger:vec4f, @location(5) clip:vec4f) -> Vertex {
      let view = globals.viewport;
      let corner = vec2f(f32(i&1u),f32(i>>1u));
      var screen = box.xy+corner*box.zw+(corner*2.0-1.0)*view.z;
      screen.y = clamp(screen.y,clip.x,clip.y);
      let ndc = (screen/view.xy*2.0-1.0)*vec2f(1,-1);
      let rect = vec4f(box.xy+box.zw*.5,box.zw*.5);
      return Vertex(vec4f(ndc,0,1),screen,rect,shape,ray,light,finger);
    }
    fn readScene(pos:vec2f,lod:f32) -> vec4f {
      let uv = pos*globals.cover.xy+globals.cover.zw;
      return textureSampleLevel(scene,linearSampler,uv,lod);
    }
    @fragment fn fs(v:Vertex) -> @location(0) vec4f {
      let p = v.screen-v.rect.xy;
      let q = abs(p)-v.rect.zw+v.shape.x;
      let arc = max(q,vec2f(0));
      let radius = length(arc);
      let depth = v.shape.x-radius-min(max(q.x,q.y),0.0);
      let coverage = saturate(.5+depth/globals.viewport.z);
      if (coverage<=0.0) { discard; }
      let norm = abs(p)/v.rect.zw;
      let lens = max(norm.x,norm.y);
      var pos = v.screen-p*v.light.z*(.18+.82*lens*lens);
      var pressure = 0.0;
      if (v.finger.z>.001) {
        let delta = v.screen-v.finger.xy;
        let weight = max(0.0,1.0-dot(delta,delta)*v.finger.w);
        pressure = v.finger.z*weight*weight;
        pos -= delta*(.083*pressure);
      }
      let bevel = v.shape.y*(1.0+.14*pressure);
      var c:vec4f;
      if (depth>=bevel || bevel<.01) {
        c = readScene(pos,v.shape.w);
      } else {
        let axis = select(vec2f(0,1), vec2f(1,0), q.x>q.y);
        let normal = sign(p)*select(axis,arc/max(radius,.0001),radius>.0001);
        let t = saturate(depth/bevel);
        let u = pow((1.0-t)*(1.0+.82*t),v.ray.x);
        let s = sinMax*u;
        let width = f32(textureDimensions(optics).x);
        let uv = vec2f((u*(width-1.0)+.5)/width,.5);
        let path = textureSampleLevel(optics,linearSampler,uv,0.0);
        pos -= normal*(path.x*v.shape.z*(1.0+.23*pressure));
        let lod = max(0.0,v.shape.w-1.17*s);
        c = readScene(pos,lod);
        let amount = v.ray.y*smoothstep(.10,.76,globals.viewport.w);
        if (amount>0.0) {
          let split = normal*(amount*sinMax*(1.0+.28*pressure));
          c.r = readScene(pos+split*path.z,lod).r;
          c.b = readScene(pos-split*path.w,lod).b;
        }
        if (v.ray.w>0.0 && v.ray.z>0.0) {
          let env = readScene(v.screen+normal*(bevel*.82),v.shape.w+.68).rgb;
          let contrast = dot(env-c.rgb,luma);
          let key = dot(normal,vec2f(-.73,-.683));
          let lobe = key*key*(1.5-.5*key*key);
          let lip = exp2(-1.67*max(depth,0.0));
          let weight = (path.y+.49*lip)*s*v.ray.z*v.ray.w;
          let rgb = mix(c.rgb,env,min(.48,weight*.72));
          let lum = dot(rgb,luma);
          let light = lobe*(1.13+key*.13)*(1.0-lum)-(.3+.33*lum)*(1.0-lobe);
          let energy = min(1.0,sqrt(abs(contrast)/(lum+.14))*2.65);
          let focus = (s*(1.0-s)-lip*(1.0-lip))*.46*v.ray.w;
          c = vec4f(rgb+(light*weight*1.09+focus*lum)*energy*c.a,c.a);
        }
      }
      var rgb = mix(vec3f(dot(c.rgb,luma)),c.rgb,v.light.x)*v.light.y;
      if (v.light.w != 0.) {
        let white = step(0.,v.light.w);
        let lum = clamp(dot(rgb,luma),0.,1.);
        let risk = mix(lum,1.-lum,white);
        let mask = smoothstep(.45,4.5,depth);
        let bias = abs(v.light.w)*mask*(.12+.88*smoothstep(.18,.90,risk));
        rgb = mix(rgb,vec3f(white*c.a),bias);
        rgb += (rgb-vec3f(dot(rgb,luma)))*(.58*bias);
      }
      return vec4f(clamp(rgb,vec3f(0),vec3f(c.a)),c.a)*coverage;
    }`;

  async function createGPU(canvas,onError) {
    if (!root.navigator.gpu) throw new Error('WebGPU unavailable');
    const gpu = root.navigator.gpu;
    const adapter = await gpu.requestAdapter();
    if (!adapter) throw new Error('No WebGPU adapter');
    const device = await adapter.requestDevice();
    let context, stopped = false, ready = false, failure;
    function destroy(discardCanvas = false) {
      if (stopped) return;
      stopped = true;
      if (context) context.unconfigure();
      device.destroy();
      if (discardCanvas) canvas.width = canvas.height = 1;
    }
    function fail(reason) {
      if (stopped || failure) return;
      failure = new Error(reason.message || 'WebGPU device lost');
      if (ready && onError) onError(failure.message);
    }
    device.lost.then(fail);
    device.addEventListener('uncapturederror',event=>fail(event.error));
    try {
      const module = device.createShaderModule({code:gpuShader});
      const format = gpu.getPreferredCanvasFormat();
      const attributes = Array.from({length:stride/4},(_,i)=>({
        shaderLocation:i, offset:i*16, format:'float32x4'
      }));
      const blend = {srcFactor:'one',dstFactor:'one-minus-src-alpha'};
      const [profile,pyramid,glass] = await Promise.all([
        device.createComputePipelineAsync({layout:'auto', compute:{module,entryPoint:'profile'}}),
        device.createComputePipelineAsync({layout:'auto', compute:{module,entryPoint:'pyramid'}}),
        device.createRenderPipelineAsync({
          layout:'auto',
          vertex:{module,entryPoint:'vs',buffers:[{arrayStride:stride*4,stepMode:'instance',attributes}]},
          fragment:{module,entryPoint:'fs',targets:[{format,blend:{color:blend,alpha:blend}}]},
          primitive:{topology:'triangle-strip'}
        })
      ]);
      if (failure) throw failure;
      context = canvas.getContext('webgpu');
      if (!context) throw new Error('WebGPU canvas unavailable');
      device.pushErrorScope('validation');
      context.configure({device,format,alphaMode:'premultiplied'});
      const sampler = device.createSampler({minFilter:'linear',magFilter:'linear',mipmapFilter:'linear'});
      const usage = GPUTextureUsage.STORAGE_BINDING | GPUTextureUsage.TEXTURE_BINDING;
      const lookup = device.createTexture({size:[512,1],format:'rgba16float',usage});
      const table = lookup.createView();
      const uniforms = device.createBuffer({size:32,usage:GPUBufferUsage.UNIFORM|GPUBufferUsage.COPY_DST});
      const params = new Float32Array(8);
      function bind(pipeline,resources) {
        return device.createBindGroup({
          layout:pipeline.getBindGroupLayout(0),
          entries:resources.map(([binding,resource])=>({binding,resource}))
        });
      }
      const init = device.createCommandEncoder();
      const setup = init.beginComputePass();
      setup.setPipeline(profile);
      setup.setBindGroup(0,bind(profile,[[5,table]]));
      setup.dispatchWorkgroups(8);
      setup.end();
      device.queue.submit([init.finish()]);
      const error = await device.popErrorScope();
      if (error || failure) throw failure || error;

      let texture, bindings, instances, pixels, width, height, transmission, texels;
      let data = new Float32Array(16*stride);
      function shade(value) {
        transmission = 1-Math.min(1,Math.max(0,value));
      }
      function source(drawable,w,h,dpr=1,dim=0) {
        if (stopped || failure) throw failure || new Error('HNC optics renderer disposed');
        pixels = fitSource(drawable,w,h,dpr,device.limits.maxTextureDimension2D);
        const {sw,sh,scale} = pixels;
        width = w;
        height = h;
        texels = 1/scale;
        shade(dim);
        params.set([texels/sw,texels/sh,.5*(1-w*texels/sw),.5*(1-h*texels/sh)],4);
        if (texture) texture.destroy();
        const mipLevelCount = 1+Math.min(7,Math.floor(Math.log2(Math.max(sw,sh))));
        texture = device.createTexture({size:[sw,sh],format:'rgba8unorm',mipLevelCount,
          usage:usage|GPUTextureUsage.COPY_DST|GPUTextureUsage.RENDER_ATTACHMENT});
        device.queue.copyExternalImageToTexture({source:pixels.drawable},
          {texture,premultipliedAlpha:true},[sw,sh]);
        pixels.drawable = null;
        const encoder = device.createCommandEncoder();
        const pass = encoder.beginComputePass();
        pass.setPipeline(pyramid);
        const level = i=>texture.createView({baseMipLevel:i,mipLevelCount:1});
        let input = level(0);
        for (let i=1;i<mipLevelCount;i++) {
          const output = level(i);
          pass.setBindGroup(0,bind(pyramid,[[0,sampler],[1,input],[4,output]]));
          pass.dispatchWorkgroups(Math.ceil(Math.max(1,sw>>i)/8),Math.ceil(Math.max(1,sh>>i)/8));
          input = output;
        }
        pass.end();
        device.queue.submit([encoder.finish()]);
        bindings = bind(glass,[[0,sampler],[1,texture.createView()],[2,table],[3,{buffer:uniforms}]]);
      }
      let scale = 1;
      function draw(items,quality=1,maxScale=1) {
        if (stopped || !pixels) return;
        if (failure) throw failure;
        scale = Math.min(maxScale,opticalScale(quality,scale));
        const pw = Math.max(1,Math.round(pixels.pw*scale));
        const ph = Math.max(1,Math.round(pixels.ph*scale));
        if (canvas.width!==pw) canvas.width=pw;
        if (canvas.height!==ph) canvas.height=ph;
        const footprint = pixels.footprint/scale;
        params.set([width,height,footprint,quality]);
        device.queue.writeBuffer(uniforms,0,params);
        if (data.length<items.length*stride) data=new Float32Array(items.length*stride);
        const off=packInstances(data,items,width,height,pixels.footprint,texels,transmission);
        if (!instances || instances.size<data.byteLength) {
          if (instances) instances.destroy();
          instances=device.createBuffer({size:data.byteLength,usage:GPUBufferUsage.VERTEX|GPUBufferUsage.COPY_DST});
        }
        if (off) device.queue.writeBuffer(instances,0,data,0,off);
        const encoder=device.createCommandEncoder();
        const pass=encoder.beginRenderPass({colorAttachments:[{
          view:context.getCurrentTexture().createView(),
          clearValue:[0,0,0,0],loadOp:'clear',storeOp:'store'
        }]});
        if (off) {
          pass.setPipeline(glass);
          pass.setBindGroup(0,bindings);
          pass.setVertexBuffer(0,instances);
          pass.draw(4,off/stride);
        }
        pass.end();
        device.queue.submit([encoder.finish()]);
        return scale;
      }
      ready=true;
      return {source,shade,draw,destroy};
    } catch (error) {
      destroy(true);
      throw error;
    }
  }

  root.Hyalite = { supported: () => available, create, createGPU };
})(window);
