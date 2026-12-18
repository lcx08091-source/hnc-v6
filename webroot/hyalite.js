/* HNC · wallpaper optics for WebGL 2.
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
        if (ray.y > 0.0) {
          vec2 split = normal * (ray.y*s*(1.0+.28*pressure));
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

  let available = typeof root.WebGL2RenderingContext !== 'undefined';

  function create(canvas) {
    const gl = canvas.getContext('webgl2', {
      alpha: true, antialias: false, depth: false, stencil: false,
      premultipliedAlpha: true, preserveDrawingBuffer: false
    });
    available = !!gl;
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
    const stride = 24;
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
      let sw = drawable.naturalWidth || drawable.width, sh = drawable.naturalHeight || drawable.height;
      if (!(sw > 0 && sh > 0 && w > 0 && h > 0 && dpr > 0)) throw new RangeError('Invalid scene dimensions');
      dpr = Math.min(dpr, maxSize/w, maxSize/h);
      const pw = Math.max(1, Math.round(w*dpr)), ph = Math.max(1, Math.round(h*dpr));
      if (canvas.width !== pw) canvas.width = pw;
      if (canvas.height !== ph) canvas.height = ph;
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
      allocate(sw,sh);
      gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, drawable);
      smoothMips(sw,sh);
      gl.viewport(0,0,pw,ph);
      width = w;
      height = h;
      footprint = 1/dpr;
      texels = 1/scale;
      shade(dim);
      gl.uniform3f(viewport, w,h,footprint);
      gl.uniform4f(cover,texels/sw,texels/sh,.5*(1-w*texels/sw),.5*(1-h*texels/sh));
    }

    function draw(items) {
      if (done || !width) return;
      gl.clear(gl.COLOR_BUFFER_BIT);
      if (data.length < items.length*stride) data = new Float32Array(items.length*stride);
      let off = 0;
      for (const item of items) {
        const { x,y,w,h,r=0,bevel=12,thickness=14,blur=2,refraction=1,curvature=1,
          dispersion=.7,highlight=1,fresnel=1,saturation=1,brightness=1,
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
        off++;
        data[off++] = x+px;
        data[off++] = y+py;
        data[off++] = energy;
        data[off++] = 1/(touchRadius*touchRadius);
        data[off++] = clipTop;
        data[off++] = clipBottom;
        off += 2;
      }
      if (!off) return;
      gl.bufferData(gl.ARRAY_BUFFER, data, gl.STREAM_DRAW, 0, off);
      gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, off/stride);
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

  root.Hyalite = { supported: () => available, create };
})(window);
