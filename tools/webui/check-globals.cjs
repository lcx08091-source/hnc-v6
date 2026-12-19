'use strict';
const { minify_sync } = require('terser');

// 页面由经典脚本组成。跨文件引用只能读到顶层名字或显式导出，
// 设置面板等闭包内部的局部变量在未压缩版本中也不可见。
const platform = new Set(`Array Boolean Date Error RangeError Float32Array Float64Array Int32Array JSON Map Math Infinity NaN Number Object
  Promise Set String Uint8Array Uint8ClampedArray WeakMap encodeURIComponent globalThis isFinite isNaN
  CSSAnimation CSSTransition GPUBufferUsage GPUTextureUsage HTMLCanvasElement IntersectionObserver
  Path2D console devicePixelRatio requestIdleCallback
  parseFloat parseInt undefined AbortController Blob CSS DOMMatrix DOMMatrixReadOnly DOMParser Element
  Event EventSource FileReader Image MutationObserver ResizeObserver URL WebKitCSSMatrix XMLHttpRequest
  addEventListener cancelAnimationFrame clearInterval clearTimeout document fetch getComputedStyle
  innerHeight innerWidth localStorage location matchMedia navigator performance requestAnimationFrame
  sessionStorage setInterval setTimeout window`.split(/\s+/));
// Hyalite 通过 UMD 的 root 挂载。旧版目录和 CommonJS 入口由 typeof 保护。
const optional = new Set(['Hyalite', 'APP_CATALOG', 'module']);

function checkGlobals(files) {
  if (!files.size) throw new Error('入口没有可检查的页面脚本');
  const defined = new Set([...platform, ...optional]);
  const refs = [];
  for (const [file, source] of files) {
    // 使用构建工具锁定的 Terser 解析作用域，不执行待打包的页面代码。
    const { ast } = minify_sync({ [file]: source }, {
      compress: false, mangle: false, format: { code: false, ast: true }
    });
    ast.figure_out_scope();
    for (const name of ast.variables.keys()) defined.add(name);
    for (const [name, sym] of ast.globals) refs.push([file, name, sym.references[0].start.line]);
    ast.walk({
      _visit(node, descend) {
        const left = node.left;
        if (node.TYPE === 'Assign' && node.operator === '=' && left.TYPE === 'Dot' &&
            left.expression.name === 'window' && left.expression.thedef?.undeclared) {
          defined.add(left.property);
        }
        if (descend) descend.call(node);
      }
    });
  }
  const unknown = refs.filter(([, name]) => !defined.has(name));
  if (unknown.length) {
    throw new Error('页面脚本引用了未导出的名字\n' +
      unknown.map(([file, name, line]) => file + ':' + line + ' ' + name).join('\n'));
  }
}

module.exports = { checkGlobals };
