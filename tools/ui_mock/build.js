#!/usr/bin/env node
/* HNC WebUI 界面预览 · build.js —— 把真实的 webroot 界面 + 假后端(fake_api.js)打成一个自包含的 HTML
 *
 * 用法: node tools/ui_mock/build.js [--sealed] [--layout=standard|focus|fusion] [--scope=controls|full] [--variant=pure|prism|dew] [--photo=scene.webp] [--alternate=other.webp] [out.html]
 *
 * 按 webroot/index.html 里的顺序内联:
 *   生产样式表按 index.html 声明顺序内联 → 预览调参面板
 *   hyalite.js → js/core.js (移除 Root 与默认传输) → traffic.js + fake_api.js → 其余生产脚本 → lab.js
 * 另外:
 *   - <html> 静态预置 data-style="apple" data-glass="liquid" data-lg-variant="<variant>" data-lg-scope="<scope>"
 *   - 首帧主题脚本之前注入兼容 content:// 沙箱 WebView 的无异常预设脚本
 *   - <title> 按玻璃范围及配方区分
 *   - 内嵌 webroot/changelog.html 副本(设置 -> 更新日志 用), 以及 module.prop 的版本号
 *   - 强制校验 hyalite.js 已内联且包含 Hyalite 引擎
 * 产物不引用任何外部 / 本地文件(没有 src= / href= 指向文件), 双击或在沙箱 WebView 中均可直接打开。
 * 只用 Node 内置模块; 不修改 webroot 里的任何文件。 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const WEB = path.join(ROOT, 'webroot');

const VARIANTS = { pure: '纯透无框', prism: '棱镜色散', dew: '凝脂水滴' };
const LAYOUTS = {standard:'标准',focus:'聚焦',fusion:'融合'};
const SCOPES = { full: '全域玻璃', controls: '分层玻璃' };

function normVariant(v) {
  const s = String(v || '').trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(VARIANTS, s) ? s : 'prism';
}

let layout = 'standard', scope = 'controls', rawVariant = '', photo = '', alternate = '', photoName = '', alternateName = '';
let outFile = '', sealed = false, clear = false, reviewId = '', theme = '', photoIndex = 0;
const cliArgs = process.argv.slice(2);
for (let i = 0; i < cliArgs.length; i++) {
  const a = cliArgs[i];
  if (a === '-h' || a === '--help') {
    console.error('用法: node tools/ui_mock/build.js [--sealed] [--layout=standard|focus|fusion] [--scope=controls|full] [--variant=pure|prism|dew] [--photo=scene.webp] [--alternate=other.webp] [out.html]');
    console.error('默认分层玻璃，照片仅内嵌在预览。可用 --photo-name= 和 --alternate-name= 设置壁纸名称。');
    console.error('--clear 以清透预设打开，--review-id=name 隔离不同审核文件的本地偏好。');
    console.error('--theme=light|dark 指定初始明暗模式。--start-alternate 使用第二张内嵌照片作为初始背景。');
    console.error('--sealed 额外禁止同源网络连接，适合离线交付。省略时保留契约测试的本地回执通道。');
    process.exit(0);
  }
  if (a.startsWith('--theme=')) {
    theme = a.slice(8);
    if (!['light','dark'].includes(theme)) throw Error('--theme 仅支持 light 或 dark');
  } else if (a === '--start-alternate') {
    photoIndex = 1;
  } else if (a === '--clear') {
    clear = true;
  } else if (a.startsWith('--review-id=')) {
    reviewId = a.slice('--review-id='.length);
    if (!/^[A-Za-z0-9_-]{1,45}$/.test(reviewId)) throw Error('--review-id 仅支持 1–45 个英文字符、数字、横线或下划线');
  } else if (a === '--sealed') {
    sealed = true;
  } else if (a === '--layout' || a.startsWith('--layout=')) {
    layout = a === '--layout' ? cliArgs[++i] : a.slice('--layout='.length);
    if (!Object.prototype.hasOwnProperty.call(LAYOUTS, layout)) throw Error('--layout 仅支持 standard、focus 或 fusion');
  } else if (a === '--scope' || a.startsWith('--scope=')) {
    scope = a === '--scope' ? cliArgs[++i] : a.slice('--scope='.length);
    if (!Object.prototype.hasOwnProperty.call(SCOPES, scope)) {
      console.error('--scope 仅支持 full 或 controls');
      process.exit(2);
    }
  } else if (a.indexOf('--variant=') === 0) {
    rawVariant = a.slice('--variant='.length);
  } else if (a === '--variant') {
    if (i + 1 < cliArgs.length && cliArgs[i + 1].indexOf('--') !== 0) {
      rawVariant = cliArgs[++i];
    } else {
      rawVariant = '';
    }
  } else if (a.startsWith('--photo=')) {
    photo = a.slice('--photo='.length);
  } else if (a.startsWith('--alternate=')) {
    alternate = a.slice('--alternate='.length);
  } else if (a.startsWith('--photo-name=')) {
    photoName = a.slice('--photo-name='.length).trim();
  } else if (a.startsWith('--alternate-name=')) {
    alternateName = a.slice('--alternate-name='.length).trim();
  } else if (a.indexOf('--') === 0) {
    // 忽略其它未知 -- 选项
  } else if (!outFile) {
    outFile = a;
  }
}
const variant = normVariant(rawVariant);
const out = outFile || path.join(ROOT, 'dist', 'hnc_webui_preview.html');

const read = (p) => fs.readFileSync(p, 'utf8');
// 内联脚本里不能出现 "</script"(会提前结束 <script> 元素); "<!--" 也可能把解析器带进 script-data-escaped 状态
const safeJs = (s) => s.replace(/<\/(script)/gi, '<\\/$1').replace(/<!--/g, '<\\!--');
const safeCss = (s) => s.replace(/<\/(style)/gi, '<\\/$1');
const LS_ = new RegExp(String.fromCharCode(0x2028), 'g'), PS_ = new RegExp(String.fromCharCode(0x2029), 'g');   // 行分隔符在旧引擎的字符串字面量里不合法
const jsStr = (s) => JSON.stringify(s).replace(/<\//g, '<\\/').replace(/<!--/g, '<\\!--').replace(LS_, '\\u2028').replace(PS_, '\\u2029');

let html = read(path.join(WEB, 'index.html'));
const used = [];

// 0) <html> 根节点静态预置属性(保证 content:// 首帧零闪烁直出对应液态玻璃版本)
let sawHtml = false;
html = html.replace(/<html\b([^>]*)>/i, (m, attrs) => {
  sawHtml = true;
  const cleaned = attrs.replace(/\s+data-(?:style|glass|lg-variant|lg-scope|layout)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  return '<html' + cleaned + ' data-style="apple" data-glass="liquid" data-lg-variant="' + variant + '" data-lg-scope="' + scope + '" data-layout="' + layout + '">';
});
if (!sawHtml) throw new Error('index.html 里没找到 <html> 根节点');

// 1) <title> 按版本附带清晰后缀
html = html.replace(/<title>[\s\S]*?<\/title>/, `<title>HNC · ${LAYOUTS[layout]} · ${SCOPES[scope]} · ${VARIANTS[variant]} · 演示数据</title>`);

// 2) 样式表 -> <style>
html = html.replace(/<link\s+rel="stylesheet"\s+href="([^"]+)"\s*\/?>/g, (m, href) => {
  const f = path.join(WEB, href);
  if (!fs.existsSync(f)) throw new Error('找不到样式表: ' + href);
  used.push(href);
  return '<style>/* ' + href + ' */\n' + safeCss(read(f)) + '\n</style>';
});

// 3) 首帧主题脚本之前: 注入兼容 content:// 的零报错全局预设与版本配置
let firstInline = html.search(/<script>\s*(?=\(function\s*\(\)\s*\{\s*try\s*\{\s*var\s+r\s*=\s*document\.documentElement)/);
if (firstInline < 0) {
  const inlineRe = /<script>([\s\S]*?)<\/script>/g;
  let im;
  while ((im = inlineRe.exec(html))) {
    if (im[1].indexOf('document.documentElement') >= 0 &&
        (im[1].indexOf('data-style') >= 0 || im[1].indexOf('data-theme') >= 0 || im[1].indexOf('hnc6.style') >= 0)) {
      firstInline = im.index;
      break;
    }
  }
}
if (firstInline < 0) throw new Error('index.html 里没找到首帧主题脚本(<script>(function () { try { var r = document.documentElement ...))');
const vJson = JSON.stringify(variant);
// Optional review photos. Store only their IDs in preferences. The production
// sampler computes the actual luminance and texture of each image on decode.
function scene(file, id, label) {
  const bytes = fs.readFileSync(file);
  if (bytes.toString('ascii', 0, 4) !== 'RIFF' || bytes.toString('ascii', 8, 12) !== 'WEBP') {
    throw Error('审核背景需要 WebP 图片: ' + file);
  }
  return {id, label, src:'data:image/webp;base64,' + bytes.toString('base64')};
}
if (alternate && !photo) throw Error('--alternate 需要配合 --photo 使用');
const photos = [];
if (photo) photos.push(scene(photo, alternate ? 'canopy' : 'mountains', photoName || (alternate ? '林间晴空' : '雪山暮色')));
if (alternate) photos.push(scene(alternate, 'mountains', alternateName || '雪山暮色'));
const prefs = {
  'hnc6.style':'liquid', 'hnc6.glass_mode':'liquid', 'hnc6.lg_variant':variant,
  'hnc6.glass_tint':'38', 'hnc6.theme':photo ? 'dark' : 'light'
};
if (photoIndex && !alternate) throw Error('--start-alternate 需要配合 --alternate 使用');
if (photo) Object.assign(prefs, {'hnc6.wp_id':photos[photoIndex].id, 'hnc6.wp_dim':'4', 'hnc6.wp_init_v537':'1'});
if (theme) prefs['hnc6.theme'] = theme;
if (clear) Object.assign(prefs, { 'hnc6.glass_tint':'0', 'hnc6.wp_dim':'0' });
const styleDefault = '<!-- 界面预览: 首帧预设液态玻璃与版本(' + variant + '), 兼容 content:// 沙箱 WebView -->\n' +
  '<script>window.__HNC_MOCK_PREVIEW__=true;' +
  'window.__HNC_BOOT_PREFS__=' + jsStr(prefs) + ';' +
  'window.__HNC_PREVIEW_VARIANT__=' + (rawVariant ? vJson : 'null') + ';' +
  (photos.length ? 'window.__HNC_USER_WALLPAPERS=' + jsStr(photos) + ';' : '') + '</script>\n';
html = html.slice(0, firstInline) + styleDefault + html.slice(firstInline);

// 4) 外链脚本 -> 内联; js/core.js 之后插入内嵌数据 + fake_api.js
// 保留生产 API 契约、错误处理和 UI。仅替换传输实现，生成文件不包含任何 Root 入口。
// HTTP 回执测试会在 Playwright 隔离上下文里替换 fetch，复用 fetchReq 的响应解析逻辑。
// 正常预览的 req、fetch、XHR 和 SSE 均只在内存里处理。模拟层加载失败时也不回退到网络。
function previewCore(source) {
  // Terser 移除等号两侧的空格。源码和成品都只允许一个传输层起点。
  const starts = [...source.matchAll(/\bvar API_BASE\s*=\s*/g)];
  const a = starts.length === 1 ? starts[0].index : -1;
  const b = source.indexOf('function HttpError(');
  const c = source.indexOf('function splitShellBody(');
  const d = source.indexOf('function fetchReq(');
  const e = source.indexOf('function req(');
  const f = source.indexOf('function qs(');
  if (!(a > 0 && a < b && b < c && c < d && d < e && e < f)) {
    throw new Error('生产传输层结构已变化，请核对预览隔离边界');
  }
  const stub = `
var KSU = false, IS_LOCAL = true;
function execRaw() { return Promise.resolve({ code: -1, out: '', err: '离线预览没有 Root 桥接' }); }
function req() { return Promise.reject(HttpError('演示数据未就绪', 503)); }
`;
  return source.slice(0, a) + stub + source.slice(b, source.lastIndexOf('}', c) + 1) + '\n' +
    source.slice(d, e) + source.slice(f);
}
// Only the stateless renderer is shared. Never bundle the standalone page's
// control script, transport, export path or any of its initialisation.
const report = read(path.join(WEB, 'json-health.html')).match(/<script data-health-view>([\s\S]*?)<\/script>/);
if (!report || /\b(?:window|document|fetch|ksu|XMLHttpRequest|location|localStorage)\b/.test(report[1])) {
  throw new Error('JSON 健康报告缺少独立的展示脚本');
}
let sawCore = false, sawMain = false;
const meta = (() => {
  const epoch = process.env.SOURCE_DATE_EPOCH;
  const builtAt = (epoch ? new Date(Number(epoch) * 1000) : new Date()).toISOString();
  const o = { builtAt, variant, scope, layout, clear, reviewId };
  try {
    const mp = read(path.join(ROOT, 'module.prop'));
    const v = /^version=(.*)$/m.exec(mp), c = /^versionCode=(.*)$/m.exec(mp);
    if (v) o.version = v[1].trim();
    if (c) o.versionCode = c[1].trim();
  } catch (_) {}
  return o;
})();
html = html.replace(/<script\s+src="([^"]+)"\s*><\/script>/g, (m, src) => {
  const f = path.join(WEB, src);
  if (!fs.existsSync(f)) throw new Error('找不到脚本: ' + src);
  used.push(src);
  let code = src === 'js/core.js' ? previewCore(read(f)) : read(f);
  code = code.replace(/location\.href\s*=\s*['"]json-health\.html['"]/g, 'HNCMock.jsonHealth()');
  if (/window\s*\.\s*ksu\b/i.test(code)) throw new Error('离线预览不允许 Root 桥接 ' + src);
  let s = '<script>/* ' + src + ' */\n' + safeJs(code) + '\n</script>';
  if (src === 'js/core.js') {
    sawCore = true;
    let cl = '';
    try {
      cl = read(path.join(WEB, 'changelog.html'));
      if (cl.length > 36000) {
        var secs = cl.split(/(?=<div class="cl-section\b)/);
        cl = secs.slice(0, 13).join('') +
          '<div class="note" style="text-align:center;padding:12px 0">单文件交互预览仅内嵌近期 12 个版本记录 · 完整历史记录见模块包 webroot/changelog.html</div>';
      }
    } catch (_) {}
    s += '\n<script>/* 界面预览: 内嵌数据(版本号 + changelog.html 副本) */\nwindow.__HNC_MOCK_PREVIEW__ = true;\nwindow.__HNC_MOCK_META = ' + jsStr(meta) + ';\nwindow.__HNC_MOCK_CHANGELOG = ' + jsStr(cl) + ';\n</script>';
    s += '\n<script>/* JSON health summary */\n' + safeJs(report[1]) + '\n</script>';
    s += '\n<script>/* tools/ui_mock/traffic.js */\n' + safeJs(read(path.join(__dirname, 'traffic.js'))) + '\n</script>';
    s += '\n<script>/* tools/ui_mock/fake_api.js */\n' + safeJs(read(path.join(__dirname, 'fake_api.js'))) + '\n</script>';
  }
  if (src === 'js/main.js') {
    sawMain = true;
    const css = path.join(__dirname, 'lab.css'), js = path.join(__dirname, 'lab.js');
    s += '\n<style>/* tools/ui_mock/lab.css */\n' + safeCss(read(css)) + '\n</style>';
    s += '\n<script>/* tools/ui_mock/lab.js */\n' + safeJs(read(js)) + '\n</script>';
  }
  return s;
});
if (!sawMain) throw new Error('index.html 缺少 main.js');
// File managers may assign the same storage origin to all local HTML files.
// Prefix only the preview's storage accesses, including first paint and the
// two transactional wallpaper keys. The production preference store is intact.
if (reviewId) {
  const prefix = jsStr('hnc-review-' + reviewId + '.');
  html = html.replace(/\b(?:local|session)Storage\.(getItem|setItem|removeItem)\(/g, match => match + prefix + ' + ');
}
if (!sawCore) throw new Error('index.html 里没找到 <script src="js/core.js">, fake_api.js 无处插入');

// 5) 头部加一行说明
const policy = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; worker-src blob:; connect-src '" + (sealed ? 'none' : 'self') + "'; object-src 'none'; form-action 'none'; base-uri 'none'";
html = html.replace(/<head>/, '<head>\n<meta http-equiv="Content-Security-Policy" content="' + policy + '">\n<link rel="icon" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=">\n<!-- HNC 界面预览(' + variant + '): 由 tools/ui_mock/build.js 生成于 ' + meta.builtAt + ' · 所有数据都是虚构的演示数据, 不连接任何后端 -->');

// 6) 自检: 强制校验 hyalite.js 已内联, 且不能再有引用文件的 <script src> / <link href> / <img src>
const skeleton = html.replace(/<script>[\s\S]*?<\/script>/g, '<script></script>').replace(/<style>[\s\S]*?<\/style>/g, '<style></style>');
if (html.indexOf('<script src="hyalite.js"></script>') >= 0 || /<script\b[^>]*\bsrc\s*=\s*["'][^"']*hyalite\.js["'][^>]*>/i.test(skeleton)) {
  throw new Error('构建失败: hyalite.js 未内联(<script src="hyalite.js"></script> 仍残留)');
}
if (html.indexOf('Hyalite') < 0) {
  throw new Error('构建失败: 最终 HTML 未包含 Hyalite 物理折射引擎');
}
const leftover = [];
const re = /<(script|link|img|iframe|source)\b[^>]*\b(src|href)\s*=\s*"([^"]*)"/gi;
let mm;
while ((mm = re.exec(skeleton))) if (!/^(data:|#)/.test(mm[3])) leftover.push(mm[0]);
if (leftover.length) throw new Error('产物里还有外部引用: ' + leftover.join(' | '));

fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
fs.writeFileSync(out, html);
console.log('已生成 ' + path.resolve(out) + ' · layout=' + layout + ' · scope=' + scope + ' · variant=' + variant + ' · ' + (Buffer.byteLength(html) / 1024).toFixed(0) + ' KB · 内联 ' + used.length + ' 个文件 + 演示数据与调试面板' + (meta.version ? ' · ' + meta.version : ''));
