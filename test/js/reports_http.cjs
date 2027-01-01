// 浏览器加载真实脚本。所有静态资源和业务回执均在路由拦截中提供，无网络监听和 Root 桥。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');

const root = path.resolve(process.argv[2] || path.join(__dirname, '../../webroot'));
const origin = 'https://hnc-reports.invalid';
const optional = new Set(['hyalite.js', 'js/vector_v6.js', 'js/radio.js',
  'js/settings_panel.js', 'js/apps.js', 'js/stats.js']);
const scripts = new Map();
// 模拟 HTTP 索引的内容版本和占位符，保留打包器实际生成的每份脚本。
const index = fs.readFileSync(path.join(root, 'index.html'), 'utf8')
  .replace(/<script src="([\w./-]+\.js)">/g, (_, file) => {
    const body = fs.readFileSync(path.join(root, file));
    const hash = createHash('sha256').update(body).digest('hex');
    scripts.set('/'+file,{body,hash});
    return '<script ' + (optional.has(file) ? 'data-hnc-' : '') + 'src="' + file + '?v=' + hash + '">';
  });
assert.match(index, /<script src="js\/observations\.js\?v=/);
assert.match(index, /data-hnc-src="js\/apps\.js\?v=/);
assert.match(index, /data-hnc-src="js\/stats\.js\?v=/);

function fixture(url) {
  if (url.pathname === '/api/devices') return {devices:[], devices_available:true, rules_available:true, hotspot_active:false};
  if (url.pathname === '/api/live') return {hotspot_active:false, online:0, total:0, rx_bps:0, tx_bps:0};
  if (url.pathname === '/api/stats') return {ok:true,range:url.searchParams.get('range'),data_status:'empty',buckets:[]};
  return {};
}

module.exports = async function panel(browser, saved, intercept, layout='fusion') {
  const page = await browser.newPage({viewport:{width:390,height:844}, locale:'zh-CN',
    isMobile:true, hasTouch:true, reducedMotion:'reduce', serviceWorkers:'block',offline:true});
  const errors = [], calls = [];
  page.setDefaultTimeout(10000);
  page.on('pageerror',error => errors.push(error.message));
  await page.addInitScript(({first,layout}) => {
    localStorage.setItem('hnc6.style','liquid');
    localStorage.setItem('hnc6.lg_layout',layout);
    localStorage.setItem('hnc6.page',first);
  }, {first:saved, layout});
  await page.route('**/*',async route => {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    if (url.origin === origin) {
      if (p === '/') return route.fulfill({contentType:'text/html;charset=utf-8',body:index});
      if (p.startsWith('/api/')) {
        calls.push(p);
        const response = await intercept(url,req);
        if (response) return route.fulfill(response);
        if (req.resourceType() === 'eventsource') return route.fulfill({contentType:'text/event-stream',body:': fixture\n\n'});
        return route.fulfill({json:fixture(url)});
      }
      if (p === '/favicon.ico') return route.fulfill({status:204});
      if (/^\/css\/[\w.-]+\.css$/.test(p)) return route.fulfill({path:path.join(root,p)});
      if (scripts.has(p)) {
        const {body,hash} = scripts.get(p);
        if (url.searchParams.get('v') !== hash) errors.push('内容版本不匹配 '+p);
        const response = await intercept(url,req);
        if (response) return route.fulfill(response);
        return route.fulfill({contentType:'text/javascript; charset=utf-8',body});
      }
    }
    errors.push('未预期的请求 '+url.href);
    return route.abort();
  });
  return {page,errors,calls,origin};
};
