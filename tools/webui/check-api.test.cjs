'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const {collectAPI} = require('./check-api.cjs');

test('按作用域追踪两层转发、真假分支和体检动作', () => {
  const result = collectAPI([
    ['a.js', `
      var run = 'verify', QH_FIX_LABELS = {repair:'修复'};
      function send(action) { return api.action(action); }
      function update(device, action) { send(action); }
      function fix(value) { var spec = qhParseActionSpec(value); api.action(spec.name); }
      function unrelated() { function send(action) {} send('not_an_api'); }
      // api.action('comment')
    `],
    ['b.js', `
      update(dev, allowed ? 'enable' : 'disable');
      api.action(run);
    `],
  ]);
  assert.deepEqual(result.actions, ['disable','enable','repair','verify']);
});

test('追踪对象路径、表单后缀、闭包和传给子面板的请求方法', () => {
  const result = collectAPI([['panel.js', `
    var paths = {status:'/api/status'};
    function panel(env) { env.send('state'); }
    function post(kind) { api.post('/api/device/' + kind); }
    panel({send:post});
    function read(url) { api.getSafe(url); }
    read(paths.status);
    function submit() {
      var path = '/api/settings';
      function write(test) { api.post(test ? path + '/test' : path); }
    }
    function toggle(item) { api.post('/api/self/' + item.getAttribute('data-option')); }
    toggleHTML('data-option="toggle"');
  `]]);
  assert.deepEqual(result.paths,
    ['/api/device/state','/api/self/toggle','/api/settings','/api/settings/test','/api/status']);
});

test('有一个分支不能解析就报告具体脚本', () => {
  assert.throws(() => collectAPI([['bad.js', "api.get(ok ? '/api/live' : dynamic());"]]), /bad\.js:1/);
});

test('同名块常量互不覆盖，体检还可显式放行单项动作', () => {
  const result = collectAPI([['actions.js', `
    const op = 'outer';
    { const op = 'inner'; api.action(op); }
    api.action(op);
    var QH_FIX_LABELS = {repair:'修复'};
    function fix(raw) {
      var spec = qhParseActionSpec(raw);
      if (!Object.prototype.hasOwnProperty.call(QH_FIX_LABELS, spec.name) && spec.name !== 'release') return;
      return api.action(spec.name);
    }
  `]]);
  assert.deepEqual(result.actions, ['inner','outer','release','repair']);
});

test('从入口页读取动态调用所需的内联常量，忽略注释和非脚本数据', () => {
  const {entryScripts} = require('./check-api.cjs');
  const scripts = entryScripts(`
    <!-- <script>api.action('comment')</script> -->
    <script type="application/json">{"theme":"light"}</script>
    <script>var url = '/api/state'; api.action('apply');</script>
    <script src="js/panel.js"></script>`, file => {
      assert.equal(file, 'js/panel.js');
      return 'api.get(url);';
    });
  assert.deepEqual(collectAPI(scripts), {actions:['apply'], paths:['/api/state']});
});

test('提取实时事件、配对请求与导出下载目录，忽略示例和非接口资源', () => {
  const result = collectAPI([['requests.js', `
    const routes = {stream:'/api/live/stream'};
    new EventSource('/api/events');
    new EventSource(routes.stream);
    fetch('/api/verify', {method:'POST'});
    fetch('changelog.html');
    downloadExport(name, '/api/export-files/' + encodeURIComponent(name));
    const example = '/api/sample';
  `]]);
  assert.deepEqual(result, {actions:[], paths:['/api/events','/api/export-files/','/api/live/stream','/api/verify']});
  assert.throws(() => collectAPI([['stream.js', 'new EventSource(dynamic())']]), /stream\.js:1/);
});
