// 提取入口脚本中传给 api 的动作和路径。只解析语法树，不执行页面代码。
'use strict';
const fs = require('node:fs');
const path = require('node:path');
let acorn;
try { acorn = require('acorn'); } // 与 Terser 一起锁定在本目录的 package-lock.json
catch { acorn = require('internal/deps/acorn/acorn/dist/acorn'); }

function collectAPI(sources) {
  const globals = Object.create(null);
  const scopes = new WeakMap(), callers = new Map(), calls = [], guards = [], attributes = new Map();
  const member = node => node.computed ? node.property.value : node.property.name;
  const binding = id => scopes.get(id)[id.name];
  const prop = (obj, key) => obj?.properties?.find(p => (p.key?.name ?? p.key?.value) === key)?.value;
  function visit(node, scope, functionScope = scope) {
    if (!node?.type) return;
    if (node.type === 'FunctionDeclaration') scope[node.id.name] = node;
    if (node.type === 'BlockStatement') scope = Object.create(scope);
    if (node.type === 'VariableDeclaration') {
      const target = node.kind === 'var' ? functionScope : scope;
      for (const decl of node.declarations) {
        if (decl.id.type === 'Identifier') target[decl.id.name] = decl.init;
      }
    }
    if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') {
      scope = functionScope = Object.create(scope);
      node.params.forEach((id, index) => { scope[id.name] = {fn:node, index}; });
    }
    scopes.set(node, scope);
    if (node.type === 'CallExpression' ||
        (node.type === 'NewExpression' && node.callee.name === 'EventSource')) calls.push(node);
    if (node.type === 'BinaryExpression' && node.operator === '!==' &&
        node.left.object?.type === 'Identifier' && member(node.left) === 'name' &&
        typeof node.right.value === 'string') guards.push(node);
    if (node.type === 'Literal' && typeof node.value === 'string') {
      for (const [, key, val] of node.value.matchAll(/\b(data-[\w-]+)="([^"]+)"/g)) {
        if (!attributes.has(key)) attributes.set(key, new Set());
        attributes.get(key).add(val);
      }
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) value.forEach(v => visit(v, scope, functionScope));
      else if (value?.type) visit(value, scope, functionScope);
    }
  }
  for (const [file, source, sourceType = 'script'] of sources) {
    visit(acorn.parse(source,{ecmaVersion:'latest', sourceType, locations:true, sourceFile:file}), globals);
  }

  // 函数参数反查本作用域内的调用者。设备筛选等包装可以继续向上追踪。
  function link(fn, call) {
    if (!fn?.params) return;
    if (!callers.has(fn)) callers.set(fn, []);
    callers.get(fn).push(call);
  }
  function args(param) {
    return (callers.get(param.fn) || []).map(c => c.arguments[param.index]);
  }
  for (const call of calls) {
    const fn = call.callee;
    if (fn.type === 'Identifier') link(binding(fn),call);
    else if (fn.type === 'MemberExpression' && fn.object.type === 'Identifier') {
      link(prop(binding(fn.object),member(fn)),call);
    }
  }
  // 无线面板把 post 作为对象字段交给子面板，再由子面板传入自己的路径后缀。
  for (const call of calls) {
    const fn = call.callee;
    if (fn.type !== 'MemberExpression' || fn.object.type !== 'Identifier') continue;
    const receiver = binding(fn.object);
    if (!receiver?.fn) continue;
    for (const obj of args(receiver)) {
      const target = prop(obj,member(fn));
      if (target?.type === 'Identifier') link(binding(target),call);
    }
  }

  // 嵌套三元式的真分支可返回受条件约束的参数，例如 read ? op : 'preference'。
  // 外层已经判假的选项不能再传到这个分支。
  function alternatives(test, id, excluded) {
    if (test?.type === 'Identifier') {
      if (excluded.has(binding(test))) return [];
      return alternatives(binding(test),id,excluded);
    }
    if (test?.type === 'LogicalExpression' && test.operator === '||') {
      const a = alternatives(test.left,id,excluded), b = alternatives(test.right,id,excluded);
      if (a && b) return a.concat(b);
    }
    if (test?.type === 'BinaryExpression' && test.operator === '===' &&
        test.left.type === 'Identifier' && binding(test.left) === binding(id) &&
        typeof test.right.value === 'string') return [test.right.value];
  }

  function strings(node, excluded = new Set()) {
    if (node?.type === 'Literal' && typeof node.value === 'string') return [node.value];
    if (node?.type === 'ConditionalExpression') {
      const yes = node.consequent;
      const choices = yes.type === 'Identifier' && alternatives(node.test,yes,excluded);
      const no = new Set(excluded);
      if (node.test.type === 'Identifier') no.add(binding(node.test));
      return (choices || strings(yes,excluded)).concat(strings(node.alternate,no));
    }
    if (node?.type === 'BinaryExpression' && node.operator === '+') {
      const suffixes = strings(node.right);
      return strings(node.left).flatMap(a => suffixes.map(b => a+b));
    }
    if (node?.type === 'Identifier') {
      const value = binding(node);
      if (value?.fn) {
        if (!callers.has(value.fn)) throw new Error('找不到传参位置 '+node.loc.source+':'+node.loc.start.line);
        return args(value).flatMap(arg => strings(arg));
      }
      if (value) return strings(value);
    }
    if (node?.type === 'MemberExpression' && node.object.type === 'Identifier') {
      const obj = binding(node.object);
      if (obj?.callee?.name === 'qhParseActionSpec' && member(node) === 'name') {
        // 除本地允许表外，体检还用 spec.name !== '…' 显式放行个别操作。
        const allowed = globals.QH_FIX_LABELS.properties.map(p => p.key.name ?? p.key.value);
        return allowed.concat(guards.filter(g => binding(g.left.object) === obj).map(g => g.right.value));
      }
      const value = prop(obj, member(node));
      if (value) return strings(value);
    }
    if (node?.type === 'CallExpression' && node.callee.property?.name === 'getAttribute') {
      const vals = attributes.get(node.arguments[0].value);
      if (vals) return [...vals];
    }
    throw new Error('无法确定接口参数 '+(node?.loc?.source || '')+':'+node?.loc?.start.line);
  }

  const actions = new Set(), paths = new Set();
  for (const call of calls) {
    const fn = call.callee;
    if (call.type === 'NewExpression') {
      for (const url of strings(call.arguments[0])) paths.add(url);
      continue;
    }
    if (fn.name === 'req' || fn.name === 'fetch') {
      const url = call.arguments[fn.name === 'req' ? 1 : 0]?.value;
      if (url?.startsWith?.('/api/')) paths.add(url.split('?')[0]);
    }
    // 导出文件名在运行时决定，ServeMux 注册的是目录前缀。
    if (fn.name === 'downloadExport') {
      const url = call.arguments[1];
      if (url?.operator === '+' && url.right.callee?.name === 'encodeURIComponent') {
        for (const prefix of strings(url.left)) paths.add(prefix);
      }
    }
    if (fn.object?.name !== 'api' || !['action','get','getSafe','post'].includes(member(fn))) continue;
    const target = member(fn) === 'action' ? actions : paths;
    const values = strings(call.arguments[0]).filter(Boolean);
    if (!values.length) throw new Error('找不到接口调用参数 '+call.loc.source+':'+call.loc.start.line);
    values.forEach(value => target.add(value));
  }
  return {actions:[...actions].sort(), paths:[...paths].sort()};
}

// 保留入口中的加载顺序和内联脚本。注释或 JSON 数据块里的示例不算调用。
function entryScripts(html, read, page = 'index.html') {
  const sources = [];
  for (const [, attrs, body] of html.matchAll(/<!--[\s\S]*?-->|<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    if (attrs === undefined) continue;
    const type = /\btype\s*=\s*["']?([^"';\s]+)/i.exec(attrs)?.[1].toLowerCase();
    if (type && type !== 'module' && !/^(?:text|application)\/(?:java|ecma)script$/.test(type)) continue;
    const file = /\bsrc\s*=\s*["']?([^"'\s]+)/i.exec(attrs)?.[1];
    if (file && !/^(?:js\/)?[\w.-]+\.js$/.test(file)) throw Error('未知入口脚本 '+file);
    sources.push([file || page, file ? read(file) : body, type === 'module' ? 'module' : 'script']);
  }
  return sources;
}

if (require.main === module) {
  const read = file => fs.readFileSync(path.join(process.argv[2],file),'utf8');
  // 独立页面各有一份全局作用域，同名变量不能互相覆盖。
  const pages = ['index.html', 'json-health.html', '../daemon/hnc_httpd/web/pair.html'];
  const results = pages.map(page => collectAPI(entryScripts(read(page),read,page)));
  const merge = key => [...new Set(results.flatMap(result => result[key]))].sort();
  console.log(JSON.stringify({actions:merge('actions'), paths:merge('paths')}));
}
module.exports = {collectAPI, entryScripts};
