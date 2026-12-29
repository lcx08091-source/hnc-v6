/* HNC WebUI · settings.js —— 设置页: VPN 检测 / 随机 MAC 合并、加密 DNS、统计健康、全部设置条目、模拟环境、外观与动效、自检报告、更新日志 */
'use strict';

var HNC_UI_VER = 'v6.5.0';
var HNC_UI_VC = '6050000';
var HNC_UI_CODE = HNC_UI_VC;
var LG_VARIANT_FALLBACK_LABELS = { pure: '纯透无框', prism: '棱镜色散', dew: '凝脂水滴' };
var LG_VARIANT_FALLBACK_DESCS = {
  pure: '零白框悬浮纯透 · 实景高清直透与轻量菲涅尔柔光',
  prism: '真实三通道光学边缘色散 · 随壁纸实景动态折射冷暖光谱',
  dew: '高曲率水滴弯月面高光 · 温润凝脂内折射与立体浮雕张力'
};
function resolveLgVariantId(v) {
  if (typeof normLgVariant === 'function') return normLgVariant(v);
  return (v === 'prism' || v === 'dew') ? v : 'pure';
}
function resolveLgVariantLabel(v) {
  var id = resolveLgVariantId(v);
  return typeof lgVariantLabel === 'function' ? lgVariantLabel(id) : (LG_VARIANT_FALLBACK_LABELS[id] || '纯透无框');
}
function resolveLgVariantDesc(v) {
  var id = resolveLgVariantId(v);
  return typeof lgVariantDesc === 'function' ? lgVariantDesc(id) : (LG_VARIANT_FALLBACK_DESCS[id] || LG_VARIANT_FALLBACK_DESCS.pure);
}
function appearanceStyleTitle() {
  var sk = S.style === 'liquid' ? (S.glassMode === 'frosted' ? 'frosted' : 'liquid') : S.style;
  if (sk === 'liquid') {
    var vLbl = typeof lgVariantLabel === 'function' ? lgVariantLabel(S.lgVariant) : (LG_VARIANT_FALLBACK_LABELS[resolveLgVariantId(S.lgVariant)] || '纯透无框');
    return '液态玻璃 · ' + vLbl;
  }
  return { frosted: '经典毛玻璃', cyber: '赛博机甲', alpha2: '初代玻璃 · Alpha 2', default: '极简精密' }[sk] || '液态玻璃';
}
function appearanceSubLabel() {
  var glass = S.style === 'liquid' || S.style === 'alpha2';
  return (glass ? (S.style === 'liquid' && S.glassMode !== 'frosted' ? '玻璃质感 · ' : '玻璃浓度 · ') : '') + '壁纸 · 动画 · 顶部留白';
}

/* ═══ VPN / 代理检测 · 随机 MAC 合并建议 ═══ */
function pctTxt(v) { v = num(v); return Math.round((v <= 1 ? v * 100 : v)) + '%'; }
function vpnBadge(v) {
  var sure = v.level === 'certain', tip = (v.reason || (sure ? '协议特征' : '疑似隧道')) + ' · 近 ' + Math.round(num(v.window_sec, 300) / 60) + ' 分钟流量占 ' + pctTxt(v.share) + (v.dst ? ' · 对端 ' + v.dst : '');
  return '<span class="badge ' + (sure ? 'b-pur' : 'b-warn') + '" title="' + esc(tip) + '">' + ico('tunnel', 'tun-i') + (sure ? '在用 VPN/代理' : '可能在用 VPN/代理') + '</span>';
}
function vpnNote(d) {
  var v = d.vpn; if (!v) return '';
  return '<div class="note' + (v.level === 'certain' ? '' : ' warn') + '" style="padding:0 2px">' + ico('tunnel', 'tun-i') + (v.level === 'certain' ? '在用 VPN/代理' : '可能在用 VPN/代理') + '：近 ' + Math.round(num(v.window_sec, 300) / 60) + ' 分钟 ' + pctTxt(v.share) + ' 的流量（' + bytes(v.bytes) + '）走' + esc(v.reason || '隧道') + (v.dst ? '，对端 <span class="mono">' + esc(v.dst) + '</span>' : '') + '。隧道里是什么应用看不到，按应用限速 / 封锁对它无效</div>';
}
/* 应用名: 伪应用 _tunnel 显示成「VPN/代理隧道」+ 隧道图标; 返回 HTML */
var TUNNEL_ID = '_tunnel';
function appNmH(id, name) { return id === TUNNEL_ID ? ico('tunnel', 'tun-i') + 'VPN/代理隧道' : esc(name || id || '未知'); }
function mergeScoreTxt(m) { return '匹配 ' + num(m.score) + ' 分'; }
function mergeRowHtml(d) {
  var m = d.merge; if (!m) return '';
  var nm = m.old_name || m.old_mac, rs = Array.isArray(m.reasons) ? m.reasons : [];
  return '<div class="mrg" data-merge="' + esc(m.old_mac) + '"><div class="mrg-t">' + ico('merge') + '<span>可能是「' + esc(nm) + '」换了 MAC（<b>' + mergeScoreTxt(m) + '</b>）' + (num(m.old_last_seen) ? '<span class="note" style="font-weight:500;display:block">旧设备 ' + ago(m.old_last_seen) + '离线 · <span class="mono">' + esc(m.old_mac) + '</span></span>' : '') + '</span></div>' +
    (rs.length ? '<ul class="mrg-r">' + rs.slice(0, 6).map(function (r) { return '<li' + (/不同/.test(r) ? ' class="neg"' : '') + '>' + esc(r) + '</li>'; }).join('') + '</ul>' : '') +
    '<div class="note">确认后将尝试把「' + esc(nm) + '」的名称、限速、配额、封锁和历史用量迁移到这台设备</div>' +
    '<div class="btns"><button class="btn sec press" data-act="merge-no">不是</button><button class="btn pri press" data-act="merge-yes">合并</button></div></div>';
}
/* GET /api/mac_merge: 全部待确认建议 + 已合并的别名表(设置页 / 告警入口用; 设备卡直接用 /api/devices 的 merge_suggestion) */
S.mm = null;
function loadMacMerge() {
  var accept = statusReader();
  return api.get('/api/mac_merge').then(function (r) {
    if (!Array.isArray(r.suggestions) || r.suggestions.some(function (s) {
      return !s || !isMac(s.new_mac) || !isMac(s.old_mac) || s.new_mac === s.old_mac ||
        (s.reasons != null && !Array.isArray(s.reasons));
    })) throw new Error('合并建议读回不完整');
    // 拆分核对以完整别名表为准，不能用一条设备卡上的最后合并记录推断其他地址。
    var aliases = Object.create(null), resolved = Object.create(null);
    var bind = function (from, to) {
      if (!isMac(from) || !isMac(to)) throw new Error('设备别名格式异常');
      from = from.toLowerCase(); to = to.toLowerCase();
      if (aliases[from] && aliases[from] !== to) throw new Error('设备别名指向不一致');
      aliases[from] = to;
    };
    if (r.aliases && typeof r.aliases === 'object' && !Array.isArray(r.aliases)) {
      Object.keys(r.aliases).forEach(function (from) { bind(from, r.aliases[from]); });
    } else if (r.aliases === undefined && Array.isArray(r.merged_list)) {
      r.mmLegacy = true;
      r.merged_list.forEach(function (x) { bind(x.from_mac || x.old_mac, x.to_mac || x.new_mac); });
    } else throw new Error('设备别名读回不完整');
    Object.keys(aliases).forEach(function (from) {
      var to = from, path = [];
      while (aliases[to] && !resolved[to]) {
        if (resolved[to] === false) throw new Error('设备别名相互指向');
        resolved[to] = false; path.push(to);
        to = aliases[to];
      }
      path.forEach(function (mac) { resolved[mac] = resolved[to] || to; });
    });
    r.aliases = resolved;
    if (!accept('mmReadSeq')) return null;
    S.mmError = ''; S.mm = r;
    return r;
  }).catch(function (e) {
    if (!accept('mmReadSeq')) return null;
    S.mmError = errText(e); S.mm = null;
    return null;
  });
}
// 从告警进入时“已读”也可能在写入。等短队列结束再查，并且只更新发起查询的弹层。
function waitMergeRead(done) {
  sheet('<h3>核对设备地址</h3><div class="empty" id="mm-wait">正在读取当前记录</div><button class="btn sec wide press" data-close>取消</button>', { kind: 'merge-read' });
  var box = $('#mm-wait');
  return api._q.then(function () { return loadMacMerge(); }).then(function (m) {
    if ($('#mm-wait') !== box || $('#sheet').dataset.kind !== 'merge-read') return;
    if (!m) { box.textContent = S.mmError || '暂时无法读取设备别名，请稍后重试'; return; }
    done();
  });
}
function mmFind(newMac, oldMac) {
  var rows = (S.mm ? S.mm.suggestions : []).filter(function (x) {
    return x.new_mac === newMac && (!oldMac || x.old_mac === oldMac);
  });
  return rows.length === 1 ? rows[0] : null;
}
function mergeSheet(newMac, oldMac, hint, fetched) {
  newMac = String(newMac || '').toLowerCase();
  oldMac = String(oldMac || '').toLowerCase();
  if (!fetched && (hint || !S.mm)) {
    return waitMergeRead(function () { mergeSheet(newMac, oldMac, hint, true); });
  }
  var s = mmFind(newMac, oldMac);
  if (!s) {
    sheet('<h3>疑似同一设备换了 MAC</h3><div class="empty">未找到唯一匹配的待处理建议，请在设备合并列表重新核对</div><button class="btn sec wide press" data-close>关闭</button>', { kind: 'merge' });
    return;
  }
  var d = devBy(newMac), od = devBy(s.old_mac), nn = (d && d.name) || s.new_name || newMac, on = s.old_name || (od && od.name) || s.old_mac, sc = clamp(num(s.score), 0, 100), rs = Array.isArray(s.reasons) ? s.reasons : [];
  var oldSeen = num(s.old_last_seen) || (od && !od.online ? od.lastSeen : 0);
  sheet('<h3>疑似同一设备换了 MAC</h3><div class="sub">手机的「隐私 Wi-Fi 地址」会定期更换 MAC，HNC 会把它当成新设备。下面是判断两者是同一台的线索</div>' +
    '<div class="mm-cmp"><div><div class="k">旧设备</div><div class="n">' + esc(on) + '</div><div class="m">' + esc(s.old_mac) + '</div><div class="k">' + (oldSeen ? ago(oldSeen) + '离线' : '&nbsp;') + '</div></div>' + ico('right') +
    '<div><div class="k">新 MAC' + (s.randomized !== false && (!d || d.rmac) ? ' · 随机' : '') + '</div><div class="n">' + esc(nn) + '</div><div class="m">' + esc(newMac) + '</div><div class="k">' + (d && d.online ? '在线' : num(s.new_first_seen) ? ago(s.new_first_seen) + '出现' : '&nbsp;') + '</div></div></div>' +
    '<div class="qrow"><div class="h"><span class="k">匹配度</span><span class="v">' + sc + ' / 100</span></div><div class="pbar' + (sc >= 60 ? '' : ' warn') + '"><i style="width:' + sc + '%"></i></div></div>' +
    (rs.length ? '<ul class="mrg-r" style="margin:10px 0">' + rs.map(function (r) { return '<li' + (/不同/.test(r) ? ' class="neg"' : '') + '>' + esc(r) + '</li>'; }).join('') + '</ul>' : '') +
    '<div class="note" style="margin:6px 0 12px">合并将尝试迁移旧 MAC 的名称、网络与应用规则、配额和历史用量，并清理旧规则。提交后请核对两个地址的状态。选择「不是同一台」将忽略这条建议。</div>' +
    '<div class="btns"><button class="btn sec press" id="mm-no">不是同一台</button><button class="btn pri press" id="mm-yes">合并</button></div>', { kind: 'merge' });
  $('#mm-yes').onclick = function () { doMerge(newMac, s.old_mac, on, false); };
  $('#mm-no').onclick = function () { dismissMerge(newMac, s.old_mac, on); };
}
function isConflict(e) { return !!(e && e.status === 409 && e.body && e.body.error === 'conflict'); }
function canForceMerge(e) {
  return isConflict(e) && e.body.status !== 'partial' && /\bforce=true\b/.test(e.body.detail || '');
}
function mergeAfter() {
  var gen = api.writeGen;
  return Promise.all([loadDevices().catch(function () { return null; }), loadAppLimits(),
    loadMacMerge(), S.encdns ? loadEncdns() : true]).then(function (out) {
    if (api.writeGen !== gen || api.writeInFlight) return {};
    return { table: out[2], rules: !!(out[0] && out[3] && !S.devicesStale && !S.rulesStale && !S.appLimitsStale) };
  });
}
function mergeResult(split, to, from, r, e, read) {
  var label = split ? '拆分' : '合并', pair = read.table && read.table.aliases;
  if (split && read.table && read.table.mmLegacy && !pair[from]) pair = null;
  var match = !!pair && (split ? !pair[from] : pair[from] === to);
  var observed = !pair ? '别名回读不可用' : match ? (split ? '别名已解除' : '别名已绑定') :
    split && pair[from] === to ? '仍保留原绑定' : '别名回读与请求不一致';
  var body = r || e && e.body || {}, steps = body.steps || {};
  var detail = String(body.detail || '').split('仍有步骤待核验').pop().trim().slice(0, 130);
  function feedback(msg, tone) { return { text: msg, tone: tone, matched: match }; }
  if (e) {
    if (steps.rollback === 'failed' || steps.config === 'unknown') {
      return feedback(label + '未完成，回滚或恢复未核实 · ' + observed + ' · ' + detail, 'err');
    }
    if (e.status === 0 || !body.error && (e.status === 200 || e.status >= 500)) {
      return feedback(label + '回执未确认 · ' + observed + '，请核对两端规则，勿重复提交', 'warn');
    }
    return feedback(label + '失败 · ' + (detail || errText(e)) + ' · ' + observed, 'err');
  }
  if (steps.config !== 'verified') return feedback(label + (body.status ? '保存未核验' : '使用旧版回执，迁移步骤未核验') + ' · ' + observed + (detail ? ' · ' + detail : ''), 'warn');
  if (!/^(applied|verified)$/.test(body.status) || steps.firewall && steps.firewall !== 'verified') {
    return feedback(label + '配置已保存，部分步骤待核验 · ' + observed + (detail ? ' · ' + detail : ''), 'warn');
  }
  if (!match) return feedback(label + '配置已保存 · ' + observed + '，请刷新核对', 'warn');
  if (!read.rules) return feedback(label + '配置已保存 · ' + observed + '，设备或应用规则回读不可用', 'warn');
  if (split && /无归档|旧版合并/.test(detail)) return feedback('已拆分别名，无归档可还原，现有规则保留', 'warn');
  return feedback('已' + label + ' · ' + observed + '，已刷新设备与应用规则', 'ok');
}
function submitMerge(split, to, from, oldName, force) {
  to = String(to || '').toLowerCase(); from = String(from || '').toLowerCase();
  if (!isMac(to) || !isMac(from) || to === from) { toast('请重新确认两个设备地址', 'warn'); return Promise.resolve(false); }
  if (S.mmWriting || S.busy[from] || S.busy[to]) { toast('正在核对设备变更，请稍候', 'warn'); return Promise.resolve(false); }
  var p = { from_mac: from, to_mac: to };
  if (split) { p.mac = to; p.new_mac = to; p.old_mac = from; }
  else if (force) p.force = 'true';
  var id = split ? '#mm-unmerge-ok' : '#mm-yes', b = $('#sheet').dataset.kind === (split ? 'unmerge' : 'merge') ? $(id) : null;
  var page = S.page, owner = function () {
    var sh = $('#sheet');
    return b ? $(id) === b && sh.dataset.kind === (split ? 'unmerge' : 'merge') : page === S.page && !sh.classList.contains('show');
  };
  S.mmWriting = true;
  setBusy(to, true); setBusy(from, true); pend(b, true);
  var release = function () {
    S.mmWriting = false;
    setBusy(to, false); setBusy(from, false); pend(b, false);
    if (S.page === 'devices') renderDevList(false); else if (S.page === 'settings') renderSettings(false);
  };
  var failure, result;
  return api.action(split ? 'device_unmerge' : 'device_merge', p).then(function (r) { result = r; }, function (e) { failure = e; })
    .then(mergeAfter).then(function (read) {
      release();
      // 已有绑定、回滚失败或修复占用同样可能返回 409，只有后端明确允许覆盖才二次确认。
      if (!split && !force && canForceMerge(failure) && read.table && owner()) {
        return mergeConflict(to, from, oldName, failure);
      }
      var feedback = mergeResult(split, to, from, result, failure, read);
      if (b && owner() && (!failure || feedback.matched || !read.table)) closeSheet(0);
      toast(feedback.text, feedback.tone);
      return feedback.tone === 'ok';
    }, function (e) {
      release();
      toast('设备变更后刷新失败，请核对两端配置 · ' + errText(e), 'err');
      return false;
    });
}
function doMerge(to, from, oldName, force) { return submitMerge(false, to, from, oldName, force); }
/* 409: 新 MAC 已有不同的同类设置 —— 讲清楚会覆盖什么, 确认后 force=true(以旧设备设置为准) */
function mergeConflict(to, from, oldName, e) {
  var det = String((e.body && e.body.detail) || e.detail || ''), m = det.match(/设置[:：]\s*([^;；]+)/), what = m ? m[1].trim() : '';
  var d = devBy(to), nn = d ? d.name : to;
  return confirmSheet('两台设备的设置不一样', '新 MAC「' + esc(nn) + '」上已经有和「' + esc(oldName) + '」不同的设置' + (what ? '：<b>' + esc(what) + '</b>' : '') + '。<br><br>' +
    '继续合并会<b>以旧设备的设置为准</b>覆盖这些项（那是你之前花时间配好的）；旧设备没设置的项保留新 MAC 自己的，封锁项和类别封锁取两者并集。', '以旧设备设置为准合并', { safe: true }).then(function (ok) {
    if (ok) return doMerge(to, from, oldName, true);
    toast('已取消合并', 'warn'); return false;
  });
}
function dismissMerge(to, from, oldName) {
  if (S.mmWriting || S.busy[from] || S.busy[to]) { toast('正在核对设备变更，请稍候', 'warn'); return Promise.resolve(false); }
  var b = $('#sheet').dataset.kind === 'merge' ? $('#mm-no') : null;
  S.mmWriting = true;
  var failure;
  return api.action('device_merge_dismiss', { from_mac: from, to_mac: to }).catch(function (e) { failure = e; })
    .then(mergeAfter).then(function (read) {
      S.mmWriting = false;
      if (S.page === 'devices') renderDevList(false); else if (S.page === 'settings') renderSettings(false);
      if (failure) { toast(errText(failure), 'err'); return false; }
      if (!read.table || mmFind(to, from)) { toast('忽略建议的结果未核实，请刷新核对', 'warn'); return false; }
      if (b && $('#mm-no') === b && $('#sheet').dataset.kind === 'merge') closeSheet();
      toast('已忽略与「' + oldName + '」的合并建议');
      return true;
    }, function (e) { S.mmWriting = false; toast('请刷新核对设备建议 · ' + errText(e), 'err'); return false; });
}
function mmBuildMergedList(m) {
  if (!m) return [];
  var details = Object.create(null);
  (Array.isArray(m.merged_list) ? m.merged_list : []).forEach(function (x) {
    var nm = String(x && (x.new_mac || x.to_mac || x.mac) || '').toLowerCase();
    var om = String(x && (x.old_mac || x.from_mac) || '').toLowerCase();
    if (isMac(nm) && isMac(om) && m.aliases && m.aliases[om] === nm) details[om] = x;
  });
  return Object.keys(m.aliases || {}).map(function (om) {
    var nm = m.aliases[om], d = devBy(nm), od = devBy(om), x = details[om] || {};
    return {
      new_mac: nm, old_mac: om,
      new_name: (d && d.name) || x.new_name || x.to_name || nm,
      old_name: x.old_name || x.from_name || (d && d.mergedFrom === om && d.mergedFromName) || (od && od.name) || om,
      auto: x.auto_inherit === true || x.auto === true || x.auto == null && x.auto_inherit == null && !!(d && d.autoInhFrom === om),
      ts: num(x.merged_at || x.ts), archive: x.has_archive, review: x.manual_review === true
    };
  }).sort(function (a, b) { return b.ts - a.ts || a.old_mac.localeCompare(b.old_mac); });
}
function mmFindMerged(newMac, oldMac) {
  var list = mmBuildMergedList(S.mm).filter(function (x) {
    return (!newMac || x.new_mac === newMac) && (!oldMac || x.old_mac === oldMac);
  });
  return (newMac || oldMac) && list.length === 1 ? list[0] : null;
}
function unmergeSheet(newMac, oldMac, oldName, fetched) {
  newMac = String(newMac || '').toLowerCase();
  oldMac = String(oldMac || '').toLowerCase();
  if (!fetched) return waitMergeRead(function () { unmergeSheet(newMac, oldMac, oldName, true); });
  var rec = mmFindMerged(newMac, oldMac);
  if (!rec) {
    sheet('<h3>拆分恢复独立设备</h3><div class="empty">未找到唯一匹配的地址绑定，请在设备合并列表选择具体地址</div><button class="btn sec wide press" data-close>关闭</button>', { kind: 'unmerge' });
    return;
  }
  var d = devBy(rec.new_mac);
  var nn = (d && d.name) || rec.new_name || rec.new_mac;
  var on = rec.old_name && rec.old_name !== rec.old_mac ? rec.old_name : oldName || rec.old_mac;
  sheet('<h3>拆分恢复独立设备</h3><div class="sub">请核对要拆分的具体地址，避免误拆其他设备。</div>' +
    '<div class="mm-cmp"><div><div class="k">拆出独立设备</div><div class="n">' + esc(on) + '</div><div class="m">' + esc(rec.old_mac) + '</div><div class="k">' + (rec.auto ? '曾自动无感继承' : '已合并') + '</div></div>' + ico('isolate') +
    '<div><div class="k">合并目标</div><div class="n">' + esc(nn) + '</div><div class="m">' + esc(rec.new_mac) + '</div><div class="k">' + (d && d.online ? '当前在线' : '已记录') + '</div></div></div>' +
    '<div class="note" style="margin:6px 0 12px">拆分会解除地址绑定，并尝试记录互斥保护。' +
    (rec.review ? '<b>这条绑定需要手动核对。</b>' : '') +
    (rec.archive === false ? '未查到合并前归档，拆分后请手动核对两台设备的规则。' :
      '<b>如有归档，会恢复合并前的设置，可能覆盖合并后对设备的修改。</b>') + '</div>' +
    '<div class="btns"><button type="button" class="btn sec press" data-close>取消</button><button type="button" class="btn pri press" id="mm-unmerge-ok">确认拆分恢复</button></div>', { kind: 'unmerge' });
  $('#mm-unmerge-ok').onclick = function () { doUnmerge(rec.new_mac, rec.old_mac, on); };
}
function doUnmerge(to, from, oldName) { return submitMerge(true, to, from, oldName, false); }
function mergeSettingsHtml() {
  var m = S.mm;
  if (!m) return sItem(['gray', 'merge'], '设备合并与拆分', esc(S.mmError || '暂未读取设备别名'),
    '<button type="button" class="linkish" data-act="mm-retry">重读</button>');
  var sg = m.suggestions || [], mList = mmBuildMergedList(m), mutexCnt = Math.round(num(m.mutex_apart_count, 0));
  var warnings = [];
  if (m.auto_inherit_available === false) warnings.push('无法读取继承策略，自动继承已暂停');
  if (num(m.legacy_guard_pending) > 0) warnings.push(num(m.legacy_guard_pending) + ' 条旧版保护记录暂保留，请手动核对黑名单和限速');
  var body = warnings.map(function (text) { return '<div class="note" style="color:var(--orange)">' + esc(text) + '</div>'; }).join('') +
    (sg.length ? sg.map(function (s) {
    var d = devBy(s.new_mac), nn = (d && d.name) || s.new_name || s.new_mac;
    return '<div class="mm-row"><span class="t">「' + esc(nn) + '」可能是「' + esc(s.old_name || s.old_mac) + '」</span><button class="linkish" data-mm-open="' + esc(s.new_mac + '|' + s.old_mac) + '">查看</button><span class="s">' + mergeScoreTxt(s) + (s.new_online ? ' · 新 MAC 在线' : '') + ((s.reasons || []).length ? ' · ' + esc(s.reasons.slice(0, 2).join(' · ')) : '') + '</span></div>';
  }).join('') : '<div class="note">暂时没有疑似换了 MAC 的设备</div>') +
    '<div class="mm-sub">已合并的旧 MAC（' + mList.length + '）</div>' + (mList.length ? mList.map(function (it) {
      return '<div class="mm-row"><span class="t mono" style="font-size:12px">' + esc(it.old_mac) + ' → ' + esc(it.new_mac) + '</span><span></span><span class="s">原「' + esc(it.old_name || it.old_mac) + '」并入「' + esc(it.new_name || it.new_mac) + '」' + (it.auto ? '（自动无感继承）' : '') + (it.review ? ' · 需手动核对' : '') + (it.archive === false ? ' · 未查到合并前归档' : '') + '</span>' +
        '<div style="grid-column:1/-1;margin-top:6px"><button type="button" class="btn sec press" data-mm-unmerge="' + esc(it.new_mac + '|' + it.old_mac + '|' + (it.old_name || '')) + '">' + ico('isolate') + '<span>拆分恢复独立设备</span></button></div></div>';
    }).join('') : '<div class="note">还没有合并过</div>') +
    (mutexCnt > 0 ? '<div class="note" style="margin-top:8px;color:var(--badge-ok)">双胞胎互斥锁定：已保护 ' + mutexCnt + ' 对设备，保护有效期内暂停自动合并。</div>' : '') +
    '<div class="note" style="margin-top:8px">手机的「隐私 Wi-Fi 地址」（随机 MAC）会不定期更换。HNC 按主机名、DHCP 指纹、TLS 指纹、常用应用和上下线时间打分，' + num(m.min_score, 40) + ' 分以上给出建议，' + num(m.alert_score, 60) + ' 分以上发提醒；两台设备若曾同时在线则自动建立双胞胎互斥锁。</div>';
  var sumParts = [];
  if (sg.length) sumParts.push(sg.length + ' 条待确认');
  else sumParts.push('暂无待处理建议');
  if (warnings.length || mList.some(function (x) { return x.review; })) sumParts.push('需核对');
  if (mList.length) sumParts.push('已合并 ' + mList.length + ' 个');
  if (mutexCnt > 0) sumParts.push('双胞胎互斥 ' + mutexCnt + ' 对');
  return sFold('mmerge', ['orange', 'merge'], '设备合并与双胞胎拆分', sumParts.join(' · '),
    body, sg.length ? '<span class="badge b-warn" style="font-size:12px;padding:3px 8px">' + sg.length + '</span>' : val(String(mList.length)));
}
/* ═══ 加密 DNS 策略(GET /api/encdns + encdns_set) ═══ */
S.encdns = null;
var ENC_T = { off: '关闭', dot: '标准', strict: '严格', inherit: '跟随全局' };
function loadEncdns() {
  var accept = statusReader();
  return api.get('/api/encdns').then(function (r) {
    if (['off', 'dot', 'strict'].indexOf(r.policy) < 0 || (r.devices != null && (typeof r.devices !== 'object' || Array.isArray(r.devices)))) {
      throw new Error('加密 DNS 策略回包不完整');
    }
    if (!accept('encdnsReadSeq')) return null;
    S.encdnsError = ''; S.encdns = r;
    return r;
  }).catch(function (e) {
    if (!accept('encdnsReadSeq')) return null;
    S.encdnsError = errText(e); S.encdns = null;
  });
}
function changeEncdns(el, policy, d) {
  var mac = d && d.mac, scope = el.closest('[data-seg]') || el;
  var redraw = function () {
    if (S.page === 'settings') renderSettings(false);
    S.devices.forEach(function (x) { if (x.mac === mac || S.open[x.mac] || S.sel === x.mac) refreshCard(x.mac); });
  };
  if (!S.encdns || S.encdnsError || (d && (S.devicesStale || S.rulesStale || d.sim || !devBy(mac)))) {
    redraw(); toast('请刷新设备和加密 DNS 策略', 'warn'); return;
  }
  if (api.syncBusy || api.repairBusy) { redraw(); toast(errText(repairConflict()), 'warn'); return; }
  var params = d ? { scope: 'device', mac: mac, policy: policy } : { policy: policy };
  var label = (d ? d.name + ' · ' : '') + '加密 DNS 策略 · ' + ENC_T[policy];
  var task = runFilterChange('encdns_set', params, label, loadEncdns, function (r) {
    var v = d ? (r.devices && r.devices[mac] || 'inherit') : r.policy;
    return { matches: v === policy, pending: r.sync_pending };
  });
  return busyWhile(scope, task).then(function (f) {
    redraw();
    if (policy === 'strict' && S.encdns && S.encdns.string_layer === 'unavailable') {
      f.text += ' · 当前内核不支持域名匹配'; f.tone = 'warn';
    }
    return presentFilterChange(f);
  });
}
function encdnsDevPol(mac) { var e = S.encdns; return e && e.devices && e.devices[mac] ? e.devices[mac] : 'inherit'; }
function encdnsDevBlock(d) {
  var e = S.encdns; if (d.sim) return '';
  if (!e) return S.encdnsError ? '<div class="note warn">加密 DNS 配置不可读，请到设置页重新读取</div>' : '';
  var cur = encdnsDevPol(d.mac), g = ENC_T[e.policy] || e.policy || '关闭';
  return '<div class="ctrl"><div class="ctrl-t"><i style="background:var(--red)"></i>加密 DNS 拦截</div>' + seg('encdns-dev', [['inherit', '跟随全局'], ['off', '关闭'], ['dot', '标准'], ['strict', '严格']], cur, 'small') +
    (e.sync_pending ? '<div class="note warn">防火墙待同步</div>' : '') +
    '<div class="note">' + (cur === 'inherit' ? '跟随全局（' + esc(g) + '）' : cur === 'off' ? '这台设备不拦截（豁免全局设置）' : '单独设为「' + esc(ENC_T[cur] || cur) + '」') + '。如果它手动指定了「私人 DNS」主机名导致无法上网，选「关闭」即可恢复</div></div>';
}
function encdnsSettingsHtml(c0) {
  var e = S.encdns;
  if (!e) return sBtn(['gray', 'shield'], '加密 DNS 拦截', esc(S.encdnsError || '配置未读取'), 'encdns-retry', '重新读取');
  var pol = ENC_T[e.policy] ? e.policy : 'off', c = e.counters, dp = e.dpid, nDev = Array.isArray(e.device_list) ? e.device_list.length : Object.keys(e.devices || {}).length;
  var slT = { available: '支持', unavailable: '当前内核不支持（严格档仅按常见公共服务器 IP 拦截）', unknown: '未检测（首次开启严格档时自动检测）' }[e.string_layer] || '—';
  var pk = function (k) { return c && c[k] ? num(c[k].pkts) : 0; };
  var cnt = c ? '<div class="enc-cnt">' + [['dot', '私人 DNS'], ['doh_ip', '加密 DNS · IP'], ['doh_sni', '加密 DNS · 握手'], ['doh_dns', '加密 DNS · 域名']].map(function (x) { return '<div><div class="n num">' + fmtN(pk(x[0])) + '</div><div class="l">' + x[1] + '</div></div>'; }).join('') + '</div>' +
      '<div class="note" style="margin-top:4px">已拦下的数据包（含设备自动重试）· 合计 ' + fmtN(c.total_pkts) + ' 包 · ' + bytes(c.total_bytes) + (num(c.v6_pkts) ? ' · 其中 IPv6 ' + fmtN(c.v6_pkts) : '') + ' · 规则重新同步时清零</div>'
    : '<div class="note" style="margin-top:6px">' + (e.counters_error ? '拦截计数读取失败：' + esc(e.counters_error) : pol === 'off' ? '开启后这里显示实时拦截计数' : '暂无拦截计数') + '</div>';
  var dpT = '';
  if (dp && typeof dp === 'object') {
    var rd = Array.isArray(dp.recent_doh) && dp.recent_doh.length ? dp.recent_doh[0] : null, rdd = rd && rd.client_mac ? devBy(rd.client_mac) : null;
    dpT = '实时统计：普通 DNS ' + fmtN(dp.dns_seen) + ' 次 · 私人 DNS 尝试 ' + fmtN(dp.dot_attempts) + (num(dp.dot_flows) ? '（' + num(dp.dot_flows) + ' 条仍在连）' : '') + ' · 疑似内置加密 DNS ' + fmtN(dp.doh_suspect) +
      (rd ? ' · 最近 <span class="mono">' + esc(rd.name || '?') + '</span>' + (rdd ? '（' + esc(rdd.name) + '）' : '') + (num(rd.ts) ? ' ' + ago(rd.ts) : '') : '');
  }
  return '<div class="row" style="align-items:flex-start" id="encdns-row">' + gi('red', 'shield') + '<span class="tx"><div class="t">加密 DNS 拦截</div><div class="s">拦下加密域名解析请求，让接入设备自动回退普通 DNS，使应用识别与网站封锁更准确</div>' +
    '<div style="margin-top:8px">' + seg('encdns', [['off', '关闭'], ['dot', '标准'], ['strict', '严格']], pol, 'small') + '</div>' +
    '<div class="note" style="margin-top:6px"><b>标准</b>：只拦手机系统默认自动私人 DNS，最稳妥不易断网；<b>严格</b>：额外封堵浏览器和 App 内置公共加密 DNS，封锁更彻底。手动指定私人 DNS 的设备如无法上网，可在设备卡里单独选「关闭」。</div>' +
    (e.sync_pending ? '<div class="note warn">配置已保存，防火墙待同步</div>' : '') +
    (e.tradeoff ? '<div class="note warn" style="margin-top:6px">' + esc(e.tradeoff) + '</div>' : '') +
    '<div class="note" style="margin-top:6px">按域名精准识别能力：' + slT + (nDev ? ' · 已有 ' + nDev + ' 台设备单独设置（可在设备卡里修改）' : ' · 可在设备卡里按设备单独设置') + '</div>' + cnt +
    (dpT ? '<div class="note" style="margin-top:4px">' + dpT + '</div>' : '') + '</span></div>';
}
/* ═══ 统计健康(GET /api/stats_health) ═══ */
S.sh = null;
var shReadSeq = 0;
function loadStatsHealth() {
  var seq = ++shReadSeq;
  S.sh = null;
  return api.get('/api/stats_health').then(function (r) {
    if (seq !== shReadSeq) return S.sh;
    S.sh = r && r.ok !== false && Array.isArray(r.issues) &&
      r.issues.every(function (x) { return x && typeof x.level === 'string'; }) ? r : { failed: true };
    return S.sh;
  }, function (e) {
    if (seq === shReadSeq) S.sh = { failed: true, unsupported: !!e && (e.status === 404 || e.status === 405) };
    return S.sh;
  });
}
function statsSampleReading(r) {
  var age = r.last_stats_sample_age, reason = r.stats_sample_reason;
  var when = Number.isSafeInteger(age) && age >= 0 ? (age < 60 ? age + ' 秒前' : Math.round(age / 60) + ' 分钟前') : '';
  switch (r.stats_sample_status) {
    case 'ok': return { label: when || '未知', current: !!when };
    case 'stale': return { label: when ? when + ' · 已过期' : '未知' };
    case 'partial': return { label: when ? '上次有效 ' + when + ' · 记录不完整' : '记录不完整' };
    case 'pending': return { label: '等待采样' };
    case 'busy': return { label: reason === 'changed' ? '记录变更 · 待重读' : '记录正忙 · 待重读' };
    case 'invalid': return { label: reason === 'too_large' ? '记录过大' : '记录无效' };
    case 'unavailable': return { label: '记录不可用' };
    case 'clock_untrusted': return { label: reason === 'future_ts' ? '样本时间在未来' : '时钟不可信' };
    // 旧版只提供文件更新时间，即使数值为零也不能证明有新样本。
    case undefined: return { label: when ? '旧版记录 · ' + when : '未上报' };
    default: return { label: '未知' };
  }
}
var SH_LV = { error: 'fail', warn: 'warn', info: 'info' }, OFFK_T = { hw: '硬件分流', bpf: '软件分流（BPF）', unknown: '原因未确认', none: '' };
function calFmtPct(p) { p = num(p); return (p > 0 ? '+' : p < 0 ? '−' : '±') + Math.abs(p).toFixed(1) + '%'; }
function statsHealthHtml() {
  var r = S.sh;
  if (!r) return sItem(['gray', 'heart'], '统计健康', '正在读取统计状态', val('—'));
  if (r.failed) return sItem(['gray', 'heart'], '统计健康', r.unsupported ? '当前后端不支持统计健康' : '统计状态暂不可用，请稍后重新进入设置', val('—'));
  var hsIdle = S.hotspot.active === false || r.hotspot_up === false;
  var rawIssues = Array.isArray(r.issues) ? r.issues : [];
  var is = hsIdle ? rawIssues.map(function (x) {
    if (x && (x.id === 'ct_events_off' || x.id === 'ct_acct_off' || x.id === 'iptables_chain_missing')) {
      return { id: x.id, level: 'info', text_cn: '热点未开启 · 连接追踪与计数链处于待机省电休眠状态（开启热点后自动激活）' };
    }
    return x;
  }) : rawIssues;
  var nE = is.filter(function (x) { return x.level === 'error'; }).length, nW = is.filter(function (x) { return x.level === 'warn'; }).length;
  var sample = statsSampleReading(r), gap = r.offload_gap_pct == null ? null : num(r.offload_gap_pct);
  var lv = nE ? 'fail' : nW ? 'warn' : sample.current && r.clock_sane === true ? 'ok' : 'pending';
  var calS = r.calibration_low_volume ? '样本不足' : { ok: '一致', drift: '有偏差', unavailable: '不可用' }[r.calibration_status] || r.calibration_status || '—';
  // 守护程序记录了介入动作，转发效果仍须查看新样本。旧版没有 known 字段。
  var guardStatus = '状态不可用', known = r.offload_guard_known, mode = r.offload_guard_mode;
  var sameIface = !S.hotspot.iface || r.hotspot_iface === undefined || r.hotspot_iface === S.hotspot.iface;
  if (hsIdle) guardStatus = '热点未开启 · 待命';
  else if (sameIface && (known === true || known === undefined)) {
    var label = mode === 'auto' ? '自动' : mode === 'on' ? '开启' : mode === 'off' ? '关闭' : '';
    if (r.offload_guard_active === true) guardStatus = '已介入，效果待核验';
    else if (r.offload_guard_active === false && (known || label)) guardStatus = '未介入' + (label ? ' · ' + label : '');
  }
  var rows = [
    ['精确模式', r.precise_mode ? '开' : (hsIdle ? '待机按需唤醒' : '关' + (r.ct_poll_fallback ? ' · 10 秒轮询' : ''))],
    ['连接销毁事件', r.ct_events_active ? Math.round(num(r.ct_destroy_events_per_min)) + ' 次/分' : (hsIdle ? '热点待机省电暂停' : '未订阅')],
    ['连接字节计数', r.ct_acct === 1 ? '已开启' : r.ct_acct === 0 ? (hsIdle ? '热点待机按需开启' : '未开启') : '未知'],
    ['iptables 计数', r.iptables_stats_ok ? '正常' : hsIdle ? '待机按需挂载' : r.iptables_stalled ? '停滞' : r.iptables_checked ? '异常' : '未检查'],
    ['设备流量采样', sample.label],
    ['系统时钟', r.clock_sane === false ? '不可信' : r.clock_sane === true ? '可信' : '未知'],
    ['转发统计差额', gap == null ? '—' : '≈ ' + Math.round(gap) + '%' + (OFFK_T[r.offload_kind] ? ' · ' + OFFK_T[r.offload_kind] : '')],
    ['分流兜底', guardStatus],
    ['系统统计对账', r.netstats_mode === 'off' ? '已关闭' : calS + (!r.calibration_low_volume && r.hnc_vs_netstats_pct != null ? ' · ' + calFmtPct(r.hnc_vs_netstats_pct) : '')]
  ];
  var body = (is.length ? '<div class="sc-items">' + is.map(function (x) {
    var st = SH_LV[x.level] || 'info';
    var icon = uiSvg(st === 'fail' ? 'cross' : st === 'warn' ? 'warn' : 'info');
    return '<div class="sc-it ' + st + '" data-shid="' + esc(x.id || '') + '"><span class="sc-i">' + icon +
      '</span><div style="min-width:0"><div class="s" style="margin:0;color:var(--text-2);font-size:13px">' + esc(x.text_cn || x.id) + '</div></div></div>';
  }).join('') + '</div>' : '<div class="note">' + (lv === 'pending' ? '采样或时钟状态待核验' : uiSvg('check') + ' 没有发现问题') + '</div>') +
    '<dl class="kv sh-kv">' + rows.map(function (x) { return '<dt>' + x[0] + '</dt><dd>' + esc(x[1]) + '</dd>'; }).join('') + '</dl>' +
    '<div class="note" style="margin-top:6px">精确模式 = conntrack 连接销毁事件 + 字节计数都在线，有助于减少短连接漏计。' + (r.checked_at ? ' · ' + ago(r.checked_at) + '检测' : '') + '</div>';
  var sub = (r.precise_mode ? '精确模式' : (hsIdle ? '待机省电模式' : '轮询模式')) + (gap != null && gap >= 10 ? ' · 转发统计差额 ≈ ' + Math.round(gap) + '%' : '') + ' · ' + (lv === 'ok' ? '未发现统计告警' : lv === 'pending' ? '采样或时钟待核验' : [nE ? nE + ' 个错误' : '', nW ? nW + ' 个警告' : ''].filter(Boolean).join(' · '));
  var badge = lv === 'pending' ? val('待核验') : val(lv === 'ok' ? '正常' : lv === 'fail' ? nE + ' 项错误' : nW + ' 项警告', lv === 'ok' ? 'ok' : lv === 'fail' ? 'bad' : 'warn');
  return sFold('sh', [lv === 'fail' ? 'red' : lv === 'warn' ? 'orange' : lv === 'pending' ? 'gray' : 'green', 'heart'], '统计健康', sub, body, badge);
}

/* ═════════════════════ 设置页(原版全部条目, 就地展开) ═════════════════════ */
var LOG_FILES = ['combined', 'service', 'watchdog', 'hotspot', 'hotspotd', 'dpid', 'dpid_guard', 'httpd', 'tc', 'iptables', 'apply', 'detect', 'stats', 'audit'];
function setHasActiveControlPolicy(cfg) { return hasActiveControlPolicy(cfg); }
S.alertCfg = null; S.sla = null; S.metrics = null; S.tokens = null; S.runStatus = null; S.clsact = null; S.ifaceInfo = null; S.logText = '';
function loadSettingsData() {
  var accept = statusReader(null, { duringWrite: true });
  function read(path, key) {
    return api.getSafe(path, null, null).then(function (r) {
      if (accept(key + 'ReadSeq')) S[key] = r;
    });
  }
  return Promise.all([
    loadConfig().catch(function () {}),
    loadAlertConfig().catch(function () {}),
    read('/api/sla', 'sla'), read('/api/metrics', 'metrics'),
    read('/api/iface_info', 'ifaceInfo'), read('/api/run_status', 'runStatus'),
    loadSim(),
    loadCaps(),
    window.HNCSettingsPanel.loadSelfcheck(),
    loadAppLimits(),
    loadMacMerge(), loadEncdns(), loadStatsHealth(), loadWhoami(), dpvLoadSilent(),   // v5.40
    loadDNS(), loadFgEngine()
  ]);
}
/* 模拟环境(调试) */
S.sim = null;
var SIM_T = { tv: ['电视', devSvg('tv', 'mini')], phone: ['手机', devSvg('phone', 'mini')], laptop: ['笔记本', devSvg('pc', 'mini')], tablet: ['平板', devSvg('tablet', 'mini')], game: ['游戏机', devSvg('console', 'mini')], iot: ['智能设备', devSvg('iot', 'mini')], pc: ['电脑', devSvg('pc', 'mini')] };
var SIM_P = { home: ['家庭', '晚上一家人：电视追剧 + 几台手机'], busy: ['繁忙', '下载 / 4K / 直播 / 会议，含限速和拉黑'], idle: ['空闲', '只有心跳流量，一台离线'] };
function loadSim() {
  var accept = statusReader();
  return api.getSafe('/api/sim', null, null).then(function (r) {
    if (!accept('simReadSeq')) return;
    S.sim = r && r.ok !== false && Array.isArray(r.devices) ? r : null;
    if (S.sim) S.cfg.sim_enabled = S.sim.enabled === true;
  });
}
function simGroupHtml() {
  var sm = S.sim;
  if (!sm) return sItem(['gray', 'flask'], '模拟环境', '当前后端不支持（需要新版 hnc_httpd）', val('—'));
  var devs = sm.devices || [], mx = num(sm.max, 32), presets = Array.isArray(sm.presets) && sm.presets.length ? sm.presets : ['home', 'busy', 'idle'];
  presets = ['home', 'busy', 'idle'].filter(function (x) { return presets.indexOf(x) >= 0; }).concat(presets.filter(function (x) { return !SIM_P[x]; }));
  var list = devs.length ? devs.map(function (x) {
    var t = SIM_T[x.type] || ['设备', devSvg('router', 'mini')], rx = bps(x.online === false ? 0 : num(x.cur_rx_bps, x.rx_bps)), tx = bps(x.online === false ? 0 : num(x.cur_tx_bps, x.tx_bps));
    return '<div class="simdev"><span class="simdev-ic">' + t[1] + '</span><span class="tx"><div class="t">' + esc(x.name || x.hostname || x.mac) + '</div><div class="s">' + t[0] + (x.online === false ? ' · 离线' : ' · ↓ ' + rx.v + ' ' + rx.u + ' ↑ ' + tx.v + ' ' + tx.u) + (x.app_name ? ' · ' + esc(x.app_name) : '') + (x.blocked ? ' · 已拉黑' : '') + '</div></span>' +
      '<button class="linkish danger" data-sim-del="' + esc(x.mac) + '" data-name="' + esc(x.name || x.mac) + '">删除</button></div>';
  }).join('') + '<button class="btn dan press" data-act="sim-clear">清空全部模拟设备</button>' : '<div class="note">还没有模拟设备 · 点上面的预设一键载入，或手动添加</div>';
  return sItem(['purple', 'flask'], '模拟环境', '用虚构设备和流量演示 / 调试界面；模拟设备的操作只改模拟状态，不碰 tc / iptables', toggle(sm.enabled === true, 'data-set="sim" aria-label="模拟环境"')) +
    '<div class="row">' + gi('orange', 'layers') + '<span class="tx"><div class="t">一键载入预设</div><div class="s">替换现有模拟设备并自动开启</div><div class="chips" style="margin-top:8px">' +
      presets.map(function (k) { return '<button class="chip press" data-sim-preset="' + esc(k) + '" title="' + esc((SIM_P[k] || [])[1] || '') + '">' + esc((SIM_P[k] || [k])[0]) + '</button>'; }).join('') + '</div></span></div>' +
    sBtn(['blue', 'dev'], '添加模拟设备', '名称 · 类型 · 速率 · 应用 · ' + devs.length + ' / ' + mx + ' 台', 'sim-add', '添加') +
    sFold('simlist', ['gray', 'dev'], '模拟设备列表', devs.length ? (sm.enabled ? '在线 ' + devs.filter(function (x) { return x.online !== false; }).length + ' 台 · 可逐台删除' : '模拟环境关闭中，设备页不显示') : '空', list, val(devs.length + ' 台'));
}
function simAddSheet() {
  var types = S.sim && Array.isArray(S.sim.types) && S.sim.types.length ? S.sim.types : Object.keys(SIM_T), pick = 'phone';
  sheet('<h3>添加模拟设备</h3><div class="sub">留空的项会随机生成；速率写成 3m / 512k / 字节数</div>' +
    '<label class="field">名称' + inp('sd-name', '', '', 'maxlength="32" placeholder="模拟-客厅电视" style="font-family:var(--font)"') + '</label>' +
    '<div class="note" style="margin:10px 0 6px">类型</div><div class="dchips" id="sd-type">' + types.map(function (k) { var t = SIM_T[k] || [k, devSvg('router', 'mini')]; return '<button class="dchip cat' + (k === pick ? ' on' : '') + '" data-sdt="' + esc(k) + '">' + t[1] + ' ' + esc(t[0]) + '</button>'; }).join('') + '</div>' +
    '<div class="grid2" style="margin-top:12px"><label class="field">下行速率' + inp('sd-rx', '', 'B/s', 'maxlength="16" placeholder="3m" autocapitalize="off"') + '</label><label class="field">上行速率' + inp('sd-tx', '', 'B/s', 'maxlength="16" placeholder="200k" autocapitalize="off"') + '</label></div>' +
    '<label class="field" style="margin-top:10px">应用（规则库 id）' + inp('sd-app', '', '', 'maxlength="32" placeholder="douyin / bilibili / wechat，留空随机" autocapitalize="off" style="font-family:var(--mono)"') + '</label>' +
    '<div class="btns" style="margin-top:14px"><button class="btn sec press" data-close>取消</button><button class="btn pri press" id="sd-ok">添加</button></div>');
  $('#sd-type').onclick = function (e) { var t = evEl(e), b = t && t.closest ? t.closest('[data-sdt]') : null; if (!b) return; pick = b.getAttribute('data-sdt'); $$('#sd-type [data-sdt]').forEach(function (x) { x.classList.toggle('on', x === b); }); };
  $('#sd-ok').onclick = function () {
    var p = { type: pick }, re = /^\d+(\.\d+)?\s*[kmg]?$/i, rx = $('#sd-rx').value.trim(), tx = $('#sd-tx').value.trim(), nm = $('#sd-name').value.trim(), ap = $('#sd-app').value.trim().toLowerCase();
    if (rx && !re.test(rx)) { toast('下行速率格式：3m / 512k / 字节数', 'err'); return; }
    if (tx && !re.test(tx)) { toast('上行速率格式：3m / 512k / 字节数', 'err'); return; }
    if (nm) p.name = nm; if (rx) p.rx = rx.replace(/\s+/g, ''); if (tx) p.tx = tx.replace(/\s+/g, ''); if (ap) p.app = ap;
    api.action('sim_device_add', p).then(function (r) { var dj = detailJSON(r); closeSheet(); toast('已添加 ' + (dj.name || nm || '模拟设备') + (S.sim && !S.sim.enabled ? ' · 记得打开模拟环境' : '')); return Promise.all([loadSim(), globalRefresh()]); })
      .then(function () { paintSimBanner(); if (S.page === 'settings') renderSettings(false); }).catch(function (e) { toast(errText(e), 'err'); });
  };
}
function simAfter(msg) { return function () { if (msg) toast(msg); return Promise.all([loadSim(), loadConfig().catch(function () {})]).then(function () { return globalRefresh(); }).then(function () { paintSimBanner(); if (S.page === 'settings') renderSettings(false); }); }; }
function sItem(ic, t, s, right, attrs) { return '<div class="row"' + (attrs || '') + '>' + gi(ic[0], ic[1]) + '<span class="tx"><div class="t">' + t + '</div>' + (s ? '<div class="s">' + s + '</div>' : '') + '</span>' + (right || '') + '</div>'; }
function sBtn(ic, t, s, act, hint, cls) { return '<button class="row" data-act="' + act + '">' + gi(ic[0], ic[1]) + '<span class="tx"><div class="t">' + t + '</div>' + (s ? '<div class="s">' + s + '</div>' : '') + '</span>' + (hint ? '<span class="hint-a ' + (cls || '') + '">' + hint + '</span>' : ico('right', 'chev')) + '</button>'; }
function sFold(key, ic, t, s, body, ctrl) {
  var ek = esc(key);
  return '<div class="row-wrap' + (S.open[key] ? ' open' : '') + '" data-foldkey="' + ek + '"><div class="row-h" style="padding:12px 14px"><button data-act="fold" data-key="' + ek + '" style="display:flex;align-items:center;gap:12px;flex:1;min-width:0;text-align:left">' + gi(ic[0], ic[1]) +
    '<span class="tx"><div class="t">' + t + '</div>' + (s ? '<div class="s">' + s + '</div>' : '') + '</span></button>' + (ctrl || '') +
    '<button data-act="fold" data-key="' + ek + '" aria-label="展开" style="padding:6px">' + ico('chev', 'chev') + '</button></div><div class="fold"><div><div class="fold-in set-body">' + body + '</div></div></div></div>';
}
function val(v, cls) { return '<span class="v ' + (cls || '') + '">' + v + '</span>'; }
function inp(id, v, u, attrs) { return '<span class="box"><input id="' + id + '" value="' + esc(v == null ? '' : v) + '" ' + (attrs || 'type="number" min="0"') + '>' + (u ? '<span class="u">' + u + '</span>' : '') + '</span>'; }
function rateToMbps(r) { r = String(r || '').toLowerCase().trim(); var n = parseFloat(r); if (!(n > 0)) return ''; return trim0((/kbit/.test(r) ? n / 1000 : /gbit/.test(r) ? n * 1000 : n).toFixed(3)); }
function capsSummary() {
  var c = S.caps || {}, keys = ['tc_htb', 'tc_netem', 'uplink_supported', 'tc_cake', 'tc_fq_codel', 'ifb', 'sqm_supported'], ok = 0, n = 0;
  keys.forEach(function (k) { if (typeof c[k] === 'boolean') { n++; if (c[k]) ok++; } });
  var detected = n ? ok + ' / ' + n + ' 可用' : '未知';
  return c.probe_complete === false ? detected + ' · 待重测' : detected;
}
function schedDesc(c) {
  var a = [];
  if (c.hotspot_time_enable) a.push((c.hotspot_time_start || '?') + ' – ' + (c.hotspot_time_end || '?'));
  if (c.hotspot_charging_only) a.push('仅充电时');
  return a.length ? '已启用 · ' + a.join(' · ') : '按时段 / 充电状态自动开关热点 · 未启用';
}
function remoteUrl() { var i = S.ifaceInfo || {}, h = i.gateway || i.ip || S.hotspot.ip; return h ? 'https://' + h + ':8443' : ''; }
/* /api/live 只提供共享接口探测快照，不能据此判断某个设备的规则是否生效。 */
function tetherNote(l) {
  var u = Array.isArray(l.usb_tether) ? l.usb_tether : [], b = Array.isArray(l.bt_tether) ? l.bt_tether : [];
  if (!u.length && !b.length) return '';
  var what = [u.length ? 'USB 共享' : '', b.length ? '蓝牙共享' : ''].filter(Boolean).join(' + ');
  return sItem(['orange', 'warn'], '检测到' + what + '接口',
    '<span style="overflow-wrap:anywhere">' + esc(u.concat(b).join(' · ')) + '</span>。仅凭接口无法确认设备限速、封锁或统计是否生效。' +
    (u.length ? '当前共享由系统管理，插线自动共享可在「USB 共享与热点性能」中设置。' : ''));
}
// 只有当前接口确实使用根 HTB 的配置回读才允许校准。旧能力探测和浏览器偏好均不能代替它。
function qosConfigKey(c) {
  if (!c || c.qos_fallback !== true || (c.tc_qos_mode !== 'compat' && c.tc_qos_mode !== 'precise') ||
      !Number.isInteger(c.tc_qos_scale) || c.tc_qos_scale < 50 || c.tc_qos_scale > 120 ||
      typeof c.tc_qos_scale_explicit !== 'boolean') return '';
  return [c.tc_qos_mode, c.tc_qos_scale, c.tc_qos_scale_explicit].join(':');
}
function qosCalibrationHtml(c) {
  var key = qosConfigKey(c);
  if (!key) return '';
  var summary = (c.tc_qos_mode === 'precise' ? '精确' : '兼容') + ' · ' +
    (c.tc_qos_scale_explicit ? '手动 ' : '模式默认 ') + c.tc_qos_scale + '%';
  return sFold('qos-calibration', ['cyan', 'gauge'], '突发档位与下行校准', summary,
    '<div data-qos-current="' + key + '" style="display:grid;gap:8px">' +
    '<div class="note" role="status">' + (qosSaving ? '正在核对下行校准…' : 'HTB 突发档位') + '</div>' +
    seg('qos-mode', [['compat', '兼容'], ['precise', '精确']], c.tc_qos_mode, 'small') +
    '<div class="note">下行比例 · 未手动设置时，兼容默认 100%，精确默认 85%。</div>' +
    seg('qos-scale', [[100, '100%'], [85, '85%'], [75, '75%']], c.tc_qos_scale, 'small') +
    '<div class="note">档位影响设备和全局整形的双向突发量。比例只校准设备下行，上行比例不变。下次应用设备限速或全局整形时，对应设置生效。</div></div>');
}
var qosSaving = false;
function setQos(kind, v, el) {
  if (qosSaving) return;
  var group = el.closest('[data-qos-current]'), mode = kind === 'mode';
  if (!group || (mode ? !/^(compat|precise)$/.test(v) : kind !== 'scale' || !/^(100|85|75)$/.test(v))) return;
  if (api.repairBusy || api.syncBusy || api.writeInFlight || api.queuedActions) {
    toast('正在处理其他设置，本次未提交', 'warn'); return;
  }
  var before = group.getAttribute('data-qos-current'), gen = api.writeGen, submitted = false, result, failed;
  var pending = function (on) { qosSaving = on; $$('.seg', group).forEach(function (s) { pend(s, on); }); };
  pending(true);
  $('[role="status"]', group).textContent = '正在核对下行校准…';
  var task = loadConfig().then(function (c) {
    if (!c || before !== qosConfigKey(c) || gen !== api.writeGen || !el.isConnected ||
        !backgroundReadsAllowed() || S.page !== 'settings') {
      toast('校准配置或页面状态已变化，请核对后再设置', 'warn'); return;
    }
    submitted = true;
    // 只写本次选择的字段。将默认比例一并提交会把它错误地固定为手动比例。
    return api.action('qos_set', mode ? { mode: v } : { scale: v })
      .then(function (r) { result = r; }, function (e) { failed = e; })
      .then(function () { return readAfterSettingChange(loadConfig); })
      .then(function (now) {
        if (!qosConfigKey(now)) { toast('下行校准状态未确认，请重新读取', 'warn'); return; }
        var r = result || (failed && failed.body) || {}, steps = r.steps || {};
        if (steps.config === 'failed') { toast('下行校准保存失败，请检查存储后重试', 'err'); return; }
        var same = mode ? now.tc_qos_mode === v && now.tc_qos_scale_explicit === c.tc_qos_scale_explicit &&
          (!c.tc_qos_scale_explicit || now.tc_qos_scale === c.tc_qos_scale) :
          now.tc_qos_scale_explicit && now.tc_qos_scale === +v && now.tc_qos_mode === c.tc_qos_mode;
        if (!same && (!failed || steps.config === 'verified')) {
          toast('下行校准回读与请求不一致，请核对设置', 'warn'); return;
        }
        if (steps.config === 'verified' && steps.cache === 'failed') {
          toast('下行校准已保存，兼容缓存更新失败，请核对配置', 'warn'); return;
        }
        if (failed || !result || (r.status && !/^(saved|applied|verified|pending_sync)$/.test(r.status)) ||
            (r.status === 'pending_sync' && steps.config !== 'verified')) {
          toast('下行校准提交未确认，已重新读取配置' + (failed ? ' · ' + errText(failed) : ''), 'warn'); return;
        }
        toast(mode ? '已保存' + (v === 'precise' ? '精确' : '兼容') + '档 · 下次应用设备限速或全局整形时生效' :
          '下行校准已保存为 ' + now.tc_qos_scale + '% · 下次应用设备限速时生效', 'ok');
      });
  });
  return task.catch(function () {
    toast(submitted ? '下行校准回读失败，请重新读取' : '配置读取失败，本次未提交', 'warn');
  }).then(function () { pending(false); if (S.page === 'settings') renderSettings(false); });
}
/* 默认队列是下次设限的偏好。探测结果不代表当前设备已挂载的叶子。 */
var aqmSaving = false;
function aqmModeText(mode) { return mode === 'on' ? '开' : mode === 'off' ? '关' : mode === 'auto' ? '自动' : '未确认'; }
function setLeafAqm(v, el) {
  if (aqmSaving) return;
  aqmSaving = true;
  pend(el, true);
  var failed;
  return api.action('tc_leaf_aqm_set', { mode: v }).catch(function (e) { failed = e; })
    .then(function () { return readAfterSettingChange(loadConfig); })
    .then(function (c) {
      if (!c) { toast('默认队列配置未确认，请重新读取', 'warn'); return; }
      if (failed) { toast('默认队列提交未确认，已重新读取配置 · ' + errText(failed), 'warn'); return; }
      if (c.tc_leaf_aqm !== v) { toast('默认队列回读与请求不一致，请核对设置', 'warn'); return; }
      if (c.tc_leaf_aqm_override && c.tc_leaf_aqm_override !== v) {
        toast('默认队列已保存，运行时覆盖仍为' + aqmModeText(c.tc_leaf_aqm_override), 'warn'); return;
      }
      toast('默认队列已保存为' + aqmModeText(v) + ' · 下次应用设备限速时生效', 'ok');
    }).catch(function () { toast('默认队列回读失败，请重新读取', 'warn'); })
    .then(function () { aqmSaving = false; pend(el, false); if (S.page === 'settings') renderSettings(false); });
}
function aqmRowHtml(c) {
  var q = S.qcaps, mode = c.tc_leaf_aqm, av = q && Array.isArray(q.available) ? q.available : [];
  var desc = !q ? '尚未探测内核队列' : !av.length ? '未探测到可用队列' :
    '探测到 ' + av.map(function (x) { return QD_T[x] || x; }).join(' / ');
  if (c.tc_leaf_aqm_override) desc += ' · 运行时覆盖为' + aqmModeText(c.tc_leaf_aqm_override);
  if (mode === 'auto') desc += ' · 自动模式优先使用 CAKE 或 fq_codel';
  return '<div class="row" style="align-items:flex-start" id="aqm-row">' + gi('cyan', 'layers') + '<span class="tx"><div class="t">默认队列 AQM</div><div class="s">限速设备的默认队列用 AQM 减少排队延迟 · 只影响之后新设 / 重设的限速</div>' +
    '<div style="margin-top:8px">' + seg('aqm-mode', [['auto', '自动'], ['on', '开'], ['off', '关']], mode, 'small') + '</div><div class="note" style="margin-top:6px">' + esc(desc) + '</div></span>' + val(aqmModeText(mode)) + '</div>';
}
/* v5.38.0: 上游 5G 信号波动自适应总带宽 (CAKE/HTB Autorate) + 随机 MAC 全栈护栏 */
function shaperObservationText(obs) {
  if (!obs) return '暂无全局整形下发记录';
  var tier = typeof v6DataplaneTierZh === 'function' ? v6DataplaneTierZh(obs.tier, obs.probe) : '';
  var capability = tier ? '探测能力 ' + tier + ' · ' : '';
  var backend = { netlink_htb: 'Netlink HTB', tc_batch: 'tc 批处理', tc_shell: 'tc 脚本' }[obs.backend];
  var status = { applied: '指令已下发', verified: '规则已核验', partial: '仅部分完成', failed: '下发失败', pending_sync: '待同步' }[obs.status];
  if (!status && !backend) return capability + '暂无全局整形下发记录';
  var speed = function (v) { return Number.isFinite(v) && v >= 0 ? v === 0 ? '不限' : String(v / 1000) : '—'; };
  var target = obs.down != null || obs.up != null ? ' · 目标 ↓' + speed(obs.down) + ' / ↑' + speed(obs.up) + ' Mbps' : '';
  return capability + '最近整形 · ' + (backend ? backend + ' · ' : '') + (status || '结果待核验') + target;
}
function paintShaperObservation() {
  if (S.page !== 'settings') return;
  var note = $('#gs-observation');
  if (!note) return;
  var text = shaperObservationText(S.shaper);
  if (text !== note.textContent) note.textContent = text;
}
function autorateStateLabel(ar) {
  var stMap = { apply_failed: '最近下发失败', active: '动态巡航中', backoff: '拥塞退避中', idle_traffic: '低流量待机', sleeping: '空闲待机', disabled: '未启用' };
  return stMap[ar.state] || (ar.enabled === true ? '已配置，等待状态' : '未启用');
}
function autorateObservationHtml(ar) {
  var rtt = autorateRttReading(ar);
  var text = ar.enabled !== true ? '通过上游 RTT 变化调整热点整形目标' :
    rtt.current ? '上游 RTT ' + rtt.current + ' ms' + (rtt.base ? ' · 基线 ' + rtt.base + ' ms' : '') +
      (rtt.delta != null ? ' · 平滑增量 ' + rtt.delta + ' ms' : '') :
    rtt.last ? '上次读数 ' + rtt.last + ' ms · 等待新样本' : '等待热点流量触发探测';
  if (ar.enabled === true && (num(ar.cur_down_mbps) || num(ar.cur_up_mbps))) {
    text = '目标 ↓' + (num(ar.cur_down_mbps) || '—') + ' / ↑' + (num(ar.cur_up_mbps) || '—') + ' Mbps · ' + text;
  }
  return (ar.apply_error ? '<div class="note err">' + esc(ar.apply_error) + '</div>' : '') +
    '<div class="ar-pill"><span class="breathe' + (rtt.current ? '' : ' off') + '"></span><span><b>' +
    esc(autorateStateLabel(ar)) + '</b> · ' + esc(text) + '</span></div>';
}
function autorateSummary(ar) {
  if (ar.enabled !== true) return '随 5G 基站信号波动动态伸缩热点总带宽上限';
  return autorateStateLabel(ar) + (num(ar.cur_down_mbps) ? ' · ↓' + num(ar.cur_down_mbps) + '/↑' + num(ar.cur_up_mbps) + 'M' : '');
}
function paintAutorateObservation() {
  if (S.page !== 'settings') return;
  var el = $('#ar-observation');
  if (!el) return;
  var observation = S.autorate || (S.cfg && S.cfg.autorate) || {};
  var summary = $('[data-foldkey="autorate"] .row-h .s'), text = autorateSummary(observation);
  if (summary && summary.textContent !== text) summary.textContent = text;
  var html = autorateObservationHtml(observation);
  if (el.innerHTML !== html) el.innerHTML = html;
}
function autorateFoldHtml(c) {
  var ar = c.autorate || {};
  var on = ar.enabled === true, observation = S.autorate || ar;
  var body = '<div id="ar-observation">' + autorateObservationHtml(observation) + '</div>' +
    '<div class="grid2"><label class="field">下行保底' + inp('ar-dmin', num(ar.down_min_mbps, 24), 'Mbps', 'type="number" min="1" max="10000" step="0.001"') + '</label>' +
    '<label class="field">下行峰值' + inp('ar-dmax', num(ar.down_max_mbps, 320), 'Mbps', 'type="number" min="5" max="10000" step="0.001"') + '</label></div>' +
    '<div class="grid2"><label class="field">上行保底' + inp('ar-umin', num(ar.up_min_mbps, 8), 'Mbps', 'type="number" min="1" max="10000" step="0.001"') + '</label>' +
    '<label class="field">上行峰值' + inp('ar-umax', num(ar.up_max_mbps, 80), 'Mbps', 'type="number" min="2" max="10000" step="0.001"') + '</label></div>' +
    '<label class="field">拥塞退避 RTT 膨胀阈值 (ΔRTT)' + inp('ar-delta', num(ar.rtt_delta_ms, 25), 'ms', 'type="number" min="5" max="250" step="any"') + '</label>' +
    '<div class="note">开启后保留静态基准，按更严格的上限执行。自适应控制最低目标为下行 5、上行 2 Mbps。</div>' +
    '<button class="btn pri press" data-act="ar-save"' + (htbOk() ? '' : ' disabled') + '>保存自适应带宽策略</button>';
  return sFold('autorate', ['blue', 'gauge'], '上游 5G 信号自适应总带宽', autorateSummary(observation),
    body, toggle(on, 'data-set="autorate" aria-label="5G 自适应总带宽"' + (on || htbOk() ? '' : ' disabled')));
}
function rmacPolicyValue(c) {
  var p = c && c.rmac_policy;
  if (!p || c.rmac_policy_available === false || typeof p.auto_inherit !== 'boolean' ||
      !Number.isInteger(p.auto_inherit_score) || p.auto_inherit_score < 65 || p.auto_inherit_score > 100 ||
      !Number.isInteger(p.ephemeral_gc_minutes) || p.ephemeral_gc_minutes < 5 || p.ephemeral_gc_minutes > 1440) return null;
  return p;
}
function isolationConfig(c) {
  if (!c || c.client_isolation_available === false || c.client_isolation_status === 'unavailable') return null;
  var saved = c.client_isolation_enabled, mirror = c.rmac_policy && c.rmac_policy.client_isolation;
  if (typeof saved === 'boolean' && typeof mirror === 'boolean' && saved !== mirror) return null;
  if (typeof saved === 'boolean') return saved;
  return c.client_isolation_available == null && typeof mirror === 'boolean' ? mirror : null;
}
function isolationRow(c, editable) {
  var state = isolationConfig(c), label = '热点客户端互访隔离';
  if (state === null) return sBtn(['orange', 'isolate'], label, '隔离配置不可读或不一致', 'cfg-retry', '重读');
  var note = { verified: '上次规则已核验', pending: '防火墙待同步', partial: '防火墙仅部分生效',
    failed: '防火墙同步失败' }[c.client_isolation_status] || '防火墙未核验';
  var desc = '热点内设备之间的转发规则 · ' + note;
  if (!editable) desc += '。请先恢复随机 MAC 策略';
  return sItem(['indigo', 'isolate'], label, desc, editable ?
    toggle(state, 'data-set="client-iso" aria-label="热点客户端互访隔离"') :
    val(state ? '配置开启' : '配置关闭', 'warn'));
}
function rmacPolicyHtml(c) {
  var rp = rmacPolicyValue(c), title = '随机 MAC 无感继承与槽位回收';
  var iso = isolationRow(c, !!rp);
  if (!rp) return sBtn(['orange', 'rmac'], title, '随机 MAC 策略不可读，请核对配置', 'cfg-retry', '重读') + iso;
  var draft = S.rmacAutoDraft;
  var body = '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">高置信度老设备自动无感继承</div>' +
    '<div class="s">随机 MAC 变化时，匹配分数达标且通过设备归属和冲突检查后，尝试迁移原有规则。请在设备列表核对结果。</div></span>' +
    toggle(draft ? draft.value : rp.auto_inherit, 'id="rmac-auto" data-local="rmac-auto" data-rmac-base="' + rp.auto_inherit + '" aria-label="随机 MAC 自动无感继承"') + '</div>' +
    '<div class="grid2"><label class="field">无感继承置信阈值' + inp('rmac-score', rp.auto_inherit_score, '分', 'type="number" min="65" max="100" step="1"') + '</label>' +
    '<label class="field">短期随机 MAC 离线回收' + inp('rmac-gc', rp.ephemeral_gc_minutes, '分钟', 'type="number" min="5" max="1440" step="1"') + '</label></div>' +
    '<div class="note">离线达到设定时间后，只尝试清理归属明确、无备注和手动规则的过期邻居缓存，保留设备记录。保存后设置才会生效。</div>' +
    '<button class="btn pri press" data-act="rmac-save">保存随机 MAC 策略</button>';
  var summary = rp.auto_inherit ? '已设自动继承 · 匹配阈值 ' + rp.auto_inherit_score + ' 分' : '已设手动合并';
  return sFold('rmacpol', ['green', 'rmac'], title, summary, body, val(rp.auto_inherit ? '自动' : '手动')) + iso;
}
// 继承策略与隔离开关共享持久化，互斥直到读回。只提交发生变化的值。
var rmacSaving = false;
function saveRMACChange(el, isolate) {
  var iso = typeof isolate === 'boolean', rp = rmacPolicyValue(S.cfg);
  var before = isolationConfig(S.cfg);
  if (iso) el.setAttribute('aria-checked', before === null ? 'mixed' : String(before));
  if (rmacSaving || api.syncBusy || api.repairBusy || api.writeInFlight || api.queuedActions) {
    toast('其他设置正在执行，本次未提交', 'warn'); return Promise.resolve(false);
  }
  if (S.cfgError || !rp || iso && before === null) { toast('配置不可读，请重新核对', 'warn'); return Promise.resolve(false); }
  var auto = $('#rmac-auto'), score = $('#rmac-score'), minutes = $('#rmac-gc');
  var draft = S.rmacAutoDraft, values = {}, baseline = {};
  var scoreDraft = score && score.value, timeDraft = minutes && minutes.value;
  if (iso) values.enabled = isolate;
  else {
    var n = fieldNumber(score), m = fieldNumber(minutes);
    if (!auto || !Number.isInteger(n) || n < 65 || n > 100 || !Number.isInteger(m) || m < 5 || m > 1440) {
      toast('匹配阈值应为 65–100，回收时间为 5–1440 分钟，均填整数', 'warn'); return Promise.resolve(false);
    }
    baseline = { auto_inherit: draft ? draft.base : rp.auto_inherit,
      auto_inherit_score: Number(score.defaultValue), ephemeral_gc_minutes: Number(minutes.defaultValue) };
    if (draft && draft.value !== draft.base) values.auto_inherit = draft.value;
    if (n !== baseline.auto_inherit_score) values.auto_inherit_score = n;
    if (m !== baseline.ephemeral_gc_minutes) values.ephemeral_gc_minutes = m;
  }
  var keys = Object.keys(values), gen = api.writeGen, posted = false, result, failure;
  if (!keys.length) { toast('没有需要保存的修改', 'warn'); return Promise.resolve(false); }
  var sync = function (current, accepted) {
    if (iso || !current) return;
    if ('auto_inherit_score' in values) syncNumberDraft(score, scoreDraft, current.auto_inherit_score, accepted);
    if ('ephemeral_gc_minutes' in values) syncNumberDraft(minutes, timeDraft, current.ephemeral_gc_minutes, accepted);
    if (auto && auto.isConnected) {
      var latest = auto.getAttribute('aria-checked') === 'true';
      if (draft || draft !== S.rmacAutoDraft) S.rmacAutoDraft = latest !== current.auto_inherit ? { value: latest, base: current.auto_inherit } : null;
    }
  };
  rmacSaving = true;
  var task = loadConfig().then(function (snap) {
    var live = rmacPolicyValue(snap);
    if (!live || gen !== api.writeGen || api.writeInFlight || S.page !== 'settings' || !backgroundReadsAllowed() ||
        !el.isConnected || !iso && (score.value !== scoreDraft || minutes.value !== timeDraft || draft !== S.rmacAutoDraft)) {
      toast('页面、输入或配置状态已变化，本次未提交', 'warn'); return false;
    }
    if (iso ? isolationConfig(snap) !== before : keys.some(function (k) { return live[k] !== baseline[k]; })) {
      sync(live, false);
      toast('配置已变化，已重读，本次未覆盖', 'warn'); return false;
    }
    posted = true;
    return api.action(iso ? 'client_isolation_set' : 'rmac_policy_set', values)
      .then(function (r) { result = r; }, function (e) { failure = e; })
      .then(function () { return readAfterSettingChange(loadConfig); }).then(function (c) {
        if (!c) { S.cfgError = '其他配置正在修改，请重新读取'; toast('提交后读回未确认，请重新读取配置', 'warn'); return false; }
        var current = rmacPolicyValue(c);
        if (iso) {
          var checked = isolationConfig(c);
          var f = filterFeedback('客户端隔离', result, failure, checked === null ? null : checked === isolate);
          if (f.tone === 'ok' && (!current || c.client_isolation_status !== 'verified')) {
            f.text = '客户端隔离已保存，当前规则待重新核验'; f.tone = 'warn';
          }
          toast(f.text, f.tone);
          return f.tone === 'ok';
        }
        var same = current && keys.every(function (k) { return current[k] === values[k]; });
        sync(current, same);
        var ack = result || failure && failure.body || {}, steps = ack.steps || {};
        if (failure) {
          if (steps.config === 'failed') toast('随机 MAC 策略未保存 · ' + errText(failure), 'err');
          else toast('随机 MAC 策略回执未确认，已重读配置 · ' + errText(failure), 'warn');
        } else if (!same) toast('随机 MAC 策略回读不一致，请核对当前值', 'warn');
        else if (ack.status === 'verified' && steps.config === 'verified') toast('随机 MAC 策略配置已核验，迁移结果请查看设备列表', 'ok');
        else toast('随机 MAC 策略已读回，保存回执未核验', 'warn');
        return Promise.all([loadMacMerge(), loadDevices().catch(function () { return null; })]).then(function () { return !!same; });
      });
  }).catch(function (e) {
    toast((posted ? '提交后状态未确认，请重读配置' : '配置读取失败，未提交') + ' · ' + errText(e), 'warn');
    return false;
  });
  return busyWhile(el, task).then(function (ok) {
    rmacSaving = false;
    if (S.page === 'settings') renderSettings(false);
    return ok;
  });
}
var SET_VAULT = { lastSha: '', lastCount: 0, lastRestored: 0 };
function setDualFlowStats(lv, rs) {
  lv = lv || {}; rs = rs || {};
  var onCnt = S.hotspot.active === false ? 0 : S.devices.filter(function (d) { return d.online; }).length;
  var hsFlows = 0;
  if (S.hotspot.active !== false && onCnt > 0) {
    if (lv.hotspot_flows != null) hsFlows = Math.max(0, Math.round(num(lv.hotspot_flows, 0)));
    else if (rs.hotspot_flows != null) hsFlows = Math.max(0, Math.round(num(rs.hotspot_flows, 0)));
    else {
      Object.keys(S.connCounts || {}).forEach(function (m) {
        var d = devBy(m);
        if (d && d.online) hsFlows += Math.max(0, Math.round(num(S.connCounts[m] && S.connCounts[m].n, 0)));
      });
    }
  }
  var hostFlows = 0;
  if (lv.host_flows != null) hostFlows = Math.max(0, Math.round(num(lv.host_flows, 0)));
  else if (rs.host_flows != null) hostFlows = Math.max(0, Math.round(num(rs.host_flows, 0)));
  else if (S.self && S.self.apps_by_uid && typeof S.self.apps_by_uid === 'object') {
    Object.keys(S.self.apps_by_uid).forEach(function (u) {
      hostFlows += Math.max(0, Math.round(num(S.self.apps_by_uid[u] && S.self.apps_by_uid[u].active_conns, 0)));
    });
  }
  return { hs: hsFlows, host: hostFlows, text: '热点连接 ' + hsFlows + ' · 本机连接 ' + hostFlows };
}
function setDualTempStats(lv, rs) {
  var th = (lv && lv.thermo && typeof lv.thermo === 'object') ? lv.thermo
    : ((window.V6 && V6.thermo && typeof V6.thermo === 'object') ? V6.thermo
    : ((rs && rs.thermo && typeof rs.thermo === 'object') ? rs.thermo : null));
  var bat = th && th.battery && typeof th.battery === 'object' ? th.battery : null;
  var shellAvail = !!(th && (th.shell_temp_available === true || (bat && bat.shell_temp_available === true)));
  var shellC = num(th && (th.shell_temp_c != null ? th.shell_temp_c : (bat && bat.shell_temp_c)), 0);
  var batC = num(th && (th.battery_temp_c != null ? th.battery_temp_c : (bat && bat.temp_c)), 0);
  var effC = num(th && th.temp_c, shellAvail && shellC > 0 ? shellC : batC);
  var spoof = !!(th && (th.battery_spoof_suspected === true || (bat && bat.battery_spoof_suspected === true)));
  if (shellAvail && shellC > 0 && batC > 0) {
    return {
      hasTemp: true,
      shortText: effC.toFixed(1) + '°C',
      label: '机身 ' + shellC.toFixed(1) + '°C · 电池 ' + batC.toFixed(1) + '°C',
      sub: spoof ? '检测到电池锁温特征 · 已切换机身热区真实温度为准' : '机身热区与电池双传感器实时温度',
      cls: effC >= 45 ? 'bad' : (effC >= 42 ? 'warn' : 'ok')
    };
  }
  if (effC > 0 && effC < 95) {
    return {
      hasTemp: true,
      shortText: effC.toFixed(1) + '°C',
      label: effC.toFixed(1) + '°C',
      sub: '设备实时热区与电池温控采样',
      cls: effC >= 45 ? 'bad' : (effC >= 42 ? 'warn' : 'ok')
    };
  }
  return { hasTemp: false, shortText: '待采样', label: '待采样', sub: '温控传感器按需低功耗采样', cls: '' };
}
function setVaultRowsHtml() {
  var vSha = SET_VAULT.lastSha || (window.V6 && V6.vault && V6.vault.last_sha256) || '';
  var vCnt = SET_VAULT.lastCount || (window.V6 && V6.vault && V6.vault.last_file_count) || 0;
  var vRes = SET_VAULT.lastRestored || (window.V6 && V6.vault && V6.vault.last_restored) || 0;
  var expSub = '一键打包设备备注、限速规则、本机防火墙与护航配置 JSON（自动剔除登录凭据）' +
    (vSha ? (' · 摘要 ' + esc(String(vSha).slice(0, 12)) + '…' + (vCnt ? ' (' + vCnt + ' 项)' : '')) : '');
  var impSub = '选择备份 JSON 快照或粘贴内容，校验 SHA256 后原子恢复整机配置' +
    (vRes ? (' · 最近已恢复 ' + vRes + ' 项') : '');
  return '<button type="button" class="row" data-set-vault="export">' + gi('blue', 'box') +
      '<span class="tx"><div class="t">配置保险箱 · 导出全量快照</div><div class="s">' + expSub + '</div></span><span class="hint-a">导出</span></button>' +
    '<button type="button" class="row" data-set-vault="import">' + gi('green', 'refresh') +
      '<span class="tx"><div class="t">配置保险箱 · 恢复整机配置</div><div class="s">' + impSub + '</div></span><span class="hint-a">恢复</span></button>' +
    (SET_VAULT.lastWarning ? '<div class="note warn">' + esc(SET_VAULT.lastWarning) + '</div>' : '') +
    '<input id="set-vault-file" type="file" accept=".json,application/json" hidden>';
}
function slaCaptureRows(sla) {
  var count = function (n) { return Number.isInteger(n) && n >= 0 ? String(n) : '未统计'; };
  var marker = function (b) { return b === true ? '有' : b === false ? '无' : '未知'; };
  var qos = sla.qos_fallback_active, uplink = sla.uplink_unsupported;
  return sItem(['gray', 'refresh'], 'DPI 启动 / 保护记录', '累计启动 · 近 60 秒保护记录，含启动预记',
    val(count(sla.dpid_restart_count) + ' / ' + count(sla.dpid_crash_recent))) +
    sItem(['gray', 'flask'], '能力降级标记', 'QoS 回退 / 上行受限，仅表示标记文件存在',
      val(marker(qos) + ' / ' + marker(uplink), qos === false && uplink === false ? '' : 'warn'));
}
// 设备卡片和统计页共用本文件的访问器。完整设置、诊断和备份界面只在进入时装载。
// 管理器直接读取相对路径，不需要网络、动态代码执行或第二套页面。
var settingsPanelPending = null, settingsPanelError = '', settingsPanelRetry = 0;
function renderSettings(anim1) {
  if (window.HNCSettingsPanel) return window.HNCSettingsPanel.render(anim1);
  if (S.page !== 'settings') return;
  var root = $('#p-settings');
  root.innerHTML = '<div class="wrap" data-settings-placeholder><div class="note" role="status">' +
    (settingsPanelError ? esc(settingsPanelError) : '正在加载设置…') + '</div>' +
    (settingsPanelError ? '<button type="button" class="btn wide" id="settings-script-retry">重新加载设置</button>' : '') + '</div>';
  var retry = $('#settings-script-retry');
  if (retry) retry.onclick = requestSettingsPanel;
}

var hotspotLoader = null;
function quickHotspot() {
  if (window.HNCSettingsPanel) return window.HNCSettingsPanel.openHotspot();
  sheet('<h3>USB 共享与热点性能</h3><div class="note" role="status">正在加载…</div><button class="btn sec wide" data-close>关闭</button>',
    { kind: 'hotspot-loading', onClose: function () { hotspotLoader = null; } });
  hotspotLoader = function (message) {
    hotspotLoader = null;
    if ($('#sheet').dataset.kind !== 'hotspot-loading') return;
    if (message) $('#sheet .note').textContent = message;
    else window.HNCSettingsPanel.openHotspot();
  };
  requestSettingsPanel();
}
function requestSettingsPanel() {
  if (settingsPanelPending || (S.page !== 'settings' && !hotspotLoader) || hncControlBlocked()) return;
  if (window.HNCSettingsPanel) { renderSettings(true); if (S.booted) onEnter('settings'); return; }
  var stub = document.querySelector('script[data-hnc-src^="js/settings_panel.js?"]');
  settingsPanelError = stub ? '' : '设置资源缺失，请刷新页面或检查安装包。';
  if (S.page === 'settings') renderSettings(false);
  if (!stub) { if (hotspotLoader) hotspotLoader(settingsPanelError); return; }
  var script = document.createElement('script'), timer;
  settingsPanelPending = script;
  function finish(message) {
    if (settingsPanelPending !== script) return;
    clearTimeout(timer);
    script.onload = script.onerror = null;
    settingsPanelPending = null;
    settingsPanelError = message;
    if (message) {
      // 移除标签不保证浏览器终止下载。迟到的旧脚本不能重复安装全局监听器。
      script.setAttribute('data-hnc-cancelled', '1');
      script.remove();
    }
    if (hotspotLoader && !hncControlBlocked()) hotspotLoader(message);
    if (S.page !== 'settings' || hncControlBlocked()) return;
    renderSettings(true);
    if (!message && S.booted) onEnter('settings');
  }
  // 浏览器可能把重试合并到尚未结束的旧下载。保留内容版本，重试时另用请求地址。
  var versioned = stub.getAttribute('data-hnc-src');
  script.src = versioned + (settingsPanelRetry ? '&retry=' + settingsPanelRetry : '');
  settingsPanelRetry++;
  script.onerror = function () { finish('设置资源加载失败，请检查连接后重试。'); };
  script.onload = function () { finish(window.HNCSettingsPanel ? '' : '设置资源不完整，请刷新页面。'); };
  timer = setTimeout(function () { finish('设置资源加载超时，请检查连接后重试。'); }, 12000);
  document.head.appendChild(script);
}

/* ── DPI v2: DNS 接管(可选, 默认关) ── */
S.dns = null; S.fpl = null; S.power = null; S.whoami = null;
function loadWhoami() {
  if (KSU) return Promise.resolve();
  var accept = statusReader(null, { duringWrite: true });
  return api.getSafe('/api/whoami', null, null).then(function (r) {
    if (accept('whoamiReadSeq')) S.whoami = r;
  });
}
function loadPower(ref) { return api.getSafe('/api/power', ref ? { refresh: '1' } : null, null).then(function (r) { S.power = r; paintPower(); }); }
function powerSchedule(x) {
  if (x.schedule_available !== true || !Number.isFinite(x.wakeups_per_min)) return '调度数据不可用';
  return '线程调度约 ' + Math.round(x.wakeups_per_min) + ' 次/分';
}
function powerSummary(p) {
  if (!p) return '查看进程 CPU、线程调度和内存';
  if (p.reason_code === 'power_stats_stale') return '样本已过期，请刷新';
  if (p.available !== true || !p.total || p.total.cpu_available !== true || !Number.isFinite(p.total.cpu_pct_5m)) return '等待有效样本';
  return '合计 CPU ' + p.total.cpu_pct_5m.toFixed(2) + '% · ' + powerSchedule(p.total);
}
function powerFold() {
  return sFold('pwr', ['orange', 'cpu'], '守护进程功耗自测', '<span id="pwr-sum">' + esc(powerSummary(S.power)) + '</span>', '<div id="pwr-body"><div class="note">展开后加载进程采样</div></div>');
}
function paintPower() {
  var el = $('#pwr-body'), p = S.power; if (!el) return;
  var sm = $('#pwr-sum'); if (sm) sm.textContent = p ? powerSummary(p) : '采样读取失败';
  var refresh = '<button class="btn sec wide press" style="margin-top:8px" data-act="pwr-refresh">立即刷新采样</button>';
  if (!p) { el.innerHTML = '<div class="note">暂时无法读取进程采样，请重试</div>' + refresh; return; }
  var ps = Array.isArray(p.processes) ? p.processes : [];
  var rows = ps.map(function (x) {
    var ready = (p.available === true || p.reason_code === 'power_stats_pending') && x.alive && x.window_5m_s >= 60 && Number.isFinite(x.cpu_pct_5m);
    var detail = x.alive ? 'RSS ' + (x.rss_kb > 0 ? Math.round(x.rss_kb / 1024) + ' MB' : '—') : '未采集到进程';
    if (ready) detail += ' · ' + x.window_5m_s + ' 秒 · ' + powerSchedule(x);
    return '<div class="row" style="padding:6px 0;min-height:0"><span class="tx"><div class="t">' + esc(x.label || x.name) + '</div><div class="s mono">' + esc(detail) + '</div></span>' + val(ready ? x.cpu_pct_5m.toFixed(2) + '%' : '—', ready ? (x.cpu_pct_5m > 3 ? 'warn' : 'ok') : '') + '</div>';
  }).join('');
  var tips = Array.isArray(p.tips) && p.tips.length ? '<div class="note">' + p.tips.map(esc).join('<br>') + '</div>' : '';
  var note = '单核 CPU 占用和线程调度只能反映进程负载，无法推断整机唤醒或掉电量。';
  if (p.sampled_at) note += ' 最近采样 ' + ago(p.sampled_at) + '。';
  el.innerHTML = '<div class="note">' + esc(note) + '</div>' + rows + tips + refresh;
}
// 设置值、转发器健康和链条读回是三条证据，关闭配置也可能仍有待撤销的规则。
function dnsObservation(r) {
  if (!r || r.ok === false || typeof r.enabled !== 'boolean') return { text: 'DNS 配置未确认', unknown: true };
  var configured = r.enabled ? '已配置开启' : '已配置关闭';
  var detail = r.last_error || (r.failopen && r.failopen.reason) || '';
  var suffix = detail ? ' · ' + (DNS_ST[detail] || detail) : '';
  if (r.cleanup_pending === true) return { text: configured + ' · 旧规则撤销待核验' + suffix };
  if (r.state === 'error' || r.state === 'failopen') return { text: configured + ' · 运行异常' + suffix };
  if (!r.enabled) {
    if (r.state === 'off' && r.active === false && r.rules_verified === true && r.cleanup_pending === false) {
      return { text: '已关闭 · 撤销已核验', verified: true };
    }
    return { text: configured + ' · 规则待核验' + suffix };
  }
  if (r.state === 'yield_tproxy' || r.yield_tproxy) return { text: configured + ' · 已给透明代理让位', pending: true };
  if (r.state === 'waiting_hotspot') return { text: configured + ' · 等待热点开启', pending: true };
  if (r.state === 'active' && r.active === true && r.healthy === true && r.rules_verified === true) {
    return { text: '运行中 · 转发规则已核验', verified: true, active: true };
  }
  return { text: configured + ' · 规则待核验' + suffix };
}
function dnsSumTxt() { return dnsObservation(S.dns).text; }
function dnsToggleHtml() {
  return dnsObservation(S.dns).unknown ? val('待核验', 'warn') :
    toggle(S.dns.enabled === true, 'data-set="dnst" aria-label="DNS 解析接管"');
}
function dnsTakeoverFold() {
  return sFold('dnst', ['blue', 'shield'], 'DNS 解析接管', '<span id="dns-sum">' + esc(dnsSumTxt()) + '</span>', '<div id="dns-body"><div class="note">展开后加载</div></div>',
    '<span id="dns-toggle">' + dnsToggleHtml() + '</span>');
}
function loadDNS() {
  var accept = statusReader();
  return api.get('/api/dns', null, { timeout: 8000 }).then(function (r) {
    if (!r || typeof r.enabled !== 'boolean') throw Error('DNS 设置回包不完整');
    return r;
  }).catch(function (e) { return { ok: false, err: errText(e) }; }).then(function (r) {
    if (!accept('dnsReadSeq')) return null;
    S.dns = r;
    paintDNS();
    return r;
  });
}
function saveDNS(el, params, label) {
  var result, failure;
  var task = api.action('dns_takeover_set', params).then(function (r) { result = r; }, function (e) {
    failure = e; result = e.body || {};
  }).then(function () { return api._q; }).then(loadDNS);
  return busyWhile(el, task).then(function (r) {
    paintDNS();
    var state = dnsObservation(r);
    var saved = result.ok === true || (result.steps && result.steps.config === 'verified');
    var matches = !state.unknown && Object.keys(params).every(function (key) { return String(r[key]) === String(params[key]); });
    if (!saved) {
      toast(label + '提交未确认 · ' + errText(failure), 'err');
    } else if (!matches) {
      toast(label + '配置已保存 · ' + (state.unknown ? '回读失败，请重新读取' : '回读不一致，请核对设置'), 'warn');
    } else if (failure || result.status === 'partial') {
      var reason = state.verified ? (failure ? errText(failure) : '操作未完整执行') : state.text;
      toast(label + '配置已保存 · 运行未确认 · ' + reason, 'warn');
    } else if (result.status === 'pending_sync' || state.pending) {
      toast(label + '配置已保存 · 待同步' + (state.pending ? ' · ' + state.text : ''), 'warn');
    } else {
      toast(label + '配置已保存 · ' + state.text, state.verified ? 'ok' : 'warn');
    }
  });
}
var DNS_ST = {
  selftest: '自检没通过',
  upstream_errors: '上游 DNS 连续出错',
  dnat_path: '转发规则没生效',
  no_upstream: '找不到可用的上游 DNS',
  waiting_hotspot: '热点未开启 · 待机等待热点拉起',
  yield_tproxy: '检测到透明代理（TPROXY），已自动让位防冲突',
  starting: '正在启动自检中',
  idle: '待命就绪'
};
function paintDNS() {
  var el = $('#dns-body'), r = S.dns; if (!el || !r) return;
  el.setAttribute('data-keep', '');
  var sm = $('#dns-sum'); if (sm) sm.textContent = dnsSumTxt();
  var slot = $('#dns-toggle'), tg = $('[data-set="dnst"]');
  if (slot && !(tg && tg.classList.contains('pending'))) slot.innerHTML = dnsToggleHtml();
  var state = dnsObservation(r);
  var retry = '<button class="btn sec wide press" data-act="dns-read">重新读取 DNS 状态</button>';
  if (state.unknown) { el.innerHTML = '<div class="note err">' + esc(r.err || state.text) + '</div>' + retry; return; }
  var st = r.stats || {}, fo = r.failopen || {};
  var stColor = state.verified ? 'var(--badge-ok)' : state.pending ? 'var(--text-2)' : 'var(--badge-warn)';
  var h = '<dl class="kv"><dt>状态</dt><dd style="color:' + stColor + '">' + esc(state.text) +
    (state.pending && r.yield_reason ? ' · ' + esc(r.yield_reason) : '') + '</dd>';
  if (state.active) {
    h += '<dt>上游</dt><dd class="mono">' + esc(r.upstream || '未上报') + (r.upstream_kind ? ' · ' + esc(r.upstream_kind) : '') + '</dd>';
    if (typeof st.queries === 'number') {
      h += '<dt>本次运行</dt><dd>' + num(st.queries) + ' 次查询' +
        (typeof st.cached === 'number' ? ' · 缓存 ' + num(st.cached) : '') +
        (typeof st.blocked === 'number' ? ' · 拦截 ' + num(st.blocked) : '') + '</dd>';
      if (st.queries > 0 && typeof st.p50_ms === 'number' && typeof st.p95_ms === 'number') {
        h += '<dt>耗时</dt><dd class="num">P50 ' + num(st.p50_ms) + ' ms · P95 ' + num(st.p95_ms) + ' ms</dd>';
      }
    }
  }
  if (num(fo.count)) h += '<dt>异常回退</dt><dd>' + num(fo.count) + ' 次' + (fo.last_ts ? ' · 最近 ' + ago(fo.last_ts) : '') + '</dd>';
  h += '</dl>' + retry;
  var td = Array.isArray(r.top_domains_today) ? r.top_domains_today.slice(0, 5) : [];
  if (td.length) h += '<div class="note">今天查询最多：' + td.map(function (x) { return esc(x.name) + ' ×' + num(x.count); }).join('、') + '</div>';
  h += '<div class="note" style="margin:8px 0 -2px">封锁域名的返回方式</div>' + seg('dns-bm', [['nxdomain', '提示域名不存在（推荐）'], ['zero', '返回空地址 0.0.0.0']], r.block_mode || 'nxdomain', 'small') +
    '<div class="note" style="margin-top:4px">默认选「提示域名不存在」可让应用立即停止转圈重试；个别老软件若反复报错可改选「返回空地址 0.0.0.0」。</div>' +
    '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">记录查询日志</div><div class="s">记下每台设备查了哪些域名（只存本机，约 2000 条滚动）</div></span>' + toggle(!!r.log_queries, 'data-set="dnslog" aria-label="记录查询日志"') + '</div>' +
    (r.log_queries ? '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">日志隐私脱敏</div><div class="s">开启后只记主域名、不记录完整子域与解析应答 IP</div></span>' + toggle(!!r.log_redact, 'data-set="dnsredact" aria-label="日志隐私脱敏"') + '</div><button class="btn sec wide press" style="margin:6px 0" data-act="dns-log-open">查看最近 DNS 查询明细</button>' : '') +
    '<div class="note">作用：设备刚查域名时系统就能提前认出应用，按域名封锁也能在第一步直接拦住。<br>接管仅面向热点设备的普通 DNS 请求，私人 DNS 或应用内加密 DNS 可能不可见。服务异常时系统会尝试撤销接管，若仍显示待核验，请检查运行日志。</div>';
  el.innerHTML = h; placeSegs(el);
}
/* ── 识别纠正记录 + 指纹学习 ── */
function fpFold() {
  var n = S.fpl && Array.isArray(S.fpl.user_rules) ? S.fpl.user_rules.length : null;
  return sFold('fpl', ['green', 'flask'], '识别纠正与指纹学习', n == null ? '你纠正过的识别 · HNC 自动学会的加密特征' : n + ' 条纠正 · ' + num((S.fpl.stats || {}).usable) + ' 个可用特征', '<div id="fp-body"><div class="note">展开后加载</div></div>');
}
function loadFP() {
  return api.get('/api/dpi_fp', null, { timeout: 8000 }).then(function (r) { S.fpl = r; }).catch(function (e) { S.fpl = { err: errText(e) }; }).then(paintFP);
}
var FPK_T = { domain: '域名', ip: 'IP', ja4: '特征' };
function paintFP() {
  var el = $('#fp-body'), r = S.fpl; if (!el || !r) return;
  el.setAttribute('data-keep', '');
  if (r.err) { el.innerHTML = '<div class="note err">' + esc(r.err) + '</div>'; return; }
  var ur = Array.isArray(r.user_rules) ? r.user_rules : [], ln = Array.isArray(r.learned) ? r.learned : [], st = r.stats || {};
  var h = '<div class="note" style="margin-bottom:-2px">你纠正过的（' + ur.length + '）</div>' + (ur.length ? '<div class="dbox">' + ur.map(function (x) {
    return '<div class="row2"><span class="k" style="color:var(--text-1);min-width:0;overflow-wrap:anywhere"><span class="badge b-acc">' + (FPK_T[x.kind] || esc(x.kind)) + '</span> <span class="mono">' + esc(x.kind === 'ja4' ? String(x.value).slice(0, 18) + '…' : x.value) + '</span> → ' + esc(x.app_name || x.app_id) + (x.expires ? ' <span class="note">· ' + Math.max(0, Math.ceil((num(x.expires) - Date.now() / 1000) / 86400)) + ' 天后过期</span>' : '') + '</span><button class="linkish danger" data-fpdel="' + esc(x.id) + '">撤销</button></div>';
  }).join('') + '</div>' + (ur.length > 1 ? '<button class="linkish danger" data-fpdel="__all" style="justify-self:start">全部撤销</button>' : '') : '<div class="note">还没有。在设备卡「实时连接 → 点一条连接 → 纠正识别」里添加。</div>');
  var use = ln.filter(function (x) { return x.usable; });
  h += '<div class="note" style="margin-bottom:-2px">自动学会的特征（' + use.length + ' 个可用 / 共 ' + ln.length + ' 个观察中）</div>' +
    (use.length ? '<div class="dbox">' + use.slice(0, 12).map(function (x) {
      return '<div class="row2"><span class="k" style="color:var(--text-1)">' + esc(x.name || x.app_id) + ' <span class="note mono">' + esc(String(x.ja4).slice(0, 10)) + ' · ' + esc(x.port_class || '') + (x.qtp ? ' · ' + esc(String(x.qtp).replace(/^qtp1_/, '').slice(0, 8)) : '') + '</span></span><span class="v">' + pct100(x.purity) + '% · ' + num(x.devices) + ' 台</span></div>';
    }).join('') + '</div>' : '<div class="note">还在学习：同一个连接特征在 ≥2 台设备上见过 20 次以上、且 90% 都属于同一个应用后才会启用。</div>') +
    '<div class="note">累计观察 ' + num(st.flows_seen) + ' 条连接 · 靠特征认出 ' + num(st.flows_attributed_by_fp) + ' 条。加密特征只在看不到域名（如直连 IP）时辅助兜底，不会覆盖规则库。</div>';
  el.innerHTML = h;
  var sw = $('[data-foldkey="fpl"] .s'); if (sw) sw.textContent = ur.length + ' 条纠正 · ' + use.length + ' 个可用特征';
}
/* ── 识别自评(只用这台手机自己的流量当标准答案) ── */
S.eval = null; S.evalDays = 1;
function evalReadError(r) {
  if (r.err || r.ok === false || typeof r.enabled !== 'boolean') return r.err || r.detail || r.error || '识别自评暂不可用';
  return '';
}
function evalHistoryState(info, count) {
  var state = info.history_status;
  if (state === undefined) return num(count) > 0 ? 'available' : 'empty';
  if (state === 'empty') return state;
  return (state === 'available' || state === 'partial') && Number.isInteger(count) && count > 0 ? state : 'unavailable';
}
function evalHistoryReason(info) {
  var msg = { read_failed: '读取失败', invalid_record: '存在无效记录', too_large: '文件过大',
    changed: '读取期间文件有变化', limit_reached: '达到读取上限' }[info.history_reason];
  return typeof msg === 'string' ? '（' + msg + '）' : '';
}
function evalSumTxt() {
  var r = S.eval; if (!r) return '用这台手机自己的流量当标准答案，看 HNC 认得准不准';
  if (evalReadError(r)) return '识别自评暂不可用 · 请刷新';
  if (!r.enabled) return '未开启本机流量归因 · 开启后才会采集样本并自评';
  var state = evalHistoryState(r, r.samples);
  if (state === 'unavailable') return '评估样本不可用 · 请刷新';
  if (state === 'empty') return '已开启 · 所选时段暂无评估样本';
  var m = (r.methods || {}).combined || {};
  return (state === 'partial' ? '部分记录 · ' : '') + num(r.samples) + ' 条样本 · 综合覆盖 ' + evalCoverage(m) + ' · 准确 ' + evalAcc(m);
}
function evalFold() {
  return sFold('deval', ['blue', 'gauge'], '识别自评', '<span id="eval-sum">' + esc(evalSumTxt()) + '</span>',
    '<div id="eval-body"><div class="note">展开后加载</div></div>');
}
var evalReqSeq = 0;
function loadEval(days, refresh) {
  var seq = ++evalReqSeq, d = days || S.evalDays || 1, q = { days: d };
  if (refresh) q.refresh = 1;   // 展开 / 切换范围用 10 分钟缓存, 只有「刷新」按钮才强制重算
  return api.get('/api/dpi_eval', q, { timeout: 12000 }).then(function (r) { if (seq === evalReqSeq) S.eval = r || { ok: false }; })
    .catch(function (e) { if (seq === evalReqSeq) S.eval = { ok: false, err: errText(e) }; }).then(function () { if (seq === evalReqSeq) paintEval(); });
}
// 一批文件清理的回执和重新采样后的读数互不替代。即使重读为空，部分失败仍保留提示。
function evalClearResult(reply, err) {
  var r = reply || (err && err.body) || {}, steps = r.steps || {};
  if (!err && r.ok === true && r.status === 'verified' && steps.data === 'verified' && steps.run === 'verified' && steps.cache === 'verified') {
    S.evalClearNotice = '';
    toast('已清理本批样本，继续采集时可能产生新记录');
  } else {
    var msg = r.status === 'partial' ? '上次清理仅部分完成' : r.status === 'failed' ? '上次清理未完成' :
      err ? '上次清理结果未确认' : '上次清理结果未核验';
    if (err && typeof r.detail === 'string' && r.detail) msg += ' · ' + r.detail.slice(0, 120);
    else if (err && !r.status) msg += ' · ' + errText(err).slice(0, 100);
    S.evalClearNotice = msg;
    toast(msg, err ? 'err' : 'warn');
  }
  return loadEval(S.evalDays, true);
}
function clearEvalSamples(btn) {
  if (S.evalClearing) return Promise.resolve();
  S.evalClearing = true;
  return confirmSheet('清除识别自评的样本？', '清除本机标签样本、前台记录和自评结果。不影响识别和限速。若采集仍开启，之后会产生新记录。', '清除').then(function (ok) {
    if (!ok) return;
    ++evalReqSeq;
    var result = api.action('dpi_eval_clear').then(function (r) { return evalClearResult(r); },
      function (e) { return evalClearResult(null, e); });
    return busyWhile(btn, result);
  }).then(function () { S.evalClearing = false; }, function (e) { S.evalClearing = false; toast(errText(e), 'err'); });
}
/* 准确率: 没有可判对错的样本(全是系统应用等无标准答案的)时显示「—」而不是 0% */
function evalAcc(m) {
  return m && !m.accuracy_na && m.judged > 0 && Number.isFinite(m.accuracy) && m.accuracy >= 0 && m.accuracy <= 1 ? pct100(m.accuracy) + '%' : '—';
}
function evalCoverage(m) {
  return m && m.samples > 0 && Number.isFinite(m.coverage) && m.coverage >= 0 && m.coverage <= 1 ? pct100(m.coverage) + '%' : '—';
}
var EVAL_M = [['rule', '规则库'], ['fp', '加密特征'], ['owner', 'IP 归属']];

function lanSelfConsistencyHtml(r) {
  var lc = r && r.lan_self_consistency;
  if (!lc) return '';
  var measured = function (count, rate) {
    return count > 0 && Number.isFinite(rate) && rate >= 0 && rate <= 1 ? (rate * 100).toFixed(1) + '%' : '暂无样本';
  };
  var conflict = measured(lc.checked_ips, lc.cm_conflict_rate);
  var parity = measured(lc.paired_dual_stack, lc.he_v4v6_parity);
  var alerts = lc.active_escape_alerts;
  return '<div class="dbox" style="margin:8px 0"><div class="note" style="margin:0 0 6px;font-weight:600;color:var(--text-1)">热点接入设备识别与双栈一致性自检</div>' +
    '<div class="row2"><span class="k">域名解析与加密握手不一致率</span><span class="v num">' + conflict + '</span></div>' +
    '<div class="row2"><span class="k">IPv4 与 IPv6 双路识别一致率</span><span class="v num">' + parity + '</span></div>' +
    '<div class="row2"><span class="k">IPv6 旁路告警</span><span class="v num">' +
      (Number.isInteger(alerts) && alerts >= 0 ? alerts > 0 ? alerts + ' 台异常' : '暂无告警' : '未上报') + '</span></div></div>';
}
// 前台切换读的是独立的 24 小时记录，标签历史为空或读取失败时仍可能有数据。
function evalForegroundHtml(fg) {
  if (!fg) return '';
  var state = evalHistoryState(fg, fg.history_status === undefined && fg.source === 'none' ? 0 : fg.switches_24h);
  var partial = state === 'partial', text;
  if (state === 'unavailable') text = '前台切换记录不可用' + evalHistoryReason(fg) + '，请刷新。';
  else if (state === 'empty') text = '近 24 小时暂无前台切换记录。';
  else {
    text = (partial ? '前台记录不完整' + evalHistoryReason(fg) + '，近 24 小时已读切换 ' : '近 24 小时切换 ') + num(fg.switches_24h) + ' 次';
    if (fg.last_pkg) text += (partial ? ' · 最后读到 ' : ' · 最近 ') + esc(fg.last_pkg) + (fg.last_ts ? '（' + ago(fg.last_ts) + '）' : '');
    if (fg.source && fg.source !== 'none') text += ' · 来源 ' + esc(fg.source);
  }
  return '<div class="note" style="margin-bottom:-2px">本机前台切换记录（辅助校验识别准确度）</div>' +
    '<div class="note' + (partial || state === 'unavailable' ? ' warn' : '') + '">' + text + '</div>';
}
function paintEval() {
  var el = $('#eval-body'), r = S.eval; if (!el || !r) return;
  el.setAttribute('data-keep', '');
  var sm = $('#eval-sum'); if (sm) sm.textContent = evalSumTxt();
  var notice = S.evalClearNotice ? '<div class="note warn">' + esc(S.evalClearNotice) + '</div>' : '';
  var error = evalReadError(r);
  if (error) {
    el.innerHTML = notice + '<div class="note err">' + esc(error) + '</div><button class="btn sec press" data-act="eval-refresh">刷新</button>';
    return;
  }
  if (!r.enabled) {
    el.innerHTML = notice + '<div class="note">「识别自评」用这台手机自己的联网记录做标准答案：系统一边记录每次联网实际是哪个本机 App 发起的，一边检验识别规则有没有猜对。</div>' +
      '<div class="note warn">当前尚未开启本机联网学习，因此还没有对比样本。</div>' +
      '<div class="btns"><button class="btn pri press" data-act="eval-enable">去开启</button></div>' +
      '<div class="note">只用这台手机自己的流量，样本仅在本地保存 7 天，绝不上传。</div>' + lanSelfConsistencyHtml(r);
    return;
  }
  var m = r.methods || {}, comb = m.combined || {};
  var h = notice + lanSelfConsistencyHtml(r) + '<div class="note" style="margin-bottom:-2px">自测统计时间范围</div>' + seg('eval-days', [[1, '24 小时'], [7, '7 天']], r.days || S.evalDays, 'small');
  var state = evalHistoryState(r, r.samples);
  if (r.capped) h += '<div class="note warn">记录达到单日上限，部分样本可能未采集。</div>';
  if (state === 'unavailable' || state === 'empty') {
    h += state === 'unavailable' ? '<div class="note warn">评估样本不可用' + evalHistoryReason(r) + '，请刷新。</div>' :
      '<div class="note">所选时段暂无评估样本，请在有网络活动后重新采样。</div>';
    el.innerHTML = h + evalForegroundHtml(r.fg_truth) + evalFootHtml(); placeSegs(el); return;
  }
  if (state === 'partial') h += '<div class="note warn">以下统计仅基于已读样本，数据不完整' + evalHistoryReason(r) + '。</div>';
  // 顶部四个数字
  h += '<div class="eval-nums">' +
    '<div class="en"><b class="num">' + num(r.samples) + '</b><span>样本</span></div>' +
    '<div class="en"><b class="num">' + evalCoverage(comb) + '</b><span>覆盖率</span></div>' +
    '<div class="en"><b class="num">' + (evalAcc(comb) === '—' ? '—' : pct100(comb.accuracy) + '<i>%</i>') + '</b><span>准确率</span></div>' +
    '<div class="en"><b class="num">' + num(r.apps) + '</b><span>涉及应用</span></div></div>' +
    '<div class="note">覆盖率＝这些连接里成功认出应用的比例；准确率＝认出来的结果里完全认对的比例。（综合优先级：手动纠正 &gt; 规则库 &gt; 加密特征）</div>';
  // 各方法一行
  h += '<dl class="kv">';
  EVAL_M.forEach(function (x) {
    var mm = m[x[0]] || {};
    h += '<dt>' + x[1] + '</dt><dd class="num">覆盖 ' + evalCoverage(mm) + ' · 准确 ' + evalAcc(mm) + ' <span class="note">(' + num(mm.predicted) + '/' + num(mm.samples) + (mm.judged != null && !mm.accuracy_na ? ' · 可判 ' + num(mm.judged) : '') + ')</span></dd>';
  });
  h += '</dl>';
  // QUIC 样本特征对比
  var qq = r.quic || {};
  if (num(qq.samples) > 0) {
    var qw = qq.fp_with_qtp || {}, qj = qq.fp_ja4_only || {};
    h += '<div class="note">QUIC 加密流量特征覆盖 ' + evalCoverage(qw) + ' · 准确 ' + evalAcc(qw) + '（基础特征：覆盖 ' + evalCoverage(qj) + ' · 准确 ' + evalAcc(qj) + '）· 共 ' + num(qq.samples) + ' 条样本</div>';
  }
  // 应用打开瞬间特征学习
  var su = r.startup;
  if (su) {
    h += '<div class="note" style="margin-bottom:-2px">应用启动特征学习（后台静默观察，不影响现有识别）</div><div class="note">已掌握 ' + num(su.apps_learned) + ' 个应用' +
      (num(su.days) >= 2 ? ' · 切换识别率 ' + pct100(su.switch_rate) + '% · 准确率 ' + pct100(su.event_accuracy) + '%' + (num(su.switches) ? '（' + num(su.switch_hit) + '/' + num(su.switches) + ' 次切换）' : '') : ' · ' + esc(su.note || '')) +
      '</div><button class="linkish" data-act="startup-list" style="justify-self:start">' + (S.startupOpen ? '收起已掌握的应用' : '查看已掌握的应用') + '</button><div id="startup-list">' + (S.startupOpen ? startupListHtml() : '') + '</div>';
  }
  // 新应用自动发现准确度
  var dv = r.discover;
  if (dv && num(dv.samples) > 0) {
    h += '<div class="note" style="margin-bottom:-2px">新应用自动归类准确度（后台统计评估）</div><div class="note">归类准确度 ' + pct100(dv.purity) + '% · 归拢完整度 ' + pct100(dv.completeness) + '%（共 ' + num(dv.groups) + ' 组' + (num(dv.hubs) ? ' · 公共共用域名 ' + num(dv.hubs) + ' 个' : '') + '）</div>';
    var dvs = Array.isArray(dv.variants) ? dv.variants : [];
    if (dvs.length > 1) {
      h += '<div class="note">不同分档对比：' + dvs.map(function (v) { return esc(v.label) + ' ' + pct100(v.purity) + '%/' + pct100(v.completeness) + '%（' + num(v.groups) + ' 组）'; }).join(' · ') + '</div>';
    }
  }
  // 按流量特征猜应用类别
  var fc = r.flow_cls;
  if (fc) {
    // 训练不足时后端保留今日样本数但不生成类别，准确率仍是 Go 零值。
    var measured = num(fc.samples) > 0 && num(fc.classes) > 0;
    var model = evalAcc({ judged: measured ? fc.samples : 0, accuracy: fc.model_acc });
    var manual = evalAcc({ judged: measured ? fc.manual_samples : 0, accuracy: fc.manual_acc });
    h += '<div class="note">按流量特征猜应用类别 · 仅供评估<br>' +
      (measured ? '智能模型 ' + model + ' · 固定规则 ' + manual + '（今日 ' + num(fc.samples) + ' 条样本 · ' + num(fc.classes) + ' 类）' +
        (manual === '—' ? ' · 固定规则暂无可比结果' : '') : esc(fc.note || '样本不足，暂无准确率')) + '</div>';
  }
  if (r.note) h += '<div class="note">' + esc(r.note) + '</div>';
  // 最常认错 / 最常认不出
  var tw = Array.isArray(r.top_wrong) ? r.top_wrong.slice(0, 5) : [];
  if (tw.length) {
    h += '<div class="note" style="margin-bottom:-2px">最常认错</div><div class="dbox">' + tw.map(function (x) {
      return '<div class="row2"><span class="k" style="min-width:0;overflow-wrap:anywhere">' + esc(x.name || x.truth) + ' <span class="note">→ 认成 ' + esc(x.pred_name || x.pred) + '</span></span><span class="v num" style="white-space:nowrap">' + num(x.n) + ' 次</span></div>';
    }).join('') + '</div>';
  }
  var tu = Array.isArray(r.top_unknown) ? r.top_unknown.slice(0, 5) : [];
  if (tu.length) {
    h += '<div class="note" style="margin-bottom:-2px">最常认不出</div><div class="dbox">' + tu.map(function (x) {
      var snis = Array.isArray(x.snis) ? x.snis.slice(0, 3) : [];
      return '<div class="row2"><span class="k" style="min-width:0;overflow-wrap:anywhere">' + esc(x.name || x.truth) + (snis.length ? '<div class="note mono" style="white-space:normal;overflow-wrap:anywhere;font-size:11px">' + esc(snis.join(' · ')) + '</div>' : '') + '</span><span class="v num" style="white-space:nowrap">' + num(x.n) + ' 次</span></div>';
    }).join('') + '</div>';
  }
  h += evalForegroundHtml(r.fg_truth) + evalFootHtml();
  el.innerHTML = h; placeSegs(el);
}
/* 前台应用判断模式(智能防抖 / 灵敏实时) + 近 24 小时对比 */
S.fgcmp = null;
function fgEngineSumTxt() {
  var r = S.fgcmp; if (!r || r.err) return '智能防抖（推荐） · 自动过滤后台消息与更新干扰，显示不乱跳';
  return (r.engine === 'classic' ? '当前：灵敏实时（经典）' : '当前：智能防抖（推荐）') + (num(r.rounds) ? ' · 近 24 小时两种模式一致率 ' + num(r.agree_pct) + '%' : '');
}
function fgEngineFold() {
  return sFold('fgeng', ['purple', 'gauge'], '前台应用判断模式', '<span id="fgeng-sum">' + esc(fgEngineSumTxt()) + '</span>', '<div id="fgeng-body"><div class="note">展开后加载</div></div>');
}
function loadFgEngine() {
  var accept = statusReader();
  return api.get('/api/fg_compare', { days: 1 }, { timeout: 8000 }).catch(function (e) {
    return { err: errText(e) };
  }).then(function (r) {
    if (!accept('fgCompareReadSeq')) return;
    S.fgcmp = r;
    paintFgEngine();
  });
}
function paintFgEngine() {
  var el = $('#fgeng-body'), r = S.fgcmp; if (!el || !r) return;
  el.setAttribute('data-keep', '');
  var sm = $('#fgeng-sum'); if (sm) sm.textContent = fgEngineSumTxt();
  if (r.err) { el.innerHTML = '<div class="note err">' + esc(r.err) + '（后端可能还不支持）</div>'; return; }
  var c = r.classic || {}, hm = r.hmm || {};
  el.innerHTML = seg('fg-engine', [['hmm', '智能防抖（推荐）'], ['classic', '灵敏实时（经典）']], r.engine || 'hmm', 'small') +
    '<div class="note" style="margin-top:6px"><b>智能防抖（默认推荐）</b>：结合应用类型与使用连贯性，自动过滤微信后台收消息、网盘同步、应用商店静默更新引起的偶发流量尖峰；看长视频分段缓冲、或边打语音边逛其他应用时也不会乱跳，设备卡「正在用」与前台时间线更干净准确。<br><b>灵敏实时（经典）</b>：只看最近十来秒谁流量猛就立刻切换显示，换应用瞬间反应更激进，适合紧盯设备瞬时联网动作的抓包排障，但容易被后台推送和预加载短暂抢走焦点。</div>' +
    (num(r.rounds) ? '<div class="note">近 24 小时实测对比：智能防抖每小时切换 ' + num(hm.switches_per_hour) + ' 次（不足半分钟的短暂闪跳 ' + num(hm.short_segments) + ' 次）；灵敏实时每小时切换 ' + num(c.switches_per_hour) + ' 次（短暂闪跳 ' + num(c.short_segments) + ' 次），两种模式在 ' + num(r.agree_pct) + '% 的时间判断一致。</div>'
      : '<div class="note">近 24 小时还没有热点设备的联网流量，暂无实测对比数据。</div>') +
    '<div class="note">这里只影响设备卡片「正在用什么」的显示和前台时间线，完全不影响总流量统计、按应用限速和每日使用时长限制。</div>';
  placeSegs(el);
}
/* 我的规则包(导出 / 导入 / 清除已导入) */
S.rpack = null; S.rpackRep = null;
function rulepackSumTxt() {
  var r = S.rpack; if (!r || r.err) return '把这台手机学到的和你自己加的识别规则打包备份 / 分享';
  var ex = r.exportable || {}, im = r.imported || {};
  return '可导出 ' + num(ex.domain_rules) + ' 条域名规则 · ' + num(ex.fingerprints) + ' 个特征 · ' + num(ex.startup) + ' 个启动特征' + (num(im.domain_rules) + num(im.fingerprints) + num(im.startup) ? ' · 已导入 ' + num(im.suffixes) + ' 个域名' : '');
}
function rulepackFold() {
  return sFold('rpack', ['green', 'down'], '我的规则包', '<span id="rpack-sum">' + esc(rulepackSumTxt()) + '</span>', '<div id="rpack-body"><div class="note">展开后加载</div></div>');
}
function loadRulepack() {
  return api.get('/api/dpi_rulepack', { summary: 1 }, { timeout: 10000 }).then(function (r) { S.rpack = r; }).catch(function (e) { S.rpack = { err: errText(e) }; }).then(paintRulepack);
}
var RPK_SKIP = { conflict: '和本机规则冲突', already_local: '本机已有', public_suffix: '公共后缀', shared_apex: '共享基础设施', bad_suffix: '域名不合法', bad_id: 'id 不合法', bad_category: '类别本机没有', bad_attach: '挂靠目标不合法', bad_ja4: '特征不合法', bad_qtp: 'QUIC 参数特征不合法', bad_port: '端口类不合法', bad_alpn: 'ALPN 不合法', bad_value: '数值不合法', bad_token: '启动特征不合法', too_few_tokens: '启动特征太少', bad_entry: '格式不对' };
function rulepackRepHtml(rep) {
  if (!rep) return '';
  if (rep.err) return '<div class="note err">' + esc(rep.err) + '</div>';
  var a = rep.added || {}, m = rep.merged || {}, u = rep.unchanged || {}, sk = rep.skipped || {};
  var skl = Object.keys(sk).filter(function (k) { return num(sk[k]); }).map(function (k) { return (RPK_SKIP[k] || k) + ' ' + num(sk[k]); });
  return '<div class="note">导入完成：新增 ' + num(a.suffixes) + ' 个域名（' + num(a.domain_rules) + ' 条规则）· ' + num(a.fingerprints) + ' 个特征 · ' + num(a.startup) + ' 个启动特征' +
    (num(m.suffixes) + num(m.fingerprints) + num(m.startup) ? '；合并 ' + num(m.suffixes) + ' 个域名 · ' + num(m.fingerprints) + ' 个特征 · ' + num(m.startup) + ' 个启动特征' : '') +
    (num(u.suffixes) + num(u.fingerprints) + num(u.startup) ? '；已有未变 ' + num(u.suffixes + u.fingerprints + u.startup) + ' 条' : '') + '</div>' +
    (skl.length ? '<div class="note warn">跳过：' + esc(skl.join('、')) + '</div>' : '') +
    (Array.isArray(rep.conflicts) && rep.conflicts.length ? '<div class="note mono" style="font-size:11px;overflow-wrap:anywhere">' + esc(rep.conflicts.slice(0, 5).join(' · ')) + '</div>' : '');
}
function paintRulepack() {
  var el = $('#rpack-body'), r = S.rpack; if (!el || !r) return;
  el.setAttribute('data-keep', '');
  var sm = $('#rpack-sum'); if (sm) sm.textContent = rulepackSumTxt();
  if (r.err) { el.innerHTML = '<div class="note err">' + esc(r.err) + '（后端可能还不支持规则包）</div>'; return; }
  var src = r.sources || {}, ex = r.exportable || {}, im = r.imported || {}, uc = src.user_corrections || {};
  var pr = function (x) { return num((x || {}).rules); };
  var h = '<div class="note">可导出：域名规则 ' + num(ex.domain_rules) + ' 条（自动扩展 ' + pr(src.auto_expanded) + ' / 晋升 ' + pr(src.auto_promoted) + ' / 自定义 ' + pr(src.user_custom) + ' / 纠正 ' + num(uc.domain) + '）· 加密特征 ' + num(ex.fingerprints) + ' 条 · 启动特征 ' + num(ex.startup) + ' 个应用</div>' +
    '<div class="row" style="padding:4px 0;min-height:0"><span class="box" style="flex:1"><input id="rpack-note" maxlength="60" placeholder="备注（可空，例如「家里的手机」）"></span></div>' +
    '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">包含已导入的</div><div class="s">已导入 ' + num(im.suffixes) + ' 个域名 · ' + num(im.fingerprints) + ' 个特征 · ' + num(im.startup) + ' 个启动特征（别人给你的）</div></span>' + toggle(false, 'id="rpack-inc" data-local="rpack-inc" aria-label="包含已导入的"') + '</div>' +
    '<div class="btns"><button class="btn pri press" data-act="rpack-export">导出</button></div>' +
    '<div class="note" style="margin-bottom:-2px">导入</div>' +
    '<div class="row" style="padding:4px 0;min-height:0"><input id="rpack-file" type="file" accept=".json,application/json" style="flex:1;min-width:0"></div>' +
    '<textarea id="rpack-text" rows="3" placeholder="或者把规则包 JSON 粘贴到这里" style="width:100%;box-sizing:border-box;font-size:12px"></textarea>' +
    '<div class="btns"><button class="btn sec press" data-act="rpack-import">导入</button>' +
    (num(im.domain_rules) + num(im.fingerprints) + num(im.startup) ? '<button class="btn sec danger press" data-act="rpack-clear">清除已导入</button>' : '') + '</div>' +
    '<div id="rpack-rep">' + rulepackRepHtml(S.rpackRep) + '</div>' +
    '<div class="note">只包含这台手机自己学到的和你自己加的规则，不含模块自带规则，也不含任何设备的 MAC / IP。导入的规则只用来给流量贴应用标签；和本机规则冲突的条目会被跳过。</div>';
  el.innerHTML = h;
}
function rulepackExport(btn) {
  var note = ($('#rpack-note') || {}).value || '', inc = $('#rpack-inc');
  var p = { note: note.trim() }; if (inc && inc.getAttribute('aria-checked') === 'true') p.include_imported = '1';
  btn.disabled = true;
  return api.action('dpi_rulepack_export', p, { timeout: 20000, maxTime: 18 }).then(function (r) {
    var d = detailJSON(r), name = String(d.name || '');
    if (!/^[A-Za-z0-9._-]+$/.test(name)) { toast('规则包已生成'); return; }
    if (KSU) return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + name) + ' /sdcard/Download/ && echo ok').then(function () { toast('规则包已存到 /sdcard/Download/' + name); });
    downloadExport(name, '/api/exports/' + encodeURIComponent(name)); toast('规则包已生成 · ' + name);
  }).catch(function (e) { toast(errText(e), 'err'); }).then(function () { btn.disabled = false; });
}
function rulepackImport(btn) {
  var f = $('#rpack-file'), ta = $('#rpack-text');
  var readTxt = (f && f.files && f.files[0]) ? new Promise(function (ok, no) {
    var fr = new FileReader(); fr.onload = function () { ok(String(fr.result || '')); }; fr.onerror = function () { no(new Error('读取文件失败')); }; fr.readAsText(f.files[0]);
  }) : Promise.resolve(ta ? ta.value : '');
  btn.disabled = true;
  return readTxt.then(function (txt) {
    txt = String(txt || '').trim();
    if (!txt) throw new Error('先选择规则包文件，或把 JSON 粘贴进来');
    var o; try { o = JSON.parse(txt); } catch (e) { throw new Error('JSON 格式错误：' + e.message); }
    if (!o || o.format !== 'hnc-rulepack') throw new Error('这不是 HNC 规则包');
    if (txt.length > 1200 * 1024) throw new Error('规则包超过 1.2 MB');
    return api.post('/api/dpi_rulepack', { pack: txt }, { timeout: 30000, maxTime: 28 });
  }).then(function (rep) {
    if (rep && rep.ok === false) throw new Error(rep.error || '导入失败');
    S.rpackRep = rep; toast('规则包已导入'); return loadRulepack();
  }).catch(function (e) { S.rpackRep = { err: errText(e) }; var rp = $('#rpack-rep'); if (rp) rp.innerHTML = rulepackRepHtml(S.rpackRep); toast(errText(e), 'err'); })
    .then(function () { btn.disabled = false; });
}
/* 已掌握的应用启动特征列表(/api/dpi_startup) */
S.startup = null; S.startupOpen = false;
function startupListHtml() {
  var r = S.startup; if (!r) return '<div class="note">加载中…</div>';
  if (r.err) return '<div class="note err">' + esc(r.err) + '</div>';
  var ln = (Array.isArray(r.learned) ? r.learned : []).filter(function (x) { return x.usable; });
  if (!ln.length) return '<div class="note">还没有掌握的应用：同一个应用正常冷启动 3 次以上、且每次都连到 2 个以上它专属的域名后会自动掌握。</div>';
  return '<div class="dbox">' + ln.slice(0, 20).map(function (x) {
    return '<div class="row2"><span class="k" style="min-width:0;overflow-wrap:anywhere">' + esc(x.name || x.app_id) + '</span><span class="v num" style="white-space:nowrap">启动 ' + num(Math.round(num(x.starts))) + ' 次 · 特征 ' + num(x.feat) + ' 个</span></div>';
  }).join('') + '</div><div class="note">累计识别事件 ' + num((r.stats || {}).events_total) + ' 次（热点设备上认出的「打开了某应用」）</div>';
}
function toggleStartupList() {
  S.startupOpen = !S.startupOpen;
  var el = $('#startup-list'), b = $('[data-act="startup-list"]');
  if (b) b.textContent = S.startupOpen ? '收起已掌握的应用' : '查看已掌握的应用';
  if (!el) return Promise.resolve();
  if (!S.startupOpen) { el.innerHTML = ''; return Promise.resolve(); }
  el.innerHTML = startupListHtml();
  return api.get('/api/dpi_startup', null, { timeout: 8000 }).then(function (r) { S.startup = r; }).catch(function (e) { S.startup = { err: errText(e) }; })
    .then(function () { var e2 = $('#startup-list'); if (e2 && S.startupOpen) e2.innerHTML = startupListHtml(); });
}
function evalFootHtml() {
  return '<div class="note">只用这台手机自己的联网记录做对比，数据仅存本机 7 天，绝不上传。积累足够记录后，点「立即更新学习模型」即可把新学到的应用特征同步给热点识别使用。</div>' +
    '<div class="btns" style="flex-wrap:wrap">' +
      '<button class="btn pri press" data-act="dpi-distill-now">立即更新学习模型</button>' +
      '<button class="btn sec press" data-act="go-self-studio">识别学习中心</button>' +
      '<button class="btn sec press" data-act="eval-refresh">刷新</button>' +
      '<button class="btn sec danger press" data-act="eval-clear">清除样本</button>' +
    '</div>';
}
function loadLog() {
  var el = $('#logv'); if (!el) return;
  api.get('/api/logs', { file: S.logFile === 'combined' ? 'combined' : S.logFile + '.log', tail: 300 }, { timeout: 10000 }).then(function (r) {
    S.logText = r.content || ''; el.setAttribute('data-keep', '');
    var lines = S.logText.split('\n').filter(Boolean).slice(-300);
    el.innerHTML = lines.length ? lines.map(function (ln) { var c = /\b(ERR|ERROR|FAIL|FATAL|panic)\b|失败|错误/i.test(ln) ? 'E' : /\bWARN|WARNING\b|警告/i.test(ln) ? 'W' : 'I'; return '<div class="' + c + '">' + esc(ln) + '</div>'; }).join('') : '<div class="t">(空)</div>';
    el.scrollTop = el.scrollHeight;
  }).catch(function (e) { el.innerHTML = '<div class="E">' + esc(errText(e)) + '</div>'; });
}
function loadTokens() {
  var el = $('#tokens-list'); if (!el) return;
  api.get('/api/tokens').then(function (r) {
    var t = r.tokens || [];
    el.className = ''; el.setAttribute('data-keep', '');
    el.innerHTML = t.length ? t.map(function (x) {
      return '<div class="row" style="padding:8px 0;min-height:0"><span class="tx"><div class="t">' + esc(x.label || '未命名设备') + '</div><div class="s mono">' + esc(x.ip_hint || '') + ' · ' + (x.last_seen ? new Date(x.last_seen * 1000).toLocaleString() : '从未使用') + ' · ' + esc(String(x.token_id || '').slice(0, 8)) + '</div></span>' +
        (IS_LOCAL ? '<button class="hint-a danger" data-revoke="' + esc(x.token_id) + '" data-label="' + esc(x.label || '未命名设备') + '">撤销</button>' : '') + '</div>';
    }).join('') : '<div class="note">还没有已授权的设备</div>';
  }).catch(function (e) { el.className = 'note err'; el.textContent = errText(e); });
}
var pairT = 0;
function pairNew() {
  return api.action('pair_new').then(function (r) {
    var d = detailJSON(r); if (!d.pin) throw new Error('没有拿到配对码');
    var left = num(d.valid_sec, 120), pin = String(d.pin), url = remoteUrl(), link = url ? url + '/pair?prefill=' + encodeURIComponent(pin) : '';
    sheet('<h3>配对码</h3><div class="sub">在新设备的浏览器里打开访问地址，输入这个配对码</div><div class="code num">' + esc(pin.slice(0, 3) + ' ' + pin.slice(3)) + '</div><div class="sub" id="pair-left"></div>' +
      (link ? '<div class="pair-link">' + esc(link) + '</div>' : '<div class="note warn" style="text-align:center;margin-bottom:12px">拿不到热点 IP，先开启热点和远程访问</div>') +
      '<div class="btns"><button class="btn sec press" id="pair-copy">复制配对码</button>' + (link ? '<button class="btn sec press" id="pair-link">复制链接</button>' : '') + '<button class="btn pri press" data-close>完成</button></div>', { onClose: function () { clearInterval(pairT); } });
    $('#pair-copy').onclick = function () { copyText(pin).then(function (ok) { toast(ok ? '已复制配对码' : '复制失败', ok ? 'ok' : 'err'); }); };
    if ($('#pair-link')) $('#pair-link').onclick = function () { copyText(link).then(function (ok) { toast(ok ? '已复制配对链接（打开后自动填好配对码）' : '复制失败', ok ? 'ok' : 'err'); }); };
    var tick = function () {
      var el = $('#pair-left'); if (!el) { clearInterval(pairT); return; }
      if (left <= 0) { el.textContent = '已过期，请重新生成'; el.style.color = 'var(--red)'; $('.code', $('#sheet')).style.opacity = '.35'; clearInterval(pairT); return; }
      el.textContent = Math.floor(left / 60) + ':' + pad2(left % 60) + ' 后失效'; left--;
    };
    clearInterval(pairT); tick(); pairT = setInterval(tick, 1000);
  }).catch(function (e) { toast('生成配对码失败：' + errText(e), 'err'); });
}
/* 设置 → 外观 → 动画效果 */
var FXP_T = { off: '关闭', calm: '克制', std: '标准', lively: '灵动', custom: '自定义' };
function fxSettingsHtml() {
  var pre = fxPreset();
  var details = FX_LIST.map(function (x) {
      var dis = !S.motion && x[0] !== 'title' && x[0] !== 'haptic';
      return '<div class="row" style="padding:6px 0;min-height:0"><span class="tx"><div class="t">' + x[1] + '</div><div class="s">' + x[2] + '</div></span>' + toggle(FX[x[0]], 'data-set="fx-' + x[0] + '" aria-label="' + x[1] + '"' + (dis ? ' disabled' : '')) + '</div>';
    }).join('') +
    '<div class="row" style="padding:6px 0;min-height:0"><span class="tx"><div class="t">弹簧手感</div><div class="s">轻快：收放干脆利落 · 有弹性：轻微回弹更灵动</div></span>' + seg('fxspring', [['light', '轻快'], ['bouncy', '有弹性']], FX.spring, 'small') + '</div>' +
    '<div class="note" style="margin:6px 0 -2px">效果演示</div><div class="chips">' + [['sheet', '弹层'], ['page', '切页'], ['list', '列表浮现'], ['num', '数字滚动']].map(function (b) { return '<button class="chip press" data-act="fx-demo" data-demo="' + b[0] + '">' + b[1] + '</button>'; }).join('') + '</div>' +
    '<div class="note">演示数字：<b class="num" id="fx-num" style="color:var(--text-1)">128.00</b> MB/s</div>';
  return '<div class="note" style="margin:8px 0 -2px">动画档位 · ' + FXP_T[pre] + '</div>' +
    seg('fxp', [['off', '关闭'], ['calm', '克制'], ['std', '标准'], ['lively', '灵动']], pre, 'small') +
    '<div class="row" style="padding:6px 0;min-height:0"><span class="tx"><div class="t">性能模式</div><div class="s">' + (PERF.low ? '已开启简化渲染（最高帧率）' : '高帧率优化已启用') + (PERF.probe ? ' · ' + PERF.probe : '') + '</div></span><button class="linkish" data-act="fx-perf">' + (PERF.low ? '恢复完整' : '手动简化') + '</button></div>' +
    dFold('fx-more', 'var(--purple)', '展开 8 项动画细节与测试', FXP_T[pre], details);
}
function fxRefresh() { applyTheme(); navSync(); if (S.page === 'settings') renderSettings(false); }
function fxDemo(k) {
  if (k === 'sheet') sheet('<h3>弹层演示</h3><div class="sub">平滑弹出；按住顶部往下拖或点击空白处即可关闭</div>' +
    '<div class="dbox"><div class="row2"><span class="k">弹簧手感</span><span class="v">' + (FX.spring === 'bouncy' ? '有弹性（灵动回弹）' : '轻快（干脆利落）') + '</span></div><div class="row2"><span class="k">性能模式</span><span class="v">' + (PERF.low ? '已简化' : '完整') + '</span></div></div>' +
    '<button class="btn pri wide press" data-close style="margin-top:14px">好的</button>');
  else if (k === 'page') { go('devices'); setTimeout(function () { go('settings'); }, 1100); }
  else if (k === 'list') { var w = $('#p-settings .wrap'); stagger(w, 14); }
  else if (k === 'num') { var el = $('#fx-num'); if (el) tween(el, Math.round(Math.random() * 90000) / 100, 2); }
}
// 后端以 int64(GB * 2^30) 落盘。选取能还原同一字节数的最短小数，保留旧配置的精度。
function alertQuotaGB(bytes) {
  if (!bytes) return '10';
  var unit = 1073741824, exact = bytes / unit;
  for (var scale = 1; scale <= 1e9; scale *= 10) {
    var candidate = Math.ceil(exact * scale) / scale;
    if (Math.floor(candidate * unit) === bytes) return String(candidate);
  }
  return String(exact);
}
function alertParams(kind, on, toggleOnly) {
  var p = { section: { aq: 'monthly_quota', aa: 'anomaly_traffic', ud: 'unknown_device' }[kind], enabled: String(on) };
  var current = S.alertCfg && S.alertCfg[p.section];
  if (S.alertCfgError || !current) throw Error('请先重新读取告警设置');
  // 开关不提交阈值或未保存的草稿。仅初次启用且未设置配额时须一起提供限额。
  if (toggleOnly && !(on && kind === 'aq' && !current.limit_bytes)) return p;
  var number = function (id) {
    var el = $('#' + id);
    return el && el.value.trim() ? fieldNumber(el) : NaN;
  };
  var integer = function (n, min, max) { return n >= min && n <= max && Math.floor(n) === n; };
  if (kind === 'aq') {
    var limit = number('aq-gb'), warn = number('aq-pct');
    if (!(limit >= 0.01 && limit <= 10240)) throw Error('月度配额应为 0.01 到 10240 GB');
    if (!integer(warn, 1, 99)) throw Error('预警百分比应为 1 到 99 的整数');
    p.limit_gb = String(limit); p.warn_pct = String(warn);
  } else if (kind === 'aa') {
    var ratio = number('aa-ratio'), mb = number('aa-mb');
    if (!(ratio > 0 && ratio <= 1000)) throw Error('异常流量倍数应大于 0，且不超过 1000');
    if (!integer(mb, 0, 8796093022207)) throw Error('最低流量应为非负整数 MB，且不超过 8796093022207');
    p.ratio = String(ratio); p.min_mb = String(mb);
  } else {
    var start = number('ud-qs'), end = number('ud-qe'), sec = number('ud-iv') * 60;
    if (!integer(start, 0, 23) || !integer(end, 0, 23)) throw Error('免打扰时间应为 0 到 23 的整点');
    if (!integer(Math.round(sec), 1, 9007199254740991) || Math.abs(sec - Math.round(sec)) > 1e-7) throw Error('提醒间隔应为整秒，且至少 1 秒');
    p.quiet_start = String(start); p.quiet_end = String(end); p.min_interval_sec = String(Math.round(sec));
  }
  return p;
}
function alertValuesConfirmed(c, p) {
  var v = c[p.section];
  if (p.limit_gb != null) return v.limit_bytes === Math.floor(Number(p.limit_gb) * 1073741824) && v.warn_at_pct === Number(p.warn_pct);
  if (p.ratio != null) return v.ratio_threshold === Number(p.ratio) && v.min_bytes === Number(p.min_mb) * 1048576;
  if (p.quiet_start != null) return v.quiet_hour_start === Number(p.quiet_start) && v.quiet_hour_end === Number(p.quiet_end) && v.min_interval_sec === Number(p.min_interval_sec);
  return true;
}
function saveAlertSetting(el, kind, on) {
  var p, toggleOnly = el.hasAttribute('aria-checked');
  try { p = alertParams(kind, on, toggleOnly); } catch (e) {
    if (toggleOnly) el.setAttribute('aria-checked', String(!on));
    toast(errText(e), 'err');
    return;
  }
  return saveSetting(el, 'alert_config_set', p, { aq: '月度配额', aa: '异常检测', ud: '新设备提醒' }[kind]);
}
function retrySettingsRead(el, alerts) {
  var read = alerts ? loadAlertConfig : loadConfig;
  return busyWhile(el, read().catch(function (e) { toast(errText(e), 'err'); })).then(function () {
    if (alerts) paintUsage();
    if (S.page === 'settings') renderSettings(false);
    else if (S.page === 'devices') renderDevices(false);
  });
}
// 仅当并发写入或更晚的读取淘汰了首次回读时，再向最新代次读取一次。
function readAfterSettingChange(load) {
  var read = function () { return Promise.resolve(api._q).then(function () { return load(); }); };
  return read().then(function (c) { return c === null ? read() : c; });
}
var webAccessBusy = false;
var webAccessModes = { all: '全部', allowlist: '白名单', local_only: '仅本机' };
function webAccessKnown(a) {
  return !!a && Object.prototype.hasOwnProperty.call(webAccessModes, a.mode) && Array.isArray(a.macs);
}
function webAccessPanel(a) {
  if (!a) return '';
  if (!webAccessKnown(a)) return sBtn(['orange', 'shield'], 'WebUI 访问控制', '访问配置缺失', 'cfg-retry', '重新读取');
  var invalid = a.config_valid === false, mode = invalid ? 'local_only' : a.mode;
  var summary = invalid ? '访问配置不可读，HTTP 已退回仅本机' : '当前 HTTP 访问策略 · ' + webAccessModes[mode];
  if (invalid && !IS_LOCAL) return sItem(['orange', 'shield'], 'WebUI 访问控制', summary + '。请在本机重建名单', val('仅本机', 'warn'));
  return sFold('webacc', ['red', 'shield'], 'WebUI 访问控制', summary,
    seg('webacc-mode', [['all', '全部'], ['allowlist', '白名单'], ['local_only', '仅本机']], S.webaccMode || mode, 'small') +
    '<label class="field" style="margin-top:10px">白名单（MAC 或 IP，逗号分隔，最多 32 个）' + inp('webacc-macs', invalid ? '' : a.macs.join(', '), '', 'placeholder="aa:bb:cc:dd:ee:ff, 192.168.43.25"') + '</label>' +
    '<div class="note">保存后按所选模式限制登录页访问。名单为空时，白名单模式仅允许本机。防火墙规则单独核验。' +
    (invalid ? '<br>原名单无法读取，只有主动确认重建才会覆盖。' : a.firewall ? '<br>上次防火墙记录 · ' + esc(a.firewall) : '') + '</div>' +
    (S.webaccNotice ? '<div class="note warn">上次提交 · ' + esc(S.webaccNotice) + '</div>' : '') +
    '<button class="btn pri wide press" data-act="webacc-save">' + (invalid ? '重建名单' : '保存') + '</button>', val(webAccessModes[mode], invalid ? 'warn' : ''));
}
// 仅用于比较回读值。有效性和自锁校验由后端执行，原始输入不在浏览器里改写为其他地址。
function webAccessEntries(entries) {
  var seen = Object.create(null);
  entries.forEach(function (item) {
    var key = String(item).toLowerCase().trim().replace(/-/g, ':');
    if (!key) return;
    if (/^[a-f0-9:.]+$/.test(key) && key.indexOf(':') !== -1 && !/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(key)) {
      try {
        key = new URL('http://[' + key + ']/').hostname.slice(1, -1);
        var m = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(key);
        if (m) {
          var hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
          key = [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.');
        }
      } catch (_) {} // 较旧 WebView 不支持 URL 时仅按文本比较。
    }
    seen[key] = true;
  });
  return Object.keys(seen).sort().join(',');
}
function saveWebUIAccess(btn) {
  if (api.repairBusy || api.syncBusy) { toast(errText(repairConflict()), 'warn'); return; }
  if (webAccessBusy) { toast('访问控制正在提交', 'warn'); return; }
  var a = S.cfg && S.cfg.webui_access, input = $('#webacc-macs');
  if (S.cfgError || !webAccessKnown(a) || !input) { toast('请重新读取访问配置', 'warn'); return; }
  var rebuild = a.config_valid === false;
  if (rebuild && !IS_LOCAL) { toast('请在本机重建名单', 'warn'); return; }
  var draft = S.webaccMode, mode = draft || (rebuild ? 'local_only' : a.mode), raw = input.value;
  var entries = raw.split(/[\s,，;；]+/).filter(Boolean), params = { mode: mode, macs: entries.join(',') };
  var submit = function () {
    if (api.repairBusy || api.syncBusy) { toast(errText(repairConflict()), 'warn'); return; }
    if (webAccessBusy || S.cfgError || S.webaccMode !== draft || input.value !== raw ||
        $('#webacc-macs') !== input || !webAccessKnown(S.cfg.webui_access) || rebuild !== (S.cfg.webui_access.config_valid === false)) {
      toast('访问配置已有变化，请重新核对', 'warn'); return;
    }
    webAccessBusy = true;
    var result, error, observed;
    // webui_guard.sh 最多运行 30 秒。断线后只回读，不重放写入。
    var task = api.action('webui_access_set', params)
      .then(function (r) { result = r; }, function (e) { error = e; })
      .then(function () { return readAfterSettingChange(loadConfig); })
      .then(function (c) { if (c) observed = c.webui_access; else S.cfgError = '其他设置正在变更'; }, function (e) { S.cfgError = errText(e); });
    return busyWhile(btn, task).then(function () {
      webAccessBusy = false;
      var steps = result && result.steps || {}, code = error && error.body && error.body.error;
      var known = webAccessKnown(observed) && observed.config_valid !== false;
      var same = known && observed.mode === mode && webAccessEntries(observed.macs) === webAccessEntries(entries);
      var msg, tone = 'warn';
      if (error && error.status === 409 && code === 'self_lockout') {
        msg = '这样设置会把当前设备锁在外面，请将它加入名单或在本机修改'; tone = 'err';
      } else if (error && error.status === 409 && code === 'repair_busy') {
        msg = '限速修复进行中，访问设置未提交';
      } else if (error) {
        msg = '访问设置提交未确认 · ' + errText(error);
      } else if (known && !same) {
        msg = '访问配置回读与请求不一致，请核对模式和名单';
      } else if (steps.http === 'verified' && (steps.firewall === 'failed' || steps.firewall === 'partial')) {
        msg = result.detail || ('HTTP 已核验，防火墙' + (steps.firewall === 'partial' ? '仅部分生效' : '未完整核验'));
      } else if (same && result.status === 'verified' && steps.http === 'verified' && steps.firewall === 'verified') {
        msg = '访问控制 · ' + webAccessModes[mode] + ' · HTTP 与防火墙已核验'; tone = 'ok';
      } else {
        msg = same ? '访问配置已读回，防火墙未核验' : '访问设置已提交';
      }
      if (!known) msg += ' · 当前状态未确认，请重新读取';
      else if (error) msg += ' · 回读模式为' + webAccessModes[observed.mode];
      if (same && !error && input.value === raw) clearDirtyInputs(input);
      if ((same || !known) && S.webaccMode === draft) S.webaccMode = null;
      S.webaccNotice = tone === 'ok' ? '' : msg;
      if (S.page === 'settings') renderSettings(false);
      toast(msg, tone);
    });
  };
  if (!rebuild) return submit();
  return confirmSheet('确认重建 WebUI 白名单？', '原访问配置不可读。将使用当前输入重建名单并切换为「' +
    webAccessModes[mode] + '」。原有条目会被覆盖。', '重建名单').then(function (ok) { if (ok) return submit(); });
}
// 开关写入回执与配置回读是独立结果。网络故障可能发生在落盘之后，禁止重放写入或直接回拨开关。
function saveSetting(el, action, params, label) {
  if (api.repairBusy || api.syncBusy) {
    if (el.hasAttribute('aria-checked')) el.setAttribute('aria-checked', String(el.getAttribute('aria-checked') !== 'true'));
    toast(errText(repairConflict()), 'warn');
    return;
  }
  var alerts = action === 'alert_config_set', load = alerts ? loadAlertConfig : loadConfig;
  var wanted = (action === 'hotspot_save' ? params.autostart : params.enabled) === 'true';
  var error, result, observed, readError, sameValues = true;
  var task = api.action(action, params).then(function (r) { result = r; }, function (e) { error = e; })
    .then(function () { return readAfterSettingChange(load); }).then(function (c) {
      if (!c) { readError = '有其他设置正在变更'; return; }
      if (alerts) {
        observed = params.section === 'master' ? c.enabled : c[params.section].enabled;
        sameValues = alertValuesConfirmed(c, params);
      } else observed = c[{
        hotspot_save: 'hotspot_autostart', remote_enabled_set: 'remote_enabled',
        discover_cert_probe_set: 'discover_cert_probe', quic_block_set: 'quic_block'
      }[action]];
      if (typeof observed !== 'boolean') readError = '缺少对应开关状态';
    }, function (e) { readError = errText(e); });
  return busyWhile(el, task).then(function () {
    if (readError) S[alerts ? 'alertCfgError' : 'cfgError'] = readError;
    if (el.hasAttribute('aria-checked')) el.setAttribute('aria-checked', readError ? 'mixed' : String(observed));
    if (alerts) paintUsage();
    if (S.page === 'settings') renderSettings(false);
    if (action === 'quic_block_set') {
      return presentFilterChange(filterFeedback(label + (wanted ? '开启' : '关闭'), result, error, readError ? null : observed === wanted));
    }
    if (readError) {
      toast(label + (error ? '提交未确认' : '配置已保存') + ' · 当前状态未确认，请重新读取', 'warn');
    } else if (error) {
      toast(label + '提交异常，已重新读取配置 · ' + errText(error), 'err');
    } else if (observed !== wanted || !sameValues) {
      toast(label + '回读与请求不一致，请核对当前设置', 'warn');
    } else {
      var pending = result.status === 'pending_sync' || result.status === 'partial' || /pending/.test(result.detail || '');
      var note = pending ? ' · 运行状态待同步' : action === 'remote_enabled_set' ? ' · 监听状态以服务实际运行为准' : '';
      toast(label + '配置已保存 · ' + (observed ? '已启用' : '已停用') + note, pending ? 'warn' : 'ok');
    }
  });
}
function setToggleCfg(kind, el) {
  var on = el.getAttribute('aria-checked') === 'true', rollback = function (e) { el.setAttribute('aria-checked', String(!on)); toast(errText(e), 'err'); };
  // 提交期间开关保持 .pending: 不接受再次点击(防重复提交), 后台重绘也不会把它改回旧状态; 失败只回滚一次
  var run = function (p) { return busyWhile(el, p.catch(rollback)); };
  if (kind.indexOf('fx-') === 0) { FX[kind.slice(3)] = on; saveFx(); fxRefresh(); return; }
  switch (kind) {
    case 'motion': S.motion = on; LS.set('hnc6.motion', on ? '1' : '0'); fxRefresh(); return;
    case 'hs-auto': saveSetting(el, 'hotspot_save', { autostart: String(on) }, '热点自启');
      var w = el.closest('[data-foldkey]'); if (on && w && !w.classList.contains('open')) foldToggle(w, 'hs'); return;
    case 'amaster': return saveSetting(el, 'alert_config_set', { section: 'master', enabled: String(on) }, '告警');
    case 'ud': return saveAlertSetting(el, kind, on);
    case 'aq': return saveAlertSetting(el, kind, on);
    case 'aa': return saveAlertSetting(el, kind, on);
    case 'autorate': applyBandwidth(el, true, on); return;
    case 'client-iso': return saveRMACChange(el, on);
    case 'gs':
      if (on) { var gw = el.closest('[data-foldkey]'); if (gw && !gw.classList.contains('open')) foldToggle(gw, 'gs'); el.setAttribute('aria-checked', 'false'); toast('填好上限后点「应用」启用'); return; }
      applyBandwidth(el, false, false); return;
    case 'remote': return saveSetting(el, 'remote_enabled_set', { enabled: String(on) }, '远程访问');
    case 'appshared':
      run(api.action('app_limit_shared_ips_set', { enabled: String(on) }).then(function (r) {
        S.appLimitShared = on;
        var msg = (on ? '已保存包含共享 IP 的配置，可能影响共用服务器的其他应用' : '已保存跳过共享 IP 的配置');
        var pending = r.status !== 'applied' && r.status !== 'verified';
        toast(msg + (pending ? ' · 待同步' : ''), pending ? 'warn' : 'ok');
        return loadAppLimits();
      })); return;
    case 'certprobe': return saveSetting(el, 'discover_cert_probe_set', { enabled: String(on) }, '证书探测');
    case 'sim': run(simSet(on)); return;
    case 'dnst':
      if (!on) return saveDNS(el, { enabled: 'false' }, 'DNS 接管');
      el.setAttribute('aria-checked', 'false');
      confirmSheet('开启 DNS 解析接管？', '热点设备的普通域名查询将由本机代答，便于识别应用和封锁域名。<br>若本机解析服务异常，系统会尝试撤销接管，请留意规则核验状态。', '开启', { safe: true }).then(function (ok) {
        if (!ok) return;
        el.setAttribute('aria-checked', 'true');
        return saveDNS(el, { enabled: 'true' }, 'DNS 接管');
      }); return;
    case 'dnslog': return saveDNS(el, { log_queries: String(on) }, '查询日志');
    case 'dnsredact': return saveDNS(el, { log_redact: String(on) }, '日志脱敏');
    case 'authreq': toast('远程访问必须配对登录', 'warn'); return;
    case 'quic': return saveSetting(el, 'quic_block_set', { enabled: String(on) }, '强制 QUIC 回落');
  }
}
function guardModeOutcome(mode, r, error) {
  r = r || {};
  var steps = r.steps || {};
  var name = { on: '始终', auto: '自动', off: '关闭' }[mode] || mode;
  var label = '「' + name + '」模式';
  var saved = steps.config === 'verified' || (r.ok === true && r.status !== 'failed');
  var guard = detailJSON(r);
  var valid = guard && guard.mode === mode && guard.offload_state && guard.clsact && !guard.stale;
  var partial = r.status === 'partial' || steps.runtime === 'partial';
  var applied = r.ok === true && !partial && valid && steps.runtime !== 'pending' &&
    (r.status === 'applied' || r.status === 'verified');
  var verified = applied && r.status === 'verified';
  var text;
  if (!saved) {
    text = label + (r.error === 'write failed' || r.error === 'bad params' ? '未保存' : '保存未确认');
    if (error || r.error) text += ' · ' + (error ? errText(error) : r.error);
  } else if (partial) text = label + '已保存 · 运行状态仅部分完成';
  else if (!applied) text = label + '已保存 · 运行状态待同步';
  else text = label + (verified ? '已保存 · 运行状态已核验' : '已保存 · 设置已下发');
  return {
    mode: mode, saved: saved, ok: !!applied, tone: !saved ? 'err' : applied ? 'ok' : 'warn',
    text: text, guard: saved && valid && (partial || applied) ? guard : null
  };
}

function changeGuardMode(mode) {
  var apply = function (r, e) {
    var result = guardModeOutcome(mode, r, e);
    S.guardModeNotice = result;
    if (result.saved) {
      if (S.cfg) {
        S.cfg.clsact_bpf_mode = mode;
        S.cfg.offload_guard = result.guard;
      }
      S.clsact = null;
      applyOffloadStatus(result.guard ? { offload_guard: result.guard } :
        { detail: 'PENDING', hint: '运行状态待同步，请稍后检查' });
    }
    return result;
  };
  return api.action('clsact_mode_set', { mode: mode }, { timeout: 30000, maxTime: 28 }).then(
    function (r) { return apply(r); }, function (e) { return apply(e && e.body, e); }
  );
}

function clsactSummary(cs) {
  if (S.hotspot.active === false) return { label: '热点未开启 · 待机' };
  if (!cs) return { label: '点「检查」查看' };
  if (cs.check_available === false) return { label: '挂载信息不可读，请重新检查' };
  var repair = cs.egress_degraded === true || cs.ok === false;
  var label = [['clsact', '队列挂点'], ['bpf_filter', '入口分流'], ['egress_filter', '出口分流'],
    ['map', '状态表'], ['watchdog', '守护巡检']].map(function (it) {
    var value = cs[it[0]];
    if (value === false && it[0] !== 'watchdog') repair = true;
    if (it[0] === 'egress_filter' && cs.egress_degraded === true) return '出口分流降级';
    return it[1] + (value === true ? '正常' : value === false ? '异常' : '未上报');
  }).join(' · ');
  var verified = cs.check_available === true && cs.ok === true && cs.clsact === true &&
    cs.bpf_filter === true && cs.egress_filter === true && cs.map === true && !repair;
  return { label: (verified ? '双向挂载已核验' : '双向挂载未确认') + ' · ' + label, repair: repair };
}

function repairClsact() {
  return api.action('clsact_repair', {}, { timeout: 20000, maxTime: 18 }).then(function (r) {
    if (r.status === 'verified') toast('双向挂载修复已核验');
    else toast('修复请求已下发，挂载状态待确认', 'warn');
  }, function (e) {
    var partial = e.body && e.body.status === 'partial';
    toast((partial ? '仅部分修复' : '修复未确认') + ' · ' + errText(e), partial ? 'warn' : 'err');
  }).then(function () { return clsactCheck(true); });
}

function clsactCheck(quiet) {
  var show = function (check) {
    S.clsact = check || { check_available: false };
    if (S.page === 'settings') renderSettings(false);
  };
  return api.action('clsact_check').then(function (r) {
    var info = detailJSON(r);
    show(info && (info.check_available !== undefined || typeof info.clsact === 'boolean') ? info : null);
  }).catch(function (e) {
    show(null); if (!quiet) toast(errText(e), 'err');
  });
}
var hotspotStarting = false;
function hsStart(stop) {
  // 命令仅代表已发送。只接受本次 /api/live 的明确状态，不能使用较早读到的开关。
  var want = stop !== true, name = want ? '开启' : '关闭';
  if (hotspotStarting) { toast('正在等待热点响应，请稍后核对', 'warn'); return Promise.resolve(); }
  hotspotStarting = true;
  return api.action(want ? 'hotspot_start' : 'hotspot_stop').then(function () {
    toast('已提交热点' + name + '请求，等待系统确认', 'warn');
    var deadline = Date.now() + 24000;
    var next = function () {
      if (!backgroundReadsAllowed()) { hotspotStarting = false; return; }
      if (Date.now() >= deadline) {
        hotspotStarting = false;
        toast('尚未确认热点' + name + '，请检查系统设置或 hotspot.log', 'warn');
        return;
      }
      setTimeout(check, 2000);
    };
    var check = function () {
      if (!backgroundReadsAllowed()) { hotspotStarting = false; return; }
      loadLive(undefined, true).then(function (l) {
        if (!backgroundReadsAllowed()) { hotspotStarting = false; return; }
        if (!l || l.hotspot_active !== want) { next(); return; }
        hotspotStarting = false;
        toast(want ? '热点接口已开启 · ' + (l.hotspot_iface || '请核对接入设备的联网状态') : '已确认热点关闭');
        globalRefresh();
      }, next);
    };
    next();
  }).catch(function (e) {
    hotspotStarting = false;
    if (!e || e.status !== 0 || !backgroundReadsAllowed()) { toast(errText(e), 'err'); return; }
    var msg = '请求未确认';
    return loadLive(undefined, true).then(function (l) {
      var current = l && typeof l.hotspot_active === 'boolean' ? (l.hotspot_active ? '接口当前开启' : '接口当前关闭') : '请刷新核对';
      toast(msg + ' · ' + current, 'warn');
    }, function () { toast(msg + ' · 状态读取失败', 'warn'); });
  });
}
function hotspotBytes(s) {
  if (/[\x00-\x1f\x7f-\x9f]/.test(s)) return -1;
  try { return encodeURIComponent(s).replace(/%[0-9a-f]{2}/gi, '_').length; } catch (_) { return -1; }
}
var hotspotSettingsBusy = false;
function saveHotspotConfig(action, params, wanted, inputs, label) {
  if (hotspotSettingsBusy || api.repairBusy || api.syncBusy || api.writeInFlight || api.queuedActions) {
    toast('正在处理其他设置，本次未提交', 'warn'); return Promise.resolve(false);
  }
  if (S.cfgError || !configSnapshotValid(S.cfg)) { toast('配置尚未读到，请重新读取', 'warn'); return Promise.resolve(false); }
  if (!Object.keys(params).length) { toast('没有需要保存的修改', 'warn'); return Promise.resolve(false); }
  var previous = S.cfg, gen = api.writeGen, submitted = false, result, failed;
  var fieldKeys = Object.keys(wanted), guarded = fieldKeys.slice();
  if (params.password && !params.ssid) guarded.push('hotspot_ssid');
  var value = function (c, k) { return k === 'hotspot_ssid' || k === 'hotspot_iface' ? c[k] || '' : c[k]; };
  var inputValue = function (el) { return el.hasAttribute('aria-checked') ? el.getAttribute('aria-checked') : el.value; };
  var draft = inputs.map(inputValue);
  hotspotSettingsBusy = true;
  var finish = function (ok) {
    if (ok) inputs.forEach(function (el, i) { if (inputValue(el) === draft[i]) clearDirtyInputs(el); });
    hotspotSettingsBusy = false;
    if (S.page === 'settings') renderSettings(false);
    return ok;
  };
  var task = loadConfig().then(function (c) {
    if (!c || api.writeGen !== gen || api.writeInFlight || S.page !== 'settings' || !backgroundReadsAllowed() ||
        inputs.some(function (el, i) { return !el.isConnected || inputValue(el) !== draft[i]; })) {
      toast('页面状态或输入已变化，本次未提交', 'warn'); return false;
    }
    if (guarded.some(function (k) { return value(previous, k) !== value(c, k); })) {
      toast(label + '已有其他修改，请核对后再保存', 'warn'); return false;
    }
    submitted = true;
    return api.action(action, params).then(function (r) { result = r; }, function (e) { failed = e; }).then(function () {
      // 仅清除本次已保存的密码。输入框新的内容不能被较早的回执清掉。
      var pwd = $('#hs-pass');
      if (params.password && result && pwd && inputs.indexOf(pwd) >= 0 && pwd.value === params.password) {
        pwd.value = ''; clearDirtyInputs(pwd);
      }
      return readAfterSettingChange(loadConfig);
    }).then(function (current) {
      if (!current) { toast(label + '保存后状态未确认，请重新读取', 'warn'); return false; }
      var body = result || (failed && failed.body) || {};
      var same = fieldKeys.every(function (k) { return value(current, k) === wanted[k]; });
      if (body.status === 'partial' && body.steps && body.steps.config === 'verified' && same) {
        toast(body.detail || label + '已保存，运行状态待确认', 'warn'); return false;
      }
      if (failed || (body.status && !/^(saved|applied|verified)$/.test(body.status))) {
        // 密码可能包含特殊字符，旧版错误响应也可能包含原始参数。只显示通用提示。
        toast(label + '提交未确认，已重新读取当前配置' + (params.password ? ' · 密码不回传' : failed ? ' · ' + errText(failed) : ''), 'warn');
        return false;
      }
      if (!same) { toast(label + '回读与请求不一致，请核对设置', 'warn'); return false; }
      var legacy = !!params.password && !result.status;
      toast(label + (legacy ? '请求已接收，旧版无法核对密码' : '已保存' + (params.password ? ' · 密码不回传' : '')), legacy ? 'warn' : 'ok');
      return true;
    });
  });
  return task.then(finish, function () {
    toast(label + (submitted ? '回读失败，请重新读取' : '读取失败，本次未提交'), 'warn');
    return finish(false);
  });
}
function saveStaleTTL() {
  var input = $('#ttl-days'), raw = input && input.value.trim();
  if (!input || (input.validity && input.validity.badInput) || !/^\d+$/.test(raw) || Number(raw) > 3650) {
    toast('请填写 0～3650 的整数天数', 'err'); return;
  }
  var days = Number(raw);
  return saveHotspotConfig('stale_ttl_set', { days: String(days) }, { stale_rule_ttl_days: days },
    [input], days ? '离线清理期限（' + days + ' 天）' : '关闭离线自动清理的设置');
}
function hsSave() {
  var name = $('#hs-ssid'), pwd = $('#hs-pass'), delay = $('#hs-delay');
  var ssid = name.value, pass = pwd.value, seconds = delay.value.trim(), params = {}, wanted = {};
  if (ssid && ssid !== name.getAttribute('value')) {
    var n = hotspotBytes(ssid);
    if (n < 1 || n > 32) { toast('SSID 需为 1~32 个 UTF-8 字节，不能含控制字符', 'err'); return; }
    params.ssid = wanted.hotspot_ssid = ssid;
  }
  if (pass) {
    var size = hotspotBytes(pass);
    if (size < 8 || size > 63) { toast('密码需为 8~63 个 UTF-8 字节，不能含控制字符', 'err'); return; }
    params.password = pass;
  }
  if ((delay.validity && delay.validity.badInput) || (seconds && (!/^\d+$/.test(seconds) || Number(seconds) > 3600))) {
    toast('延迟需为 0~3600 的整数秒', 'err'); return;
  }
  if (seconds && seconds !== delay.getAttribute('value')) {
    wanted.hotspot_delay_sec = Number(seconds); params.delay_sec = String(wanted.hotspot_delay_sec);
  }
  // 自启由单独开关负责，此处禁止夹带表单上次读取的开关值。
  return saveHotspotConfig('hotspot_save', params, wanted, [name, pwd, delay], '热点配置');
}
function hsSaveIface() {
  var input = $('#iface-pref'), iface = input.value.trim();
  if (iface === 'auto') iface = '';
  if (iface && (!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$/.test(iface) || iface.indexOf('..') >= 0)) {
    toast('接口名不合法', 'err'); return;
  }
  return saveHotspotConfig('hotspot_iface_set', { iface: iface }, { hotspot_iface: iface }, [input], '热点接口偏好');
}
function hsSaveSchedule() {
  var time = $('[data-local="sched-time"]'), charge = $('[data-local="sched-charge"]');
  var start = $('#hs-t-start'), end = $('#hs-t-end'), pattern = /^([01]\d|2[0-3]):[0-5]\d$/;
  var on = time.getAttribute('aria-checked') === 'true', plugged = charge.getAttribute('aria-checked') === 'true';
  if (on && !(pattern.test(start.value) && pattern.test(end.value))) {
    toast('请填好开始和结束时间', 'err'); return;
  }
  var params = { time_enable: String(on), charging_only: String(plugged) };
  var wanted = { hotspot_time_enable: on, hotspot_charging_only: plugged };
  if (pattern.test(start.value) && (on || start.value !== start.getAttribute('value'))) params.start = wanted.hotspot_time_start = start.value;
  if (pattern.test(end.value) && (on || end.value !== end.getAttribute('value'))) params.end = wanted.hotspot_time_end = end.value;
  return saveHotspotConfig('hotspot_schedule_set', params, wanted, [time, charge, start, end], '定时和充电配置');
}
function bandwidthParams(auto, enabled) {
  if (!enabled) return auto ? { autorate_enabled: 'false' } : { enabled: 'false' };
  if (!htbOk()) throw new Error('当前内核不支持 HTB，无法开启整形');
  var down, up, issue;
  if (!auto) {
    down = fieldNumber($('#gs-down')); up = fieldNumber($('#gs-up'));
    issue = rateIssue(down, up, 'global');
    if (issue) throw new Error(issue);
    if (!down && !up) throw new Error('至少填一个方向的上限');
    if (!down && up && cap('uplink_supported') === false) throw new Error('当前设备不支持仅上行全局整形');
    var p = { enabled: 'true', autorate_enabled: 'false' };
    if (down > 0) p.rate_down = fmtRate(down);
    if (up > 0) p.rate_up = fmtRate(up);
    return p;
  }
  down = fieldNumber($('#ar-dmin')); up = fieldNumber($('#ar-umin'));
  var dMax = fieldNumber($('#ar-dmax')), uMax = fieldNumber($('#ar-umax')), delta = fieldNumber($('#ar-delta'));
  if (![down, up, dMax, uMax].every(function (v) { return v >= 1 && v <= 10000; })) throw new Error('自适应带宽应为 1 到 10000 Mbps');
  issue = rateIssue(down, up, 'global') || rateIssue(dMax, uMax, 'global');
  if (issue) throw new Error(issue);
  if (dMax < 5 || uMax < 2) throw new Error('自适应下行峰值不能低于 5 Mbps，上行峰值不能低于 2 Mbps');
  if (dMax < down || uMax < up) throw new Error('峰值带宽不能低于保底带宽');
  if (!(delta >= 5 && delta <= 250)) throw new Error('RTT 阈值应为 5 到 250 ms');
  // 自适应是仲裁器输入。保存与开关共用一条写请求，避免先关掉用户静态基准。
  return { autorate_enabled: 'true', down_min_mbps: down, down_max_mbps: dMax, up_min_mbps: up, up_max_mbps: uMax, rtt_delta_ms: delta };
}
function bandwidthConfirmed(c, auto, enabled, p) {
  var ar = c.autorate || {};
  if (auto) {
    if (ar.enabled !== enabled) return false;
    return !enabled || ['down_min_mbps', 'down_max_mbps', 'up_min_mbps', 'up_max_mbps', 'rtt_delta_ms'].every(function (k) {
      return ar[k] === p[k];
    });
  }
  if (c.global_shaper_enabled !== enabled) return false;
  return !enabled || (ar.enabled !== true && rateToMbps(c.global_shaper_down) === rateToMbps(p.rate_down) &&
    rateToMbps(c.global_shaper_up) === rateToMbps(p.rate_up));
}
var bandwidthBusy = false;
function applyBandwidth(btn, auto, enabled) {
  var syncSwitch = function () {
    if (!btn.hasAttribute('aria-checked')) return;
    var c = S.cfg || {}, active = auto ? c.autorate && c.autorate.enabled : c.global_shaper_enabled;
    btn.setAttribute('aria-checked', !S.cfgError && typeof active === 'boolean' ? String(active) : 'mixed');
  };
  if (api.repairBusy || api.syncBusy) { syncSwitch(); toast(errText(repairConflict()), 'warn'); return; }
  if (bandwidthBusy) { syncSwitch(); toast('带宽设置正在提交', 'warn'); return; }
  var p;
  try { p = bandwidthParams(auto, enabled); } catch (e) { syncSwitch(); toast(errText(e), 'err'); return; }
  var label = auto ? '自适应整形' : '静态整形';
  var acknowledge = enabled ? acknowledgeInputs(btn.closest('[data-foldkey]')) : null;
  var msg, tone, outcome;
  bandwidthBusy = true;
  var pending = api.action(auto ? 'autorate_set' : 'global_shaper_set', p).then(function (r) {
    outcome = controlOutcome(r, !!(enabled && (auto || p.rate_down)), !!(enabled && (auto || p.rate_up)), cap('uplink_supported') !== false);
    msg = controlText(outcome, label);
    tone = outcome.tone;
    S.shaper = { tier: S.shaper && S.shaper.tier, probe: S.shaper && S.shaper.probe, status: r.status || '' };
  }).catch(function (e) {
    var partial = e.body && e.body.status === 'partial';
    msg = label + (partial ? '未完整执行' : '提交失败') + ' · ' + errText(e);
    tone = 'err';
    S.shaper = { tier: S.shaper && S.shaper.tier, probe: S.shaper && S.shaper.probe, status: partial ? 'partial' : '' };
  }).then(function () {
    // 部分成功甚至返回错误时也可能已写入配置。读取真实值，不靠切回开关推测状态。
    var unconfirmed = function () {
      if (!tone) tone = 'warn';
      msg = (outcome && outcome.complete ? label + '已提交' : msg) + ' · 配置状态未确认，请重新读取';
    };
    return readAfterSettingChange(loadConfig).then(function (c) {
      if (!c || (auto && (!c.autorate || typeof c.autorate.enabled !== 'boolean'))) {
        S.cfgError = c ? '未返回自适应配置' : '其他设置正在变更';
        return unconfirmed();
      }
      if (!outcome) return;
      if (!bandwidthConfirmed(c, auto, enabled, p)) {
        tone = 'warn';
        msg = (outcome.complete ? label : msg) + ' · 配置回读与请求不一致，请核对当前设置';
      } else if (acknowledge) acknowledge(outcome);
    }, unconfirmed);
  });
  return busyWhile(btn, pending).then(function () {
    bandwidthBusy = false;
    syncSwitch();
    if (S.page === 'settings') renderSettings(false);
    toast(msg, tone || undefined);
  }, function (e) {
    bandwidthBusy = false;
    syncSwitch(); toast(errText(e), 'err');
  });
}
function gsApply(btn) { return applyBandwidth(btn, false, true); }
function exportRulesJson() {
  return api.get('/api/rules_export', null, { timeout: 10000 }).then(function (r) {
    var txt = JSON.stringify(r.rules || r, null, 2);
    sheet('<h3>导出规则</h3><div class="sub">rules.json · ' + (txt.length / 1024).toFixed(1) + ' KB</div><textarea class="textarea" readonly id="rj">' + esc(txt) + '</textarea>' +
      '<div class="btns" style="margin-top:12px"><button class="btn sec press" data-close>关闭</button>' + (KSU ? '<button class="btn sec press" id="rj-save">存到下载</button>' : '<button class="btn sec press" id="rj-dl">下载</button>') + '<button class="btn pri press" id="rj-copy">复制</button></div>', { tall: true });
    $('#rj-copy').onclick = function () { copyText(txt).then(function (ok) { toast(ok ? '已复制 rules.json' : '复制失败', ok ? 'ok' : 'err'); }); };
    var fn = 'hnc-rules-' + today() + '.json';
    if ($('#rj-dl')) $('#rj-dl').onclick = function () { var u = URL.createObjectURL(new Blob([txt], { type: 'application/json' })), a = document.createElement('a'); a.href = u; a.download = fn; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 3000); };
    if ($('#rj-save')) $('#rj-save').onclick = function () {
      var srcFile = sq(HNC_DIR + '/data/rules.json');
      var dstFile = sq('/sdcard/Download/' + fn);
      var tmpFile = sq('/sdcard/Download/.' + fn + '.tmp');
      var sedExpr = sq('s/("([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Pp][Ii][Nn]|[Pp][Ss][Kk]|hotspot_pass)"[[:space:]]*:[[:space:]]*)"([^"\\\\]|\\\\.)*"/\\1"<redacted>"/g');
      shell('mkdir -p /sdcard/Download && sed -E ' + sedExpr + ' < ' + srcFile + ' > ' + tmpFile + ' && [ -s ' + tmpFile + ' ] && mv -f ' + tmpFile + ' ' + dstFile + ' && echo ok').then(function () {
        toast('已脱敏存到 /sdcard/Download/' + fn);
      }, function (e) {
        shell('rm -f ' + tmpFile).catch(function () {});
        toast(errText(e), 'err');
      });
    };
  }).catch(function (e) { toast(errText(e), 'err'); });
}
function debugBundle(btn) {
  btn.disabled = true; toast('正在生成诊断包（最长约 2 分钟）…');
  api.action('debug_bundle', {}).then(function (r) {
    var d = detailJSON(r), name = d.name || String(r.detail || '').split('/').pop();
    if (KSU && /^[A-Za-z0-9._-]+$/.test(name)) return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + name) + ' /sdcard/Download/ && echo ok').then(function () { toast('诊断包已存到 /sdcard/Download/' + name); });
    if (!KSU && name) { downloadExport(name, '/api/exports/' + encodeURIComponent(name)); toast('诊断包已生成 · ' + name); return; }
    toast('诊断包已生成');
  }).catch(function (e) { toast(errText(e), 'err'); }).then(function () { btn.disabled = false; });
}
