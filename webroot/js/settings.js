/* HNC WebUI · settings.js —— 设置页: VPN 检测 / 随机 MAC 合并、加密 DNS、统计健康、全部设置条目、模拟环境、外观与动效、自检报告、更新日志 */
'use strict';

var HNC_UI_VER = 'v6.5.0-rc.4';
var HNC_UI_VC = '6049304';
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
function vpnLabel(v) { return v.level === 'certain' ? '在用 VPN/代理' : '用途待确认'; }
function vpnBadge(v) {
  var sure = v.level === 'certain', tip = (v.reason || (sure ? '协议特征' : '用途待确认')) + ' · 近 ' + Math.round(num(v.window_sec, 300) / 60) + ' 分钟流量占 ' + pctTxt(v.share) + (v.dst ? ' · 对端 ' + v.dst : '');
  return '<span class="badge ' + (sure ? 'b-pur' : 'b-warn') + '" title="' + esc(tip) + '">' + ico('tunnel', 'tun-i') + vpnLabel(v) + '</span>';
}
function vpnNote(d) {
  var v = d.vpn; if (!v) return '';
  // 普通测速也会产生集中流量。启发式结果只说明观察到的特征。
  var sure = v.level === 'certain';
  var detail = sure ? '隧道内的应用无法单独识别。' : '测速或下载也可能出现类似特征，尚不能确认使用了 VPN 或代理。';
  return '<div class="note' + (sure ? '' : ' warn') + '" data-traffic-evidence="' + (sure ? 'certain' : 'likely') + '" style="padding:0 2px">' +
    ico('tunnel', 'tun-i') + vpnLabel(v) + ' · 近 ' + Math.round(num(v.window_sec, 300) / 60) + ' 分钟流量占 ' + pctTxt(v.share) + '（' + bytes(v.bytes) + '）' +
    (v.reason ? '，' + esc(v.reason) : '') + (v.dst ? '，对端 <span class="mono">' + esc(v.dst) + '</span>' : '') + '。' + detail + '</div>';
}
/* 应用名: 伪应用 _tunnel 显示成「VPN/代理隧道」+ 隧道图标; 返回 HTML */
var TUNNEL_ID = '_tunnel';
function appNmH(id, name) { return id === TUNNEL_ID ? ico('tunnel', 'tun-i') + 'VPN/代理隧道' : esc(name || id || '未知'); }
function mergeScoreTxt(m) { return '匹配 ' + num(m.score) + ' 分' + (m.history_only ? ' · 历史建议，仅限手动确认' : m.manual_review ? ' · 需人工确认' : ''); }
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
    '<div class="qrow"><div class="h"><span class="k">匹配度</span><span class="v">' + sc + ' / 100' + (s.history_only ? ' · 历史建议，仅限手动确认' : s.manual_review ? ' · 需人工确认' : '') + '</span></div><div class="pbar' + (sc >= 60 ? '' : ' warn') + '"><i style="width:' + sc + '%"></i></div></div>' +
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
      ts: num(x.merged_at || x.ts), archive: x.has_archive, review: x.manual_review === true,
      after: isMac(x.unmerge_after) && m.aliases[x.unmerge_after] === nm ? x.unmerge_after : ''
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
  if (rec.after) {
    sheet('<h3>按合并顺序倒着拆分</h3><div class="sub">为保留其他设备的设置，请先拆分 ' + esc(rec.after) + ' → ' + esc(rec.new_mac) + '。</div>' +
      '<div class="btns"><button class="btn sec press" data-close>关闭</button><button class="btn pri press" id="mm-latest">查看最近的合并</button></div>', { kind: 'unmerge' });
    $('#mm-latest').onclick = function () { unmergeSheet(rec.new_mac, rec.after); };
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
      return '<div class="mm-row"><span class="t mono" style="font-size:12px">' + esc(it.old_mac) + ' → ' + esc(it.new_mac) + '</span><span></span><span class="s">原「' + esc(it.old_name || it.old_mac) + '」并入「' + esc(it.new_name || it.new_mac) + '」' + (it.auto ? '（自动无感继承）' : '') + (it.review ? ' · 需手动核对' : '') + (it.archive === false ? ' · 未查到合并前归档' : '') + (it.after ? ' · 请先拆分 ' + esc(it.after) : '') + '</span>' +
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
function simAddSheet() {
  var types = S.sim && Array.isArray(S.sim.types) && S.sim.types.length ? S.sim.types : Object.keys(SIM_T), pick = 'phone';
  sheet('<h3>添加模拟设备</h3><div class="sub">留空的项会随机生成；速率写成 3m / 512k / 字节数</div>' +
    '<label class="field">名称' + inp('sd-name', '', '', 'maxlength="32" placeholder="模拟-客厅电视" style="font-family:var(--font)"') + '</label>' +
    '<div class="note" style="margin:10px 0 6px">类型</div><div class="dchips" id="sd-type">' + types.map(function (k) { var t = SIM_T[k] || [k, devSvg('router', 'mini')]; return '<button class="dchip cat' + (k === pick ? ' on' : '') + '" data-sdt="' + esc(k) + '">' + t[1] + ' ' + esc(t[0]) + '</button>'; }).join('') + '</div>' +
    '<div class="grid2" style="margin-top:12px"><label class="field">下行速率' + inp('sd-rx', '', 'B/s', 'maxlength="16" placeholder="3m" autocapitalize="off"') + '</label><label class="field">上行速率' + inp('sd-tx', '', 'B/s', 'maxlength="16" placeholder="200k" autocapitalize="off"') + '</label></div>' +
    '<label class="field" style="margin-top:10px">应用（规则库 id）' + inp('sd-app', '', '', 'maxlength="32" placeholder="douyin / bilibili / wechat，留空随机" autocapitalize="off" style="font-family:var(--mono)"') + '</label>' +
    '<div class="btns" style="margin-top:14px"><button class="btn sec press" data-close>取消</button><button class="btn pri press" id="sd-ok">添加</button></div>');
  $('#sd-type').onclick = function (e) { var t = evEl(e), b = t && t.closest ? t.closest('[data-sdt]') : null; if (!b) return; pick = b.getAttribute('data-sdt'); $$('#sd-type [data-sdt]').forEach(function (x) { x.classList.toggle('on', x === b); }); };
  var submit = $('#sd-ok');
  submit.onclick = function () {
    var p = { type: pick }, re = /^\d+(\.\d+)?\s*[kmg]?$/i, rx = $('#sd-rx').value.trim(), tx = $('#sd-tx').value.trim(), nm = $('#sd-name').value.trim(), ap = $('#sd-app').value.trim().toLowerCase();
    if (rx && !re.test(rx)) { toast('下行速率格式：3m / 512k / 字节数', 'err'); return; }
    if (tx && !re.test(tx)) { toast('上行速率格式：3m / 512k / 字节数', 'err'); return; }
    if (nm) p.name = nm; if (rx) p.rx = rx.replace(/\s+/g, ''); if (tx) p.tx = tx.replace(/\s+/g, ''); if (ap) p.app = ap;
    var fields = $$('#sheet input'), values = fields.map(function (el) { return el.value; });
    busyWhile(submit, api.action('sim_device_add', p)).then(function (r) {
      var dj = detailJSON(r);
      var unchanged = pick === p.type && fields.every(function (el, i) { return el.value === values[i]; });
      if (submit === $('#sheet.show #sd-ok') && unchanged) closeSheet();
      toast('已添加 ' + (dj.name || nm || '模拟设备') + (S.sim && !S.sim.enabled ? ' · 记得打开模拟环境' : ''));
      return Promise.all([loadSim(), globalRefresh()]);
    }).then(function () { paintSimBanner(); if (S.page === 'settings') renderSettings(false); }).catch(function (e) { toast(errText(e), 'err'); });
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
function remoteUrl() { var i = S.ifaceInfo || {}, h = i.gateway || i.ip || S.hotspot.ip; return h ? 'https://' + h + ':8443' : ''; }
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
var SET_VAULT = { lastSha: '', lastCount: 0, lastRestored: 0 };
function slaCaptureRows(sla) {
  var count = function (n) { return Number.isInteger(n) && n >= 0 ? String(n) : '未统计'; };
  var marker = function (b) { return b === true ? '有' : b === false ? '无' : '未知'; };
  var qos = sla.qos_fallback_active, uplink = sla.uplink_unsupported;
  return sItem(['gray', 'refresh'], 'DPI 启动 / 保护记录', '累计启动 · 近 60 秒保护记录，含启动预记',
    val(count(sla.dpid_restart_count) + ' / ' + count(sla.dpid_crash_recent))) +
    sItem(['gray', 'flask'], '能力降级标记', 'QoS 回退 / 上行受限，仅表示标记文件存在',
      val(marker(qos) + ' / ' + marker(uplink), qos === false && uplink === false ? '' : 'warn'));
}
// 设备页的白名单重读和回滚横幅的诊断导出在首次进入设置前就可用。
window.HNCSettingsActions = {
  retrySettingsRead: function (el, alerts) {
    var read = alerts ? loadAlertConfig : loadConfig;
    return busyWhile(el, read().catch(function (e) { toast(errText(e), 'err'); })).then(function () {
      if (alerts) paintUsage();
      if (S.page === 'settings') renderSettings(false);
      else if (S.page === 'devices') renderDevices(false);
    });
  },
  debugBundle: function (btn) {
    btn.disabled = true; toast('正在生成诊断包（最长约 2 分钟）…');
    api.action('debug_bundle', {}).then(function (r) {
      var d = detailJSON(r), name = d.name || String(r.detail || '').split('/').pop();
      if (KSU && /^[A-Za-z0-9._-]+$/.test(name)) return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + name) + ' /sdcard/Download/ && echo ok').then(function () { toast('诊断包已存到 /sdcard/Download/' + name); });
      if (!KSU && name) { downloadExport(name, '/api/exports/' + encodeURIComponent(name)); toast('诊断包已生成 · ' + name); return; }
      toast('诊断包已生成');
    }).catch(function (e) { toast(errText(e), 'err'); }).then(function () { btn.disabled = false; });
  }
};

// 设备卡片和统计页共用本文件的访问器。完整设置、诊断和备份界面只在进入时装载。
// 管理器直接读取相对路径，不需要网络、动态代码执行或第二套页面。
// 主页面保留提交状态，实际的表单写入随设置面板一起装载。
var qosSaving = false, aqmSaving = false, webAccessBusy = false;
var hotspotSettingsBusy = false, bandwidthBusy = false;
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
function loadPower(ref) {
  var accept = statusReader(null, { duringWrite: true });
  return api.getSafe('/api/power', ref ? { refresh: '1' } : null, null).then(function (r) {
    if (!accept('powerReadSeq')) return;
    S.power = r;
    paintPower();
    if (!ref) return;
    if (!r || r.reason_code === 'power_stats_read_failed') return toast('采样读取失败，请重试', 'err');
    if (r.reason_code === 'power_stats_stale' || (Number.isFinite(r.ts) && Number.isFinite(r.sampled_at) && r.sampled_at > 0 && r.ts - r.sampled_at > 600)) {
      return toast('样本已过期，请重试', 'warn');
    }
    if (r.reason_code === 'power_stats_missing') return toast('暂无可用样本，请重试', 'warn');
    if (r.reason_code === 'power_stats_invalid' || !Number.isFinite(r.ts) || !Number.isFinite(r.sampled_at) || r.sampled_at <= 0 || r.sampled_at > r.ts) {
      return toast('采样时间或数据无效，请重试', 'warn');
    }
    var pending = r.reason_code === 'power_stats_pending';
    if (r.refreshed === false) return toast('沿用 ' + ago(r.sampled_at, r.ts) + '的样本' + (pending ? '，等待有效窗口' : ''), 'warn');
    if (r.refreshed !== true) return toast('未确认新采样，请核对最近采样时间', 'warn');
    if (r.persisted === false) return toast('已采样，后台报告保存失败', 'warn');
    if (pending) return toast('已采样，等待有效的统计窗口', 'warn');
    if (r.available !== true || r.reason_code || !r.total || r.total.cpu_available !== true || !Number.isFinite(r.total.cpu_pct_5m)) {
      return toast('采样结果无效，请重试', 'warn');
    }
    toast('已刷新守护进程功耗采样');
  });
}
function powerSchedule(x) {
  if (x.schedule_available !== true || !Number.isFinite(x.wakeups_per_min)) return '调度数据不可用';
  return '线程调度约 ' + Math.round(x.wakeups_per_min) + ' 次/分';
}
function powerSummary(p) {
  if (!p) return '查看进程 CPU、线程调度和内存';
  if (p.reason_code === 'power_stats_stale') return '样本已过期，请刷新';
  if (p.reason_code === 'power_stats_invalid') return '样本无效，请刷新';
  if (p.reason_code === 'power_stats_read_failed') return '采样读取失败';
  if (p.available !== true || !p.total || p.total.cpu_available !== true || !Number.isFinite(p.total.cpu_pct_5m)) return '等待有效样本';
  return '合计 CPU ' + p.total.cpu_pct_5m.toFixed(2) + '% · ' + powerSchedule(p.total);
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
  if (p.sampled_at && p.reason_code !== 'power_stats_invalid') note += ' 最近采样 ' + ago(p.sampled_at, p.ts) + '。';
  el.innerHTML = '<div class="note">' + esc(note) + '</div>' + rows + tips + refresh;
}
// 设置值、转发器健康和链条读回是三条证据，关闭配置也可能仍有待撤销的规则。
function dnsObservation(r) {
  if (!r || r.ok === false || typeof r.enabled !== 'boolean') return { text: 'DNS 配置未确认', unknown: true };
  var configured = r.enabled ? '已配置开启' : '已配置关闭';
  var detail = r.last_error || (r.failopen && r.failopen.reason) || '';
  var suffix = detail ? ' · ' + (DNS_ST[detail] || detail) : '';
  if (r.config_valid !== undefined && r.config_valid !== true) {
    var runtime = r.cleanup_pending === true ? '旧规则撤销待核验' : r.active === true ? '仍有接管规则' : '运行状态待核验';
    return { text: 'DNS 配置未确认，请重新读取 · ' + runtime + suffix, unknown: true };
  }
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
  'DNS config unreadable; preserved': '配置暂不可读，已保留原文件',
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
  if (state.active || r.state === 'failopen') {
    var successRow = function (label, count, rate) {
      if (count === 0 && rate === null) return '<dt>' + label + '</dt><dd>暂无样本</dd>';
      if (!Number.isSafeInteger(count) || count < 1 || !Number.isFinite(rate) || rate < 0 || rate > 1) return '';
      return '<dt>' + label + '</dt><dd class="num">' + (rate * 100).toFixed(1) + '%（' + count + ' 次）</dd>';
    };
    h += successRow('设备转发成功率', st.upstream, st.upstream_success_rate);
    h += successRow('自检成功率', st.selftests, st.selftest_success_rate);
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
  var h = r.user_rules_error ? '<div class="note err">' + esc(r.user_rules_error) + '</div>' : '<div class="note" style="margin-bottom:-2px">你纠正过的（' + ur.length + '）</div>' + (ur.length ? '<div class="dbox">' + ur.map(function (x) {
    return '<div class="row2"><span class="k" style="color:var(--text-1);min-width:0;overflow-wrap:anywhere"><span class="badge b-acc">' + (FPK_T[x.kind] || esc(x.kind)) + '</span> <span class="mono">' + esc(x.kind === 'ja4' ? String(x.value).slice(0, 18) + '…' : (x.port ? (String(x.value).indexOf(':') >= 0 ? '[' + x.value + ']' : x.value) + ':' + x.port : x.value)) + '</span> → ' + esc(x.app_name || x.app_id) + (x.scope === 'device' ? ' · 仅 ' + esc(x.mac) : ' · 所有设备') + (x.expires ? ' <span class="note">· ' + Math.max(0, Math.ceil((num(x.expires) - Date.now() / 1000) / 86400)) + ' 天后过期</span>' : '') + '</span><button class="linkish danger" data-fpdel="' + esc(x.id) + '">撤销</button></div>';
  }).join('') + '</div>' + (ur.length > 1 ? '<button class="linkish danger" data-fpdel="__all" style="justify-self:start">全部撤销</button>' : '') : '<div class="note">还没有。在设备卡「实时连接 → 点一条连接 → 纠正识别」里添加。</div>');
  if (S.fpWarning) h = '<div class="note warn" role="status">' + esc(S.fpWarning) + '</div>' + h;
  var use = ln.filter(function (x) { return x.usable; });
  h += '<div class="note" style="margin-bottom:-2px">自动学会的特征（' + use.length + ' 个可用 / 共 ' + ln.length + ' 个观察中）</div>' +
    (use.length ? '<div class="dbox">' + use.slice(0, 12).map(function (x) {
      return '<div class="row2"><span class="k" style="color:var(--text-1)">' + esc(x.name || x.app_id) + ' <span class="note mono">' + esc(String(x.ja4).slice(0, 10)) + ' · ' + esc(x.port_class || '') + (x.qtp ? ' · ' + esc(String(x.qtp).replace(/^qtp1_/, '').slice(0, 8)) : '') + '</span></span><span class="v">' + pct100(x.purity) + '% · ' + num(x.devices) + ' 台</span></div>';
    }).join('') + '</div>' : '<div class="note">还在学习：同一个连接特征在 ≥2 台设备上见过 20 次以上、且 90% 都属于同一个应用后才会启用。</div>') +
    '<div class="note">累计观察 ' + num(st.flows_seen) + ' 条连接 · 靠特征认出 ' + num(st.flows_attributed_by_fp) + ' 条。加密特征只在看不到域名（如直连 IP）时辅助兜底，不会覆盖规则库。</div>';
  el.innerHTML = h;
  var sw = $('[data-foldkey="fpl"] .s'); if (sw) sw.textContent = r.user_rules_error ? '纠正记录不可读' : ur.length + ' 条纠正 · ' + use.length + ' 个可用特征';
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
  return (state === 'partial' ? '本机部分记录 · ' : '本机 ') + num(r.samples) + ' 条样本 · 综合覆盖 ' + evalCoverage(m) + ' · 准确 ' + evalAcc(m);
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
  return m && !m.accuracy_na && Number.isSafeInteger(m.judged) && m.judged > 0 && Number.isFinite(m.accuracy) && m.accuracy >= 0 && m.accuracy <= 1 ? pct100(m.accuracy) + '%' : '—';
}
function evalCoverage(m, samples) {
  if (samples === undefined && m) samples = m.samples;
  return m && Number.isSafeInteger(samples) && samples > 0 && Number.isFinite(m.coverage) && m.coverage >= 0 && m.coverage <= 1 ? pct100(m.coverage) + '%' : '—';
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
  if (Number.isSafeInteger(r.generated_at) && r.generated_at > 0 && r.generated_at <= 8640000000000) {
    h += '<div class="note">历史样本回算时间 ' + esc(new Date(r.generated_at * 1000).toLocaleString()) + '</div>';
  }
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
    '<div class="note">覆盖率按本机样本中给出应用判断的比例计算。准确率只比较有包名对照的判断（本次可判 ' + num(comb.judged) + ' 条），不能推算热点客户端识别率。普通域名未命中纠正或规则时，综合判断保留未知。加密特征一栏单独统计其识别能力。</div>';
  // 各方法一行
  h += '<dl class="kv">';
  EVAL_M.forEach(function (x) {
    var mm = m[x[0]] || {};
    h += '<dt>' + x[1] + '</dt><dd class="num">覆盖 ' + evalCoverage(mm) + ' · 准确 ' + evalAcc(mm) + ' <span class="note">(' + num(mm.predicted) + '/' + num(mm.samples) + (mm.judged != null && !mm.accuracy_na ? ' · 可判 ' + num(mm.judged) : '') + ')</span></dd>';
  });
  h += '</dl>';
  // QUIC 样本特征对比
  var qq = r.quic || {};
  if (Number.isSafeInteger(qq.samples) && qq.samples > 0) {
    var qw = qq.fp_with_qtp || {}, qj = qq.fp_ja4_only || {};
    h += '<div class="note">QUIC 加密流量特征覆盖 ' + evalCoverage(qw, qq.samples) + ' · 准确 ' + evalAcc(qw) + '（基础特征：覆盖 ' + evalCoverage(qj, qq.samples) + ' · 准确 ' + evalAcc(qj) + '）· 共 ' + num(qq.samples) + ' 条样本</div>';
  }
  // 应用打开瞬间特征学习
  var su = r.startup;
  if (su) {
    // 训练天数不代表采到前台切换。旧版未上报可判事件总数，仅有切换对照时沿用其统计。
    var days = Number.isSafeInteger(su.days) && su.days >= 2;
    var sw = evalAcc({ judged: su.switches, accuracy: su.switch_rate });
    var judged = su.events_judged === undefined && sw !== '—' ? su.events : su.events_judged;
    var events = Number.isSafeInteger(su.events) && judged <= su.events ? judged : 0;
    var eventRate = evalAcc({ judged: events, accuracy: su.event_accuracy });
    h += '<div class="note" style="margin-bottom:-2px">应用启动特征学习（按天交叉验证）</div><div class="note">已掌握 ' + num(su.apps_learned) + ' 个应用' +
      (days ? ' · 切换识别率 ' + sw + (sw === '—' ? '（暂无切换对照）' : '（' + num(su.switch_hit) + '/' + num(su.switches) + ' 次切换）') +
        ' · 事件准确率 ' + eventRate + (eventRate === '—' ? '（暂无可判事件）' :
          su.events_judged === undefined ? '（旧版统计）' : '（可判 ' + events + '/' + su.events + ' 次）') : ' · ' + esc(su.note || '样本不足 2 天，无法交叉验证')) +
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
  if (r.source_error) return r.source_error;
  if (Object.keys(r.storage_errors || {}).length) return '已导入的规则读取异常，请先保存原件';
  if (r.activation && r.activation.inactive && r.activation.inactive.length) return '已存 ' + num(r.activation.stored) + ' 条导入规则 · 可采用 ' + num(r.activation.active) + ' 条';
  var ex = r.exportable || {}, im = r.imported || {};
  return '可导出 ' + num(ex.domain_rules) + ' 条域名规则 · ' + num(ex.fingerprints) + ' 个特征 · ' + num(ex.startup) + ' 个启动特征' + (num(im.domain_rules) + num(im.fingerprints) + num(im.startup) ? ' · 已导入 ' + num(im.suffixes) + ' 个域名' : '');
}
function rulepackFold() {
  return sFold('rpack', ['green', 'down'], '我的规则包', '<span id="rpack-sum">' + esc(rulepackSumTxt()) + '</span>',
    '<div id="rpack-body" data-keep><div id="rpack-error" class="note err" hidden></div><div id="rpack-editor"><div class="note">展开后加载</div></div></div>');
}
var rulepackReadSeq = 0, rulepackPending = 0, currentRulepackWrite;
function rulepackHasEntries(counts) {
  return !!counts && num(counts.domain_rules) + num(counts.suffixes) + num(counts.fingerprints) + num(counts.startup) > 0;
}
function validRulepackCounts(counts) {
  return counts && typeof counts === 'object' && !Array.isArray(counts) &&
    ['domain_rules', 'suffixes', 'fingerprints', 'startup'].every(function (key) {
      return !(key in counts) || (Number.isSafeInteger(counts[key]) && counts[key] >= 0);
    });
}
function loadRulepack(afterWrite) {
  var seq = ++rulepackReadSeq, write = currentRulepackWrite;
  return api.get('/api/dpi_rulepack', { summary: 1 }, { timeout: 10000 })
    .catch(function (e) { return { err: errText(e) }; })
    .then(function (r) {
      if (seq !== rulepackReadSeq) return;
      var broken = r && Object.keys(r.storage_errors || {}).length > 0;
      if (!r || (!r.err && !broken && !validRulepackCounts(r.imported))) {
        r = { err: '规则包摘要不完整' };
      }
      if (r.err || broken) {
        if (afterWrite) toast('规则包数量未确认，请重新读取', 'warn');
      } else if (write && write === currentRulepackWrite && write.overlap && write.expected != null &&
          write.expected !== rulepackHasEntries(r.imported)) {
        S.rpackRep = { err: '导入与清除操作冲突，请核对当前已导入的数量' };
        toast(S.rpackRep.err, 'warn');
        write.expected = null;
      }
      S.rpack = r;
      paintRulepack();
      if (write && write === currentRulepackWrite) {
        var known = !r.err && !broken;
        if (known && write.finish && !(S.rpackRep && S.rpackRep.err)) write.finish();
        write.finish = null;
        if (known && !rulepackPending) currentRulepackWrite = null;
      }
    });
}
var RPK_SKIP = { bad_fp_scope: '无法确定指纹匹配范围', bad_matcher: '不支持的域名匹配方式', no_app: '禁止归属应用', id_conflict: '应用标识已占用', conflict: '和本机规则冲突', already_local: '本机已有', public_suffix: '公共后缀', shared_apex: '共享基础设施', bad_suffix: '域名不合法', bad_id: 'id 不合法', bad_category: '类别本机没有', bad_attach: '挂靠目标不合法', bad_ja4: '特征不合法', bad_qtp: 'QUIC 参数特征不合法', bad_port: '端口类不合法', bad_alpn: 'ALPN 不合法', bad_value: '数值不合法', bad_token: '启动特征不合法', too_few_tokens: '启动特征太少', bad_entry: '格式不对' };
function rulepackActivationHtml(a) {
  if (!a) return '';
  var missed = Array.isArray(a.inactive) ? a.inactive : [], displaced = Array.isArray(a.displaced) ? a.displaced : [];
  var shadowed = Array.isArray(a.shadowed) ? a.shadowed : [];
  var hidden = new Set(shadowed), listed = new Set(missed.concat(displaced));
  var other = Array.isArray(a.excluded) ? a.excluded.filter(function (id) { return !listed.has(id); }) : [];
  function ids(title, list) {
    return list.length ? '<details><summary>' + title + ' ' + list.length + ' 条</summary><div class="mono" style="max-height:12em;overflow:auto;overflow-wrap:anywhere">' + esc(list.join(' · ')) + '</div></details>' : '';
  }
  return '<div class="note' + (missed.length || displaced.length ? ' warn' : '') + '">已存 ' + num(a.stored) + ' 条导入规则，按当前目录编译可采用 ' + num(a.active) + ' 条。实际重载待确认。' +
    ids('因容量限制未采用', missed.filter(function (id) { return !hidden.has(id); })) + ids('无效或被同名规则覆盖', shadowed) + ids('本次被替换', displaced) + ids('其他容量外应用', other) + '</div>';
}
function rulepackRecoveryHtml(errors) {
  var labels = { domains: '域名', fingerprints: '指纹', startup: '启动指纹' };
  var keys = Object.keys(labels).filter(function (key) { return errors && errors[key]; });
  if (!keys.length) return '';
  return '<div class="note warn">已导入分包读取异常，无法确认完整数量。请在清除前下载原件，原件仅供私人恢复。' +
    keys.map(function (key) {
      return '<div style="overflow-wrap:anywhere">' + esc(errors[key]) + '</div><button type="button" class="btn sec press" data-act="rpack-recover" data-part="' + key + '">下载' + labels[key] + '原件</button>';
    }).join('') + '</div>';
}
// 原件必须按原始字节下载。管理器通过受认证的本地 HTTP 接口落盘，避免解析或二次序列化。
function downloadRuleFile(btn, part) {
  var custom = part === 'custom';
  if (!custom && ['domains', 'fingerprints', 'startup'].indexOf(part) < 0) return;
  var url = custom ? '/api/dpi_rules?download=1' : '/api/dpi_rulepack?recover=' + part;
  var name = (custom ? 'hnc-user-domains-' : 'hnc-recovery-' + part + '-') + Date.now() + '.json';
  if (!KSU) { downloadExport(name, url); return; }
  var dst = '/sdcard/Download/' + name, tmp = dst + '.part';
  return busyWhile(btn, loadSecret().then(function (secret) {
    var cfg = secret ? 'header = ' + JSON.stringify('X-HNC-Local-Admin: ' + secret) + '\n' : '';
    var cmd = "printf '%s' " + sq(cfg) + " | curl -q --noproxy '*' --config - -g -fsS --connect-timeout 2 --max-time 15";
    return shell('mkdir -p /sdcard/Download && _status=$(' + cmd + ' -w "%{http_code}" ' + sq(API_BASE + url) +
      ' -o ' + sq(tmp) + ') && [ "$_status" = 200 ] && mv ' + sq(tmp) + ' ' + sq(dst) +
      ' || { rm -f ' + sq(tmp) + '; exit 1; }', 18000);
  }).then(function () { toast('已保存到 ' + dst); }).catch(function (e) { toast(errText(e), 'err'); }));
}
function rulepackRepHtml(rep) {
  if (!rep) return '';
  if (rep.err) return '<div class="note err">' + esc(rep.err) + '</div>';
  var warning = rep.warning ? '<div class="note warn" role="status">' + esc(rep.warning) + '</div>' : '';
  if (warning && !rep.added) return warning;
  var a = rep.added || {}, m = rep.merged || {}, u = rep.unchanged || {}, sk = rep.skipped || {};
  var skl = Object.keys(sk).filter(function (k) { return num(sk[k]); }).map(function (k) { return (RPK_SKIP[k] || k) + ' ' + num(sk[k]); });
  return warning + (rep.preview && rep.preview.displaced && rep.preview.displaced.length ? rulepackActivationHtml(rep.preview) : '') + '<div class="note">已保存：新增 ' + num(a.suffixes) + ' 个域名（' + num(a.domain_rules) + ' 条规则）· ' + num(a.fingerprints) + ' 个特征 · ' + num(a.startup) + ' 个启动特征' +
    (num(m.suffixes) + num(m.fingerprints) + num(m.startup) ? '；合并 ' + num(m.suffixes) + ' 个域名 · ' + num(m.fingerprints) + ' 个特征 · ' + num(m.startup) + ' 个启动特征' : '') +
    (num(u.suffixes) + num(u.fingerprints) + num(u.startup) ? '；已有未变 ' + num(u.suffixes + u.fingerprints + u.startup) + ' 条' : '') + '</div>' +
    (skl.length ? '<div class="note warn">跳过：' + esc(skl.join('、')) + '</div>' : '') +
    (Array.isArray(rep.conflicts) && rep.conflicts.length ? '<div class="note mono" style="font-size:11px;overflow-wrap:anywhere">' + esc(rep.conflicts.slice(0, 5).join(' · ')) + '</div>' : '');
}
function paintRulepack() {
  var el = $('#rpack-editor'), error = $('#rpack-error'), r = S.rpack; if (!el || !r) return;
  var sm = $('#rpack-sum'); if (sm) sm.textContent = rulepackSumTxt();
  el.hidden = !!r.err;
  error.hidden = !r.err;
  if (r.err) {
    error.innerHTML = esc(r.err) + ' · 当前数量未确认 <button class="linkish" data-act="rpack-retry">重新读取</button>';
    return;
  }
  var src = r.sources || {}, ex = r.exportable || {}, im = r.imported || {}, uc = src.user_corrections || {};
  var pr = function (x) { return num((x || {}).rules); };
  var broken = Object.keys(r.storage_errors || {}).length > 0;
  var h = (r.source_error ? '<div class="note warn">' + esc(r.source_error) + '，无法生成完整规则包</div>' : '') +
    rulepackRecoveryHtml(r.storage_errors) + (r.activation_error ? '<div class="note warn">' + esc(r.activation_error) + '</div>' : rulepackActivationHtml(r.activation)) +
    '<div class="note">可导出：域名规则 ' + num(ex.domain_rules) + ' 条（自动扩展 ' + pr(src.auto_expanded) + ' / 晋升 ' + pr(src.auto_promoted) + ' / 自定义 ' + pr(src.user_custom) + ' / 纠正 ' + num(uc.domain) + '）· 加密特征 ' + num(ex.fingerprints) + ' 条 · 启动特征 ' + num(ex.startup) + ' 个应用</div>' +
    '<div class="row" data-mkey="rpack-note-row" style="padding:4px 0;min-height:0"><span class="box" style="flex:1"><input data-keep id="rpack-note" maxlength="60" placeholder="备注（可空，例如「家里的手机」）"></span></div>' +
    '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">包含已导入的</div><div class="s">' + (broken || r.source_error ? '部分分包无法读取，暂不能完整导出' : '已导入 ' + num(im.suffixes) + ' 个域名 · ' + num(im.fingerprints) + ' 个特征 · ' + num(im.startup) + ' 个启动特征（别人给你的）') + '</div></span>' + toggle(!!(el.querySelector('#rpack-inc[aria-checked="true"]')), 'id="rpack-inc" data-local="rpack-inc" aria-label="包含已导入的"') + '</div>' +
    '<div class="btns"><button class="btn pri press" data-act="rpack-export">导出</button></div>' +
    '<div class="note" style="margin-bottom:-2px">导入</div>' +
    '<div class="row" data-mkey="rpack-file-row" style="padding:4px 0;min-height:0"><input data-keep id="rpack-file" type="file" accept=".json,application/json" style="flex:1;min-width:0"></div>' +
    '<textarea data-keep id="rpack-text" rows="3" placeholder="或者把规则包 JSON 粘贴到这里" style="width:100%;box-sizing:border-box;font-size:12px"></textarea>' +
    '<div class="btns" data-mkey="rpack-actions"><button class="btn sec press" data-act="rpack-import">导入</button>' +
    (broken || num(im.domain_rules) + num(im.fingerprints) + num(im.startup) ? '<button class="btn sec danger press" data-act="rpack-clear">清除已导入</button>' : '') + '</div>' +
    '<div id="rpack-rep">' + rulepackRepHtml(S.rpackRep) + '</div>' +
    '<div class="note">只包含这台手机自己学到的和你自己加的规则，不含模块自带规则，也不含任何设备的 MAC / IP。导入的规则只用来给流量贴应用标签；和本机规则冲突的条目会被跳过。</div>';
  // 刷新摘要不能重建用户正在填写的表单。尤其文件选择器无法靠给 value 赋值恢复。
  morph(el, h);
}
function rulepackExport(btn) {
  var note = ($('#rpack-note') || {}).value || '', inc = $('#rpack-inc');
  var p = { note: note.trim() }; if (inc && inc.getAttribute('aria-checked') === 'true') p.include_imported = '1';
  btn.disabled = true;
  return api.action('dpi_rulepack_export', p, { timeout: 20000, maxTime: 18 }).then(function (r) {
    var d = detailJSON(r), name = String(d.name || '');
    if (!r || r.ok === false || !/^[A-Za-z0-9._-]+$/.test(name)) throw new Error(r && (r.error || r.detail) || '未收到规则包文件名');
    if (KSU) return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + name) + ' /sdcard/Download/ && echo ok').then(function () { toast('规则包已存到 /sdcard/Download/' + name); });
    downloadExport(name, '/api/exports/' + encodeURIComponent(name)); toast('规则包已生成 · ' + name);
  }).catch(function (e) { toast(errText(e), 'err'); }).then(function () { btn.disabled = false; });
}
// 回执顺序不能证明服务端执行顺序。迟到的写入只触发读回，不重放写入或覆盖新报告。
function writeRulepack(btn, send, clearDraft) {
  var write = currentRulepackWrite = { overlap: rulepackPending > 0 };
  rulepackPending++;
  var task = send(write).then(function (rep) {
    if (write !== currentRulepackWrite) return;
    if (!rep || rep.ok !== true) throw new Error(rep && rep.error || '规则包提交未确认');
    if (clearDraft) {
      if ([rep.added, rep.merged, rep.unchanged].some(rulepackHasEntries)) write.expected = true;
      S.rpackRep = rep;
    } else {
      write.expected = false;
      S.rpackRep = rep.status === 'partial' ? { warning: rep.detail } : null;
    }
    write.finish = function () {
      if (clearDraft && !write.overlap) clearDraft();
      if (S.rpackRep && S.rpackRep.warning) toast(S.rpackRep.warning, 'warn');
      else if (rep.preview && rep.preview.inactive && rep.preview.inactive.length) toast('已保存，' + rep.preview.inactive.length + ' 条规则因容量限制未采用', 'warn');
      else toast(clearDraft ? '规则包已保存，等待重载' : '已清除导入的规则');
    };
  }).catch(function (e) {
    if (write !== currentRulepackWrite) return;
    S.rpackRep = { err: errText(e) };
    var rp = $('#rpack-rep'); if (rp) rp.innerHTML = rulepackRepHtml(S.rpackRep);
    toast(S.rpackRep.err, 'err');
  }).then(function () {
    rulepackPending--;
    if (write.sent) return loadRulepack(true);
  });
  return busyWhile(btn, task);
}
function rulepackClear(btn) {
  return writeRulepack(btn, function (write) {
    write.sent = true;
    return api.action('dpi_rulepack_clear');
  });
}
function rulepackImport(btn) {
  var f = $('#rpack-file'), ta = $('#rpack-text');
  var file = f && f.files && f.files[0], draft = ta ? ta.value : '';
  var readTxt = file ? new Promise(function (ok, no) {
    var fr = new FileReader(); fr.onload = function () { ok(String(fr.result || '')); }; fr.onerror = function () { no(new Error('读取文件失败')); }; fr.readAsText(file);
  }) : Promise.resolve(draft);
  return writeRulepack(btn, function (write) {
    return readTxt.then(function (txt) {
      if (write !== currentRulepackWrite) return;
      txt = String(txt || '').trim();
      if (!txt) throw new Error('先选择规则包文件，或把 JSON 粘贴进来');
      var o; try { o = JSON.parse(txt); } catch (e) { throw new Error('JSON 格式错误：' + e.message); }
      if (!o || o.format !== 'hnc-rulepack') throw new Error('这不是 HNC 规则包');
      if (txt.length > 1258291 || new Blob([txt]).size > 1258291) throw new Error('规则包超过 1.2 MiB');
      write.sent = true;
      return api.post('/api/dpi_rulepack', { pack: txt }, { timeout: 30000, maxTime: 28 });
    });
  }, function () {
    if (file && f.files[0] === file) f.value = '';
    if (!file && ta && ta.value === draft) ta.value = '';
  });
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
  var file = S.logFile, seq = S.logSeq = (S.logSeq || 0) + 1;
  function current() { return seq === S.logSeq && file === S.logFile && el === $('#logv'); }
  S.logText = '';
  el.setAttribute('data-keep', '');
  el.textContent = '正在读取日志…';
  api.get('/api/logs', { file: file === 'combined' ? 'combined' : file + '.log', tail: 300 }, { timeout: 10000 }).then(function (r) {
    if (!current()) return;
    S.logText = r.content || '';
    var lines = S.logText.split('\n').filter(Boolean).slice(-300);
    el.innerHTML = lines.length ? lines.map(function (ln) { var c = /\b(ERR|ERROR|FAIL|FATAL|panic)\b|失败|错误/i.test(ln) ? 'E' : /\bWARN|WARNING\b|警告/i.test(ln) ? 'W' : 'I'; return '<div class="' + c + '">' + esc(ln) + '</div>'; }).join('') : '<div class="t">(空)</div>';
    el.scrollTop = el.scrollHeight;
  }).catch(function (e) {
    if (!current()) return;
    S.logText = '';
    el.innerHTML = '<div class="E">' + esc(errText(e)) + '</div>';
  });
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
function fxRefresh() { applyTheme(); navSync(); if (S.page === 'settings') renderSettings(false); }
function fxDemo(k) {
  if (k === 'sheet') sheet('<h3>弹层演示</h3><div class="sub">平滑弹出；按住顶部往下拖或点击空白处即可关闭</div>' +
    '<div class="dbox"><div class="row2"><span class="k">弹簧手感</span><span class="v">' + (FX.spring === 'bouncy' ? '有弹性（灵动回弹）' : '轻快（干脆利落）') + '</span></div><div class="row2"><span class="k">性能模式</span><span class="v">' + (PERF.low ? '已简化' : '完整') + '</span></div></div>' +
    '<button class="btn pri wide press" data-close style="margin-top:14px">好的</button>');
  else if (k === 'page') { go('devices'); setTimeout(function () { go('settings'); }, 1100); }
  else if (k === 'list') { var w = $('#p-settings .wrap'); stagger(w, 14); }
  else if (k === 'num') { var el = $('#fx-num'); if (el) tween(el, Math.round(Math.random() * 90000) / 100, 2); }
}
// 仅当并发写入或更晚的读取淘汰了首次回读时，再向最新代次读取一次。
function readAfterSettingChange(load) {
  var read = function () { return Promise.resolve(api._q).then(function () { return load(); }); };
  return read().then(function (c) { return c === null ? read() : c; });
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
  var hs = S.hotspot || {};
  if ((S.live && S.live.hotspot_state_available === false) || typeof hs.active !== 'boolean') return { label: '热点状态待确认，请稍后检查' };
  if (!hs.active) return { label: '热点未开启 · 待机' };
  if (!cs) return { label: '点「检查」查看' };
  if ((cs.iface && hs.iface && cs.iface !== hs.iface) || (cs === S.clsact &&
      (S.clsactRev !== S.hotspotRev || S.clsactSession !== S.dpiSession))) return { label: '热点或连接已变更，请重新检查' };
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
  var rev = S.hotspotRev, session = S.dpiSession;
  var seq = S.clsactCheckSeq = (S.clsactCheckSeq || 0) + 1;
  var show = function (check) {
    if (rev !== S.hotspotRev || session !== S.dpiSession || seq !== S.clsactCheckSeq) return;
    S.clsactRev = rev;
    S.clsactSession = session;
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
