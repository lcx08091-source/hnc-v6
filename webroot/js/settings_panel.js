/* 设置页专用内容。HTTP 按需加载，管理器和离线预览仍按索引中的顺序执行。 */
(function () {
'use strict';
if (window.HNCSettingsPanel || (document.currentScript && document.currentScript.hasAttribute('data-hnc-cancelled'))) return;

/* 在打开、恢复、手动刷新或提交后读状态。开关表示已保存的偏好，实际效果另看设备回读。 */
var openHotspotPanel = (function () {
  var path = '/api/hotspot_features', pending = null;
  var names = { usb: 'USB 自动共享', perf: '热点性能模式' };
  var opts = { maxTime: 16, timeout: 20000 };
  function valid(d) {
    return d && d.ok === true && typeof d.local === 'boolean' && typeof d.revision === 'string' &&
      d.revision.trim() && Object.keys(names).every(function (k) {
        var v = d[k];
        return v && typeof v.enabled === 'boolean' && typeof v.active === 'boolean' &&
          typeof v.available === 'boolean' && typeof v.state === 'string' && v.state.trim() && typeof v.detail === 'string';
      });
  }
  function blocked(d, k) {
    return !d.local || (!d[k].enabled && !d[k].available);
  }
  function item(d, k) {
    var v = d[k], usb = k === 'usb';
    var info = usb ? '系统支持时，从下次插线起每次仅尝试一次。需已解锁且处于充电或调试模式。保留文件传输（MTP）等模式，关闭开关不会中断当前共享。' :
      '仅调整热点接收队列的 CPU 分配（RPS），高温时回退。可能增加耗电和发热，实际效果因机型而异。';
    var label = '尚未生效', badge = 'b-warn';
    if (v.active) {
      label = usb ? '已检测到共享' : '已应用';
      badge = 'b-ok';
    } else if (v.state === 'restore_pending') label = '等待恢复';
    else if (v.state === 'failed' || v.state === 'error') label = '操作失败';
    else if (!v.available) label = '暂不可用';
    else if (!v.enabled) {
      label = '已关闭';
      badge = 'b-gray';
    } else if (v.state === 'thermal' || v.state === 'changed') label = usb ? '状态已变' : '已暂停';
    else if (usb && v.state === 'unconfirmed') label = '待确认';
    else if (v.state === 'armed') label = '等待插线';
    else if (v.state === 'skipped') label = '本次跳过';
    return '<section class="tool-block">' +
      '<div class="row" style="padding:0;min-height:44px">' +
      (usb ? gi('blue', 'bolt') : gi('orange', 'rocket')) +
      '<span class="tx"><span class="t">' + names[k] + '</span></span>' +
      toggle(v.enabled, 'data-hotspot-feature="' + k + '" aria-label="' + names[k] + '" aria-describedby="hf-' + k + '-info"') +
      '</div><div class="note" id="hf-' + k + '-info">' + info + '</div>' +
      '<div style="margin-top:8px;overflow-wrap:anywhere" id="hf-' + k + '-state">' +
      '<span class="badge ' + badge + '">' + label + '</span>' +
      (v.detail ? ' <span class="note">' + esc(v.detail) + '</span>' : '') + '</div></section>';
  }
  function open() {
    sheet('<h3>USB 共享与热点性能</h3><div class="sub">开关表示保存的设置。连接设备或切换热点后，可刷新查看实际状态。</div>' +
      '<div id="hf-panel"><div id="hf-fields"></div>' +
      '<div id="hf-status" class="note" role="status" style="margin:4px 0 12px"></div>' +
      '<div class="btns"><button class="btn sec press" data-close>关闭</button>' +
      '<button class="btn sec press" id="hf-read">' + ico('refresh') + '刷新状态</button></div></div>',
      { kind: 'hotspot-features', tall: true, onClose: function () { life.close(); } });
    var panel = $('#hf-panel'), fields = $('#hf-fields', panel), refresh = $('#hf-read', panel), state = null;
    var life = bindFeaturePanel(panel, pause, resume), verification;
    function status(text, warn) {
      var el = $('#hf-status', panel);
      el.className = warn ? 'note warn' : 'note';
      el.textContent = text;
    }
    function busy(val) {
      panel.setAttribute('aria-busy', String(val));
      refresh.disabled = val;
      $$('[data-hotspot-feature]', fields).forEach(function (button) {
        button.disabled = val || !state || blocked(state, button.getAttribute('data-hotspot-feature'));
      });
    }
    function pause() {
      // 连接和插线状态可能已变化，先撤下旧的生效标记和 USB 开启确认。
      state = null; fields.innerHTML = '';
      busy(false); refresh.disabled = true;
      status('等待恢复连接后重新读取共享与性能状态。', true);
    }
    function resume() {
      if (!pending) return read();
      var current = life.current();
      busy(true);
      status('等待上次保存完成…');
      pending.then(function () { if (current()) read(); });
    }
    function read() {
      if (!life.active()) return;
      var current = life.current(), write = verification && verification.write;
      var ack = verification && verification.ack, warning = verification && verification.warning;
      if (verification && verification.session !== S.dpiSession) { ack = null; warning = '上次保存结果待确认'; }
      busy(true);
      status(write ? '正在核对设置…' : '正在读取状态…');
      return api.get(path, null, opts).then(function (d) {
        if (!current()) return;
        if (!valid(d)) throw Error('invalid hotspot features');
        state = d; verification = null;
        fields.innerHTML = (d.local ? '' : '<div class="note warn">远程只读，请在热点手机上修改。</div>') + item(d, 'usb') + item(d, 'perf');
        busy(false);
        if (!write) return status('');
        if (valid(ack) && ack.local && d.local && d.revision === ack.revision &&
            ack[write.feature].enabled === write.enabled && d[write.feature].enabled === write.enabled) {
          return status('设置已保存并核对。实际状态见上方。');
        }
        status((warning || '保存结果与预期不符') + '，已重新读取当前设置。', true);
      }).catch(function (e) {
        if (!current()) return;
        state = null; verification = null;
        fields.innerHTML = '';
        busy(false);
        var reason = e.status === 401 || e.status === 403 ? '授权失效，请重新登录。' :
          e.status === 404 ? '当前版本不支持此功能。' : '无法读取状态，请检查连接后刷新。';
        status((write ? (warning || '保存结果待确认') + '。' : '') + reason, true);
      });
    }
    function save(k) {
      if (!life.active() || !state || blocked(state, k) || refresh.disabled || pending) return;
      var write = { revision: state.revision, feature: k, enabled: !state[k].enabled };
      var current = life.current(), session = S.dpiSession;
      busy(true);
      status(k === 'usb' && write.enabled ? '正在检查 USB 共享支持…' : '正在保存…');
      pending = api.post(path, write, opts).then(function (ack) { return { ack: ack }; }, function (err) {
        var msg = err.status === 409 ? '设置已变化或正在操作' :
          err.status === 403 || err.status === 401 ? '无权修改' : '保存结果待确认';
        return { warning: msg };
      }).then(function (result) {
        pending = null;
        verification = { write: write, ack: result.ack, warning: result.warning, session: session };
        if (current()) read();
      });
    }
    function confirmUSB(button) {
      var section = button.closest('section');
      if ($('#hf-confirm', section)) return;
      section.insertAdjacentHTML('beforeend',
        '<div id="hf-confirm" style="margin-top:12px"><div class="note warn">下次插线可能会与连接的电脑共享手机流量。请只连接可信设备。</div>' +
        '<div class="btns"><button class="btn sec press" id="hf-cancel">取消</button>' +
        '<button class="btn pri press" id="hf-enable">确认开启</button></div></div>');
      $$('[data-hotspot-feature]', fields).forEach(function (el) { el.disabled = true; });
      refresh.disabled = true;
      status('');
    }
    fields.onclick = function (e) {
      var target = evEl(e), button = target && target.closest && target.closest('button');
      if (!button) return;
      // 禁止全局 .toggle 处理器先行翻转开关，写入和读回都成功后才更新。
      e.stopPropagation();
      if (button.disabled || !state || !life.active() || pending) return;
      if (button.id === 'hf-cancel' || button.id === 'hf-enable') {
        $('#hf-confirm', fields).remove();
        busy(false);
        if (button.id === 'hf-enable') save('usb');
        return;
      }
      var key = button.getAttribute('data-hotspot-feature');
      if (key === 'usb' && !state.usb.enabled) confirmUSB(button);
      else if (key === 'usb' || key === 'perf') save(key);
    };
    refresh.onclick = function () { if (!refresh.disabled && !pending) read(); };
    syncFeaturePanel(true);
  }
  return open;
})();

// 这些行只由设置面板创建。数据读取与跨页动作继续使用首屏的共享逻辑。
// 共享与运行状态
function uploadCapability() {
  var htb = cap('tc_htb'), up = cap('uplink_supported'), police = cap('uplink_police_supported');
  if (htb === false || (up === false && police === false))
    return { status: '不支持', style: 'bad', detail: '无法限制单台或全局上传' };
  if (htb === true && up === false && police === true)
    return { status: '仅限速', style: 'warn', detail: '可限制单台上传，无法设置全局上行或排队（police）' };
  if (htb === true && up == null && police === true && cap('uplink_mode') === 'police')
    return { status: '部分确认', style: 'warn', detail: '可限制单台上传（police），全局上行和排队待确认' };
  if (htb === true && up === false)
    return { status: '待确认', style: 'warn', detail: '单台上传待确认，无法设置全局上行或排队' };
  if (htb === true && up === true && cap('ifb_supported') !== false && cap('tc_ifb') !== false && cap('uplink_mode') !== 'police')
    return { status: '支持', style: 'ok', full: true, detail: '可限制单台和全局上传，支持上行排队（IFB）' };
  return { status: '待确认', detail: '单台和全局上行能力待确认' };
}
// 只解释当前 Wi-Fi 热点的实际探测项。内核支持、规则回读和流量验证是三份独立证据。
function capabilityCard(scard, guard) {
  var hs = S.hotspot, c = S.caps || {}, active = hs.active === true && !!hs.iface;
  var rows = '', title = '待确认', tone = 'b-gray', sub = '开启 Wi-Fi 热点后可查看支持情况';
  var htb = cap('tc_htb'), upload = uploadCapability();
  var em = cap('tc_netem'), q = currentQdiscCaps(), chosen = q && q.chosen;
  var current = active && S.connected && c.schema === 2 && cap('probe_complete') === true;
  var limited = false, unknown = false;
  function row(icon, label, detail, state, style) {
    if (!state || state === '待确认') { state = '待确认'; unknown = true; }
    if (style === 'warn' || style === 'bad') limited = true;
    rows += sItem(['gray', icon], label, esc(detail), val(esc(state), style));
  }
  if (!S.connected) sub = '等待重新连接 HNC 服务';
  else if (hotspotStatusUnknown() || (hs.active && !hs.iface)) sub = '热点状态待确认，请稍后刷新';
  else if (!active) title = '待开热点';
  else if (!current) {
    var reason = S.capsReason;
    sub = !S.capsLoaded ? '读取中…' : reason === 'read_failed' ? '读取失败，请刷新状态' :
      reason === 'not_active' ? '热点尚未就绪，请稍后刷新' : reason === 'pending' ? '探测进行中，请稍后刷新' :
      reason === 'stale' || c.schema === 2 ? '结果已过期或接口已切换，请重新探测' :
      c.tc_htb != null ? '缺少当前接口的探测记录，请重新探测' : '尚未取得有效结果，请重新探测';
  } else {
    if (htb === true) row('gauge', '下行限速', '可限制单台和全局下载', '支持', 'ok');
    else if (htb === false) row('gauge', '下行限速', '当前内核或 tc 缺少 HTB', '不支持', 'bad');
    else row('gauge', '下行限速', '尚未确认 HTB');

    row('layers', '上行限速', upload.detail, upload.status, upload.style);

    if (htb === false || em === false) row('flask', '弱网模拟', '需要 HTB 和 netem', '不支持', 'bad');
    else if (htb !== true || em !== true) row('flask', '弱网模拟', '尚未确认延迟、抖动与丢包能力');
    else if (upload.full) row('flask', '弱网模拟', '可模拟延迟、抖动与丢包', '双向支持', 'ok');
    else if (cap('uplink_supported') === false) row('flask', '弱网模拟', '缺少上行整形，仅作用于下载', '仅下行', 'warn');
    else row('flask', '弱网模拟', '下行支持，上行待确认');

    if (htb === false) row('bolt', '低延迟队列', '按设备启用需要 HTB', '不支持', 'bad');
    else if (!q || htb !== true) row('bolt', '低延迟队列', c.qdisc_probe === 'timeout' ? '本轮队列探测超时' : '尚未取得本轮队列结果');
    else if (chosen === 'cake' || chosen === 'fq_codel') row('bolt', '低延迟队列', '可供 SQM 选择，按规则启用', QD_T[chosen], 'ok');
    else if (chosen) row('bolt', '低延迟队列', '可选 ' + QD_T[chosen] + '，降低排队延迟的效果有限', '基础队列', 'warn');
    else row('bolt', '低延迟队列', '本轮未测到可用队列', '未测到', 'warn');
    title = htb === false ? '限速不可用' : limited ? '部分受限' : unknown ? '待确认' : guard.warning ? '效果待核验' : '支持双向';
    tone = limited || guard.warning ? 'b-warn' : unknown ? 'b-gray' : 'b-ok';
    sub = '下行' + (htb === true ? '支持' : htb === false ? '不支持' : '待确认') + ' · 上行' + upload.status;
  }
  if (SC.running && SC.probing) { title = '探测中'; tone = 'b-acc'; }
  var stamp = current && c.generated_at > 0 ? ' · ' + ago(c.generated_at) + '探测' : '';
  var tip = current ? '这是内核能力。设备产生流量后，在「诊断 → 限速队列核验」查看实际效果。' : sub;
  if (active && S.connected && !current) tip += '。单台和全局上行能力待确认。';
  if (current && guard.warning) tip = guard.label + '。' + tip;
  var intro = sItem(['blue', 'wifi'], active ? 'Wi-Fi 热点 · ' + esc(hs.iface) + esc(stamp) : 'Wi-Fi 热点', esc(tip));
  var actions = '<div class="row" style="flex-wrap:wrap">' +
    '<button type="button" class="btn sec press" data-cap-read style="flex:1;min-height:44px"' + (SC.running || !S.connected ? ' disabled' : '') + '>' + ico('refresh') + '刷新状态</button>' +
    (active ? '<button type="button" class="btn sec press" data-cap-probe style="flex:1;min-height:44px"' + (SC.running || !S.connected ? ' disabled' : '') + '>重新探测</button>' : '') + '</div>';
  if (current || (active && S.connected && c.schema == null && typeof c.tc_htb === 'boolean')) {
    var details = Object.keys(c).sort().map(function (k) {
      var v = c[k];
      if (v !== null && typeof v === 'object') return '';
      return '<dt>' + esc(k) + '</dt><dd>' + esc(v == null || v === 'unknown' ? '未知' : String(v)) + '</dd>';
    }).join('');
    rows += sFold('caps', ['gray', 'doc'], '原始探测字段', current ? '兼容性 · tc / IFB / netem / 队列 / 启动器' : '旧版记录，当前接口未确认',
      '<dl class="kv" style="grid-template-columns:minmax(0,1fr) minmax(0,1fr);overflow-wrap:anywhere">' + details + '</dl>');
  }
  return scard('scard-caps', ['cyan', 'gauge'], '设备能力', esc(sub),
    '<span class="badge ' + tone + '">' + title + '</span>', intro + rows + capNotice() + actions);
}
function capNotice() {
  var note = SC.capNotice;
  if (!note || note.rev !== S.hotspotRev || note.run !== SC.runId || (note.id && note.id !== cap('probe_id'))) return '';
  return '<div role="status" class="note' + (note.warn ? ' warn' : '') + '" style="padding:8px 14px">' + esc(note.text) + '</div>';
}
function bindCapActions(root) {
  var probe = $('[data-cap-probe]', root), read = $('[data-cap-read]', root);
  if (probe) probe.onclick = function () {
    if (SC.running) return;
    if (root.id === 'sc-body') scRun(true);
    else scSheet(true);
  };
  if (read) read.onclick = function () {
    if (read.disabled || !backgroundReadsAllowed()) return;
    var rev = S.hotspotRev;
    SC.capNotice = null;
    read.disabled = true;
    read.textContent = '刷新中…';
    var refresh = S.hotspot.active === true && S.hotspot.iface ? Promise.all([loadCaps(), loadOffload()]) : loadLive();
    refresh.catch(function () { toast('热点状态读取失败，请稍后重试', 'warn'); }).then(function () {
      if (rev !== S.hotspotRev || S.page !== 'settings') return;
      renderSettings(false);
      if (S.hotspot.active === true && S.capsReason === 'read_failed') toast('设备能力读取失败，请稍后重试', 'warn');
    });
  };
}
function schedDesc(c) {
  var a = [];
  if (c.hotspot_time_enable) a.push((c.hotspot_time_start || '?') + ' – ' + (c.hotspot_time_end || '?'));
  if (c.hotspot_charging_only) a.push('仅充电时');
  return a.length ? '已启用 · ' + a.join(' · ') : '按时段 / 充电状态自动开关热点 · 未启用';
}
/* /api/live 只提供共享接口探测快照，不能据此判断某个设备的规则是否生效。 */
function tetherNote(l) {
  var u = Array.isArray(l.usb_tether) ? l.usb_tether : [], b = Array.isArray(l.bt_tether) ? l.bt_tether : [];
  var e = Array.isArray(l.eth_tether) ? l.eth_tether : [];
  if (!u.length && !b.length && !e.length) return '';
  var what = [u.length ? 'USB 共享' : '', b.length ? '蓝牙共享' : '', e.length ? '以太网共享' : ''].filter(Boolean).join(' + ');
  return sItem(['orange', 'warn'], '检测到' + what + '接口',
    '<span style="overflow-wrap:anywhere">' + esc(u.concat(b, e).join(' · ')) + '</span>。仅凭接口无法确认设备限速、封锁或统计是否生效。' +
    (u.length ? '当前共享由系统管理，插线自动共享可在「USB 共享与热点性能」中设置。' : ''));
}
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
  return { hs: hsFlows, host: hostFlows, text: '热点连接 ' + (hotspotStatusUnknown() ? '待确认' : hsFlows) + ' · 本机连接 ' + hostFlows };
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

// 设备与队列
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
function aqmRowHtml(c) {
  var q = currentQdiscCaps(), mode = c.tc_leaf_aqm, av = q && q.available || [];
  var desc = !q ? '本轮可用队列待确认' : !av.length ? '未探测到可用队列' :
    '探测到 ' + av.map(function (x) { return QD_T[x] || x; }).join(' / ');
  if (c.tc_leaf_aqm_override) desc += ' · 运行时覆盖为' + aqmModeText(c.tc_leaf_aqm_override);
  if (mode === 'auto') desc += ' · 自动模式优先使用 CAKE 或 fq_codel';
  return '<div class="row" style="align-items:flex-start" id="aqm-row">' + gi('cyan', 'layers') + '<span class="tx"><div class="t">默认队列 AQM</div><div class="s">限速设备的默认队列用 AQM 减少排队延迟 · 只影响之后新设 / 重设的限速</div>' +
    '<div style="margin-top:8px">' + seg('aqm-mode', [['auto', '自动'], ['on', '开'], ['off', '关']], mode, 'small') + '</div><div class="note" style="margin-top:6px">' + esc(desc) + '</div></span>' + val(aqmModeText(mode)) + '</div>';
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

// 访问、采集和维护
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
function dnsTakeoverFold() {
  return sFold('dnst', ['blue', 'shield'], 'DNS 解析接管', '<span id="dns-sum">' + esc(dnsSumTxt()) + '</span>', '<div id="dns-body"><div class="note">展开后加载</div></div>',
    '<span id="dns-toggle">' + dnsToggleHtml() + '</span>');
}
function fgEngineFold() {
  return sFold('fgeng', ['purple', 'gauge'], '前台应用判断模式', '<span id="fgeng-sum">' + esc(fgEngineSumTxt()) + '</span>', '<div id="fgeng-body"><div class="note">展开后加载</div></div>');
}
function powerFold() {
  return sFold('pwr', ['orange', 'cpu'], '守护进程功耗自测', '<span id="pwr-sum">' + esc(powerSummary(S.power)) + '</span>', '<div id="pwr-body"><div class="note">展开后加载进程采样</div></div>');
}
function setVaultRowsHtml() {
  var vSha = SET_VAULT.lastSha || (window.V6 && V6.vault && V6.vault.last_sha256) || '';
  var vCnt = SET_VAULT.lastCount || (window.V6 && V6.vault && V6.vault.last_file_count) || 0;
  var vRes = SET_VAULT.lastRestored || (window.V6 && V6.vault && V6.vault.last_restored) || 0;
  var expSub = '一键打包设备备注、限速规则、本机防火墙与护航配置 JSON（自动剔除登录凭据）' +
    (vSha ? (' · 摘要 ' + esc(String(vSha).slice(0, 12)) + '…' + (vCnt ? ' (' + vCnt + ' 项)' : '')) : '');
  var impSub = '选择备份 JSON 或粘贴内容，校验 SHA256 后恢复快照中的配置' +
    (vRes ? (' · 最近已恢复 ' + vRes + ' 项') : '');
  return '<div class="note">配置快照不含自定义域名规则（含发现页确认项）和已导入的规则包。自定义域名请单独导出和恢复，分享包请在「我的规则包」管理。</div>' +
    '<button type="button" class="row" data-set-vault="export">' + gi('blue', 'box') +
      '<span class="tx"><div class="t">配置保险箱 · 导出配置快照</div><div class="s">' + expSub + '</div></span><span class="hint-a">导出</span></button>' +
    '<button type="button" class="row" data-set-vault="import">' + gi('green', 'refresh') +
      '<span class="tx"><div class="t">配置保险箱 · 恢复配置快照</div><div class="s">' + impSub + '</div></span><span class="hint-a">恢复</span></button>' +
    (SET_VAULT.lastWarning ? '<div class="note warn">' + esc(SET_VAULT.lastWarning) + '</div>' : '') +
    '<div class="btns" style="flex-wrap:wrap"><button type="button" class="btn sec press" data-set-vault="domains-export">单独导出自定义域名</button><button type="button" class="btn sec press" data-set-vault="domains-import">恢复自定义域名</button></div>' +
    '<input id="set-vault-domains" type="file" accept=".json,application/json" hidden>' +
    '<input id="set-vault-file" type="file" accept=".json,application/json" hidden>';
}

// 外观与调试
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

function vectorSettingsRows() {
  if (typeof v6SettingsBodyHtml === 'function') return v6SettingsBodyHtml();
  return '<div class="row"><span class="tx" role="status">' +
    (vectorError ? esc(vectorError) : '正在加载智能护航…') + '</span>' +
    (vectorError ? '<button type="button" class="btn sec" data-act="settings-vector-retry">重新加载护航</button>' : '') + '</div>';
}
function quickHealthSettingsCard() {
  var qh = S.quickHealth;
  var result = qh && !qh._err && typeof qhSummaryState === 'function' ? qhSummaryState(qh) : null;
  var status = result && result.status;
  var text = result ? result.headline : qh && qh._err ? '体检结果不可用，点击重新检查' : '转发设置 · 后台负载 · 限速规则 · 运行空间';
  var color = status === 'fail' ? 'red' : status === 'warn' ? 'orange' : status === 'ok' ? 'green' : 'gray';
  var badge = status === 'fail' ? '<span class="badge b-red">需处理</span>' : status === 'warn' ? '<span class="badge b-warn">需留意</span>' :
    status === 'ok' ? '<span class="badge b-ok">检查通过</span>' : '<span class="badge b-gray">' + (status === 'info' ? '提示' : qh ? '待确认' : '待检查') + '</span>';
  return '<div class="sgrp scard" data-ic-color="' + color + '"><button type="button" class="sgrp-h scard-h press" data-act="quick-health">' +
    gi(color, 'shield') + '<span class="tx"><b>省电体检</b><small>' + esc(text) + '</small></span>' +
    badge + ico('right', 'chev') + '</button></div>';
}
// 读取失败时移除可提交的控件，仅在本页暂存已编辑的非密码字段。
var retryDrafts = new Map();
function renderSettingsPanel(anim1) {
  var c = S.cfg || {}, ac = S.alertCfg || {}, mq = ac.monthly_quota || {}, an = ac.anomaly_traffic || {}, ud = ac.unknown_device || {}, sla = S.sla || {}, rs = S.runStatus || {};
  var guardView = offloadPresentation();
  var cfgIssue = S.cfgError || (!configSnapshotValid(c) ? '配置尚未读取' : '');
  var alertIssue = S.alertCfgError || (!S.alertCfg ? '告警配置尚未读取' : '');
  var retryConfig = cfgIssue ? sBtn(['orange', 'refresh'], '配置状态未确认', esc(cfgIssue), 'cfg-retry', '重新读取') : '';
  var retryAlerts = alertIssue ? sBtn(['orange', 'refresh'], '告警设置未确认', esc(alertIssue), 'alert-retry', '重新读取') : '';
  var gsOn = c.global_shaper_enabled === true, hsAuto = c.hotspot_autostart === true, lv = S.live || {};
  var hsUnknown = hotspotStatusUnknown(), hsIdle = !hsUnknown && S.hotspot.active === false;
  var flowSt = setDualFlowStats(lv, rs), tempSt = setDualTempStats(lv, rs);
  var groups = [];
  var scR = scRep(), scS = scR && scR.summary || {};
  var scW = scR ? (num(scS.fail) ? 'fail' : num(scS.warn) ? 'warn' : num(scS.ok) ? 'ok' : 'info') : '';
  groups.push(['诊断', sBtn([scW === 'fail' ? 'red' : scW === 'warn' ? 'orange' : 'green', 'check'], '自检报告', SC.running ? '正在自检…' : scR ? scAgo(scR.generated_at) + '生成 · ' + scSumTxt(scR.summary) : '一键检查限速能力、防火墙、热点、IPv6、时间等，约 20 秒', 'sc-open', scR ? '查看' : '一键自检') + sFold('logs', ['gray', 'doc'], '运行日志', 'service · hotspotd · dpid · iptables/tc 等',
    '<div style="display:flex;gap:8px"><select class="selbox" id="log-file" style="flex:1">' + LOG_FILES.map(function (f) { return '<option' + (f === S.logFile ? ' selected' : '') + '>' + f + '</option>'; }).join('') + '</select><button class="btn sec press" data-act="log-refresh">' + ico('refresh') + '刷新</button><button class="btn sec press" data-act="log-copy" aria-label="复制当前日志">' + ico('copy') + '</button></div>' +
    '<div class="logv" id="logv"><div class="t">展开后自动加载</div></div>')]);
  groups.push(['热点', sFold('hs', ['blue', 'wifi'], '开机自动开热点', '部分 ColorOS 机型可能限制自动开启',
      '<div class="grid2"><label class="field">SSID<span class="box"><input id="hs-ssid" maxlength="32" placeholder="留空 = 不改" value="' + esc(c.hotspot_ssid || '') + '" style="font-family:var(--font)"></span></label>' +
      '<label class="field">密码<span class="box"><input id="hs-pass" type="password" maxlength="63" placeholder="留空 = 不改" autocomplete="new-password"></span></label></div>' +
      '<label class="field">开机后延迟<span class="box"><input id="hs-delay" type="number" min="0" max="3600" step="1" value="' + esc(c.hotspot_delay_sec == null ? '' : c.hotspot_delay_sec) + '" placeholder="留空不改"><span class="u">秒</span></span></label>' +
      '<div class="btns"><button class="btn sec press" data-act="hs-start">' + ico('power') + '立即开启</button><button class="btn sec press" data-act="hs-stop">立即关闭</button><button class="btn pri press" data-act="hs-save">保存</button></div>',
      toggle(hsAuto, 'data-set="hs-auto" aria-label="开机自动开热点"')) +
    sFold('hsched', ['purple', 'bolt'], '定时与充电', schedDesc(c),
      '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">按时段开关热点</div><div class="s">到点自动开关，支持跨夜时段</div></span>' + toggle(c.hotspot_time_enable, 'data-local="sched-time" aria-label="按时段开关热点"') + '</div>' +
      '<div class="grid2"><label class="field">开始<span class="box"><input id="hs-t-start" type="time" value="' + esc(c.hotspot_time_start || '08:00') + '"></span></label><label class="field">结束<span class="box"><input id="hs-t-end" type="time" value="' + esc(c.hotspot_time_end || '23:00') + '"></span></label></div>' +
      '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">只在充电时开热点</div><div class="s">插电开启，拔线关闭。仍遵守时段限制</div></span>' + toggle(c.hotspot_charging_only, 'data-local="sched-charge" aria-label="只在充电时开热点"') + '</div>' +
      '<div class="note">仅在时段或充电状态切换时执行。时段外仍可手动开启，开机自启也遵守这些规则。</div>' +
      '<button class="btn pri press" data-act="sched-save">保存</button>') +
    sItem(['blue', 'wifi'], '热点接口', '当前热点使用的接口（实时）' + (lv.iface_method ? ' · 识别方式：' + esc(IFM_T[lv.iface_method] || lv.iface_method) : ''), val(hsUnknown ? '待确认' : esc(S.hotspot.iface || '—') + (hsIdle ? ' · 未开启' : ''))) + tetherNote(lv) +
    sFold('iface', ['cyan', 'wifi'], '热点接口偏好', c.hotspot_iface_invalid ? '已保存的接口偏好当前无效，请核对 Wi-Fi 热点口或填 auto' : '默认自动识别，ColorOS 常见 wlan2', '<div style="display:flex;gap:8px">' + inp('iface-pref', c.hotspot_iface || 'auto', '', 'maxlength="15" placeholder="auto" style="font-family:var(--mono)"') + '<button class="btn pri press" data-act="iface-save">保存</button></div><div class="note">填 auto 自动识别，也可指定 Wi-Fi 热点口（如 wlan2、ap0）。USB、蓝牙、以太网和当前上游不参与整形。</div>', val(esc(c.hotspot_iface || 'auto'))) +
    sItem(['orange', 'rocket'], '硬件 offload', '热点转发路径采样', val(esc(guardView.label), guardView.warning ? 'warn' : '')) +
    sItem(['red', 'shield'], '网站封锁 · DNS 层', '封锁域名时同步拦截该设备的 DNS 查询', val({ available: '可用', unavailable: '内核不支持（只按 IP 拦）', unknown: '首次封锁时检测' }[c.conn_block_dns_layer] || '—', c.conn_block_dns_layer === 'unavailable' ? 'warn' : 'ok'))]);
  groups.push(['设备', rmacPolicyHtml(c) + mergeSettingsHtml()]);   // 随机 MAC 无感继承 + 防绕过护栏 + 合并建议
  // 系统通知和告警检测分别读取，任何一侧不可用时仍能操作另一侧。
  // 概览只引用已读到的配置，避免把表单中的初始化值写成生效状态。
  var quietText = '陌生设备接入时提醒';
  if (Number.isInteger(ud.quiet_hour_start) && Number.isInteger(ud.quiet_hour_end)) {
    var hour = function (n) { return (n < 10 ? '0' : '') + n + ':00'; };
    quietText = ud.quiet_hour_start === ud.quiet_hour_end ? '未设免打扰时段' :
      hour(ud.quiet_hour_start) + ' – ' + hour(ud.quiet_hour_end) + ' 免打扰';
  }
  var quotaText = Number.isFinite(mq.limit_bytes) && mq.limit_bytes > 0 && Number.isFinite(mq.warn_at_pct)
    ? alertQuotaGB(mq.limit_bytes) + ' GB / 台 · ' + mq.warn_at_pct + '% 预警' : '设置每台设备的月额度';
  var anomalyText = Number.isFinite(an.ratio_threshold) && an.ratio_threshold > 0
    ? '同时段基线的 ' + an.ratio_threshold + ' 倍' : '按近 7 天同时段流量判断';
  groups.push(['告警', sItem(['red', 'bolt'], '告警总开关', '关闭检测后保留已有记录', toggle(ac.enabled !== false, 'data-set="amaster" aria-label="告警总开关"')) +
    sFold('ud', ['blue', 'dev'], '新设备接入提醒', quietText,
      '<div class="grid2"><label class="field">免打扰开始' + inp('ud-qs', ud.quiet_hour_start != null ? ud.quiet_hour_start : 23, '点', 'type="number" min="0" max="23"') + '</label><label class="field">免打扰结束' + inp('ud-qe', ud.quiet_hour_end != null ? ud.quiet_hour_end : 7, '点', 'type="number" min="0" max="23"') + '</label></div>' +
      '<label class="field">同一 MAC 告警去重时长' + inp('ud-iv', num(ud.min_interval_sec, 1800) / 60, '分钟', 'type="number" min="0" step="any"') + '</label>' +
      '<div class="note">新 MAC 首次登记时提醒，重连不重复提醒。登记记录丢失时，按上面的时长查找近期告警，避免重复。可在告警里点「认识它」。</div>' +
      '<div class="note">此处免打扰会静默陌生设备、异常流量和全局月配额预警，仍保留记录。超额提醒不受此时段限制。起止相同可取消。各类推送还受「系统通知」的开关和免打扰时段控制。</div><button class="btn pri press" data-act="ud-save">保存</button>',
      toggle(ud.enabled !== false, 'data-set="ud" aria-label="新设备接入提醒"')) +
    sFold('aq', ['orange', 'gauge'], '月度流量配额', quotaText,
      '<div class="grid2"><label class="field">配额' + inp('aq-gb', alertQuotaGB(mq.limit_bytes), 'GB/台/月', 'type="number" min="0.01" max="10240" step="any"') + '</label><label class="field">预警' + inp('aq-pct', mq.warn_at_pct || 80, '%', 'type="number" min="1" max="99"') + '</label></div><div class="note">按计费日起算，与设备卡「本月」一致。单独设置月配额后，该设备按自己的月配额提醒。只设日配额仍会收到这里的月度提醒。</div><button class="btn pri press" data-act="aq-save">保存并启用</button>',
      toggle(mq.enabled, 'data-set="aq" aria-label="月度流量配额"')) +
    sFold('aa', ['red', 'heart'], '异常流量检测', anomalyText,
      '<div class="grid2"><label class="field">倍数阈值' + inp('aa-ratio', an.ratio_threshold || 3, '倍', 'type="number" min="0" max="1000" step="any"') + '</label><label class="field">最低流量' + inp('aa-mb', num(an.min_bytes, 52 * 1048576) / 1048576, 'MB') + '</label></div><div class="note">本小时流量同时达到倍数阈值和最低流量时提醒。基线为近 7 天同时段均值，最低 4 MB。</div><button class="btn pri press" data-act="aa-save">保存并启用</button>',
      toggle(an.enabled, 'data-set="aa" aria-label="异常流量检测"'))]);
  groups.push(['全局带宽整形', autorateFoldHtml(c) + sFold('gs', ['purple', 'layers'], '固定总带宽整形（静态上限）', '点「应用」更新静态上限并停用 5G 自适应',
    '<div class="grid2"><label class="field">下行上限' + inp('gs-down', rateToMbps(c.global_shaper_down), 'Mbps', 'type="number" min="0" max="10485.76" step="0.001"') + '</label><label class="field">上行上限' + inp('gs-up', rateToMbps(c.global_shaper_up), 'Mbps', 'type="number" min="0" max="10485.76" step="0.001"') + '</label></div>' +
    '<div class="note" id="gs-observation">' + esc(shaperObservationText(S.shaper)) + '</div>' +
    '<div class="note">留空或 0 表示该方向不限。多个独立 Wi-Fi 热点平分下行总额，上行共用总额。桥接热点只计一次。目标与规则状态不代表实测吞吐。' + (htbOk() ? esc(uploadCapability().detail) + '。' : '<b>内核不支持 HTB，无法启用</b>') + '</div><button class="btn pri press" data-act="gs-apply"' + (htbOk() ? '' : ' disabled') + '>应用</button>',
    toggle(gsOn, 'data-set="gs" aria-label="全局带宽整形"' + (gsOn || htbOk() ? '' : ' disabled'))) + aqmRowHtml(c) + qosCalibrationHtml(c)]);
  var fx = c.flywheel_exclude_user || [];
  groups.push(['飞轮排除名单', sFold('fw', ['cyan', 'shield'], '不参与规则学习的应用', 'VPN / 代理会代理别的应用流量，排除后不污染规则 · ' + fx.length + ' 个',
    '<div class="chips">' + (fx.length ? fx.map(function (p) { return '<span class="chip">' + esc(p) + '<button class="linkish danger" data-fw-del="' + esc(p) + '" aria-label="移除">×</button></span>'; }).join('') : '<span class="note">还没有手动排除的应用（内置名单已包含常见 VPN / 代理）</span>') + '</div>' +
    '<div style="display:flex;gap:8px">' + inp('fw-pkg', '', '', 'data-fw-inp="1" maxlength="128" placeholder="包名，如 com.github.metacubex.clash.meta" style="font-family:var(--mono)"') + '<button class="btn pri press" data-act="fw-add">添加</button></div><div class="note">约 5 分钟内生效；也可以在应用页的应用详情里一键排除。</div>')]);
  var m = S.metrics || {}, age = S.lastOk ? Math.round((Date.now() - S.lastOk) / 1000) : null;
  groups.push(['刷新与功耗', sFold('rmode', ['green', 'refresh'], '设备页刷新模式', '实时更跟手；省电会降低前台轮询频率', seg('rmode', [['realtime', '实时'], ['balanced', '均衡'], ['powersave', '省电']], S.refreshMode), val({ realtime: '实时', balanced: '均衡', powersave: '省电' }[S.refreshMode])) +
    sItem(['gray', 'info'], '数据新鲜度', '/api/live 最近一次成功返回', val(age == null ? '—' : age <= 2 ? '刚刚' : age + ' 秒前', age != null && age <= 8 ? 'ok' : 'warn'), ' id="fresh-row"') +
    sItem(['gray', 'cpu'], '控制面指标', m.instrumented === false ? '实时读取（未开启埋点）' : 'snapshot ' + (m.snapshot_age_ms != null ? m.snapshot_age_ms + 'ms' : '—') + ' · cache ' + num(m.json_cache_hits) + '/' + num(m.json_cache_misses) + ' · shell 兜底 ' + num(m.shell_fallback_count), val(S.metrics ? '正常' : '—', S.metrics ? 'ok' : '')) +
    powerFold()]);
  var rUrl = remoteUrl(), remOn = c.remote_enabled === true;
  var tokenRows = sFold('tokens', ['gray', 'dev'], '已授权设备', '管理能远程访问的设备' + (IS_LOCAL ? '' : ' · 撤销只能在本机操作'), '<div id="tokens-list" class="note">展开后加载</div>');
  groups.push(['远程访问', (IS_LOCAL ? sItem(['blue', 'globe'], '启用远程访问服务', '允许热点内设备通过 8443 端口访问，约 1 分钟生效', toggle(remOn, 'data-set="remote" aria-label="远程访问服务"')) : sItem(['blue', 'globe'], '远程访问服务', '你正在通过远程访问使用 HNC；开关只能在本机 WebUI 里改', val('已开启', 'ok'))) +
    (remOn || !IS_LOCAL ? '<div class="row">' + gi('gray', 'link') + '<span class="tx"><div class="t">访问地址</div><div class="s mono">' + esc(rUrl || '无法获取本机 IP · 请确认热点已开启') + '</div></span>' + (rUrl ? '<button class="linkish" data-act="url-copy">复制</button><button class="linkish" data-act="url-share">分享</button>' : '') + '</div>' : '') +
    (IS_LOCAL ? sItem(['purple', 'lock'], '远程 PIN 配对鉴权', '首次访问需验证 6 位配对码', val('强制开启', 'ok')) : '') +
    (IS_LOCAL ? sBtn(['orange', 'star'], '生成配对码', '远端新设备首次连接用 · 120 秒有效', 'pair-new', '生成') : '') +
    webAccessPanel(c.webui_access) +
    tokenRows]);
  groups.push(['运行状态',
    sItem(['cyan', 'link'], '活跃连接分流', '热点和本机分别统计，关闭热点不影响本机计数', val(esc(flowSt.text), flowSt.hs > 0 || flowSt.host > 0 ? 'ok' : '')) +
    sItem(['orange', 'thermo'], '真实机身与电池温度', esc(tempSt.sub), val(esc(tempSt.label), tempSt.cls)) +
    (!S.runStatus ? sItem(['gray', 'cpu'], '守护进程运行态', '后端暂未提供 /api/run_status', val('—')) :
      sItem(['green', 'cpu'], 'hotspotd 进程', rs.hotspotd_pid ? 'pid ' + rs.hotspotd_pid + (rs.hotspotd_rss_kb ? ' · ' + Math.round(rs.hotspotd_rss_kb / 1024) + ' MB' : '') : (hsUnknown ? '热点状态待确认' : hsIdle ? '热点未开启 · 按需休眠' : '未运行'), val(rs.hotspotd === 'up' ? '运行中' : (hsUnknown ? '待确认' : hsIdle ? '待机休眠' : '未运行'), rs.hotspotd === 'up' ? 'ok' : (S.hotspot.active === false ? '' : 'bad'))) +
      sItem(['purple', 'layers'], 'tc 规则数', 'qdisc + class（热点接口 + IFB）', val(num(rs.tc_rules))) +
      sItem(['orange', 'shield'], 'iptables 规则', 'mangle 表里 HNC 的 MARK 规则', val(num(rs.ipt_rules))) +
      sItem(['blue', 'heart'], '看门狗 watchdog', '规则巡检 / 进程保活 / 定时开关热点' + (rs.watchdog_pid ? ' · pid ' + rs.watchdog_pid : '') + (num(rs.watchdog_hb_age) > 120 ? ' · 心跳 ' + num(rs.watchdog_hb_age) + ' 秒未更新' : ''),
        val(num(rs.watchdog) > 0 ? (num(rs.watchdog_hb_age) > 120 ? '可能卡住' : '正常') : '未运行', num(rs.watchdog) > 0 && !(num(rs.watchdog_hb_age) > 120) ? 'ok' : 'bad'))) + scStatusRows()]);
  var nz = function (v) { return v == null ? '未统计' : String(v); }, slaCls = function (v) { return v == null ? '' : num(v) ? 'warn' : 'ok'; };
  groups.push(['运行健康', statsHealthHtml() + (!S.sla ? sItem(['gray', 'heart'], '运行健康', '暂无数据', val('—')) :
    slaCaptureRows(sla) +
    sItem(['gray', 'layers'], 'watchdog 全量重建', 'tc 树被整体重建的次数', val(nz(sla.watchdog_full_restore_count), slaCls(sla.watchdog_full_restore_count))) +
    sItem(['gray', 'tool'], 'tc 修复失败 / 上行失败', '自修复熔断 · 上行 IFB/police 失败', val(nz(sla.tc_repair_fail_count) + ' / ' + nz(sla.uplink_fail_count), sla.tc_repair_fail_count == null && sla.uplink_fail_count == null ? '' : num(sla.tc_repair_fail_count) + num(sla.uplink_fail_count) ? 'warn' : 'ok')))]);
  groups.push(['维护', setVaultRowsHtml() +
    (localControlAvailable() ? sBtn(['orange', 'bolt'], '暂停 HNC', '保留配置并停止网络管控，可从本机模块管理器恢复', 'svc-pause', '暂停', 'warn') : '') +
    sBtn(['blue', 'refresh'], '重启 HNC 服务', '保留已保存的配置，清理成功后才重启', 'svc-restart', '重启', 'danger') +
    (retryConfig || sFold('ttl', ['orange', 'refresh'], '离线规则自动清理', num(c.stale_rule_ttl_days, 30) ? '每日检查已确认离线超过 ' + num(c.stale_rule_ttl_days, 30) + ' 天的设备' : '已关闭 · 不自动清理离线记录',
      '<div style="display:flex;gap:8px"><span class="box" style="flex:1"><input id="ttl-days" type="number" min="0" max="3650" step="1" inputmode="numeric" value="' + num(c.stale_rule_ttl_days, 30) + '"><span class="u">天</span></span><button class="btn pri press" data-act="ttl-save">保存</button></div><div class="note">填 0 关闭自动清理。保存期限不会立即清理。仅回收核实超期的离线限速记录和闲置设备编号。保留弱网（延迟、抖动、丢包）、SQM、独立应用策略、黑白名单及待补挂的记录。时间、在线状态或归属不明时跳过。</div>',
      val(num(c.stale_rule_ttl_days, 30) ? num(c.stale_rule_ttl_days, 30) + ' 天' : '关闭'))) +
    sBtn(['orange', 'trash'], '清理缓存', 'hostname_cache · dev_class_cache', 'cache-clear', '清理', 'warn') +
    sBtn(['green', 'down'], '导出规则', '复制 rules.json（限速/延迟/黑名单/模板）', 'rules-json', '导出') +
    sBtn(['cyan', 'doc'], 'JSON 健康面板', 'rules / devices / tokens 的完整性与备份', 'json-health', '打开') +
    sBtn(['purple', 'down'], '导出诊断包', '快照、配置、日志尾部和 tc/iptables/ip 状态', 'debug-bundle', '导出')]);
  // 应用识别与 DNS 策略 —— 按协议主次排列，强制 QUIC 回落 TCP 置于开关区末尾兜底
  groups.push(['应用识别', encdnsSettingsHtml(c) + dnsTakeoverFold() + fgEngineFold() +
    (cfgIssue ? retryConfig : sItem(['blue', 'shield'], '自动获取服务器证书', '遇到陌生域名时，读取网站公开安全证书里的所属公司名，辅助认出是哪款新应用', toggle(c.discover_cert_probe !== false, 'data-set="certprobe" aria-label="自动获取服务器证书"'))) +
    (S.appLimitSharedKnown ? sItem(['orange', 'warn'], '按应用限速包含共享 IP', '默认跳过多款应用共用的云服务器 IP，防止限速甲应用时误伤乙应用；打开后一并限速', toggle(S.appLimitShared, 'data-set="appshared" aria-label="按应用限速包含共享 IP"')) : '') +
    (cfgIssue ? '' : sItem(['purple', 'flask'], '强制 QUIC 回落 TCP（兜底排障）', '平时无需开启（系统默认已能直接识别主流 HTTP/3 流量，单应用限速也会自动单独回退）。仅在开启「加密 DNS 严格拦截 / 域名封锁」仍有浏览器绕过、个别应用漏识别、本机挂代理开热点刷视频转圈，或多人刷短视频抢网压不住游戏延迟时再打开（注意：开启后会停用手机系统硬件转发加速，且 Hysteria2 / TUIC 等纯 QUIC 节点将无法连接）', toggle(c.quic_block === true, 'data-set="quic" aria-label="强制 QUIC 回落 TCP（兜底排障）"'))) +
    sBtn(['purple', 'rule_hub'], '应用规则中心', '新发现应用、候选晋级、识别纠正与规则包已统一整合至此', 'go-rules-hub', '前往') +
    sBtn(['cyan', 'flask'], '应用识别学习与准确率自测', '利用本机日常联网自动学习新应用特征、查看识别准确率，已整合至「分析」页', 'go-dpi-studio', '前往')]);
  var cs = clsactSummary(S.clsact);
  var gm = c.clsact_bpf_mode || 'auto', og = S.offload.guard || (!S.offload.unavailable && c.offload_guard) || null;
  if (og && (og.stale || og.generation_current === false || (og.iface && S.hotspot.iface && og.iface !== S.hotspot.iface))) og = null;
  var ogS = guardView.label + (guardView.hint ? ' · ' + guardView.hint : '');
  var modeNote = S.guardModeNotice ? '<br>' + esc('上次设置 · ' + S.guardModeNotice.text) : '';
  groups.push(['硬件加速兜底', sItem(['orange', 'rocket'], '防止系统热点加速绕过限速', '自动模式会根据策略和检测结果尝试切换转发路径。请结合队列计数和客户端测速确认实际效果。', '') +
    '<div class="row" style="padding-top:0">' + seg('guard-mode', [['auto', '自动'], ['on', '始终'], ['off', '关闭']], gm, 'small') + '</div>' +
    '<div class="row">' + gi(guardView.warning ? 'orange' : guardView.taken ? 'green' : 'gray', 'layers') + '<span class="tx"><div class="t">当前状态</div><div class="s" id="guard-s">' + esc(ogS) + (og && og.detail && gm !== 'off' && S.hotspot.active !== false ? '<br>' + esc(og.detail) : '') + (og && og.last_check && S.hotspot.active !== false ? ' · ' + ago(og.last_check) + '检测' : '') + modeNote + '</div></span></div>' +
    (gm === 'on' ? '<div class="row">' + gi('gray', 'flask') + '<span class="tx"><div class="t">clsact 打标（附带）</div><div class="s" id="clsact-s">' + cs.label + '</div></span><button class="linkish" data-act="clsact-check">检查</button>' + (cs.repair ? '<button class="linkish danger" data-act="clsact-repair">修复</button>' : '') + '</div>' : '')]);
  var gxLbl = glassTintLabel(S.glassTint);
  var curLgVar = resolveLgVariantId(S.lgVariant);
  var curVarLabel = resolveLgVariantLabel(curLgVar);
  var liquid = S.style === 'liquid' && S.glassMode !== 'frosted';
  var lgVarIcons = {
    pure: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:4px;flex-shrink:0" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M8.5 9.5a4.5 4.5 0 0 1 4-2"/></svg>',
    prism: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:4px;flex-shrink:0" aria-hidden="true"><path d="M12 4L3.5 19h17L12 4z"/><path d="M12 4l3.5 15"/></svg>',
    dew: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px;margin-right:4px;flex-shrink:0" aria-hidden="true"><path d="M12 3.5C8 8.8 5.5 12.2 5.5 15.5a6.5 6.5 0 0 0 13 0c0-3.3-2.5-6.7-6.5-12z"/><path d="M9.2 15.2a3 3 0 0 0 2.6 2.6"/></svg>'
  };
  // 风格和深浅色在顶部「主题外观」统一设置。本组直接显示壁纸、玻璃与动画，不再套一层「主题与动画」。
  groups.push(['外观', '<div class="look-options">' +
    '<div class="lg-only">' + (liquid ?
    '<div class="note" style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin:2px 0 0"><span>液态玻璃质感</span><span class="gx-val" id="lg-variant-v">' + esc(curVarLabel) + '</span></div>' +
    '<div class="note" style="margin:2px 0 8px">搭配壁纸可查看边缘和透光效果。</div>' +
    '<div class="gx-pills gx-pills-3" id="lg-variant" role="radiogroup" aria-label="液态玻璃质感配方">' +
      [['pure', '纯透无框'], ['prism', '棱镜色散'], ['dew', '凝脂水滴']].map(function (it) {
        var id = it[0], isOn = curLgVar === id;
        return '<button type="button" class="gx-btn press' + (isOn ? ' on' : '') + '" data-lg-variant-pick="' + id + '" role="radio" aria-checked="' + (isOn ? 'true' : 'false') + '">' + lgVarIcons[id] + it[1] + '</button>';
      }).join('') +
    '</div>' : '') +
    '<div class="note" style="margin:8px 0 -2px">透光度 · <span id="glass-tint-v">' + gxLbl + '</span>' + (typeof PERF !== 'undefined' && PERF.low ? '（已手动简化特效）' : '') + '</div>' +
    appearanceRange('tint', '玻璃浓度', S.glassTint, 100) +
    '<div class="gx-pills-5" id="glass-tint" role="group" aria-label="玻璃浓度">' +
      [[0, '清透'], [25, '偏清透'], [50, '标准'], [75, '偏着色'], [100, '着色']].map(function (g) {
        var isOn = gxLbl === g[1];
        return '<button type="button" class="gx-btn press' + (isOn ? ' on' : '') + '" data-gx-tint="' + g[0] + '" aria-pressed="' + isOn + '">' + g[1] + '</button>';
      }).join('') +
    '</div>' + (liquid && typeof wallStateHtml === 'function' ? wallStateHtml() : '') + '</div>' +
    (typeof wpSettingsHtml === 'function' ? wpSettingsHtml() : '') + '<div class="row" style="padding:4px 0;min-height:0"><span class="tx"><div class="t">界面动画</div><div class="s">弹簧切页、列表浮现、按压回弹</div></span>' + toggle(S.motion, 'data-set="motion" aria-label="界面动画"') + '</div>' + fxSettingsHtml() + '</div>']);
  groups.push(['模拟环境（调试）', simGroupHtml()]);
  var l = S.live || {};
  var wLabel = S.whoami && (S.whoami.session_label || S.whoami.label);
  var backend = moduleUpdateBuild(l.backend_version, l.backend_version_code);
  var bVer = backend.known ? backend.version : HNC_UI_VER;
  var bVc = backend.known ? backend.code : HNC_UI_CODE;
  var bChan = /-alpha/i.test(bVer) ? 'ALPHA 内测通道' : /-beta/i.test(bVer) ? 'BETA 公测通道' : /-rc/i.test(bVer) ? 'RC 准正式通道' : 'STABLE 稳定通道';
  groups.push(['关于', sItem(['blue', 'info'], '版本', (backend.known ? 'HNC 后端 · ' : '页面版本 · 后端待确认 · ') + bChan + ' · versionCode ' + esc(bVc), val(esc(bVer))) +
    sBtn(['blue', 'refresh'], '模块更新', '稳定版 / Dev 开发版', 'module-update', '检查') +
    sBtn(['green', 'doc'], '更新日志', '查看完整变更记录', 'changelog', '查看') +
    (KSU || (S.whoami && S.whoami.authenticated === false) ? '' : '<button class="row" data-act="logout">' + gi('red', 'lock') + '<span class="tx"><div class="t">退出登录' + (wLabel ? '（' + esc(wLabel) + '）' : '') + '</div><div class="s">清除这台设备的远程访问凭据</div></span><span class="hint-a danger">退出</span></button>')]);
  // 每组用一个表面，展开不改变同组其他设置的顺序。
  S.setLv = S.setLv || LS.get('hnc6.set_lv', 'all');
  var gMap = {}; groups.forEach(function (g) { gMap[g[0]] = g[1]; });
  var mmCnt = S.mm && Array.isArray(S.mm.suggestions) ? S.mm.suggestions.length : 0;
  var scard = function (key, ic, title, sub, badgeHtml, rowsHtml) {
    // 未读到配置时不把旧值或控件默认值当作当前状态。诊断、撤销授权等独立入口仍可使用。
    var alerts = key === 'scard-alert';
    if ((alerts && alertIssue) || (cfgIssue && /^scard-(hs|rem|qos|guard|devm)$/.test(key))) {
      sub = alerts ? '告警设置未确认' : '配置状态未确认';
      badgeHtml = '<span class="badge b-warn">待核验</span>';
      rowsHtml = alerts ? retryAlerts : retryConfig + (key === 'scard-rem' ? tokenRows : key === 'scard-devm' ? mergeSettingsHtml() : '');
    }
    var isOpen = !!S.open[key];
    return '<div class="sgrp scard' + (isOpen ? ' open' : '') + '" data-foldkey="' + key + '" data-ic-color="' + ic[0] + '">' +
      '<button class="sgrp-h scard-h press" data-act="fold" data-key="' + key + '" aria-expanded="' + isOpen + '">' +
      gi(ic[0], ic[1]) +
      '<span class="tx"><b>' + title + '</b><small' + (key === 'scard-look' ? ' id="appearance-sub"' : '') + '>' + sub + '</small></span>' +
      (badgeHtml || '') + ico('chev', 'chev') + '</button>' +
      '<div class="fold"><div><div class="fold-in"><div class="rows scard-rows">' + rowsHtml + '</div></div></div></div></div>';
  };
  var basicCards = [
    scard('scard-hs', ['blue', 'wifi'], '热点管理',
      '接口 ' + esc(S.hotspot.iface || '待确认') + ' · ' + (hsAuto ? '开机自启已开' : '手动开启') + ' · 定时',
      '<span class="badge ' + (S.hotspot.active === true ? 'b-ok' : 'b-gray') + '">' +
        (S.hotspot.active === true ? '运行中' : hsIdle ? '未开启' : '待确认') + '</span>',
      gMap['热点'] || ''),
    capabilityCard(scard, guardView),
    scard('scard-rem', ['indigo', 'globe'], '远程访问与授权',
      remOn ? esc(rUrl || ':8443 监听中') : '配对码 · 访问白名单',
      '<span class="badge ' + (remOn ? 'b-ok' : 'b-gray') + '">' + (remOn ? '已开启' : '已关闭') + '</span>',
      gMap['远程访问'] || ''),
    scard('scard-look', ['purple', 'palette'], '壁纸与动效',
      appearanceSubLabel(), '',
      gMap['外观'] || ''),
    scard('scard-alert', ['orange', 'bolt'], '告警与配额',
      '新设备 · 月度配额 · 异常流量',
      '<span class="badge ' + (ac.enabled !== false ? 'b-ok' : 'b-gray') + '">' + (ac.enabled !== false ? '已开启' : '已关闭') + '</span>',
      gMap['告警'] || '')
  ];
  var privacy = typeof v6SettingsPrivacyLabel === 'function' ? v6SettingsPrivacyLabel() : '待确认';
  var v6TempS = tempSt.hasTemp ? tempSt.shortText : tempSt.label;
  var advCards = [
    scard('scard-v6', ['blue', 'vector'], '智能护航',
      '游戏通话优先 · 本机管控 · 温控保护（' + esc(v6TempS) + '）· 隐私安检（<span data-vector-privacy>' + privacy + '</span>）',
      '',
      vectorSettingsRows()),
    scard('scard-dpi', ['purple', 'search'], '应用识别与 DNS',
      (cfgIssue ? 'QUIC 状态待核验 · ' : c.quic_block === true ? 'QUIC 回落已开 · ' : '') + '加密 DNS（' + (S.encdns && ENC_T[S.encdns.policy] || '待确认') + '）· ' + (S.fgcmp && S.fgcmp.engine === 'classic' ? '前台灵敏实时' : S.fgcmp && S.fgcmp.engine === 'hmm' ? '前台智能防抖' : '前台判断模式') + ' · 应用识别学习',
      '',
      gMap['应用识别'] || ''),
    scard('scard-qos', ['cyan', 'layers'], '带宽与队列',
      ((c.autorate && c.autorate.enabled) ? (gsOn ? '自适应与静态上限均已配置' : '已配置自适应控制') : gsOn ? '静态下行目标 ' + (rateToMbps(c.global_shaper_down) || '∞') + ' Mbps' : '未启用全局限速') + ' · 默认队列 AQM（' + aqmModeText(c.tc_leaf_aqm) + '）',
      '<span class="badge ' + ((gsOn || (c.autorate && c.autorate.enabled)) ? 'b-acc' : 'b-gray') + '">' + ((c.autorate && c.autorate.enabled) ? '5G 自适应' : gsOn ? '静态整形' : '按设备') + '</span>',
      gMap['全局带宽整形'] || ''),
    scard('scard-guard', ['orange', 'rocket'], '硬件加速兜底',
      esc(ogS),
      '<span class="badge ' + (guardView.warning ? 'b-warn' : gm === 'off' || S.hotspot.active === false ? 'b-gray' : 'b-acc') + '">' + ({ auto: '自动模式', on: '始终模式', off: '配置为关闭' }[gm] || '模式未确认') + '</span>',
      gMap['硬件加速兜底'] || ''),
    scard('scard-devm', ['green', 'merge'], '设备隔离与合并',
      '随机 MAC 策略 · 客户端隔离 · VPN 排除（' + fx.length + ' 个）',
      mmCnt ? '<span class="badge b-warn">' + mmCnt + ' 条建议</span>' : '<span class="badge b-gray">正常</span>',
      (gMap['设备'] || '') + (gMap['飞轮排除名单'] || ''))
  ];
  var dpvNorm = typeof dpvNormalize === 'function' ? dpvNormalize(DPV_STATE.lastData, DPV_STATE.leakEnabled) : null;
  var dpvStatus = dpvSummaryState(dpvNorm);
  var dpvHasErr = dpvStatus.cls === 'b-warn';
  if (dpvHasErr && S.open['scard-dpv'] === undefined) S.open['scard-dpv'] = true;
  var dpvSubTxt = dpvStatus.sub;
  var dpvBadgeHtml = '<span class="badge ' + dpvStatus.cls + '" id="dpv-scard-badge">' + esc(dpvStatus.text) + '</span>';
  var diagCards = [
    quickHealthSettingsCard(),
    scard('scard-dpv', [dpvHasErr ? 'orange' : 'green', 'shield'], '限速队列核验',
      esc(dpvSubTxt),
      dpvBadgeHtml,
      dpvRenderSettingsSlotHtml()),
    scard('scard-diag', [scW === 'fail' ? 'red' : scW === 'warn' ? 'orange' : 'green', 'check'], '自检与日志',
      (scR ? '自检 ' + scSumTxt(scR.summary) : '一键兼容性自检') + ' · 14 类系统与守护日志',
      scR ? '<span class="badge ' + (scW === 'fail' ? 'b-red' : scW === 'warn' ? 'b-warn' : scW === 'info' ? 'b-gray' : 'b-ok') + '">' + esc(scSumTxt(scR.summary)) + '</span>' : '<span class="badge b-gray">可自检</span>',
      gMap['诊断'] || ''),
    scard('scard-stat', ['blue', 'heart'], '运行状态',
      esc(flowSt.text) + (tempSt.hasTemp ? ' · ' + esc(tempSt.label) : '') + ' · tc ' + num(rs.tc_rules) + ' / ipt ' + num(rs.ipt_rules),
      '<span class="badge ' + (rs.hotspotd === 'up' ? 'b-ok' : (hsIdle && S.runStatus && num(rs.watchdog) > 0 ? 'b-ok' : 'b-gray')) + '">' + (rs.hotspotd === 'up' ? '运行正常' : (hsUnknown ? '待确认' : hsIdle ? '待机省电' : '状态')) + '</span>',
      (gMap['运行状态'] || '') + (gMap['运行健康'] || '')),
    scard('scard-maint', ['orange', 'tool'], '维护与备份',
      '配置保险箱（快照导出/恢复）· 刷新模式（' + ({ realtime: '实时', balanced: '均衡', powersave: '省电' }[S.refreshMode]) + '）· 诊断导出',
      '<span class="badge b-acc">' + ({ realtime: '实时', balanced: '均衡', powersave: '省电' }[S.refreshMode]) + '</span>',
      (gMap['刷新与功耗'] || '') + (gMap['维护'] || '')),
    scard('scard-about', ['gray', 'info'], '关于与调试',
      '调试模拟设备 · ' + (backend.known ? '后端版本 ' : '页面版本 ') + esc(bVer) + ' · 模块更新与日志',
      '<span class="badge b-gray">' + esc(bVer) + '</span>',
      (gMap['模拟环境（调试）'] || '') + (gMap['关于'] || ''))
  ];
  // Preserve the settings tree across layout changes. morph can then
  // retain the same inputs, including pending edits and their baselines.
  var focus = typeof focusLayout === 'function' && focusLayout();
  var stack = function (list) {
    return '<div class="scard-stack' + (focus ? '' : ' glass') + '">' + list.join('') + '</div>';
  };
  var cols = function (list) {
    if (!wide()) return stack(list);
    var half = Math.ceil(list.length / 2);
    return '<div class="cols">' + stack(list.slice(0, half)) + stack(list.slice(half)) + '</div>';
  };
  var lvSec = function (id, title, cards) {
    var hide = S.setLv !== 'all' && S.setLv !== id ? ' hidden' : '';
    return '<div class="set-lv-sec" data-lv-sec="' + id + '"' + hide + '>' +
      (focus ? '<h2 class="focus-group-name" data-mkey="category">' + title + '</h2>' :
        '<div class="sec set-lv-hd" data-mkey="category"><span>' + title + '</span></div>') +
      cols(cards) + '</div>';
  };
  var search = '<label class="glass search settings-query">' + ico('search') +
    '<input id="set-q" type="search" aria-label="搜索设置项" placeholder="搜索设置，如通知、频段、限速" value="' + esc(S.setQ || '') + '" autocomplete="off"></label>';
  // Move only the shortcuts. The settings tree keeps its original key
  // and parent across appearance changes, including open editors.
  var fusion = focus && fusionLayout();
  var rack = $('#tool-rack');
  var shortcuts = rack.innerHTML;
  if (fusion) {
    var launcher = rack.content.firstElementChild.cloneNode(true);
    launcher.classList.replace('glass', 'fd-hero');
    launcher.setAttribute('data-mkey', 'shortcuts');
    shortcuts = launcher.outerHTML;
  }
  var h = '<div class="wrap">' + (focus ? search : '') +
    (fusion ? shortcuts : '') +
    '<div data-mkey="settings" class="' + (focus ? 'focus-settings focus-surface' : 'settings-anchor') + '">' +
    '<div class="set-top-bar">' + (focus ? '' : search) + (fusion ? '' : shortcuts) +
    '<div id="set-empty" role="status" hidden>没有匹配的设置，试试“通知”或“频段”</div>' +
    '<div class="set-top-meta">' + seg('set-lv', [['all', '全部'], ['basic', '基础'], ['adv', '进阶'], ['diag', '诊断']], S.setLv) +
    '<button class="linkish" data-act="set-fold-toggle">展开基础</button></div></div>' +
    lvSec('basic', '基础设置', basicCards) +
    lvSec('adv', '网络与设备', advCards) +
    lvSec('diag', '诊断与维护', diagCards) + '</div>' +
    '<div class="foot hnc-build-wm" id="hnc-build-wm">' + (/-alpha/i.test(bVer) ? '<span class="wm-chan">[ALPHA]</span>' : /-beta/i.test(bVer) ? '<span class="wm-chan">[BETA]</span>' : /-rc/i.test(bVer) ? '<span class="wm-chan">[RC]</span>' : '') + '<span>HNC · ' + (backend.known ? '' : '页面 ') + esc(bVer) + ' · VC ' + esc(bVc) + (bVer !== HNC_UI_VER ? ' · 页面 ' + esc(HNC_UI_VER) : '') + '</span></div></div>';
  var p = $('#p-settings');
  if (alertIssue || cfgIssue) {
    $$('[data-dirty="1"]', p).forEach(function (el) {
      if (!(alertIssue && el.closest('[data-foldkey="scard-alert"]')) &&
          !(cfgIssue && el.closest('[data-foldkey="scard-hs"]'))) return;
      if (el.id && el.type !== 'password') retryDrafts.set('#' + el.id, el.value);
      if (el.dataset.local) retryDrafts.set('[data-local="' + el.dataset.local + '"]', el.getAttribute('aria-checked'));
    });
  }
  if (!anim1 && p.firstElementChild) {
    // A rotation can move a card from the single stack into a column.
    // Keep the original edited card by key, then reconcile its fields
    // against the new readback with the same rules as an ordinary refresh.
    var moved = Object.create(null);
    if (!!$('.set-lv-sec > .cols', p) !== wide()) {
      $$('.scard[data-foldkey]', p).forEach(function (card) {
        if (!card.querySelector('[data-dirty="1"]')) return;
        moved[card.dataset.foldkey] = card;
        card.remove();
      });
    }
    morph(p, h);
    if (Object.keys(moved).length) {
      $$('.scard[data-foldkey]', p).forEach(function (next) {
        var card = moved[next.dataset.foldkey];
        if (card) next.replaceWith(morphNode(card, next));
      });
    }
  } else p.innerHTML = h;
  retryDrafts.forEach(function (value, selector) {
    var el = $(selector, p);
    if (!el) return;
    retryDrafts.delete(selector);
    if (el.hasAttribute('aria-checked')) {
      if (el.getAttribute('aria-checked') === value) return;
      el.setAttribute('aria-checked', value);
      el.setAttribute('data-dirty', '1');
    } else if (el.value !== value) {
      el.value = value;
      markDirtyInput(el);
    }
  });
  bindCapActions(p);
  syncSetFoldLabel();
  placeSegs(p);
  if (S.page !== 'settings' || !backgroundReadsAllowed()) return;
  if (S.open.logs) loadLog();
  if (S.open.tokens) loadTokens();
  if (S.open.dnst) { if (S.dns) paintDNS(); else loadDNS(); }
  if (S.open.fpl) { if (S.fpl) paintFP(); else loadFP(); }
  if (S.open.fgeng) { if (S.fgcmp) paintFgEngine(); else loadFgEngine(); }
  if (S.open.rpack) { if (S.rpack) paintRulepack(); else loadRulepack(); }
}

/* ═════ 自检报告(GET /api/selfcheck · action selfcheck_run / selfcheck_export) ═════ */
var SC_ST = { ok: [uiSvg('check'), '正常'], warn: [uiSvg('warn'), '警告'], fail: [uiSvg('cross'), '失败'], info: [uiSvg('info'), '信息'] };
var SC_RANK = { fail: 3, warn: 2, ok: 1, info: 0 };
var SC_IC = { system: 'cpu', shaping: 'gauge', firewall: 'shield', offload: 'rocket', network: 'wifi', ipv6: 'layers', time: 'refresh', process: 'heart', ident: 'search' };
var SC = { running: false, runId: 0, t0: 0, timer: 0, waitT: 0, seenAt: 0, redact: LS.get('hnc6.sc-redact', '1') !== '0' };
// 自检返回整份报告，按后端的四类状态复核摘要，不能把缺项当作零项失败。
function scComplete(r) {
  if (!r || !r.summary || !Array.isArray(r.sections)) return false;
  var count = { ok: 0, warn: 0, fail: 0, info: 0 }, total = 0;
  var valid = r.sections.every(function (sec) {
    if (!sec || typeof sec.id !== 'string') return false;
    if (sec.items == null) return true;
    return Array.isArray(sec.items) && sec.items.every(function (it) {
      if (!it || typeof it.status !== 'string' || !Object.prototype.hasOwnProperty.call(count, it.status)) return false;
      count[it.status]++; total++; return true;
    });
  });
  return valid && total > 0 && Object.keys(count).every(function (k) { return count[k] === r.summary[k]; });
}
function scCache(r) {
  S.sc = r.available && !scComplete(r) ? { invalid: true } : r;
}
function resetSelfcheck() {
  SC.runId++;
  clearInterval(SC.timer); clearInterval(SC.waitT);
  SC.timer = SC.waitT = SC.seenAt = 0;
  SC.running = SC.probing = false; S.sc = SC.capNotice = null;
  var sh = $('#sheet');
  REC.action = null;
  if (sh && sh.dataset.kind === 'selfcheck') {
    stopRecPolling();
    REC.hint = '录制状态未知，等待重新连接。'; REC.confirmed = ''; REC.failures = 0;
  }
  paintSc();
  // 断线使旧会话的诊断及排队中的回读全部失效。
  DPV_STATE.seq++;
  DPV_STATE.session++;
  DPV_STATE.reading = DPV_STATE.lastData = null;
  DPV_STATE.loading = DPV_STATE.resyncing = DPV_STATE.guardSwitching = false;
  dpvRefreshRenderedViews();
  S.quickHealthSeq = (S.quickHealthSeq || 0) + 1;
  S.quickHealth = null;
  var entry = $('#p-settings [data-act="quick-health"]');
  if (entry && entry.parentNode) morphOuter(entry.parentNode, quickHealthSettingsCard());
  if (sh && sh.classList.contains('show') && sh.dataset.kind === 'quick-health') {
    renderQuickHealthSheet({ _err: '连接已断开，请重新连接后再体检' }, true);
  }
}
function loadSelfcheck() {
  if (S.connected && !REC.timer && !REC.confirmed && $('#sheet').dataset.kind === 'selfcheck') syncRecPolling();
  if (SC.running) return Promise.resolve(S.sc);
  var run = SC.runId, accept = statusReader(null, { duringWrite: true });
  return api.getSafe('/api/selfcheck', null, null).then(function (r) {
    if (run !== SC.runId || !accept('selfcheckReadSeq')) return null;
    if (r && typeof r === 'object') {
      scCache(r);
      if (r.running) scWaitIdle(); else paintSc();
    }
    return r;
  });
}
function scRep() { return S.sc && S.sc.available && Array.isArray(S.sc.sections) ? S.sc : null; }
function scSec(id) { var r = scRep(); if (!r) return null; for (var i = 0; i < r.sections.length; i++) if (r.sections[i].id === id) return r.sections[i]; return null; }
function scFind(sec, id) { var s = scSec(sec); if (!s) return null; var it = s.items || []; for (var i = 0; i < it.length; i++) if (it[i].id === id) return it[i]; return null; }
function scStat(st) { return SC_ST[st] ? st : 'info'; }
function scWorst(items) { var w = 'info'; (items || []).forEach(function (x) { var s = scStat(x.status); if (SC_RANK[s] > SC_RANK[w]) w = s; }); return w; }
function scCount(items) { var c = { ok: 0, warn: 0, fail: 0, info: 0 }; (items || []).forEach(function (x) { c[scStat(x.status)]++; }); return c; }
function scSumTxt(s) { s = s || {}; return !s.ok && !s.warn && !s.fail ? '仅有信息 ' + num(s.info) + ' 项' : '正常 ' + num(s.ok) + ' · 警告 ' + num(s.warn) + ' · 失败 ' + num(s.fail); }
function scAgo(ts) { return Date.now() / 1000 - num(ts) < 10 ? '刚刚' : ago(ts); }
function scDur(ms) { ms = num(ms); return ms >= 1000 ? (ms / 1000).toFixed(1) + ' 秒' : Math.round(ms) + ' 毫秒'; }
function scItemHtml(it) {
  var st = scStat(it.status);
  return '<div class="sc-it ' + st + '" data-scid="' + esc(it.id || '') + '"><span class="sc-i" aria-label="' + SC_ST[st][1] + '">' + SC_ST[st][0] + '</span><div style="min-width:0">' +
    '<div class="sc-l"><span class="t">' + esc(it.label || it.id || '') + '</span><span class="v">' + esc(it.value == null || it.value === '' ? '—' : it.value) + '</span></div>' +
    (it.detail ? '<div class="s">' + esc(it.detail) + '</div>' : '') + (it.fix ? '<div class="sc-fix"><b>建议</b>' + esc(it.fix) + '</div>' : '') + '</div></div>';
}
function scBody() {
  var r = scRep(), h = '', el = SC.running ? Math.floor((Date.now() - SC.t0) / 1000) : 0;
  h += SC.running ? '<button class="btn pri wide" data-act="sc-run" disabled><span class="spin"></span>正在自检… <span id="sc-el">' + el + '</span> 秒</button><div class="pbar" style="margin-top:8px"><i id="sc-pb" style="width:' + Math.min(95, el / 18 * 100).toFixed(0) + '%;animation:none;transition:width .5s linear"></i></div><div class="note" style="text-align:center;margin-top:6px">大约需要 20 秒，期间可以关掉这个窗口</div>'
    : '<button class="btn pri wide press" data-act="sc-run">' + ico('check') + (r ? '重新自检' : '一键自检') + '</button>';
  if (!SC.running) {
    h += S.hotspot.active === true && S.hotspot.iface ?
      '<button type="button" class="btn sec wide press" style="margin-top:8px;min-height:44px" data-cap-probe>重新探测设备能力</button><div class="note">在临时接口上重测限速与队列能力，并更新自检报告。</div>' :
      '<div class="note">开启 Wi-Fi 热点后可重新探测设备能力。</div>';
    h += capNotice();
  } else if (SC.probing) h += '<div role="status" class="note">正在重新探测设备能力，已有报告仅供参考。</div>';
  var extraTools = '<div class="btns" style="margin-top:6px"><button class="btn sec press" data-act="compat-report" style="flex:1">' + ico('down') + '导出兼容性报告(脱敏)</button></div>' +
    '<div class="btns" style="margin-top:6px"><button class="btn sec press" data-act="rec-start" style="flex:2.2">' + ico('flask') + '录制握手流量 10 分钟</button><button class="btn sec press" data-act="rec-stop" style="flex:1">停止</button></div>' +
    '<div id="rec-hint" role="status" class="note">正在读取录制状态…</div>' +
    '<div class="note">录制可能包含热点设备访问的域名。开启本机采集后，还会包含本机的握手记录。文件只存本机，请勿随意分享。</div>';
  if (!r) {
    if (!SC.running && S.sc && S.sc.invalid) return h + '<div class="note err">自检报告不完整，请重新自检</div>' + extraTools;
    return h + '<div class="note" style="text-align:center;margin:14px 0 10px">' + (SC.running ? '' : '还没有自检记录。自检会检查机型与系统、限速能力、防火墙、硬件加速、热点、IPv6、时间、进程和识别引擎，只读不改任何设置。') + '</div>' + extraTools;
  }
  var s = r.summary || {}, scVer = cleanVer(r.version, '');
  h += '<div class="sc-meta">' + esc(scAgo(r.generated_at)) + '生成 · 耗时 ' + scDur(r.duration_ms) + (scVer ? ' · ' + esc(scVer) : '') + (r.redacted ? ' · 已打码' : '') + '</div>';
  h += '<div class="sc-chips">' + ['ok', 'warn', 'fail', 'info'].map(function (k) { return '<div class="sc-chip ' + k + (num(s[k]) ? ' has' : '') + '"><b class="num">' + SC_ST[k][0] + ' ' + num(s[k]) + '</b><span>' + SC_ST[k][1] + '</span></div>'; }).join('') + '</div>';
  h += dpvRenderSelfCheckSummaryHtml();
  if (SC.seenAt !== r.generated_at) {   // 新报告: 含警告 / 失败的分组自动展开, 其余收起
    SC.seenAt = r.generated_at;
    r.sections.forEach(function (sec) { var w = scWorst(sec.items); S.open['sc-' + sec.id] = w === 'warn' || w === 'fail'; });
  }
  h += '<div class="rows sc-secs">' + r.sections.map(function (sec) {
    var items = sec.items || [], w = scWorst(items), c = scCount(items);
    var sub = [c.fail ? c.fail + ' 失败' : '', c.warn ? c.warn + ' 警告' : '', c.ok ? c.ok + ' 正常' : '', c.info ? c.info + ' 信息' : ''].filter(Boolean).join(' · ') + (sec.elapsed_ms != null ? ' · 用时 ' + scDur(sec.elapsed_ms) : '');
    var badge = w === 'fail' ? '<span class="badge b-red">' + c.fail + ' 项失败</span>' : w === 'warn' ? '<span class="badge b-warn">' + c.warn + ' 项警告</span>' : w === 'ok' ? '<span class="badge b-ok">正常</span>' : '<span class="badge b-gray">' + (items.length ? '信息' : '无检查项') + '</span>';
    return sFold('sc-' + sec.id, [w === 'fail' ? 'red' : w === 'warn' ? 'orange' : w === 'ok' ? 'green' : 'gray', SC_IC[sec.id] || 'flask'], esc(sec.title || sec.id), sub,
      '<div class="sc-items">' + (items.length ? items.map(scItemHtml).join('') : '<div class="note">（无检查项）</div>') + '</div>', badge);
  }).join('') + '</div>';
  h += '<div class="sc-exp"><span class="tx" style="flex:1;min-width:0"><div class="t" style="font-size:14px;font-weight:600">打码 MAC / IP</div><div class="note">导出给别人看时建议打开</div></span>' + toggle(SC.redact, 'id="sc-redact" data-local="sc-redact" aria-label="打码 MAC/IP"') + '</div>';
  h += '<div class="btns" style="margin-top:10px"><button class="btn sec press" data-close style="flex:1">关闭</button><button class="btn pri press" data-act="sc-export" style="flex:1.4">' + ico('down') + '导出报告</button></div>';
  h += extraTools;
  return h;
}
function paintSc() {
  var b = $('#sc-body'); if (!b || $('#sheet').dataset.kind !== 'selfcheck') return;
  b.innerHTML = scBody(); bindCapActions(b); placeSegs(b);
  if (REC.hint) $('#rec-hint', b).textContent = REC.hint;
}
function scSheet(probe) {
  sheet('<h3>自检报告</h3><div class="sub">检查系统与服务。限速效果请用设备流量和队列核验确认。</div><div id="sc-body">' + scBody() + '</div>', { tall: true, kind: 'selfcheck', onClose: function () { stopRecPolling(); if (S.page === 'settings') renderSettings(false); } });
  bindCapActions($('#sc-body'));
  REC.hint = ''; REC.confirmed = ''; REC.failures = 0;
  syncRecPolling();
  if (probe === true) scRun(true);
  else if (!SC.running) loadSelfcheck();
}
function scTick() {
  clearInterval(SC.timer);
  SC.timer = setInterval(function () {
    if (!SC.running) { clearInterval(SC.timer); return; }
    if (!backgroundReadsAllowed()) return;
    var s = (Date.now() - SC.t0) / 1000, e = $('#sc-el'), p = $('#sc-pb');
    if (e) e.textContent = Math.floor(s); if (p) p.style.width = Math.min(95, s / 18 * 100).toFixed(0) + '%';
  }, 500);
}
function scDone() {
  SC.running = SC.probing = false;
  clearInterval(SC.timer);
  paintSc();
  if (S.page === 'settings' && $('#sheet').dataset.kind !== 'selfcheck') renderSettings(false);
  if (S.page === 'devices' && backgroundReadsAllowed()) renderDevList(false);
}
function scBusy(e) { return !!e && (e.body ? e.body.error === 'busy' : /\bbusy\b/.test(String(e.message || ''))); }
function scReadCaps() {
  if (backgroundReadsAllowed()) return loadCaps();
  // 隐藏期间结束的探测不补发请求，等恢复后的实时快照再读。
  applyCapabilitySnapshot({ available: false, reason: 'unconfirmed' });
  S.capsCheckAt = Date.now();
  return Promise.resolve();
}
/* 别处(另一个窗口 / 导出时顺带)正在跑: 每 2 秒看一次, 跑完就刷新 */
function scWaitIdle() {
  if (SC.running) return;
  SC.runId++;
  SC.running = true; SC.t0 = Date.now(); paintSc(); scTick();
  var pending = false; clearInterval(SC.waitT);
  var timer = SC.waitT = setInterval(function () {
    if (!backgroundReadsAllowed() || Date.now() - SC.t0 >= 50000) {
      clearInterval(timer); SC.waitT = 0; scDone(); return;
    }
    if (pending) return;
    pending = true;
    api.getSafe('/api/selfcheck', null, null).then(function (r) {
      if (SC.waitT !== timer) return;
      pending = false;
      if (r && !r.running) {
        clearInterval(timer); SC.waitT = 0; scCache(r);
        var run = SC.runId;
        scReadCaps().then(function () { if (run === SC.runId) scDone(); });
      }
    });
  }, 2000);
}
function scRun(probe) {
  if (SC.running) return;
  if (!backgroundReadsAllowed()) { toast('请在服务重新连接后自检', 'warn'); return; }
  if (probe === true && (S.hotspot.active !== true || !S.hotspot.iface)) { toast('请在 Wi-Fi 热点开启后重新探测', 'warn'); return; }
  var run = ++SC.runId, rev = S.hotspotRev;
  SC.probing = probe === true; SC.capNotice = null;
  SC.running = true; SC.t0 = Date.now(); paintSc(); scTick();
  api.action('selfcheck_run', SC.probing ? { reprobe: '1' } : {}, { timeout: 45000, maxTime: 43 }).then(function (r) {
    if (run !== SC.runId) return;
    var rep = detailJSON(r);
    if (!scComplete(rep) || rep.available === false || rep.running) throw new Error('自检报告不完整，请重新自检');
    rep.available = true; rep.running = false; S.sc = rep;
    // 自检可能在另一窗口完成。只有新报告和当前接口读回的探测标识一致，才能认领本轮结果。
    return scReadCaps().then(function () {
      if (run !== SC.runId) return;
      var s = rep.summary, text = '自检完成 · ' + scSumTxt(s), warn = num(s.warn) > 0;
      if (SC.probing) {
        var item = scFind('shaping', 'cap_probe');
        var matches = rev === S.hotspotRev && item && typeof item.probe_id === 'string' && item.probe_id.trim() &&
          item.probe_id === cap('probe_id') && cap('probe_complete') === true && cap('schema') === 2;
        var fresh = matches && item.refresh === 'fresh';
        text = fresh ? '已读回本轮设备能力，可在「设置 → 设备能力」查看' :
          rev !== S.hotspotRev ? '热点已切换，请在当前热点重新探测' :
          matches && item.refresh === 'partial' ? '仅确认部分探测结果，请查看自检详情' :
          '本轮探测结果未确认，请检查热点状态和自检报告';
        SC.capNotice = { text: text, warn: !fresh, rev: S.hotspotRev, run: run, id: matches && item.probe_id };
        warn = warn || !fresh;
      }
      toast(text, num(s.fail) ? 'err' : warn ? 'warn' : 'ok');
      scDone();
    });
  }).catch(function (e) {
    if (run !== SC.runId) return;
    SC.running = SC.probing = false; clearInterval(SC.timer);
    if (scBusy(e)) { toast('自检正在进行，请稍候', 'warn'); scWaitIdle(); return; }
    toast('自检失败：' + errText(e), 'err'); scDone();
  });
}
function scExport(btn) {
  var tg = $('#sc-redact'); if (tg) SC.redact = tg.getAttribute('aria-checked') === 'true';
  LS.set('hnc6.sc-redact', SC.redact ? '1' : '0');
  btn.disabled = true; toast('正在生成报告…');
  api.action('selfcheck_export', { redact: SC.redact ? '1' : '0' }, { timeout: 45000, maxTime: 43 }).then(function (r) {
    var d = detailJSON(r), name = String(d.name || ''), jn = String(d.json_name || ''), okN = /^[A-Za-z0-9._-]+$/;
    var tag = d.redacted ? '（已打码）' : '（未打码）';
    if (!okN.test(name)) { toast('报告已生成' + tag); return; }
    if (KSU) {
      var files = [name].concat(okN.test(jn) ? [jn] : []);
      return shell('mkdir -p /sdcard/Download && cp ' + files.map(function (f) { return sq(HNC_DIR + '/exports/' + f); }).join(' ') + ' /sdcard/Download/ && echo ok').then(function () { toast('报告已存到 /sdcard/Download/' + name + tag); });
    }
    downloadExport(name, '/api/exports/' + encodeURIComponent(name)); toast('报告已生成 · ' + name + tag);
  }).catch(function (e) { toast(scBusy(e) ? '自检正在进行，请稍候再导出' : errText(e), scBusy(e) ? 'warn' : 'err'); }).then(function () { btn.disabled = false; });
}
/* 设置页「运行状态」里的两行: 取自最近一次自检(没有单独的状态接口) */
function scStatusRows() {
  var r = scRep(), when = r ? '来自 ' + scAgo(r.generated_at) + '的自检' : '运行一次自检后显示';
  var cov = scFind('ipv6', 'v6_uncovered'), nb = scFind('ipv6', 'v6_neigh'), v6v = '—', v6c = '';
  if (cov) { var cs = scStat(cov.status); v6v = cs === 'ok' ? '全部覆盖' : cs === 'warn' ? cov.value + ' 个未覆盖' : String(cov.value || '').split(/[(（]/)[0]; v6c = cs === 'ok' ? 'ok' : cs === 'warn' || cs === 'fail' ? 'warn' : ''; }
  else if (nb) v6v = String(nb.value || '').split(/[,，]/)[0];
  var tsec = scSec('time'), tv = '—', tc = '';
  if (tsec) {
    var ck = scFind('time', 'clock'), at = scFind('time', 'auto_time'), tw = scWorst(tsec.items);
    tv = ck && ck.status === 'fail' ? '系统时间错误' : at && at.status === 'warn' ? '自动时间已关' : tw === 'warn' ? '有警告' : '正常';
    tc = tw === 'fail' ? 'bad' : tw === 'warn' ? 'warn' : 'ok';
  }
  return sItem(['cyan', 'layers'], 'IPv6 新地址跟踪', '设备换了新的 IPv6 临时地址后是否及时纳入限速 · ' + (nb && cov ? esc(nb.value) + ' · ' : '') + when, val(esc(v6v), v6c)) +
    sItem(['gray', 'refresh'], '系统时间', '按天统计、配额、定时规则都依赖系统时间 · ' + when, val(tv, tc));
}
// 页面、最近一次状态和手动检查可能来自不同代次。版本号和版本码只在同一响应内成对使用。
function moduleUpdateBuild(tag, code) {
  var v = typeof tag === 'string' ? cleanVer(tag, '') : '';
  var vc = typeof code === 'string' || typeof code === 'number' ? cleanVer(code, '') : '';
  var n = /^[1-9]\d{5,8}$/.test(vc) ? Number(vc) : 0;
  var m = /^v(\d{1,3})\.(\d{1,2})\.(\d+)(?:-(alpha|beta|rc)\.?(\d+)((?:\.\d+){0,3}))?(-(?:hf|hotfix)\d+(?:\.\d+)?)?$/.exec(v);
  if (m && n >= 1000000 && Number(m[1]) < 6 && Math.floor(n / 10000) !== Number(m[1]) * 100 + Number(m[2])) n = 0;
  if (m && n && Number(m[1]) >= 6) {
    // 兼容只校验预发布区间的旧服务。单段版本码的含义与 module_update.go 一致。
    var stage = m[4], base = stage === 'alpha' ? 9100 : stage === 'beta' ? 9200 : 9300;
    var tail = n % 10000, series = Number(m[1]) * 100 + Number(m[2]);
    if (Number(m[3]) >= 9100 || Math.floor(n / 10000) !== series - (stage ? 1 : 0) ||
        (stage ? tail <= base || tail > (stage === 'rc' ? 9999 : base + 99) : tail >= 9100) ||
        (!m[6] && !m[7] && tail !== (stage ? base + Number(m[5]) : Number(m[3])))) n = 0;
  }
  return { version: v, code: n, known: !!(m && n), preview: !!(m && m[4]) };
}
function moduleUpdateCaption(build) {
  return (build.known ? '当前版本 ' + build.version : '页面版本 ' + HNC_UI_VER + ' · ' +
    (build.code ? '后端版本码 ' + build.code : '后端版本待确认')) + ' · 仅在点击检查时访问 GitHub';
}
// 手动检查与管理器订阅分开。浏览器仅保存本地偏好，不通过 HTTP 修改模块。
// 订阅写入由管理器独立执行，关闭弹层不能取消。重开后先等这次写入结束，再读实际订阅。
var managerChannelWrite = null;
function showModuleUpdate() {
  var key = 'hnc6.updateChannel', chosen = LS.get(key, '') === 'dev' ? 'dev' : 'stable';
  var subscribed = '', generation = 0, closed = false, touched = false, reload = false;
  var live = S.live || {};
  sheet('<h3>模块更新</h3><div class="sub" id="upd-source">' + esc(moduleUpdateCaption(moduleUpdateBuild(live.backend_version, live.backend_version_code))) + '</div>' +
    '<div class="btns" role="group" aria-label="检查通道"><button class="btn press" id="upd-stable">稳定版</button><button class="btn press" id="upd-dev">Dev 开发版</button></div>' +
    '<p class="note" id="upd-desc"></p><div class="note" role="status" id="upd-result"></div>' +
    '<div class="btns"><button class="btn sec press" data-close>关闭</button><button class="btn pri press" id="upd-check">检查更新</button></div>' +
    '<div class="note" id="upd-manager"></div><button hidden class="btn sec wide press" id="upd-apply"></button>',
    { onClose: function () { closed = true; } });
  var source = $('#upd-source'), check = $('#upd-check'), result = $('#upd-result'), info = $('#upd-manager'), save = $('#upd-apply');
  function display() {
    var dev = chosen === 'dev';
    ['stable','dev'].forEach(function (c) {
      var b = $('#upd-' + c);
      b.className = 'btn press ' + (c === chosen ? 'pri' : 'sec');
      b.setAttribute('aria-pressed', String(c === chosen));
      b.onclick = function () {
        chosen = c; touched = true; generation++;
        LS.set(key, c); result.textContent = ''; check.disabled = false; display();
      };
    });
    $('#upd-desc').textContent = dev ? '包含 Alpha、Beta 和 RC，可能不稳定。没有更新的预发布版时提供稳定版。' : '只检查正式发布的版本，适合日常使用。';
    if (subscribed) info.textContent = '管理器订阅 · ' + (subscribed === 'dev' ? 'Dev 开发版' : '稳定版');
    save.hidden = !reload && (!subscribed || subscribed === chosen);
    if (reload) { save.textContent = '重新读取管理器订阅'; return; }
    save.textContent = dev ? '将管理器订阅切到 Dev' : '将管理器订阅切回稳定版';
  }
  function manager(action) {
    return execRaw('sh ' + sq(MOD_DIR + '/bin/hnc_update_channel.sh') + ' ' + action, 5000).then(function (r) {
      var m = JSON.parse(r.out);
      if (m.available === false) {
        subscribed = '';
        if (!closed) { info.textContent = m.error || '此安装包仅支持手动检查'; display(); }
        else if (action !== 'status') toast(m.error || '管理器订阅不可用', 'warn');
        return;
      }
      if (r.code || m.ok !== true || m.available !== true || (m.channel !== 'dev' && m.channel !== 'stable') || (action !== 'status' && action !== m.channel)) throw Error();
      subscribed = m.channel;
      if (!touched && !LS.get(key, '')) chosen = subscribed;
      if (!closed) display();
      if (action !== 'status') toast('订阅已更新，请刷新模块管理器');
    }).catch(function () {
      if (!closed) {
        subscribed = ''; reload = true;
        info.textContent = '管理器订阅未确认，请重新读取。';
        display();
      } else if (action !== 'status') toast('未能确认管理器订阅', 'warn');
    });
  }
  save.onclick = function () {
    if (closed || save.disabled || managerChannelWrite) return;
    if (reload) {
      reload = false; save.disabled = true;
      manager('status').then(function () { save.disabled = false; });
      return;
    }
    if (!subscribed || chosen === subscribed) return;
    save.disabled = true; subscribed = '';
    info.textContent = '正在更新管理器订阅…';
    managerChannelWrite = manager(chosen).then(function () {
      managerChannelWrite = null; save.disabled = false;
    });
  };
  check.onclick = function () {
    var id = ++generation, session = S.dpiSession;
    touched = true; check.disabled = true;
    result.textContent = '正在检查…';
    api.get('/api/module_update', {channel: chosen}, {timeout: 12000, maxTime: 10}).then(function (r) {
      if (closed || id !== generation) return;
      if (session !== S.dpiSession) throw Error('后端已切换，请重新检查');
      // 回退后的旧后端可能没有随更新清单返回记录。补读同一连接的运行状态，
      // 不沿用打开面板时的缓存。已读标记不影响固定版本是否可更新。
      if (Object.prototype.hasOwnProperty.call(r, 'rollback') || !r.current_code) return r;
      return api.get('/api/health', null, {timeout: 6000}).then(function (h) {
        if (!h || String(h.version_code) !== String(r.current_code)) throw Error('运行版本已变化，请重新检查');
        return Object.assign({}, r, {rollback:h.rollback});
      });
    }).then(function (r) {
      if (closed || id !== generation) return;
      if (session !== S.dpiSession) throw Error('后端已切换，请重新检查');
      var release = moduleUpdateBuild(r.version, r.version_code);
      if (r.channel !== chosen || !release.known || (chosen === 'stable' && release.preview) ||
          (typeof r.preview === 'boolean' && r.preview !== release.preview) ||
          (typeof r.prerelease === 'boolean' && r.prerelease !== release.preview)) throw Error('更新信息不完整或与通道不符');
      var current = moduleUpdateBuild(r.current || r.current_version, r.current_code);
      source.textContent = moduleUpdateCaption(current);
      var rb = r.rollback;
      if (rb && rb.rolled === true && rb.action === 'rolled_back' && rb.pinned === true &&
          current.code && release.code !== current.code && String(rb.from) === String(release.code) &&
          String(rb.to) === String(current.code)) {
        result.textContent = release.version + ' 曾启动失败，已回退并固定运行 ' +
          (current.known ? current.version : '版本码 ' + current.code) + '。请等待其它版本，重复安装此包不会解除固定。';
        return;
      }
      var delta = release.code - current.code;
      var msg = !current.code ? '通道版本' : delta > 0 ? '发现新版本' : delta < 0 ? '当前版本较新，通道版本' : '已是最新版本';
      result.textContent = msg + ' ' + release.version + (release.preview ? '（预发布）' : '（正式版）');
      var base = 'https://github.com/lcx08091-source/hnc-v6/releases/';
      var asset = base + 'download/' + release.version + '/HNC-' + release.version.replace(/\./g, '_');
      var download = r.download_url === asset + '-arm64.zip' || r.download_url === asset + '-armv7.zip';
      var link = download ? r.download_url : r.release_url === base + 'tag/' + release.version ? r.release_url : '';
      if (!link || delta < 0) return;
      var copy = document.createElement('button');
      copy.className = 'btn sec wide press'; copy.textContent = download ? '复制适配本机的安装包链接' : '复制 GitHub 发布页链接';
      copy.onclick = function () { copyText(link).then(function (ok) { toast(ok ? '已复制' : '复制失败'); }); };
      result.appendChild(copy);
    }).catch(function (e) { if (!closed && id === generation) result.textContent = errText(e); })
      .then(function () { if (id === generation) check.disabled = false; });
  };
  display();
  if (!localControlAvailable()) info.textContent = '此处只保存本面板的检查偏好，管理器订阅保持不变。';
  else if (managerChannelWrite) {
    info.textContent = '正在更新管理器订阅…';
    managerChannelWrite.then(function () { if (!closed) manager('status'); });
  } else manager('status');
}

var clCache = null;
function loadRemoteChangelog() {
  if (clCache) return Promise.resolve(clCache);
  if (window.__HNC_REMOTE_CHANGELOG) return Promise.resolve(window.__HNC_REMOTE_CHANGELOG);
  if (window.__HNC_MOCK_CHANGELOG) return Promise.resolve(window.__HNC_MOCK_CHANGELOG);
  return new Promise(function (resolve) {
    var m = window.__HNC_MOCK_META || {};
    var fbVer = cleanVer(m.version, '') || cleanVer(S.live && S.live.backend_version, '') || HNC_UI_VER;
    var fallback = '<p class="note">HNC ' + esc(fbVer) + ' · 当前无法载入更新日志，请查看 GitHub 发布页。</p>';
    if (location.protocol === 'file:' || window.__HNC_MOCK_META) { resolve(fallback); return; }
    try {
      var xhr = new XMLHttpRequest();
      xhr.open('GET', 'changelog.html', true);
      xhr.timeout = 4000;
      xhr.onload = function () { resolve(xhr.status >= 200 && xhr.status < 300 && xhr.responseText ? xhr.responseText : fallback); };
      xhr.onerror = xhr.ontimeout = function () { resolve(fallback); };
      xhr.send();
    } catch (_) { resolve(fallback); }
  });
}
function showChangelog() {
  sheet('<h3>更新日志</h3><div class="cl-body" id="cl-body"><div class="note" style="text-align:center">正在按需加载更新日志…</div></div><button class="btn sec wide press" data-close style="margin-top:12px">关闭</button>', { tall: true });
  loadRemoteChangelog().then(function (txt) {
    clCache = txt;
    var doc = new DOMParser().parseFromString(txt, 'text/html');
    $$('script,iframe,object,embed,form,link,meta,style', doc).forEach(function (n) { n.remove(); });
    $$('*', doc.body).forEach(function (n) {
      Array.prototype.slice.call(n.attributes).forEach(function (a) {
        var an = a.name.toLowerCase();
        if (/^on/.test(an)) { n.removeAttribute(a.name); return; }
        if (an === 'href' || an === 'xlink:href' || an === 'src' || an === 'action' || an === 'formaction') {
          var av = String(a.value || '').replace(/[\u0000-\u0020]+/g, '');
          if (/^(javascript|vbscript|data):/i.test(av)) n.removeAttribute(a.name);
        }
      });
    });
    var b = $('#cl-body'); if (b) b.innerHTML = doc.body.innerHTML;
  }).catch(function (e) { var b = $('#cl-body'); if (b) b.innerHTML = '<div class="note err">读取 changelog.html 失败：' + esc(errText(e)) + '</div>'; });
}


/* v5.29 T5: 兼容性报告(白名单收集, 不含 MAC/IP/SSID/设备名等) */
function compatExport(btn) {
  btn.disabled = true; toast('正在生成兼容性报告…');
  api.action('compat_report', {}, { timeout: 45000, maxTime: 43 }).then(function (r) {
    var d = detailJSON(r), name = String(d && d.name || '');
    if (!/^[A-Za-z0-9._-]+$/.test(name)) { toast('报告已生成'); return; }
    if (KSU) {
      return shell('mkdir -p /sdcard/Download && cp ' + sq(HNC_DIR + '/exports/' + name) + ' /sdcard/Download/ && echo ok')
        .then(function () { toast('报告已存到 /sdcard/Download/' + name); });
    }
    downloadExport(name, '/api/exports/' + encodeURIComponent(name));
    toast('报告已生成 · ' + name);
  }).catch(function (e) { toast(errText(e), 'err'); })
  .then(function () { btn.disabled = false; });
}

/* 录制面板依据采集进程的回执显示状态。操作和关闭弹层会使在途的旧查询失效。 */
var REC = { timer: 0, epoch: 0, busy: false, action: null, active: false, failures: 0, hint: '', confirmed: '' };
function stopRecPolling() {
  clearInterval(REC.timer); REC.timer = 0;
  REC.epoch = (REC.epoch || 0) + 1;
  REC.busy = false; REC.active = false;
  document.removeEventListener('visibilitychange', syncRecPolling);
}
function syncRecPolling() {
  clearInterval(REC.timer); REC.timer = 0;
  if (!document.getElementById('rec-hint')) { stopRecPolling(); return; }
  document.addEventListener('visibilitychange', syncRecPolling);
  if (document.hidden) {
    if (REC.busy) { REC.epoch++; REC.busy = false; }
    return;
  }
  REC.timer = setInterval(recPoll, 5000);
  recPoll();
}
function recStart(btn) {
  if (!REC.active && !REC.action) recAction('capture_record', { minutes: '10' });
}
function recStop() {
  if (!REC.action || REC.action.name !== 'capture_record_stop') recAction('capture_record_stop', {});
}
function recAction(name, params) {
  var stop = name === 'capture_record_stop';
  var epoch = REC.epoch = (REC.epoch || 0) + 1;
  var pending = REC.action = { name: name };
  REC.busy = false;
  function finish() {
    if (REC.action !== pending) return false;
    REC.action = null;
    if (epoch === REC.epoch) return true;
    // 重开面板后只读当前状态，不在已关闭的窗口恢复监听或显示旧提示。
    if (REC.timer) recPoll();
    return false;
  }
  api.action(name, params, { timeout: 12000 }).then(function (reply) {
    if (!finish()) return;
    var st = reply && reply.detail && detailJSON(reply);
    if (stop && st && st.cancelled === true && st.recording === false) {
      REC.hint = '录制请求已取消。';
      var hint = document.getElementById('rec-hint');
      if (hint) hint.textContent = REC.hint;
      stopRecPolling();
      return;
    }
    REC.active = true;
    toast(stop || (st && st.stopping) ? '正在确认停止和保存结果' : '已提交录制请求，等待采集进程确认');
    syncRecPolling();
  }).catch(function (e) {
    if (!finish()) return;
    toast(errText(e), 'err');
    // 超时不能证明请求未送达，继续核对服务端状态。
    syncRecPolling();
  });
}
function recPoll() {
  if (document.hidden || REC.busy || REC.action) return;
  if (!document.getElementById('rec-hint') || (typeof hncControlBlocked === 'function' && hncControlBlocked())) {
    stopRecPolling(); return;
  }
  REC.busy = true;
  var epoch = REC.epoch;
  api.getSafe('/api/health', null, null).then(function (h) {
    if (epoch !== REC.epoch) return;
    REC.busy = false;
    var hint = document.getElementById('rec-hint');
    if (!hint || S.page !== 'settings' || (typeof hncControlBlocked === 'function' && hncControlBlocked())) {
      stopRecPolling(); return;
    }
    if (document.hidden) return;
    var r = h && h.capture_rec, text = '', done = false;
    if (r && typeof r.recording === 'boolean') {
      if (r.stopping === true || r.state === 'stopping') text = '正在停止录制，等待保存结果…';
      else if (r.recording) {
        var left = r.started_at && r.minutes ? Math.min(r.minutes, Math.max(0, Math.ceil(r.minutes - (Date.now() / 1000 - r.started_at) / 60))) : null;
        text = '录制中' + (left === null ? '' : ' · 剩余约 ' + left + ' 分钟') + ' · 已 ' + ((r.bytes || 0) / 1048576).toFixed(1) + ' MB（上限 20 MB）';
      } else if (r.state === 'waiting') text = '等待可用的热点或已授权的本机采集来源，可点停止取消。';
      else if (r.requested === true || r.state === 'queued' || r.state === 'starting') text = '等待采集进程开始录制…';
      else {
        if (r.state === 'saved' && r.name) text = '录制已保存到「导出」 · ' + r.name;
        else if (r.state === 'cancelled') text = '录制请求已取消。';
        else if (r.state === 'rejected' || r.state === 'failed' || r.state === 'interrupted') text = r.error || '录制未完成，请检查采集设置和存储空间。';
        else if (!r.state || r.state === 'idle') text = '未在录制。';
        done = !!text;
      }
    }
    if (text) {
      REC.confirmed = new Date().toLocaleTimeString();
      REC.active = !done;
      REC.failures = 0;
    } else {
      REC.failures = Math.min((REC.failures || 0) + 1, 4);
      text = '录制状态未知，正在重试' + (REC.confirmed ? ' · 上次确认 ' + REC.confirmed : '');
    }
    REC.hint = hint.textContent = text;
    if (done) { stopRecPolling(); return; }
    clearInterval(REC.timer);
    REC.timer = setInterval(recPoll, Math.min(30000, 5000 * Math.pow(2, Math.max(0, REC.failures - 1))));
  });
}

/* ═════════════════════ 限速队列核验面板 & 后台服务卡死自检（协程泄漏扫描） ═════════════════════
 * 100% 双向兼容专线 3 dataplane_verify.go JSON 契约与动作返回格式 (actionResp.Detail JSON 字符串)
 * 全量 24×24 viewBox · stroke-width="1.85" 双层光学纯矢量 SVG · 零位图 · 零坏词安全兜底
 */
var DPV_API_PATH = '/api/dataplane_verify';
var DPV_RUN_ACT = 'dataplane_verify_run';
var DPV_APP_NAMES = {
  douyin: '抖音', kuaishou: '快手', wechat: '微信', honor_of_kings: '王者荣耀',
  genshin: '原神', peacekeeper: '和平精英', bilibili: 'B站 (哔哩哔哩)', iqiyi: '爱奇艺',
  tencent_video: '腾讯视频', xiaomi_store: '小米应用商店', tencent_meeting: '腾讯会议',
  feishu: '飞书', icloud: 'iCloud', nintendo_eshop: '任天堂 eShop',
  nintendo_online: 'Nintendo Switch Online', qqmusic: 'QQ音乐', xiaohongshu: '小红书',
  amap: '高德地图', taobao: '淘宝', weibo: '微博', netease_music: '网易云音乐',
  windows_update: 'Windows 更新', teams: 'Microsoft Teams', short_video: '短视频流媒体',
  moba_game: '实时竞技对战', cloud_sync: '云盘同步传输'
};
var DPV_STATE = {
  loading: false,
  reading: null,
  session: 0,
  resyncing: false,
  guardSwitching: false,
  seq: 0,
  leakEnabled: false,
  leakUserToggled: false,
  lastData: null,
  sheetOpen: false
};

var DPV_ICONS = {
  dataplane:
    '<svg class="dpv-ico" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M12 3L4.5 6.2v5.4c0 5.05 3.2 9.55 7.5 10.9 4.3-1.35 7.5-5.85 7.5-10.9V6.2L12 3z" fill="currentColor" fill-opacity=".16"/>' +
    '<path d="M12 3L4.5 6.2v5.4c0 5.05 3.2 9.55 7.5 10.9 4.3-1.35 7.5-5.85 7.5-10.9V6.2L12 3z"/>' +
    '<path d="M7.5 12.2h2.4l1.6-3.2 2.2 6 1.6-2.8h1.9"/>' +
    '</svg>',
  runVerify:
    '<svg class="dpv-ico" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="8.5" fill="currentColor" fill-opacity=".16"/>' +
    '<circle cx="12" cy="12" r="8.5"/>' +
    '<path d="M12.8 7.5L9.2 12.4h3.1l-.9 4.1 3.8-5.1h-3.1l.7-3.9z"/>' +
    '</svg>',
  repair:
    '<svg class="dpv-ico" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="8.5" fill="currentColor" fill-opacity=".16"/>' +
    '<path d="M19.2 12a7.2 7.2 0 0 1-12.3 5.1M4.8 12a7.2 7.2 0 0 1 12.3-5.1"/>' +
    '<path d="M14.4 6.9h3V3.9M9.6 17.1h-3v3"/>' +
    '</svg>',
  counters:
    '<svg class="dpv-ico" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<rect x="3.5" y="4.5" width="17" height="15" rx="3" fill="currentColor" fill-opacity=".16"/>' +
    '<rect x="3.5" y="4.5" width="17" height="15" rx="3"/>' +
    '<path d="M7.5 15.5v-3M12 15.5V8.5M16.5 15.5v-5"/>' +
    '</svg>',
  fwmark:
    '<svg class="dpv-ico" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<rect x="3.5" y="5.5" width="17" height="13" rx="2.5" fill="currentColor" fill-opacity=".16"/>' +
    '<rect x="3.5" y="5.5" width="17" height="13" rx="2.5"/>' +
    '<path d="M7.5 10h4M7.5 14h9M14.5 10h2"/>' +
    '</svg>',
  leakScan:
    '<svg class="dpv-ico" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="8.5" fill="currentColor" fill-opacity=".16"/>' +
    '<circle cx="12" cy="12" r="8.5"/>' +
    '<circle cx="12" cy="12" r="2.3"/>' +
    '<path d="M12 5.8v2.1M12 16.1v2.1M5.8 12h2.1M16.1 12h2.1"/>' +
    '</svg>'
};

function dpvHasBadToken(str) {
  if (typeof str !== 'string') return true;
  var t = str.trim();
  return (
    t === 'undefined' ||
    t === 'NaN' ||
    t === 'null' ||
    t === '[object Object]'
  );
}

function dpvStr(val, fallback) {
  var fb = typeof fallback === 'string' ? fallback : '';
  if (val === null || typeof val === 'undefined') return fb;
  if (typeof val === 'number') return isFinite(val) ? String(val) : fb;
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  if (typeof val === 'string') {
    var t = val.trim();
    if (!t || dpvHasBadToken(t)) return fb;
    return val;
  }
  return fb;
}

function dpvEsc(val, fallback) {
  var raw = dpvStr(val, fallback);
  if (typeof esc === 'function') {
    var out = String(esc(raw));
    if (!dpvHasBadToken(out)) return out;
  }
  return raw.replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

function dpvNum(val, defVal) {
  var d = typeof defVal === 'number' && isFinite(defVal) ? defVal : 0;
  if (val === null || typeof val === 'undefined' || val === '') return d;
  var n = Number(val);
  return typeof n === 'number' && isFinite(n) ? n : d;
}

function dpvInt(val) {
  var n = Math.max(0, Math.floor(dpvNum(val, 0)));
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function dpvBytes(val) {
  var b = Math.max(0, dpvNum(val, 0));
  if (typeof bytes === 'function') {
    var s = String(bytes(b));
    if (s && !dpvHasBadToken(s)) return s;
  }
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GB';
  if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MB';
  if (b >= 1024) return Math.round(b / 1024) + ' KB';
  return Math.round(b) + ' B';
}

function dpvDeltaBytes(val) {
  var d = Math.max(0, dpvNum(val, 0));
  return '+' + dpvBytes(d);
}

function dpvRateMbps(mbps) {
  var m = dpvNum(mbps, 0);
  if (m <= 0) return '不限速';
  // 目标按整数 Kbps 保存。保留三位避免 1.001 Mbps 在对照内核读回时变成 1 Mbps。
  if (m >= 1) return Number(m.toFixed(3)) + ' Mbps';
  return Math.max(1, Math.round(m * 1000)) + ' Kbps';
}

function dpvQueueText(queue) {
  if (!queue || typeof queue.backlog_bytes !== 'number' || typeof queue.qlen !== 'number') return '';
  return ' · 积压 ' + dpvBytes(queue.backlog_bytes) + ' / ' + dpvInt(queue.qlen) + ' 包';
}

function dpvObsRate(kbps) {
  var k = dpvNum(kbps, 0);
  if (k < 0) return '';
  if (k >= 1000) return (k / 1000).toFixed(3) + ' Mbps';
  return k > 0 && k < 1 ? '<1 Kbps' : Math.round(k) + ' Kbps';
}

/* v5.40.0 正交设备 mark 编码：0x00800000 | (mid << 16)，如 mid=1 -> 0x00810000，mid=5 -> 0x00850000 */
function dpvFormatMarkHex(mid) {
  var m = Math.floor(dpvNum(mid, 0));
  if (m <= 0) return '—';
  var v = ((0x00800000 | ((m & 0xff) << 16)) >>> 0).toString(16);
  while (v.length < 8) v = '0' + v;
  return '0x' + v;
}

function dpvFormatCheckedTime(tsSec, fallbackStr) {
  var t = Math.floor(dpvNum(tsSec, 0));
  if (t > 1000000000) {
    var d = new Date(t * 1000);
    var p = function (n) { return n < 10 ? '0' + n : String(n); };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
      p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }
  return dpvStr(fallbackStr, '待首次采样');
}

function dpvVerdictMeta(verdict) {
  var v = dpvStr(verdict, 'idle').toLowerCase();
  if (v === 'hit') return { key: 'hit', label: '队列计数命中', cls: 'dpv-status-hit' };
  if (v === 'bypass') return { key: 'bypass', label: '疑似硬件加速旁路', cls: 'dpv-status-bypass' };
  if (v === 'bypass_offload') return { key: 'bypass_offload', label: '疑似快径旁路', cls: 'dpv-status-bypass' };
  if (v === 'unavailable' || v === 'unknown') return { key: 'unavailable', label: '状态不可读', cls: 'dpv-status-idle' };
  if (v === 'missing_class' || v === 'missing') return { key: 'missing_class', label: '内核队列缺失', cls: 'dpv-status-missing' };
  if (v === 'missing_rule') return { key: 'missing_rule', label: '掩码过滤器缺失', cls: 'dpv-status-missing' };
  if (v === 'idle') return { key: 'idle', label: '本次未见流量', cls: 'dpv-status-idle' };
  return { key: 'unavailable', label: '状态待核验', cls: 'dpv-status-idle' };
}

function dpvAppLabel(appId, rawName) {
  var nm = dpvStr(rawName, '');
  if (nm) return nm;
  var id = dpvStr(appId, '');
  if (!id) return '受控应用流';
  if (DPV_APP_NAMES[id]) return DPV_APP_NAMES[id] + ' (' + id + ')';
  return id;
}

function dpvExtractGuidancePaths(src, sum, off) {
  var out = [];
  var rawArr = (Array.isArray(src.guidance_paths) ? src.guidance_paths : null) ||
    (Array.isArray(src.bypass_paths) ? src.bypass_paths : null) ||
    (Array.isArray(src.remediation_paths) ? src.remediation_paths : null) ||
    (Array.isArray(src.paths) ? src.paths : null) ||
    (sum && Array.isArray(sum.guidance_paths) ? sum.guidance_paths : null) ||
    (off && Array.isArray(off.guidance_paths) ? off.guidance_paths : null);
  if (rawArr) {
    rawArr.forEach(function (it) {
      if (!it) return;
      if (typeof it === 'string') {
        if (it.trim()) out.push(it.trim());
      } else if (typeof it === 'object') {
        var title = dpvStr(it.title || it.label || it.name, '');
        var desc = dpvStr(it.desc || it.detail || it.text || it.steps || it.guidance, '');
        if (title && desc) out.push(title + '：' + desc);
        else if (title || desc) out.push(title || desc);
      }
    });
  }
  var p1 = dpvStr(src.path_a || src.path_1 || src.system_toggle_guide || (off && off.system_toggle_guide), '');
  var p2 = dpvStr(src.path_b || src.path_2 || src.always_guard_guide || (off && off.always_guard_guide), '');
  if (p1 && out.indexOf(p1) < 0) out.push(p1);
  if (p2 && out.indexOf(p2) < 0) out.push(p2);
  return out;
}

/* 未采样 / 首次静默加载未返回时的诚实中性态（严禁伪装 BPF 已挂载或全绿健康） */
function dpvDefaultData(leakOn) {
  var ifc = (typeof S === 'object' && S && S.hotspot && S.hotspot.iface) ? S.hotspot.iface : '—';
  var hsOn = (typeof S === 'object' && S && S.hotspot && typeof S.hotspot.active === 'boolean') ? S.hotspot.active : false;
  return {
    ok: false,
    sampled_ok: false,
    verdict: 'unsampled',
    is_unavailable: false,
    unavailable_reason: '',
    reason_code: '',
    is_bypass: false,
    bypass_guidance: '',
    bypass_paths: [],
    checked_at: 0,
    checked_at_str: '待首次采样',
    iface: ifc || '—',
    hotspot_active: hsOn,
    engine_mode: 'pending',
    engine_label: '待采样核验',
    mark_layout: '',
    fwmark_mask: '—',
    netd_low16_known: false,
    netd_low16_protected: false,
    ipv6_quic_controlled: false,
    bpf_maps: {
      mac_mark_entries: 0,
      ip_mark_entries: 0,
      tether_limit_readable: null,
      tether_limit_zeroed: false,
      clsact_check_available: null,
      clsact_reason: '',
      clsact_attached: false,
      ifb_redirect_prio2: false
    },
    offload_guard: {
      mode: '',
      slowpath_active: false,
      tether_offload_disabled: false,
      hwnat: 'unknown'
    },
    summary: {
      controlled_devices: 0,
      hitting_count: 0,
      rule_ready_count: 0,
      sample_text: '尚未采样',
      idle_count: 0,
      unavailable_count: 0,
      bypass_or_missing_count: 0,
      app_classes_total: 0,
      overall_status: 'unsampled',
      headline: '尚未开始检验：请点击下方「立即重新检验」，核对每台限速设备的流量是否真正经过限速通道'
    },
    devices: [],
    goroutineleak: {
      sampled: false,
      supported: false,
      trigger: '',
      total_goroutines: 0,
      leaked_count: 0,
      duration_ms: 0,
      status: 'idle',
      message: '平时不耗电（仅在怀疑后台控制服务卡顿或无响应时，打开右侧开关检查是否有后台任务卡住）',
      preview_stacks: []
    }
  };
}

function dpvNormalize(raw, leakOn) {
  var base = dpvDefaultData(leakOn);
  if (!raw || typeof raw !== 'object') return base;
  var src = raw.data && typeof raw.data === 'object' && (raw.data.summary || raw.data.devices || raw.data.verdict) ? raw.data : raw;
  if (src.sampled_ok === false) return base;
  var topVerdictRaw = dpvStr(src.verdict || (src.summary && src.summary.verdict), '').toLowerCase();
  var hasPayload = Boolean(
    src.ok === true ||
    src.sampled_ok === true ||
    topVerdictRaw === 'unavailable' ||
    topVerdictRaw === 'bypass' ||
    topVerdictRaw === 'bypass_offload' ||
    src.checked_at > 0 ||
    (src.summary && typeof src.summary === 'object') ||
    Array.isArray(src.devices) ||
    (src.bpf_maps && typeof src.bpf_maps === 'object') ||
    (src.goroutineleak && typeof src.goroutineleak === 'object')
  );
  if (!hasPayload) return base;
  if (src.ok === false && topVerdictRaw !== 'unavailable' && topVerdictRaw !== 'bypass' && !(src.summary && typeof src.summary === 'object')) {
    return base;
  }

  var eng = src.engine && typeof src.engine === 'object' ? src.engine : {};
  var sum = src.summary && typeof src.summary === 'object' ? src.summary : {};
  var bpf = src.bpf_maps && typeof src.bpf_maps === 'object' ? src.bpf_maps : {};
  var off = src.offload_guard && typeof src.offload_guard === 'object' ? src.offload_guard : {};
  var glk = src.goroutineleak && typeof src.goroutineleak === 'object' ? src.goroutineleak : null;
  var devs = Array.isArray(src.devices) ? src.devices : [];

  var normDevs = [];
  var hitCnt = 0, idleCnt = 0, unavailCnt = 0, errCnt = 0, bypassDevCnt = 0, appTotal = 0;
  var devBypassReasons = [], pendingCnt = 0, baselineCnt = 0, ruleCnt = 0;
  var reasonCode = dpvStr(src.reason_code || sum.reason_code, '');
  var bypassCode = function (code) { return /^(?:qcom_)?tether_bpf_bypass$|^hw_offload_bypass$/.test(code); };
  var legacyChip = reasonCode === 'qcom_tether_bpf_bypass';
  if (legacyChip) reasonCode = 'tether_bpf_bypass';

  for (var i = 0; i < devs.length; i++) {
    var d = devs[i] || {};
    var mid = typeof d.mark_id !== 'undefined' ? Math.floor(dpvNum(d.mark_id, 0)) : Math.floor(dpvNum(d.cid, 0));
    var classId = dpvStr(d.class_id || d.htb_class, mid === 1 ? '1:100' : (mid > 0 ? '1:' + mid : '—'));
    var markHex = dpvStr(d.mark_hex || d.fwmark_hex, dpvFormatMarkHex(mid));

    var downLimitMbps = typeof d.down_limit_mbps !== 'undefined'
      ? dpvNum(d.down_limit_mbps, 0)
      : dpvNum(d.rate_down_kbps, 0) / 1000;
    var upLimitMbps = typeof d.up_limit_mbps !== 'undefined'
      ? dpvNum(d.up_limit_mbps, 0)
      : dpvNum(d.rate_up_kbps, 0) / 1000;

    // 只采用后端同一次核验给出的设备下行校准值，不从设备目标或内核读回反推。
    var scale = d.down_scale_percent, adjusted = d.down_calibrated_kbps;
    var calibrated = downLimitMbps > 0 && Number.isSafeInteger(adjusted) && adjusted > 0 &&
      Number.isInteger(scale) && scale >= 50 && scale <= 120 && scale !== 100;

    var rawApps = Array.isArray(d.app_classes)
      ? d.app_classes
      : (Array.isArray(d.app_subclasses) ? d.app_subclasses : []);
    var normApps = [];
    for (var j = 0; j < rawApps.length; j++) {
      var a = rawApps[j] || {};
      var aClassId = dpvStr(a.class_id || a.classid, '—');
      var aParent = dpvStr(a.parent_class_id || a.parent, classId !== '—' ? classId : '—');
      var aDownMbps = typeof a.down_limit_mbps !== 'undefined'
        ? dpvNum(a.down_limit_mbps, 0)
        : dpvNum(a.ceil_kbps, 0) / 1000;
      var aSent = dpvNum(a.sent_bytes, 0);
      var aDelta = dpvNum(a.delta_bytes, 0);
      var aReady = a.observed_kbps_ready === true && Number.isFinite(a.observed_kbps) && a.observed_kbps >= 0;
      var aVerdict = dpvStr(a.verdict || a.status, aDelta > 0 ? 'hit' : aReady ? 'idle' : 'unavailable');
      if (a.class_present === false && aVerdict !== 'unavailable') aVerdict = 'missing_class';
      if (d.reason_code === 'pending_sync' || d.limit_pending_sync === true || d.verdict === 'unavailable') aVerdict = 'unavailable';
      if (aVerdict === 'unavailable' || d.reason_code === 'baseline') aReady = false;
      normApps.push({
        app_id: dpvStr(a.app_id, 'app_' + (j + 1)),
        app_label: dpvAppLabel(a.app_id, a.app_name || a.app_label),
        class_id: aClassId,
        parent_class_id: aParent,
        down_limit_mbps: aDownMbps,
        class_present: typeof a.class_present === 'boolean' ? a.class_present : null,
        observed_kbps_ready: aReady && a.class_present !== false,
        queue: a.queue || null,
        sent_bytes: aSent,
        delta_bytes: aDelta,
        drops: dpvNum(a.drops, 0),
        delta_drops: dpvNum(a.delta_drops, 0),
        overlimits: dpvNum(a.overlimits, 0),
        observed_kbps: dpvNum(a.observed_kbps, 0),
        verdict: aVerdict
      });
    }

    // 详情、首页和刷新路径都可能复用已经归一化的结果。保留不可读与真实零速率的区别。
    var downReady = (d.down_observed_kbps_ready === true || (d.down_observed_kbps_ready == null && d.down_observed_ready === true)) &&
      Number.isFinite(d.down_observed_kbps) && d.down_observed_kbps >= 0;
    var upReady = (d.up_observed_kbps_ready === true || (d.up_observed_kbps_ready == null && d.up_observed_ready === true)) &&
      Number.isFinite(d.up_observed_kbps) && d.up_observed_kbps >= 0;
    var rawVerdict = dpvStr(d.verdict || d.status, '');
    var code = dpvStr(d.reason_code, '');
    if (code === 'qcom_tether_bpf_bypass') { legacyChip = true; code = 'tether_bpf_bypass'; }
    if (bypassCode(code) && rawVerdict !== 'unavailable') rawVerdict = 'bypass';
    var pending = code === 'pending_sync' || d.limit_pending_sync === true;
    var baseline = code === 'baseline';
    if (!rawVerdict && (pending || baseline)) rawVerdict = 'idle';
    var upUnavailable = /^(uplink_pending|tc_up_read_failed|netem_down_only|sqm_down_only|police_counter_unavailable)$/.test(code);
    if (upUnavailable) upReady = false;
    if (pending || baseline || code === 'offline' || rawVerdict === 'unavailable' && !upUnavailable) downReady = upReady = false;
    if (pending) pendingCnt++;
    if (baseline) baselineCnt++;
    if (!rawVerdict) {
      var hasDelta = dpvNum(d.down_delta_bytes, 0) + dpvNum(d.up_delta_bytes, 0) > 0;
      rawVerdict = hasDelta ? 'hit' : downReady || upReady ? 'idle' : 'unavailable';
    }
    var vMeta = dpvVerdictMeta(rawVerdict);
    var label = dpvStr(d.status_label || d.status_text, vMeta.label);
    if (vMeta.key === 'idle' && (pending || baseline)) label = pending ? '规则待同步' : '等待第二次采样';
    var ruleOnly = vMeta.key === 'hit' && (d.evidence === 'rule_ready' || d.blacklisted === true);
    if (ruleOnly) label = code === 'blacklist_v4_only' ? '仅 IPv4 规则就绪' : '规则已读回';
    if (vMeta.key === 'bypass' || vMeta.key === 'bypass_offload') label = vMeta.label;
    if (ruleOnly) ruleCnt++;
    else if (vMeta.key === 'hit') hitCnt++;
    else if (vMeta.key === 'idle') idleCnt++;
    else if (vMeta.key === 'unavailable') unavailCnt++;
    else {
      errCnt++;
      if (vMeta.key === 'bypass' || vMeta.key === 'bypass_offload') {
        bypassDevCnt++;
        var bTxt = dpvStr(d.guidance_cn || d.guidance || d.advice, '');
        if (bTxt && devBypassReasons.indexOf(bTxt) < 0) devBypassReasons.push(bTxt);
      }
    }
    appTotal += normApps.length;

    normDevs.push({
      mac: dpvStr(d.mac, '—'),
      name: dpvStr(d.name, dpvStr(d.mac, '受控设备 #' + (i + 1))),
      ip: dpvStr(d.ip, '—'),
      online: d.online === true,
      blacklisted: Boolean(d.blacklisted),
      mark_id: mid,
      mark_hex: markHex,
      class_id: classId,
      down_limit_mbps: downLimitMbps,
      down_scale_percent: calibrated ? scale : null,
      down_calibrated_kbps: calibrated ? adjusted : null,
      up_limit_mbps: upLimitMbps,
      app_qos: Boolean(d.app_qos),
      limit_apply_mode: dpvStr(d.limit_apply_mode, ''),
      limit_pending_sync: d.limit_pending_sync === true,
      delay_apply_mode: dpvStr(d.delay_apply_mode, ''),
      delay_pending_sync: d.delay_pending_sync === true,
      app_limits_count: typeof d.app_limits_count !== 'undefined' ? dpvNum(d.app_limits_count, normApps.length) : normApps.length,
      down_sent_bytes: dpvNum(d.down_sent_bytes, 0),
      down_delta_bytes: dpvNum(d.down_delta_bytes, 0),
      down_drops: dpvNum(d.down_drops, 0),
      down_delta_drops: dpvNum(d.down_delta_drops, 0),
      down_overlimits: dpvNum(d.down_overlimits, 0),
      down_observed_kbps: dpvNum(d.down_observed_kbps, 0),
      down_observed_ready: downReady,
      up_unavailable: upUnavailable,
      down_kernel_ceil_kbps: dpvNum(d.down_kernel_ceil_kbps, 0),
      down_queue: d.down_queue || null,
      up_sent_bytes: dpvNum(d.up_sent_bytes, 0),
      up_delta_bytes: dpvNum(d.up_delta_bytes, 0),
      up_drops: dpvNum(d.up_drops, 0),
      up_delta_drops: dpvNum(d.up_delta_drops, 0),
      up_overlimits: dpvNum(d.up_overlimits, 0),
      up_observed_kbps: dpvNum(d.up_observed_kbps, 0),
      up_observed_ready: upReady,
      up_kernel_ceil_kbps: dpvNum(d.up_kernel_ceil_kbps, 0),
      up_queue: d.up_queue || null,
      verdict: vMeta.key,
      status_label: label,
      status_cls: vMeta.cls,
      reason_code: dpvStr(d.reason_code, ''),
      evidence: dpvStr(d.evidence, ''),
      reason: bypassCode(code) ? (code === 'tether_bpf_bypass' ? '采样提示热点 BPF 可能绕过队列，请结合客户端测速核验' : '采样提示硬件转发可能绕过队列，请结合客户端测速核验') :
        dpvStr(d.reason || d.reason_cn || d.detail, ''),
      fix: legacyChip && bypassCode(code) ? '' : dpvStr(d.fix || d.guidance_cn || d.guidance || d.advice, ''),
      guidance_paths: legacyChip && bypassCode(code) ? [] : dpvExtractGuidancePaths(d, null, null),
      app_classes: normApps
    });
  }

  // HNC-02: 黑名单联查汇总 —— 区分「规则就绪」「仅 IPv4」「阻断规则缺失」「不可读」。
  var blStats = { total: 0, rule_ready: 0, v4_only: 0, missing: 0, unavailable: 0 };
  for (var bi = 0; bi < normDevs.length; bi++) {
    var bd = normDevs[bi];
    if (!bd || !bd.blacklisted) continue;
    blStats.total++;
    if (bd.verdict === 'hit') {
      if (bd.reason_code === 'blacklist_v4_only') blStats.v4_only++;
      else blStats.rule_ready++;
    } else if (bd.verdict === 'unavailable') {
      blStats.unavailable++;
    } else {
      blStats.missing++;
    }
  }

  var engineMode = dpvStr(src.engine_mode || eng.mode, 'unknown');
  var engineLabel = dpvStr(
    src.engine_label || eng.label,
    engineMode === 'shell_compat'
      ? 'tc -s 兼容解析引擎'
      : (engineMode === 'go_native_netlink' ? 'Go 原生 RTNetlink 统计引擎' : (engineMode === 'unknown' ? '引擎未上报' : engineMode))
  );
  var low16Known = typeof src.netd_low16_known === 'boolean' ? src.netd_low16_known : (typeof src.netd_low16_protected === 'boolean' || typeof eng.netd_low16_preserved === 'boolean');
  var low16Protected = typeof src.netd_low16_protected === 'boolean'
    ? src.netd_low16_protected
    : (eng.netd_low16_preserved === true);
  var markLayout = dpvStr(src.mark_layout, '');
  var fwmarkMask = markLayout.indexOf('0xffff0000') !== -1
    ? '0xffff0000'
    : dpvStr(src.fwmark_mask || eng.fwmark_mask, low16Protected ? '0xffff0000' : (markLayout || '—'));
  var ipv6Quic = typeof src.ipv6_quic_controlled === 'boolean'
    ? src.ipv6_quic_controlled
    : (sum.quic_guard_dualstack === true);

  var ctrlTotal = typeof sum.controlled_devices !== 'undefined'
    ? dpvNum(sum.controlled_devices, normDevs.length)
    : dpvNum(sum.controlled_total, normDevs.length);
  var hittingCount = typeof sum.hitting_count !== 'undefined'
    ? dpvNum(sum.hitting_count, hitCnt)
    : dpvNum(sum.hit_active, hitCnt);
  // 旧版汇总将黑名单规则读回也记为 hit。根据设备证据排除这部分记录。
  var ruleReadyCount = dpvNum(sum.rule_ready_count, ruleCnt);
  if (sum.rule_ready_count == null && ruleCnt) hittingCount = hitCnt;
  var sampleText = '受控 ' + ctrlTotal + ' 台 · 队列命中 ' + hittingCount + ' 台' + (ruleReadyCount ? ' · 规则就绪 ' + ruleReadyCount + ' 台' : '');
  var idleCount = typeof sum.idle_count !== 'undefined'
    ? dpvNum(sum.idle_count, idleCnt)
    : dpvNum(sum.ready_idle, idleCnt);
  var bypassMissingCount = typeof sum.bypass_or_missing_count !== 'undefined'
    ? dpvNum(sum.bypass_or_missing_count, errCnt)
    : (typeof sum.bypass_suspected !== 'undefined' || typeof sum.missing_queue !== 'undefined'
        ? dpvNum(sum.bypass_suspected, 0) + dpvNum(sum.missing_queue, 0)
        : errCnt);

  unavailCnt = Math.max(unavailCnt, dpvNum(sum.unavailable_count, 0));
  if (!reasonCode && pendingCnt && pendingCnt === normDevs.length) reasonCode = 'pending_sync';
  if (!reasonCode && baselineCnt && baselineCnt === normDevs.length) reasonCode = 'baseline';
  var rawOverall = dpvStr(topVerdictRaw || sum.overall_status || sum.health, '').toLowerCase();
  if (rawOverall === 'healthy') rawOverall = 'ok';
  if (rawOverall === 'error') rawOverall = 'fail';
  if (rawOverall === 'bypass_offload') rawOverall = 'bypass';
  var isUnavailable = rawOverall === 'unavailable' || (unavailCnt > 0 && unavailCnt === normDevs.length && !hittingCount) || (src.available === false);
  var isBypass = !isUnavailable && (bypassCode(reasonCode) || src.is_bypass === true || rawOverall === 'bypass' || bypassDevCnt > 0 || src.bypass_detected === true || off.bypass_detected === true);
  if (isUnavailable) rawOverall = 'unavailable';
  else if (isBypass && rawOverall !== 'fail') rawOverall = 'bypass';
  else if (rawOverall !== 'ok' && rawOverall !== 'idle' && rawOverall !== 'warn' && rawOverall !== 'fail') {
    rawOverall = bypassMissingCount > 0 ? 'warn' : (hittingCount > 0 ? 'ok' : 'idle');
  }

  var hsActive = typeof src.hotspot_active === 'boolean'
    ? src.hotspot_active
    : ((typeof S === 'object' && S && S.hotspot && typeof S.hotspot.active === 'boolean') ? S.hotspot.active : false);

  var unavailReason = dpvStr(
    src.unavailable_reason || src.reason_cn || src.reason_zh || src.reason || src.detail || src.error || sum.reason || (isUnavailable ? sum.headline : ''),
    isUnavailable ? '当前内核接口、Netlink 权限或热点队列状态暂不可读' : ''
  );
  var bypassGuidance = dpvStr(
    src.bypass_guidance || src.dual_path_guidance || src.guidance_cn || src.guidance_zh || src.guidance || sum.guidance_cn || sum.guidance || off.guidance_cn || off.guidance || src.advice || (isBypass ? (src.fix || sum.fix) : ''),
    devBypassReasons.join('；')
  );
  var bypassPaths = dpvExtractGuidancePaths(src, sum, off);
  if (legacyChip) { bypassGuidance = ''; bypassPaths = []; }
  if (isBypass && !bypassPaths.length && !bypassGuidance) {
    bypassPaths = [
      '若系统热点设置中有「热点硬件加速 / WLAN 共享加速」，可暂时关闭并重测。不同机型入口可能不同。',
      '若没有系统开关，可切换 HNC 的「始终」模式后复测。常驻模式可能增加耗电。'
    ];
  }

  var defaultHeadline = isUnavailable
    ? ('数据面核验暂不可读：' + unavailReason)
    : reasonCode === 'pending_sync' ? '规则待同步，请等设备上线后核验'
    : reasonCode === 'baseline' ? '首次采样仅建立基线，请产生流量后再测'
    : !hsActive
      ? '当前未开启热点，开启热点后即可查看设备队列计数'
      : isBypass
        ? '采样提示热点转发可能绕过限速队列，请在客户端复测'
        : bypassMissingCount > 0
          ? '发现 ' + bypassMissingCount + ' 台设备的限速队列或规则异常，请点击下方「一键修复限速」'
          : hittingCount || ruleReadyCount
            ? sampleText + '。请在客户端测速核实实际吞吐。'
            : ctrlTotal > 0
              ? '全部 ' + ctrlTotal + ' 台设备暂无流量命中证据，请产生流量后重新检验'
              : '当前没有发现受控设备';

  var ipEntries = typeof bpf.ip_mark_entries !== 'undefined'
    ? dpvNum(bpf.ip_mark_entries, 0)
    : (dpvNum(bpf.ip_mark_v4_entries, 0) + dpvNum(bpf.ip_mark_v6_entries, 0));

  var leakSampled = glk
    ? Boolean(glk.sampled === true || glk.enabled === true)
    : false;
  var leakSupported = glk ? Boolean(glk.supported === true) : false;
  var leakLeaked = glk ? dpvNum(glk.leaked_count, 0) : 0;
  var leakStatus = glk
    ? dpvStr(glk.status, !leakSupported ? 'unsupported' : (leakLeaked > 0 ? 'leak_detected' : (leakSampled ? 'clean' : 'idle')))
    : 'idle';
  var leakObj = {
    sampled: leakSampled,
    supported: leakSupported,
    trigger: glk ? dpvStr(glk.trigger, '') : '',
    total_goroutines: glk ? dpvNum(glk.total_goroutines, 0) : 0,
    leaked_count: leakLeaked,
    duration_ms: glk
      ? (typeof glk.duration_ms !== 'undefined' ? dpvNum(glk.duration_ms, 0) : dpvNum(glk.checked_ms, 0))
      : 0,
    status: leakStatus,
    message: glk
      ? dpvStr(glk.message || glk.note, base.goroutineleak.message)
      : base.goroutineleak.message,
    preview_stacks: glk && Array.isArray(glk.preview_stacks)
      ? glk.preview_stacks
      : (glk && Array.isArray(glk.samples) ? glk.samples : [])
  };

  return {
    ok: src.ok !== false,
    sampled_ok: true,
    verdict: rawOverall,
    is_unavailable: isUnavailable,
    unavailable_reason: unavailReason,
    guard_notice: typeof src.guard_notice === 'string' ? src.guard_notice : '',
    restore_issue: src.restore_issue && typeof src.restore_issue === 'object' ? src.restore_issue : null,
    reason_code: reasonCode,
    is_bypass: isBypass,
    bypass_guidance: bypassGuidance,
    bypass_paths: bypassPaths,
    checked_at: dpvNum(src.checked_at, 0),
    checked_at_str: dpvFormatCheckedTime(src.checked_at, dpvStr(src.checked_at_str, '刚刚就绪')),
    iface: dpvStr(src.iface, base.iface !== '—' ? base.iface : '—'),
    hotspot_active: hsActive,
    engine_mode: engineMode,
    engine_label: engineLabel,
    mark_layout: markLayout,
    fwmark_mask: fwmarkMask,
    netd_low16_known: low16Known,
    netd_low16_protected: low16Protected,
    ipv6_quic_controlled: ipv6Quic,
    bpf_maps: {
      bpf_map_readable: typeof bpf.bpf_map_readable === 'boolean' ? bpf.bpf_map_readable : null,
      tether_bpf_detected: typeof bpf.tether_bpf_detected === 'boolean' ? bpf.tether_bpf_detected : null,
      mac_mark_entries: dpvNum(bpf.mac_mark_entries, 0),
      ip_mark_entries: ipEntries,
      tether_limit_readable: typeof bpf.tether_limit_readable === 'boolean' ? bpf.tether_limit_readable : null,
      tether_limit_zeroed: bpf.tether_limit_readable === true && bpf.tether_limit_zeroed === true,
      clsact_check_available: typeof bpf.clsact_check_available === 'boolean' ? bpf.clsact_check_available : null,
      clsact_reason: dpvStr(bpf.clsact_reason, ''),
      clsact_attached: bpf.clsact_check_available === true && bpf.clsact_reason === 'ok' && bpf.clsact_attached === true,
      ifb_redirect_prio2: bpf.ifb_redirect_prio2 === true
    },
    offload_guard: {
      mode: dpvStr(off.mode || (typeof S === 'object' && S && S.cfg && S.cfg.clsact_bpf_mode), ''),
      fallback_active: off.fallback_active === true,
      clsact: dpvStr(off.clsact, ''),
      slowpath_active: off.slowpath_active === true || off.slowpath === 'ok',
      tether_offload_disabled: off.tether_offload_disabled === true,
      hwnat: dpvStr(off.hwnat, 'unknown')
    },
    summary: {
      controlled_devices: ctrlTotal,
      hitting_count: hittingCount,
      rule_ready_count: ruleReadyCount,
      sample_text: sampleText,
      idle_count: idleCount,
      unavailable_count: unavailCnt,
      bypass_or_missing_count: bypassMissingCount,
      app_classes_total: dpvNum(sum.app_classes_total, dpvNum(sum.app_classes_active, appTotal)),
      overall_status: rawOverall,
      headline: isUnavailable || isBypass || hittingCount || ruleReadyCount || reasonCode === 'baseline' || reasonCode === 'pending_sync' ?
        defaultHeadline : dpvStr(sum.headline, defaultHeadline)
    },
    blacklist: blStats,
    devices: normDevs,
    goroutineleak: leakObj
  };
}

function dpvSummaryState(d) {
  if (!d || !d.sampled_ok) return { text: '待检验', sub: '检查限速队列与硬件加速旁路风险', cls: 'b-gray' };
  if (d.restore_issue) return { text: '未完整执行', sub: d.restore_issue.detail || d.restore_issue.error || '规则重下发未确认', cls: 'b-warn' };
  if (d.is_unavailable && /^(uplink_pending|tc_up_read_failed|netem_down_only|sqm_down_only|police_counter_unavailable)$/.test(d.reason_code)) {
    return { text: '上行待核验', sub: '上行观测不完整，请查看设备明细', cls: 'b-warn' };
  }
  if (d.is_unavailable) return { text: '暂不可读', sub: d.unavailable_reason || '未能读取内核队列状态', cls: 'b-gray' };
  if (d.reason_code === 'pending_sync') return { text: '待同步', sub: d.summary.headline, cls: 'b-warn' };
  if (d.reason_code === 'baseline') return { text: '首次采样', sub: d.summary.headline, cls: 'b-gray' };
  if (!d.hotspot_active) return { text: '热点待机', sub: '热点未开启，连接设备后重测', cls: 'b-gray' };
  if (d.is_bypass) return { text: '旁路风险', sub: '硬件加速可能绕过限速队列，请复测', cls: 'b-warn' };
  var sum = d.summary;
  if (sum.bypass_or_missing_count > 0 || sum.unavailable_count > 0 || d.verdict === 'warn' || d.verdict === 'fail') {
    return { text: '待核验', sub: '队列异常或缺失 ' + sum.bypass_or_missing_count + ' 台 · 不可读 ' + sum.unavailable_count + ' 台', cls: 'b-warn' };
  }
  return { text: sum.hitting_count > 0 ? '有命中' : sum.rule_ready_count ? '规则就绪' : '待观察', sub: sum.sample_text, cls: 'b-acc' };
}
function dpvFetchVerifyStrict(leakOn, shareRead) {
  // 设置入口和详情可能在上一份诊断返回前同时读取。服务只允许一个核验，
  // 仅在请求进行中合并同参数读取。动作完成后的复核总是发起独立请求。
  var active = shareRead && DPV_STATE.reading;
  if (active) {
    if (active.leak === !!leakOn) return active.promise;
    var session = DPV_STATE.session;
    var readNext = function () {
      if (session !== DPV_STATE.session) throw new Error('连接已变更，请重新核验');
      return dpvFetchVerifyStrict(leakOn, true);
    };
    return active.promise.then(readNext, readNext);
  }
  var params = leakOn ? { goroutineleak: '1' } : null;
  if (typeof api === 'object' && api && typeof api.get === 'function') {
    var request = api.get(DPV_API_PATH, params).then(function (res) {
      if (!res || typeof res !== 'object') {
        throw new Error('数据面核验响应无效');
      }
      if (res.ok === false && !res.verdict && !res.summary) {
        throw new Error(res.error || '数据面核验响应无效');
      }
      var norm = dpvNormalize(res, leakOn);
      if (!norm.sampled_ok) throw new Error('限速队列核验没有有效样本');
      return norm;
    });
    if (shareRead) {
      var slot = {leak: !!leakOn, promise: request};
      DPV_STATE.reading = slot;
      var clear = function () {
        if (DPV_STATE.reading === slot) DPV_STATE.reading = null;
      };
      request.then(clear, clear);
    }
    return request;
  }
  return Promise.reject(new Error('API 请求通道不可用'));
}

function dpvRunVerifyAction(leakOn, resync) {
  var seq = DPV_STATE.seq;
  var payload = leakOn
    ? { check_goroutineleak: '1', goroutineleak: '1' }
    : { check_goroutineleak: '0' };
  if (resync) payload.resync = '1';
  if (typeof api === 'object' && api && typeof api.action === 'function') {
    return api.action(DPV_RUN_ACT, payload, resync ? undefined : { timeout: 25000, maxTime: 22 }).then(function (res) {
      if (seq !== DPV_STATE.seq) return DPV_STATE.lastData;
      if (res && typeof res === 'object') {
        // HNC-07: 修复未完全生效(重放动态带宽 / 读回核验失败)时不得静默回退成「读取成功」。
        if (resync && (res.ok === false || res.status === 'partial' || res.status === 'failed' || res.status === 'pending_sync')) {
          var issue = {
            status: res.status || 'failed',
            error: res.error || '',
            detail: typeof res.detail === 'string' ? res.detail : ''
          };
          return dpvFetchVerifyStrict(leakOn).then(function (norm) {
            norm.restore_issue = issue;
            return norm;
          }, function () {
            var e = new Error(issue.detail || issue.error || '修复未完全生效');
            e.restoreIssue = issue;
            throw e;
          });
        }
        if (res.summary || Array.isArray(res.devices) || res.verdict) {
          return dpvNormalize(res, leakOn);
        }
        var parsed = typeof detailJSON === 'function' ? detailJSON(res) : null;
        if (parsed && (parsed.summary || Array.isArray(parsed.devices) || parsed.verdict)) {
          return dpvNormalize(parsed, leakOn);
        }
      }
      return dpvFetchVerifyStrict(leakOn);
    }, function (actErr) {
      if (seq !== DPV_STATE.seq) return DPV_STATE.lastData;
      // 服务明确拒绝时不追加读取，以免掩盖忙状态或再次占用核验锁。
      var code = actErr.body && actErr.body.error;
      if (code === 'diagnostic busy') throw new Error('限速核验正在进行，本次操作未提交，请稍后重试');
      if (actErr.status === 429 || code === 'repair_busy' || code === 'sync_busy' || code === 'action busy') throw actErr;
      if (resync) {
        return dpvFetchVerifyStrict(leakOn).then(function (norm) {
          norm.restore_issue = { status: actErr.status === 0 ? 'unknown' : 'failed', detail: errText(actErr) };
          return norm;
        }, function () {
          throw actErr;
        });
      }
      return dpvFetchVerifyStrict(leakOn);
    });
  }
  if (resync) {
    return Promise.reject(new Error('当前环境未提供重下发动作通道'));
  }
  return dpvFetchVerifyStrict(leakOn);
}

function dpvReadFailure(e) {
  var reason = e && e.body && e.body.error === 'diagnostic busy' ? '限速核验正在进行，请稍后重试' : errText(e);
  return dpvNormalize({ ok: false, verdict: 'unavailable', available: false, unavailable_reason: reason });
}
function dpvLoadSilent() {
  if (DPV_STATE.loading || (typeof S === 'object' && S.quickRepairBusy) || (typeof api === 'object' && api.repairBusy)) {
    return Promise.resolve(DPV_STATE.lastData);
  }
  var seq = ++DPV_STATE.seq;
  return dpvFetchVerifyStrict(DPV_STATE.leakEnabled, true).catch(dpvReadFailure).then(function (norm) {
    if (seq !== DPV_STATE.seq) return DPV_STATE.lastData;
    DPV_STATE.lastData = norm;
    dpvRefreshRenderedViews();
    return norm;
  });
}

function dpvRenderBypassOrUnavailBoxHtml(d, isBusy) {
  if (!d || !d.sampled_ok) return '';
  if (d.restore_issue) return '<div class="note warn">规则重下发未确认 · ' + dpvEsc(d.restore_issue.detail || d.restore_issue.error || '请检查运行日志') + '</div>';
  if (d.is_unavailable) {
    var downVisible = d.devices.some(function (dev) { return dev.up_unavailable && dev.down_observed_ready; });
    return '<div class="dbox" style="margin:8px 0;padding:12px 14px">' +
      '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px">' +
        '<b>' + (downVisible ? '上行状态待核验，保留下行可读样本' : '数据面状态暂不可读') + '</b>' +
        '<span class="badge b-gray">不可读</span>' +
      '</div>' +
      '<div class="note" style="margin:0;color:var(--text-2)">' + dpvEsc(d.unavailable_reason || '未能读取内核 HTB / Netlink 队列状态') + '</div>' +
      (d.reason_code ? '<div class="note mono" style="margin-top:4px">原因码：' + dpvEsc(d.reason_code) + '</div>' : '') +
    '</div>';
  }
  if (!d.is_bypass) return '';
  var pathsHtml = (d.bypass_paths && d.bypass_paths.length)
    ? '<div style="display:grid;gap:6px;margin-top:6px">' + d.bypass_paths.map(function (p, idx) {
        return '<div class="note" style="margin:0;color:var(--text-1);line-height:1.5">' + (d.bypass_paths.length > 1 && !/^路径/.test(p) ? ('<b>路径 ' + (idx + 1) + '：</b>') : '') + dpvEsc(p) + '</div>';
      }).join('') + '</div>'
    : '';
  var guardMode = (d.offload_guard && d.offload_guard.mode) || (typeof S === 'object' && S && S.cfg && S.cfg.clsact_bpf_mode) || '';
  var guardAlwaysOn = guardMode === 'on' || guardMode === 'always';
  return '<div class="dbox" style="margin:8px 0;padding:12px 14px;border:1px solid rgba(255,149,0,.35);background:rgba(255,149,0,.08)">' +
    '<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:4px">' +
      '<b style="color:var(--text-1)">热点硬件加速旁路风险</b>' +
      '<span class="badge b-warn">疑似旁路</span>' +
    '</div>' +
    (d.bypass_guidance ? '<div class="note" style="margin:0;color:var(--text-1);line-height:1.5;white-space:pre-line">' + dpvEsc(d.bypass_guidance) + '</div>' : '') +
    pathsHtml +
    '<div class="dpv-actions" style="margin-top:10px">' +
      '<button type="button" class="dpv-btn dpv-btn-warn press" data-dpv-act="offload-guard-always"' + (isBusy ? ' disabled' : '') + '>' +
        DPV_ICONS.repair +
        '<span>' + (isBusy && DPV_STATE.guardSwitching ? '正在切换为始终兜底…' : (guardAlwaysOn ? '重新执行始终兜底压制' : '一键切为始终兜底')) + '</span>' +
      '</button>' +
    '</div>' +
  '</div>';
}

function dpvDiagRowHtml() {
  var d = dpvNormalize(DPV_STATE.lastData, DPV_STATE.leakEnabled);
  var s = d.summary;
  var maskSummary = !d.netd_low16_known
    ? '路由标记待核验'
    : (d.netd_low16_protected
        ? '与系统路由互不冲突'
        : '存在系统网络标记冲突 (' + dpvEsc(d.mark_layout || '未保护') + ')');
  var sub = !d.sampled_ok
    ? '尚未检验 · 点击查看并核对每台设备的限速生效情况'
    : (d.is_unavailable
        ? ('暂不可读 · ' + dpvEsc(d.unavailable_reason))
        : (d.is_bypass
            ? '热点转发可能绕过队列 · 请结合客户端测速核验'
            : (dpvEsc(s.sample_text) + ' · ' + maskSummary)));
  var icoTone = !d.sampled_ok || d.is_unavailable
    ? 'gray'
    : (d.is_bypass || s.bypass_or_missing_count > 0 || (d.netd_low16_known && !d.netd_low16_protected) ? 'orange' : 'blue');
  return '<button type="button" class="row" data-dpv-act="sheet" data-dpv-diag-row="1">' +
    gi(icoTone, 'gauge') +
    '<span class="tx"><div class="t">每台设备限速生效明细</div><div class="s">' + sub + '</div></span>' +
    '<span class="hint-a">查看明细</span></button>';
}

// 挂点核验和映射计数取自不同读回。旧接口只有 attached，无法证明双向绑定。
function dpvClsactState(d) {
  var bpf = d.bpf_maps, reason = bpf.clsact_reason;
  if (!d.sampled_ok || d.is_unavailable) return { label: d.is_unavailable ? '不可读' : '待采样', cls: 'is-muted' };
  if (!d.hotspot_active || reason === 'not_applicable') return { label: '热点未开启', cls: 'is-muted' };
  if (bpf.clsact_attached) return { label: '双向挂载已核验', cls: 'is-ok' };
  if (bpf.clsact_check_available === true) {
    if (reason === 'not_attached') {
      var standby = (d.offload_guard.mode || 'auto') === 'auto' && d.summary.controlled_devices === 0 &&
        !d.is_bypass && !setHasActiveControlPolicy();
      return standby ? { label: '自动按需待命', cls: 'is-muted' } : { label: '未挂载', cls: 'is-warn' };
    }
    if (reason === 'egress_degraded') return { label: '出口分流降级', cls: 'is-warn' };
    if (reason === 'binding_mismatch') return { label: '映射绑定不符', cls: 'is-warn' };
    if (reason === 'map_missing') return { label: '缺少分流映射', cls: 'is-warn' };
  }
  var cause = reason === 'iface_changed' ? '接口已切换' : reason === 'iface_unavailable' ? '热点接口不可读' :
    reason === 'map_unreadable' ? '映射不可读' : reason === 'binding_unavailable' ? '映射绑定待核验' :
    reason === 'netlink_unavailable' ? '内核接口不可读' : '挂载待核验';
  return { label: cause, cls: 'is-muted' };
}

function dpvRenderCardHtml(data, isBusy) {
  var d = dpvNormalize(data || DPV_STATE.lastData, DPV_STATE.leakEnabled);
  var sum = d.summary;
  var bpf = d.bpf_maps;
  var off = d.offload_guard;
  var sampled = Boolean(d.sampled_ok);
  var kpiReady = sampled && !d.is_unavailable;
  var markLayout = d.mark_layout;
  var low16Known = Boolean(d.netd_low16_known);
  var low16Protected = Boolean(d.netd_low16_protected);

  var hsStandby = kpiReady && !d.hotspot_active;
  var guardModeEff = off.mode || (typeof S === 'object' && S && S.cfg && S.cfg.clsact_bpf_mode) || 'auto';
  var autoNoPolicyIdle = kpiReady && d.hotspot_active && guardModeEff === 'auto' && sum.controlled_devices === 0 && !setHasActiveControlPolicy() && !d.is_bypass;

  var degraded = off.clsact === 'degraded' || off.clsact === 'failed' || off.hwnat === 'failed' || off.hwnat === 'detected_no_knob';
  var offloadHealthy = kpiReady && !d.is_bypass && !degraded && offloadGuardTakenOver(off);
  var hwnatLabel = !kpiReady ? '硬件加速 · ' + (d.is_unavailable ? '不可读' : '待检验') :
    hsStandby ? '热点未开启 · 待机' :
    d.is_bypass ? '检测到硬件加速旁路风险' :
    degraded ? '硬件加速控制受限，请核验' :
    offloadHealthy ? '已报告慢路径或硬件开关介入' :
    autoNoPolicyIdle ? '无活跃策略 · 自动待命' :
    off.tether_offload_disabled ? '系统开关已设置，实际状态未确认' : '硬件加速状态未确认';

  var fwmarkBadgeCls = !kpiReady || !low16Known ? '' : (low16Protected ? 'dpv-chip-ok' : (hsStandby ? '' : 'dpv-chip-warn'));
  var fwmarkBadgeText = !kpiReady || !low16Known
    ? '系统网络标记隔离（' + (d.is_unavailable ? '不可读' : (hsStandby ? '热点待机' : '待检验')) + '）'
    : (low16Protected
        ? '保留系统路由标记位 (' + dpvEsc(d.fwmark_mask) + ')'
        : '存在标记冲突 (' + dpvEsc(markLayout || '未保护') + ')');

  var hasAnomaly = kpiReady && !hsStandby && (d.is_bypass || sum.bypass_or_missing_count > 0);
  var repairBtnCls = hasAnomaly ? 'dpv-btn dpv-btn-warn press' : 'dpv-btn dpv-btn-secondary press';
  var runLabel = isBusy && !DPV_STATE.resyncing && !DPV_STATE.guardSwitching ? '正在检验限速通道…' : '立即重新检验';
  var repairLabel = isBusy && DPV_STATE.resyncing ? '正在修复限速规则…' : '一键修复限速';

  var mapsKnown = bpf.bpf_map_readable === true;
  var mapNote = !kpiReady ? (d.is_unavailable ? '不可读' : '待采样') :
    hsStandby ? '热点未开启' : !mapsKnown ? (bpf.bpf_map_readable === false ? '映射不可读' : '映射状态未确认') : '';
  var clsact = dpvClsactState(d);
  var clsactTxt = clsact.label + (clsact.cls === 'is-ok' && mapsKnown ? ' · ' + dpvInt(bpf.mac_mark_entries) + ' 项' : '');
  var ifbCls = mapNote ? 'is-muted' : (bpf.ifb_redirect_prio2 ? 'is-ok' : 'is-warn');
  var ifbTxt = mapNote || (bpf.ifb_redirect_prio2 ? '就绪 · ' : '待核验 · ') + dpvInt(bpf.ip_mark_entries) + ' 项';
  // 系统 tether_limit 与 HNC 分流映射不是同一个读取结果。
  var tlNote = !kpiReady || hsStandby ? mapNote :
    bpf.tether_limit_readable === false ? 'tether_limit 不可读' :
    bpf.tether_bpf_detected === false ? '未检测到 tether BPF' :
    bpf.tether_limit_readable !== true ? 'tether_limit 待核验' : '';
  var tlCls = tlNote ? 'is-muted' : bpf.tether_limit_zeroed ? 'is-ok' : 'is-warn';
  var tlTxt = tlNote || (bpf.tether_limit_zeroed ? '已观察到清零' : autoNoPolicyIdle ? '按需待命' : '未清零，请核验');

  return (
    '<div class="dpv-inline-wrap" id="dpv-settings-card" aria-label="限速队列核验">' +
    '  <div class="dpv-plain-intro">' +
    '核对限速队列与过包计数。硬件加速可能影响观测，请结合客户端测速确认上下行效果。' +
    (sampled ? ' <span class="note">（热点接口 ' + dpvEsc(d.iface && d.iface !== '—' ? d.iface : '未绑定接口') + ' · 检验时间 ' + dpvEsc(d.checked_at_str) + '）</span>' : '') +
    '  </div>' +
    '  <div class="dpv-kpi-grid">' +
    '    <div class="dpv-kpi-cell">' +
    '      <span class="dpv-kpi-num">' + (kpiReady ? dpvInt(sum.controlled_devices) : '—') + '</span>' +
    '      <span class="dpv-kpi-label">已设限速设备</span>' +
    '    </div>' +
    '    <div class="dpv-kpi-cell ' + (kpiReady ? 'is-hit' : '') + '">' +
    '      <span class="dpv-kpi-num">' + (kpiReady ? dpvInt(sum.hitting_count) : '—') + '</span>' +
    '      <span class="dpv-kpi-label">队列命中</span>' +
    '    </div>' +
    '    <div class="dpv-kpi-cell ' + (kpiReady ? 'is-idle' : '') + '">' +
    '      <span class="dpv-kpi-num">' + (kpiReady ? dpvInt(sum.idle_count) : '—') + '</span>' +
    '      <span class="dpv-kpi-label">空闲待命</span>' +
    '    </div>' +
    '    <div class="dpv-kpi-cell ' + (hasAnomaly ? 'is-alert' : '') + '">' +
    '      <span class="dpv-kpi-num">' + (kpiReady ? dpvInt(sum.bypass_or_missing_count) : '—') + '</span>' +
    '      <span class="dpv-kpi-label">绕过/失效异常</span>' +
    '    </div>' +
    '  </div>' +
    '  <p class="dpv-verdict-line">' + dpvEsc(sum.headline) + '</p>' +
    (d.guard_notice ? '<div class="note warn">' + dpvEsc(d.guard_notice) + '</div>' : '') +
    dpvRenderBypassOrUnavailBoxHtml(d, isBusy) +
    '  <div class="dpv-actions">' +
    '    <button type="button" class="dpv-btn dpv-btn-primary press" data-dpv-act="run"' + (isBusy ? ' disabled' : '') + '>' +
    DPV_ICONS.runVerify +
    '<span>' + runLabel + '</span>' +
    '    </button>' +
    '    <button type="button" class="' + repairBtnCls + '" data-dpv-act="repair"' + (isBusy ? ' disabled' : '') + '>' +
    DPV_ICONS.repair +
    '<span>' + repairLabel + '</span>' +
    '    </button>' +
    '    <button type="button" class="dpv-btn dpv-btn-secondary press" data-dpv-act="sheet">' +
    DPV_ICONS.counters +
    '<span>查看每台设备详情</span>' +
    '    </button>' +
    '  </div>' +
    '  <details class="v6-adv-fold dpv-tech-fold">' +
    '    <summary><span>底层内核队列与硬件加速技术指标</span><span class="v6-adv-r"><span>开发者详情</span></span></summary>' +
    '    <div class="v6-adv-body">' +
    '      <div class="dpv-tag-strip">' +
    '        <span class="dpv-chip ' + (kpiReady ? 'dpv-chip-primary' : '') + '">' + dpvEsc(d.engine_label) + '</span>' +
    '        <span class="dpv-chip ' + fwmarkBadgeCls + '">' + DPV_ICONS.fwmark + '<span>' + fwmarkBadgeText + '</span></span>' +
    '        <span class="dpv-chip ' + (!kpiReady || hsStandby ? '' : (offloadHealthy ? 'dpv-chip-ok' : 'dpv-chip-warn')) + '">' + dpvEsc(hwnatLabel) + '</span>' +
    '      </div>' +
    '      <div class="dpv-bpf-grid" role="list" aria-label="底层模块状态">' +
    '        <div class="dpv-bpf-item" role="listitem">' +
    '          <span class="dpv-bpf-name">双向标记挂点 (clsact)</span>' +
    '          <span class="dpv-bpf-val ' + clsact.cls + '">' +
    clsactTxt +
    '          </span>' +
    '        </div>' +
    '        <div class="dpv-bpf-item" role="listitem">' +
    '          <span class="dpv-bpf-name">上行重定向队列 (ifb0)</span>' +
    '          <span class="dpv-bpf-val ' + ifbCls + '">' +
    ifbTxt +
    '          </span>' +
    '        </div>' +
    '        <div class="dpv-bpf-item" role="listitem">' +
    '          <span class="dpv-bpf-name">防加速绕过开关 (tether_limit)</span>' +
    '          <span class="dpv-bpf-val ' + tlCls + '">' +
    tlTxt +
    '          </span>' +
    '        </div>' +
    '      </div>' +
    '    </div>' +
    '  </details>' +
    '</div>'
  );
}

function dpvRenderSettingsSlotHtml() {
  return '<div id="dpv-settings-mount" data-dpv-mount="1">' + dpvRenderCardHtml(DPV_STATE.lastData, DPV_STATE.loading) + '</div>';
}

// HNC-02: 黑名单联查诊断提示 —— 规则就绪 ≠ 真实流量命中, 缺失/不可读必须说清楚。
function dpvBlacklistHintHtml(dev) {
  var code = dpvStr(dev && dev.reason_code, '');
  var ev = dpvStr(dev && dev.evidence, '');
  var line;
  if (code === 'blacklist_v4_only') {
    line = '仅 IPv4 侧全量阻断规则就绪，IPv6 侧不适用（按单栈显示）';
  } else if (ev === 'rule_ready') {
    line = '双栈 HNC_CTRL 全量阻断规则已挂接就绪 —— 规则就绪 ≠ 真实流量命中（真实命中需看内核规则计数器）';
  } else if (dev && dev.verdict === 'unavailable') {
    line = '防火墙规则不可读，无法核验黑名单阻断状态（不伪报生效）';
  } else {
    line = '黑名单未形成有效全量阻断，请点击「一键修复限速」重新下发双栈规则';
  }
  return '<div class="dpv-dev-fix">黑名单联查：' + dpvEsc(line) +
    (code ? '（原因码：' + dpvEsc(code) + '）' : '') + '</div>';
}

function dpvRenderDeviceItemHtml(dev, iface) {
  var unavailable = dev.verdict === 'unavailable' || dev.reason_code === 'pending_sync' || dev.reason_code === 'offline' || dev.limit_pending_sync || dev.evidence === 'rule_ready';
  var downUnavailable = unavailable && !(dev.up_unavailable && dev.down_observed_ready);
  var upUnavailable = unavailable || dev.up_unavailable;
  var noDelta = dev.reason_code === 'baseline';
  var subHtml = '';
  if (dev.app_classes && dev.app_classes.length > 0) {
    var rows = '';
    for (var i = 0; i < dev.app_classes.length; i++) {
      var sub = dev.app_classes[i];
      var dotCls = sub.verdict === 'missing_class' ? 'is-err' : (sub.verdict === 'hit' ? 'is-hit' : 'is-idle');
      var obsTxt = sub.verdict === 'unavailable' ? '采样未就绪' : sub.observed_kbps_ready ? '采样 ' + dpvObsRate(sub.observed_kbps) : sub.class_present === false ? '队列缺失' : '采样未就绪';
      rows +=
        '<div class="dpv-subapp-row">' +
        '  <div class="dpv-subapp-main">' +
        '    <span class="dpv-subapp-dot ' + dotCls + '"></span>' +
        '    <span class="dpv-subapp-name">' + dpvEsc(sub.app_label) + '</span>' +
        '    <span class="dpv-mono-tag">' + dpvEsc(sub.class_id) + ' ← ' + dpvEsc(sub.parent_class_id) + '</span>' +
        '<span class="dpv-tier-tag">' + dpvEsc(obsTxt) + '</span>' +
        '  </div>' +
        '  <div class="dpv-subapp-metrics">' +
        '    <span>限速 ' + dpvEsc(dpvRateMbps(sub.down_limit_mbps)) + '</span>' +
        (sub.verdict === 'unavailable' || sub.class_present === false ? '<span>队列统计不可用</span>' :
        '    <span>累计 ' + dpvEsc(dpvBytes(sub.sent_bytes)) + ' <em>(' + (noDelta ? '—' : dpvEsc(dpvDeltaBytes(sub.delta_bytes))) + ')</em></span>' +
        '    <span>整形 ' + dpvInt(sub.overlimits) + ' / 丢包 ' + dpvInt(sub.drops) + dpvEsc(dpvQueueText(sub.queue), '') + '</span>') +
        '  </div>' +
        '</div>';
    }
    var parentNote = (dev.class_id && dev.class_id !== '—')
      ? '归位挂载于设备类 ' + dpvEsc(dev.class_id) + ' 下'
      : '挂载于根类 1:1 下';
    subHtml =
      '<div class="dpv-subapps">' +
      '  <div class="dpv-subapps-hd">单应用 HTB 子类命中明细（' + parentNote + '）</div>' +
      rows +
      '</div>';
  }

  var downObs = dev.down_observed_ready ? dpvObsRate(dev.down_observed_kbps) : '采样未就绪';
  var upObs = dev.up_observed_ready ? dpvObsRate(dev.up_observed_kbps) : '采样未就绪';
  if (dev.limit_pending_sync || dev.reason_code === 'pending_sync') upObs = downObs = '规则待同步';
  else if (dev.reason_code === 'offline') upObs = downObs = '设备离线';
  else if (dev.reason_code === 'police_counter_unavailable') upObs = '上行 police 规则已核对，计数不可读';
  else if (dev.reason_code === 'netem_down_only') upObs = '弱网仅确认下行';
  else if (dev.reason_code === 'sqm_down_only') upObs = '低延迟仅确认下行';
  else if (dev.reason_code === 'uplink_pending') upObs = '上行目标已保留，待同步';
  else if (dev.reason_code === 'baseline') upObs = downObs = '首次采样，等待复测';
  else if (dev.limit_apply_mode === 'down_only') upObs = '仅下行，上行目标待同步';
  if (dev.delay_pending_sync) downObs += ' · 弱网待同步';
  else if (dev.delay_apply_mode === 'egress_only') downObs += ' · 弱网仅下行';

  return (
    '<article class="dpv-dev-card">' +
    '  <div class="dpv-dev-top">' +
    '    <div>' +
    '      <div class="dpv-dev-name">' + dpvEsc(dev.name) + (dev.online ? '' : ' · 离线') + '</div>' +
    '      <div class="dpv-dev-addr">' + dpvEsc(dev.mac) + ' · ' + dpvEsc(dev.ip) + '</div>' +
    '    </div>' +
    '    <span class="dpv-status-badge ' + dev.status_cls + '">' + dpvEsc(dev.status_label) + '</span>' +
    '  </div>' +
    '  <div class="dpv-dev-meta">' +
    (dev.class_id && dev.class_id !== '—' ? '<span class="dpv-mono-tag">HTB ' + dpvEsc(dev.class_id) + ' (mid=' + dpvInt(dev.mark_id) + ')</span>' : '') +
    (dev.mark_hex && dev.mark_hex !== '—' ? '<span class="dpv-mono-tag">Mark ' + dpvEsc(dev.mark_hex) + '</span>' : '') +
    (dev.down_limit_mbps === 0 && dev.up_limit_mbps === 0
      ? '<span class="dpv-mono-tag">无设备限速</span>'
      : '<span class="dpv-mono-tag">限速 ↓' + dpvEsc(dpvRateMbps(dev.down_limit_mbps)) + ' / ↑' + dpvEsc(dpvRateMbps(dev.up_limit_mbps)) + '</span>') +
    (dev.down_calibrated_kbps ? '<span class="dpv-mono-tag">校准后下行 ' +
      dpvEsc(dpvRateMbps(dev.down_calibrated_kbps / 1000)) + '（' + dpvInt(dev.down_scale_percent) + '%）</span>' : '') +
    (dev.down_kernel_ceil_kbps || dev.up_kernel_ceil_kbps ? '<span class="dpv-mono-tag">内核上限 ↓' +
      (dev.down_kernel_ceil_kbps ? dpvObsRate(dev.down_kernel_ceil_kbps) : '—') + ' / ↑' +
      (dev.up_kernel_ceil_kbps ? dpvObsRate(dev.up_kernel_ceil_kbps) : '—') + '</span>' : '') +
    (dev.app_qos ? '<span class="dpv-mono-tag is-quic">三档 fq_codel QoS</span>' : '') +
    (dev.blacklisted ? '<span class="dpv-mono-tag">双栈 MAC 黑名单</span>' : '') +
    '  </div>' +
    '  <div class="dpv-counter-pair">' +
    '    <div class="dpv-counter-box">' +
    '      <div class="dpv-counter-label">下行 HTB 队列 (' + dpvEsc(iface && iface !== '—' ? iface : '未绑定接口') + ' egress' + (downObs ? ' · ' + dpvEsc(downObs) : '') + ')</div>' +
    '      <div class="dpv-counter-bytes">' +
    '        <strong>' + (downUnavailable ? '—' : dpvEsc(dpvBytes(dev.down_sent_bytes))) + '</strong>' +
    '        <span class="dpv-delta">' + (noDelta || downUnavailable ? '—' : dpvEsc(dpvDeltaBytes(dev.down_delta_bytes))) + '</span>' +
    '      </div>' +
    '      <div class="dpv-counter-sub">' + (downUnavailable ? '队列统计不可用' : 'overlimits ' + dpvInt(dev.down_overlimits) + ' · drops ' + dpvInt(dev.down_drops) + (dev.down_delta_drops > 0 ? ' (+' + dpvInt(dev.down_delta_drops) + ')' : '') + dpvEsc(dpvQueueText(dev.down_queue))) + '</div>' +
    '    </div>' +
    '    <div class="dpv-counter-box">' +
    '      <div class="dpv-counter-label">上行 HTB 队列 (ifb0 / clsact' + (upObs ? ' · ' + dpvEsc(upObs) : '') + ')</div>' +
    '      <div class="dpv-counter-bytes">' +
    '        <strong>' + (upUnavailable ? '—' : dpvEsc(dpvBytes(dev.up_sent_bytes))) + '</strong>' +
    '        <span class="dpv-delta">' + (noDelta || upUnavailable ? '—' : dpvEsc(dpvDeltaBytes(dev.up_delta_bytes))) + '</span>' +
    '      </div>' +
    '      <div class="dpv-counter-sub">' + (upUnavailable ? '队列统计不可用' : 'overlimits ' + dpvInt(dev.up_overlimits) + ' · drops ' + dpvInt(dev.up_drops) + (dev.up_delta_drops > 0 ? ' (+' + dpvInt(dev.up_delta_drops) + ')' : '') + dpvEsc(dpvQueueText(dev.up_queue))) + '</div>' +
    '    </div>' +
    '  </div>' +
    (dev.reason ? '<div class="dpv-dev-reason">' + dpvEsc(dev.reason) + '</div>' : '') +
    (dev.fix ? '<div class="dpv-dev-fix">修复建议：' + dpvEsc(dev.fix) + '</div>' : '') +
    (dev.blacklisted ? dpvBlacklistHintHtml(dev) : '') +
    (dev.guidance_paths && dev.guidance_paths.length ? '<div class="dpv-dev-fix">' + dev.guidance_paths.map(function (gp) { return '<div>' + dpvEsc(gp) + '</div>'; }).join('') + '</div>' : '') +
    subHtml +
    '</article>'
  );
}

function dpvIsLeakToggleOn(normData, explicitArg) {
  var glk = normData && normData.goroutineleak;
  if (normData && normData.sampled_ok && glk && glk.sampled) {
    if (glk.trigger === 'diag_flag_file' || !DPV_STATE.leakUserToggled) {
      return true;
    }
  }
  if (explicitArg && glk && glk.sampled) {
    return true;
  }
  return Boolean(DPV_STATE.leakEnabled);
}

function dpvRenderSheetContentHtml(data, isBusy) {
  var explicitArg = Boolean(data && data !== DPV_STATE.lastData);
  var d = dpvNormalize(data || DPV_STATE.lastData, DPV_STATE.leakEnabled);
  var sampled = Boolean(d.sampled_ok);
  var bpf = d.bpf_maps;
  var sum = d.summary;
  var glk = d.goroutineleak;
  var leakOn = dpvIsLeakToggleOn(d, explicitArg);

  var devListHtml = '';
  if (!sampled) {
    devListHtml =
      '<div class="dpv-empty">' +
      '尚未读取数据：请点击上方「刷新实时数据」或「一键修复限速」，查看每台设备的限速通道实时流量。' +
      '</div>';
  } else if (d.is_unavailable && !d.devices.some(function (dev) { return dev.up_unavailable && dev.down_observed_ready; })) {
    devListHtml =
      '<div class="dpv-empty">' +
      '数据面核验暂不可读：' + dpvEsc(d.unavailable_reason || '未能读取内核 HTB / Netlink 队列状态') +
      (d.reason_code ? '（' + dpvEsc(d.reason_code) + '）' : '') +
      '</div>';
  } else if (d.devices.length === 0) {
    devListHtml =
      '<div class="dpv-empty">' +
      '目前还没有给任何热点设备设置限速、应用优先级或拉黑。给任意设备开启限速后，这里会实时展示它的限速生效流量与状态。' +
      '</div>';
  } else {
    for (var i = 0; i < d.devices.length; i++) {
      devListHtml += dpvRenderDeviceItemHtml(d.devices[i], d.iface);
    }
  }

  var leakErr = glk.status === 'error';
  var leakUnsupported = (glk.sampled && !glk.supported) || glk.status === 'unsupported';
  var leakBadgeCls = !leakOn
    ? 'dpv-pill-info'
    : (leakErr || leakUnsupported)
      ? 'dpv-pill-warn'
      : (glk.leaked_count > 0 || glk.status === 'leak_detected')
        ? 'dpv-pill-danger'
        : glk.sampled
          ? 'dpv-pill-ok'
          : 'dpv-pill-info';
  var leakBadgeTxt = !leakOn
    ? '按需待命'
    : leakErr
      ? '采样异常'
      : leakUnsupported
        ? '运行时不支持'
        : (glk.leaked_count > 0 || glk.status === 'leak_detected')
          ? '发现异常 ' + dpvInt(glk.leaked_count)
          : glk.sampled
            ? '运行流畅（无卡死）'
            : '待检测';

  var stacksHtml = '';
  if (leakOn && glk.preview_stacks && glk.preview_stacks.length > 0) {
    stacksHtml = '<pre class="dpv-leak-stacks">' + dpvEsc(glk.preview_stacks.join('\n\n')) + '</pre>';
  }

  var leakDescText = (leakOn && glk.sampled)
    ? ((leakErr || leakUnsupported)
        ? '后台任务共 ' + dpvInt(glk.total_goroutines) + ' 个 · 耗时 ' + dpvInt(glk.duration_ms) + ' ms — ' + dpvEsc(glk.message)
        : '后台任务共 ' + dpvInt(glk.total_goroutines) + ' 个 · 卡住泄漏 ' + dpvInt(glk.leaked_count) + ' 个 · 耗时 ' + dpvInt(glk.duration_ms) + ' ms — ' + dpvEsc(glk.message))
    : dpvEsc(glk.message);

  var quicTxt = d.ipv6_quic_controlled ? '已上报 IPv6 QUIC 策略，效果待核验' : 'IPv6 QUIC 策略待核验';
  var mapTxt = bpf.bpf_map_readable === true
    ? 'BPF mac_mark ' + dpvInt(bpf.mac_mark_entries) + ' 项 / ip_mark ' + dpvInt(bpf.ip_mark_entries) + ' 项'
    : 'BPF 映射不可读或未上报';
  var plainSummaryLine = !sampled
    ? '点击下方「刷新实时数据」即可核对每台限速设备的流量是否真正经过限速通道。'
    : (d.is_unavailable
        ? ('暂不可读：' + dpvEsc(d.unavailable_reason || '未能读取内核队列状态'))
        : (d.is_bypass
            ? '热点硬件加速可能绕过限速队列，请参考下方双路径指引处理'
            : bpf.bpf_map_readable !== true ? 'BPF 映射不可读或未上报，无法确认分流项数'
            : (!d.netd_low16_known
                ? ('路由标记状态待上报 · 已登记设备地址 ' + dpvInt(bpf.mac_mark_entries) + ' 项 / IP ' + dpvInt(bpf.ip_mark_entries) + ' 项')
                : (d.netd_low16_protected
                    ? '已保留路由标记低 16 位 · ' + quicTxt + ' · 已登记设备地址 ' + dpvInt(bpf.mac_mark_entries) + ' 项 / IP ' + dpvInt(bpf.ip_mark_entries) + ' 项'
                    : '检测到限速标记可能与手机系统网络冲突，建议点击下方「一键修复限速」自动恢复'))));

  var pipeMaskLine = !sampled || d.is_unavailable || !d.netd_low16_known
    ? '等待后端上报正交 fwmark 掩码状态'
    : (d.netd_low16_protected
        ? '设备标记 <code>0x00800000 | (mid &lt;&lt; 16)</code>（如 mid=1 → <code>0x00810000</code>，mid=5 → <code>0x00850000</code>），掩码 <code>' + dpvEsc(d.fwmark_mask) + '</code>，低 16 位 <code>0x0000ffff</code> 完整保留给 Android netd 策略路由'
        : '检测到低 16 位 netd 掩码冲突 (' + dpvEsc(d.mark_layout) + ')，建议点击「一键修复限速」恢复 <code>0xffff0000</code> 正交掩码保护');

  var hasAnomaly = sampled && !d.is_unavailable && (d.is_bypass || sum.bypass_or_missing_count > 0);

  // HNC-02: 黑名单联查汇总行(规则就绪 / 仅 IPv4 / 缺失 / 不可读 分开报)。
  var blacklistLine = '';
  if (sampled && d.blacklist && d.blacklist.total > 0) {
    var bl = d.blacklist;
    blacklistLine = '<div class="dpv-dev-fix">黑名单联查：共 ' + dpvInt(bl.total) + ' 台 · 双栈规则就绪 ' + dpvInt(bl.rule_ready) + ' 台' +
      (bl.v4_only > 0 ? ' · 仅 IPv4 就绪 ' + dpvInt(bl.v4_only) + ' 台' : '') +
      (bl.missing > 0 ? ' · 阻断规则缺失 ' + dpvInt(bl.missing) + ' 台' : '') +
      (bl.unavailable > 0 ? ' · 防火墙不可读 ' + dpvInt(bl.unavailable) + ' 台' : '') +
      '。规则就绪 ≠ 真实流量命中。</div>';
  }
  var sheetRepairCls = 'dpv-btn dpv-btn-compact press' + (hasAnomaly ? ' dpv-btn-warn' : '');

  return (
    '<div class="dpv-sheet-body" id="dpv-sheet-root">' +
    '  <div class="dpv-pipe-banner">' +
    '    <div><strong>当前通道状态：</strong>' + plainSummaryLine + '</div>' +
    '    <details class="v6-adv-fold" style="margin-top:8px"><summary>底层技术参数（开发者）</summary>' +
    '      <div class="v6-adv-body" style="gap:4px;padding-top:6px">' +
    '        <div><strong>正交位域契约：</strong>' + pipeMaskLine + '</div>' +
    '        <div><strong>clsact 核验：</strong>' + dpvClsactState(d).label + ' · ' + quicTxt + '</div>' +
    '        <div><strong>采集引擎状态：</strong>' + (sampled && !d.is_unavailable ? dpvEsc(d.engine_label) + ' · ' + mapTxt : (d.is_unavailable ? '暂不可读' : '尚未采样核验')) + '</div>' +
    '      </div>' +
    '    </details>' +
    '  </div>' +
    (d.guard_notice ? '<div class="note warn">' + dpvEsc(d.guard_notice) + '</div>' : '') +
    dpvRenderBypassOrUnavailBoxHtml(d, isBusy) +
    '  <div class="dpv-leak-box">' +
    '    <div class="dpv-leak-row">' +
    '      <div class="dpv-leak-info">' +
    '        <div class="dpv-leak-title">' +
    DPV_ICONS.leakScan +
    '<span>后台服务卡死自检（协程泄漏扫描）</span>' +
    '<span class="dpv-pill ' + leakBadgeCls + '">' + dpvEsc(leakBadgeTxt) + '</span>' +
    '        </div>' +
    '        <div class="dpv-leak-desc">' +
    leakDescText +
    '        </div>' +
    '      </div>' +
    '      <button type="button" role="switch" aria-checked="' + (leakOn ? 'true' : 'false') + '" class="dpv-switch ' + (leakOn ? 'is-on' : '') + '" data-dpv-act="toggle-leak" aria-label="切换后台服务卡死自检">' +
    '        <span class="dpv-switch-knob"></span>' +
    '      </button>' +
    '    </div>' +
    stacksHtml +
    '  </div>' +
    '  <div class="dpv-sheet-toolbar">' +
    '    <span class="dpv-sheet-count">已设限速设备明细（' + (!sampled ? '尚未检验' : (d.is_unavailable ? '状态不可读' : ('共 ' + dpvInt(d.devices.length) + ' 台 · 单应用规则 ' + dpvInt(sum.app_classes_total) + ' 个'))) + '）</span>' +
    '    <div class="dpv-sheet-actions">' +
    '      <button type="button" class="' + sheetRepairCls + '" data-dpv-act="repair"' + (isBusy ? ' disabled' : '') + '>' +
    DPV_ICONS.repair +
    '<span>' + (isBusy && DPV_STATE.resyncing ? '修复中…' : '一键修复限速') + '</span>' +
    '      </button>' +
    '      <button type="button" class="dpv-btn dpv-btn-compact press" data-dpv-act="run"' + (isBusy ? ' disabled' : '') + '>' +
    DPV_ICONS.runVerify +
    '<span>' + (isBusy && !DPV_STATE.resyncing && !DPV_STATE.guardSwitching ? '读取中…' : '刷新实时数据') + '</span>' +
    '      </button>' +
    '    </div>' +
    '  </div>' +
    blacklistLine +
    '  <div class="dpv-dev-list">' +
    devListHtml +
    '  </div>' +
    '</div>'
  );
}

function dpvRenderSelfCheckSummaryHtml(data) {
  var d = dpvNormalize(data || DPV_STATE.lastData, DPV_STATE.leakEnabled);
  var sum = d.summary;
  var sampled = Boolean(d.sampled_ok);
  var maskTxt = !d.netd_low16_known
    ? '标记隔离待核验'
    : (d.netd_low16_protected
        ? '与系统路由互不冲突'
        : '存在系统网络标记冲突 (' + dpvEsc(d.mark_layout || '未保护') + ')');
  var titleTxt = !sampled
    ? '限速队列核验：待检验'
    : (d.is_unavailable
        ? '限速队列核验：暂不可读'
        : !d.hotspot_active
          ? '限速队列核验：热点待机省电中'
          : (d.is_bypass
              ? '限速队列核验：疑似系统加速绕过限速队列'
              : ('限速队列核验：' + dpvEsc(sum.sample_text))));
  var subTxt = !sampled
    ? '点击右侧「核验明细」查看每台设备的限速过包情况'
    : (d.is_unavailable
        ? dpvEsc(d.unavailable_reason || '未能读取内核队列状态')
        : !d.hotspot_active
          ? '热点未开启 · 待机无需挂载内核限速队列'
          : (d.is_bypass
              ? '热点硬件加速可能绕过限速队列 · 点击右侧查看双路径指引与一键兜底'
              : (maskTxt + ' · ' + 'clsact ' + dpvClsactState(d).label)));
  return (
    '<div class="dpv-selfcheck-bar" data-dpv-selfcheck="1">' +
    '  <div class="dpv-selfcheck-left">' +
    DPV_ICONS.dataplane +
    '    <div>' +
    '      <div class="dpv-selfcheck-title">' + titleTxt + '</div>' +
    '      <div class="dpv-selfcheck-sub">' + subTxt + '</div>' +
    '    </div>' +
    '  </div>' +
    '  <button type="button" class="dpv-btn dpv-btn-compact press" data-dpv-act="sheet">核验明细</button>' +
    '</div>'
  );
}

function dpvRefreshRenderedViews() {
  if (typeof document === 'undefined') return;
  var mountEl = document.getElementById('dpv-settings-mount') || document.querySelector('[data-dpv-mount]');
  if (mountEl) {
    var openTech = !!mountEl.querySelector('.dpv-tech-fold[open]');
    mountEl.innerHTML = dpvRenderCardHtml(DPV_STATE.lastData, DPV_STATE.loading);
    if (openTech) {
      var tf = mountEl.querySelector('.dpv-tech-fold');
      if (tf) tf.open = true;
    }
    var scardEl = document.querySelector('.scard[data-foldkey="scard-dpv"]');
    if (scardEl) {
      var dn = dpvNormalize(DPV_STATE.lastData, DPV_STATE.leakEnabled);
      var subEl = scardEl.querySelector('.scard-h small');
      var bdgEl = document.getElementById('dpv-scard-badge');
      var status = dpvSummaryState(dn);
      if (subEl) subEl.textContent = status.sub;
      if (bdgEl) {
        bdgEl.className = 'badge ' + status.cls;
        bdgEl.textContent = status.text;
      }
    }
  }
  var sheetRoot = document.getElementById('dpv-sheet-root');
  if (sheetRoot && sheetRoot.parentNode) {
    var openSheetAdv = !!sheetRoot.querySelector('.v6-adv-fold[open]');
    var html = dpvRenderSheetContentHtml(DPV_STATE.lastData, DPV_STATE.loading);
    if (typeof morphOuter === 'function') {
      morphOuter(sheetRoot, html);
    } else {
      sheetRoot.outerHTML = html;
    }
    if (openSheetAdv) {
      var newRoot = document.getElementById('dpv-sheet-root');
      var af = newRoot && newRoot.querySelector('.v6-adv-fold');
      if (af) af.open = true;
    }
  }
  var diagRows = document.querySelectorAll('[data-dpv-diag-row]');
  for (var j = 0; j < diagRows.length; j++) {
    var rowHtml = dpvDiagRowHtml();
    if (typeof morphOuter === 'function') {
      morphOuter(diagRows[j], rowHtml);
    } else {
      diagRows[j].outerHTML = rowHtml;
    }
  }
  var scBars = document.querySelectorAll('[data-dpv-selfcheck]');
  for (var i = 0; i < scBars.length; i++) {
    var barHtml = dpvRenderSelfCheckSummaryHtml(DPV_STATE.lastData);
    if (typeof morphOuter === 'function') {
      morphOuter(scBars[i], barHtml);
    } else {
      scBars[i].outerHTML = barHtml;
    }
  }
}

function dpvOpenSheet() {
  var title = '每台设备限速生效明细';
  var contentHtml = dpvRenderSheetContentHtml(DPV_STATE.lastData, DPV_STATE.loading);
  if (typeof sheet === 'function' && typeof document !== 'undefined' && document.getElementById('sheet')) {
    sheet(
      '<h3>' + dpvEsc(title) + '</h3>' +
      '<div class="sub">查看每台设备上下行队列计数与硬件加速旁路风险</div>' +
      contentHtml +
      '<button type="button" class="btn sec wide press" data-close style="margin-top:12px">关闭</button>',
      { tall: true, kind: 'dpv', onClose: function () { DPV_STATE.sheetOpen = false; } }
    );
    DPV_STATE.sheetOpen = true;
    return;
  }
  DPV_STATE.sheetOpen = true;
}

function dpvSetOffloadGuardAlways() {
  if (DPV_STATE.loading || DPV_STATE.reading || S.quickRepairBusy || api.repairBusy) {
    toast('限速核验或修复正在进行，本次操作未提交，请稍后重试', 'warn');
    return Promise.resolve(DPV_STATE.lastData);
  }
  var mySeq = ++DPV_STATE.seq;
  DPV_STATE.loading = true;
  DPV_STATE.resyncing = false;
  DPV_STATE.guardSwitching = true;
  dpvRefreshRenderedViews();

  var notice;
  return changeGuardMode('on').then(function (result) {
    if (mySeq !== DPV_STATE.seq) return null;
    notice = result;
    return Promise.all([
      typeof loadConfig === 'function' ? loadConfig().catch(function () {}) : Promise.resolve(),
      // 下面的只读核验同样经过操作队列，不应丢掉本次运行状态。
      typeof loadOffload === 'function' ? loadOffload({ duringWrite: true }).catch(function () {}) : Promise.resolve(),
      // 无论写入是否成功，都允许继续读取目前的有效状态。
      (result.saved ? dpvRunVerifyAction(DPV_STATE.leakEnabled, false) : dpvFetchVerifyStrict(DPV_STATE.leakEnabled)).catch(dpvReadFailure)
    ]);
  }).then(function (arr) {
    if (!arr) return DPV_STATE.lastData;
    var norm = arr[2] || dpvDefaultData(DPV_STATE.leakEnabled);
    if (!notice.ok) norm.guard_notice = notice.text;
    if (mySeq === DPV_STATE.seq) {
      DPV_STATE.lastData = norm;
      DPV_STATE.loading = false;
      DPV_STATE.guardSwitching = false;
      dpvRefreshRenderedViews();
      if (typeof S === 'object' && S && S.page === 'settings' && typeof renderSettings === 'function') {
        renderSettings(false);
      }
      if (typeof toast === 'function') {
        var result = dpvSummaryState(norm);
        var guard = offloadPresentation();
        var tone = notice.ok && (result.cls !== 'b-acc' || guard.warning || !guard.taken) ? 'warn' : notice.tone;
        toast(notice.text + ' · ' + result.sub, tone);
      }
    }
    return norm;
  }).catch(function (err) {
    if (mySeq === DPV_STATE.seq) {
      DPV_STATE.loading = false;
      DPV_STATE.guardSwitching = false;
      DPV_STATE.lastData = dpvReadFailure(err);
      dpvRefreshRenderedViews();
      if (typeof toast === 'function') {
        var msg = typeof errText === 'function' ? errText(err) : String((err && err.message) || err || '切换始终兜底失败');
        toast(msg, 'err');
      }
    }
    return DPV_STATE.lastData || dpvDefaultData(DPV_STATE.leakEnabled);
  });
}

function dpvTriggerVerify(runAction, resync, isManualToggle) {
  if (DPV_STATE.loading || (runAction && DPV_STATE.reading) || S.quickRepairBusy || api.repairBusy) {
    if (runAction && typeof toast === 'function') toast('限速核验或修复正在进行，本次操作未提交，请稍后重试', 'warn');
    return Promise.resolve(DPV_STATE.lastData);
  }
  if (runAction && resync && (api.queuedActions || api.writeInFlight)) {
    toast(errText(repairConflict()), 'warn');
    return Promise.resolve(DPV_STATE.lastData);
  }
  var mySeq = ++DPV_STATE.seq;
  var doResync = Boolean(runAction && resync);
  DPV_STATE.loading = true;
  DPV_STATE.resyncing = doResync;
  DPV_STATE.guardSwitching = false;
  dpvRefreshRenderedViews();

  if (doResync && typeof toast === 'function') toast('正在修复限速，最长约 3 分钟。其他修改请在完成后提交。', 'warn');
  var p = runAction
    ? dpvRunVerifyAction(DPV_STATE.leakEnabled, doResync)
    : dpvFetchVerifyStrict(DPV_STATE.leakEnabled, true);

  return p.then(function (norm) {
    if (mySeq === DPV_STATE.seq) {
      DPV_STATE.lastData = norm;
      DPV_STATE.loading = false;
      DPV_STATE.resyncing = false;
      dpvRefreshRenderedViews();
      if (runAction && typeof toast === 'function') {
        if (!norm.sampled_ok) {
          toast('限速队列核验暂无样本', 'warn');
        } else if (norm.is_unavailable) {
          toast('数据面状态暂不可读：' + (norm.unavailable_reason || '请确认热点与内核状态'), 'warn');
        } else if (norm.is_bypass) {
          toast('疑似热点硬件加速绕过限速队列，请查看双路径指引或切为始终兜底', 'warn');
        } else if (doResync && norm.restore_issue) {
          toast(
            (norm.restore_issue.status === 'unknown' ? '修复响应中断，当前仅重新读取状态 · ' : '修复未完全生效 · ') + (norm.restore_issue.detail || norm.restore_issue.error || '请查看日志'),
            'warn'
          );
        } else if (norm.reason_code === 'pending_sync' || norm.reason_code === 'baseline' || !norm.hotspot_active || norm.summary.unavailable_count > 0 || norm.verdict === 'fail' || norm.verdict === 'warn') {
          toast(dpvSummaryState(norm).sub, 'warn');
        } else if (doResync) {
          toast(
            norm.summary.bypass_or_missing_count > 0
              ? '已执行重下发修复，仍有 ' + dpvInt(norm.summary.bypass_or_missing_count) + ' 台设备异常，请检查内核状态'
              : '已提交重下发 · ' + norm.summary.sample_text,
            norm.summary.bypass_or_missing_count > 0 ? 'warn' : 'ok'
          );
        } else {
          toast(
            '核验完成：' + norm.summary.sample_text,
            norm.summary.bypass_or_missing_count > 0 ? 'warn' : 'ok'
          );
        }
      } else if (
        isManualToggle &&
        !DPV_STATE.leakEnabled &&
        norm.goroutineleak &&
        norm.goroutineleak.sampled &&
        norm.goroutineleak.trigger === 'diag_flag_file' &&
        typeof toast === 'function'
      ) {
        toast('诊断标志文件 diag_goroutineleak.enabled 生效中，移除该文件后可关闭常驻采样', 'warn');
      }
    }
    return norm;
  }).catch(function (err) {
    if (mySeq === DPV_STATE.seq) {
      DPV_STATE.loading = false;
      DPV_STATE.resyncing = false;
      DPV_STATE.lastData = dpvReadFailure(err);
      dpvRefreshRenderedViews();
      if ((runAction || isManualToggle) && typeof toast === 'function') {
        var msg = typeof errText === 'function' ? errText(err) : String((err && err.message) || err || '请求失败');
        toast(msg, 'err');
      }
    }
    return DPV_STATE.lastData || dpvDefaultData(DPV_STATE.leakEnabled);
  });
}

function dpvBindGlobalDelegate() {
  if (typeof document === 'undefined' || document.__dpvBound) return;
  document.__dpvBound = true;
  document.addEventListener('click', function (ev) {
    var t = typeof evEl === 'function' ? evEl(ev) : (ev && ev.target && ev.target.nodeType === 3 ? ev.target.parentNode : ev && ev.target);
    if (!t || typeof t.closest !== 'function') return;
    var btn = t.closest('[data-dpv-act]');
    if (!btn) return;
    var act = btn.getAttribute('data-dpv-act');
    if (act === 'run') {
      ev.preventDefault();
      dpvTriggerVerify(true, false);
    } else if (act === 'repair') {
      ev.preventDefault();
      dpvTriggerVerify(true, true);
    } else if (act === 'offload-guard-always') {
      ev.preventDefault();
      dpvSetOffloadGuardAlways();
    } else if (act === 'sheet') {
      ev.preventDefault();
      if (!DPV_STATE.lastData || !DPV_STATE.lastData.sampled_ok) dpvTriggerVerify(false, false);
      // 立即打开详情，回包只更新仍存在的面板，避免迟到结果覆盖新弹层。
      dpvOpenSheet();
    } else if (act === 'toggle-leak') {
      ev.preventDefault();
      var curOn = dpvIsLeakToggleOn(DPV_STATE.lastData, false);
      DPV_STATE.leakUserToggled = true;
      DPV_STATE.leakEnabled = !curOn;
      dpvTriggerVerify(false, false, true);
    }
  });
}

dpvBindGlobalDelegate();
if (typeof window !== 'undefined') {
  window.HNCDataPlaneVerify = {
    refresh: dpvTriggerVerify,
    repair: function () { return dpvTriggerVerify(true, true); },
    setOffloadGuardAlways: dpvSetOffloadGuardAlways,
    openVerifySheet: dpvOpenSheet,
    normalize: dpvNormalize,
    formatMarkHex: dpvFormatMarkHex,
    hasBadToken: dpvHasBadToken,
    renderCardHtml: dpvRenderCardHtml,
    renderSheetHtml: dpvRenderSheetContentHtml,
    renderSelfCheckSummaryHtml: dpvRenderSelfCheckSummaryHtml
  };
}

/* ═══ 配置保险箱 · 导出配置快照与原子恢复 (/api/backup) ═══ */
var SET_VAULT_BOUND = false;
function setVaultSyncMeta(sha, cnt, restored) {
  if (sha != null) SET_VAULT.lastSha = String(sha || '');
  if (cnt != null) SET_VAULT.lastCount = Math.max(0, Math.round(num(cnt, 0)));
  if (restored != null) SET_VAULT.lastRestored = Math.max(0, Math.round(num(restored, 0)));
  if (typeof window !== 'undefined' && window.V6 && window.V6.vault && typeof window.V6.vault === 'object') {
    if (sha != null) window.V6.vault.last_sha256 = SET_VAULT.lastSha;
    if (cnt != null) window.V6.vault.last_file_count = SET_VAULT.lastCount;
    if (restored != null) window.V6.vault.last_restored = SET_VAULT.lastRestored;
  }
}
var vaultMaxBytes = 12 * 1024 * 1024; // 普通配置和清单 4 MiB，两个学习模型各 4 MiB。
function setVaultName(version) {
  return 'hnc-backup-' + String(version || HNC_UI_VER).replace(/[^a-zA-Z0-9._-]+/g, '-') + '-' + Date.now() + '.json';
}
function setVaultSaved(label, sha, cnt) {
  setVaultSyncMeta(sha, cnt, null);
  if (S.page === 'settings') renderSettings(false);
  toast(label + ' · ' + cnt + ' 项 · SHA256 ' + sha.slice(0, 8) + '…');
}
// 管理器直接保存响应体，桥接只需返回同一份响应的头，避免再取一次配置。
// 临时文件与成品同目录，传输失败不留下半份 JSON。
function setVaultManagerSave(fn, refresh) {
  var dst = '/sdcard/Download/' + fn;
  return loadSecret(refresh).then(function (sec) {
    if (typeof hncControlBlocked === 'function' && hncControlBlocked()) throw new Error('HNC 服务正在切换或已暂停');
    var cmd = 'umask 077; mkdir -p /sdcard/Download && _f=' + sq('/sdcard/Download/.' + fn + '.tmp') +
      ' && (set -C; : > "$_f") || exit 1\n' +
      'trap \'rm -f "$_f"\' EXIT\n' +
      "_rc=0; _headers=$(curl -q --noproxy '*' -g -fsS --connect-timeout 2 --max-time 15 -D - -w '\\n__HNC_HTTP__%{http_code}'" +
      (sec ? ' -H ' + sq('X-HNC-Local-Admin: ' + sec) : '') +
      ' -H ' + sq('Cache-Control: no-cache') + ' ' + sq(API_BASE + '/api/backup?download=1') +
      ' -o "$_f") || _rc=$?\n' +
      'printf \'%s\' "$_headers"; [ "$_rc" = 0 ] || exit "$_rc"\n' +
      'case "$_headers" in *__HNC_HTTP__200) ;; *) exit 1 ;; esac\n' +
      '[ -s "$_f" ] && [ ! -e ' + sq(dst) + ' ] && mv "$_f" ' + sq(dst);
    return execRaw(cmd, 18000);
  }).then(function (r) {
    var headers = String(r.out || '');
    if (r.code !== 0) {
      if (!refresh && /__HNC_HTTP__401\s*$/.test(headers)) return setVaultManagerSave(fn, true);
      throw new Error('无法写入手机下载目录');
    }
    var sha = /^X-HNC-Backup-SHA256:[ \t]*([a-f0-9]{64})[ \t]*\r?$/im.exec(headers);
    var cnt = /^X-HNC-Backup-Count:[ \t]*(\d+)[ \t]*\r?$/im.exec(headers);
    if (!sha || !cnt) {
      setVaultSyncMeta('', 0, null);
      if (S.page === 'settings') renderSettings(false);
      toast('已存到 ' + dst + '，未收到对应的快照摘要，请核对文件', 'warn');
      return;
    }
    setVaultSaved('配置快照已存到 ' + dst, sha[1], Number(cnt[1]));
  });
}
function setVaultExport(btn) {
  var manager = KSU && !window.__HNC_MOCK_META;
  function exportText() {
    return api.get('/api/backup', null, { timeout: 18000, maxTime: 15, rawJSON: true }).then(function (raw) {
      var res = setVaultParseBundle(raw).preview;
      var fn = setVaultName(res.module_version), sha = res.sha256;
      var cnt = num(res.file_count, Object.keys(res.files).length);
      if (manager) {
        sheet('<h3>配置保险箱快照</h3><div class="sub">未能存到下载目录，可复制以下快照。' + esc(fn) +
          ' · SHA256 ' + esc(sha.slice(0, 12)) + '…</div>' +
          '<textarea class="textarea" readonly id="sv-exp-txt">' + esc(raw) + '</textarea>' +
          '<div class="btns" style="margin-top:12px"><button class="btn sec press" data-close>关闭</button><button class="btn pri press" id="sv-exp-copy">复制 JSON</button></div>', { tall: true });
        var cpBtn = $('#sv-exp-copy');
        if (cpBtn) cpBtn.onclick = function () {
          copyText(raw).then(function (ok) {
            if (ok) setVaultSaved('已复制整机备份 JSON', sha, cnt);
            else toast('复制失败', 'err');
          });
        };
        return;
      }
      try {
        var blob = new Blob([raw], { type: 'application/json;charset=utf-8' });
        var u = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = u;
        a.download = fn;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(u); }, 3000);
      } catch (_) {
        return copyText(raw).then(function (ok) {
          if (ok) setVaultSaved('已复制备份快照到剪贴板', sha, cnt);
          else toast('浏览器不支持直接下载，请检查权限', 'warn');
        });
      }
      setVaultSaved('配置快照已导出 · ' + fn, sha, cnt);
    });
  }
  var p = (manager ? setVaultManagerSave(setVaultName(), false).catch(exportText) : exportText()).catch(function (e) {
    toast('导出配置快照失败：' + errText(e), 'err');
  });
  return btn ? busyWhile(btn, p) : p;
}
function setVaultParseBundle(txt) {
  var s = String(txt || '');
  if (!s.trim()) throw new Error('请先选择备份 JSON 文件或粘贴快照内容');
  if (s.length > vaultMaxBytes || (typeof Blob !== 'undefined' && new Blob([s]).size > vaultMaxBytes)) {
    throw new Error('备份文件超过 12 MiB 上限');
  }
  var parsed;
  try { parsed = JSON.parse(s); } catch (e) { throw new Error('备份 JSON 语法错误：' + e.message); }
  if (!parsed || typeof parsed !== 'object' || !parsed.files || typeof parsed.files !== 'object') {
    throw new Error('不是有效的 HNC 整机备份快照（缺少 files 清单）');
  }
  if (!parsed.sha256 || typeof parsed.sha256 !== 'string') {
    throw new Error('备份快照缺少 SHA256 完整性摘要');
  }
  // JSON.parse 会改变小数尾零及超出安全整数范围的值。仅用解析结果预览，确认后原文回传。
  return { raw: s, preview: parsed };
}
function backupWarnings(res) {
  var notes = [];
  function append(t) {
    if (typeof t !== 'string' || !t.trim() || notes.indexOf(t.trim()) >= 0) return;
    notes.push(t.trim());
  }
  append(res.policy_warning);
  if (res.status === 'partial') append(res.detail || '部分网络或安全设置未同步');
  if (Array.isArray(res.warnings)) res.warnings.forEach(append);
  if (res.dataplane_reloaded !== true) append('网络规则重载未确认，请核对设备状态');
  return notes.join(' · ');
}
function setVaultRefresh() {
  return Promise.all([
    typeof loadSettingsData === 'function' ? loadSettingsData().catch(function () { return false; }) : null,
    typeof globalRefresh === 'function' ? globalRefresh().catch(function () { return false; }) : null,
    typeof v6LoadCockpitAll === 'function' ? v6LoadCockpitAll().catch(function () { return false; }) : null
  ]).then(function (results) {
    return results.indexOf(false) < 0 && !S.cfgError && !S.alertCfgError;
  });
}
function setVaultConfirmAndRestore(bundle, srcLabel) {
  var parsed = bundle.preview;
  var cnt = num(parsed.file_count, Object.keys(parsed.files || {}).length);
  var sha = String(parsed.sha256 || '');
  var ver = String(parsed.module_version || '未知版本');
  return confirmSheet(
    '恢复配置快照？',
    '即将校验并恢复备份快照' + (srcLabel ? '（<b>' + esc(srcLabel) + '</b>）' : '') + '：<br>' +
    '· 来源版本：<b>' + esc(ver) + '</b> · 共 <b>' + cnt + '</b> 项配置<br>' +
    '· SHA256：<span class="mono">' + esc(sha.slice(0, 16)) + '…</span><br><br>' +
    '本次不恢复自定义域名（含发现页确认项）或已导入规则包，请单独迁移。<br>' +
    '后端将在完整校验单文件与总表 SHA256 及业务护栏后原子替换配置（当前远程登录会话与热点密码不会被清空）。',
    '校验并恢复',
    { safe: false }
  ).then(function (ok) {
    if (!ok) return false;
    return api.post('/api/backup', bundle.raw).then(function (res) {
      if (!res || res.ok !== true || !Number.isInteger(res.restored_count) || res.restored_count < 0) {
        throw new Error(res && res.error || '未收到完整的恢复结果，请核对配置');
      }
      var restoredCnt = res.restored_count, warning = backupWarnings(res);
      setVaultSyncMeta(res.sha256 || sha, cnt, restoredCnt);
      SET_VAULT.lastWarning = warning;
      return setVaultRefresh().then(function (fresh) {
        if (!fresh) SET_VAULT.lastWarning = [warning, '状态刷新失败，请重试'].filter(Boolean).join(' · ');
        if (S.page === 'settings') renderSettings(false);
        var msg = '已恢复 ' + restoredCnt + ' 项配置';
        if (SET_VAULT.lastWarning) toast(msg + ' · ' + SET_VAULT.lastWarning, 'warn');
        else toast(msg + '，已重载网络规则');
        return true;
      });
    }).catch(function (e) {
      if (e.status >= 400 && e.status < 500) {
        toast('恢复请求被拒绝 · ' + errText(e), 'err');
        return false;
      }
      // 写入可能早于断连或超时完成。只读取状态，不重复覆盖整机配置。
      return setVaultRefresh().then(function (fresh) {
        SET_VAULT.lastWarning = '配置恢复结果未确认 · ' + (fresh ? '已重新读取，请核对当前配置' : '状态刷新失败，请重新读取');
        if (S.page === 'settings') renderSettings(false);
        toast(SET_VAULT.lastWarning + ' · ' + errText(e), 'err');
        return false;
      });
    });
  });
}
function setVaultOpenImportSheet() {
  sheet(
    '<h3>恢复整机配置</h3>' +
    '<div class="sub">自定义域名（含发现页确认项）和已导入的规则包需单独迁移。选择之前导出的 <code>hnc-backup-*.json</code> 快照文件，或直接将备份 JSON 粘贴到下方。恢复前会自动校验 SHA256 完整性。</div>' +
    '<button type="button" class="btn sec wide press" id="sv-pick-btn" style="margin-bottom:10px">' + ico('doc') + '选择本地备份 JSON 文件</button>' +
    '<textarea class="textarea" id="sv-paste-txt" rows="6" placeholder="或直接在此粘贴整机备份 JSON 内容…"></textarea>' +
    '<div class="btns" style="margin-top:12px"><button type="button" class="btn sec press" data-close>取消</button><button type="button" class="btn pri press" id="sv-apply-btn">校验并恢复</button></div>',
    { kind: 'set-vault-import' }
  );
  var pickBtn = $('#sv-pick-btn'), applyBtn = $('#sv-apply-btn');
  if (pickBtn) {
    pickBtn.onclick = function () {
      var fi = $('#set-vault-file');
      if (fi) { fi.value = ''; fi.click(); }
    };
  }
  if (applyBtn) {
    applyBtn.onclick = function () {
      var ta = $('#sv-paste-txt');
      var parsed;
      try { parsed = setVaultParseBundle(ta ? ta.value : ''); }
      catch (e) { toast(errText(e), 'err'); return; }
      setVaultConfirmAndRestore(parsed, '粘贴的快照');
    };
  }
}
var domainImportID = 0;
function setVaultImportDomains(file) {
  var id = ++domainImportID, session = S.dpiSession, page = S.page;
  function current() { return id === domainImportID && session === S.dpiSession && page === S.page; }
  if (file.size > 1048576) { toast('自定义规则文件超过 1 MiB', 'err'); return; }
  var reader = new FileReader();
  reader.onerror = function () { if (current()) toast('无法读取自定义域名文件', 'err'); };
  reader.onload = function () {
    if (!current()) return;
    var raw = String(reader.result || ''), doc;
    try { doc = JSON.parse(raw); } catch (_) { toast('自定义规则文件格式无效', 'err'); return; }
    if (Array.isArray(doc)) { doc = { rules: doc }; raw = '{"rules":' + raw + '}'; }
    if (!doc || !Array.isArray(doc.rules) || !doc.rules.length) { toast('文件中没有自定义域名规则', 'warn'); return; }
    // HTTP 首次从设置页导入时分析页可能尚未装载。与切页共用同一次加载及重试。
    var stats = reportAssets.find(function (item) { return item.name === 'stats'; });
    var ready = stats ? loadReportAsset(stats) : Promise.resolve();
    ready.then(function () {
      if (!current()) return;
      if (typeof findInvalidOrSharedRuleDomain !== 'function') throw new Error('域名校验资源不完整，请刷新页面后重试');
      var invalid = findInvalidOrSharedRuleDomain(doc.rules);
      if (invalid) { toast(invalid.host + ' · ' + invalid.reason, 'err'); return; }
      return confirmSheet('恢复自定义域名？', '用文件中的 ' + doc.rules.length + ' 条规则替换当前自定义域名规则，包括发现页确认项。内置规则与分享包不变。', '替换并请求重载');
    }).then(function (ok) {
      if (!ok || !current()) return;
      return api.post('/api/dpi_rules', { rules: raw, merge: false }, { timeout: 30000, maxTime: 28 }).then(function (res) {
        if (!res || res.ok !== true) throw new Error('没有收到自定义域名保存回执');
        rulesChangedElsewhere(raw);
        toast('自定义域名已保存，实际重载待确认');
      });
    }).catch(function (e) { if (current()) toast(errText(e), 'err'); });
  };
  reader.readAsText(file);
}
function setVaultBindGlobalDelegate() {
  if (SET_VAULT_BOUND || typeof document === 'undefined') return;
  SET_VAULT_BOUND = true;
  document.addEventListener('click', function (ev) {
    var t = ev.target && ev.target.closest ? ev.target.closest('[data-set-vault]') : null;
    if (!t) return;
    ev.preventDefault();
    var act = t.getAttribute('data-set-vault');
    if (act === 'export') setVaultExport(t);
    else if (act === 'import') setVaultOpenImportSheet();
    else if (act === 'domains-export') downloadRuleFile(t, 'custom');
    else if (act === 'domains-import') {
      var input = $('#set-vault-domains');
      if (!input) {
        input = document.createElement('input'); input.type = 'file'; input.id = 'set-vault-domains';
        input.accept = '.json,application/json'; input.hidden = true; document.body.appendChild(input);
      }
      input.value = ''; input.click();
    }
  });
  document.addEventListener('change', function (ev) {
    var fi = ev.target;
    if (fi && fi.id === 'set-vault-domains') {
      if (fi.files && fi.files[0]) setVaultImportDomains(fi.files[0]);
      fi.value = '';
      return;
    }
    if (!fi || (fi.id !== 'set-vault-file' && fi.id !== 'v6-backup-file')) return;
    var file = fi.files && fi.files[0];
    if (!file) return;
    if (file.size > vaultMaxBytes) {
      toast('备份文件超过 12 MiB 上限', 'err');
      fi.value = '';
      return;
    }
    var fname = String(file.name || 'hnc-backup.json');
    var fr = new FileReader();
    fr.onload = function () {
      fi.value = '';
      var parsed;
      try { parsed = setVaultParseBundle(String(fr.result || '')); }
      catch (e) { toast(errText(e), 'err'); return; }
      setVaultConfirmAndRestore(parsed, fname);
    };
    fr.onerror = function () {
      fi.value = '';
      toast('读取备份文件失败', 'err');
    };
    fr.readAsText(file);
  });
}
setVaultBindGlobalDelegate();

// 仅由设置页和其快捷面板生成的控件调用。取消或重复装载在文件入口统一处理。
// 只有当前接口确实使用根 HTB 的配置回读才允许校准。旧能力探测和浏览器偏好均不能代替它。
function qosConfigKey(c) {
  if (!c || c.qos_fallback !== true || (c.tc_qos_mode !== 'compat' && c.tc_qos_mode !== 'precise') ||
      !Number.isInteger(c.tc_qos_scale) || c.tc_qos_scale < 50 || c.tc_qos_scale > 120 ||
      typeof c.tc_qos_scale_explicit !== 'boolean') return '';
  return [c.tc_qos_mode, c.tc_qos_scale, c.tc_qos_scale_explicit].join(':');
}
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

var webAccessModes = { all: '全部', allowlist: '白名单', local_only: '仅本机' };
function webAccessKnown(a) {
  return !!a && Object.prototype.hasOwnProperty.call(webAccessModes, a.mode) && Array.isArray(a.macs);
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
  var thresholds = alerts && (params.limit_gb != null || params.ratio != null || params.quiet_start != null);
  var draft = thresholds ? $$('input', el.closest('[data-foldkey]')).map(function (field) {
    return { el: field, value: field.value };
  }) : [];
  var wanted = (action === 'hotspot_save' ? params.autostart : params.enabled) === 'true';
  var error, result, observed, readError, sameValues = true;
  var task = api.action(action, params).then(function (r) { result = r; }, function (e) { error = e; })
    .then(function () { return readAfterSettingChange(load); }).then(function (c) {
      if (!c) { readError = '有其他设置正在变更'; return; }
      if (alerts) {
        observed = params.section === 'master' ? c.enabled : c[params.section].enabled;
        sameValues = alertValuesConfirmed(c, params);
        if (sameValues) draft.forEach(function (field) {
          var saved = field.el.id === 'aq-gb' ? alertQuotaGB(c.monthly_quota.limit_bytes) :
            field.el.id === 'ud-iv' ? c.unknown_device.min_interval_sec / 60 : field.value;
          syncNumberDraft(field.el, field.value, Number(saved), true);
        });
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

var hotspotStarting = false;
function hsStart(stop) {
  // 命令仅代表已发送。只接受本次 /api/live 的明确状态，不能使用较早读到的开关。
  var want = stop !== true, name = want ? '开启' : '关闭';
  function confirmed(l) {
    // 有活动接口可以确认开启。缺失或损坏的状态文件不能单凭 false 推断关闭。
    if (l && l.hotspot_active === true) return true;
    if (l && l.hotspot_active === false && (l.hotspot_state_available === true || l.hotspot_state_available === undefined)) return false;
    return null;
  }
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
        if (confirmed(l) !== want) { next(); return; }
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
      var state = confirmed(l), current = state === null ? '热点状态待确认，请刷新核对' : state ? '接口当前开启' : '接口当前关闭';
      toast(msg + ' · ' + current, 'warn');
    }, function () { toast(msg + ' · 状态读取失败', 'warn'); });
  });
}
function hotspotBytes(s) {
  if (/[\x00-\x1f\x7f-\x9f]/.test(s)) return -1;
  try { return encodeURIComponent(s).replace(/%[0-9a-f]{2}/gi, '_').length; } catch (_) { return -1; }
}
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
      var body = result || (failed && failed.body) || {};
      var durability = body.steps && body.steps.durability;
      var same = current && fieldKeys.every(function (k) { return value(current, k) === wanted[k]; });
      // 即使写入回执丢失，核对过的回读值仍是新草稿的比较基准。
      if (same) {
        var saved = { 'hs-ssid': params.ssid, 'hs-delay': params.delay_sec, 'hs-t-start': params.start, 'hs-t-end': params.end };
        inputs.forEach(function (el, i) {
          if (el.hasAttribute('aria-checked') && inputValue(el) === draft[i]) clearDirtyInputs(el);
          if (saved[el.id] != null && inputValue(el) !== draft[i]) syncInputDraft(el, draft[i], saved[el.id], true);
        });
      }
      if (body.status === 'partial' && durability === 'unknown') {
        var verified = same && body.steps.config === 'verified';
        toast(label + '已替换，' + (verified ? '当前值已核对' : '请重新读取并核对') + '，目录同步失败，持久化未确认', 'warn');
        return false;
      }
      if (body.status === 'failed' && durability === 'skipped') {
        toast(label + '未写入，' + (current ? '已重新读取当前配置' : '请重新读取当前配置'), 'warn');
        return false;
      }
      if (!current) { toast(label + '保存后状态未确认，请重新读取', 'warn'); return false; }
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
  if (/^(?:rndis\d*|ncm\d*|usb\d*|bt-pan\d*|bnep\d*|eth\d*|ifb\d*|tun\d*|rmnet.*|ccmni.*|lo)$/.test(iface)) {
    toast('只能指定 Wi-Fi 热点接口，也可填 auto 自动识别', 'err'); return;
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
    if (!auto && typeof r.detail === 'string' && (r.status === 'partial' || r.detail.includes('按独立热点分配'))) {
      msg = label + ' · ' + r.detail;
    }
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

// 分析页与修复面板只在诊断功能可用时读取这两项。
window.DPV_STATE = DPV_STATE;
window.dpvLoadSilent = dpvLoadSilent;
window.HNCSettingsPanel = Object.assign({
  setQos: setQos, setLeafAqm: setLeafAqm, saveRMACChange: saveRMACChange,
  saveAlertSetting: saveAlertSetting, saveWebUIAccess: saveWebUIAccess,
  setToggleCfg: setToggleCfg, hsStart: hsStart, saveStaleTTL: saveStaleTTL,
  hsSave: hsSave, hsSaveIface: hsSaveIface, hsSaveSchedule: hsSaveSchedule,
  applyBandwidth: applyBandwidth, gsApply: gsApply, exportRulesJson: exportRulesJson,
  exportBackup: setVaultExport,
  vectorRows: vectorSettingsRows, openHotspot: openHotspotPanel, render: renderSettingsPanel, loadSelfcheck: loadSelfcheck,
  scSheet: scSheet, scRun: scRun, resetSelfcheck: resetSelfcheck, scExport: scExport, compatExport: compatExport,
  recStart: recStart, recStop: recStop, showModuleUpdate: showModuleUpdate, showChangelog: showChangelog
}, window.HNCSettingsActions);
})();
