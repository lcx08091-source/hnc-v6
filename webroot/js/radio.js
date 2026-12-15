// 手动、本机、一次一项。小区数据只留在这次弹窗中。
(function () {
  'use strict';
  function button(id, title, primary) {
    return '<button type="button" id="radio-' + id + '" class="btn press ' + (primary ? 'pri' : 'sec') + '">' + esc(title) + '</button>';
  }
  function group(body) { return body ? '<div class="btns" style="margin-top:9px">' + body + '</div>' : ''; }
  function note(text) { return text ? '<div class="note" style="margin:6px 0">' + esc(text) + '</div>' : ''; }
  function heading(title) {
    return '<h4 style="margin:16px 0 6px;padding-top:14px;border-top:1px solid var(--divider)">' + esc(title) + '</h4>';
  }
  function card(n) { return n === 1 || n === 2 ? '卡 ' + n : '上网卡未确认'; }
  function stamp(r) {
    return card(r.slot) + (r.ts > 0 ? ' · ' + new Date(r.ts * 1000).toLocaleTimeString() + ' 采样' : '');
  }
  function level(v) {
    var fields = [];
    if (Number.isFinite(v.rsrp_dbm)) fields.push('RSRP ' + v.rsrp_dbm + ' dBm');
    if (Number.isFinite(v.rsrq_db)) fields.push('RSRQ ' + v.rsrq_db + ' dB');
    if (Number.isFinite(v.sinr_db)) fields.push('SINR ' + v.sinr_db + ' dB');
    return fields.join(' · ');
  }
  function cells(title, list) {
    if (!list || !list.length) return '';
    return '<div style="margin:12px 0 5px;font-weight:600">' + esc(title) + '</div>' + list.map(function (v) {
      var name = [v.rat, v.band, '频点 ' + v.arfcn, 'PCI ' + v.pci].filter(Boolean);
      if (v.role === 'primary') name.push('主');
      if (v.role === 'secondary') name.push('辅');
      var freshness = Number.isFinite(v.age_sec) ? v.age_sec + ' 秒前' : '时效未知';
      return note(name.join(' · ')) + note([level(v), freshness, v.samples > 1 ? v.samples + ' 次读数' : ''].filter(Boolean).join(' · '));
    }).join('');
  }
  function observation(a) {
    if (!a || typeof a.available !== 'boolean' || typeof a.detail !== 'string') throw Error('缺少评估结果');
    var html = '<strong>' + esc(a.advice || '') + '</strong>' + note(a.detail);
    if (!a.available) return html;
    html += note(stamp(a)) + (a.levels || []).map(function (v) { return note(v.rat + ' · ' + level(v)); }).join('');
    if (a.history_samples > 1) html += note('近期 ' + a.history_samples + ' 个样本 · 连接特征变化 ' + a.changes + ' 次');
    if (a.swing_db > 0) html += note('信号波动 ' + a.swing_db + ' dB');
    html += cells('值得复测的邻区', a.candidates) +
      note((a.neighbors || []).length ? '信号质量不能反映基站拥塞。' : '系统没有提供可用的邻区记录。');
    return html + '<details><summary>查看小区与载波</summary>' + cells('服务小区', a.serving) +
      cells('载波', a.carriers) + cells('邻区', a.neighbors) +
      note('较早记录 ' + a.stale_count + ' 条 · 未能判定 ' + a.unknown_count + ' 条') +
      note('记录可能重叠。电平快照不能直接归到某个 PCI。') + '</details>';
  }
  function quality(q) {
    if (!q || typeof q.available !== 'boolean' || typeof q.detail !== 'string') throw Error('缺少测量结果');
    var html = note(q.detail);
    if (q.attempts > 0) html += note(stamp(q)) + note('连接失败 ' + q.failed + ' / ' + q.attempts + ' 次');
    if (q.available && Number.isFinite(q.p50_ms) && Number.isFinite(q.p90_ms)) {
      html += note('中位数 ' + q.p50_ms + ' ms · P90 ' + q.p90_ms + ' ms');
    }
    return html + note(q.comparison);
  }
  window.HNCRadio = function () {
    var closed = false, pending = '', preference = null, timer, deadline;
    function clear() { clearInterval(timer); pending = ''; preference = null; }
    sheet('<h3>蜂窝网络</h3><div class="sub">仅限本机 · 小区参数可能透露位置，请勿公开截图。</div>' +
      '<div id="radio-panel" style="overflow-wrap:anywhere">' +
      '<div id="radio-observation">' + note('按需读取当前数据卡的系统缓存，不主动扫网或切换网络。') + '</div>' +
      group(button('assess', '评估当前网络', true)) +
      heading('网络偏好') + '<div id="radio-pref"></div>' + group(button('state', '刷新偏好')) +
      '<div id="radio-prompt"></div>' +
      heading('对比连接时延') + note('保持位置和负载相近，在调整前后 5 分钟内各测一次。每次会通过蜂窝网络向 223.5.5.5:443 发起 10 次 TCP 短连接，可能消耗流量。连接失败率不等于丢包率。') +
      '<div id="radio-latency"></div>' + group(button('quality', '测一次时延')) +
      '<details style="margin:16px 0"><summary>高级锁定 · 未开放</summary>' +
      note('锁频段、锁频点、锁 PCI 均需逐机验证写入、驻留和解锁。读到小区信息不能证明可以锁定。') + '</details>' +
      '<div class="note" id="radio-status" role="status"></div></div>' +
      group(button('back', '返回信号') + '<button class="btn pri press" data-close>完成</button>'),
    { kind: 'radio', tall: true, onClose: function () { closed = true; clear(); if (root) root.textContent = ''; } });
    var root = $('#radio-panel'), status = $('#radio-status'), pref = $('#radio-pref'), prompt = $('#radio-prompt');
    $('#radio-back').onclick = signalSheet;
    function busy(on) {
      root.setAttribute('aria-busy', String(on));
      Array.prototype.forEach.call(root.querySelectorAll('button'), function (b) { b.disabled = on; });
    }
    function showPreference(p) {
      if (!p || typeof p.state !== 'string' || typeof p.detail !== 'string' || typeof p.known !== 'boolean' ||
          (p.known && typeof p.nr_allowed !== 'boolean')) throw Error('偏好读数不完整');
      preference = p;
      var html = note(card(p.slot) + ' · ' + (p.known ? (p.nr_allowed ? '允许 5G' : '未允许 5G') : '偏好未知')) +
        note('偏好只表示允许的制式，实际连接由系统和运营商决定。') + note(p.detail);
      if (p.can_settings === true) html += group(button('settings', '打开系统移动网络设置'));
      if (p.token && p.can_trial === true && p.known) html += group(p.nr_allowed ?
        button('disable_nr', '试用关闭 5G') : button('allow_nr', '试用允许 5G'));
      if (p.token && p.can_restore === true) html += group(button('restore', '恢复原设置') +
        (p.can_keep === true ? button('keep', '保留偏好') : ''));
      pref.innerHTML = html;
      if (p.state === 'trial' && p.seconds > 0) {
        var counter = document.createElement('div');
        counter.className = 'note'; pref.appendChild(counter);
        deadline = Date.now() + p.seconds * 1000;
        function tick() {
          var n = Math.ceil((deadline - Date.now()) / 1000);
          if (n > 0) { counter.textContent = '约 ' + n + ' 秒后尝试恢复'; return; }
          clear();
          prompt.textContent = '';
          pref.textContent = '试用时间已到，请刷新确认恢复结果。';
        }
        timer = setInterval(tick, 1000);
        tick();
      }
    }
    function send(op) {
      var read = op === 'assess' || op === 'quality', body = read ? {} : { op: op };
      var kind = read ? op : 'preference';
      if (!read && op !== 'state' && op !== 'settings') {
        if (!preference || !preference.token || pending !== op) return;
        body.token = preference.token;
      }
      pending = ''; prompt.textContent = '';
      if (!read) { clear(); pref.textContent = ''; }
      if (read) $(op === 'assess' ? '#radio-observation' : '#radio-latency').textContent = '';
      // 就地显示进度和失败原因，避免窄屏需要滚到页面底部才能看见。
      var anchor = read ? $(op === 'assess' ? '#radio-observation' : '#radio-latency') : pref;
      root.insertBefore(status, anchor);
      status.textContent = read ? '正在采样，请稍候…' : op === 'state' ? '正在读取偏好…' : '等待系统确认…';
      busy(true);
      var seconds = op === 'assess' ? 12 : op === 'quality' ? 23 : 21;
      api.post('/api/radio/' + kind, body, { maxTime: seconds, timeout: (seconds + 3) * 1000 }).then(function (r) {
        if (closed) return;
        if (!r || r.ok !== true) throw Error((r && r.detail) || '结果未确认');
        if (op === 'assess') $('#radio-observation').innerHTML = observation(r.assessment);
        else if (op === 'quality') $('#radio-latency').innerHTML = quality(r.quality);
        else showPreference(r.preference);
        status.textContent = '';
      }).catch(function (e) {
        if (closed) return;
        status.textContent = (e.status === 403 ? '仅限热点手机本机。' : errText(e)) +
          (!read ? ' 请刷新偏好核对当前状态。' : '');
      }).then(function () { if (!closed) busy(false); });
    }
    var actions = { disable_nr: '关闭 5G', allow_nr: '允许 5G', restore: '恢复原设置', keep: '保留偏好' };
    root.onclick = function (event) {
      var b = event.target.closest('button');
      if (!b || closed || hncControlBlocked() || root.getAttribute('aria-busy') === 'true') return;
      var op = b.id.slice(6);
      if (op === 'confirm') { if (pending) send(pending); return; }
      pending = ''; prompt.textContent = '';
      if (op === 'cancel') return;
      if (actions[op] && preference) {
        pending = op;
        prompt.innerHTML = note(card(preference.slot) + ' · ' + actions[op] +
          (op === 'keep' ? '后不再自动恢复。' : op === 'restore' ? '可能短暂断网。' : '可能使热点短暂断网，60 秒内未保留将尝试恢复。')) +
          group(button('cancel', '取消') + button('confirm', '确认' + actions[op], true));
        $('#radio-confirm').scrollIntoView({ block: 'nearest' });
      } else if (['assess', 'quality', 'state', 'settings'].indexOf(op) >= 0) send(op);
    };
    send('state');
  };
})();
