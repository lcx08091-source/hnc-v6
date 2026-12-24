// 手动、本机、一次一项。小区数据只留在这次弹窗中。
(function () {
  'use strict';
  function button(id, title, primary) {
    return '<button type="button" id="radio-' + id + '" class="btn press ' + (primary ? 'pri' : 'sec') + '">' + esc(title) + '</button>';
  }
  function group(body) { return body ? '<div class="btns">' + body + '</div>' : ''; }
  function note(text) { return text ? '<div class="note">' + esc(text) + '</div>' : ''; }
  function validSlot(n) { return n === 1 || n === 2; }
  function card(n) { return validSlot(n) ? '卡 ' + n : '上网卡未确认'; }
  // The endpoint deliberately omits SIM identity. Compare only per-slot
  // permission bits, never a physical card, service registration or speed.
  function slotValue(v) {
    return !v || !v.known ? '偏好未知' :
      (v.lte ? '允许 4G' : '未允许 4G') + ' · ' + (v.nr ? '允许 5G' : '未允许 5G');
  }
  function slotPreferences(c) {
    if (!c || !Array.isArray(c.slots) || c.slots.length !== 2) throw Error('双卡读数不完整');
    return '<div class="radio-cells">' + c.slots.map(function (v, i) {
      if (!v || v.slot !== i + 1 || typeof v.known !== 'boolean' ||
          (v.known && (typeof v.lte !== 'boolean' || typeof v.nr !== 'boolean'))) throw Error('卡槽读数不完整');
      return note(card(v.slot) + ' · ' + slotValue(v));
    }).join('') + '</div>';
  }
  // Each ticket identifies a single selected slot and preference. Do not
  // derive the target from an active data label, or put a ticket into HTML.
  function cardRows(p) {
    var c = p.cards, ready = p.state === 'ready';
    var reasons = { absent: '未启用或无卡', ambiguous: '槽位归属不明确', unavailable: '暂时无法读取',
      mask_invalid: '制式偏好无法核对', unsupported: '不支持读取' };
    var invalid = Error('卡槽读数不完整，请刷新核对。');
    if (!c || (!ready && p.state !== 'readonly') || !Array.isArray(c.slots) || c.slots.length !== 2 ||
        !(c.active === 0 || validSlot(c.active)) || !(c.default === 0 || validSlot(c.default)) ||
        p.slot !== c.active || p.token || p.can_trial || p.can_keep || p.can_restore || p.can_verify || p.verifying) throw invalid;
    var buttons = 0;
    var html = c.slots.map(function (v, i) {
      if (!v || v.slot !== i + 1 || typeof v.known !== 'boolean' || typeof v.nr !== 'boolean' || typeof v.lte !== 'boolean' ||
          (v.known ? v.state !== 'known' : !Object.prototype.hasOwnProperty.call(reasons, v.state) || v.lte || v.nr) ||
          (!v.known && (v.state === 'absent' || v.state === 'ambiguous') && (c.active === v.slot || c.default === v.slot))) throw invalid;
      if (p.check) {
        var q = p.check.slots[i];
        if (!q || q.slot !== v.slot || q.known !== v.known || q.nr !== v.nr || q.lte !== v.lte || p.check.typed !== true) throw invalid;
      }
      var tags = [];
      if (v.slot === c.active) tags.push('活动数据');
      if (v.slot === c.default) tags.push('默认数据');
      var action = '';
      if (v.token !== undefined) {
        if (!ready || !v.known || !v.lte || typeof v.token !== 'string' || !/^[0-9a-f]{32}$/.test(v.token) ||
            (i && v.token === c.slots[0].token)) throw invalid;
        buttons++;
        var label = v.nr ? '试用 4G' : '允许 5G';
        action = '<button type="button" id="radio-try-' + v.slot + '" class="radio-try press" aria-label="' +
          card(v.slot) + ' · ' + label + '">' + label + '</button>';
      }
      return '<div class="radio-sim"><div><strong>' + card(v.slot) + '</strong>' +
        (tags.length ? '<span class="radio-roles">' + tags.join(' · ') + '</span>' : '') +
        note(v.known ? slotValue(v) : reasons[v.state]) + '</div>' + action + '</div>';
    }).join('');
    var active = c.slots[c.active - 1];
    if (ready !== (buttons > 0) || p.known !== !!(active && active.known) || p.nr_allowed !== !!(active && active.nr) ||
        (buttons && c.slots.some(function (v) { return !v.known && v.state !== 'absent'; }))) throw invalid;
    return '<div class="radio-sims">' + html + '</div>' +
      (c.active && c.default && c.active !== c.default ? note('活动卡与默认卡不同。操作只针对所选卡，不会切换上网卡。') :
        !c.active || !c.default ? note('未标出的数据卡角色尚未确认。请按系统卡槽选择。') : '');
  }
  // Android 10/11 supplies the preferred network type for the default
  // data SIM only. It is not an allowed-network-types USER mask.
  function legacyPreference(p) {
    var c = p.check, v = c.preferred;
    if (p.state !== 'readonly' || p.known || p.slot !== 0 || p.nr_allowed ||
        !v || !validSlot(v.slot) || v.known !== true || typeof v.lte !== 'boolean' || typeof v.nr !== 'boolean' ||
        c.slots.some(function (slot) { return slot.known || slot.lte || slot.nr; }) ||
        c.typed || c.paired || c.exact || c.qualified || p.token || p.can_trial || p.can_verify || p.can_keep || p.can_restore) {
      throw Error('系统首选制式读数不完整');
    }
    return '<div class="radio-cells"><strong>系统首选制式 · 默认数据卡 ' + v.slot + '</strong>' +
      note('4G (LTE) ' + (v.lte ? '包含' : '未包含') + ' · 5G (NR) ' + (v.nr ? '包含' : '未包含')) +
      note('Android 10 / 11 暂不提供双卡对比。') + '</div>';
  }
  function preferenceSnapshot(p) {
    var c = p.check;
    var verified = p.known && (c.typed === true || (c.exact === true && c.paired === true)) &&
      c.slots[p.slot - 1].known && c.slots[p.slot - 1].nr === p.nr_allowed;
    return { dataSlot: verified ? p.slot : null, slots: c.slots.map(function (v) {
      return v.known ? { known: true, lte: v.lte, nr: v.nr } : null;
    }) };
  }
  function compareSlots(before, after) {
    var reason = !before.dataSlot || !after.dataSlot ? '上网卡未核实' :
      before.dataSlot !== after.dataSlot ? '上网卡槽已变化' : '';
    var intro = reason ? reason + '，无法确认同一卡的变化。' : '按卡槽对比，若中途换卡请忽略结果。';
    return note(intro) + after.slots.map(function (now, i) {
      var old = before.slots[i];
      var result = reason || !old || !now ? '变化未确认' :
        old.lte === now.lte && old.nr === now.nr ? '读数未变' : '读数已变';
      return '<div class="radio-cells"><strong>卡槽 ' + (i + 1) + ' · ' + result + '</strong>' +
        note('之前　' + slotValue(old)) + note('现在　' + slotValue(now)) + '</div>';
    }).join('');
  }
  // 只有本次双卡核对签发的单次凭据可用于验证。卡槽展示顺序不决定上网卡。
  function canVerify(p) {
    var c = p.check;
    return p.state === 'ready' && p.can_verify === true && p.known && p.nr_allowed &&
      c.syntax === true && c.exact === true && c.idle === true && c.paired === true && c.qualified === true &&
      c.slots.every(function (v) { return v.known; }) && c.slots[p.slot - 1].lte && c.slots[p.slot - 1].nr;
  }
  function stamp(r) {
    var date = new Date(r.ts * 1000);
    return card(r.slot) + (r.ts > 0 && Number.isFinite(date.getTime()) ? ' · ' + date.toLocaleTimeString() + ' 采样' : ' · 采样时间未知');
  }
  function level(v) {
    var fields = [];
    if (Number.isFinite(v.rsrp_dbm)) fields.push('RSRP ' + v.rsrp_dbm + ' dBm');
    if (Number.isFinite(v.rsrq_db)) fields.push('RSRQ ' + v.rsrq_db + ' dB');
    if (Number.isFinite(v.sinr_db)) fields.push('SINR ' + v.sinr_db + ' dB');
    return fields.join(' · ');
  }
  function cells(title, list, carriers) {
    if (!list || !list.length) return '';
    return '<div class="radio-cells"><strong>' + esc(title) + '</strong>' + list.map(function (v) {
      if (!v || (v.rat !== 'NR' && v.rat !== 'LTE')) return note('小区记录不完整');
      var nr = v.rat === 'NR';
      var channel = Number.isInteger(v.arfcn) && v.arfcn >= (nr ? 1 : 0) && v.arfcn <= (nr ? 3279165 : 262143);
      var pci = Number.isInteger(v.pci) && v.pci >= 0 && v.pci <= (nr ? 1007 : 503);
      var name = [v.rat, v.band || '频段未知', '频点 ' + (channel ? v.arfcn : '—'), 'PCI ' + (pci ? v.pci : '—')];
      if (v.role === 'primary') name.push('主');
      if (v.role === 'secondary') name.push('辅');
      if (carriers && v.role === 'primary' && channel && v.band) {
        if (v.downlink_check === 'compatible') name.push('下行频点与频段相符');
        if (v.downlink_check === 'conflict') name.push('下行频点与频段不符');
        if (v.downlink_check === 'unverified') name.push('下行频点待核');
      }
      var freshness = Number.isInteger(v.age_sec) && v.age_sec >= 0 ? '采样时已缓存 ' + v.age_sec + ' 秒' : '时效未知';
      return note(name.join(' · ')) + note([level(v), freshness, v.samples > 1 ? v.samples + ' 次读数' : ''].filter(Boolean).join(' · '));
    }).join('') + '</div>';
  }
  function observation(a) {
    if (!a || typeof a.available !== 'boolean' || typeof a.detail !== 'string') throw Error('缺少评估结果');
    var html = (a.advice ? '<strong>' + esc(a.advice) + '</strong>' : '') + note(a.detail);
    if (!a.available) return html;
    if (!validSlot(a.slot) || !Array.isArray(a.serving) || !Array.isArray(a.levels) ||
        !Array.isArray(a.neighbors) || !Array.isArray(a.carriers)) throw Error('小区信息不完整，请重新评估。');
    html = note(stamp(a)) + (cells('服务小区缓存', a.serving) || note('无可用的服务小区记录。')) +
      a.levels.map(function (v) { return note([v.rat, level(v)].filter(Boolean).join(' · ')); }).join('') + html;
    if (a.history_samples > 1 && Number.isInteger(a.changes)) html += note('近期 ' + a.history_samples + ' 个样本 · 连接特征变化 ' + a.changes + ' 次');
    if (a.swing_db > 0) html += note('信号波动 ' + a.swing_db + ' dB');
    html += cells('值得复测的邻区', a.candidates) +
      note(a.neighbors.length ? '信号质量不能反映基站拥塞。' : '系统没有提供可用的邻区记录。');
    return html + '<details><summary>载波与邻区详情</summary>' +
      cells('载波', a.carriers, true) + cells('邻区', a.neighbors) +
      note('较早记录 ' + (Number.isInteger(a.stale_count) ? a.stale_count : '—') + ' 条 · 未能判定 ' + (Number.isInteger(a.unknown_count) ? a.unknown_count : '—') + ' 条') +
      note('记录可能重叠。电平快照不能直接归到某个 PCI。') + '</details>';
  }
  // Network searches can include other operators. Never display them as
  // serving cells, neighbors, or a list of uniquely identified base stations.
  function surveySample(s, kind) {
    var scanning = kind === 'scan';
    if (!s || !validSlot(s.slot) || s.kind !== kind || typeof s.detail !== 'string' ||
        (s.state !== 'complete' && !(scanning && s.state === 'partial')) ||
        !Array.isArray(s.serving) || !Array.isArray(s.neighbors) || !Array.isArray(s.networks) ||
        !Number.isInteger(s.stale_count) || s.stale_count < 0 || !Number.isInteger(s.ignored_count) || s.ignored_count < 0 ||
        (scanning ? s.serving.length + s.neighbors.length : s.networks.length)) {
      throw Error('本次测量不完整，请稍后再试。');
    }
    var n = s.serving.length + s.neighbors.length + s.networks.length;
    if (s.available !== (n > 0) || n > 64) throw Error('本次测量不完整，请稍后再试。');
    var html = note(stamp(s)) + '<strong>' + esc(s.state === 'partial' ? '部分搜索结果' :
      scanning ? '周围网络' : '邻区刷新') + '</strong>' + note(s.detail);
    if (n === 0) html += note('没有新的有效记录，不能据此判断附近有无基站。');
    if (s.stale_count || s.ignored_count) html += note('已排除旧读数或时间异常 ' +
      s.stale_count + ' 条 · 其他未采用 ' + s.ignored_count + ' 条');
    return html + cells('服务与载波', s.serving) + cells('邻区', s.neighbors) + cells('搜索到的信号', s.networks);
  }
  function capabilities(result, radio) {
    var a = result && result.access, bands = result && result.bands;
    function incomplete() { throw Error('核对结果不完整，请稍后重试。'); }
    if (!a || typeof a.state !== 'string' || ['qualcomm', 'mediatek', 'unknown'].indexOf(result.platform) < 0) incomplete();
    if (a.state !== 'sampled') {
      if (bands || a.slot != null) incomplete();
      return note(({ location_off: '请开启系统定位，再读取高通邻区摘要。', denied: '系统未授权读取制式信息。', unsupported: '系统未提供可核验的制式策略，可在系统移动网络设置中查看。',
        changed: '上网卡未确认或已变化。', locked: '请在机主账户解锁后重试。', call: '请在通话结束后重试。',
        timeout: '系统未及时响应。', unconfirmed: '未取得可核验的制式信息。' })[a.state] || '本次核对未完成。');
    }
    if (!validSlot(a.slot) || (result.platform === 'qualcomm') !== !!bands) incomplete();
    function types(value) {
      if (typeof value !== 'string' || !/^(LTE_NR|LTE|NR|OTHER|UNKNOWN|DENIED|UNSUPPORTED)$/.test(value)) incomplete();
      return { LTE_NR: '4G、5G', LTE: '4G', NR: '5G', OTHER: '未包含 4G 或 5G', UNKNOWN: '未确认',
        DENIED: '系统拒绝读取', UNSUPPORTED: '接口不可用' }[value];
    }
    var html = '<div class="radio-cells"><strong>' + card(a.slot) + ' · 制式快照</strong>' +
      note('设备能力　' + types(a.radio)) + note('用户偏好　' + types(a.user)) +
      note('运营商策略　' + types(a.carrier)) + '</div>' + note('只列出核对时的 4G 和 5G 信息，实际驻留以服务小区为准。');
    if (!bands) return html + note(result.platform === 'mediatek' ? '联发科设备可通过小区测量查看当前频段。' : '未确认芯片平台，可查看当前小区频段。');
    var reasons = { denied: '系统拒绝读取', missing: '未提供', busy: '服务忙', timeout: '响应超时',
      ambiguous: '无法确认唯一来源', invalid: '回执不完整', unavailable: '未取得读数' };
    function reason(state) {
      if (typeof state !== 'string' || !Object.prototype.hasOwnProperty.call(reasons, state)) incomplete();
      return reasons[state];
    }
    function list(values, prefix, max) {
      if (!Array.isArray(values)) incomplete();
      return values.map(function (v, i) {
        if (!Number.isInteger(v) || v < 1 || v > max || (i && v <= values[i - 1])) incomplete();
        return prefix + v;
      }).join('、');
    }
    function selection(name, item, hardware, isNR) {
      if (item === undefined) return note(name + '　未取得可比较的偏好');
      if (!item || !Array.isArray(item.missing) || item.missing.length >= hardware.length ||
          item.missing.some(function (v) { return hardware.indexOf(v) < 0; })) incomplete();
      var missing = list(item.missing, isNR ? 'n' : 'B', isNR ? 512 : 256);
      return note(name + '　' + (hardware.length - item.missing.length) + '/' + hardware.length +
        (missing ? ' · 未选 ' + missing : ' · 全部选中'));
    }
    function subscription(v, i) {
      var name = i ? '副订阅' : '主订阅';
      if (!v || typeof v.lte_serving !== 'boolean' || typeof v.nr_serving !== 'boolean' ||
          ['unknown', 'locked', 'empty'].indexOf(v.lte_lock) < 0 ||
          ['unknown', 'locked', 'unlocked'].indexOf(v.nr_lock) < 0 ||
          ['lte_nr', 'lte', 'nr', 'other', 'unknown'].indexOf(v.mode) < 0) incomplete();
      if (v.lte_conflict !== undefined && typeof v.lte_conflict !== 'boolean') incomplete();
      if (v.lte_conflict && (v.binding !== 'observed' || v.lte !== undefined || !bands.lte.length)) incomplete();
      var count = v.neighbors, hasCount = count !== undefined;
      if (hasCount && (!Number.isInteger(count) || count < 0 || count > 819)) incomplete();
      if (!radio && v.cells !== 'unavailable') incomplete();
      if (v.cells !== 'observed') {
        reason(v.cells);
        if (hasCount || v.lte_serving || v.nr_serving) incomplete();
      } else if (!hasCount && (v.lte_serving || !v.nr_serving)) incomplete();
      if (bands.hardware !== 'observed' && v.binding !== 'unavailable') incomplete();
      if (v.binding !== 'observed') {
        if (v.mode !== 'unknown' || v.lte_lock !== 'unknown' || v.nr_lock !== 'unknown' ||
            v.lte !== undefined || v.sa !== undefined || v.nsa !== undefined || v.cells !== 'unavailable') incomplete();
        return note(name + ' · 未确认绑定 · ' + reason(v.binding));
      }
      var locks = { unknown: '未确认', empty: '返回空列表', locked: '报告有锁', unlocked: '接口报告无锁' };
      var body = '<strong>' + name + ' · 制式偏好 ' + types(v.mode.toUpperCase()) + '</strong>';
      if (radio) {
        if (v.cells === 'observed') {
          var serving = [v.lte_serving && 'LTE', v.nr_serving && 'NR'].filter(Boolean).join('、');
          body += note('服务制式　' + (serving || '未确认')) +
            note('LTE 邻区　' + (hasCount ? count + ' 条候选' : '未返回列表'));
        } else body += note('小区摘要 · ' + reason(v.cells));
      }
      return '<div class="radio-cells">' + body +
        (v.lte_conflict ? note('LTE 新旧字段不一致，已暂停该项预览') : selection('LTE', v.lte, bands.lte, false)) +
        selection('NR SA', v.sa, bands.nr, true) + selection('NR NSA', v.nsa, bands.nr, true) +
        note('锁状态　LTE ' + locks[v.lte_lock] + ' · NR ' + locks[v.nr_lock]) + '</div>';
    }
    var lte = list(bands.lte, 'B', 256), nr = list(bands.nr, 'n', 512);
    if (!!(lte || nr) !== (bands.hardware === 'observed')) incomplete();
    var roles = [];
    ['lte_policy', 'sa_policy', 'nsa_policy'].forEach(function (key, i) {
      if (typeof bands[key] !== 'boolean') incomplete();
      if (bands[key]) roles.push(['LTE', 'NR SA', 'NR NSA'][i]);
    });
    if (!!roles.length !== (bands.policy === 'observed')) incomplete();
    // A previous backend may return the unbound report only. Never turn it
    // into evidence for either subscription or for an explicit cell request.
    var dual = bands.clients !== undefined;
    if (dual && (!Array.isArray(bands.clients) || bands.clients.length !== 2 || bands.radio !== radio)) incomplete();
    if (!dual && bands.radio !== undefined && bands.radio !== false) incomplete();
    // A failed modem worker has no clients or measurements. Only accept
    // that empty failure envelope, never a legacy success for a cell read.
    if (!dual && radio) {
      var failureFields = ['hardware', 'lte', 'nr', 'policy', 'lte_policy', 'sa_policy', 'nsa_policy', 'radio'];
      if (lte || nr || bands.radio !== false || Object.keys(bands).some(function (key) {
        return failureFields.indexOf(key) < 0;
      })) incomplete();
    }
    var clients = dual ? bands.clients.map(subscription).join('') : '';
    if (!lte && !nr) {
      if (bands.policy !== 'unavailable') incomplete();
      return html + note('高通基带频段 · ' + reason(bands.hardware));
    }
    if (roles.length === 0) reason(bands.policy);
    if (dual) {
      return html + note('高通主、副订阅不对应固定卡号。选中数按硬件清单核对，无法据此判断能否锁频。') +
        (radio ? note('仅显示本次服务制式和 LTE 候选数。未获取 NR 邻区列表，候选数不代表基站数。') : '') +
        clients + note('硬件频段　' + [lte, nr].filter(Boolean).join(' · '));
    }
    return html + '<div class="radio-cells"><strong>高通基带上报的频段号</strong>' +
      note(lte && '4G　' + lte) + note(nr && '5G　' + nr) +
      note('读到的非空策略字段　' + (roles.length ? roles.join('、') : reason(bands.policy))) + '</div>' +
      note('基带查询未绑定卡槽，无法据此判断某张卡当前允许的频段或锁定能力。');
  }
  // One transient projection from the same response. No polling, storage,
  // assignment to Android slots, or requests with selected bands.
  function bandPreview(result, radio) {
    var p = result.lock_preview, b = result.bands;
    if (p === undefined) return null; // older server or no bound report
    function invalid() { throw Error('频段预览与核对结果不一致，请重新核对。'); }
    if (radio || !b || !b.clients || !p || p.mode !== 'read_only' || b.hardware !== 'observed') invalid();
    var locked = b.clients.some(function (c) { return c.lte_lock === 'locked' || c.nr_lock === 'locked'; });
    if (p.reason !== (locked ? 'reported_lock' : 'state_unknown')) invalid();
    var groups = p.groups === undefined ? [] : p.groups;
    if (!Array.isArray(groups) || groups.length > 6) invalid();
    var last = -1, labels = ['LTE', 'NR SA', 'NR NSA'];
    var options = groups.map(function (g, i) {
      if (!g || (g.client !== 0 && g.client !== 1) || !Array.isArray(g.bands)) invalid();
      var index = ['lte', 'sa', 'nsa'].indexOf(g.family), order = g.client * 3 + index;
      var v = b.clients[g.client];
      if (index < 0 || order <= last || v.binding !== 'observed' || !v[g.family] ||
          !(v.mode === 'lte_nr' || (index === 0 && v.mode === 'lte') || (index === 1 && v.mode === 'nr'))) invalid();
      last = order;
      var allowed = (index === 0 ? b.lte : b.nr).filter(function (n) {
        return v[g.family].missing.indexOf(n) < 0;
      });
      if (allowed.length !== g.bands.length || allowed.some(function (n, k) { return n !== g.bands[k]; })) invalid();
      return '<option value="' + i + '">' + (g.client ? '副订阅' : '主订阅') + ' · ' + labels[index] + '</option>';
    }).join('');
    var box = document.createElement('div');
    box.className = 'radio-cells radio-preview';
    box.innerHTML = '<strong>频段预览</strong>' + note(locked ? '基带报告已有锁定，本页不会更改或解除。' : '现有锁定状态未确认。');
    if (!options) {
      box.innerHTML += note('本次未获得与制式匹配的频段偏好。');
      return box;
    }
    box.innerHTML += note('点选要保留的频段，仅在本页比较，不更改网络。') +
      '<select class="selbox" aria-label="预览订阅和制式">' + options + '</select><div class="radio-bands"></div>' +
      '<div class="note" role="status"></div><button type="button" class="linkish">重置预览</button>';
    var select = box.querySelector('select'), grid = box.querySelector('.radio-bands'), info = box.querySelector('[role="status"]');
    function describe() {
      var list = Array.prototype.map.call(grid.querySelectorAll('[aria-pressed="false"]'), function (el) { return el.textContent; });
      var total = grid.childElementCount;
      info.textContent = '保留 ' + (total - list.length) + '/' + total + (list.length ? ' · 排除 ' + list.join('、') : ' · 与原偏好一致');
    }
    function reset() {
      var g = groups[select.selectedIndex], prefix = g.family === 'lte' ? 'B' : 'n';
      grid.innerHTML = g.bands.map(function (n) {
        return '<button type="button" aria-pressed="true">' + prefix + n + '</button>';
      }).join('');
      describe();
    }
    select.onchange = reset;
    box.onclick = function (event) {
      var btn = event.target.closest('button');
      if (!btn) return;
      event.stopPropagation();
      if (btn.parentNode !== grid) { reset(); return; }
      var selected = btn.getAttribute('aria-pressed') === 'true';
      if (selected && grid.querySelectorAll('[aria-pressed="true"]').length === 1) {
        info.textContent = '请至少保留一个频段。';
        return;
      }
      btn.setAttribute('aria-pressed', String(!selected));
      describe();
    };
    reset();
    return box;
  }
  function quality(q) {
    if (!q || typeof q.available !== 'boolean' || typeof q.detail !== 'string') throw Error('缺少测量结果');
    var html = note(q.detail);
    if (q.attempts > 0 && (!Number.isInteger(q.attempts) || !Number.isInteger(q.failed) || q.failed < 0 || q.failed > q.attempts)) {
      throw Error('连接次数不完整，请重新测量。');
    }
    if (q.attempts > 0) html += note(stamp(q)) + note('连接失败 ' + q.failed + ' / ' + q.attempts + ' 次');
    if (!q.available) return html;
    if (!validSlot(q.slot) || q.attempts !== 10 || q.failed > 5 || !Number.isFinite(q.p50_ms) ||
        !Number.isFinite(q.p90_ms) || q.p50_ms <= 0 || q.p90_ms < q.p50_ms) {
      throw Error('测量结果不完整，请重新测量。');
    }
    return html + note('中位数 ' + q.p50_ms + ' ms · P90 ' + q.p90_ms + ' ms') + note(q.comparison);
  }
  window.HNCRadio = function () {
    var closed = false, pending = '', preference = null, choice = null, timer, deadline;
    var survey = null;
    // One panel, one manual round trip. No storage, polling or write token.
    var checkedAt = 0, comparison = null, expiry, compareWindow = 5 * 60 * 1000, legacyOnly = false;
    function forgetComparison() {
      clearTimeout(expiry);
      comparison = null;
      if (check) check.textContent = legacyOnly ? '核对首选制式' : '核对双卡偏好';
    }
    function rememberSlots(p) {
      forgetComparison();
      var elapsed = Date.now() - checkedAt;
      if (!p || !p.check || p.check.preferred || !checkedAt || elapsed < 0 || elapsed >= compareWindow) return;
      comparison = preferenceSnapshot(p);
      expiry = setTimeout(function () {
        forgetComparison();
        var hint = pref.querySelector('[data-compare]');
        if (hint) hint.textContent = '之前的读数已过期，请重新核对双卡偏好。';
      }, compareWindow - elapsed);
    }
    var observationHint = note('评估只读缓存。刷新邻区会向系统请求一次新测量。');
    function clear() { clearInterval(timer); pending = ''; choice = preference = null; if (check) check.hidden = true; }
    sheet('<h3>蜂窝网络</h3><div class="sub">仅限本机 · 小区参数可能透露位置，请勿公开截图。</div>' +
      '<div id="radio-panel">' +
      '<section class="tool-block"><h4>4G / 5G 偏好</h4><div id="radio-pref"></div>' +
      group(button('state', '刷新偏好') + button('check', '核对双卡偏好')) +
      '<div id="radio-prompt"></div></section>' +
      '<section class="tool-block"><h4>小区与信号</h4>' +
      '<details class="radio-lock"><summary>频段 · 频点 · PCI · 小区 <span class="badge b-gray">锁定未开放</span></summary>' +
      note('锁频段、锁频点和锁 PCI 仍需验证写入、驻留与恢复。不同小区可能使用相同 PCI。') +
      group(button('capabilities', '核对制式与频段')) +
      '<div id="radio-cells-action" hidden>' + note('读取邻区需要定位权限。仅在本机显示摘要，不展示频点或 PCI。') +
      group(button('modem', '高通邻区摘要')) + '</div><div id="radio-caps"></div></details>' +
      '<div id="radio-observation">' + observationHint + '</div>' +
      group(button('assess', '评估当前网络', true) + button('refresh', '刷新邻区')) +
      group(button('scan', '搜索周围网络')) + '<div id="radio-scan-prompt"></div></section>' +
      '<section class="tool-block"><h4>对比连接时延</h4>' +
      note('同卡、同位置和相近负载下，调整前后 5 分钟内各测一次。每次通过蜂窝网络向 223.5.5.5:443 发起 10 次 TCP 短连接，可能消耗流量。连接失败率不等于丢包率。') +
      '<div id="radio-latency"></div>' + group(button('quality', '测一次时延')) + '</section>' +
      '<div class="note" id="radio-status" role="status"></div></div>' +
      group(button('back', '信号详情') + '<button class="btn pri press" data-close>完成</button>'),
    { kind: 'radio', tall: true, onClose: function () {
      closed = true;
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('pagehide', cancelSurvey);
      cancelSurvey(); clear(); forgetComparison();
      if (root) root.textContent = '';
    } });
    var root = $('#radio-panel'), status = $('#radio-status'), pref = $('#radio-pref'), prompt = $('#radio-prompt');
    var observed = $('#radio-observation'), measured = $('#radio-latency'), check = $('#radio-check'), sampleSlot;
    var scanPrompt = $('#radio-scan-prompt'), caps = $('#radio-caps'), readEpoch = 0;
    var cellsAction = $('#radio-cells-action');
    function visibility() {
      if (document.hidden) {
        readEpoch++;
        caps.textContent = ''; cellsAction.hidden = true;
        cancelSurvey();
        scanPrompt.textContent = '';
        pending = ''; choice = null; prompt.textContent = '';
        if (preference && preference.cards) {
          clear(); pref.textContent = '返回后请刷新偏好，再选择卡槽。';
        }
      }
    }
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('pagehide', cancelSurvey);
    function clearSamples() {
      observed.innerHTML = observationHint;
      measured.textContent = '';
      caps.textContent = ''; cellsAction.hidden = true;
      sampleSlot = null;
    }
    function showSample(target, sample, html) {
      if (!validSlot(sample.slot) || sampleSlot !== sample.slot) clearSamples();
      if (validSlot(sample.slot)) {
        sampleSlot = sample.slot;
        if (preference && !preference.per_card && validSlot(preference.slot) && preference.slot !== sample.slot) {
          clear(); forgetComparison();
          pref.textContent = '上网卡已变化，请刷新偏好。';
        }
      }
      target.innerHTML = html;
    }
    $('#radio-back').onclick = signalSheet;
    function busy(on) {
      root.setAttribute('aria-busy', String(on));
      Array.prototype.forEach.call(root.querySelectorAll('button'), function (b) { b.disabled = on; });
    }
    function cancelSurvey() {
      var job = survey;
      if (!job || job.cancelled) return;
      job.cancelled = true;
      if (!closed) {
        scanPrompt.textContent = '';
        status.textContent = '正在取消，已停止接收结果…';
      }
      if (job.token) api.post('/api/radio/survey', { op: 'cancel', token: job.token })
        .catch(function () {
          if (!closed && survey === job) status.textContent = '尚未确认停止，已忽略本次结果。';
        });
    }
    function startSurvey(kind) {
      if (document.hidden || survey) return;
      var job = survey = { cancelled: false, token: '' };
      var current = preference;
      pending = ''; prompt.textContent = ''; scanPrompt.textContent = '';
      clearSamples(); observed.textContent = '';
      observed.parentNode.insertBefore(status, observed);
      status.textContent = kind === 'scan' ? '正在搜索周围网络…' : '正在请求新的小区测量…';
      busy(true);
      scanPrompt.innerHTML = group(button('stop', '取消本次请求'));
      api.post('/api/radio/survey', { op: 'prepare', kind: kind }).then(function (r) {
        if (closed || job.cancelled || document.hidden) return;
        if (!r || r.ok !== true || r.kind !== kind || typeof r.token !== 'string' || !/^[a-f0-9]{32}$/.test(r.token)) {
          throw Error((r && r.detail) || '未取得本次测量许可。');
        }
        job.token = r.token;
        return api.post('/api/radio/survey', { op: 'run', token: job.token }, { maxTime: 26, timeout: 29000 });
      }).then(function (r) {
        if (closed || job.cancelled || document.hidden) return;
        if (!r || r.ok !== true || preference !== current) throw Error((r && r.detail) || '本次测量未确认。');
        showSample(observed, r.survey, surveySample(r.survey, kind));
        status.textContent = '';
      }).catch(function (e) {
        if (closed || job.cancelled) return;
        status.textContent = e.status === 403 ? '仅限热点手机本机。' : errText(e);
      }).then(function () {
        survey = null;
        if (closed) return;
        if (job.cancelled) status.textContent = '已取消接收。系统停止搜索可能需要一些时间。';
        scanPrompt.textContent = ''; busy(false);
      });
    }
    function showPreference(p, op) {
      if (!p || typeof p.state !== 'string' || typeof p.detail !== 'string' || typeof p.known !== 'boolean' ||
          (p.known && (!validSlot(p.slot) || typeof p.nr_allowed !== 'boolean'))) throw Error('偏好读数不完整');
      var checked = op === 'check', token = typeof p.token === 'string' && p.token.length > 0 && p.token.length <= 256;
      // A denied typed check carries a reason and retry actions, no slot
      // snapshot or write permission. Keep malformed success replies fatal.
      if (checked && p.check === undefined && p.state === 'unavailable' && p.detail.trim() &&
          !p.known && p.slot === 0 && p.nr_allowed === false && p.can_check === true && p.can_settings === true &&
          p.can_trial === false && p.can_keep === false && p.can_restore === false && p.token === '' &&
          p.seconds === 0 && p.can_verify === undefined && p.verifying === undefined) {
        forgetComparison();
        checkedAt = 0;
        checked = false;
      }
      var html = checked ? slotPreferences(p.check) :
        '<strong>' + card(p.slot) + ' · ' + (p.known ? (p.nr_allowed ? '允许 5G' : '未允许 5G') : '偏好未知') + '</strong>';
      if (p.cards !== undefined) {
        html = cardRows(p);
        if (!checked) checkedAt = Date.now();
      }
      var legacy = checked && p.check.preferred !== undefined;
      if (legacy) {
        html = legacyPreference(p);
        legacyOnly = true;
        forgetComparison();
        checkedAt = 0;
      } else if (checked) {
        legacyOnly = false;
        var age = Date.now() - checkedAt;
        var current = preferenceSnapshot(p);
        if (comparison && age >= 0 && age < compareWindow) html = (p.cards ? html : '') + compareSlots(comparison, current);
        else if (comparison) html += note('之前的读数已过期，无法确认变化。');
        else if (p.can_settings === true) html += note('在系统设置中调整 5G，返回后可按卡槽对比。');
        if (current.dataSlot && !p.cards) html = '<strong>上网卡槽 ' + current.dataSlot + '</strong>' + html;
        forgetComparison();
        checkedAt = Date.now();
      } else if (op === 'settings') {
        html = '';
        if (comparison && p.can_check === true && (p.state === 'settings' || p.state === 'unavailable')) {
          html += '<div class="note" data-compare>请在首次核对的 5 分钟内点「核对前后变化」，关闭面板即清除。</div>';
          check.textContent = '核对前后变化';
        } else forgetComparison();
      }
      html += note(p.detail) + (!legacy && (checked || p.known) ? note('实际连接制式由系统和运营商决定。') : '');
      if (p.can_settings === true && !(op === 'settings' && comparison)) html += group(button('settings', '打开系统移动网络设置'));
      if (checked && p.check.typed !== true && token && canVerify(p)) html += group(button('verify_nr', '验证关闭 5G · 30 秒'));
      if (!checked && token && p.state === 'ready' && p.can_trial === true && p.known) html += group(p.nr_allowed ?
        button('disable_nr', '试用关闭 5G') : button('allow_nr', '试用允许 5G'));
      if (token && p.can_restore === true && (p.state === 'trial' || p.state === 'recovering')) {
        html += group(button('restore', '恢复原设置') +
          (p.state === 'trial' && !p.verifying && op !== 'verify_nr' && p.can_keep === true ? button('keep', '保留偏好') : ''));
      }
      preference = p;
      check.hidden = !!p.cards || p.can_check !== true || p.state === 'trial' || p.state === 'recovering';
      pref.innerHTML = html;
      if (p.state === 'trial' && p.seconds > 0) {
        var counter = document.createElement('div');
        counter.className = 'note'; pref.appendChild(counter);
        deadline = Date.now() + p.seconds * 1000;
        function tick() {
          var n = Math.ceil((deadline - Date.now()) / 1000);
          if (n > 0) { counter.textContent = '约 ' + n + ' 秒后尝试恢复'; return; }
          clear(); clearSamples();
          prompt.textContent = '';
          pref.textContent = '试用时间已到，请刷新确认恢复结果。';
          if (p.per_card && !closed && !document.hidden && !hncControlBlocked() && root.getAttribute('aria-busy') !== 'true') send('state');
        }
        timer = setInterval(tick, 1000);
        tick();
      }
    }
    function send(op) {
      var radio = op === 'modem', capability = op === 'capabilities' || radio;
      if (radio && (cellsAction.hidden || document.hidden)) return;
      var epoch = readEpoch, read = op === 'assess' || op === 'quality' || capability;
      var body = radio ? { radio: true } : read ? {} : { op: op };
      var kind = capability ? 'capabilities' : read ? op : 'preference';
      if (!read && op !== 'state' && op !== 'settings' && op !== 'check') {
        if (!preference || pending !== op || document.hidden) return;
        if (choice) {
          if (!preference.cards || preference.cards.slots[choice.slot - 1] !== choice ||
              op !== (choice.nr ? 'disable_nr' : 'allow_nr')) return;
          body.token = choice.token;
        } else {
          if (!preference.token) return;
          body.token = preference.token;
        }
      }
      pending = ''; prompt.textContent = '';
      var previous = preference;
      // 跳系统设置或写偏好后，即使回执丢失也不能沿用操作前的测量结果。
      if (!read) {
        if (op === 'settings') {
          rememberSlots(previous);
          previous = null;
        } else if (op !== 'check') forgetComparison();
        if (op !== 'state' && op !== 'check') clearSamples();
        clear();
      }
      // 就地显示进度和失败原因，避免窄屏需要滚到页面底部才能看见。
      if (op === 'capabilities') cellsAction.hidden = true;
      var anchor = capability ? caps : read ? (op === 'assess' ? observed : measured) : pref;
      anchor.textContent = '';
      anchor.parentNode.insertBefore(status, anchor);
      status.textContent = read ? '正在采样，请稍候…' : op === 'state' ? '正在读取偏好…' :
        op === 'check' ? '正在核对双卡偏好…' : '等待系统确认…';
      busy(true);
      var seconds = op === 'assess' ? 12 : op === 'quality' ? 23 : capability ? 20 : 21;
      api.post('/api/radio/' + kind, body, { maxTime: seconds, timeout: (seconds + 3) * 1000 }).then(function (r) {
        if (closed) return;
        // 测量过程中试用到期，迟到的回执不能覆盖恢复提示。
        if (read && (epoch !== readEpoch || document.hidden)) { status.textContent = '页面已离开，请重新核对。'; return; }
        if (read && preference !== previous) throw Error('网络偏好已变化，请重新采样。');
        if (!r || r.ok !== true) throw Error((r && r.detail) || '结果未确认');
        if (op === 'assess') showSample(anchor, r.assessment, observation(r.assessment));
        else if (op === 'quality') showSample(anchor, r.quality, quality(r.quality));
        else if (capability) {
          var html = capabilities(r.capabilities, radio);
          var preview = bandPreview(r.capabilities, radio);
          showSample(anchor, r.capabilities.access, html);
          if (preview) anchor.insertBefore(preview, anchor.firstElementChild.nextSibling);
          var bands = r.capabilities.bands;
          cellsAction.hidden = !(bands && bands.clients && bands.clients.some(function (v) { return v.binding === 'observed'; }));
        }
        else {
          if (r.preference && r.preference.cards && (document.hidden || epoch !== readEpoch)) {
            status.textContent = '已离开页面，请刷新核对卡槽。'; return;
          }
          showPreference(r.preference, op);
          if (!preference.known || sampleSlot !== preference.slot ||
              (previous && previous.nr_allowed !== preference.nr_allowed)) clearSamples();
        }
        status.textContent = '';
      }).catch(function (e) {
        if (closed) return;
        if (!read || e.status === 403) { clearSamples(); forgetComparison(); }
        status.textContent = (e.status === 403 ? '仅限热点手机本机。' : errText(e)) +
          (!read ? ' 请刷新偏好核对当前状态。' : '');
      }).then(function () { if (!closed) busy(false); });
    }
    var actions = { disable_nr: '关闭 5G', allow_nr: '允许 5G', verify_nr: '验证关闭 5G', restore: '恢复原设置', keep: '保留偏好' };
    root.onclick = function (event) {
      var b = event.target.closest('button');
      if (!closed && b && b.id === 'radio-stop') { cancelSurvey(); return; }
      if (!b || closed || hncControlBlocked() || root.getAttribute('aria-busy') === 'true') return;
      var op = b.id.slice(6);
      if (op === 'start-scan' && pending === 'scan') { startSurvey('scan'); return; }
      scanPrompt.textContent = '';
      if (op === 'confirm') { if (pending) send(pending); return; }
      pending = ''; choice = null; prompt.textContent = '';
      if (op === 'cancel') return;
      if ((op === 'try-1' || op === 'try-2') && preference && preference.cards) {
        var v = preference.cards.slots[op === 'try-1' ? 0 : 1];
        if (!v.token || document.hidden) return;
        choice = v;
        pending = v.nr ? 'disable_nr' : 'allow_nr';
        prompt.innerHTML = '<strong>' + card(v.slot) + ' · ' + (v.nr ? '试用 4G' : '允许 5G') + '</strong>' +
          note((v.nr ? '仅暂停 5G，保留 4G 和其他制式。' : '仅允许 5G，不能保证接入 5G。') +
            '可能短暂断网。60 秒内未保留将自动尝试恢复，请勿换卡或同时修改设置。') +
          group(button('cancel', '取消') + button('confirm', '确认试用', true));
        $('#radio-confirm').scrollIntoView({ block: 'nearest' });
        return;
      }
      if (op === 'refresh') startSurvey(op);
      else if (op === 'scan') {
        pending = 'scan';
        scanPrompt.innerHTML = note('按请求时的上网卡发起 4G 和 5G 搜索，可能短暂影响联网。约 15 秒后请求停止。需要开启系统定位，结果仅供本机查看，不会切换网络。') +
          group(button('cancel', '取消') + button('start-scan', '确认搜索', true));
        $('#radio-start-scan').scrollIntoView({ block: 'nearest' });
      } else if (actions[op] && preference) {
        pending = op;
        prompt.innerHTML = note(card(preference.slot) + ' · ' + actions[op] +
          (op === 'verify_nr' ? '可能短暂断网。30 秒后尝试恢复原偏好，无法保留。' :
            op === 'keep' ? '后不再自动恢复。' : op === 'restore' ? '可能短暂断网。' : '可能使热点短暂断网，60 秒内未保留将尝试恢复。')) +
          group(button('cancel', '取消') + button('confirm', '确认' + actions[op], true));
        $('#radio-confirm').scrollIntoView({ block: 'nearest' });
      } else if (['assess', 'quality', 'state', 'settings', 'check', 'capabilities', 'modem'].indexOf(op) >= 0) send(op);
    };
    send('state');
  };
})();
