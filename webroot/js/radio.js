// 手动、本机、一次一项。小区数据只留在这次弹窗中。
(function () {
  'use strict';
  function button(id, title, primary) {
    return '<button type="button" id="radio-' + id + '" class="btn press ' + (primary ? 'pri' : 'sec') + '">' + esc(title) + '</button>';
  }
  function group(body) { return body ? '<div class="btns">' + body + '</div>' : ''; }
  function note(text) { return text ? '<div class="note">' + esc(text) + '</div>' : ''; }
  function trialImpact(op) {
    return op === 'disable_nr' ? '仅暂停 5G，保留 4G 和其他制式。' :
      '保留 4G 和其他制式。不能保证接入 5G。';
  }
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
      (c.active && c.default && c.active !== c.default ? note('活动卡与默认卡不同，不切换上网卡。') :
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
    box.innerHTML = '<strong>频段预览 · 只读比较</strong>' + note(locked ? '基带报告已有锁定，本页不会更改或解除。' : '现有锁定状态未确认。');
    if (!options) {
      box.innerHTML += note('本次未获得与制式匹配的频段偏好。');
      return box;
    }
    box.innerHTML += note('仅在本页比较，不更改网络。预览不代表支持试用，具体以本机按卡核对结果为准。') +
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
  function isRadioBusy(e) {
    return !!e && e.status === 409 && !!e.body && e.body.error === 'busy';
  }

  // Offered capabilities belong to one logical slot and one backend. Keep
  // targets and tickets only in this sheet. There is never a second write
  // on a timeout or a silent fallback from the modem to system selection.
  function lockPanel(box, env) {
    var epoch = 0, offer, timer, sampleExpiry, measured, active, intent, subscriber, recent, notice, roles, available = [];
    var labels = { lte: '4G 频段', nr: '5G 频段', sa: '5G SA 频段', nsa: '5G NSA 频段',
      lte_channel: '4G 频点', nr_channel: '5G 频点', lte_pci: '4G 频点 + PCI', nr_pci: '5G 频点 + PCI' };
    function reset(refreshing) {
      epoch++; clearTimeout(sampleExpiry); clearInterval(timer); measured = active = offer = intent = recent = notice = roles = null; available = [];
      // Keep an unresolved warning visible if the refresh fails. Its
      // dismissal is only available again after a fresh response.
      if (refreshing && box.querySelector('#radio-lock-notice')) {
        var ack = box.querySelector('#radio-lock-acknowledge');
        if (ack) ack.hidden = true;
        return;
      }
      box.textContent = ''; box.hidden = true;
    }
    function title(right) {
      return '<h4>锁频段与小区' + (right ? '<span>' + esc(right) + '</span>' : '') + '</h4>';
    }
    function controls(p) {
      reset();
      var last = p.recent_lock, warning = p.lock || last;
      if (warning && warning.state === 'unconfirmed') {
        var readonly = p.lock && p.state === 'readonly' && p.slot === warning.slot &&
          !p.can_trial && !p.can_keep && !p.can_restore && !p.cards && !p.token;
        showNotice(warning, readonly);
        return;
      }
      if (p.lock) {
        if (p.state !== 'readonly' || p.can_trial || p.can_keep || p.can_restore || p.cards) throw Error('试用状态冲突');
        result(p.lock); return;
      }
      if (!p.cards || !p.check || p.check.typed !== true || p.check.idle !== true ||
          (p.state !== 'ready' && p.state !== 'readonly')) return;
      roles = p.cards;
      available = p.cards.slots.filter(function (s) {
        return s.known && (s.nr || s.lte) && s.can_probe === true;
      }).map(function (s) { return s.slot; });
      if (validExternalEnd(last) || (last && known(last) && !last.token && ['restored','conflict'].indexOf(last.state) >= 0 &&
          Object.prototype.hasOwnProperty.call(labels, last.family) && typeof last.detail === 'string')) {
        recent = '上次试用 · ' + card(last.slot) + ' · ' + labels[last.family] + '。' + last.detail;
      }
      if (!available.length && !recent) return;
      chooseCard();
    }
    function chooseCard() {
      box.hidden = false;
      box.innerHTML = title('试用 60 秒') + note(recent) +
        (available.length ? note('选卡查看可用范围，无需定位。读取当前小区需要定位和移动数据。') +
        group(available.map(function (n) {
          var role = n === roles.active ? '当前数据卡' : n === roles.default ? '默认数据卡' : '其他卡';
          return '<button type="button" class="btn sec press radio-probe" id="radio-lock-probe-' + n + '">' +
            card(n) + '<small>' + role + '</small></button>';
        }).join('')) : '');
    }
    function action(name, text, main) { return button('lock-' + name, text, main); }
    function heading(v) { return card(v.slot) + ' · ' + (v.backend === 'qmi' ? '高通' : '系统选网'); }
    function known(v) { return validSlot(v.slot) && (v.backend === 'qmi' || v.backend === 'android'); }
    function validKey(value) { return typeof value === 'string' && /^[a-f0-9]{32}$/.test(value); }
    function validToken(v) { return validKey(v.token); }
    function guidedAction(id, icon, title, hint) {
      return '<button type="button" class="radio-guide press" id="radio-lock-' + id + '">' +
        ico(icon) + '<span>' + title + '<small>' + hint + '</small></span>' + ico('right') + '</button>';
    }
    function checkBands(arr, max) {
      if (!Array.isArray(arr) || arr.some(function (b, i) {
        return !Number.isInteger(b) || b < 1 || b > max || (i && b <= arr[i - 1]);
      })) throw Error('频段列表不完整');
      return arr;
    }
    function invalid() { throw Error('试用状态无法核对，请刷新。'); }
    // Band restrictions and individual channels have different readers.
    // Never build a frequency menu from the hardware or band-only lists.
    function choices(v) {
      var o = v.options, a = v.ranges, t = v.targets, simple = {}, expert = {}, reason = '';
      var qmi = v.backend === 'qmi', measure = v.can_measure === true;
      if (!validToken(v) || !known(v) || (!!o === !!a) ||
          (v.can_measure !== undefined && typeof v.can_measure !== 'boolean') ||
          (v.receipt_only !== undefined && typeof v.receipt_only !== 'boolean') ||
          (measure && (!qmi || !roles || v.slot !== roles.active)) ||
          (v.receipt_only === true && (!measure || !o || o.nr_state !== 'unknown'))) invalid();
      if (qmi) {
        if (!o || ['lte_state','nr_state'].some(function (k) { return ['empty','unknown'].indexOf(o[k]) < 0; }) ||
            ['band_lte','band_sa','band_nsa','lte_cell','nr_cell','lte_full'].some(function (k) { return typeof o[k] !== 'boolean'; })) invalid();
        checkBands(o.lte, 256); checkBands(o.sa, 512); checkBands(o.nsa, 512);
        if (o.band_lte && o.lte.length > 1) simple.lte = o.lte;
        if (o.band_sa && o.sa.length > 1) simple.sa = o.sa;
        if (o.band_nsa && o.nsa.length > 1) simple.nsa = o.nsa;
        if (o.lte_state === 'unknown') reason += '4G 小区状态未知，暂不能试用 4G 频点和 PCI。';
        if (o.nr_state === 'unknown') reason += (simple.sa || simple.nsa ? '5G 频段可选。' : '') +
          (v.receipt_only ? '5G 锁状态未知，不能手填 5G 频点和 PCI。仅可核对当前小区。' :
            '5G 锁状态未知，暂不能试用 5G 频点和 PCI。');
      } else {
        if (!a) invalid();
        checkBands(a.lte, 256); checkBands(a.nr, 512);
        if (a.lte.length > 1) simple.lte = a.lte;
        if (a.nr.length > 1) simple.nr = a.nr;
      }
      if (!t) {
        reason = '请更新后端再试用频点和 PCI。';
      } else {
        var lte = qmi ? o.lte : a.lte, nr = qmi ? o.sa : a.nr;
        if (checkBands(t.lte, 256).some(function (b) { return lte.indexOf(b) < 0; }) ||
            checkBands(t.nr, 512).some(function (b) { return nr.indexOf(b) < 0; })) invalid();
        if (qmi) {
          if (t.lte.length && (!o.lte_cell || o.lte_state !== 'empty') ||
              t.nr.length && (!o.nr_cell || o.nr_state !== 'empty')) invalid();
          t.nr.forEach(function (b) {
            if (!t.scs || !checkBands(t.scs[b], 240).length ||
                t.scs[b].some(function (n) { return [15,30,120,240].indexOf(n) < 0; })) invalid();
          });
          if (t.lte.length) expert.lte_pci = t.lte;
          if (t.nr.length) expert.nr_channel = expert.nr_pci = t.nr;
        } else {
          if (t.lte.length) expert.lte_channel = t.lte;
          if (t.nr.length) expert.nr_channel = t.nr;
        }
      }
      var bands = Object.keys(simple).length, points = Object.keys(expert).length;
      if (!bands && !points && !measure) invalid();
      subscriber = v.slot;
      recent = null;
      offer = { value:v, simple:simple, expert:expert, drafts:{} };
      box.innerHTML = title(heading(v)) + (measure ? '<div id="radio-lock-current" hidden></div>' : '') +
        '<div class="radio-preview radio-editor">' +
        (measure ? guidedAction('serving','radio','读取当前小区','频点与 PCI · 需定位和移动数据') +
          '<div id="radio-lock-serving-info" role="status" class="note"></div>' : '') +
        (bands && points ? '<div class="radio-modes" role="group" aria-label="试用类型">' +
          '<button type="button" id="radio-lock-simple">选频段</button>' +
          '<button type="button" id="radio-lock-expert">' + (qmi ? '频点与 PCI' : '选频点') + '</button></div>' : '') +
        (!qmi ? note(v.detail) : !bands && points ? note('没有可进一步缩小的频段组合。') : '') +
        (qmi && bands && v.can_read_rf === true ?
          '<div class="radio-rf" id="radio-lock-rf"><button type="button" id="radio-lock-observe">' +
          ico('radio') + '查看本次频段<small>只读 · 需定位</small></button>' +
          '<div role="status" id="radio-lock-sample"></div></div>' : '') +
        (bands || points ? '<select class="selbox" id="radio-lock-family" aria-label="试用内容"></select>' +
          '<div id="radio-lock-params"></div><div id="radio-lock-info" role="status" class="note"></div>' : '') +
        group(action('cancel', '返回选卡') + (bands || points ? action('review', '核对选择', true) : '')) +
        note(reason) + (qmi ? '<button id="radio-lock-android" type="button" class="linkish">另查系统选网范围' +
          (roles.slots[v.slot-1].lte ? '<small>可查 4G 单频点 · 仅限搜索范围</small>' : '') + '</button>' : '') +
        '</div><div id="radio-lock-confirmation"></div>';
      if (!bands && !points) return;
      $('#radio-lock-family').onchange = editor;
      category(bands ? 'simple' : 'expert');
    }
    function category(name) {
      var f = offer[name];
      if (offer.families === f || !Object.keys(f).length) return;
      offer.families = f;
      var rf = $('#radio-lock-rf');
      if (rf) {
        rf.hidden = name !== 'simple';
        if (rf.hidden) clearSample();
      }
      ['simple','expert'].forEach(function (k) {
        var el = $('#radio-lock-' + k);
        if (el) el.setAttribute('aria-pressed', String(k === name));
      });
      $('#radio-lock-family').innerHTML = Object.keys(f).map(function (k) {
        return '<option value="' + k + '">' + labels[k] + '</option>';
      }).join('');
      if (name === 'simple' && offer.bandFamily) $('#radio-lock-family').value = offer.bandFamily;
      editor();
    }
    function clearSample() {
      clearTimeout(sampleExpiry);
      var target = box.querySelector('#radio-lock-sample');
      if (target) target.textContent = '';
    }
    // The controller retains the measured channel, SCS and PCI. Keep the
    // short-lived reference out of the DOM and out of all manual drafts.
    function leaveCurrent(message) {
      epoch++; clearInterval(timer); measured = intent = null;
      var panel = $('#radio-lock-current');
      panel.hidden = true; panel.textContent = '';
      $('#radio-lock-confirmation').textContent = '';
      box.querySelector('.radio-editor').hidden = false;
      $('#radio-lock-serving-info').textContent = message;
      if (!message) $('#radio-lock-serving').scrollIntoView({block:'nearest'});
    }
    function currentSample() {
      if (!measured || !offer || document.hidden || env.closed()) return false;
      // Check the deadline again on review and apply. WebView can delay
      // intervals even on a visible page. Never refresh a sample on a timer.
      var elapsed = Date.now() - measured.at;
      var left = measured.seconds - Math.floor(Math.max(elapsed, performance.now() - measured.start) / 1000);
      if (elapsed < 0 || left < 1) {
        leaveCurrent('当前小区读数已过期，尚未试用。请重新读取。');
        return false;
      }
      $('#radio-lock-valid').textContent = '读数剩余 ' + left + ' 秒';
      return true;
    }
    function showCurrent(v) {
      var nr = v.rat === 'nr', o = offer.value;
      if (v.state !== 'measured' || v.backend !== 'qmi' || v.slot !== o.slot ||
          !validKey(v.sample) || v.sample === o.token || (!nr && v.rat !== 'lte') ||
          !Number.isInteger(v.seconds) || v.seconds < 1 || v.seconds > 30 ||
          (v.receipt_only !== undefined && typeof v.receipt_only !== 'boolean') ||
          !!v.receipt_only !== (nr && o.receipt_only === true) ||
          (!v.receipt_only && o.options[v.rat + '_state'] !== 'empty') ||
          Object.keys(v).some(function (key) {
            return ['state','slot','backend','sample','rat','seconds','receipt_only','detail'].indexOf(key) < 0;
          })) invalid();
      measured = { sample:v.sample, rat:v.rat, receiptOnly:!!v.receipt_only,
        seconds:v.seconds, at:Date.now(), start:performance.now() };
      box.querySelector('.radio-editor').hidden = true;
      var panel = $('#radio-lock-current');
      panel.innerHTML = '<div class="radio-current-head"><strong>' + (nr ? '5G NR' : '4G LTE') +
        ' · 当前小区</strong><span id="radio-lock-valid" role="timer"></span></div>' +
        '<div id="radio-lock-target">' + note(v.detail) +
        (nr ? guidedAction('current-channel','layers','核对单频点','仅限制当前频点，允许不同 PCI') : '') +
        guidedAction('current-pci','lock','核对频点 + PCI','同时限制当前频点和 PCI') +
        '<div id="radio-lock-target-info" class="note" role="status"></div>' +
        group(action('manual','返回选择')) + '</div>';
      panel.hidden = false;
      timer = setInterval(currentSample, 1000);
      currentSample();
      panel.scrollIntoView({block:'nearest'});
    }
    function readLock(op) {
      var serving = op === 'serving', ref = offer;
      var target = $(serving ? '#radio-lock-serving-info' : '#radio-lock-sample');
      if (!ref || !target || (serving ? ref.value.can_measure !== true :
          ref.value.can_read_rf !== true || ref.families !== ref.simple)) return;
      var seq = ++epoch;
      clearSample();
      env.begin(false);
      target.textContent = '正在核对权限和所选卡…';
      function current() { return seq === epoch && ref === offer && !document.hidden && !env.closed(); }
      var options = serving ? {maxTime:36,timeout:39000} : {maxTime:25,timeout:28000};
      env.post('lock', {op:op,slot:ref.value.slot,token:ref.value.token}, options).then(function (r) {
        if (!current()) return;
        var v = r && r.lock, sample = v && v.rf, lines = [];
        if (!r || r.ok !== true || !v || typeof v.detail !== 'string') invalid();
        if (serving) { showCurrent(v); return; }
        if (v.state !== 'observed' || v.backend !== 'qmi' || v.slot !== ref.value.slot || v.token || !sample) invalid();
        var lte = checkBands(sample.lte, 256), nr = checkBands(sample.nr, 512);
        if (lte.length) lines.push('4G ' + lte.map(function (b) { return 'B' + b; }).join('、'));
        if (nr.length) lines.push('5G ' + nr.map(function (b) { return 'n' + b; }).join('、'));
        if (!lines.length) invalid();
        target.innerHTML = '<strong>' + lines.join(' · ') + '</strong>' + note(v.detail);
        sampleExpiry = setTimeout(clearSample, 30000);
      }).catch(function (e) {
        if (!current()) return;
        var v = e && e.status === 409 && e.body && e.body.lock;
        if (v && v.state === 'expired') result({state:'conflict',detail:typeof v.detail === 'string' && v.detail || '卡槽、策略或可用时间已变化，请重新选卡。'});
        else if (v && v.state === 'unavailable' && typeof v.detail === 'string') target.textContent = v.detail;
        else if (e && (e.status === 401 || e.status === 403)) result({state:'conflict',detail:'请从已授权的本机管理页重新核对。'});
        else target.textContent = e && e.status === 429 ? '请稍后再查看。' : '本次读数未能核对。';
      }).then(function () { if (!env.closed()) env.end(); });
    }
    function param(name, label, size) {
      return '<label>' + label + '<input id="radio-lock-' + name + '" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="' +
        size + '" autocorrect="off" spellcheck="false" autocomplete="off"></label>';
    }
    function editor() {
      var family = $('#radio-lock-family').value, bands = offer.families[family], html;
      var lte = family.indexOf('lte') === 0, prefix = lte ? 'B' : 'n';
      var nrCell = !lte && offer.value.backend === 'qmi';
      if (family.indexOf('_') < 0) {
        var hint = {lte:'仅调整 4G',sa:'独立组网 · 仅调整 SA',nsa:'依托 4G · 仅调整 NSA',nr:'仅调整 5G'}[family];
        var selected = offer.drafts[family] || [];
        html = '<div class="radio-band-head"><span>' + hint + '</span>' +
          '<button type="button" id="radio-lock-all">全选</button><button type="button" id="radio-lock-clear">重选</button></div>' +
          '<div class="radio-bands" role="group" aria-label="选择要保留的频段，可多选">' + bands.map(function (b) {
            return '<button type="button" aria-pressed="' + (selected.indexOf(b) >= 0) + '">' + prefix + b + '</button>';
          }).join('') + '</div>';
      } else {
        html = '<div class="radio-inputs"><label>频段<select id="radio-lock-band">' + bands.map(function (b) {
          return '<option value="' + b + '">' + prefix + b + '</option>';
        }).join('') + '</select></label>' + param('channel', lte ? '下行 EARFCN' : nrCell ? 'SSB NR-ARFCN' : '下行 NR-ARFCN', 7) +
          (nrCell ? '<label>子载波间隔<select id="radio-lock-scs"></select></label>' : '') +
          (family.indexOf('_pci') >= 0 ? param('pci', 'PCI · 0–' + (lte ? '503' : '1007'), 4) : '') + '</div>' +
          (nrCell ? note('仅填同步信号块的频点，不能用载波中心频点代替。') : '') +
          (lte && offer.value.options && !offer.value.options.lte_full ? note('本机仅读回 16 位，已隐藏无法核对的频段。部分下行频点可能重叠。') : '');
      }
      var params = $('#radio-lock-params');
      params.innerHTML = html;
      params.oninput = params.onchange = describe;
      var band = $('#radio-lock-band');
      if (band) {
        band.onchange = function () {
          // A channel can be valid in more than one band. Never transfer
          // a previous PCI or channel silently to the new target.
          Array.prototype.forEach.call(params.querySelectorAll('input'), function (el) { el.value = ''; });
          if (nrCell) {
            var spacings = offer.value.targets.scs[band.value];
            $('#radio-lock-scs').innerHTML = (spacings.length > 1 ? '<option value="">请选择</option>' : '') +
              spacings.map(function (n) { return '<option value="' + n + '">' + n + ' kHz</option>'; }).join('');
          }
        };
        band.onchange();
      }
      describe();
    }
    function kept() {
      return Array.prototype.map.call(box.querySelectorAll('.radio-bands [aria-pressed="true"]'), function (b) {
        return Number(b.textContent.slice(1));
      });
    }
    function describe() {
      var grid = box.querySelector('.radio-bands'), list = kept(), n = list.length;
      // Save chips per band family only for this offer. Never carry typed
      // channel or PCI values across different manual targets.
      if (grid) {
        offer.bandFamily = $('#radio-lock-family').value;
        offer.drafts[offer.bandFamily] = list;
      }
      var info = $('#radio-lock-info');
      info.classList.remove('radio-attention');
      if (!grid) info.textContent = '仅限本机核对，频点与 PCI 可能透露位置。';
      else if (!n) info.textContent = '点选要保留的频段，可多选。确认前不改网。';
      else if (n === grid.childElementCount) info.textContent = '和原范围相同，请取消不需要的频段。';
      else info.textContent = '将保留 ' + n + ' / ' + grid.childElementCount + ' 个频段，尚未试用。';
    }
    function feedback(message) {
      var info = $('#radio-lock-info');
      info.classList.add('radio-attention');
      info.textContent = message;
      info.scrollIntoView({block:'nearest'});
    }
    function numeric(field, max) {
      var v = $('#radio-lock-' + field).value;
      if (!/^(0|[1-9]\d*)$/.test(v) || Number(v) > max) throw Error('请填写完整的整数参数并检查范围。');
      return Number(v);
    }
    function review() {
      var family = $('#radio-lock-family').value, bands = offer.families[family], qmi = offer.value.backend === 'qmi';
      if (!bands) return;
      var b = { op: 'apply', token: offer.value.token, slot: subscriber, family: family };
      var lte = family.indexOf('lte') === 0, text, prefix = lte ? 'B' : 'n';
      try {
        if (family.indexOf('_') < 0) {
          b.bands = kept();
          if (!b.bands.length || b.bands.length >= bands.length) throw Error('请至少保留一个频段，并排除一个频段。');
          text = '仅保留 ' + b.bands.map(function (n) { return prefix + n; }).join('、');
        } else {
          b.band = numeric('band', lte ? 256 : 512);
          b.channel = numeric('channel', lte ? 262143 : 3279165);
          if (bands.indexOf(b.band) < 0 || !lte && !b.channel) throw Error('请检查频段与频点。');
          text = prefix + b.band + ' · ' + (lte ? 'EARFCN ' : qmi ? 'SSB ' : 'NR-ARFCN ') + b.channel;
          if (qmi && !lte) {
            b.scs = numeric('scs', 240);
            if ([15,30,120,240].indexOf(b.scs) < 0) throw Error('请选择子载波间隔。');
            text += ' · ' + b.scs + ' kHz';
          }
          if (family.indexOf('_pci') >= 0) {
            b.pci = numeric('pci', lte ? 503 : 1007);
            text += ' · PCI ' + b.pci;
          }
        }
      } catch (e) { feedback(e.message); return; }
      if (b.bands) { confirmation(b, text); return; }
      reviewTarget(b, text);
    }
    function reviewCurrent(pci) {
      if (!currentSample() || (!pci && measured.rat !== 'nr')) return;
      reviewTarget({op:'apply', slot:subscriber, token:offer.value.token, sample:measured.sample,
        family:pci ? measured.rat + '_pci' : 'nr_channel'}, pci ? '当前频点 + 当前 PCI' : '仅限当前频点');
    }
    function reviewTarget(b, text) {
      // Validate only on explicit review. A failed check must neither
      // erase the inputs nor consume the offer for a corrected draft.
      env.begin(false);
      var seq = ++epoch, info = $(b.sample ? '#radio-lock-target-info' : '#radio-lock-info');
      info.textContent = '正在核对参数，尚未试用…';
      function current() { return seq === epoch && offer && !document.hidden && !env.closed() && (!b.sample || currentSample()); }
      env.post('lock', Object.assign({}, b, {op:'review'}), {maxTime:8, timeout:11000}).then(function (r) {
        if (!current()) return;
        if (!r || r.ok !== true || !r.lock || r.lock.state !== 'reviewed' ||
            r.lock.slot !== b.slot || r.lock.family !== b.family || r.lock.token || r.lock.sample) invalid();
        if (b.sample) info.textContent = ''; else describe();
        confirmation(b, text);
      }).catch(function (e) {
        if (!current()) return;
        var v = e && e.status === 409 && e.body && e.body.lock;
        if (v && v.state === 'expired') result({state:'conflict',detail:typeof v.detail === 'string' && v.detail || '选择已过期，请重新核对目标卡。'});
        else if (e && (e.status === 401 || e.status === 403)) result({state:'conflict',detail:'请从已授权的本机管理页重新核对。'});
        else {
          var message = v && (v.state === 'invalid' || v.state === 'unavailable') && typeof v.detail === 'string' && v.detail ||
            '参数未能核对，尚未试用。请稍后重试。';
          if (b.sample) leaveCurrent(message); else feedback(message);
        }
      }).then(function () { if (!env.closed()) env.end(); });
    }
    function confirmation(b, text) {
      clearSample();
      intent = b;
      box.querySelector('.radio-editor').hidden = true;
      if (b.sample) $('#radio-lock-target').hidden = true;
      var receipt = b.sample && measured.receiptOnly;
      $('#radio-lock-confirmation').innerHTML = '<div class="radio-intent"><span>' + card(subscriber) + ' · ' + labels[b.family] +
        '</span><strong>' + esc(text) + '</strong></div>' +
        (offer.value.backend === 'android' ? note('只调整系统搜索范围，不能保证实际驻留。') :
          b.family === 'nr_channel' && !b.sample ? note('频段用于核对 SSB，试用只限制频点。') :
          b.bands ? note('仅调整所选制式的频段范围，不切换 4G / 5G。') : '') +
        note('可能短暂断网。请勿通话、换卡、重启或同时调网。约 60 秒后自动尝试还原，失败时请回到这里核对。') +
        (b.family.indexOf('_pci') >= 0 ? note('同一频点的 PCI 可能重复，不能唯一识别基站。') : '') +
        (receipt ? '<div class="radio-caution"><strong>' + ico('warn') + '原锁状态未知</strong>' +
          note('查询原锁仅收到回执。试用可能覆盖已有的 5G 锁，且不能延长。') +
          '<label><input id="radio-lock-accept" type="checkbox" autocomplete="off">' +
          '<span>我确认没有原锁，理解撤销后可能无法验证已解锁。</span></label></div>' : '') +
        group(action('edit', b.sample ? '重选范围' : '修改') + action('apply', '试用 60 秒', true));
      var apply = $('#radio-lock-apply');
      if (receipt) {
        var accept = $('#radio-lock-accept');
        accept.checked = false;
        accept.onchange = function () {
          apply.disabled = !accept.checked;
          apply.setAttribute('aria-disabled', String(!accept.checked));
        };
        accept.onchange();
      }
      apply.scrollIntoView({block:'nearest'});
    }
    function applyIntent() {
      if (!intent.sample) { request(intent); return; }
      if (!currentSample() || intent.sample !== measured.sample) return;
      if (measured.receiptOnly) {
        var consent = $('#radio-lock-accept');
        if (!consent || !consent.checked) return;
        request(Object.assign({}, intent, {accept_unknown:true}));
      } else request(intent);
    }
    function showNotice(v, canClose) {
      reset();
      env.invalidate(false, '请先核对下方提醒。');
      var knownTrial = v.backend === 'qmi' && validSlot(v.slot) && (v.family === 'nr_channel' || v.family === 'nr_pci');
      var detail = typeof v.detail === 'string' && v.detail.trim();
      if (canClose && knownTrial && detail && !v.token && validKey(v.notice)) notice = v.notice;
      box.hidden = false;
      box.innerHTML = title('') + note('上次试用' + (knownTrial ? ' · ' + card(v.slot) + ' · ' + labels[v.family] : '')) +
        '<div id="radio-lock-notice" role="alert" class="radio-caution"><strong>' + ico('warn') +
        '解除状态未确认</strong>' + note(detail || '请在本机核对网络并刷新偏好。') + '</div>' +
        note('关闭提醒前，其他试用、回滚和卸载暂停。关闭提醒不会改动网络，也不能证明已解锁。') +
        '<div role="status" class="note" id="radio-lock-notice-status"></div>' +
        (notice ? group(action('acknowledge','已核对网络，关闭提醒')) : '') +
        group(action('cancel','刷新偏好'));
      box.scrollIntoView({block:'nearest'});
    }
    function acknowledge() {
      if (!notice || env.busy() || document.hidden || env.closed() || hncControlBlocked()) return;
      var seq = ++epoch, id = notice, status = $('#radio-lock-notice-status');
      notice = null;
      env.begin(false);
      $('#radio-lock-acknowledge').hidden = true;
      status.textContent = '正在关闭本机提醒…';
      function live() { return seq === epoch && !document.hidden && !env.closed(); }
      env.post('lock', {op:'acknowledge',notice:id}, {maxTime:8,timeout:11000}).then(function (r) {
        if (!live()) return;
        var v = r && r.lock;
        if (!v || r.ok !== true || v.state !== 'idle' || v.notice || v.token ||
            typeof v.detail !== 'string' || !v.detail.trim()) invalid();
        reset();
        env.invalidate(false, v.detail);
        $('#radio-pref').parentNode.scrollIntoView({block:'nearest'});
      }).catch(function () {
        if (live()) status.textContent = '无法确认提醒是否已关闭，请刷新偏好。';
      }).then(function () { if (!env.closed()) env.end(); });
    }
    // Only the controller can determine whether its recovery attempts
    // are exhausted. A normal restore ticket never authorizes this exit.
    function isExternalRecovery(v) {
      return v && v.state === 'recovering' && v.backend === 'qmi' && validSlot(v.slot) &&
        v.receipt_only === true && (v.family === 'nr_pci' || v.family === 'nr_channel') &&
        validToken(v) && !v.can_extend && !v.notice && !v.sample;
    }
    function canRecheckExternal(v) {
      return isExternalRecovery(v) && v.can_recheck_external === true && !v.external_review;
    }
    function canFinishExternal(v) {
      return isExternalRecovery(v) && !v.can_recheck_external && validKey(v.external_review) && v.external_review !== v.token;
    }
    function externalControls() {
      box.insertAdjacentHTML('beforeend', '<details class="radio-lock" id="radio-lock-external">' +
        '<summary>我已通过其他方式恢复</summary>' +
        '<div class="radio-caution"><strong>' + ico('warn') + '仅停止本机恢复</strong>' +
        note('未确认时请保留记录，停止后不再重试。') +
        '<label><input id="radio-lock-external-check" type="checkbox" autocomplete="off">' +
        '<span>我已用厂商工具独立确认此卡已恢复，理解停止恢复不能解锁。</span></label></div>' +
        group(action('finish-external','停止本机恢复')) + '</details>');
      var section = $('#radio-lock-external'), check = $('#radio-lock-external-check');
      var finish = $('#radio-lock-finish-external');
      function sync() {
        if (!section.open) check.checked = false;
        finish.disabled = !check.checked || env.busy();
        finish.setAttribute('aria-disabled', String(!check.checked));
      }
      check.checked = false;
      check.onchange = section.ontoggle = sync;
      sync();
    }
    // 停止本机恢复只记录结果，不代表已解锁。结束回执和后续读回均不应携带操作凭据。
    function validExternalEnd(v) {
      return v && v.state === 'ended_external' && v.backend === 'qmi' && validSlot(v.slot) &&
        (v.family === 'nr_channel' || v.family === 'nr_pci') && typeof v.detail === 'string' && v.detail.trim() &&
        Object.keys(v).every(function (key) {
          return ['state','backend','slot','family','detail'].indexOf(key) >= 0;
        });
    }
    function finishExternal() {
      var prior = active, section = $('#radio-lock-external'), check = $('#radio-lock-external-check');
      if (!canFinishExternal(prior) || !section || !section.open || !check || !check.checked ||
          env.busy() || env.closed() || document.hidden || hncControlBlocked()) return;
      reset();
      var seq = epoch;
      env.begin(false);
      env.invalidate(false, '请刷新偏好核对本机恢复状态。');
      box.hidden = false;
      box.innerHTML = title('') + '<div class="note" role="status">正在核对本机恢复记录…</div>';
      $('#radio-pref').parentNode.scrollIntoView({block:'nearest'});
      function live() { return seq === epoch && !document.hidden && !env.closed(); }
      env.post('lock', {op:'finish_external',token:prior.external_review}, {maxTime:36,timeout:39000}).then(function (r) {
        if (!live()) return;
        var v = r && r.lock;
        if (!validExternalEnd(v) || r.ok !== true || v.slot !== prior.slot || v.family !== prior.family) invalid();
        reset();
        env.invalidate(false, v.detail);
      }).catch(function (e) {
        if (!live()) return;
        var v = e && e.status === 409 && e.body && e.body.lock;
        // A refusal can refresh the ordinary restore ticket. Never reuse
        // the extra challenge or offer it again without an explicit read.
        if (v && v.state === 'recovering' && v.slot === prior.slot && v.family === prior.family &&
            v.backend === 'qmi' && validToken(v) && typeof v.detail === 'string') {
          result(Object.assign({}, v, {external_review:null, detail:'本机恢复尚未停止。' + v.detail}));
        } else {
          reset();
          env.invalidate(false, '无法确认本机恢复是否已停止，请刷新偏好核对。');
        }
      }).then(function () { if (!env.closed()) env.end(); });
    }
    function result(v, stateRead) {
      clearTimeout(sampleExpiry); clearInterval(timer); measured = active = offer = intent = null;
      if (v && v.state === 'unconfirmed') { showNotice(v, true); return; }
      if (!v || typeof v.detail !== 'string') invalid();
      box.hidden = false;
      if (v.state === 'ready') { choices(v); box.scrollIntoView({block:'nearest'}); return; }
      if (v.state === 'trial' || v.state === 'recovering') {
        if (!known(v) || !validToken(v) || !Object.prototype.hasOwnProperty.call(labels,v.family) ||
            (v.state === 'trial' && (!Number.isInteger(v.seconds) || v.seconds < 1 || v.seconds > 1800))) invalid();
        active = v;
        env.invalidate(true);
        box.innerHTML = title(heading(v)) + '<strong>' + labels[v.family] + '</strong>' + note(v.detail) +
          (v.service_match === true ? note('后续仍可能切换小区。') : '') +
          '<div class="note" id="radio-lock-left" role="status"></div>' +
          group((v.state === 'trial' && v.can_extend === true && !v.receipt_only ? action('extend','延至 30 分钟') :
              canRecheckExternal(v) ? action('recheck-external','只读复核') : action('state','刷新记录')) +
            action('restore','立即恢复',true));
        if (canFinishExternal(v)) externalControls();
        if (v.state === 'trial') {
          var end = Date.now() + v.seconds * 1000;
          function tick() {
            if (active !== v || document.hidden) return;
            var n = Math.ceil((end - Date.now()) / 1000);
            $('#radio-lock-left').textContent = n > 0 ? '原定约 ' + (n > 90 ? Math.ceil(n / 60) + ' 分钟' : n + ' 秒') + '后尝试恢复' : '正在核对恢复结果…';
            if (n <= 0 && !env.busy()) { clearInterval(timer); request({op:'state'}); }
          }
          timer = setInterval(tick, 1000); tick();
        }
        return;
      }
      if (v.token || (['idle','unavailable','conflict','restored'].indexOf(v.state)<0 &&
          !(stateRead && validExternalEnd(v)))) invalid();
      var canSwitch = v.state === 'unavailable' && v.backend === 'qmi' && validSlot(v.slot);
      if (canSwitch) subscriber = v.slot;
      box.innerHTML = title(known(v) ? heading(v) : '') + note(v.detail || '当前没有待恢复的试用。') +
        group((canSwitch ? action('android','系统选网') : '') + action('cancel','返回选卡')) +
        (canSwitch && roles && roles.slots[v.slot-1].lte ? note('可另查 4G 单频点。系统选网仅限制搜索范围，不能保证驻留。') : '');
    }
    function request(body) {
      if (env.busy() || document.hidden || hncControlBlocked()) return;
      var seq = ++epoch, op = body.op;
      var write = op === 'apply' || op === 'extend' || op === 'restore';
      measured = active = offer = intent = null;
      clearTimeout(sampleExpiry); clearInterval(timer);
      env.begin(write);
      if (write) { available = []; env.invalidate(false); }
      box.hidden = false;
      box.innerHTML = title('') + '<div class="note" role="status">' +
        (op === 'probe' ? '正在核对卡槽和可用范围…' : op === 'restore' ? '正在核对原卡和原策略…' : '正在核对网络设置…') + '</div>';
      function live() { return seq === epoch && !document.hidden && !env.closed(); }
      function failure(e) {
        if (!live()) return;
        if (e && e.status === 409 && e.body && e.body.lock && ['recovering','conflict','restored','trial','unconfirmed'].indexOf(e.body.lock.state) >= 0) {
          try { result(e.body.lock); return; } catch (_) {}
        }
        var msg = write ? '未能核对操作结果。请核对本机试用状态，勿重复写入。' : '未能读取当前状态，请稍后再试。';
        if (e && e.status === 401) msg = '本机授权已失效。请重新打开管理页，核对试用状态。';
        else if (e && e.status === 403) msg = '仅限热点手机本机。';
        else if (e && e.status === 429) msg = '刚刚核对过此通道，请稍后再试。';
        else if (e && e.status === 409) msg = '状态已变化或有其他任务进行中，请重新核对。';
        box.innerHTML = title('') + note((refused ? refused + '。' : '') + msg) +
          group((op === 'probe' ? '' : action('state','核对试用')) + action('cancel','返回选卡'));
      }
      // If the monitor owns the controller, recover the current countdown.
      // Never replay a restore or extension, even after a definite refusal.
      var refused = '';
      env.post('lock', body, {maxTime:36,timeout:39000}).catch(function (e) {
        if (!live() || (op !== 'restore' && op !== 'extend') || !isRadioBusy(e)) throw e;
        refused = op === 'restore' ? '手动恢复未执行' : '延长未执行';
        return env.post('lock', {op:'state'}, {maxTime:8,timeout:11000});
      }).then(function (r) {
        if (!live()) return;
        if (!r || r.ok !== true || !r.lock ||
            op === 'probe' && r.lock.state === 'ready' && (r.lock.slot !== body.slot || body.backend && body.backend !== r.lock.backend) ||
            op === 'apply' && (r.lock.slot !== body.slot || r.lock.family !== body.family || r.lock.state !== 'trial') ||
            op === 'apply' && body.sample && (r.lock.backend !== 'qmi' || r.lock.service_match !== true ||
              !!r.lock.receipt_only !== !!body.accept_unknown || r.lock.seconds > 60) ||
            op === 'recheck_external' && (!canFinishExternal(r.lock) || r.lock.token !== body.token) ||
            op === 'restore' && !refused && r.lock.state !== 'restored') invalid();
        if (refused) {
          if (typeof r.lock.detail !== 'string' || r.lock.state === 'ready' ||
              (r.lock.state === 'ended_external' && !validExternalEnd(r.lock))) invalid();
          result(Object.assign({}, r.lock, {detail:'刚才正在核对，' + refused + '。' + r.lock.detail}), true);
        } else result(r.lock, op === 'state');
      }).catch(failure).then(function () { if (!env.closed()) env.end(); });
    }
    function click(b, trusted) {
      if (b.disabled || b.closest('[hidden]')) return;
      var op = b.id.slice('radio-lock-'.length);
      if (b.parentNode.classList.contains('radio-bands')) {
        var selected = b.getAttribute('aria-pressed') === 'true';
        if (selected && kept().length <= 1) { feedback('请至少保留一个频段。也可点「重选」。'); return; }
        b.setAttribute('aria-pressed', String(!selected)); describe();
      } else if (op === 'acknowledge' && trusted) {
        acknowledge();
      } else if (op === 'finish-external' && trusted && b.getAttribute('aria-disabled') === 'false') {
        finishExternal();
      } else if (op === 'observe' || op === 'serving') {
        readLock(op);
      } else if (op === 'current-channel' || op === 'current-pci') {
        reviewCurrent(op === 'current-pci');
      } else if (op === 'manual' && measured) {
        leaveCurrent('');
      } else if (offer && (op === 'simple' || op === 'expert')) {
        category(op);
      } else if (offer && (op === 'all' || op === 'clear')) {
        Array.prototype.forEach.call(box.querySelectorAll('.radio-bands button'), function (el) {
          el.setAttribute('aria-pressed', String(op === 'all'));
        });
        describe();
      } else if (op === 'probe-1' || op === 'probe-2') {
        var n = op === 'probe-1' ? 1 : 2;
        if (available.indexOf(n) >= 0) request({op:'probe',slot:n});
      } else if (op === 'cancel') {
        clearTimeout(sampleExpiry); clearInterval(timer);
        measured = active = offer = intent = null;
        if (available.length) chooseCard(); else env.refresh();
      } else if (op === 'android') {
        if (validSlot(subscriber)) request({op:'probe',backend:'android',slot:subscriber});
      } else if (op === 'review' && offer) review();
      else if (op === 'edit' && intent) {
        intent = null; $('#radio-lock-confirmation').textContent = '';
        if (measured) {
          if (!currentSample()) return;
          $('#radio-lock-target').hidden = false;
          $('#radio-lock-current').scrollIntoView({block:'nearest'});
        } else {
          box.querySelector('.radio-editor').hidden = false;
          $('#radio-lock-review').scrollIntoView({block:'nearest'});
        }
      } else if (op === 'apply' && intent) applyIntent();
      else if (op === 'state') request({op:'state'});
      else if (op === 'recheck-external' && canRecheckExternal(active)) request({op:'recheck_external',token:active.token});
      else if ((op === 'restore' || op === 'extend') && active) request({op:op,token:active.token});
    }
    return { reset:reset, fromPreference:controls, click: click };
  }


  window.HNCRadio = function () {
    var closed = false, pending = '', preference = null, choice = null, timer, deadline;
    var survey = null, cancelRead;
    // The independent restore timer may have the controller mutex when
    // the countdown reaches zero. Only retry a classified busy state read.
    function post(kind, body, options) {
      var pauses = [500, 1500, 3000, 5000], seq = readEpoch;
      function live() { return !closed && seq === readEpoch && !document.hidden && !hncControlBlocked(); }
      function once() {
        return api.post('/api/radio/' + kind, body, options).catch(function (e) {
          if (body.op !== 'state' || !live() || !pauses.length || !isRadioBusy(e)) throw e;
          return new Promise(function (resolve, reject) {
            var handle = setTimeout(function () {
              cancelRead = null;
              if (live()) resolve(once()); else reject(e);
            }, pauses.shift());
            cancelRead = function () { clearTimeout(handle); cancelRead = null; reject(e); };
          });
        });
      }
      return once();
    }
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
    function clear() { clearInterval(timer); pending = ''; choice = preference = null; if (check) check.hidden = true; if (settings) settings.hidden = true; }
    sheet('<h3>蜂窝网络</h3><div class="sub">仅限本机 · 小区参数可能透露位置，请勿公开截图。</div>' +
      '<div id="radio-panel">' +
      '<section class="tool-block"><h4>4G / 5G 偏好</h4><div id="radio-pref"></div>' +
      group(button('state', '刷新偏好') + button('check', '核对双卡偏好') +
        '<button type="button" id="radio-settings" class="btn press sec" hidden>系统设置</button>') +
      '<div id="radio-prompt"></div></section>' +
      '<section class="tool-block" id="radio-limits" hidden></section>' +
      '<section class="tool-block"><h4>小区与信号</h4>' +
      '<details class="radio-lock"><summary>频段 · 频点 · PCI 诊断 <span class="badge b-gray">只读</span></summary>' +
      note('此处仅作诊断。锁频段、锁频点和锁 PCI 的试用选项取决于本机核对结果。') +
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
      if (cancelRead) cancelRead();
      document.removeEventListener('visibilitychange', visibility);
      window.removeEventListener('pagehide', hidePage);
      if (limits) limits.reset();
      cancelSurvey(); clear(); forgetComparison();
      if (root) root.textContent = '';
    } });
    var root = $('#radio-panel'), status = $('#radio-status'), pref = $('#radio-pref'), prompt = $('#radio-prompt');
    var observed = $('#radio-observation'), measured = $('#radio-latency'), check = $('#radio-check'), sampleSlot;
    var scanPrompt = $('#radio-scan-prompt'), caps = $('#radio-caps'), readEpoch = 0;
    var cellsAction = $('#radio-cells-action');
    var limitBox = $('#radio-limits'), settings = $('#radio-settings');
    var limits = lockPanel(limitBox, {
      post: post,
      busy: function () { return root.getAttribute('aria-busy') === 'true'; },
      closed: function () { return closed; },
      begin: function () {
        status.textContent = ''; prompt.textContent = ''; scanPrompt.textContent = '';
        pending = ''; choice = null; busy(true);
      },
      invalidate: function (trial, message) {
        clear(); clearSamples(); forgetComparison();
        pref.textContent = message || (trial ? '下方试用结束后可调整 5G。点「刷新偏好」核对试用状态。' : '请刷新偏好后再调整 5G。');
      },
      end: function () { busy(false); },
      refresh: function () { send('state'); }
    });
    function hidePage() {
      readEpoch++;
      if (cancelRead) cancelRead();
      if (!limitBox.hidden && !preference) pref.textContent = '请点「刷新偏好」查看试用和恢复状态。';
      limits.reset(); cancelSurvey();
      caps.textContent = ''; cellsAction.hidden = true;
      scanPrompt.textContent = '';
      pending = ''; choice = null; prompt.textContent = '';
      // 后台期间试用可能已提前恢复，返回后只能从新读数取得操作入口。
      if (preference && (preference.cards || preference.per_card)) {
        clear(); pref.textContent = '返回后请刷新偏好，再核对卡槽与试用状态。';
      }
    }
    function visibility() {
      if (document.hidden) hidePage();
    }
    document.addEventListener('visibilitychange', visibility);
    window.addEventListener('pagehide', hidePage);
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
          clear(); limits.reset(); forgetComparison();
          pref.textContent = '上网卡已变化，请刷新偏好。';
        }
      }
      target.innerHTML = html;
    }
    $('#radio-back').onclick = signalSheet;
    function busy(on) {
      root.setAttribute('aria-busy', String(on));
      Array.prototype.forEach.call(root.querySelectorAll('button,select,input'), function (b) {
        b.disabled = on || b.getAttribute('aria-disabled') === 'true';
      });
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
      if (p.lock || p.recent_lock && p.recent_lock.state === 'unconfirmed') {
        if (p.lock && p.lock.state !== 'unconfirmed' && p.slot !== p.lock.slot &&
            !(p.lock.state === 'conflict' && !p.lock.slot && !p.lock.token)) throw Error('恢复卡槽未确认');
        limits.fromPreference(p); return;
      }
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
      settings.hidden = !(p.can_settings === true && !(op === 'settings' && comparison));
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
      limits.fromPreference(p);
      if (p.state === 'trial' && p.seconds > 0) {
        var counter = document.createElement('div');
        counter.className = 'note'; pref.appendChild(counter);
        deadline = Date.now() + p.seconds * 1000;
        function tick() {
          var n = Math.ceil((deadline - Date.now()) / 1000);
          if (n > 0) { counter.textContent = '原定约 ' + n + ' 秒后尝试恢复'; return; }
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
        limits.reset(op === 'state');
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
      var options = { maxTime: seconds, timeout: (seconds + 3) * 1000 }, refused = '';
      post(kind, body, options).catch(function (e) {
        if (closed || epoch !== readEpoch || document.hidden || hncControlBlocked() ||
            (op !== 'keep' && op !== 'restore') || !isRadioBusy(e)) throw e;
        refused = op === 'restore' ? '刚才正在核对，手动恢复未执行。' : '刚才正在核对，保留未执行。';
        return post('preference', {op:'state'}, options);
      }).then(function (r) {
        if (closed) return;
        // 测量过程中试用到期，迟到的回执不能覆盖恢复提示。
        if ((read || op === 'state' || refused) && (epoch !== readEpoch || document.hidden)) { status.textContent = '页面已离开，请重新核对。'; return; }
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
          if ((document.hidden || epoch !== readEpoch) &&
              (r.preference && (r.preference.cards || r.preference.per_card || r.preference.lock) ||
               previous && (previous.cards || previous.per_card))) {
            status.textContent = '已离开页面，请刷新核对卡槽。'; return;
          }
          showPreference(r.preference, refused ? 'state' : op);
          if (!preference || !preference.known || sampleSlot !== preference.slot ||
              (previous && previous.nr_allowed !== preference.nr_allowed)) clearSamples();
        }
        status.textContent = refused;
      }).catch(function (e) {
        if (closed) return;
        if (!read || e.status === 403) { clearSamples(); forgetComparison(); }
        status.textContent = refused + (e.status === 403 ? '仅限热点手机本机。' : errText(e)) +
          (!read ? ' 请刷新偏好核对当前状态。' : '');
      }).then(function () { if (!closed) busy(false); });
    }
    var actions = { disable_nr: '关闭 5G', allow_nr: '允许 5G', verify_nr: '验证关闭 5G', restore: '恢复原设置', keep: '保留偏好' };
    root.onclick = function (event) {
      var b = event.target.closest('button');
      if (!closed && b && b.id === 'radio-stop') { cancelSurvey(); return; }
      if (!b || closed || hncControlBlocked() || root.getAttribute('aria-busy') === 'true') return;
      if (limitBox.contains(b)) { if (!document.hidden) limits.click(b, event.isTrusted); return; }
      var op = b.id.slice(6);
      if (op === 'start-scan' && pending === 'scan') { startSurvey('scan'); return; }
      scanPrompt.textContent = '';
      if (op === 'confirm') { if (pending) send(pending); return; }
      pending = ''; choice = null; prompt.textContent = '';
      if (op === 'cancel') return;
      if ((op === 'try-1' || op === 'try-2') && preference && preference.cards) {
        var v = preference.cards.slots[op === 'try-1' ? 0 : 1];
        if (!v.token || document.hidden) return;
        // Switching to USER consent discards the draft for the previous card.
        limits.fromPreference(preference);
        choice = v;
        pending = v.nr ? 'disable_nr' : 'allow_nr';
        prompt.innerHTML = '<strong>' + card(v.slot) + ' · ' + (v.nr ? '试用 4G' : '允许 5G') + '</strong>' +
          note(trialImpact(pending) +
            '可能短暂断网。60 秒内未保留将自动尝试恢复，请勿换卡或同时修改设置。') +
          group(button('cancel', '取消') + button('confirm', '确认试用', true));
        $('#radio-confirm').scrollIntoView({ block: 'nearest' });
        return;
      }
      if (op === 'refresh') startSurvey(op);
      else if (op === 'scan') {
        if (preference && preference.cards) limits.fromPreference(preference);
        pending = 'scan';
        scanPrompt.innerHTML = note('按请求时的上网卡发起 4G 和 5G 搜索，可能短暂影响联网。约 15 秒后请求停止。需要开启系统定位，结果仅供本机查看，不会切换网络。') +
          group(button('cancel', '取消') + button('start-scan', '确认搜索', true));
        $('#radio-start-scan').scrollIntoView({ block: 'nearest' });
      } else if (actions[op] && preference) {
        pending = op;
        prompt.innerHTML = note(card(preference.slot) + ' · ' + actions[op] +
          (op === 'verify_nr' ? '可能短暂断网。30 秒后尝试恢复原偏好，无法保留。' :
            op === 'keep' ? '后不再自动恢复。' : op === 'restore' ? '可能短暂断网。' :
              '。' + trialImpact(op) + '可能使热点短暂断网，60 秒内未保留将尝试恢复。')) +
          group(button('cancel', '取消') + button('confirm', '确认' + actions[op], true));
        $('#radio-confirm').scrollIntoView({ block: 'nearest' });
      } else if (['assess', 'quality', 'state', 'settings', 'check', 'capabilities', 'modem'].indexOf(op) >= 0) send(op);
    };
    send('state');
  };
})();
