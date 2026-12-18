/* HNC · Liquid layout. List order, permissions and network actions still
   belong to their original routes. Only the arrangement is a preference. */
'use strict';
var lastFocusMode = liquidLayout();
function refreshLiquidLayout() {
  var next = liquidLayout();
  if (lastFocusMode === next) return;
  lastFocusMode = next;
  syncFocusSearch();
  // Keep the live views and their scroll positions. Offscreen views update
  // on next entry, not five network/controllers at once during the switch.
  $$('.page').forEach(function (page) {
    page._rebuildLayout = !!page.firstElementChild;
  });
  var current = $('#p-' + S.page);
  if (current && current._rebuildLayout && typeof RENDER !== 'undefined' && RENDER[S.page]) {
    current._rebuildLayout = false;
    RENDER[S.page](false);
    navSync();
  }
  if (typeof HNCOptics !== 'undefined') HNCOptics.rebind(true);
  if (typeof scheduleWpSceneSync === 'function') scheduleWpSceneSync();
}
function setLgLayout(value) {
  var layout = value === 'focus' || value === 'fusion' ? value : 'standard';
  var root = document.documentElement;
  if (root.dataset.layout === layout) return;
  root.dataset.layout = layout;
  if (!window.__HNC_MOCK_PREVIEW__) LS.set('hnc6.lg_layout', layout);
  refreshLiquidLayout();
  syncLookPicker();
  haptic(6);
}

var rosterSearching = false;
var rosterFilterDraft = null;
function syncFocusSearch() {
  var enabled = focusLayout() && S.page === 'devices';
  var button = $('#device-finder'), track = $('#tabbar');
  if (track) track.toggleAttribute('data-has-search', enabled);
  if (button) {
    button.disabled = !enabled;
    button.setAttribute('aria-hidden', String(!enabled));
    button.setAttribute('aria-expanded', String(!!(rosterSearching || S.q)));
  }
}
function focusDeviceControls(on) {
  var active = rosterSearching || !!S.q;
  var fusion = fusionLayout();
  // Only the frequent filters stay on the surface. All six predicates
  // remain available in the picker, including their current live counts.
  var quick = fusion ? '<div class="quick-pills fusion-views" id="qpill-bar" role="group" aria-label="快捷筛选设备"></div>' : '';
  var batch = fusion ? '<button id="roster-batch" type="button" class="press" data-act="batch" aria-pressed="' +
    !!S.batch + '" aria-label="' + (S.batch ? '退出批量选择' : '批量选择') + '">' +
    (S.batch ? '退出' : '批量') + '</button>' : '';
  var search = '<div id="roster-search" class="roster-search"' + (active ? '' : ' hidden') + '>' +
    '<label>' + ico('search') + '<input id="q" type="search" inputmode="search" enterkeyhint="search" aria-label="搜索设备、IP、MAC" placeholder="名称、IP 或 MAC" autocomplete="off" value="' + esc(S.q) + '"></label>' +
    '<button type="button" data-focus-command="cancel-search">取消</button></div>';
  return '<div class="roster-head"><div class="roster-title">' +
    '<h2>设备' + (fusion ? '列表' : '') + '<span class="num" id="roster-count"' + (fusion ? ' hidden' : '') + '></span></h2>' +
    '<button type="button" id="roster-options" class="press" data-focus-command="filter" aria-haspopup="dialog" aria-label="筛选设备">' +
       '<span></span><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M3 6.5h18m-15 5.5h12m-9 5.5h6"/></svg>' +
    '</button>' + batch +
    '<button type="button" class="press" id="roster-more" data-focus-command="tools" aria-haspopup="dialog" aria-label="设备操作">' +
    '<svg width="23" height="23" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5.5" cy="12" r="1.85"/><circle cx="12" cy="12" r="1.85"/><circle cx="18.5" cy="12" r="1.85"/></svg>' +
    '</button></div>' + search + quick + '<div class="device-tally" aria-live="polite"><span id="list-on">' + on + '</span> 在线 · <span id="list-count">' + devListCount() + '</span></div></div>';
}
function focusRosterEmpty(message, label, action) {
  return '<div class="empty roster-clear">' + ico('search') + message +
    '<button type="button" class="press" data-focus-command="' + action + '">' + label + '</button></div>';
}
function paintFocusRoster() {
  var trigger = $('#roster-options'), count = $('#roster-count');
  if (!trigger || !count) return;
  var filter = FILTERS.find(function (f) { return f[0] === S.filter; }) || FILTERS[0];
  var view = DEVICE_VIEWS.find(function (f) { return f[0] === S.qpill; }) || DEVICE_VIEWS[0];
  var scope = {recent:'近 7 天',online_only:'在线',offline_rules:'离线规则',all:'全部'}[filter[0]];
  var fusion = fusionLayout();
  var text = fusion ? scope : view[0] === 'all' ? filter[1] : (scope === view[1] ? scope : scope + ' · ' + view[1]);
  setReading($('span', trigger), text);
  trigger.classList.toggle('has-filter', filter[0] !== 'recent' || (!fusion && view[0] !== 'all'));
  trigger.setAttribute('aria-label', '筛选设备，' + filter[2] + '，' + view[1]);
  var list = visibleDevs();
  setReading(count, S.devLoaded ? String(list.length) : '—');
  if (S.batch) {
    var hidden = Object.keys(S.picked).length - list.filter(function (d) { return S.picked[d.mac]; }).length;
    setReading($('#picked-hidden'), hidden > 0 ? '（含未显示 ' + hidden + ' 台）' : '');
  }
  // Keep the draft selection independent of the live list, but update
  // its counts when a device joins or leaves while the sheet is open.
  if (rosterFilterDraft) syncRosterFilters(true);
  syncFocusSearch();
}
function showRosterSearch(open) {
  var page = $('#p-devices'), roster = $('.focus-roster', page);
  var box = $('#roster-search'), field = $('#q', box);
  if (!roster || !box || !field) return;
  rosterSearching = open;
  var change = box.hidden === open;
  if (!open) {
    S.q = field.value = '';
    field.blur();
    box.hidden = true;
    renderDevList(false);
    // The editing viewport releases .ime-open on the next frame. A
    // visibility:hidden finder cannot receive focus in the click handler.
    var search = $('#device-finder'), previous = document.activeElement;
    if (search) requestAnimationFrame(function () {
      if (!rosterSearching && !search.disabled && !SM.open &&
          (document.activeElement === previous || document.activeElement === document.body)) {
        search.focus({preventScroll:true});
      }
    });
  } else {
    box.hidden = false;
    // Call focus inside this click so mobile keyboards may open. The
    // list has its own scroll port, independent of the bottom control.
    field.focus({preventScroll:true});
    var y = page.scrollTop + roster.getBoundingClientRect().top - page.getBoundingClientRect().top - 14;
    page.scrollTo({top:Math.max(0,y),behavior:motionOn() ? 'smooth' : 'auto'});
    if (change && motionOn()) anim(box,[
      {transform:'translateY(-9px)',opacity:.35},
      {transform:'translateY(1px)',opacity:1,offset:.72},
      {transform:'translateY(0)',opacity:1}
    ],{duration:260,easing:'cubic-bezier(.25,.81,.21,1)'});
  }
  syncFocusSearch();
}
function rosterPanelHead(title, back) {
  return '<div class="roster-panel-title">' +
    (back ? '<button type="button" data-focus-command="tools" aria-label="返回设备操作" class="press roster-back">' + ico('right') + '</button>' : '') +
    '<h3>' + title + '</h3><button type="button" class="press" data-close aria-label="关闭">' + ico('x') + '</button></div>';
}
function rosterMenu(maintenance, trigger) {
  var tools = deviceToolRows();
  var batch = fusionLayout() ? '' : '<button type="button" class="row" data-act="batch">' + gi('blue','box') +
    '<span class="tx"><span class="t">' + (S.batch ? '退出批量选择' : '批量选择') + '</span></span>' + ico('right') + '</button>';
  var more = '<button type="button" class="row" data-focus-command="maintenance">' + gi('gray','tool') +
    '<span class="tx"><span class="t">维护与清理</span></span>' + ico('right') + '</button>';
  var group = function (rows) { return '<div class="rows">' + rows + '</div>'; };
  var html = maintenance
    ? rosterPanelHead('维护与清理', true) + group(tools.rules + tools.offline) + group(tools.release)
    : rosterPanelHead('设备操作') + group(batch + tools.tpl + tools.refresh) +
      group(tools.whitelist + tools.hotspot + tools.health) + group(more);
  sheet('<div class="focus-action-list">' + html + '</div>', {kind:'roster-actions', trigger:trigger});
}
function rosterFilters(trigger) {
  rosterFilterDraft = { filter:S.filter, view:S.qpill || 'all' };
  var radios = FILTERS.map(function (f) {
    return '<button type="button" data-focus-command="time" data-choice="' + f[0] + '" aria-label="' + esc(f[2]) + '">' + f[1] + ico('check') + '</button>';
  }).join('');
  var states = DEVICE_VIEWS.map(function (v) {
    return '<button type="button" data-focus-command="state" data-choice="' + v[0] + '">' + v[1] + '<b class="num"></b></button>';
  }).join('');
  sheet('<div class="roster-filter">' + rosterPanelHead('筛选设备') +
    '<h4>显示范围</h4><div class="roster-when" role="group" aria-label="显示范围">' + radios + '</div>' +
    '<h4>设备状态</h4><div class="roster-states" role="group" aria-label="设备状态">' + states + '</div>' +
    '<div class="roster-filter-buttons"><button type="button" class="btn sec press" data-focus-command="reset">重置</button>' +
    '<button type="button" class="btn pri press" data-focus-command="apply"></button></div></div>',
    { kind:'roster-filter', trigger:trigger, onClose:function () { rosterFilterDraft = null; } });
  syncRosterFilters();
}
function syncRosterFilters(countsOnly) {
  var draft = rosterFilterDraft, panel = $('#sheet .roster-filter');
  if (!draft || !panel) return;
  var groups = deviceViewCounts(draft.filter);
  if (!countsOnly) $$('[data-focus-command=time]', panel).forEach(function (el) {
    el.setAttribute('aria-pressed', String(draft.filter === el.dataset.choice));
  });
  $$('[data-focus-command=state]', panel).forEach(function (el, index) {
    var selected = draft.view === el.dataset.choice;
    if (!countsOnly) el.setAttribute('aria-pressed', String(selected));
    setReading($('b',el), String(groups[index][2]));
    if (selected) setReading($('[data-focus-command=apply]',panel), '显示 ' + groups[index][2] + ' 台设备');
  });
}
function handleFocusCommand(target) {
  var command = target.closest('[data-focus-command]');
  if (!command) {
    // Actions that open another dialog replace the current sheet in place.
    // Others dismiss it before the original handler receives the same event.
    if (target.closest('[data-act=batch],[data-act=refresh],[data-act=cfg-retry]')) closeSheet(0);
    return false;
  }
  var key = command.dataset.focusCommand;
  if (key === 'search' || key === 'cancel-search') showRosterSearch(key === 'search');
  else if (key === 'show-all') {
    S.filter = 'all'; S.qpill = 'all';
    LS.set('hnc_device_filter', S.filter);
    listFreezeUntil = 0;
    renderDevList(false);
    $('#roster-options').focus({preventScroll:true});
  }
  else if (key === 'tools' || key === 'maintenance') rosterMenu(key === 'maintenance', command);
  else if (key === 'filter') rosterFilters(command);
  else if (rosterFilterDraft) {
    var draft = rosterFilterDraft;
    if (key === 'apply') {
      S.filter = draft.filter; S.qpill = draft.view;
      LS.set('hnc_device_filter', S.filter);
      listFreezeUntil = 0;
      closeSheet(0);
      renderDevList(false);
    } else {
      if (key === 'time') draft.filter = command.dataset.choice;
      if (key === 'state') draft.view = command.dataset.choice;
      if (key === 'reset') { draft.filter = 'recent'; draft.view = 'all'; }
      syncRosterFilters();
    }
  }
  return true;
}

document.addEventListener('keydown', function (event) {
  if (event.target.id !== 'q' || !focusLayout() || event.isComposing || event.keyCode === 229) return;
  if (event.key === 'Enter') {
    event.preventDefault();
    event.target.blur();
  } else if (event.key === 'Escape' && !event.target.value) {
    event.preventDefault();
    event.stopImmediatePropagation();
    showRosterSearch(false);
  }
}, true);
