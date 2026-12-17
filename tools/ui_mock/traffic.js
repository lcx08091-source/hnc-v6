/* 仅供离线审核。所有速率、用量与配额共用一条采样时间线，单位均为字节。
 * 脚本由 build.js 内联，生产入口不加载。没有定时器，随读取或配置提交结算。
 */
'use strict';
function HNCPreviewTraffic(env) {
  var start = env.now(), last = start, startDay = +env.day(0);
  var GB = 1073741824, days = new Map(), localDays = new Map();
  // 历史首次读取可能发生在改名、合并或自动上下线以后，保留初始画像。
  var seeded = env.devices().map(function (d) {
    return {
      mac: d.mac, first_seen: d.first_seen, last_seen: d.last_seen, online: d.online,
      onlineMin: d.onlineMin.slice(), usage8: d.usage8, base: d.base.slice(),
      seedToday: d.seedToday, hist: d.hist.slice()
    };
  });
  var wave = [.22,.12,.08,.06,.05,.07,.14,.32,.5,.58,.62,.68,.8,.7,.62,.66,.78,.95,1.25,1.55,1.75,1.6,1.15,.55];
  var sum = function (a) { return a.reduce(function (x, y) { return x + y; }, 0); };

  // 用累计舍入分摊最后不足一字节的余数。分到每个小时和应用的合计均严格等于设备。
  function split(total, weights) {
    var full = sum(weights), partial = 0, before = 0;
    return weights.map(function (w) {
      partial += w;
      var end = full ? Math.round(total * partial / full) : 0, v = end - before;
      before = end;
      return v;
    });
  }
  function pair() { return { rx: 0, tx: 0 }; }
  function add(p, v) { p.rx += v.rx; p.tx += v.tx; }
  function addApp(map, id, v) { add(map[id] || (map[id] = pair()), v); }
  function entry() {
    return { rx: 0, tx: 0, h: wave.map(pair), apps: Object.create(null) };
  }
  function seedDay(date, d) {
    var r = env.random('device:' + d.mac + ':' + date), e = entry();
    var off = Math.round((startDay - date) / 86400000);
    if (off < 0 || (d.first_seen && date + 86400000 <= d.first_seen * 1000) ||
        (!d.online && d.last_seen && date > d.last_seen * 1000)) return e;
    var h = new Date(start), end = off ? 24 : h.getHours() + h.getMinutes()/60 + h.getSeconds()/3600;
    var hours = wave.map(function (w, i) { return w * (.56 + r() * .88) * Math.min(1, Math.max(0, end - i)); });
    var minutes = d.onlineMin[off % 7], avg = sum(d.onlineMin) / 7;
    var typical = avg ? d.usage8 * minutes / (7 * avg) : 0;
    var bytes = Math.round(typical * (.45 + 1.1 * r()) * Math.min(1, sum(hours) / sum(wave)));
    if (!off && d.seedToday != null) bytes = Math.round(GB * d.seedToday);
    if (bytes && !sum(hours)) hours[0] = 1;
    var txFrac = d.base[1] / Math.max(1, sum(d.base));
    e.tx = Math.round(bytes * Math.min(.58, Math.max(.02, txFrac)));
    e.rx = bytes - e.tx;
    var ids = d.hist.concat('_unknown', '_local');
    var weights = d.hist.map(function (_, i) { return Math.pow(.54, i) * (.48 + r()); }).concat(.092, .016);
    ['rx','tx'].forEach(function (key) {
      split(e[key], hours).forEach(function (v, i) { e.h[i][key] = v; });
      split(e[key], weights).forEach(function (v, i) { (e.apps[ids[i]] || (e.apps[ids[i]] = pair()))[key] = v; });
    });
    return e;
  }
  function ledger(date) {
    var key = +date;
    if (!days.has(key)) {
      var book = Object.create(null);
      seeded.forEach(function (d) { book[d.mac] = seedDay(key, d); });
      days.set(key, book);
      // 保留最多 90 个本地日，跨午夜不丢失昨天的实时增量。
      if (days.size > 90) {
        var oldest = Math.min.apply(null, Array.from(days.keys()));
        days.delete(oldest); localDays.delete(oldest);
      }
    }
    return days.get(key);
  }
  function aggregate(n, mac) {
    var o = entry();
    for (var i = 0; i < n; i++) {
      var book = ledger(env.day(i));
      Object.keys(book).forEach(function (key) {
        if (mac && mac !== key) return;
        var e = book[key];
        add(o, e);
        e.h.forEach(function (v, j) { add(o.h[j], v); });
        Object.keys(e.apps).forEach(function (id) { addApp(o.apps, id, e.apps[id]); });
      });
    }
    return o;
  }
  function month() {
    var out = Object.create(null), n = Math.round((env.day(0) - env.cycleStart()) / 86400000) + 1;
    for (var i = 0; i < n; i++) {
      var book = ledger(env.day(i));
      Object.keys(book).forEach(function (mac) { add(out[mac] || (out[mac] = pair()), book[mac]); });
    }
    return out;
  }
  // 本机按网络、小时、UID 和前后台累计，和热点共享时间轴，不把热点流量重复计入本机。
  function localTick(date, hour) {
    var hours = localDays.get(date);
    if (!hours) { hours = []; localDays.set(date, hours); }
    var h = hours[hour] || (hours[hour] = { lc: 0, lw: 0, apps: Object.create(null) });
    env.hostRates().forEach(function (a) {
      var uid = h.apps[a.uid] || (h.apps[a.uid] = { cell: [0,0,0,0], wifi: [0,0,0,0] });
      var i = a.background ? 0 : 2;
      ['cell','wifi'].forEach(function (network) {
        var rate = a[network];
        uid[network][i] += rate[0]; uid[network][i+1] += rate[1];
        h[network === 'wifi' ? 'lw' : 'lc'] += rate[0] + rate[1];
      });
    });
  }
  function dayStat(off) {
    var d = env.day(off), r = env.random('local:' + (+d)), c = new Date(start);
    var elapsed = +d === startDay ? c.getHours() + c.getMinutes() / 60 : +d > startDay ? 0 : 24;
    var o = { d: d, rx: 0, tx: 0, hs: 0, lc: 0, lw: 0 };
    var lc = (.6 + r() * .8) * GB, lw = (.12 + r() * .45) * GB;
    o.h = wave.map(function (v, i) {
      var frac = v * (.8 + r() * .4) * Math.min(1, Math.max(0, elapsed - i)) / sum(wave);
      return { rx: 0, tx: 0, hs: 0, lc: Math.round(lc * frac), lw: Math.round(lw * frac) };
    });
    var live = localDays.get(+d) || [];
    live.forEach(function (local, i) { o.h[i].lc += local.lc; o.h[i].lw += local.lw; });
    var book = ledger(d);
    Object.keys(book).forEach(function (key) {
      book[key].h.forEach(function (v, i) { add(o.h[i], v); });
    });
    o.h.forEach(function (v) { v.hs = v.rx + v.tx; add(o, v); o.hs += v.hs; o.lc += v.lc; o.lw += v.lw; });
    return o;
  }

  // 启动前的本机流量按使用画像分配。启动后按每秒实际读数分配，封锁后不继续增长。
  function localHistory(n, since, profiles) {
    var seed = { cell: 0, wifi: 0 }, out = Object.create(null), weights = { cell: [], wifi: [] };
    profiles.forEach(function (a) {
      out[a.uid] = { cell: [0,0,0,0], wifi: [0,0,0,0] };
      [a.bg_rx,a.bg_tx,a.fg_rx,a.fg_tx].forEach(function (v) {
        weights.cell.push(v * (1-a.wifi_share)); weights.wifi.push(v * a.wifi_share);
      });
    });
    for (var i = 0; i < n; i++) {
      var day = dayStat(i), live = localDays.get(+day.d) || [];
      day.h.forEach(function (h, j) {
        var end = +new Date(day.d).setHours(j+1);
        if (end <= since) return;
        var local = live[j];
        seed.cell += h.lc - (local ? local.lc : 0);
        seed.wifi += h.lw - (local ? local.lw : 0);
        if (!local) return;
        Object.keys(local.apps).forEach(function (uid) {
          for (var k=0; k<4; k++) {
            out[uid].cell[k] += local.apps[uid].cell[k];
            out[uid].wifi[k] += local.apps[uid].wifi[k];
          }
        });
      });
    }
    ['cell','wifi'].forEach(function (net) {
      split(seed[net], weights[net]).forEach(function (v, i) {
        out[profiles[Math.floor(i/4)].uid][net][i%4] += v;
      });
    });
    return out;
  }

  // 每个应用有不同的峰值周期。分片视频会间断拉流，下载缓慢起落，游戏不随下载一起突发。
  function load(d, id, t) {
    var n = d.mark_id + id.length, kind = env.category(id);
    var x = Math.sin(t * .152 + n) * .14 + Math.cos(t * .43 + n * 2) * .073;
    var slow = Math.sin(t * .114) * .18 + Math.cos(t * .267) * .09;
    if (kind === 'video') return .23 + 1.48 * Math.pow(.5 + .5 * Math.sin(t * (.74 + n % 4 * .08) + n), 1.8) + x * .5;
    if (kind === 'download') return .85 + x + slow + .58 * Math.pow(.5 + .5 * Math.cos(t * .33 + n), 4);
    if (kind === 'game') return .97 + x * .35 + .08 * Math.sin(t * 2 + n);
    if (kind === 'social') return .4 + x + 2.7 * Math.pow(.5 + .5 * Math.cos(t * .44 + n), 9);
    return 1 + x + slow * .42;
  }
  function candidates(d, t) {
    var rule = env.policy(d), active = env.active(d) && !rule.blocked && env.allowed(d);
    var factor = Math.max(0, 1 - d.loss_pct / 100) / (1 + (d.delay_ms + d.jitter_ms * .7) / 640);
    var apps = d.live.map(function (x) {
      var id = x[0], cap = env.appCap(d, id);
      var k = active && cap !== 0 ? load(d, id, t) * x[1] * factor : 0;
      return {
        id: id, rx: Math.round(Math.min(cap, d.base[0] * k)),
        tx: Math.round(d.base[1] * k * (1 + .13 * Math.cos(t * .73 + d.mark_id)))
      };
    });
    capDirection(apps, 'rx', rule.down_mbps);
    capDirection(apps, 'tx', rule.up_mbps);
    return apps;
  }
  function capDirection(apps, direction, mbps) {
    if (!(mbps > 0)) return;
    var limit = Math.floor(mbps * 125000), weights = apps.map(function (a) { return a[direction]; });
    if (sum(weights) > limit) split(limit, weights).forEach(function (n, i) { apps[i][direction] = n; });
  }
  function sample(t, apply) {
    var total = pair(), grouped = [], all = [];
    var devices = env.devices(), cap = env.networkCap();
    devices.forEach(function (d) {
      var apps = candidates(d, t);
      grouped.push(apps);
      all.push.apply(all, apps);
    });
    capDirection(all, 'rx', cap[0]);
    capDirection(all, 'tx', cap[1]);
    grouped.forEach(function (apps, i) {
      var p = pair();
      apps.forEach(function (a) { add(p, a); });
      add(total, p);
      if (apply) {
        devices[i].cur = [p.rx, p.tx];
        devices[i].appRates = apps;
        env.setRate(devices[i], p);
      }
    });
    return total;
  }

  // 只结算真实经过的活动时间。浏览器后台恢复时最多补 30 秒，避免虚构整夜流量。
  function tick(force) {
    var stamp = env.now(), seconds = Math.floor((stamp - start) / 1000);
    if (!force && stamp - last < 1000) return;
    var count = Math.min(30, Math.floor((stamp - last) / 1000));
    var devices = env.devices(), book, date;
    // 跨整点与午夜时，每秒仍归入它实际所在的小时。分时段和月配额也按该秒判定。
    function prepare(s) {
      var day = +env.day(0);
      if (date !== day) {
        date = day; book = ledger(date);
        var cycle = month();
        devices.forEach(function (d) {
          var e = book[d.mac] || (book[d.mac] = entry());
          var m = cycle[d.mac] || pair();
          d.rx_bytes = e.rx; d.tx_bytes = e.tx;
          if (d.quota) {
            d.quota.used_today = e.rx + e.tx; d.quota.used_month = m.rx + m.tx;
            d.quota.billing_day = env.cycleStart().getDate();
          }
          if (d.atDay != null && d.atDay !== date) {
            d.app_time_limits.forEach(function (a) { a.used_sec = a.used_min = 0; a.exhausted = false; });
          }
          d.atDay = date;
        });
      }
      devices.forEach(function (d) {
        var visit = d.visit;
        if (!visit) return;
        var online = s % visit[2] >= visit[0] && s % visit[2] < visit[1];
        if (d.online && !online) d.last_seen = Math.floor(env.now() / 1000);
        d.online = online;
      });
      sample(s, true);
    }
    for (var s = seconds - count; s < seconds; s++) {
      env.atTime(start + s * 1000, function () {
        prepare(s);
        var h = new Date(env.now()).getHours();
        localTick(date, h);
        devices.forEach(function (d) {
          var e = book[d.mac], p = { rx: d.cur[0], tx: d.cur[1] };
          add(e, p); add(e.h[h], p);
          d.rx_bytes = e.rx; d.tx_bytes = e.tx;
          if (d.quota) {
            d.quota.used_today = e.rx + e.tx; d.quota.used_month += p.rx + p.tx;
          }
          d.appRates.forEach(function (a) {
            if (a.rx + a.tx <= 0) return;
            addApp(e.apps, a.id, a);
            d.app_time_limits.forEach(function (limit) {
              if (limit.app_id !== a.id) return;
              limit.used_sec++; limit.used_min = Math.floor(limit.used_sec / 60);
              limit.exhausted = limit.used_sec >= limit.minutes * 60;
            });
          });
        });
      });
    }
    last = start + seconds * 1000;
    prepare(seconds);
  }
  return { tick: tick, sample: sample, split: split, day: dayStat, localHistory: localHistory, totals: aggregate, month: month };
}
