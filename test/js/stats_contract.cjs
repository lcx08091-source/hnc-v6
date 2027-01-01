// node test/js/stats_contract.cjs [后端仓库根目录]
// 默认复用归档套件的标准输入输出。显式 HNC_STATS_LOOPBACK=1 使用随机回环端口。
// 仅为三条统计 GET 建立临时 JSONL 样例，其他界面数据沿用隔离预览。
'use strict';
const assert = require('node:assert/strict');
const runContract = require('./ui_contract.cjs');
const pausePreview = require('./preview_idle.cjs');

const source = String.raw`package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebUIStatsContract(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", filepath.Join(dir, "empty"))
	for _, name := range []string{"data", "run", "data/dpi_history"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{hncDir: dir}
	s.limitCtl = newLimitCtl(dir, &s.actionMu)
	stamp := time.Now()
	monthFile := filepath.Join(dir, "data", "dpi_history", "stats."+stamp.UTC().Format("20060102")+".jsonl")
	defer simStores.Delete(dir)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/online_hours", s.apiOnlineHours)
	mux.HandleFunc("GET /api/stats", s.apiStats)
	mux.HandleFunc("GET /api/usage_month", s.apiUsageMonth)
	base := ""
	if os.Getenv("HNC_STATS_LOOPBACK") == "1" {
		ts := httptest.NewServer(mux)
		defer ts.Close()
		base = ts.URL
	}
	input, output := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct{ Op, Path, Raw, Daily, Online, Month string }
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "start":
			now := time.Now()
			out["stamp"] = stamp.Unix()
			out["origin"], out["day"] = base, now.Format("2006-01-02")
			out["start"], out["yesterday"] = localDayStart(now).Unix(), now.AddDate(0, 0, -1).Format("2006-01-02")
		case "samples":
			for rel, rows := range map[string]string{
				"data/stats_raw.jsonl": in.Raw, "data/stats_daily.jsonl": in.Daily, "run/online_hours.jsonl": in.Online,
			} {
				file := filepath.Join(dir, rel)
				if rows == "" {
					if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(file, []byte(rows), 0600); err != nil {
					t.Fatal(err)
				}
			}
		case "month":
			if err := os.WriteFile(monthFile, []byte(in.Month), 0600); err != nil {
				t.Fatal(err)
			}
		case "request":
			if base != "" {
				t.Fatal("loopback must use HTTP")
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("GET", in.Path, nil))
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
`;
runContract('Stats', source, verify).catch(error => { console.error(error); process.exitCode = 1; });

async function verify(page, html, call) {
  const { origin, start, day, yesterday, stamp } = await call('start');
  if (process.env.HNC_STATS_LOOPBACK === '1') assert.match(origin, /^http:\/\/(127\.0\.0\.1|\[::1\]):\d+$/);
  else assert.equal(origin, '');
  const base = origin || 'http://localhost', errors = [], replies = [];
  page.setDefaultTimeout(8000);
  page.on('pageerror', error => errors.push(String(error)));
  page.on('response', response => {
    const url = new URL(response.url());
    if (url.pathname === '/') return;
    const name = url.pathname === '/api/online_hours' ? 'online' : url.pathname === '/api/usage_month' ? 'month' : url.searchParams.get('range');
    replies.push(response.json().then(data => [name, { status: response.status(), data }]));
  });
  await page.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    if (req.url() === base + '/') return route.fulfill({ path: html, contentType: 'text/html;charset=utf-8' });
    const stats = url.pathname === '/api/stats' && url.searchParams.get('source') === 'legacy' &&
      ['today', 'week'].includes(url.searchParams.get('range'));
    const online = url.pathname === '/api/online_hours' && url.searchParams.get('days') === '7';
    if (req.method() !== 'GET' || url.origin !== base || (!stats && !online && url.pathname !== '/api/usage_month')) {
      errors.push('未允许的请求 ' + req.url());
      return route.abort();
    }
    if (origin) return route.continue();
    const out = await call('request', { path: url.pathname + url.search });
    return route.fulfill({ status: out.status, body: out.body, contentType: 'application/json' });
  });
  await page.addInitScript(() => { window.rawFetch = window.fetch.bind(window); });
  await page.goto(base + '/');
  await pausePreview(page);
  const device = await page.evaluate(async () => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('只允许隔离预览');
    await api._q;
    if (S.onlineRead) await S.onlineRead.promise;
    const local = req;
    window.fetch = rawFetch;
    window.req = function (method, path, body, opts) {
      if (path === '/api/usage_month' || /^\/api\/(online_hours|stats)\?/.test(path)) return fetchReq(method, path, body, opts);
      return local(...arguments);
    };
    const el = document.querySelector('.dev[data-dev] [id^="oh-"]');
    const card = el.closest('.dev[data-dev]');
    if (!card.classList.contains('open')) card.querySelector('[data-act="toggle-dev"]').click();
    function show(name) {
      S.page = name;
      for (const id of ['devices', 'stats']) $('#p-' + id).classList.toggle('on', name === id);
    }
    // 翻页时子元素在过渡结束前仍可能隐藏。只验收已可见的文字。
    async function waitVisible(...nodes) {
      const end = performance.now() + 4000;
      while (!nodes.every(n => n.checkVisibility({ visibilityProperty: true, contentVisibilityAuto: true }))) {
        if (performance.now() > end) throw Error('统计元素未变为可见');
        await new Promise(requestAnimationFrame);
      }
    }
    window.monthFixture = async () => {
      S.alertCfgError = false;
      S.alertCfg = { monthly_quota: { enabled: true, limit_bytes: 1073741824, warn_at_pct: 80 } };
      show('devices');
      await loadUsage();
      const usage = document.getElementById(el.id.replace(/^oh-/, 'mu-'));
      usage.parentElement.scrollIntoView({ block: 'center' });
      await waitVisible(usage.textContent ? usage : usage.parentElement);
      const result = { label: usage.innerText, color: usage.style.color };
      show('stats');
      const rank = $('#pu-dev-rank');
      morph(rank, hsMonthRankHtml());
      rank.scrollIntoView({ block: 'center' });
      await waitVisible(rank.firstElementChild, ...rank.querySelectorAll('.v'));
      result.rank = rank.innerText;
      return result;
    };
    window.statsFixture = async () => {
      show('devices');
      await loadOnlineHours();
      const minutes = document.getElementById(el.id);
      await waitVisible(minutes);
      const label = minutes.innerText;
      show('stats');
      S.aseg = 'stats'; S.statsRange = 'today';
      if (!$('#bars')) $('#p-stats').innerHTML = '<div class="wrap"><div id="aseg-body" class="subview">' + statsBody() + '</div></div>';
      await refreshStats();
      await waitVisible($('#day-rx'), $('#day-tx'), $('#day-rx-tr'), $('#chart-title'), $('#bars').firstElementChild);
      const chart = () => ({
        title: $('#chart-title').innerText, bars: $('#bars').innerText,
        rows: $('#tbl').querySelectorAll('tbody tr').length
      });
      const out = { label, rx: $('#day-rx').innerText, tx: $('#day-tx').innerText, trend: $('#day-rx-tr').innerText, today: chart() };
      S.statsRange = 'week'; renderBars();
      await waitVisible($('#chart-title'), $('#bars').firstElementChild);
      out.week = chart();
      return out;
    };
    return { day: today(), mac: card.dataset.dev.toLowerCase() };
  });
  assert.equal(device.day, day, '浏览器与服务端应使用同一天');
  const mac = device.mac, date = day.replace(/-/g, ''), g = 1 << 30;
  const row = fields => JSON.stringify({ mac, ...fields }) + '\n';
  const online = m => row({ day: date, m });
  const raw = rx => row({ ts: start - 1, rx: 99, tx: 201 }) + row({ ts: start, rx: 99 + rx, tx: 201 + rx / 2 });
  const daily = rx => row({ date: yesterday, rx, tx: rx / 2 });
  const broken = '{invalid\n', good = { raw: raw(g), daily: daily(g / 2), online: online(37) };

  async function check(name, files, expect) {
    await call('samples', files);
    const ui = await page.evaluate(() => statsFixture());
    const entries = await Promise.all(replies.splice(0));
    assert.deepEqual(entries.map(x => x[0]).sort(), ['online', 'today'], '页面只需一个统计请求');
    // 追加一次独立周查询作对照，校验嵌套窗口沿用全部字段和错误语义。
    await page.evaluate(async () => { await (await rawFetch('/api/stats?source=legacy&range=week')).json(); });
    const controls = await Promise.all(replies.splice(0));
    assert.deepEqual(controls.map(x => x[0]), ['week']);
    const results = Object.fromEntries([...entries, ...controls]), summary = {};
    if (results.today.status === 200) assert.deepEqual(results.today.data.included.week, results.week.data);
    else assert.equal(results.week.status, 503);
    for (const key of ['online', 'today', 'week']) {
      const { status, data } = results[key], [state, values] = expect[key];
      const available = state !== 'unavailable';
      assert.equal(status, available ? 200 : 503, name + ' ' + key);
      assert.equal(data.available, available);
      assert.equal(data.ok, available);
      assert.equal(data.data_status, state);
      summary[key] = [status, data.available, data.data_status];
      if (!available) {
        assert.equal(data.online_min, undefined);
        assert.equal(data.buckets, undefined);
      }
      if (key === 'online') {
        assert.match(ui.label, expect.label, name);
        if (available) {
          assert.deepEqual(data.online_min, state === 'empty' ? {} : { [mac]: { [date]: values } });
          summary[key].push(data.online_min[mac]?.[date] ?? null);
        }
        continue;
      }
      const chart = ui[key];
      assert.equal(chart.title.includes('部分'), state === 'partial', name);
      if (!available) {
        assert.match(chart.bars, /不可用/);
        assert.equal(chart.rows, 0);
        continue;
      }
      assert.equal(data.range, key);
      assert.equal(data.buckets.length, key === 'today' ? 24 : 7);
      const sampled = [];
      data.buckets.forEach((b, i) => {
        assert.equal(typeof b.sampled, 'boolean');
        if (b.sampled) sampled.push([i, b.rx, b.tx]);
      });
      assert.deepEqual(sampled, values, name + ' ' + key);
      summary[key].push(sampled);
      const positive = values.filter(([, rx, tx]) => rx + tx > 0).length;
      assert.equal(chart.rows, positive, name);
      if (!positive) assert.match(chart.bars, values.length ? /未记录到流量增量/ : /暂无采样/);
    }
    assert.deepEqual([ui.rx, ui.tx], expect.total);
    assert.match(ui.trend, expect.trend);
    console.log('PASS', name, JSON.stringify(summary), ui.label, ui.rx, ui.tx, ui.trend);
  }

  console.log('Chromium', page.context().browser().version(), origin || 'httptest recorder', day, '回执依次为 HTTP 状态、available、data_status、分钟数或有效桶 [位置, 下行, 上行]');
  const absent = ['empty', []], failed = ['unavailable'], unknown = ['—', '—'], total = ['1.00', '0.50'];
  const hour = [[0, g, g / 2]], week = [[5, g / 2, g / 4], [6, g, g / 2]];
  await check('未创建文件', {}, {
    online: absent, label: /暂无在线记录/, today: absent, week: absent, total: unknown, trend: /暂无采样/
  });
  await check('单点无差分，零分钟行非法', { raw: row({ ts: start, rx: 9, tx: 4 }), online: online(0) }, {
    online: failed, label: /不可用/, today: absent, week: absent, total: unknown, trend: /暂无采样/
  });
  await check('有效零增量', { raw: raw(0), daily: daily(0), online: online(37) }, {
    online: ['ok', 37], label: /37 分钟/, today: ['ok', [[0, 0, 0]]], week: ['ok', [[5, 0, 0], [6, 0, 0]]],
    total: ['0.00', '0.00'], trend: /昨日未记录增量/
  });
  await check('部分可用', { raw: good.raw + broken, daily: good.daily, online: good.online + broken }, {
    online: ['partial', 37], label: /部分.*37 分钟/, today: ['partial', hour], week: ['partial', week],
    total, trend: /今日.*部分/
  });
  await check('仅周记录缺损', { ...good, daily: good.daily + broken }, {
    online: ['ok', 37], label: /今日在线 37 分钟/, today: ['ok', hour], week: ['partial', week], total, trend: /近 7 天.*部分/
  });
  await check('仅周记录损坏', { ...good, daily: broken }, {
    online: ['ok', 37], label: /今日在线 37 分钟/, today: ['ok', hour], week: failed, total, trend: /昨日统计不可用/
  });
  await check('全部不可用', { ...good, raw: broken, online: broken }, {
    online: failed, label: /不可用/, today: failed, week: failed, total: unknown, trend: /今日统计不可用/
  });
  await check('同页重读恢复', { ...good, online: online(95) }, {
    online: ['ok', 95], label: /今日在线 1\.6 小时/, today: ['ok', hour], week: ['ok', week], total, trend: /100% 较昨日/
  });
  async function checkMonth(name, rows, status, rx, tx, label, rank, color = '') {
    if (rows !== null) await call('month', { month: rows });
    const ui = await page.evaluate(() => monthFixture());
    const entries = await Promise.all(replies.splice(0));
    assert.deepEqual(entries.map(x => x[0]), ['month']);
    const { status: code, data } = entries[0][1], available = status !== 'unavailable';
    assert.equal(code, available ? 200 : 503);
    assert.equal(data.available, available);
    assert.equal(data.ok, available);
    assert.equal(data.data_status, status);
    if (!available) assert.equal(data.devices, undefined);
    else if (status === 'empty') assert.deepEqual(data.devices, {});
    else assert.deepEqual(data.devices[mac], { rx, tx });
    assert.match(ui.label, label);
    assert.match(ui.rank, rank);
    assert.equal(ui.color, color);
    if (status !== 'ok') assert.doesNotMatch(ui.label + ui.rank, /%/);
    if (status === 'partial') assert.ok(data.history_reason);
    console.log('PASS', name, code, data.available, data.data_status, data.history_reason || '', ui.label, ui.color, ui.rank.replace(/\s+/g, ' '));
  }
  const month = row({ t: stamp, rx: g, tx: g / 2 });
  await checkMonth('本期空记录', null, 'empty', null, null, /^$/, /暂无/);
  await checkMonth('本期零用量', row({ t: stamp, rx: 0, tx: 0 }), 'ok', 0, 0, /0 B/, /0 B/);
  await checkMonth('本期完整', month, 'ok', g, g / 2, /1\.50 GB.*150%/, /1\.50 GB.*100%/, 'var(--badge-red)');
  await checkMonth('本期部分', month + broken, 'partial', g, g / 2, /部分.*1\.50 GB/, /部分[\s\S]*1\.50 GB/);
  await checkMonth('本期损坏', broken, 'unavailable', null, null, /不可用.*缺少有效计数/, /不可用.*缺少有效计数/);
  await checkMonth('本期恢复', row({ t: stamp, rx: g / 2, tx: g / 4 }), 'ok', g / 2, g / 4, /768\.0 MB.*75%/, /768\.0 MB.*100%/);
  assert.deepEqual(errors, []);
  console.log('PASS 14 组真实统计读取，页面 22 个 GET，另有 8 次独立周查询作对照，无额外请求或页面异常');
}
