// node test/js/app_history_gaps.cjs
'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const path = require('node:path');
const {load} = require('./extract_fns');
const {appHistoryReading} = load(path.resolve(__dirname, '../../webroot/js/observations.js'), ['appHistoryReading']);
const saved = new Date(2027, 0, 1, 10, 14, 27);
const report = {history_status:'partial', history_reason:'read_failed', history_last_commit:{'20270101':saved.getTime()/1000}};

test('历史先后出现日表写入和读取失败时，显示两种原因、最后保存时间和混合缺口', () => {
  const coverage = {total_days:2, covered_days:0, error_dates:['20270101','20270102']};
  const {note} = appHistoryReading({...report,coverage});
  assert.match(note,/历史读取失败.*日表写入失败/);
  assert.ok(note.includes(saved.toLocaleString()));
  assert.match(note,/异常 2 天.*写入异常 1 天/);
  assert.doesNotMatch(note,/读取异常 2 天/);
});

test('未识别去向没有覆盖明细时仍显示写入缺口，不用零提交时间推断日期', () => {
  const {note} = appHistoryReading({...report,history_last_commit:{'20270101':0}});
  assert.match(note,/历史读取失败.*日表写入失败/);
  assert.doesNotMatch(note,/上次保存|1970/);
  assert.doesNotMatch(appHistoryReading({...report,history_last_commit:{}}).note,/写入失败/);
});

test('同一日多种错误不能重复计算天数，单一写入缺口仍显示写入异常', () => {
  const coverage = {total_days:1, covered_days:0, error_dates:['20270101']};
  const mixed = appHistoryReading({...report,coverage});
  assert.match(mixed.note,/历史读取失败.*日表写入失败/);
  assert.doesNotMatch(mixed.note,/异常 2 天/);
  const write = appHistoryReading({...report,coverage,history_reason:'writer_failed'});
  assert.match(write.note,/写入异常 1 天/);
  assert.doesNotMatch(write.note,/读取异常|读取失败/);
});
