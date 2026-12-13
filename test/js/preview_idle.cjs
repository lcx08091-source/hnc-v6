'use strict';
// 仅供隔离预览测试。若先等 pollBusy 释放，再用另一条 Playwright 消息停表，
// 两者之间可能已经启动下一次聚合读取，之后覆盖用例刚注入的设备、模板或配置。
module.exports = async function pausePreview(page, required) {
  await page.waitForFunction(key => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离预览');
    if (!S.booted || booting || tickN < 1 || pollBusy || (key && !S[key])) return false;
    clearTimeout(pollT);
    stopSlowPolls();
    return true;
  }, required);
};
