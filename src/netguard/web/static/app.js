/* NetGuard 看板前端
 * 原则（需求 5.1 / 5.4）：
 *   结论在上，明细在下；首页第一屏只回答"有没有事"
 *   每个数字都有出处；指标卡有说明入口
 *   加载用骨架屏；空态说明原因并给下一步动作；错误态写清哪一步失败、可能原因、怎么处理
 *   默认 30 秒自动刷新，右上角显示上次更新距今多久
 *   写操作二次确认，10 秒内可撤销
 */
(function () {
  'use strict';

  var STATE = {
    page: 'overview',
    data: {},
    lastFetch: 0,
    refreshTimer: null,
    refreshSeconds: 30,
    undoTimer: null,
    undoAuditId: null,
    alertFilter: { level: '', category: '', status: '' },
    logFilter: { since: '', until: '', rule: '', ip: '', q: '' },
    reportDay: ''
  };

  var LEVEL_NAME = { 3: '高危', 2: '注意', 1: '提示' };
  var LEVEL_ICON = { 3: '🔴', 2: '🟡', 1: '🟢' };
  var LEVEL_CLASS = { 3: 'tag-danger', 2: 'tag-warn', 1: 'tag-ok' };

  // 线性图标：同一视觉粗细，避免不同字形的符号在导航里高低不齐
  var ICON_PATHS = {
    overview: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    devices: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/><path d="M7 9h.01M11 9h6"/>',
    alerts: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/>',
    logs: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/><path d="M8 11h6M11 8v6"/>',
    reports: '<rect x="3" y="4" width="18" height="17" rx="2"/><path d="M3 9h18M8 2v4M16 2v4"/><path d="M7 13h4M7 17h9"/>',
    whitelist: '<path d="M12 2.5 20 6v5.5c0 5-3.3 8.6-8 10-4.7-1.4-8-5-8-10V6l8-3.5Z"/><path d="m8.7 12.2 2.2 2.2 4.4-4.5"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2.8 2.8-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21H9.9v-.1a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1-2.8-2.8.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3v-3h.1a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1 2.8-2.8.1.1a1.7 1.7 0 0 0 1.9.3 1.7 1.7 0 0 0 1-1.5V3h4.1v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1 2.8 2.8-.1.1a1.7 1.7 0 0 0-.3 1.9 1.7 1.7 0 0 0 1.5 1H21v4h-.1a1.7 1.7 0 0 0-1.5 1Z"/>'
  };

  function installIcons() {
    var items = document.querySelectorAll('.nav-item');
    for (var i = 0; i < items.length; i++) {
      var slot = items[i].querySelector('.nav-ico');
      if (!slot) { continue; }
      var key = items[i].getAttribute('data-page');
      slot.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
        'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
        (ICON_PATHS[key] || ICON_PATHS.overview) + '</svg>';
    }
  }

  // ---------------------------------------------------------------- 工具
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }
  function esc(text) {
    if (text === null || text === undefined) { return ''; }
    return String(text);
  }
  function fmtTs(ts) {
    if (!ts) { return '-'; }
    var d = new Date(Number(ts) * 1000);
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
           p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  }
  function fmtBytes(num) {
    var n = Number(num) || 0;
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = 0;
    while (Math.abs(n) >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return n.toFixed(1) + ' ' + units[i];
  }
  function ago(ts) {
    if (!ts) { return '从未'; }
    var diff = Math.max(0, Math.floor(Date.now() / 1000) - Number(ts));
    if (diff < 60) { return diff + ' 秒前'; }
    if (diff < 3600) { return Math.floor(diff / 60) + ' 分钟前'; }
    if (diff < 86400) { return Math.floor(diff / 3600) + ' 小时前'; }
    return Math.floor(diff / 86400) + ' 天前';
  }

  function api(path, options) {
    options = options || {};
    return fetch(path, {
      method: options.method || 'GET',
      headers: options.body ? { 'Content-Type': 'application/json' } : {},
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: 'same-origin'
    }).then(function (resp) {
      return resp.json().catch(function () {
        return { ok: false, error: '服务器返回的不是 JSON', hint: '请刷新页面重试。' };
      }).then(function (data) {
        if (!resp.ok || data.ok === false) {
          var err = new Error(data.error || ('请求失败（HTTP ' + resp.status + '）'));
          err.hint = data.hint || '';
          err.status = resp.status;
          throw err;
        }
        return data;
      });
    });
  }

  // ---------------------------------------------------------------- 骨架屏 / 空态 / 错误态
  function skeleton(container, rows) {
    container.innerHTML = '';
    var card = el('div', 'card');
    for (var i = 0; i < (rows || 4); i++) {
      card.appendChild(el('div', 'skeleton' + (i === 0 ? ' lg' : (i % 2 ? ' sm' : ''))));
    }
    container.appendChild(card);
  }

  function cardHead(title, sub, action) {
    var head = el('div', 'card-head');
    var left = el('div');
    left.appendChild(el('div', 'card-title', title));
    if (sub) { left.appendChild(el('div', 'card-sub', sub)); }
    head.appendChild(left);
    if (action) { head.appendChild(action); }
    return head;
  }

  function sectionHead(title) {
    var head = el('div', 'section-head');
    head.appendChild(el('h3', '', title));
    head.appendChild(el('span', 'line'));
    return head;
  }

  function emptyState(container, title, sub, actionText, actionFn) {
    container.innerHTML = '';
    var box = el('div', 'card empty');
    box.appendChild(el('div', 'empty-icon', '🗂️'));
    box.appendChild(el('div', 'empty-title', title));
    box.appendChild(el('div', 'empty-sub', sub));
    if (actionText) {
      var btn = el('button', 'btn btn-primary', actionText);
      btn.onclick = actionFn;
      box.appendChild(btn);
    }
    container.appendChild(box);
  }

  function errorState(container, step, err, retryFn) {
    container.innerHTML = '';
    var box = el('div', 'error-box');
    box.appendChild(el('div', 'error-step', '出错的步骤：' + step));
    box.appendChild(el('div', '', '错误信息：' + (err.message || err)));
    if (err.hint) { box.appendChild(el('div', 'error-hint', '可能原因与处理：' + err.hint)); }
    if (retryFn) {
      var btn = el('button', 'btn btn-sm', '重试');
      btn.style.marginTop = '12px';
      btn.onclick = retryFn;
      box.appendChild(btn);
    }
    container.appendChild(box);
  }

  // ---------------------------------------------------------------- 弹窗 / 撤销
  function confirmDialog(title, body, inputPlaceholder, onOk) {
    $('confirmTitle').textContent = title;
    $('confirmBody').textContent = body || '';
    var wrap = $('confirmInputWrap');
    var input = $('confirmInput');
    if (inputPlaceholder !== null && inputPlaceholder !== undefined) {
      wrap.classList.remove('hidden');
      input.value = '';
      input.placeholder = inputPlaceholder;
    } else {
      wrap.classList.add('hidden');
    }
    $('confirm').classList.remove('hidden');
    $('confirmOk').onclick = function () {
      $('confirm').classList.add('hidden');
      onOk(inputPlaceholder !== null && inputPlaceholder !== undefined ? input.value : undefined);
    };
    $('confirmCancel').onclick = function () { $('confirm').classList.add('hidden'); };
  }

  function showUndo(text, auditId) {
    $('toastText').textContent = text;
    $('toast').classList.remove('hidden');
    STATE.undoAuditId = auditId;
    if (STATE.undoTimer) { clearTimeout(STATE.undoTimer); }
    STATE.undoTimer = setTimeout(function () {
      $('toast').classList.add('hidden');
      STATE.undoAuditId = null;
    }, 10000);
  }

  $('toastUndo').onclick = function () {
    if (!STATE.undoAuditId) { return; }
    var id = STATE.undoAuditId;
    $('toast').classList.add('hidden');
    STATE.undoAuditId = null;
    api('/api/undo', { method: 'POST', body: { audit_id: id } })
      .then(function () { loadPage(STATE.page, true); })
      .catch(function (err) { alert('撤销失败：' + err.message + ' ' + (err.hint || '')); });
  };

  // ---------------------------------------------------------------- 登录
  function checkAuth() {
    return api('/api/auth/status').then(function (res) {
      if (res.authenticated) {
        $('login').classList.add('hidden');
        $('app').classList.remove('hidden');
        startApp();
      } else {
        showLogin(res.password_configured);
      }
    }).catch(function () { showLogin(true); });
  }

  function showLogin(configured) {
    $('app').classList.add('hidden');
    $('login').classList.remove('hidden');
    if (configured) {
      $('passwordLabel').textContent = '访问口令';
      $('loginHint').textContent = '登录状态会记住 30 天。';
      $('loginBtn').textContent = '进入看板';
    } else {
      $('passwordLabel').textContent = '首次访问，请设置访问口令';
      $('loginHint').textContent = '至少 6 位。避免访客连上家里 Wi-Fi 就能看到设备清单。';
      $('loginBtn').textContent = '设置并进入';
    }
    $('password').focus();
  }

  $('loginForm').onsubmit = function (ev) {
    ev.preventDefault();
    $('loginError').classList.add('hidden');
    var pwd = $('password').value;
    api('/api/login', { method: 'POST', body: { password: pwd } })
      .then(function () {
        $('password').value = '';
        checkAuth();
      })
      .catch(function (err) {
        $('loginError').textContent = err.message + (err.hint ? '（' + err.hint + '）' : '');
        $('loginError').classList.remove('hidden');
      });
  };

  $('logoutBtn').onclick = function () {
    api('/api/logout', { method: 'POST' }).then(function () { location.reload(); });
  };

  // ---------------------------------------------------------------- 导航
  var PAGE_TITLES = {
    overview: '总览', devices: '设备', alerts: '告警', logs: '日志检索',
    reports: '日报', whitelist: '白名单', settings: '设置'
  };

  function switchPage(page) {
    STATE.page = page;
    $('pageTitle').textContent = PAGE_TITLES[page] || page;
    var items = document.querySelectorAll('.nav-item');
    for (var i = 0; i < items.length; i++) {
      items[i].classList.toggle('active', items[i].getAttribute('data-page') === page);
    }
    var pages = document.querySelectorAll('.page');
    for (var j = 0; j < pages.length; j++) {
      pages[j].classList.toggle('hidden', pages[j].id !== 'page-' + page);
    }
    $('sidebar').classList.remove('open');
    loadPage(page, false);
  }

  $('nav').addEventListener('click', function (ev) {
    var btn = ev.target.closest('.nav-item');
    if (btn) { switchPage(btn.getAttribute('data-page')); }
  });
  $('menuBtn').onclick = function () { $('sidebar').classList.toggle('open'); };
  $('infoOk').onclick = closeInfo;
  $('infoClose').onclick = closeInfo;
  $('infoModal').onclick = function (ev) {
    if (ev.target === $('infoModal')) { closeInfo(); }
  };
  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape') {
      if (!$('infoModal').classList.contains('hidden')) { closeInfo(); }
      else if (!$('confirm').classList.contains('hidden')) { $('confirm').classList.add('hidden'); }
    }
  });
  $('refreshBtn').onclick = function () {
    api('/api/scan', { method: 'POST' })
      .then(function () { loadPage(STATE.page, true); })
      .catch(function (err) { alert('手动扫描失败：' + err.message); });
  };

  function startApp() {
    api('/api/settings').then(function (res) {
      STATE.refreshSeconds = (res.data.web && res.data.web.refresh_seconds) || 30;
    }).catch(function () {});
    var match = /[?&]page=([a-z]+)/.exec(location.search || '');
    var initial = match && PAGE_TITLES[match[1]] ? match[1] : 'overview';
    switchPage(initial);
    if (STATE.refreshTimer) { clearInterval(STATE.refreshTimer); }
    STATE.refreshTimer = setInterval(function () {
      loadPage(STATE.page, true);
    }, STATE.refreshSeconds * 1000);
    setInterval(function () {
      if (STATE.lastFetch) { $('updated').textContent = '上次更新：' + ago(STATE.lastFetch); }
    }, 1000);
  }

  function loadPage(page, silent) {
    var container = $('page-' + page);
    if (!silent) { skeleton(container, 5); }
    var loader = LOADERS[page];
    if (!loader) { return; }
    loader(container).then(function () {
      STATE.lastFetch = Math.floor(Date.now() / 1000);
      $('updated').textContent = '上次更新：刚刚';
    }).catch(function (err) {
      if (err.status === 401) { showLogin(true); return; }
      errorState(container, '读取「' + PAGE_TITLES[page] + '」数据', err, function () {
        loadPage(page, false);
      });
    });
  }

  // ---------------------------------------------------------------- 指标卡
  function metricCard(name, value, metric, extraClass) {
    var textValue = /[^\d\s./%]/i.test(String(value));
    var card = el('div', 'card metric-card' + (textValue ? ' text-value' : '') +
      (extraClass ? ' ' + extraClass : ''));
    var head = el('div', 'metric-head');
    head.appendChild(el('span', 'metric-name', name));
    var infoBtn = el('button', 'metric-info-btn', 'ⓘ 说明');
    infoBtn.title = '查看「' + name + '」的定义与算法';
    head.appendChild(infoBtn);
    card.appendChild(head);
    card.appendChild(el('div', 'metric-value', value));
    if (metric && metric.usage) { card.appendChild(el('div', 'metric-usage', metric.usage)); }
    infoBtn.onclick = function () { showInfo(name, value, metric); };
    return card;
  }

  // 指标说明弹窗：点「说明」弹出，避免详情把首页撑高
  function showInfo(name, value, metric) {
    $('infoTitle').textContent = 'ⓘ ' + name + ' · 指标说明';
    var body = $('infoBody');
    body.innerHTML = '';
    if (value !== undefined && value !== null) {
      var cur = el('div', 'info-current');
      cur.appendChild(el('span', 'info-current-label', '当前值'));
      cur.appendChild(el('span', 'info-current-value', String(value)));
      body.appendChild(cur);
    }
    var rows = [['定义', metric && metric.definition], ['算法', metric && metric.algorithm],
      ['数据来源', metric && metric.source], ['更新频率', metric && metric.frequency],
      ['用途', metric && metric.usage]].filter(function (p) { return !!p[1]; });
    if (!rows.length) {
      body.appendChild(el('div', 'card-sub', '这个指标暂时没有附加说明。'));
    } else {
      var dl = el('dl', 'info-list');
      rows.forEach(function (pair) {
        dl.appendChild(el('dt', '', pair[0]));
        dl.appendChild(el('dd', '', pair[1]));
      });
      body.appendChild(dl);
    }
    $('infoModal').classList.remove('hidden');
  }
  function closeInfo() { $('infoModal').classList.add('hidden'); }

  function levelTag(level) {
    var tag = el('span', 'tag ' + (LEVEL_CLASS[level] || 'tag-ok'),
      (LEVEL_ICON[level] || '🟢') + ' ' + (LEVEL_NAME[level] || '提示'));
    return tag;
  }

  // ---------------------------------------------------------------- 总览
  function renderOverview(container, data, snapshot) {
    container.innerHTML = '';
    var ov = data || {};
    var counts = (ov.alert_counts && ov.alert_counts.value) || {};
    var unknown = (ov.unknown_devices && ov.unknown_devices.value) || 0;
    var gatewayBad = ov.gateway && ov.gateway.value === '异常';
    var high = counts.high || 0;
    var notice = counts.notice || 0;

    // 第一屏结论：有没有事
    var verdict = el('div', 'verdict');
    var icon = el('div', 'verdict-icon');
    var main = el('div', 'verdict-main');
    var title = el('div', 'verdict-title');
    var sub = el('div', 'verdict-sub');
    if (high > 0 || gatewayBad) {
      verdict.classList.add('danger');
      icon.textContent = '🔴';
      title.textContent = '有高危异常，需要动手处理';
      sub.textContent = '高危 ' + high + ' 条' + (gatewayBad ? '，网关 MAC 与基线不符' : '') +
        '。先看告警页，再决定要不要断网。';
    } else if (notice > 0 || unknown > 0) {
      verdict.classList.add('warn');
      icon.textContent = '🟡';
      title.textContent = '有需要注意的事';
      sub.textContent = '注意 ' + notice + ' 条，陌生设备 ' + unknown + ' 台。' +
        '不着急，但别放着不管。';
    } else {
      verdict.classList.add('ok');
      icon.textContent = '🟢';
      title.textContent = '一切正常';
      sub.textContent = '本轮没有发现异常，设备都在白名单里。';
    }
    main.appendChild(title);
    main.appendChild(sub);
    verdict.appendChild(icon);
    verdict.appendChild(main);
    var meta = el('div', 'verdict-meta');
    meta.appendChild(el('strong', '', (snapshot && snapshot.elapsed_ms
      ? (snapshot.elapsed_ms / 1000).toFixed(1) + ' s' : '—')));
    meta.appendChild(document.createTextNode('本轮耗时'));
    verdict.appendChild(meta);
    container.appendChild(verdict);

    // 断线标黄
    var health = (ov.monitor_health && ov.monitor_health.value) || {};
    if (health.outage) {
      var banner = el('div', 'banner banner-warn', '⚠ ' + health.outage);
      container.insertBefore(banner, verdict);
    }

    // 指标卡
    var grid = el('div', 'grid grid-4');
    grid.appendChild(metricCard('在线设备', (ov.online_devices && ov.online_devices.value) || 0,
      ov.online_devices && ov.online_devices.metric));
    grid.appendChild(metricCard('陌生设备', unknown,
      ov.unknown_devices && ov.unknown_devices.metric));
    grid.appendChild(metricCard('网关状态', (ov.gateway && ov.gateway.value) || '正常',
      ov.gateway && ov.gateway.metric));
    var score = (ov.security_score && ov.security_score.value) || 0;
    var scoreCard = metricCard('安全评分', score + ' / 100',
      ov.security_score && ov.security_score.metric);
    grid.appendChild(scoreCard);
    container.appendChild(grid);

    // 扣分明细
    var deductions = (ov.security_score && ov.security_score.deductions) || [];
    if (deductions.length) {
      var dcard = el('div', 'card');
      dcard.appendChild(cardHead('安全评分扣分明细', '每一分扣在哪都写清楚，不给你一个说不出理由的数字。'));
      var dl = el('dl', 'kv');
      deductions.forEach(function (item) {
        dl.appendChild(el('dt', '', item.label));
        dl.appendChild(el('dd', 'mono', item.count + ' 项 × 扣 ' + item.points + ' 分'));
      });
      dcard.appendChild(dl);
      container.appendChild(dcard);
    }

    // 告警统计 + 站点异常
    var grid2 = el('div', 'grid grid-2');
    var alertCard = el('div', 'card');
    alertCard.appendChild(cardHead('今日告警',
      '高危非零就要动手；注意是提醒；提示可以攒到白天看。'));
    var row = el('div', 'stat-group');
    [[3, high], [2, notice], [1, counts.info || 0]].forEach(function (pair) {
      var box = el('div', 'stat-item');
      box.appendChild(el('span', 'stat-label', LEVEL_ICON[pair[0]] + ' ' + LEVEL_NAME[pair[0]]));
      box.appendChild(el('span', 'stat-value', String(pair[1])));
      row.appendChild(box);
    });
    alertCard.appendChild(row);
    grid2.appendChild(alertCard);

    var siteCard = el('div', 'card');
    siteCard.appendChild(cardHead('站点异常（今日）',
      (ov.site_anomalies && ov.site_anomalies.metric && ov.site_anomalies.metric.usage) || ''));
    var siteToday = (ov.site_anomalies && ov.site_anomalies.today) || [];
    if (!siteToday.length) {
      siteCard.appendChild(el('div', 'card-sub', '今天还没有命中任何站点规则。'));
    } else {
      var stable = el('div', 'table-wrap');
      var tbl = el('table');
      var thead = el('thead');
      var hr = el('tr');
      ['规则', '次数'].forEach(function (h) { hr.appendChild(el('th', '', h)); });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      var tbody = el('tbody');
      siteToday.forEach(function (item) {
        var tr = el('tr');
        tr.appendChild(el('td', '', item.rule_id));
        tr.appendChild(el('td', 'num', item.n));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      stable.appendChild(tbl);
      siteCard.appendChild(stable);
    }
    grid2.appendChild(siteCard);
    container.appendChild(grid2);

    // 流量趋势
    var traffic = (ov.traffic && ov.traffic.value) || [];
    var tcard = el('div', 'card');
    tcard.appendChild(cardHead('流量趋势（按小时）',
      (ov.traffic && ov.traffic.metric && ov.traffic.metric.usage) || ''));
    tcard.appendChild(renderTrafficChart(traffic));
    container.appendChild(tcard);

    // 设备表 + 告警时间线
    var lan = (snapshot && snapshot.lan) || {};
    var devices = (lan.devices || []).slice(0, 12);
    var dcard2 = el('div', 'card');
    dcard2.appendChild(cardHead('在线设备',
      '本轮 ARP 表中属于本网段且非广播地址的条目；✨ 标记来自 AI 推断，仅供参考。'));
    dcard2.appendChild(renderDeviceTable(devices, false));
    container.appendChild(dcard2);

    var findings = (lan.findings || []).concat(
      ((snapshot && snapshot.host && snapshot.host.findings) || []),
      ((snapshot && snapshot.site && snapshot.site.findings) || []));
    var acard = el('div', 'card');
    acard.appendChild(cardHead('本轮发现',
      findings.length ? '规则命中与 AI 研判分开显示，AI 不参与判定。' : '本轮没有命中任何规则。'));
    if (findings.length) {
      var tl = el('div', 'timeline');
      findings.slice(0, 12).forEach(function (f) {
        var item = el('div', 'timeline-item level-' + (f.level || 1));
        item.appendChild(levelTag(f.level));
        var body = el('div', 'timeline-body');
        body.appendChild(el('div', 'timeline-title', f.title));
        if (f.detail) { body.appendChild(el('div', 'timeline-detail', f.detail)); }
        item.appendChild(body);
        tl.appendChild(item);
      });
      acard.appendChild(tl);
    }
    container.appendChild(acard);
  }

  function niceCeil(v) {
    if (!v || v <= 0) { return 1; }
    var exp = Math.floor(Math.log(v) / Math.LN10);
    var base = Math.pow(10, exp);
    var n = v / base;
    var step = n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10;
    return step * base;
  }

  // 平滑曲线：Catmull-Rom 转三次贝塞尔，控制点做纵向钳制避免溢出画布
  function smoothPath(points, top, bottom) {
    if (!points.length) { return ''; }
    function clamp(y) { return Math.max(top, Math.min(bottom, y)); }
    var d = 'M ' + points[0].x + ' ' + points[0].y;
    for (var i = 0; i < points.length - 1; i++) {
      var p0 = points[i - 1] || points[i];
      var p1 = points[i];
      var p2 = points[i + 1];
      var p3 = points[i + 2] || p2;
      var c1x = p1.x + (p2.x - p0.x) / 6;
      var c1y = clamp(p1.y + (p2.y - p0.y) / 6);
      var c2x = p2.x - (p3.x - p1.x) / 6;
      var c2y = clamp(p2.y - (p3.y - p1.y) / 6);
      d += ' C ' + c1x + ' ' + c1y + ' ' + c2x + ' ' + c2y + ' ' + p2.x + ' ' + p2.y;
    }
    return d;
  }

  // 仿宝塔面板流量统计：平滑面积图 + 渐变 + 网格 + 刻度 + 峰值/均值 + 悬停提示
  function renderTrafficChart(series) {
    var wrap = el('div', 'traffic');
    if (!series || !series.length) {
      wrap.appendChild(el('div', 'card-sub', '还没有流量采样数据，等下一轮扫描。'));
      return wrap;
    }
    var rows = series.slice().reverse();
    var values = rows.map(function (r) { return Number(r.bytes_total) || 0; });
    var total = values.reduce(function (a, b) { return a + b; }, 0);
    var max = Math.max.apply(null, values.concat([1]));
    var avg = total / values.length;
    var peakIdx = values.indexOf(max);
    var nice = niceCeil(max);
    var peakRow = rows[peakIdx] || {};

    // 图例 + 统计条
    var legend = el('div', 'traffic-legend');
    var dot = el('span', 'traffic-dot');
    legend.appendChild(dot);
    legend.appendChild(el('span', '', '主网卡流量（入+出）'));
    legend.appendChild(el('span', 'traffic-range', '最近 ' + rows.length + ' 小时'));
    wrap.appendChild(legend);

    var stats = el('div', 'traffic-stats');
    [['⇅ 总流量', fmtBytes(total)], ['▲ 峰值', fmtBytes(max)],
     ['≈ 均值', fmtBytes(avg)], ['◷ 峰值时段', String(peakRow.hour || '').slice(-5) || '—']
    ].forEach(function (pair) {
      var box = el('div', 'traffic-stat');
      box.appendChild(el('span', 'traffic-stat-label', pair[0]));
      box.appendChild(el('span', 'traffic-stat-value mono', pair[1]));
      stats.appendChild(box);
    });
    wrap.appendChild(stats);

    var SVGNS = 'http://www.w3.org/2000/svg';
    var W = 1000, H = 220, top = 14, bottom = H - 14;
    var plot = el('div', 'traffic-plot');
    var svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.setAttribute('class', 'traffic-svg');
    svg.setAttribute('preserveAspectRatio', 'none');

    var defs = document.createElementNS(SVGNS, 'defs');
    var grad = document.createElementNS(SVGNS, 'linearGradient');
    grad.setAttribute('id', 'ngArea');
    grad.setAttribute('x1', '0'); grad.setAttribute('y1', '0');
    grad.setAttribute('x2', '0'); grad.setAttribute('y2', '1');
    [['0%', 'rgba(61,220,132,.40)'], ['70%', 'rgba(61,220,132,.10)'],
     ['100%', 'rgba(61,220,132,0)']].forEach(function (s) {
      var stop = document.createElementNS(SVGNS, 'stop');
      stop.setAttribute('offset', s[0]); stop.setAttribute('stop-color', s[1]);
      grad.appendChild(stop);
    });
    defs.appendChild(grad);
    svg.appendChild(defs);

    // 横向网格 + Y 轴刻度（HTML 覆盖，避免 preserveAspectRatio 拉伸文字）
    var ylabels = el('div', 'traffic-ylabels');
    for (var g = 0; g <= 4; g++) {
      var gy = top + (bottom - top) * g / 4;
      var line = document.createElementNS(SVGNS, 'line');
      line.setAttribute('x1', '0'); line.setAttribute('x2', W);
      line.setAttribute('y1', gy); line.setAttribute('y2', gy);
      line.setAttribute('class', g === 4 ? 'traffic-grid base' : 'traffic-grid');
      svg.appendChild(line);
      var yl = el('span', 'traffic-ylabel', fmtBytes(nice * (4 - g) / 4));
      yl.style.top = (gy / H * 100) + '%';
      ylabels.appendChild(yl);
    }

    var pts = rows.map(function (r, i) {
      var x = rows.length === 1 ? W / 2 : (i / (rows.length - 1)) * W;
      var y = bottom - (values[i] / nice) * (bottom - top);
      return { x: x, y: y, row: r, v: values[i] };
    });
    var linePath = smoothPath(pts, top, bottom);
    var areaPath = linePath + ' L ' + pts[pts.length - 1].x + ' ' + bottom +
      ' L ' + pts[0].x + ' ' + bottom + ' Z';

    var area = document.createElementNS(SVGNS, 'path');
    area.setAttribute('d', areaPath); area.setAttribute('class', 'traffic-area');
    svg.appendChild(area);
    var curve = document.createElementNS(SVGNS, 'path');
    curve.setAttribute('d', linePath); curve.setAttribute('class', 'traffic-line');
    svg.appendChild(curve);

    // 峰值点标记
    var pk = pts[peakIdx];
    if (pk) {
      var pd = document.createElementNS(SVGNS, 'circle');
      pd.setAttribute('cx', pk.x); pd.setAttribute('cy', pk.y);
      pd.setAttribute('r', '4'); pd.setAttribute('class', 'traffic-peak');
      svg.appendChild(pd);
    }

    // 悬停十字线 + 圆点
    var hLine = document.createElementNS(SVGNS, 'line');
    hLine.setAttribute('y1', top); hLine.setAttribute('y2', bottom);
    hLine.setAttribute('class', 'traffic-hover-line hidden');
    svg.appendChild(hLine);
    var hDot = document.createElementNS(SVGNS, 'circle');
    hDot.setAttribute('r', '5'); hDot.setAttribute('class', 'traffic-hover-dot hidden');
    svg.appendChild(hDot);

    plot.appendChild(svg);
    plot.appendChild(ylabels);

    // X 轴时间标签（最多 6 个）
    var xlabels = el('div', 'traffic-xlabels');
    var stepX = Math.max(1, Math.ceil(rows.length / 6));
    pts.forEach(function (p, i) {
      if (i % stepX === 0 || i === pts.length - 1) {
        var lb = el('span', 'traffic-xlabel', String(p.row.hour || '').slice(-5));
        lb.style.left = (p.x / W * 100) + '%';
        xlabels.appendChild(lb);
      }
    });
    plot.appendChild(xlabels);

    var tip = el('div', 'traffic-tip hidden');
    plot.appendChild(tip);
    wrap.appendChild(plot);

    // 悬停交互：按鼠标位置找最近采样点
    svg.addEventListener('mousemove', function (ev) {
      var rect = svg.getBoundingClientRect();
      var ratio = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
      var idx = Math.round(ratio * (pts.length - 1));
      var p = pts[idx];
      if (!p) { return; }
      hLine.setAttribute('x1', p.x); hLine.setAttribute('x2', p.x);
      hLine.classList.remove('hidden');
      hDot.setAttribute('cx', p.x); hDot.setAttribute('cy', p.y);
      hDot.classList.remove('hidden');
      tip.innerHTML = '';
      tip.appendChild(el('div', 'traffic-tip-time', p.row.hour || ''));
      tip.appendChild(el('div', 'traffic-tip-val', fmtBytes(p.v)));
      var left = (p.x / W * 100);
      tip.style.left = Math.max(9, Math.min(91, left)) + '%';
      tip.style.top = Math.max(4, (p.y / H * 100) - 2) + '%';
      tip.classList.remove('hidden');
    });
    svg.addEventListener('mouseleave', function () {
      hLine.classList.add('hidden'); hDot.classList.add('hidden'); tip.classList.add('hidden');
    });
    return wrap;
  }

  var AI_TYPE_ICON = {
    '手机': '📱', '平板': '📲', '笔记本': '💻', '台式机': '🖥️',
    '电视': '📺', '摄像头': '📷', '路由器': '📡', '打印机': '🖨️',
    '智能音箱': '🔊', '游戏机': '🎮', '智能家居': '🏠',
    '服务器/NAS': '🗄️', '其他设备': '📦'
  };

  function aiTypeCell(device) {
    var box = el('div', 'ai-badge');
    if (!device.ai_type) {
      box.appendChild(el('span', 'tag', '— 待识别'));
      return box;
    }
    var tag = el('span', 'tag tag-ai',
      (AI_TYPE_ICON[device.ai_type] || '✨') + ' ' + device.ai_type);
    tag.title = (device.ai_type_reason || 'AI 推断') +
      '（置信度：' + (device.ai_type_confidence || '低') + '，仅供参考）';
    box.appendChild(tag);
    if (device.ai_type_reason) {
      box.appendChild(el('span', 'why', device.ai_type_reason));
    }
    return box;
  }

  function renderDeviceTable(devices, withActions) {
    if (!devices.length) {
      return emptyStateContent('还没有扫描到设备',
        '可能是刚启动，或者网段没推断出来。点右上角「立即扫描」再试一轮。');
    }
    var wrap = el('div', 'table-wrap');
    var table = el('table');
    var thead = el('thead');
    var hr = el('tr');
    ['设备', 'IP', 'MAC', '厂商', 'AI 类型', '最后出现', '状态'].forEach(function (h) {
      hr.appendChild(el('th', '', h));
    });
    if (withActions) { hr.appendChild(el('th', '', '操作')); }
    thead.appendChild(hr);
    table.appendChild(thead);
    var tbody = el('tbody');
    devices.forEach(function (d) {
      var tr = el('tr');

      var nameTd = el('td');
      nameTd.setAttribute('data-label', '设备');
      var nameBox = el('div', 'device-cell');
      nameBox.appendChild(el('div', 'device-name', d.alias || d.hostname || '（未命名）'));
      if (d.is_random) { nameBox.appendChild(el('span', 'tag tag-warn', '随机 MAC')); }
      nameTd.appendChild(nameBox);
      tr.appendChild(nameTd);

      var ipTd = el('td', 'mono', d.ip || '-');
      ipTd.setAttribute('data-label', 'IP');
      tr.appendChild(ipTd);

      var macTd = el('td', 'mono', d.mac || '-');
      macTd.setAttribute('data-label', 'MAC');
      macTd.title = d.mac || '';
      tr.appendChild(macTd);

      var vTd = el('td');
      vTd.setAttribute('data-label', '厂商');
      var vendorText = el('span', 'ellipsis', d.vendor || '未知厂商');
      vendorText.title = d.vendor || '';
      vTd.appendChild(vendorText);
      tr.appendChild(vTd);

      var aiTd = el('td');
      aiTd.setAttribute('data-label', 'AI 类型');
      aiTd.appendChild(aiTypeCell(d));
      tr.appendChild(aiTd);

      var lTd = el('td', 'mono', fmtTs(d.last_seen));
      lTd.setAttribute('data-label', '最后出现');
      tr.appendChild(lTd);

      var sTd = el('td');
      sTd.setAttribute('data-label', '状态');
      sTd.appendChild(el('span', 'tag ' + (d.trusted ? 'tag-ok' : 'tag-danger'),
        d.trusted ? '✓ 已信任' : '! 陌生'));
      tr.appendChild(sTd);

      if (withActions) {
        var aTd = el('td');
        aTd.setAttribute('data-label', '操作');
        var actions = el('div', 'table-actions');
        var aiBtn = el('button', 'btn btn-sm', d.ai_type ? '↻ 重新识别' : '✨ AI 识别');
        aiBtn.onclick = function () { profileDevice(d); };
        actions.appendChild(aiBtn);
        if (d.trusted) {
          var un = el('button', 'btn btn-sm', '取消信任');
          un.onclick = function () { untrustDevice(d); };
          actions.appendChild(un);
        } else {
          var trust = el('button', 'btn btn-sm btn-primary', '信任');
          trust.onclick = function () { trustDevice(d); };
          actions.appendChild(trust);
        }
        aTd.appendChild(actions);
        tr.appendChild(aTd);
      }
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function emptyStateContent(title, sub) {
    var box = el('div', 'empty');
    box.appendChild(el('div', 'empty-icon', '🗂️'));
    box.appendChild(el('div', 'empty-title', title));
    box.appendChild(el('div', 'empty-sub', sub));
    return box;
  }

  function profileDevice(device) {
    var name = device.alias || device.hostname || device.ip;
    confirmDialog('AI 识别设备类型',
      '根据厂商、MAC 特征和主机名线索推断「' + name + '」的设备类型。\n' +
      '结果只是参考，不会改变信任状态或告警判定。',
      null, function () {
        api('/api/devices/profile', { method: 'POST', body: { mac: device.mac } })
          .then(function () {
            loadPage('devices', true);
          })
          .catch(function (err) {
            alert('识别失败：' + err.message + '\n' + (err.hint || ''));
          });
      });
  }

  // ---------------------------------------------------------------- 设备
  function trustDevice(device) {
    confirmDialog(
      '信任这台设备',
      '信任后它不再触发陌生设备告警。\nIP：' + device.ip + '\nMAC：' + device.mac +
      '\n可以给它起个别名，方便以后认出来。10 秒内可以撤销。',
      '别名（可选，例如「客厅电视」）',
      function (alias) {
        api('/api/devices/trust', { method: 'POST', body: { mac: device.mac, alias: alias || '' } })
          .then(function (res) {
            showUndo('已信任 ' + (alias || device.ip), res.data.audit_id);
            loadPage('devices', true);
          })
          .catch(function (err) { alert('信任失败：' + err.message + ' ' + (err.hint || '')); });
      });
  }

  function untrustDevice(device) {
    confirmDialog('取消信任', '取消后这台设备会重新被当作陌生设备，下次扫描可能再次告警。',
      null, function () {
        api('/api/devices/untrust', { method: 'POST', body: { mac: device.mac } })
          .then(function () { loadPage('devices', true); })
          .catch(function (err) { alert('操作失败：' + err.message); });
      });
  }

  function renderDevices(container, data) {
    container.innerHTML = '';
    var devices = data.devices || [];
    var aiCount = devices.filter(function (d) { return !!d.ai_type; }).length;
    var headAction = el('span', 'ai-note', '✨ AI 已识别 ' + aiCount + ' / ' + devices.length + ' 台');
    var card = el('div', 'card');
    card.appendChild(cardHead('设备清单',
      '「陌生」表示 MAC 不在白名单里。✨ 设备类型是 AI 参考信息，不会改变信任状态或告警判定。',
      headAction));
    card.appendChild(renderDeviceTable(devices, true));
    container.appendChild(card);
  }

  // ---------------------------------------------------------------- 告警
  function renderAlerts(container, data) {
    container.innerHTML = '';
    var filters = el('div', 'filters');
    var levelSel = el('select', 'input');
    levelSel.innerHTML = '<option value="">全部级别</option>' +
      '<option value="3">🔴 高危</option><option value="2">🟡 注意</option>' +
      '<option value="1">🟢 提示</option>';
    levelSel.value = STATE.alertFilter.level;
    levelSel.onchange = function () { STATE.alertFilter.level = levelSel.value; loadPage('alerts', true); };
    var catSel = el('select', 'input');
    catSel.innerHTML = '<option value="">全部来源</option>' +
      '<option value="lan">局域网</option><option value="host">主机</option>' +
      '<option value="site">站点</option><option value="system">系统</option>';
    catSel.value = STATE.alertFilter.category;
    catSel.onchange = function () { STATE.alertFilter.category = catSel.value; loadPage('alerts', true); };
    filters.appendChild(levelSel);
    filters.appendChild(catSel);
    container.appendChild(filters);

    var unsent = data.unsent || [];
    if (unsent.length) {
      container.appendChild(el('div', 'banner banner-warn',
        '⚠ 有 ' + unsent.length + ' 条告警未送达钉钉（推送失败或未配置通道），看板仍可查看。'));
    }

    var alerts = data.alerts || [];
    if (!alerts.length) {
      emptyState(container, '没有告警', '当前筛选条件下没有记录。可以放宽筛选，或者点右上角「刷新」再扫一轮。');
      return;
    }

    var timeline = el('div', 'timeline alert-timeline');
    alerts.forEach(function (a) {
      var item = el('div', 'timeline-item level-' + (a.level || 1));
      item.setAttribute('data-alert-id', String(a.id));
      item.appendChild(levelTag(a.level));
      var body = el('div', 'timeline-body');
      var titleRow = el('div', 'timeline-title-row');
      titleRow.appendChild(el('span', 'timeline-title', a.title));
      if (a.count > 1) {
        titleRow.appendChild(document.createTextNode(' '));
        titleRow.appendChild(el('span', 'tag', '累计 ' + a.count + ' 次'));
      }
      body.appendChild(titleRow);
      body.appendChild(el('div', 'timeline-time',
        fmtTs(a.last_ts) + ' · ' + a.rule_id + ' · 通知：' + notifyText(a.notify_status)));
      if (a.detail) { body.appendChild(el('div', 'detail-pre', a.detail)); }

      // 来源标注（FR-34）：规则判定与 AI 研判分开
      body.appendChild(el('div', 'tag tag-ai', '✓ 规则判定 · ' + a.rule_id));
      if (a.ai) {
        var aiBox = el('div', 'detail-pre ai-box');
        aiBox.appendChild(el('div', 'ai-box-title', '✨ AI 研判 · 仅供参考，不作为判据'));
        if (a.ai.risk) { aiBox.appendChild(el('div', '', '风险定级：' + a.ai.risk)); }
        if (a.ai.cause) { aiBox.appendChild(el('div', '', '可能原因：' + a.ai.cause)); }
        if (a.ai.actions && a.ai.actions.length) {
          aiBox.appendChild(el('div', 'ai-box-sub', '处置建议：'));
          a.ai.actions.forEach(function (s, i) {
            aiBox.appendChild(el('div', '', (i + 1) + '. ' + s));
          });
        }
        body.appendChild(aiBox);
      }

      var actions = el('div', 'table-actions');
      var fp = el('button', 'btn btn-sm', '🚫 标为误报');
      fp.onclick = function () { markFalsePositive(a, item); };
      actions.appendChild(fp);
      body.appendChild(actions);
      item.appendChild(body);
      timeline.appendChild(item);
    });
    container.appendChild(timeline);
  }

  function notifyText(status) {
    var map = {
      sent: '已送达', backup: '备用通道送达', failed: '未送达',
      pending: '待发送', skipped_night: '夜间推迟（次日汇总）',
      skipped_dedup: '去重未推'
    };
    return map[status] || status;
  }

  function markFalsePositive(alert, item) {
    confirmDialog('标为误报',
      '这条告警会立即从列表清除，同类问题不再重复告警；' +
      '如果它关联了设备，会自动加入白名单。10 秒内可以撤销。',
      null, function () {
        api('/api/alerts/false-positive', { method: 'POST', body: { id: alert.id } })
          .then(function (res) {
            // 立即从当前列表移除，不整页重刷，视觉上"点亮即清除"
            if (item && item.parentNode) {
              item.classList.add('fp-removing');
              setTimeout(function () {
                if (item.parentNode) { item.parentNode.removeChild(item); }
                // 移除后如果列表空了，补一个空态
                var tl = $('page-alerts').querySelector('.timeline');
                if (tl && !tl.children.length) { loadPage('alerts', true); }
              }, 220);
            } else {
              loadPage('alerts', true);
            }
            showUndo('已标为误报，已从列表清除', res.data.audit_id);
          })
          .catch(function (err) { alert('操作失败：' + err.message); });
      });
  }

  // ---------------------------------------------------------------- 日志检索
  function renderLogs(container, data) {
    container.innerHTML = '';
    var filters = el('div', 'filters');

    var ruleSel = el('select', 'input');
    ruleSel.innerHTML = '<option value="">全部类型</option>' +
      '<option value="FR-15">可疑路径探测</option>' +
      '<option value="FR-16">Webshell 特征</option>';
    ruleSel.value = STATE.logFilter.rule;
    ruleSel.onchange = function () { STATE.logFilter.rule = ruleSel.value; loadPage('logs', true); };

    var ipInput = el('input', 'input');
    ipInput.placeholder = '来源 IP';
    ipInput.value = STATE.logFilter.ip;
    var kwInput = el('input', 'input');
    kwInput.placeholder = '路径关键字';
    kwInput.value = STATE.logFilter.q;

    var sinceInput = el('input', 'input');
    sinceInput.type = 'date';
    sinceInput.value = STATE.logFilter.since;
    var untilInput = el('input', 'input');
    untilInput.type = 'date';
    untilInput.value = STATE.logFilter.until;

    var searchBtn = el('button', 'btn btn-primary', '检索');
    searchBtn.onclick = function () {
      STATE.logFilter.ip = ipInput.value.trim();
      STATE.logFilter.q = kwInput.value.trim();
      STATE.logFilter.since = sinceInput.value;
      STATE.logFilter.until = untilInput.value;
      loadPage('logs', false);
    };

    filters.appendChild(ruleSel);
    filters.appendChild(ipInput);
    filters.appendChild(kwInput);
    filters.appendChild(sinceInput);
    filters.appendChild(untilInput);
    filters.appendChild(searchBtn);
    container.appendChild(filters);

    var hits = data.hits || [];
    var card = el('div', 'card');
    card.appendChild(el('div', 'card-title', '命中记录（共 ' + (data.total || 0) + ' 条）'));
    card.appendChild(el('div', 'card-sub',
      '只入库命中的记录，不保存访问原文，URL 查询参数已剥离。'));
    if (!hits.length) {
      card.appendChild(el('div', 'empty-sub', '没有符合条件的记录。'));
      container.appendChild(card);
      return;
    }
    var wrap = el('div', 'table-wrap');
    var table = el('table');
    var thead = el('thead');
    var hr = el('tr');
    ['时间', '来源 IP', '方法', '路径', '状态码', '命中规则', '站点'].forEach(function (h) {
      hr.appendChild(el('th', '', h));
    });
    thead.appendChild(hr);
    table.appendChild(thead);
    var tbody = el('tbody');
    hits.forEach(function (h) {
      var tr = el('tr');
      var cells = [
        ['时间', fmtTs(h.ts), 'mono'],
        ['来源 IP', h.src_ip, 'mono'],
        ['方法', h.method, ''],
        ['路径', h.path, 'mono'],
        ['状态码', h.status_code, 'num'],
        ['命中规则', h.rule_name || h.rule_id, ''],
        ['站点', h.site, '']
      ];
      cells.forEach(function (c) {
        var td = el('td', c[2], c[1]);
        td.setAttribute('data-label', c[0]);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    card.appendChild(wrap);
    container.appendChild(card);
  }

  // ---------------------------------------------------------------- 日报
  function renderReports(container, data) {
    container.innerHTML = '';
    var days = data || [];
    if (!days.length) {
      emptyState(container, '还没有日报', '日报每天 07:30 生成，也可以到设置页手动生成一份。');
      return;
    }
    var card = el('div', 'card');
    card.appendChild(cardHead('日报存档（保留 180 天）',
      '每天 07:30 自动生成，也可以到设置页手动生成一份。'));
    var wrap = el('div', 'table-wrap');
    var table = el('table');
    var thead = el('thead');
    var hr = el('tr');
    ['日期', '生成时间', '推送', '操作'].forEach(function (h) { hr.appendChild(el('th', '', h)); });
    thead.appendChild(hr);
    table.appendChild(thead);
    var tbody = el('tbody');
    days.forEach(function (d) {
      var tr = el('tr');
      var cells = [['日期', d.day, 'mono'], ['生成时间', fmtTs(d.created_ts), 'mono'],
                   ['推送', d.pushed ? '已推送' : '仅存档', '']];
      cells.forEach(function (c) {
        var td = el('td', c[2], c[1]);
        td.setAttribute('data-label', c[0]);
        tr.appendChild(td);
      });
      var actionTd = el('td');
      actionTd.setAttribute('data-label', '操作');
      var btn = el('button', 'btn btn-sm', '查看');
      btn.onclick = function () { loadReport(d.day); };
      actionTd.appendChild(btn);
      tr.appendChild(actionTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    card.appendChild(wrap);
    container.appendChild(card);
  }

  function loadReport(day) {
    var container = $('page-reports');
    skeleton(container, 4);
    api('/api/reports/' + encodeURIComponent(day)).then(function (res) {
      renderReportDetail(container, res.data);
    }).catch(function (err) {
      errorState(container, '读取 ' + day + ' 的日报', err, function () { loadReport(day); });
    });
  }

  function renderReportDetail(container, payload) {
    container.innerHTML = '';
    var data = payload.data || {};
    var back = el('button', 'btn btn-sm', '← 返回列表');
    back.onclick = function () { loadPage('reports', false); };
    container.appendChild(back);

    var card = el('div', 'card');
    card.appendChild(cardHead('NetGuard 日报 · ' + payload.day,
      '数据范围：' + ((data.range || []).join(' 至 ') || '—')));
    var kv = el('dl', 'kv');
    [['数据范围', (data.range || []).join(' 至 ')],
     ['在线设备峰值', data.peak_online + ' 台'],
     ['新增设备', data.new_device_count + ' 台'],
     ['离线设备', data.offline_count + ' 台'],
     ['告警', '高危 ' + ((data.alerts || {}).high || 0) + ' / 注意 ' +
        ((data.alerts || {}).notice || 0) + ' / 提示 ' + ((data.alerts || {}).info || 0)],
     ['流量峰值', (data.traffic_peak && data.traffic_peak.hour)
        ? data.traffic_peak.hour + '（' + fmtBytes(data.traffic_peak.bytes) + '）' : '无数据'],
     ['夜间推迟告警', (data.night_deferred || 0) + ' 条']
    ].forEach(function (pair) {
      kv.appendChild(el('dt', '', pair[0]));
      kv.appendChild(el('dd', '', pair[1]));
    });
    card.appendChild(kv);

    var site = data.site_top3 || [];
    if (site.length) {
      card.appendChild(el('div', 'card-title', '站点异常前三条'));
      var ul = el('div', 'timeline');
      site.forEach(function (s) {
        var item = el('div', 'timeline-item');
        var body = el('div', 'timeline-body');
        body.appendChild(el('div', 'timeline-title', s.name + '（' + s.rule_id + '）'));
        body.appendChild(el('div', 'timeline-time', s.count + ' 次'));
        item.appendChild(body);
        ul.appendChild(item);
      });
      card.appendChild(ul);
    }

    var compare = payload.compare || {};
    if (compare.available && compare.flagged) {
      card.appendChild(el('div', 'banner banner-warn',
        '对比上周同日（' + compare.last_week_day + '）：' + (compare.notes || []).join('；')));
    }

    var ai = payload.ai;
    card.appendChild(el('div', 'card-title', 'AI 段落'));
    if (!ai) {
      card.appendChild(el('div', 'card-sub',
        'AI 不可用或未配置，本期只有纯数据部分。格式不变，仅去掉总结段落。'));
    } else {
      card.appendChild(el('div', 'tag', 'AI 研判（仅供参考，不作为判据）'));
      card.appendChild(el('div', 'detail-pre', ai.summary || ''));
      if (ai.notice) { card.appendChild(el('div', 'card-sub', '今日注意：' + ai.notice)); }
      if (ai.steps && ai.steps.length) {
        card.appendChild(el('div', 'card-title', '排查步骤'));
        var steps = el('div', 'detail-pre');
        ai.steps.forEach(function (s, i) { steps.appendChild(el('div', '', (i + 1) + '. ' + s)); });
        card.appendChild(steps);
      }
    }
    container.appendChild(card);
  }

  // ---------------------------------------------------------------- 白名单
  function renderWhitelist(container, data) {
    container.innerHTML = '';
    var card = el('div', 'card');
    card.appendChild(cardHead('白名单设备',
      '白名单里的设备不会触发陌生设备告警。'));
    var list = data.whitelist || [];
    if (!list.length) {
      card.appendChild(el('div', 'empty-sub', '白名单还是空的。到设备页点「信任」把自家设备加进来。'));
    } else {
      var wrap = el('div', 'table-wrap');
      var table = el('table');
      var thead = el('thead');
      var hr = el('tr');
      ['MAC', '别名', '来源'].forEach(function (h) { hr.appendChild(el('th', '', h)); });
      thead.appendChild(hr);
      table.appendChild(thead);
      var tbody = el('tbody');
      list.forEach(function (item) {
        var tr = el('tr');
        [['MAC', item.mac, 'mono'], ['别名', item.alias || '-', ''],
         ['来源', item.source, '']].forEach(function (c) {
          var td = el('td', c[2], c[1]);
          td.setAttribute('data-label', c[0]);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      card.appendChild(wrap);
    }
    container.appendChild(card);

    var scard = el('div', 'card');
    scard.appendChild(cardHead('误报抑制规则',
      '标为误报后，同类问题不再重复告警。'));
    var sup = data.suppressions || [];
    if (!sup.length) {
      scard.appendChild(el('div', 'empty-sub', '还没有误报标记。'));
    } else {
      var wrap2 = el('div', 'table-wrap');
      var table2 = el('table');
      var thead2 = el('thead');
      var hr2 = el('tr');
      ['规则', '目标', '原因', '时间'].forEach(function (h) { hr2.appendChild(el('th', '', h)); });
      thead2.appendChild(hr2);
      table2.appendChild(thead2);
      var tbody2 = el('tbody');
      sup.forEach(function (s) {
        var tr = el('tr');
        [['规则', s.rule_id, 'mono'], ['目标', s.target_key, 'mono'],
         ['原因', s.reason, ''], ['时间', fmtTs(s.created_ts), 'mono']].forEach(function (c) {
          var td = el('td', c[2], c[1]);
          td.setAttribute('data-label', c[0]);
          tr.appendChild(td);
        });
        tbody2.appendChild(tr);
      });
      table2.appendChild(tbody2);
      wrap2.appendChild(table2);
      scard.appendChild(wrap2);
    }
    container.appendChild(scard);
  }

  // ---------------------------------------------------------------- 设置
  function secretField(label, key, placeholder, configured, inputs) {
    var box = el('div');
    box.appendChild(el('label', 'field-label', label + (configured ? '（已配置，留空则保持不变）' : '')));
    var input = el('input', 'input');
    input.type = 'password';
    input.placeholder = configured ? '已配置，留空保持不变' : placeholder;
    input.autocomplete = 'off';
    inputs[key] = input;
    box.appendChild(input);
    if (configured) {
      var clear = el('button', 'btn btn-ghost btn-sm', '清除这一项');
      clear.style.marginTop = '8px';
      clear.onclick = function () {
        if (!confirm('确定清除「' + label + '」？清除后需要重新填写才能恢复功能。')) { return; }
        var body = {};
        body[key] = null;
        api('/api/settings', { method: 'POST', body: body })
          .then(function () { loadPage('settings', true); alert('已清除。'); })
          .catch(function (err) { alert('清除失败：' + err.message); });
      };
      box.appendChild(clear);
    }
    return box;
  }

  function toggleField(label, key, checked, inputs) {
    var box = el('div');
    box.appendChild(el('label', 'field-label', label));
    var sel = el('select', 'input');
    [['false', '关闭'], ['true', '开启']].forEach(function (opt) {
      var o = el('option', '', opt[1]);
      o.value = opt[0];
      if (String(checked) === opt[0]) { o.selected = true; }
      sel.appendChild(o);
    });
    inputs[key] = sel;
    box.appendChild(sel);
    return box;
  }

  function textField(label, key, value, placeholder, inputs) {
    var box = el('div');
    box.appendChild(el('label', 'field-label', label));
    var input = el('input', 'input');
    input.value = value === null || value === undefined ? '' : value;
    input.placeholder = placeholder || '';
    inputs[key] = input;
    box.appendChild(input);
    return box;
  }

  function saveChannel(inputs, keys) {
    var body = {};
    keys.forEach(function (key) {
      var node = inputs[key];
      if (!node) { return; }
      var raw = node.value;
      if (key === 'dingtalk.enabled' || key === 'ai.enabled' ||
          key === 'ai.desensitize' || key === 'ai.device_profile_enabled') {
        body[key] = raw === 'true';
      } else if (key === 'ai.device_profile_per_round') {
        var limit = parseInt(raw, 10);
        body[key] = isNaN(limit) ? 4 : Math.max(1, Math.min(20, limit));
      } else if (node.type === 'password') {
        // 留空表示不改，避免把已配置的密钥冲掉
        if (raw.trim()) { body[key] = raw.trim(); }
      } else {
        body[key] = raw.trim();
      }
    });
    api('/api/settings', { method: 'POST', body: body })
      .then(function () { loadPage('settings', true); alert('已保存，立即生效。'); })
      .catch(function (err) { alert('保存失败：' + err.message + '\n' + (err.hint || '')); });
  }

  function renderSettings(container, data) {
    container.innerHTML = '';
    var cin = {};
    var dt = data.dingtalk;
    var ai = data.ai || {};

    var chan = el('div', 'card');
    chan.appendChild(cardHead('推送与 AI 通道',
      '钉钉和 DeepSeek 在这里填，保存后立即生效。密钥只写进本机 config/config.json，看板不会回显明文。'));

    // ---- 钉钉 ----
    chan.appendChild(sectionHead('🔔 钉钉机器人'));
    var dtGrid = el('div', 'form-grid');
    dtGrid.appendChild(toggleField('启用钉钉推送', 'dingtalk.enabled', dt.enabled, cin));
    dtGrid.appendChild(textField('自定义关键词（不用加签就填这个）', 'dingtalk.keyword',
      dt.keyword, '例如 NetGuard', cin));
    dtGrid.appendChild(secretField('机器人 Webhook 地址', 'dingtalk.webhook',
      'https://oapi.dingtalk.com/robot/send?access_token=...', dt.configured, cin));
    dtGrid.appendChild(secretField('加签密钥（选了加签才填）', 'dingtalk.secret',
      'SEC 开头的密钥', dt.has_secret, cin));
    dtGrid.appendChild(secretField('备用 Webhook（可选）', 'dingtalk.backup_webhook',
      '主通道失败时自动改走这里', dt.has_backup, cin));
    chan.appendChild(dtGrid);

    var dtBtnRow = el('div', 'action-row');
    var dtSave = el('button', 'btn btn-primary', '💾 保存钉钉设置');
    dtSave.onclick = function () { saveChannel(cin, ['dingtalk.enabled', 'dingtalk.keyword',
      'dingtalk.webhook', 'dingtalk.secret', 'dingtalk.backup_webhook']); };
    dtBtnRow.appendChild(dtSave);
    var dtTest = el('button', 'btn', '📤 发一条测试消息');
    dtTest.onclick = function () {
      dtTest.disabled = true;
      dtTest.textContent = '发送中…';
      api('/api/settings/test-dingtalk', { method: 'POST', body: {} })
        .then(function (res) {
          alert('钉钉已收到测试消息（' + res.data.channel + '）。' + (res.data.note || ''));
        })
        .catch(function (err) {
          alert('测试失败：' + err.message + '\n' + (err.hint || ''));
        })
        .then(function () { dtTest.disabled = false; dtTest.textContent = '📤 发一条测试消息'; });
    };
    dtBtnRow.appendChild(dtTest);
    chan.appendChild(dtBtnRow);

    // ---- DeepSeek ----
    chan.appendChild(sectionHead('🤖 DeepSeek 研判'));
    var aiGrid = el('div', 'form-grid');
    aiGrid.appendChild(toggleField('启用 AI 研判', 'ai.enabled', ai.enabled, cin));
    aiGrid.appendChild(textField('模型', 'ai.model', ai.model, 'deepseek-chat', cin));
    aiGrid.appendChild(secretField('API Key', 'ai.api_key', 'sk- 开头的密钥', ai.has_key, cin));
    aiGrid.appendChild(textField('接口地址', 'ai.base_url', ai.base_url,
      'https://api.deepseek.com', cin));
    aiGrid.appendChild(toggleField('发往 AI 前脱敏', 'ai.desensitize',
      ai.desensitize !== false, cin));
    aiGrid.appendChild(toggleField('自动识别新设备类型', 'ai.device_profile_enabled',
      ai.device_profile_enabled !== false, cin));
    aiGrid.appendChild(textField('每轮最多识别台数', 'ai.device_profile_per_round',
      ai.device_profile_per_round === undefined ? 4 : ai.device_profile_per_round, '4', cin));
    chan.appendChild(aiGrid);

    var aiHint = el('div', 'field-hint',
      '✨ AI 已识别 ' + (ai.device_profile_count || 0) + ' / ' + (ai.device_count || 0) +
      ' 台设备。设备类型仅供参考，不参与告警判定；识别失败会自动降级。');
    chan.appendChild(aiHint);

    var aiBtnRow = el('div', 'action-row');
    var aiSave = el('button', 'btn btn-primary', '💾 保存 AI 设置');
    aiSave.onclick = function () { saveChannel(cin, ['ai.enabled', 'ai.model',
      'ai.api_key', 'ai.base_url', 'ai.desensitize',
      'ai.device_profile_enabled', 'ai.device_profile_per_round']); };
    aiBtnRow.appendChild(aiSave);
    var aiTest = el('button', 'btn', '🔌 测试连通');
    aiTest.onclick = function () {
      aiTest.disabled = true;
      aiTest.textContent = '测试中…';
      api('/api/settings/test-ai', { method: 'POST', body: {} })
        .then(function (res) {
          alert('DeepSeek 连通正常（模型 ' + res.data.model + '）。' +
                (res.data.reply ? '\n模型回复：' + res.data.reply : ''));
        })
        .catch(function (err) {
          alert('测试失败：' + err.message + '\n' + (err.hint || ''));
        })
        .then(function () { aiTest.disabled = false; aiTest.textContent = '🔌 测试连通'; });
    };
    aiBtnRow.appendChild(aiTest);
    chan.appendChild(aiBtnRow);
    container.appendChild(chan);

    // ---- 阈值 ----
    var card = el('div', 'card');
    card.appendChild(cardHead('阈值与节奏', '改完点保存立即生效，下一轮扫描就用新值。'));
    var fields = [
      ['thresholds.traffic_surge_bytes', '流量突增阈值（字节）', data.thresholds.traffic_surge_bytes],
      ['thresholds.ssh_fail_count', 'SSH 失败次数阈值', data.thresholds.ssh_fail_count],
      ['thresholds.site_404_count', '站点 404 次数阈值', data.thresholds.site_404_count],
      ['thresholds.site_login_fail_count', '后台登录失败阈值', data.thresholds.site_login_fail_count],
      ['thresholds.site_cc_requests', 'CC 请求数阈值', data.thresholds.site_cc_requests],
      ['thresholds.site_5xx_ratio', '5xx 比例阈值（0~1）', data.thresholds.site_5xx_ratio],
      ['thresholds.site_5xx_min_samples', '5xx 最小样本数', data.thresholds.site_5xx_min_samples],
      ['network.interval_seconds', '扫描间隔（秒）', data.network.interval_seconds],
      ['alerts.dedup_window_minutes', '去重窗口（分钟）', data.alerts.dedup_window_minutes],
      ['alerts.escalate_after_count', '升级阈值（累计次数）', data.alerts.escalate_after_count],
      ['report.time', '日报时间（HH:MM）', data.report.time]
    ];
    var inputs = {};
    var grid = el('div', 'form-grid');
    fields.forEach(function (f) {
      var box = el('div');
      box.appendChild(el('label', 'field-label', f[1]));
      var input = el('input', 'input');
      input.value = f[2];
      inputs[f[0]] = input;
      box.appendChild(input);
      grid.appendChild(box);
    });
    card.appendChild(grid);
    var save = el('button', 'btn btn-primary', '💾 保存阈值');
    save.onclick = function () {
      var body = {};
      Object.keys(inputs).forEach(function (key) {
        var raw = inputs[key].value;
        if (key === 'report.time') { body[key] = raw; }
        else if (key === 'thresholds.site_5xx_ratio') { body[key] = parseFloat(raw); }
        else { body[key] = parseInt(raw, 10); }
      });
      api('/api/settings', { method: 'POST', body: body })
        .then(function () { loadPage('settings', true); alert('已保存，下一轮扫描生效。'); })
        .catch(function (err) { alert('保存失败：' + err.message + ' ' + (err.hint || '')); });
    };
    var saveRow = el('div', 'action-row');
    saveRow.appendChild(save);
    card.appendChild(saveRow);
    container.appendChild(card);

    // ---- 状态 ----
    var statusCard = el('div', 'card');
    statusCard.appendChild(cardHead('通道状态', '这里只显示是否已配置，不会显示密钥明文。'));
    var kv = el('dl', 'status-grid');
    [['钉钉推送', data.dingtalk.enabled
        ? (data.dingtalk.configured ? '已启用' : '已启用但没填 webhook')
        : '未启用'],
     ['钉钉安全设置', data.dingtalk.has_secret ? '加签' : (data.dingtalk.keyword ? '自定义关键词' : '未配置')],
     ['备用通道', data.dingtalk.has_backup ? '已配置' : '未配置'],
     ['AI 研判', (data.ai.state || '') + (data.ai.last_error ? '（最近错误：' + data.ai.last_error + '）' : '')],
     ['设备类型识别', (data.ai.device_profile_enabled ? '自动' : '仅手动') +
        ' · 已识别 ' + (data.ai.device_profile_count || 0) + ' 台'],
     ['看板端口', data.web.port],
     ['登录保持', data.web.session_days + ' 天'],
     ['自动刷新', data.web.refresh_seconds + ' 秒'],
     ['口令', data.web.password_configured ? '已设置' : '未设置（首次访问时设置）'],
     ['主机域', data.host.enabled ? '已启用' : '已关闭'],
     ['站点域', data.site.enabled ? '已启用' : '已关闭']
    ].forEach(function (pair) {
      var row = el('div');
      row.appendChild(el('dt', '', pair[0]));
      row.appendChild(el('dd', '', pair[1]));
      kv.appendChild(row);
    });
    statusCard.appendChild(kv);
    container.appendChild(statusCard);

    // ---- 日报 ----
    var reportCard = el('div', 'card');
    reportCard.appendChild(cardHead('手动生成日报',
      '用于验证日报格式与推送链路，会立即推送到钉钉。'));
    var btn = el('button', 'btn', '📄 生成昨天的日报');
    btn.onclick = function () {
      confirmDialog('生成日报', '会立即生成并推送昨天 00:00–24:00 的日报。', null, function () {
        api('/api/report/generate', { method: 'POST', body: {} })
          .then(function (res) {
            alert('日报已生成。' + (res.data.pushed ? '已推送。' : '未推送：' + res.data.error));
            loadPage('reports', false);
          })
          .catch(function (err) { alert('生成失败：' + err.message); });
      });
    };
    var reportRow = el('div', 'action-row');
    reportRow.appendChild(btn);
    reportCard.appendChild(reportRow);
    container.appendChild(reportCard);
  }

  // ---------------------------------------------------------------- 加载器
  var LOADERS = {
    overview: function (container) {
      return api('/api/overview').then(function (res) {
        renderOverview(container, res.data, res.snapshot);
      });
    },
    devices: function (container) {
      return api('/api/devices').then(function (res) { renderDevices(container, res.data); });
    },
    alerts: function (container) {
      var q = [];
      if (STATE.alertFilter.level) { q.push('level=' + STATE.alertFilter.level); }
      if (STATE.alertFilter.category) { q.push('category=' + STATE.alertFilter.category); }
      if (STATE.alertFilter.status) { q.push('status=' + STATE.alertFilter.status); }
      return api('/api/alerts' + (q.length ? '?' + q.join('&') : ''))
        .then(function (res) { renderAlerts(container, res.data); });
    },
    logs: function (container) {
      var q = [];
      if (STATE.logFilter.rule) { q.push('rule=' + encodeURIComponent(STATE.logFilter.rule)); }
      if (STATE.logFilter.ip) { q.push('ip=' + encodeURIComponent(STATE.logFilter.ip)); }
      if (STATE.logFilter.q) { q.push('q=' + encodeURIComponent(STATE.logFilter.q)); }
      if (STATE.logFilter.since) {
        q.push('since=' + Math.floor(new Date(STATE.logFilter.since + 'T00:00:00').getTime() / 1000));
      }
      if (STATE.logFilter.until) {
        q.push('until=' + Math.floor(new Date(STATE.logFilter.until + 'T23:59:59').getTime() / 1000));
      }
      return api('/api/logs' + (q.length ? '?' + q.join('&') : ''))
        .then(function (res) { renderLogs(container, res.data); });
    },
    reports: function (container) {
      return api('/api/reports').then(function (res) { renderReports(container, res.data); });
    },
    whitelist: function (container) {
      return api('/api/whitelist').then(function (res) { renderWhitelist(container, res.data); });
    },
    settings: function (container) {
      return api('/api/settings').then(function (res) { renderSettings(container, res.data); });
    }
  };

  // ---------------------------------------------------------------- 启动
  installIcons();
  api('/api/health').then(function (res) {
    if (res && res.version) { $('ver').textContent = 'v' + res.version; }
  }).catch(function () {});
  checkAuth();
})();
