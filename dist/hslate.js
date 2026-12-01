/* 📮 HSLATE_V1（2026-12-01 先生の指示）家庭学習の「おくれて 出す」
 *  ・家で タイマーを 回したのに 出しわすれた 前の日の シートは、学校の 時間でも あとから 出せる。
 *  ・その日の 分は 今までどおり 学校の 時間には 出せない（HSHONEST_V1 は そのまま）。
 *  ・タイマーを 学校の 時間に はじめた シートは 出せない。3日 すぎたら 出せない。
 *  ・おくれて 出した 分の ごほうびは 半分（連続ボーナスは なし）。先生の 画面では via=late。
 */
(function () {
  'use strict';
  if (window.__HSLATE_V1__) return; window.__HSLATE_V1__ = 1;
  function P() { try { return window.getPlayer ? window.getPlayer() : window.player; } catch (e) { return null; } }
  function md(dk) { var a = String(dk || '').split('-'); return a.length < 3 ? dk : Number(a[1]) + '/' + Number(a[2]); }
  function schoolAt(ts) {
    try { var d = new Date(Number(ts) + 9 * 3600000), w = d.getUTCDay(), m = d.getUTCHours() * 60 + d.getUTCMinutes(); return w >= 1 && w <= 5 && m >= 510 && m < (w === 2 || w === 5 ? 915 : 850); } catch (e) { return false; }
  }
  function dayEnd(dk) { return Date.parse(dk + 'T08:30:00+09:00') + 86400000; }   // その日の シートの しめきり（次の日の 8:30）
  function late() {
    var p = P(); if (!p || !p.homeStudy) return null;
    var s = p.homeStudy.lateSession; if (!s || !s.dayKey) return null;
    var bad = false;
    try {
      if (typeof hsHasLogForDay === 'function' && hsHasLogForDay(hsLogs(), s.dayKey)) bad = true;
      if (Date.now() - dayEnd(s.dayKey) > 3 * 86400000) bad = true;   // 3日 すぎたら おしまい
      if (!s.started) bad = true;
    } catch (e) {}
    if (bad) { try { delete p.homeStudy.lateSession; if (typeof saveData === 'function') saveData(); } catch (e) {} return null; }
    return s;
  }
  function startedAt(s) {   // タイマーを はじめた ころの 時刻（止めて いた ときは 記録が 無いので 終わりの 時刻から さかのぼる）
    var st = Number(s.firstStartTs || s.startTs || 0);
    if (!st && s.elapsedMs) st = dayEnd(s.dayKey) - 1;
    return st;
  }
  function capMin(s) {
    var ms = Number(s.elapsedMs || 0) || 0;
    if (!s.paused && s.startTs) ms += Math.max(0, Math.min(Date.now(), dayEnd(s.dayKey)) - Number(s.startTs));
    return Math.min(300, Math.floor(ms / 60000));
  }
  function render() {
    var box = document.getElementById('hsLateNotice');
    var anchor = document.getElementById('hsReturnNotice');
    var s = late();
    if (!s || !anchor || window.__VIEWAS_ON__) { if (box) box.remove(); return; }
    var st = startedAt(s);
    if (st && schoolAt(st)) { if (box) box.remove(); return; }   // 学校で はじめた ものは 出せない
    if (!box) { box = document.createElement('div'); box.id = 'hsLateNotice'; anchor.parentNode.insertBefore(box, anchor); }
    box.innerHTML = '<div style="background:#fff7ed;border:2px solid #fb923c;border-radius:14px;padding:10px 12px;margin-bottom:10px">'
      + '<div style="font-weight:900;color:#c2410c;font-size:14px">📮 ' + md(s.dayKey) + ' の 家庭学習が まだ 出て いないよ</div>'
      + '<div style="font-size:12px;color:#7c2d12;margin:4px 0 8px">家で タイマーを 回した 分は、おくれて 出せるよ。おくれた ぶん、ごほうびは 半分に なるよ。</div>'
      + '<button type="button" id="hsLateBtn" style="width:100%;background:#f97316;color:#fff;border:0;border-radius:10px;padding:9px;font-weight:900;cursor:pointer">⏰ ' + md(s.dayKey) + ' の 分を おくれて 出す</button></div>';
    document.getElementById('hsLateBtn').onclick = submit;
  }
  var busy = false;
  async function submit() {
    if (busy) return;
    var s = late(); if (!s) { render(); return; }
    var todo = String(s.todo || '').trim(), why = String(s.why || '').trim(), aim = String(s.aim || '').trim();
    if (!todo || !why || !aim) { alert('✏️ ' + md(s.dayKey) + ' の シートに「やること・理由・めあて」が 書かれて いないので 出せないよ。'); return; }
    var cap = capMin(s);
    var m0 = parseInt(String(s.minutesManual || s.minutes || '').replace(/[０-９]/g, function (d) { return String.fromCharCode(d.charCodeAt(0) - 0xFEE0); }), 10) || 0;
    var ans = prompt('⏱ ' + md(s.dayKey) + ' に やった 時間（分）を 入れてね。\n（タイマーでは ' + cap + '分）', String(m0 || cap || ''));
    if (ans === null) return;
    var minutes = Math.max(0, parseInt(String(ans).replace(/[０-９]/g, function (d) { return String.fromCharCode(d.charCodeAt(0) - 0xFEE0); }), 10) || 0);
    if (!minutes) { alert('やった 時間（分）を 数字で 入れてね。'); return; }
    if (minutes > cap + 5) { minutes = cap; alert('⏱ タイマーで はかった 時間は ' + cap + '分 なので、' + cap + '分で 出すね。'); }
    if (!minutes) return;
    busy = true;
    var btn = document.getElementById('hsLateBtn'); if (btn) { btn.disabled = true; btn.textContent = '提出中...'; }
    try {
      var p = P(), logs = hsLogs();
      var r0 = hsRollReward();
      var reward = { kind: r0.kind, coins: Math.floor((r0.coins || 0) / 2), shards: Math.ceil((r0.shards || 0) / 2) };
      var streakAfter = 0; try { streakAfter = hsCalcRequiredStreak([{ dayKey: s.dayKey, restDay: false }].concat(logs), s.dayKey); } catch (e) {}
      var payload = {
        dayKey: s.dayKey, todo: todo, why: why, aim: aim, minutes: minutes,
        endWeather: String(s.endWeather || 'sun'), weatherReason: String(s.weatherReason || '').trim(), nextImprove: String(s.nextImprove || '').trim(),
        selfStudyPlan: todo, weeklyPlan: String(s.weeklyPlan || '').trim(), weeklyReflection: String(s.weeklyReflection || '').trim(),
        restDay: false, planRest: 0, via: 'late', streakAfter: streakAfter,
        rewardKind: reward.kind, rewardCoins: reward.coins, rewardShards: reward.shards, bonusCoins: 0, bonusShards: 0,
        workPhotoAnalysis: '', parentComment: String(s.parentComment || '').trim()
      };
      var res = await fetch('/api/homework/submit', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
      var j = await res.json().catch(function () { return null; });
      if (!res.ok || !j || !j.ok) { alert('⚠️ 提出できませんでした（' + res.status + '）。少しまって、もう一度 おしてね。'); busy = false; if (btn) { btn.disabled = false; btn.textContent = '⏰ おくれて 出す'; } return; }
      if (j.viewOnly) { alert('👀 見るだけモードなので、提出はされないよ（先生用）'); busy = false; return; }
      var already = !!j.alreadySubmitted;
      if (!already) { try { window.__coinWhy = '📮 家庭学習（おくれて提出）'; } catch (e) {} hsGrantRewards(reward, { coins: 0, shards: 0 }); }
      var entry = { kind: 'sheet', v: 2, dayKey: s.dayKey, ts: Date.now(), startTs: s.startTs, endTs: Date.now(), todo: todo, why: why, aim: aim,
        weeklyPlan: payload.weeklyPlan, weeklyReflection: payload.weeklyReflection, minutes: minutes, endWeather: payload.endWeather,
        weatherReason: payload.weatherReason, nextImprove: payload.nextImprove, parentComment: payload.parentComment, restDay: false, planRest: 0,
        reward: already ? { kind: reward.kind, coins: 0, shards: 0 } : reward, bonus: { coins: 0, shards: 0 }, streakAfter: streakAfter, late: 1, dbSubmitted: true, dbId: j.id || null };
      p.homeStudy.logs.unshift(entry);
      p.homeStudy.logs.sort(function (a, b) { return String(b.dayKey || '').localeCompare(String(a.dayKey || '')); });
      if (p.homeStudy.logs.length > 100) p.homeStudy.logs = p.homeStudy.logs.slice(0, 100);
      delete p.homeStudy.lateSession;
      try { if (typeof saveData === 'function') saveData(); } catch (e) {}
      alert('📮 ' + md(s.dayKey) + ' の 家庭学習を 出したよ！\n' + (already ? 'もう 出して あったよ。' : 'おくれた ので ごほうびは 半分：' + (reward.coins ? reward.coins + 'コイン' : reward.shards + 'かけら')) + '\nこんどは その日の うちに 出そうね。');
    } catch (e) {
      alert('⚠️ 提出できませんでした。もう一度 おしてね。');
    }
    busy = false;
    try { hsRender(); } catch (e) {}
    render();
  }
  function hook() {
    try {
      if (typeof hsRender === 'function' && !hsRender.__late) {
        var o = hsRender;
        hsRender = function () { var r = o.apply(this, arguments); try { render(); } catch (e) {} return r; };   // eslint-disable-line no-global-assign
        hsRender.__late = 1;
      }
    } catch (e) {}
  }
  hook(); setTimeout(hook, 1500); setTimeout(function () { hook(); render(); }, 4000);
  window.HSLATE = { render: render, late: late };
})();
