/* 📮 HSLATE_V2（2026-12-02 先生の指示）家庭学習の「おくれて 出す」
 *  ・出しわすれた 前の日（3日前まで・休みの日は のぞく）の 家庭学習を、学校の 時間でも あとから 出せる。
 *    家で やった ことを 学校で シートに 書いて 出す 子も いるので、タイマーが なくても 出せる（V1 から ゆるめた）。
 *  ・その日の 分は 今までどおり 学校の 時間には 出せない（HSHONEST_V1 は そのまま）。
 *  ・おくれて 出した 分の ごほうびは 半分（連続ボーナスは なし）。先生の 画面では via=late。
 *  ・タイマーの 記録が ない ときの「やった 時間」は 180分まで（12/15 先生の指示で 60→180）。
 */
(function () {
  'use strict';
  if (window.__HSLATE_V2__) return; window.__HSLATE_V2__ = 1;
  function P() { try { return window.getPlayer ? window.getPlayer() : window.player; } catch (e) { return null; } }
  function md(dk) { var a = String(dk || '').split('-'); return a.length < 3 ? dk : Number(a[1]) + '/' + Number(a[2]); }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function wd(dk) { try { return '日月火水木金土'[new Date(dk + 'T12:00:00+09:00').getUTCDay()]; } catch (e) { return ''; } }
  function dayEnd(dk) { return Date.parse(dk + 'T08:30:00+09:00') + 86400000; }
  function toNum(v) { return parseInt(String(v == null ? '' : v).replace(/[０-９]/g, function (d) { return String.fromCharCode(d.charCodeAt(0) - 0xFEE0); }), 10) || 0; }
  function today() { try { return hsGetDayKey830(new Date()); } catch (e) { return ''; } }
  function logged(dk) { try { return hsHasLogForDay(hsLogs(), dk); } catch (e) { return false; } }
  function rest(dk) { try { return typeof hsIsRestDay === 'function' && hsIsRestDay(dk); } catch (e) { return false; } }
  function lateSess(dk) { var p = P(); var s = p && p.homeStudy && p.homeStudy.lateSession; return (s && s.dayKey === dk) ? s : null; }
  // 出しわすれの 日（新しい 順）
  function missing() {
    var t = today(); if (!t || typeof hsAddDays !== 'function') return [];
    var out = [];
    for (var i = 1; i <= 3; i++) { var dk = hsAddDays(t, -i); if (!rest(dk) && !logged(dk)) out.push(dk); }
    var p = P(); var ls = p && p.homeStudy && p.homeStudy.lateSession;   // 休みの日でも タイマーを 回して いたら 出せる
    if (ls && ls.dayKey && ls.started && out.indexOf(ls.dayKey) < 0 && !logged(ls.dayKey) && ls.dayKey < t && Date.now() - dayEnd(ls.dayKey) < 3 * 86400000) out.push(ls.dayKey);
    out.sort().reverse();
    return out;
  }
  var NOTIMER_MAX = 180;   // HSLATE_V3（2026-12-15 先生「60分までしか できなかった」）タイマーなしの「やった 時間」は 180分まで
  function capMin(s) {
    if (!s || !s.started) return NOTIMER_MAX;
    var ms = Number(s.elapsedMs || 0) || 0;
    if (!s.paused && s.startTs) ms += Math.max(0, Math.min(Date.now(), dayEnd(s.dayKey)) - Number(s.startTs));
    var m = Math.floor(ms / 60000);
    if (m < 5) return NOTIMER_MAX;   // HSLATE_V3 タイマーが ほとんど 回っていない ときも タイマーなしと 同じ
    return Math.max(1, Math.min(300, m));
  }
  function slot(id, place) {   // 家庭学習の 2つの 画面（週間ビュー・提出シート）に 出す
    var scr = document.getElementById(id); if (!scr) return null;
    var box = scr.querySelector('.hsLateNotice');
    if (!box) { box = document.createElement('div'); box.className = 'hsLateNotice'; place(scr, box); }
    return box;
  }
  function render() {
    var list = (window.__VIEWAS_ON__ ? [] : missing());
    var boxes = [
      slot('screen-homestudy', function (scr, box) { var a = document.getElementById('hsReturnNotice'); if (a && a.parentNode) a.parentNode.insertBefore(box, a); else scr.appendChild(box); }),
      slot('screen-hsweek', function (scr, box) { var h = scr.firstElementChild; if (h && h.nextSibling) scr.insertBefore(box, h.nextSibling); else scr.appendChild(box); })
    ];
    var html = !list.length ? '' : '<div style="background:#fff7ed;border:2px solid #fb923c;border-radius:14px;padding:10px 12px;margin-bottom:10px">'
      + '<div style="font-weight:900;color:#c2410c;font-size:14px">📮 まだ 出して いない 家庭学習が あるよ</div>'
      + '<div style="font-size:12px;color:#7c2d12;margin:4px 0 8px">おうちで やった 分は、学校の 時間でも おくれて 出せるよ。おくれた ぶん、ごほうびは 半分に なるよ。</div>'
      + list.map(function (dk) { return '<button type="button" data-late="' + dk + '" style="width:100%;margin-top:4px;background:#f97316;color:#fff;border:0;border-radius:10px;padding:9px;font-weight:900;cursor:pointer">⏰ ' + md(dk) + '（' + wd(dk) + '）の 分を おくれて 出す</button>'; }).join('')
      + '</div>';
    boxes.forEach(function (box) {
      if (!box) return;
      if (box.__h === html) return; box.__h = html; box.innerHTML = html;
      box.querySelectorAll('[data-late]').forEach(function (b) { b.onclick = function () { openForm(b.getAttribute('data-late')); }; });
    });
  }
  function openForm(dk) {
    var s = lateSess(dk) || {}, cap = capMin(lateSess(dk));
    var old = document.getElementById('hsLateForm'); if (old) old.remove();
    var w = document.createElement('div'); w.id = 'hsLateForm';
    w.style.cssText = 'position:fixed;inset:0;z-index:100000;background:rgba(15,23,42,.55);display:flex;align-items:center;justify-content:center;padding:12px';
    var F = 'width:100%;box-sizing:border-box;border:2px solid #fed7aa;border-radius:10px;padding:8px;font-size:15px;margin:2px 0 8px';
    var L = 'font-size:13px;font-weight:900;color:#7c2d12';
    w.innerHTML = '<div style="background:#fff;border-radius:16px;max-width:460px;width:100%;max-height:92vh;overflow:auto;padding:16px">'
      + '<div style="font-weight:900;font-size:17px;color:#c2410c;margin-bottom:6px">📮 ' + md(dk) + '（' + wd(dk) + '）の 家庭学習を おくれて 出す</div>'
      + '<div style="font-size:12px;color:#64748b;margin-bottom:10px">おうちで やった ことを 思い出して 書こう。ごほうびは 半分だよ。</div>'
      + '<div style="' + L + '">✏️ やったこと</div><textarea id="hlTodo" rows="2" style="' + F + '">' + esc(s.todo) + '</textarea>'
      + '<div style="' + L + '">💡 えらんだ 理由</div><textarea id="hlWhy" rows="2" style="' + F + '">' + esc(s.why) + '</textarea>'
      + '<div style="' + L + '">🎯 めあて</div><textarea id="hlAim" rows="2" style="' + F + '">' + esc(s.aim) + '</textarea>'
      + '<div style="' + L + '">⏱ やった 時間（分）' + (cap !== NOTIMER_MAX ? '　タイマー：' + cap + '分' : '　（' + NOTIMER_MAX + '分まで）') + '</div><input id="hlMin" type="number" inputmode="numeric" min="1" max="' + cap + '" value="' + (toNum(s.minutesManual) || '') + '" style="' + F + '">'
      + '<div style="' + L + '">🌤 できぐあい</div><select id="hlW" style="' + F + '"><option value="sun">☀️ よくできた</option><option value="cloud">⛅ まあまあ</option><option value="rain">☔ むずかしかった</option></select>'
      + '<div style="' + L + '">📝 ふりかえり（そう 思った わけ）</div><textarea id="hlRef" rows="2" style="' + F + '">' + esc(s.weatherReason) + '</textarea>'
      + '<div id="hlMsg" style="color:#dc2626;font-weight:900;font-size:13px;min-height:1em;margin-bottom:6px"></div>'
      + '<div style="display:flex;gap:8px"><button type="button" id="hlCancel" style="flex:1;background:#e5e7eb;border:0;border-radius:10px;padding:10px;font-weight:900">やめる</button>'
      + '<button type="button" id="hlOk" style="flex:2;background:#f97316;color:#fff;border:0;border-radius:10px;padding:10px;font-weight:900">📮 出す</button></div></div>';
    document.body.appendChild(w);
    try { var we = document.getElementById('hlW'); if (s.endWeather) we.value = s.endWeather; } catch (e) {}
    document.getElementById('hlCancel').onclick = function () { w.remove(); };
    document.getElementById('hlOk').onclick = function () { submit(dk, cap, w); };
  }
  var busy = false;
  async function submit(dk, cap, w) {
    if (busy) return;
    var v = function (id) { return String((document.getElementById(id) || {}).value || '').trim(); };
    var msg = document.getElementById('hlMsg');
    var todo = v('hlTodo'), why = v('hlWhy'), aim = v('hlAim'), ref = v('hlRef'), minutes = toNum(v('hlMin'));
    if (!todo || !why || !aim) { msg.textContent = '✏️ やったこと・理由・めあてを 書いてね'; return; }
    if (!minutes) { msg.textContent = '⏱ やった 時間（分）を 数字で 入れてね'; return; }
    if (minutes > cap) { msg.textContent = '⏱ ' + cap + '分までで 入れてね'; return; }
    if (!ref) { msg.textContent = '📝 ふりかえりを 書いてね'; return; }
    if (window.hsVague) { var vq = window.hsVague('todo', todo) || window.hsVague('why', why) || window.hsVague('aim', aim) || window.hsVague('ref', ref); if (vq) { msg.textContent = vq.replace(/\n/g, ' '); return; } }   // HSCONCRETE_V1
    busy = true;
    var ok = document.getElementById('hlOk'); ok.disabled = true; ok.textContent = '提出中...';
    var s = lateSess(dk) || {};
    try {
      var p = P(), logs = hsLogs();
      var r0 = hsRollReward();
      var reward = { kind: r0.kind, coins: Math.floor((r0.coins || 0) / 2), shards: Math.ceil((r0.shards || 0) / 2) };
      var streakAfter = 0; try { streakAfter = hsCalcRequiredStreak([{ dayKey: dk, restDay: false }].concat(logs), dk); } catch (e) {}
      var payload = {
        dayKey: dk, todo: todo, why: why, aim: aim, minutes: minutes,
        endWeather: v('hlW') || 'sun', weatherReason: ref, nextImprove: String(s.nextImprove || '').trim(),
        selfStudyPlan: todo, weeklyPlan: String(s.weeklyPlan || '').trim(), weeklyReflection: String(s.weeklyReflection || '').trim(),
        restDay: false, planRest: 0, via: 'late', streakAfter: streakAfter,
        rewardKind: reward.kind, rewardCoins: reward.coins, rewardShards: reward.shards, bonusCoins: 0, bonusShards: 0,
        workPhotoAnalysis: '', parentComment: String(s.parentComment || '').trim()
      };
      var res = await fetch('/api/homework/submit', { method: 'POST', credentials: 'include', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) });
      var j = await res.json().catch(function () { return null; });
      if (!res.ok || !j || !j.ok) { msg.textContent = '⚠️ 出せませんでした（' + res.status + '）。少し まって もう一度 おしてね'; busy = false; ok.disabled = false; ok.textContent = '📮 出す'; return; }
      if (j.viewOnly) { msg.textContent = '👀 見るだけモードなので 提出されないよ'; busy = false; return; }
      var already = !!j.alreadySubmitted;
      if (!already) { try { window.__coinWhy = '📮 家庭学習（おくれて提出）'; } catch (e) {} hsGrantRewards(reward, { coins: 0, shards: 0 }); }
      p.homeStudy.logs.unshift({ kind: 'sheet', v: 2, dayKey: dk, ts: Date.now(), startTs: s.startTs || null, endTs: Date.now(), todo: todo, why: why, aim: aim,
        weeklyPlan: payload.weeklyPlan, weeklyReflection: payload.weeklyReflection, minutes: minutes, endWeather: payload.endWeather,
        weatherReason: ref, nextImprove: payload.nextImprove, parentComment: payload.parentComment, restDay: false, planRest: 0,
        reward: already ? { kind: reward.kind, coins: 0, shards: 0 } : reward, bonus: { coins: 0, shards: 0 }, streakAfter: streakAfter, late: 1, dbSubmitted: true, dbId: j.id || null });
      p.homeStudy.logs.sort(function (a, b) { return String(b.dayKey || '').localeCompare(String(a.dayKey || '')); });
      if (p.homeStudy.logs.length > 100) p.homeStudy.logs = p.homeStudy.logs.slice(0, 100);
      if (p.homeStudy.lateSession && p.homeStudy.lateSession.dayKey === dk) delete p.homeStudy.lateSession;
      try { if (typeof saveData === 'function') saveData(); } catch (e) {}
      w.remove();
      alert('📮 ' + md(dk) + ' の 家庭学習を 出したよ！\n' + (already ? 'もう 出して あったよ。' : 'おくれた ので ごほうびは 半分：' + (reward.coins ? reward.coins + 'コイン' : reward.shards + 'かけら')) + '\nこんどは その日の うちに 出そうね。');
    } catch (e) {
      msg.textContent = '⚠️ 出せませんでした。もう一度 おしてね'; ok.disabled = false; ok.textContent = '📮 出す';
    }
    busy = false;
    try { hsRender(); } catch (e) {}
    try { window.dispatchEvent(new Event('hslate-done')); } catch (e) {}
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
  setInterval(function () { try { if (!document.hidden) render(); } catch (e) {} }, 4000);
  window.HSLATE = { render: render, missing: missing, open: openForm };
})();
