/* 🎁 PJ_REWARD_PICK_V1 家庭学習の ごほうび（アプリの ふつうの 画面）— 2026-11-10
 *  ・自分が 1週間 毎日 出した → 🤝 契約延長券 か 200コイン
 *  ・クラスの 1日の 提出が 90% / 95% / 100% → 🎟 ノーマル券・🎯 ポジション券・💎 レア券 か 200 / 250 / 600コイン
 *  ・先生PJを やらない子も いるので、券 か コインを 本人が えらぶ。「あとで」で とじても のこる。
 *  ・コインは サーバが 足す（_pjGiftCoins 方式）。ここでは 画面の 数字と 端末の 控えを そろえるだけ。
 */
(function () {
  'use strict';
  if (window.__PJGIFT_V1__) return; window.__PJGIFT_V1__ = 1;
  var NM = { ext: '🤝 契約延長券', normal: '🎟 ノーマル券', pos: '🎯 ポジション券', rare: '💎 レア券', super: '🌟 スーパーレア券' };
  var USE = { ext: '先生PJで 選手の 契約を 10日 のばせる', normal: '先生PJで ノーマルスカウトが 1回', pos: '先生PJで ポジション別スカウトが 1回', rare: '先生PJで レアスカウトが 1回', super: '先生PJで ★3の 強い 選手が かならず 出る' };
  function md(dk) { var p = String(dk || '').split('-'); return p.length < 3 ? '' : Number(p[1]) + '/' + Number(p[2]); }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function why(g) {
    if (g.t === 'lg' && g.rank === 'finalg') return md(g.wk) + 'の 週の リーグ（' + (g.sp === 'sc' ? '⚽ サッカー' : '⚾ 野球') + '）で、きみの グループの チームが 🏆 決勝戦で 優勝！ グループの なかまにも ボーナス！';
    if (g.t === 'lg' && g.rank === 'final') return md(g.wk) + 'の 週の リーグ（' + (g.sp === 'sc' ? '⚽ サッカー' : '⚾ 野球') + '）の 🏆 決勝戦で 優勝！ おめでとう！';   /* PJ_LG_FINAL_V1 */
    if (g.t === 'lg') return md(g.wk) + 'の 週の リーグ戦（' + (g.sp === 'sc' ? '⚽ サッカー' : '⚾ 野球') + '）、' + (g.rank === 1 ? '🥇 優勝！ おめでとう！' : g.rank === 2 ? '🥈 2位！' : g.rank === 3 ? '🥉 3位！' : g.rank + '位。参加 ありがとう！');
    if (g.why === 'special') return '🌟 とくべつな ごほうび！' + (g.note ? '「' + g.note + '」' : '') + ' おめでとう！';   /* PJ_SUPER_V1 */
    if (g.why === 'week') return md(g.ws) + 'の 週、学校の日に 毎日 家庭学習を 出したね！';
    return md(g.day) + '、クラスの 家庭学習が ' + (g.n >= g.N ? 'ぜんいん そろった' : Math.floor(g.n / g.N * 100) + '% そろった') + '！ みんなの がんばりや！';
  }
  function viewOnly() { return !!window.__VIEWAS_ON__; }

  /* 📥 PJGIFT_BOX_V1（11/30 先生の指示）ポップアップは やめて、ヘッダーの「📥 ごほうびボックス」に とどける */
  var cache = null, busy = false;
  function load() {
    return fetch('/api/pj/rewards', { credentials: 'include', cache: 'no-store' }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { cache = (j && j.ok) ? j : { list: [], eq: {} }; return cache; }).catch(function () { return { list: [], eq: {} }; });
  }
  function amtOf(g, eq) { return g.t === 'lg' ? (Number(g.coins) || 0) : (Number(eq[g.t]) || 0); }
  var BTN = 'display:block;width:100%;margin:6px 0;padding:10px;border-radius:12px;font-weight:900;font-size:15px;';
  function card(g, eq) {
    var amt = amtOf(g, eq), h = '<div data-pjg="' + esc(g.id) + '" style="border:2px solid ' + (g.lock ? '#e5e7eb' : '#5eead4') + ';border-radius:12px;padding:10px;margin-bottom:10px;background:' + (g.lock ? '#f9fafb' : '#f0fdfa') + ';">';
    h += '<div style="font-weight:900;font-size:14px;color:#0f172a">' + esc(why(g)) + '</div>';
    if (g.t !== 'lg') h += '<div style="font-size:12px;color:#6b7280;margin:2px 0">どっちに する？</div>'
      + (g.lock ? '<button disabled style="' + BTN + 'border:2px solid #cbd5e1;background:#e5e7eb;color:#9ca3af;cursor:not-allowed">🔒 ' : '<button data-pk="tk" style="' + BTN + 'border:2px solid #14b8a6;background:#fff;cursor:pointer">') + NM[g.t] + '<br><small style="font-weight:700;color:#475569">' + USE[g.t] + '</small></button>';
    if (g.lock) {
      var need = Number(g.lock.need) || 0, have = Number(g.have) || 0;
      h += '<button disabled style="' + BTN + 'border:2px solid #cbd5e1;background:#e5e7eb;color:#9ca3af;cursor:not-allowed">🔒 ' + amt + 'コイン</button>'
        + '<div style="text-align:center;font-size:13px;font-weight:900;color:#b45309">📮 これから 家庭学習を あと <span style="font-size:17px">' + Math.max(0, need - have) + '日</span> 出したら 受け取れるよ！ <span style="font-size:12px;color:#64748b">（' + have + ' / ' + need + '日）</span></div>';
    } else {
      h += '<button data-pk="coin" style="' + BTN + 'border:2px solid #f59e0b;background:#fffbeb;cursor:pointer">💰 ' + amt + 'コイン' + (g.t === 'lg' ? ' 受け取る' : '') + '<br><small style="font-weight:700;color:#475569">アプリの なんにでも つかえる</small></button>';
    }
    return h + '<div class="pjg-msg" style="text-align:center;font-weight:900;color:#0f766e;font-size:13px;min-height:1em"></div></div>';
  }
  function claim(box, g, pk) {
    if (busy) return; busy = true;
    var m = box.querySelector('.pjg-msg');
    fetch('/api/pj/rewards/claim', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: g.id, pick: pk }) })
      .then(function (r) { return r.json(); }).then(function (j) {
        busy = false;
        if (!j || !j.ok) { if (m) m.textContent = 'うまく いかなかったよ。もう一回 おしてね'; return; }
        if (pk === 'coin') {
          try {
            var player = window.getPlayer ? window.getPlayer() : window.player;
            if (player) {
              player.coins = (Number(player.coins) || 0) + (Number(j.amount) || 0);   /* PJGIFT_LOCAL_V1 */
              if (typeof j.pjGiftCoins === 'number') player._pjGiftCoins = j.pjGiftCoins;
              try { window.__coinWhy = '🎁 ごほうび'; } catch (e) {}
              if (typeof saveData === 'function') saveData();
              var ce = document.getElementById('coinCount'); if (ce) ce.innerText = player.coins || 0;
            }
          } catch (e) {}
          if (m) m.textContent = '💰 ' + j.amount + 'コイン もらったよ！';
        } else if (m) m.textContent = NM[g.t] + ' を もらったよ！ 先生PJで つかってね';
        box.querySelectorAll('button').forEach(function (b) { b.disabled = true; b.style.opacity = '.5'; });
        try { if (typeof window.PJ_AFTER_GIFT === 'function') window.PJ_AFTER_GIFT(); } catch (e) {}
        setTimeout(function () { try { window.updateRewardBadge && window.updateRewardBadge(); } catch (e) {} }, 300);
      }).catch(function () { busy = false; if (m) m.textContent = 'うまく いかなかったよ。もう一回 おしてね'; });
  }
  function addToBox() {
    var body = document.getElementById('rewardBoxBody');
    if (!body || viewOnly()) return;
    load().then(function (j) {
      var list = (j.list || []); if (!list.length) return;
      var old = body.querySelector('#pjGiftSec'); if (old) old.remove();
      // 「今は 受け取る ごほうびは ないよ」だけ なら けす
      if (/今は受け取るごほうびはないよ/.test((window.__plainText ? window.__plainText(body) : body.textContent) || '') && body.children.length <= 1) body.innerHTML = '';
      var sec = document.createElement('div'); sec.id = 'pjGiftSec';
      sec.innerHTML = '<div style="font-weight:900;color:#0f766e;margin:4px 0 6px;">🎁 家庭学習・リーグの ごほうび</div>' + list.map(function (g) { return card(g, j.eq || {}); }).join('');
      body.insertBefore(sec, body.firstChild);
      sec.addEventListener('click', function (ev) {
        var b = ev.target && ev.target.closest ? ev.target.closest('[data-pk]') : null; if (!b || b.disabled) return;
        var box = b.closest('[data-pjg]'), id = box && box.getAttribute('data-pjg');
        var g = list.filter(function (x) { return x.id === id; })[0]; if (g) claim(box, g, b.getAttribute('data-pk'));
      });
    });
  }
  function hook() {
    if (typeof window._rbRenderBox === 'function' && !window._rbRenderBox.__pjg) {
      var o = window._rbRenderBox;
      window._rbRenderBox = function () { var r = o.apply(this, arguments); Promise.resolve(r).then(addToBox, addToBox); return r; };
      window._rbRenderBox.__pjg = 1;
    }
    if (typeof window.updateRewardBadge === 'function' && !window.updateRewardBadge.__pjg) {
      var u = window.updateRewardBadge;
      window.updateRewardBadge = function () {
        var r = u.apply(this, arguments);
        Promise.resolve(r).then(function () { return load(); }).then(function (j) {
          var n = (j.list || []).filter(function (g) { return !g.lock; }).length; if (!n) return;
          var b = document.getElementById('headerRewardBadge'); if (!b) return;
          var cur = b.classList.contains('hidden') ? 0 : (Number(b.textContent) || 0);
          b.textContent = cur + n; b.classList.remove('hidden');
        }).catch(function () {});
        return r;
      };
      window.updateRewardBadge.__pjg = 1;
    }
  }
  hook(); setTimeout(hook, 1500); setTimeout(hook, 5000);
  setInterval(function () { if (!document.hidden) try { window.updateRewardBadge && window.updateRewardBadge(); } catch (e) {} }, 180000);
  window.PJGIFT = { check: function () { try { window.updateRewardBadge && window.updateRewardBadge(); } catch (e) {} } };
})();
