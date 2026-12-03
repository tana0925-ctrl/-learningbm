/* ふりがな FURIGANA_V1（2026-12-02 先生の指示）漢字が にがてな 子のために ふりがなを つける。ON／OFF は ステータス画面。
 *  FURIGANA_ALL_V2（同日）問題だけで なく 画面ぜんぶに つける（人の 名前・入力らん・数の 答えらんは のぞく）。
 *  ・読みは kuromoji（形態素解析・辞書は /static/kuro/ に 置いて ある。はじめて ON に した ときだけ 約18MB を 読みこむ）。
 *  ・ふりがなを つける 場所：修行の 問題と 答え、バトルの 問題と 答え、ジムの クイズ、ふりかえり の 問題、阪神マンの チャット。
 *  ・漢字の 読み書きの 問題では つけない（答えが わかって しまう ため）。
 *  ・答えの 判定は どこも「何番目を えらんだか」で して いるので、ふりがなを つけても 判定は かわらない。
 */
(function () {
  'use strict';
  if (window.__FURI_V1__) return; window.__FURI_V1__ = 1;
  var KEY = 'lbmFurigana';
  var KANJI = /[㐀-鿿豈-﫿々〆ヶ]/;
  var AREAS = ['#trainingQuestion', '#training-options-panel', '#battleQuestion', '#battleChoiceGrid', '#gymQuizQuestion', '#gymQuizOptions', '#reviewModalChoices', '#warQuestion'];   // 漢字の 問題か どうかを 見る 場所
  var NOFURI_ID = { battleAnswerInput: 1, trainingAnswer: 1, headerNameDisplay: 1, tradeCodeDisplayPage: 1, myFriendCodeDisplay: 1, furiToast: 1 };
  var SKIP_TAG = { SCRIPT: 1, STYLE: 1, TEXTAREA: 1, INPUT: 1, SELECT: 1, OPTION: 1, RUBY: 1, RT: 1, RP: 1, CODE: 1, SVG: 1, CANVAS: 1 };
  var on = false, tok = null, loading = false, cache = new Map(), obs = [], queue = new Set(), timer = null;

  // FURIGANA_NOCLASS_V1（12/2 先生の指示）クラスに 入って いない 子は、自分で えらぶまで ON
  var defOn = false;
  function rawPref() { try { var p = window.getPlayer && window.getPlayer(); if (p && p.settings && typeof p.settings.furigana === 'boolean') return p.settings.furigana; } catch (e) {} try { var v = localStorage.getItem(KEY); if (v === '1' || v === '0') return v === '1'; } catch (e) {} return null; }
  function getPref() { var v = rawPref(); return v === null ? defOn : v; }
  function setPref(v) {
    try { localStorage.setItem(KEY, v ? '1' : '0'); } catch (e) {}
    try { var p = window.getPlayer && window.getPlayer(); if (p) { p.settings = p.settings || {}; p.settings.furigana = !!v; if (typeof saveData === 'function') saveData(); } } catch (e) {}
  }
  function kata2hira(s) { return String(s || '').replace(/[ァ-ヶ]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 0x60); }); }
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }

  // 1つの 語に ふりがなを つける（送りがなは つけない）：「食べる／タベル」→ 食(た)べる
  function rubyWord(surface, reading) {
    var r = kata2hira(reading), parts = surface.match(/[㐀-鿿豈-﫿々〆ヶ]+|[^㐀-鿿豈-﫿々〆ヶ]+/g) || [surface];
    var re = '^' + parts.map(function (p) { return KANJI.test(p) ? '(.+?)' : '(' + kata2hira(p).replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')'; }).join('') + '$';
    var m = null; try { m = r.match(new RegExp(re)); } catch (e) {}
    if (!m) return '<ruby>' + esc(surface) + '<rt>' + esc(r) + '</rt></ruby>';
    return parts.map(function (p, i) { return KANJI.test(p) ? '<ruby>' + esc(p) + '<rt>' + esc(m[i + 1]) + '</rt></ruby>' : esc(p); }).join('');
  }
  function toHtml(text) {
    if (cache.has(text)) return cache.get(text);
    var out = '';
    try {
      tok.tokenize(text).forEach(function (t) {
        var s = t.surface_form;
        if (KANJI.test(s) && t.reading && t.reading !== '*' && kata2hira(t.reading) !== s && t.pos_detail_2 !== '人名') out += rubyWord(s, t.reading);   // 人の 名前は 読みを まちがえやすいので つけない
        else out += esc(s);
      });
    } catch (e) { out = esc(text); }
    if (cache.size > 3000) cache.clear();
    cache.set(text, out);
    return out;
  }

  // 漢字の 読み書きの 問題かどうか（つけると 答えが わかる）
  function kanjiQuiz(area) {
    try {
      var qid = /battle/i.test(area) ? '#battleQuestion' : /gym/i.test(area) ? '#gymQuizQuestion' : /training/i.test(area) ? '#trainingQuestion' : area;
      var q = document.querySelector(qid); var qt = q ? (q.getAttribute('data-furi-src') || q.textContent || '') : '';
      if (/読み|よみ|読む|漢字|かんじ|書き|かき|送りがな|おくりがな|部首|画数|音読み|訓読み/.test(qt)) return true;
      if (/training/i.test(area)) { var u = window.__currUnit; if (u && /kanji|kaki|yomi|kx|okuri|bushu/i.test(String(u.id || '') + ' ' + String(u.gen || ''))) return true; }
      if (/battle/i.test(area)) { var a = String((window.battle && window.battle.pveArea) || window.selectedPvEAreaId || ''); if (/kanji|kaki|yomi/i.test(a)) return true; }
    } catch (e) {}
    return false;
  }
  function areaOf(el) { for (var i = 0; i < AREAS.length; i++) { var a = document.querySelector(AREAS[i]); if (a && (a === el || a.contains(el))) return AREAS[i]; } return null; }

  function wrapNode(tn) {
    if (!tn || !tn.parentNode || !KANJI.test(tn.nodeValue || '')) return;
    for (var p = tn.parentNode; p && p !== document.body; p = p.parentNode) { if (p.nodeType === 1 && (SKIP_TAG[p.tagName] || NOFURI_ID[p.id] || p.classList.contains('lbm-furi') || p.hasAttribute('data-nofuri') || p.isContentEditable)) return; }
    var area = areaOf(tn.parentNode); if (area && kanjiQuiz(area)) return;
    var sp = document.createElement('span'); sp.className = 'lbm-furi'; sp.setAttribute('data-src', tn.nodeValue);
    sp.innerHTML = toHtml(tn.nodeValue);
    tn.parentNode.replaceChild(sp, tn);
  }
  function scan(root) {
    if (!root) return;
    if (root.nodeType === 3) { wrapNode(root); return; }
    if (root.nodeType !== 1 || SKIP_TAG[root.tagName] || root.classList.contains('lbm-furi')) return;
    var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null), list = [], n;
    while ((n = w.nextNode())) if (KANJI.test(n.nodeValue || '')) list.push(n);
    list.forEach(wrapNode);
  }
  function unwrapAll(root) {
    (root || document).querySelectorAll('span.lbm-furi').forEach(function (sp) { if (sp.parentNode) sp.parentNode.replaceChild(document.createTextNode(sp.getAttribute('data-src') || sp.textContent), sp); });
  }
  var pend = [];
  function scan2(root) {   // 大きい 画面は 少しずつ（固まらない ように）
    if (!root) return;
    if (root.nodeType === 3) { pend.push(root); return; }
    if (root.nodeType !== 1 || SKIP_TAG[root.tagName] || root.classList.contains('lbm-furi')) return;
    var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null), n;
    while ((n = w.nextNode())) if (KANJI.test(n.nodeValue || '')) pend.push(n);
  }
  var working = false;
  function work() {
    if (!on || !tok) { pend = []; working = false; return; }
    var t0 = Date.now();
    while (pend.length && Date.now() - t0 < 25) { var n = pend.shift(); if (n.isConnected) wrapNode(n); }
    if (pend.length) setTimeout(work, 15); else working = false;
  }
  var hot = new WeakMap();   // 何回も 書きかえられる 場所（時計・カウントダウンなど）は ふりがなを やめる（ちらつき・むげんループ よけ）
  function hotGuard(n) {
    try {
      var el = n.nodeType === 1 ? n : n.parentNode; if (!el || el === document.body) return false;
      var now = Date.now(), h = hot.get(el) || { t: now, c: 0 };
      if (now - h.t > 10000) { h.t = now; h.c = 0 }
      h.c++; hot.set(el, h);
      if (h.c > 12) { el.setAttribute('data-nofuri', '1'); unwrapAll(el); return true }
    } catch (e) {}
    return false;
  }
  function flushNow() {
    if (!on || !tok) { queue.clear(); return; }
    var q = Array.from(queue); queue.clear();
    q.forEach(function (n) { if (n.isConnected && !hotGuard(n)) scan2(n); });
    var t0 = Date.now();
    while (pend.length && Date.now() - t0 < 30) { var n = pend.shift(); if (n.isConnected) wrapNode(n); }
    if (pend.length && !working) { working = true; setTimeout(work, 0); }
  }
  function flush() { timer = null; if (!on || !tok) { queue.clear(); return; } var q = Array.from(queue); queue.clear(); q.forEach(function (n) { if (n.isConnected) scan2(n); }); if (!working && pend.length) { working = true; work(); } }
  function attach() {
    if (document.body.__furiObs) return;
    var mo = new MutationObserver(function (ms) {
      if (!on) return;
      ms.forEach(function (m) {
        if (m.type === 'characterData') { if (!(m.target.parentNode && m.target.parentNode.closest && m.target.parentNode.closest('rt'))) queue.add(m.target); return; }
        m.addedNodes.forEach(function (n) { if (!(n.nodeType === 1 && (n.classList.contains('lbm-furi') || n.tagName === 'RUBY' || n.tagName === 'RT'))) queue.add(n); });
      });
      // 漢字の 問題に かわったら、問題の 場所に つけた ふりがなを はずす
      AREAS.forEach(function (sel) { if (kanjiQuiz(sel)) { var el = document.querySelector(sel); if (el && el.querySelector('span.lbm-furi')) unwrapAll(el); } });
      // FURIGANA_NOBLINK_V3（12/3 子どもの 声「キャラが 点滅する」）画面が かわったら、絵が でる 前（同じ フレーム）に ふりがなを つける。
      //   まえは 40ms あとに つけて いたので、文字の 高さが かわって 絵が 上下に ゆれ、点滅して 見えた
      flushNow();
    });
    mo.observe(document.body, { childList: true, subtree: true, characterData: true });
    document.body.__furiObs = mo;
  }
  function scanAll() { scan2(document.body); if (!working && pend.length) { working = true; work(); } }

  function toast(msg, ms) {
    var t = document.getElementById('furiToast');
    if (!t) { t = document.createElement('div'); t.id = 'furiToast'; t.style.cssText = 'position:fixed;left:50%;bottom:18px;transform:translateX(-50%);z-index:99999;background:#0f766e;color:#fff;font-weight:900;padding:8px 14px;border-radius:999px;font-size:13px;box-shadow:0 4px 12px rgba(0,0,0,.2)'; document.body.appendChild(t); }
    t.textContent = msg; t.style.display = 'block';
    clearTimeout(t.__h); if (ms) t.__h = setTimeout(function () { t.style.display = 'none'; }, ms);
  }
  function loadTok(cb) {
    if (tok) return cb(true);
    if (loading) return; loading = true;
    toast('📖 ふりがなを じゅんび中… （はじめは 少し 時間が かかるよ）');
    var go = function () {
      try {
        window.kuromoji.builder({ dicPath: '/static/kuro/dict/' }).build(function (err, t) {
          loading = false;
          if (err || !t) { toast('⚠️ ふりがなの じゅんびが できなかったよ。もう一度 ためしてね', 4000); return cb(false); }
          tok = t; toast('✅ ふりがな ON', 1500); cb(true);
        });
      } catch (e) { loading = false; toast('⚠️ ふりがなの じゅんびが できなかったよ', 4000); cb(false); }
    };
    if (window.kuromoji) return go();
    var s = document.createElement('script'); s.src = '/static/kuro/kuromoji.js'; s.onload = go;
    s.onerror = function () { loading = false; toast('⚠️ ふりがなの じゅんびが できなかったよ', 4000); cb(false); };
    document.head.appendChild(s);
  }
  function setOn(v, save) {
    if (save) setPref(v);
    drawBtn();
    if (!v) { on = false; unwrapAll(); return; }
    loadTok(function (ok) { if (!ok) { on = false; drawBtn(); return; } on = true; attach(); scanAll(); drawBtn(); });
  }
  function drawBtn() {
    var head = document.querySelector('#screen-status > div'); if (!head) return;
    var b = document.getElementById('furiToggle');
    if (!b) { b = document.createElement('button'); b.id = 'furiToggle'; b.type = 'button'; b.onclick = function () { setOn(!getPref(), true); }; head.appendChild(b); }
    var v = getPref();
    b.innerHTML = 'ふりがな <b>' + (v ? 'ON' : 'OFF') + '</b>';
    b.style.cssText = 'padding:6px 12px;border-radius:999px;font-size:13px;font-weight:900;border:2px solid ' + (v ? '#0d9488' : '#cbd5e1') + ';background:' + (v ? '#ccfbf1' : '#f8fafc') + ';color:' + (v ? '#0f766e' : '#64748b') + ';white-space:nowrap';
    b.title = '漢字に ふりがなを つける';
    b.setAttribute('data-nofuri', '1');
  }
  var css = document.createElement('style');
  css.textContent = '.lbm-furi ruby{ruby-position:over}.lbm-furi rt{font-size:.5em;font-weight:700;opacity:.85;line-height:1;letter-spacing:0;font-style:normal}#trainingQuestion,#battleQuestion,#gymQuizQuestion{line-height:1.9}';
  document.head.appendChild(css);
  var classChecked = false;
  function init() {
    drawBtn(); attach();
    if (rawPref() === null && !classChecked) {
      classChecked = true;
      fetch('/api/student/class-info', { credentials: 'include' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
        if (j && j.ok && !j.class) { defOn = true; drawBtn(); if (rawPref() === null && !on && !loading) setOn(true, false); }
      }).catch(function () {});
    }
    if (getPref() && !on && !loading) setOn(true, false);
  }
  setTimeout(init, 1500); setTimeout(init, 5000);
  setInterval(function () { drawBtn(); if (on) attach(); }, 4000);
  window.FURIGANA = { set: function (v) { setOn(!!v, true); }, isOn: function () { return on; } };
})();
