/* ===================================================================
   teacher-ai.js  —  教師ダッシュボード「今日のひと往復」
   ------------------------------------------------------------------
   ・アプリは AI を呼ばない。AI は先生が外部（ChatGPT/Gemini/Claude）で使う。
   ・①まとめてコピー → ②外部AIに貼る → ③貼り戻して下書きに取り込む
     → ④先生が目で確認して公開、の1往復。人数が増えても操作回数は同じ。
   ・貼り戻した内容は「下書き」に入るだけ。公開ボタンを押すまで子どもには届かない。
   ・公開は既存APIをそのまま呼ぶ（コイン付与の新設はしない）。
   =================================================================== */
(function () {
  'use strict';

  var NL = String.fromCharCode(10);

  // ---------- 小道具 ----------
  function $(id) { return document.getElementById(id); }
  // ── NGWORD_V1 子どもに届く文で使わないことば（ここを足し引きすれば変わる）。取り込んだ下書きに入っていたら黄色で知らせる（自動では消さない）。
  var TAI_NG_WORDS = ['おそい', '遅い', '遅れて', '遅れが', 'おくれて', 'おくれが', '少ない', '少なかった', 'すくない', '足りない', '足りなかった', 'たりない', 'たりなかった',
    'サボ', 'さぼっ', 'さぼり', 'できていない', 'できてない', 'できてへん', 'できなかった', 'しかない', 'しかなかった', 'しかでき', 'しかやって', 'しか出せ', 'しかとけ', 'しか解け',
    'ダメ', 'だめ', 'ちゃんと', '全然', 'ぜんぜん', 'なまけ', '怠け', 'やる気がない', 'やる気ない', 'みんなより', '平均より', '平均以下'];
  var TAI_NG_PATTERNS = [{ re: /まだ[^。、！？!?\n]{0,14}(ない|ません|へん|てない)/, label: 'まだ〜ない' },
    { re: /[0-9０-９]+(?:[.．][0-9０-９]+)?[\s　]*(点|％|%|パーセント|位)/, label: '点数・%・順位（数字＋点/%/位）' }];   /* TEISHUTSU_V1 テストの点数・順位は子どもに届く文に書かない */
  function taiNgHits(text) {
    // ZURU_NOTE_V1【ずる？】の 行は 先生だけの メモ（子どもには とどかない）なので しらべない
    var t = String(text || '').split('\n').filter(function (l) { return !/^\s*[【\[]\s*(ずる|ZURU|書きなおし|書き直し)/i.test(l); }).join('\n'), hits = [];
    TAI_NG_WORDS.forEach(function (w) { if (w && t.indexOf(w) >= 0 && hits.indexOf(w) < 0) hits.push(w); });
    TAI_NG_PATTERNS.forEach(function (p) { if (p.re.test(t) && hits.indexOf(p.label) < 0) hits.push(p.label); });
    return hits;
  }
  var TAI_NG_RULE_LINES = [
    '【子どもに届く文のことば（いちばん大事）】',
    '・家庭学習コメント・カルテ（阪神マンのことば）・計画アドバイス・振り返りの返却・おすすめ計画など、子どもが読む文すべてのきまりです。',
    '・子どもを責める・否定する・ほかの子とくらべることばは使わない。たとえば：',
    '  おそい／遅れている／少ない／足りない／サボった／できていない／〜しかない／〜しかできなかった／まだ〜ない／ダメ／ちゃんと（しよう）／全然／みんなより／平均より',
    '・かわりに「記録にある事実」＋「前向きな言い方」に言いかえる。関西弁の明るさはそのまま残す。曜日・問題数は こちらで決めず、本人に問いかける。',
    '  ✕「2日しかできなかったな」　→ ○「2日取り組んだな！ 来週は何日やってみる？」',
    '  ✕「分数がまだできていない」　→ ○「分数はいま ちょうせん中やな。まず1問、ためしてみよか」',
    '  ✕「提出がおそいで」　　　　　→ ○「出してくれて ありがとう。次はいつ出すか、自分で決めてみよか」',
    '  ✕「解いた数が少ない」　　　　→ ○「10問ためしたんやな。次はどれくらい いってみる？」',
    '  ✕「ちゃんと見直ししよう」　　→ ○「見直しを1回入れると、自分で まちがいに 気づけるで」',
    '  ✕「サボってたな」　　　　　　→ ○「今週は ひと休みやったな。また1問から いこか」',
    '・テストの点数・パーセント・順位・平均とのくらべは、子どもに届く文には一切書かない（数字＋「点」「%」「位」は取り込みのときに黄色の印が出ます）。',   /* TEISHUTSU_V1 */
    '  ✕「テスト80点やったな」 → ○「計算はばっちりやな。文章題は、式を言葉で説明する練習をしてみよか」',
    ''
  ];
  try { window.TAI_NG_WORDS = TAI_NG_WORDS; window.taiNgHits = taiNgHits; window.TAI_NG_RULE_LINES = TAI_NG_RULE_LINES; } catch (e) {}
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function classId() { var e = $('analyticsClassFilter'); return e ? e.value : ''; }
  function weekKey() {
    try { if (typeof getWeekKeyLocal === 'function') return getWeekKeyLocal(); } catch (e) {}
    return '';
  }
  function todayKey() {
    var d = new Date();
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
  }
  // --- 日本時間で「今日の曜日」と「今週の月〜金」を求める ---
  function jstNow() {
    var n = new Date();
    return new Date(n.getTime() + n.getTimezoneOffset() * 60000 + 9 * 3600000);
  }
  function fmtDay(d) {
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
  }
  function isFridayJst() { return jstNow().getDay() === 5; }
  function weekDaysJst() {
    var d = jstNow();
    var wd = (d.getDay() + 6) % 7;              // 0=月
    var mon = new Date(d.getTime() - wd * 86400000);
    var out = [];
    for (var i = 0; i < 5; i++) out.push(fmtDay(new Date(mon.getTime() + i * 86400000)));
    return out;
  }
  // カルテは月曜に印刷して配るので、児童の週の記録は「直前に終わった週」を使う。
//
// ⚠ 2026-09-24 の直し：ここは「作った日から見て、直前に終わった月〜金」に戻した。
//
//    前日(09-23)に「配る月曜」を基準にする形へ変えたが、それが間違いだった。
//    火〜金に作ると「今週（まだ終わっていない週）」が対象になってしまい、
//    9月24日(木)に作ると 9/21〜9/25 を見にいった。その週の提出はクラス全体で
//    2件しかなく、23人のほとんどが「先週は提出がなかった」と書かれてしまった。
//    （正しい 9/14〜9/18 には 10〜13人/日 の提出がある）
//
//    見出しと本文の一週ズレは、この式ではなく「公開時に週を保存して、
//    紙の見出しもその週を使う」側だけで解決している（week_start / week_end）。
//    だから生成側はここで触らないのが正しい。
function lastWeekDaysJst() {
  var d = jstNow();
  var wd = (d.getDay() + 6) % 7;                          // 0=月
  var mon = new Date(d.getTime() - wd * 86400000 - 7 * 86400000);
  var out = [];
  for (var i = 0; i < 5; i++) out.push(fmtDay(new Date(mon.getTime() + i * 86400000)));
  return out;
}
function jaDay(s) { var p = String(s).split('-'); return Number(p[1]) + '月' + Number(p[2]) + '日'; }
/* KARTE_VARY_V1 前に渡したカルテが「いつの文か」を日本語にする。
   週キー（2026-W40 のような形）どうしの差で数える。差が出せないときは順番で言う。
   カルテは月曜に作って配るので、作った週の1つ前の週について書いてある。
   ここで言う「前回」は、前に作って渡した文のこと。 */
function _karteWkNum(k) {
  var m = String(k || '').match(/^(\d{4})-W(\d{1,2})$/);
  if (!m) return null;
  return Number(m[1]) * 53 + Number(m[2]);
}
function _karteAgoLabel(pastWk, nowWk, idx) {
  var a = _karteWkNum(pastWk), b = _karteWkNum(nowWk);
  if (a != null && b != null && b - a >= 1) {
    var d = b - a;
    return (d === 1) ? '前回（先週つくった文）' : (d + '週前につくった文');
  }
  return (idx === 0) ? '前回（いちばん新しい文）' : ((idx + 1) + '本前の文');
}
function isoWeekOf(ymd) {
  var p = String(ymd).split('-');
  var x = new Date(Number(p[0]), Number(p[1]) - 1, Number(p[2]));
  var dn = (x.getDay() + 6) % 7;
  x.setDate(x.getDate() - dn + 3);
  var f = new Date(x.getFullYear(), 0, 4);
  var fn = (f.getDay() + 6) % 7;
  f.setDate(f.getDate() - fn + 3);
  var w = 1 + Math.round((x.getTime() - f.getTime()) / (7 * 86400000));
  return x.getFullYear() + '-W' + (w < 10 ? '0' + w : '' + w);
}
/* WEEKREF_V1 2026-10-22 週の振り返りを「まだ返していない直近の週」から選ぶ。
   以前は「その週のうちに書いた子だけ」を対象にしていたため、金曜の授業中（まだだれも書いていない）
   にコピーすると0人、月曜には先週の分が対象から外れて、1か月で2人分しか返せていなかった。
   いまは 先週・2週前（金〜日は今週も）の中から、書いてあって まだ返していない いちばん新しい週を1つ選ぶ。
   自由欄（ほとんどの子はここだけ書く）も項目欄も、家庭学習シートの🌟も読む。 */
function wkMonday(wk) {
  var m = String(wk || '').match(/^(\d{4})-W(\d{2})$/);
  if (!m) return null;
  var j4 = new Date(Date.UTC(Number(m[1]), 0, 4));
  var dw = j4.getUTCDay() || 7;
  return new Date(j4.getTime() + ((1 - dw) + (Number(m[2]) - 1) * 7) * 86400000);
}
function wkYmd(d) { var p = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getUTCFullYear() + '-' + p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()); }
function wkShift(wk, n) { var mo = wkMonday(wk); return mo ? isoWeekOf(wkYmd(new Date(mo.getTime() + n * 7 * 86400000))) : ''; }
function wkDays(wk) { var mo = wkMonday(wk), o = []; if (!mo) return o; for (var i = 0; i < 5; i++) o.push(wkYmd(new Date(mo.getTime() + i * 86400000))); return o; }
function wkLabel(wk) { var d = wkDays(wk); return d.length ? (jaDay(d[0]) + '〜' + jaDay(d[4]) + 'の週') : String(wk || ''); }
function reflWeeks() {
  var cur = '';
  try { cur = (typeof getWeekKeyLocal === 'function') ? getWeekKeyLocal() : ''; } catch (e) {}
  if (!cur) return [];
  var dw = jstNow().getDay(), ws = [];
  if (dw === 5 || dw === 6 || dw === 0) ws.push(cur);   // 金〜日は、今週もう書いた子の分も
  ws.push(wkShift(cur, -1));
  ws.push(wkShift(cur, -2));
  return ws.filter(function (x) { return !!x; });
}
function reflHas(it) {
  if (!it) return false;
  return !!(String(it.planReflection || '').trim() || String(it.freeText || '').trim() ||
    String(it.goodPoint || '').trim() || String(it.improvePoint || '').trim() || String(it.nextAction || '').trim());
}
var _reflCache = null;
async function loadReflTargets(cid, force) {
  if (!force && _reflCache && _reflCache.cid === cid && (Date.now() - _reflCache.at) < 60000) return _reflCache;
  var ws = reflWeeks();
  var out = { cid: cid, at: Date.now(), ws: ws, byUser: {}, pick: {}, ok: false };
  if (!cid || !ws.length) return out;
  try {
    var r = await fetch('/api/teacher/week-reflections?classId=' + encodeURIComponent(cid) + '&weeks=' + encodeURIComponent(ws.join(',')), { credentials: 'include' });
    var d = await r.json().catch(function () { return null; });
    if (d && d.ok) {
      out.ok = true;
      (d.items || []).forEach(function (it) { (out.byUser[it.userId] = out.byUser[it.userId] || {})[it.weekKey] = it; });
      Object.keys(out.byUser).forEach(function (uid) {
        for (var i = 0; i < ws.length; i++) {
          var it = out.byUser[uid][ws[i]];
          if (it && reflHas(it) && !it.returnedAt) { out.pick[uid] = it; break; }
        }
      });
    }
  } catch (e) {}
  _reflCache = out;
  return out;
}
var DOW_JA = ['日', '月', '火', '水', '木', '金', '土'];

  // ---- コピー結果のキャッシュ ----
  //  同じクラス・同じチェック・同じ日なら、2回目以降はデータベースを一切読み直さない。
  //  （何回押しても重くならないように。最新にしたいときは「🔄 最新データで作り直す」）
  var CACHE_KEY = 'taiCopyCache';
  function cacheKeyOf(cid, want) {
    var flags = ['daily', 'karte', 'classOv', 'report', 'plan', 'reflect', 'suggest', 'flowCtx', 'flow']   /* AIFLOW_V1 */
      .map(function (k) { return want[k] ? '1' : '0'; }).join('');
    return cid + '|' + flags + '|' + todayKey();
  }
  function cacheGet(key) {
    try {
      var raw = sessionStorage.getItem(CACHE_KEY);
      if (!raw) return null;
      var o = JSON.parse(raw);
      if (!o || o.key !== key) return null;
      return o;
    } catch (e) { return null; }
  }
  function cacheSet(key, text, blocks, noMaterial, peopleWords, dailyExp, reflExp) {
    try {
      sessionStorage.setItem(CACHE_KEY, JSON.stringify({
        key: key, text: text, blocks: blocks, noMaterial: noMaterial || 0, peopleWords: peopleWords || 0, at: Date.now(), dailyExp: dailyExp || [], reflExp: reflExp || null
      }));
    } catch (e) {}
  }
  // HW_DAILY_ALL_V1 「①で渡した DAILY の欄」の控え（取り込み後の照合用・このブラウザだけ）
  var DAILY_EXP_KEY = 'taiDailyExpect';
  function dailyExpSet(cid, list, retry, refl) {
    // WEEKREF_V1 refl … ①で渡した REFLECT の欄（[{uid, wk}]）。null のときは振り返りを入れなかった回
    try { sessionStorage.setItem(DAILY_EXP_KEY, JSON.stringify({ cid: cid, list: list || [], retry: !!retry, at: Date.now(), refl: refl || null })); } catch (e) {}
  }
  function dailyExpGet(cid) {
    try {
      var o = JSON.parse(sessionStorage.getItem(DAILY_EXP_KEY) || 'null');
      if (o && o.cid === cid && Array.isArray(o.list)) return o;
    } catch (e) {}
    return null;
  }
  function cacheClear() { try { sessionStorage.removeItem(CACHE_KEY); } catch (e) {} }
  // _aiBodyLines() の出力を軽くする。
  //  コピーが長すぎるとAIの「出力」が途中で切れるため。削るのは全期間の積み上げ側だけで、
  //  【この1週間】は一切削らない（個人カルテ・家庭学習コメントの主役なので）。
  function trimBody(lines) {
    var out = [], i = 0;
    var isItem = function (x) { return x.indexOf('・') === 0; };
    while (i < lines.length) {
      var head = lines[i];
      if (head.indexOf('【') !== 0) { out.push(head); i++; continue; }
      var j = i + 1, items = [];
      while (j < lines.length && lines[j].indexOf('【') !== 0) { items.push(lines[j]); j++; }
      i = j;
      // 【直近の学習記録】は【この1週間（月〜金）】と内容が重複するので丸ごと落とす
      if (head.indexOf('【直近の学習記録') === 0) continue;
      // 【ポートフォリオ】も丸ごと落とす。
      //   取り込んだプリントは【今回の新しい取り込み】として別に渡すようになった。
      //   そちらは「まだ一度もカルテに使っていないもの」だけで、取り込んだ日つき。
      //   ここに残すと、前にほめた材料がもう一度まざる（2026-09 の事故）。
      if (head.indexOf('【ポートフォリオ') === 0) continue;
      out.push(head);
      if (false) {
        var n = 0;
        items.forEach(function (it) {
          if (!isItem(it)) { out.push(it); return; }
          if (n >= 3) return;
          n++;
          out.push(it.length > 120 ? it.slice(0, 120) + '…' : it);
        });
      } else if (head.indexOf('【先生の観察メモ') === 0) {
        var m = 0;
        items.forEach(function (it) {
          if (!isItem(it)) { out.push(it); return; }
          if (m >= 4) return;
          m++; out.push(it);
        });
      } else if (head.indexOf('【教科別の正答率') === 0) {
        var rows = [], other = [];
        items.forEach(function (it) {
          if (!isItem(it)) { other.push(it); return; }
          var mm = it.match(/正答率(\d+)%/);
          rows.push({ line: it, rate: mm ? Number(mm[1]) : 999 });
        });
        rows.sort(function (a, b) { return a.rate - b.rate; });
        var low = rows.slice(0, 6);
        var high = rows.slice(6).slice(-3);
        low.forEach(function (r) { out.push(r.line); });
        if (high.length) {
          out.push('（とくいな方）');
          high.forEach(function (r) { out.push(r.line); });
        }
        var rest = rows.length - low.length - high.length;
        if (rest > 0) out.push('（ほか ' + rest + ' 単元は省略）');
        other.forEach(function (o) { out.push(o); });
      } else {
        items.forEach(function (it) { out.push(it); });
      }
    }
    return out;
  }
  // _aiBodyLines() の出力を「テストの記録」とそれ以外に分ける。
  // 個人カルテ用のかたまりにはテストの点数を入れないため。
  function splitBody(lines) {
    var main = [], test = [], cur = main;
    for (var i = 0; i < lines.length; i++) {
      var l = String(lines[i] == null ? '' : lines[i]);
      if (l.indexOf('【') === 0) cur = (l.indexOf('【テストの記録') === 0) ? test : main;
      cur.push(l);
    }
    return { main: main, test: test };
  }
  // ══════ KARTE_ANON_V1 (2026-09-24) 束から児童の実名を外す ══════
  //  外部AIに貼る文章には、名前のかわりに その場かぎりの符号（A01〜）を入れる。
  //  ・割り当てはコピーのたびにシャッフルする。先週と今週で同じ子でも違う符号になる。
  //  ・目印のIDは loginId（名前そのものの子がいる）をやめて userId（UUID）にする。
  //    取り込み側は もともと userId でも照合できる（put(normId(s.userId), s.userId)）。
  //  ・対応表はこのブラウザの sessionStorage にだけ置く。貼り戻すときに使う。
  //  ⚠ これで外れるのは「児童本人の氏名」だけ。子どもが書いた本文の中の
  //    友達の名前・先生の名前・塾名などは消せない（消すと引用が壊れる）。
  var TAI_ALIAS_KEY = 'taiAliasMap';
  var _aliasByUid = {}, _aliasByKey = {};
  function _akey(v) { return String(v == null ? '' : v).replace(/[\s　]/g, '').toLowerCase(); }
  function buildAliases(roster) {
    _aliasByUid = {}; _aliasByKey = {};
    var idx = [];
    for (var i = 0; i < roster.length; i++) idx.push(i + 1);
    for (var j = idx.length - 1; j > 0; j--) { var k = Math.floor(Math.random() * (j + 1)); var t = idx[j]; idx[j] = idx[k]; idx[k] = t; }
    for (var m = 0; m < roster.length; m++) {
      var n = idx[m], a = 'A' + (n < 10 ? '0' + n : '' + n), r = roster[m];
      _aliasByUid[r.userId] = a;
      if (r.userId) _aliasByKey[_akey(r.userId)] = a;
      if (r.loginId) _aliasByKey[_akey(r.loginId)] = a;
      if (r.name) _aliasByKey[_akey(r.name)] = a;
      try { var dn = nameOf(r.loginId, r.name); if (dn) _aliasByKey[_akey(dn)] = a; } catch (e) {}
    }
    try { sessionStorage.setItem(TAI_ALIAS_KEY, JSON.stringify(_aliasByUid)); } catch (e) {}
    /* ALIAS_HIST_V1 プロンプトを 作るたびに 符号が かわるので、前に作った 符号も 10回ぶん のこす（別のタブ・別の日に コピーした プロンプトの 返事でも 照合できるように） */
    try { var _h = JSON.parse(localStorage.getItem('taiAliasHist') || '[]') || []; _h.unshift({ at: Date.now(), map: _aliasByUid }); localStorage.setItem('taiAliasHist', JSON.stringify(_h.slice(0, 10))); } catch (e) {}
  }
  // 名簿に無い子は名前を出さずに伏せる。実名が漏れるより、分からないほうが安全。
  function anonOf(loginId, name) { return _aliasByKey[_akey(loginId)] || _aliasByKey[_akey(name)] || '（名簿外）'; }
  function anonUid(uid) { return _aliasByUid[uid] || '（名簿外）'; }

  function nameOf(loginId, fallback) {
    try { if (typeof resolveStudentName === 'function') return resolveStudentName(loginId, fallback); } catch (e) {}
    return fallback || '';
  }
  function unitJa(u) {
    try { if (typeof _unitJa === 'function') return _unitJa(u); } catch (e) {}
    return u;
  }
  function say(msg) { var e = $('taiStatus'); if (e) e.textContent = msg || ''; }
  function sayPub(msg) { var e = $('taiPubStatus'); if (e) e.textContent = msg || ''; }
  function sayOne(msg) { var e = $('taiOneStatus'); if (e) e.textContent = msg || ''; }
  function opt(id) { var e = $(id); return e ? !!e.checked : false; }

  function getJson(url) {
    return fetch(url, { credentials: 'include' })
      .then(function (r) { return r.json(); })
      .catch(function () { return null; });
  }
  function postJson(url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (r) { return r.json(); }).catch(function () { return null; });
  }
  function copyText(txt) {
    var done = function () {
      var m = window.__taiLast || {};
      var warn = (m.blocks > 60 || m.chars > 90000) ? '　⚠ 量が多いので、AIの返事が途中で切れることがあります（項目を減らすと安全です）' : '';
      // 2026-09-29: 取り置きを使ったなら、何時何分に作った文かをその場で出す。
      var from = '';
      if (m.cached) {
        var _ct = m.cachedAt ? new Date(m.cachedAt) : null;
        var _chm = _ct ? (('0' + _ct.getHours()).slice(-2) + ':' + ('0' + _ct.getMinutes()).slice(-2)) : '';
        from = _chm ? ('（今日 ' + _chm + ' に作った文です。作り直してはいません）')
                    : '（さっき作った文をそのまま渡しています）';
      }
      // 「新しい取り込みなし」の子が何人いるかを出す。先生が
      //   「この子には何か足すか、別の観点で書かせるか」を判断できるように。
      var none = (m.noMaterial > 0) ? ('　📎新しい取り込みなし：' + m.noMaterial + '人') : '';
      // 実名は外してあるが、本文の中の人名までは消せない。貼る前に気づけるように数だけ出す。
      if (m.peopleWords > 0) none += '　⚠ 本文に人名らしい語 ' + m.peopleWords + '件';
      say('✓ コピーしました' + from + '（約' + Math.round((m.chars || 0) / 1000) + '千字 / AIが書く欄 ' + (m.blocks || 0) + '個）' + none + '。ChatGPT / Gemini / Claude に貼り付けてください' + warn);
    };
    // 2026-10-05 COPYCHECK_V1：入っていないのに「コピーしました」と言わない。
    //   書いたあと読み返して確かめる。読み返せない環境では今までどおり成功あつかい。
    var ok = function () {
      var b = $('taiManualBox');
      if (b && b.parentNode) b.parentNode.removeChild(b);
      done();
    };
    var ng = function (why) {
      say('⚠ コピーできていません（' + why + '）。この画面を開いたまま、'
        + 'もう一度「📋 まとめてコピー」を押してください。'
        + '作り直しはしないので、すぐ終わります。');
      taiManualBox(txt);
    };
    var norm = function (v) { return String(v == null ? '' : v).replace(/\r\n/g, '\n'); };
    if (!(navigator.clipboard && navigator.clipboard.writeText)) {
      if (fallbackCopy(txt)) ok(); else ng('このブラウザでは書きこめません');
      return;
    }
    navigator.clipboard.writeText(txt).then(function () {
      if (!navigator.clipboard.readText) { ok(); return; }
      navigator.clipboard.readText().then(function (t) {
        var got = norm(t);
        if (got.length && got.slice(0, 120) === txt.slice(0, 120)
            && got.length >= Math.floor(txt.length * 0.9)) ok();
        else ng('書きこめたように見えて、中身が入っていません');
      }, function () { ok(); });
    }, function (e) {
      if (fallbackCopy(txt)) { ok(); return; }
      var nm = (e && e.name) || '';
      ng(nm === 'NotAllowedError'
         ? 'ほかの画面に切りかえているあいだは書きこめません'
         : (nm || String(e)));
    });
  }
  // 手で Ctrl+C できる逃げ道。コピーに失敗したときだけ出す。
  //   onclick 属性は使わない（エスケープ事故を構造でさける）。
  function taiManualBox(txt) {
    try {
      var st = $('taiStatus');
      var host = (st && st.parentNode) || document.body;
      var old = $('taiManualBox');
      if (old && old.parentNode) old.parentNode.removeChild(old);
      var box = document.createElement('div');
      box.id = 'taiManualBox';
      box.style.cssText = 'margin-top:8px;border:2px solid #dc2626;border-radius:10px;padding:8px;background:#fef2f2';
      var lead = document.createElement('div');
      lead.style.cssText = 'font-size:12px;font-weight:800;color:#b91c1c;margin-bottom:5px';
      lead.textContent = '下の枠の中が、コピーしたかった文です。「ぜんぶ選ぶ」を押してから Ctrl+C（Mac は ⌘+C）でコピーできます。';
      var ta = document.createElement('textarea');
      ta.id = 'taiManualText';
      ta.readOnly = true;
      ta.rows = 5;
      ta.style.cssText = 'width:100%;font-size:11px;border:1px solid #fca5a5;border-radius:8px;padding:6px';
      ta.value = txt;
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = 'ぜんぶ選ぶ';
      btn.style.cssText = 'margin-top:5px;background:#dc2626;color:#fff;border:none;border-radius:8px;padding:5px 12px;font-size:12px;font-weight:800;cursor:pointer';
      btn.addEventListener('click', function () { ta.focus(); ta.select(); });
      box.appendChild(lead); box.appendChild(ta); box.appendChild(btn);
      host.appendChild(box);
      ta.focus(); ta.select();
    } catch (e) {}
  }
  // 2026-10-05 COPYCHECK_V1：できたかどうかを返す（今までは握りつぶしていた）。
  //   _faFallbackCopy() は成否を返さないので、ここでは使わず自前でやる（やることは同じ）。
  function fallbackCopy(txt) {
    try {
      var ta = document.createElement('textarea');
      ta.value = txt; ta.style.position = 'fixed'; ta.style.left = '-9999px';
      document.body.appendChild(ta); ta.select();
      var okc = document.execCommand('copy');
      document.body.removeChild(ta);
      return !!okc;
    } catch (e) { return false; }
  }

  // ===================================================================
  //  ① まとめてコピー
  // ===================================================================
  //  opts.onlyStudentId / opts.onlyKind をつけて呼ぶと「1人だけ・1種類だけ」作り直せる
  //  （旧「1人ずつの計画コピー」の置きかえ。データの作り方は全員ぶんとまったく同じ）
  async function taiCopyAll(opts) {
    opts = opts || {};
    var oneId = String(opts.onlyStudentId || '');
    var oneKind = String(opts.onlyKind || '');
    var cid = classId();
    if (!cid) { say('先にクラスを選んでください'); return; }

    var want = oneKind ? {
      daily:   oneKind === 'DAILY',
      karte:   oneKind === 'KARTE',
      classOv: false,
      report:  false,
      plan:    oneKind === 'PLAN',
      reflect: oneKind === 'REFLECT',
      suggest: oneKind === 'SUGGEST'
    } : {
      daily:   opt('taiOptDaily'),
      karte:   opt('taiOptKarte'),
      classOv: opt('taiOptClass'),
      report:  opt('taiOptReport'),
      plan:    opt('taiOptPlan'),
      reflect: opt('taiOptReflect'),
      suggest: opt('taiOptSuggest')
    };
    if (opts.onlyKinds && opts.onlyKinds.length) {   // WEEKREF_V1 入らなかった分だけ もう一度コピー
      want = { daily: opts.onlyKinds.indexOf('DAILY') >= 0, karte: false, classOv: false, report: false,
               plan: false, reflect: opts.onlyKinds.indexOf('REFLECT') >= 0, suggest: false };
    }
    // AIFLOW_V1 🧵 先週までの流れ（中身は ai-flow.js の window.AI_FLOW）。入らなかった分だけのコピーでは使わない
    want.flowCtx = !!window.AI_FLOW && window.AI_FLOW.enabled() && !(opts.onlyKinds && opts.onlyKinds.length) && !opts.retryMode;
    want.flow = !!want.flowCtx && !oneKind && !oneId;
    // MINNA_FURI_V1 ⭐みんなのふりかえり候補（中身は teibako.js の window.MINNA_PICK）
    var _minnaOn = !oneKind && !(opts.onlyKinds && opts.onlyKinds.length) && !opts.retryMode && !oneId && !!window.MINNA_PICK && opt('taiOptMinna');
    if (!want.daily && !want.karte && !want.classOv && !want.report &&
        !want.plan && !want.reflect && !want.suggest) {
      if (_minnaOn) { window.MINNA_PICK.copyOnly(cid, copyText, say); return; }
      say('「今回ふくめるもの」を1つ以上えらんでください'); return;
    }
    // ★ 同じ条件で今日すでに作ってあるなら、データベースを読まずにそのまま使う
    var _ckey = cacheKeyOf(cid, want);
    if (!oneId && !opts.retryMode && !window.__taiForceRefresh) {
      var hit = cacheGet(_ckey);
      if (hit && hit.text) {
        // 2026-09-29: 取り置きの文を渡したときは「いつ作った文か」を必ず出し、
        //   そのあと新しく出した子がいれば、その場で作り直せるようにする。
        window.__taiLast = { chars: hit.text.length, blocks: hit.blocks, cached: true, cachedAt: hit.at || 0, noMaterial: hit.noMaterial || 0, peopleWords: hit.peopleWords || 0 };
        if (hit.dailyExp) dailyExpSet(cid, hit.dailyExp, false, hit.reflExp || null);
        if (_minnaOn) { window.MINNA_PICK.appendTo(hit.text, cid).then(function (r) { copyText(r.text); }, function () { copyText(hit.text); }); }   /* MINNA_FURI_V1 */
        else copyText(hit.text);
        taiWarnIfStale(cid, hit.at || 0);
        return;
      }
    }
    window.__taiForceRefresh = false;

    // 二重押し防止（押している間はボタンを止める）
    if (window.__taiBusy) { say('いま作っています。少し待ってください…'); return; }
    window.__taiBusy = true;

    // 金曜日は週の振り返りを厚めに入れる（先生がチェックを外していれば入れない）
    var isFri = isFridayJst() && want.reflect;
    var weekDays = lastWeekDaysJst();
  var weekLabel = jaDay(weekDays[0]) + '〜' + jaDay(weekDays[4]);
    // テストの点数は「クラス所見・週報」を作るときだけ入れる。
    // 個人カルテはその週の家庭学習が主役で、テストの点数には触れない方針。
    var wantWide = want.classOv || want.report;

    say('名簿を読み込み中...');
    var roster = [];
    try {
      var rd = await postJson('/api/teacher/records/parse', { classId: cid, text: '' });
      roster = (rd && rd.roster) || [];
    } catch (e) {}
    if (!roster.length) { say('名簿が取得できませんでした'); window.__taiBusy = false; return; }
    buildAliases(roster);   // KARTE_ANON_V1 この回かぎりの符号を割り当てる
    if (oneId) {
      roster = roster.filter(function (r) { return String(r.userId) === oneId; });
      if (!roster.length) { sayOne('その児童が名簿に見つかりません'); window.__taiBusy = false; return; }
    }
    var retryUids = null;
    if (opts.onlyHwUids && opts.onlyHwUids.length) {
      retryUids = {}; opts.onlyHwUids.forEach(function (x) { retryUids[String(x)] = 1; });
      roster = roster.filter(function (r) { return retryUids[String(r.userId)]; });
      if (!roster.length) { say('その子たちが名簿に見つかりません'); window.__taiBusy = false; return; }
    }

    var wk = weekKey();
    var out = [];

    // ---------- 見出し・AIへの指示 ----------
    out.push('あなたは小学校の担任の先生を手伝うアシスタントです。');
    out.push('下のデータを読んで、「=== [ ... ] ===」で始まる目印の行の直後に、日本語で文章を書いてください。');
    out.push('');
    out.push('【この文章の目的（いちばん上の前提）】');
    out.push('・ここで書く文は、子どもが「自分の学びを自分で動かせる」ようになるための材料です。');
    out.push('  先生が指示を出すための文ではありません。');
    out.push('・だから、ほめて終わりにしない。評価して終わりにしない。');
    out.push('  最後は、本人が次を自分で決められる問いかけで終わる。決めるのは子ども本人です。');
    out.push('・こちらが見つけた答えを渡すほど、子どもは自分で考えなくなります。');
    out.push('  答えではなく、本人が気づける材料を差し出してください。');
    out.push('');
    out.push('【⚠ 正答率の読み方（ここを間違えると、事実と違う紙が子どもに渡ります）】');
    out.push('・このアプリは、単元によって「問題の種類」の数がまるで違います。');
    out.push('  種類が少ない単元は、同じ問題を何十回も解くことになります。');
    out.push('  だから【教科別の正答率】には、問題の種類と「1問あたり何回解いたか」を書いてあります。');
    out.push('  実際にあった例（同じクラスの、同じ子のデータ）:');
    out.push('    ある社会の単元 … 問題の種類 7 ／ 1問あたり 14.7回 ／ 正答率 97%');
    out.push('    ある算数の単元 … 問題の種類 220 ／ 1問あたり 1.1回 ／ 正答率 42%');
    out.push('  この2つの「正答率」は、まったく意味がちがいます。');
    out.push('・きまり:');
    out.push('  - 1問あたりの回数が多い単元（「周回ぎみ」と書いてあるもの）の高い正答率を、');
    out.push('    「理解している」「得意」「よくわかっている」の根拠にしないでください。');
    out.push('    それは覚えているだけかもしれません。');
    out.push('  - 1問あたりの回数が少ないのに正答率が高いときだけ、「力がついている」と書いてよいです。');
    out.push('  - 1問あたりの回数が少なくて正答率が低いのは、いま初めて出会っている最中です。');
    out.push('    「できていない」ではなく「いま出会っているところ」として書いてください。');
    out.push('・周回している子を責めないでください。その子はルールの中でちゃんとがんばっています。');
    out.push('  書くなら「同じところをようけ回っとるな。次はこっちにも行ってみいひん？」のように、');
    out.push('  新しい場所へのさそいにする。「意味がない」「ずるい」とは絶対に書かない。');
    out.push('');
    out.push('【事実と見立てを分ける】');
    out.push('・データから確実に言えること（事実）と、そこからの推しはかり（見立て）を混ぜないでください。');
    out.push('  事実 … 「水曜に20分やって『楽しかった』って書いとったな」');
    out.push('  見立て … 「好きなことやと長う続くんかもな」「〜のようや」「〜かもしれん」');
    out.push('・見立てを書くときは、見立てだと分かる語尾にする。言い切らない。');
    out.push('・記録に無いことは書かない。分からないことは、うめずに書かないでおく。');
    out.push('');
    TAI_NG_RULE_LINES.forEach(function (x) { out.push(x); });   /* NGWORD_V1 */
    try { if (want.flowCtx) window.AI_FLOW.ruleLines(want.flow).forEach(function (x) { out.push(x); }); } catch (e) {}   /* AIFLOW_V1 */
    out.push('【まもってほしいこと】');
    out.push('0. 児童の名前は渡していません。かわりに「A01」のような符号が入っています。');
    out.push('   あなたが書く文の中に、符号を書かないでください（紙に記号が載ってしまいます）。');
    out.push('   先生が読む文（クラス所見・週報）では「A01の子」のように符号で書いてかまいません。');
    out.push('1. 目印の行（=== [...] === ）は1文字も変えずにそのまま残す。行の順番も変えない。');
    out.push('2. 前置き・あいさつ・まとめ・「承知しました」などは書かない。目印と本文だけ。');
    out.push('3. 数字の言いかえはしない。「提出率は80%です」のように、見ればわかることを書き直すのは不要。');
    out.push('4. かわりに、離れたデータを突き合わせて「見立て」を書く。例：');
    if (wantWide) out.push('   ・アプリの社会は正答率98%なのにテストは55点 → 知識はあるが記述で落としている可能性');
    out.push('   ・学習時間は長いのに正答率が上がらない → やり方が作業になっているかも');
    out.push('   ・提出率は高いのに満足度が🌧続き → むずかしさに一人で向き合っているかも');
    out.push('   ・クラス平均より大きく下 / 上の単元 → どこで差がついたか');
    out.push('   ・計画には書いてあるのに実際の記録に無い → つまずいた所かも');
    out.push('5. 相手は小学生。課題ははっきり書いてよいが、必ず「次の一歩」とセットにする。');
    out.push('6. 先生が読む文（クラス所見・週報）はていねいな文体、子どもが読む文（家庭学習コメント・');
    out.push('   計画アドバイス・振り返り返却・カルテ・おすすめ計画）はやさしい話し言葉で。');
    out.push('7. 【A】の「リスクのサイン」「早期対応リスト」「最近ペースが落ちている子」は、');
    out.push('   アプリが機械的に数えた\u300c兆候\u300dであって、確定した診断ではありません。断定した書き方をしないでください。');
    out.push('8. そのかわり、同じ子の名前が複数のデータ（提出・正答率・満足度・振り返り' + (wantWide ? '・テスト' : '') + '）で');
    out.push('   重なって出てきたときは、そこを重く見て、何が起きていそうかを書いてください。');
    out.push('   逆に1つのサインしか出ていない子は、まだ様子見であることが分かるように書いてください。');
out.push('9. データは全部読んでよいが、書くのは絞ること。数字を並べるほど文章は当たり障りがなくなります。');
out.push('   「この子について本当に言うべきこと」を1〜2点えらび、具体的に書いてください。');
out.push('10. 【MIしらべ】は、本人が自分をどう見ているかの自己申告であって、能力の判定ではありません。');
out.push('   - 「◯◯タイプ」「◯◯型」のような決めつけ・タイプ分けは絶対に書かない。');
out.push('   - 点が低い項目を「苦手」と決めつけない。');
out.push('   - MIだけを根拠にしない。ほかのデータと重なったときだけ、きっかけとして使う。');
out.push('   - MIしらべが無い子には、そのことに触れない（「受けていないので分からない」等は書かない）。');
    if (want.reflect) {   // WEEKREF_V1
      out.push('11. REFLECT は、目印に書いてある週の「週の振り返り」への返事です（多くは先週の分）。');
      out.push('   その子のデータの「・週の振り返り（…）」を土台に、その1週間の流れ（月曜からどう変わったか）も');
      out.push('   ふまえて書く。1日だけを見て書かないこと。本人が書いたことばを「 」で1つ引用してよい。');
      out.push('   🌟（家庭学習シートの週の振り返り）に「もう返事ずみ」とあるときは、同じことをくり返さない。');
      out.push('   「DAILY ではふれず」とある子は、🌟の中身もこの REFLECT でまとめて返す（DAILY はその日の学習だけ）。');
      out.push('   目印の行の「｜2026-W42」のような週の部分も、1文字も変えずに残す。');
      out.push('   「🎯 来週やってみたいこと」があれば、本人が自分で決めたことを応援する一言を入れる（「 」で引用してよい）。');  /* MAEJIBUN_V1 */
      out.push('   曜日・問題数・やり方をこちらで決めない。命令しない。大きすぎても否定しない。');
      /* WEEKREF2_V1 先週の約束の結果・今週の記録・考える問い・学校での学び を材料に */
      out.push('   次の4つがあれば、返事の材料にする（全部ふれなくてよい。その子に合う1〜2つを選ぶ）：');
      out.push('   🤝 先週決めたことの結果（本人の見立て）… 「できた」は一緒に喜ぶ。「ちょっと／できなかった」でも責めない。');
      out.push('      本人が選んだ「わけ」（時間がなかった・わすれた など）を、次の工夫を本人が考えられる問いかけにつなぐ（例：「わすれへん工夫、なにかありそう？」）。');
      out.push('   📊 今週の記録（アプリが数えた事実）… ふえた数は具体的に一緒に喜ぶ（例：「比のせいかいが6問から9問になったな」）。へった数・ほかの子とのくらべ・順位にはふれない。');
      out.push('   💭 今週の考える問いへの答え … 本人が見つけた学び方を「 」で拾って、価値づける。');
      out.push('   🏫 学校での学び … 心に残った授業・わかったこと・もっと知りたいことに必ず一言ふれる。家庭学習とつながりそうなら、つながりを問いかける。');
      out.push('   本人の言葉（自由に書いた文・一言）を1つ「 」で拾い、その子だけの具体的な返事にする。だれにでも言える返事にしない。');
      out.push('   【提出・成果物のようす】から、出し方のくせに本人が気づける小さな工夫を1つそえてもよい（責めない・未提出の数にはふれない）。');   /* TEISHUTSU_V1 */
    }
    out.push('');
    out.push('');
out.push('【深く書くための突き合わせ方（ここが一番大事）】');
out.push('・浅い例（こう書かないでほしい）：「先週は3日とりくめました。えらいね。」');
out.push('  … データを言いかえただけで、その子だけの発見がありません。');
out.push('・深い例（こう書いてほしい）：「先週は理科を20分やって『楽しかった』と書いていたのに、');
out.push('  算数の日は5分で終わっていたね。好きなことだと長く続けられるみたいだから、');
out.push('  算数も好きな単元から始めてみよう。」');
out.push('  … 離れたデータ（教科・時間・本人のことば）を突き合わせて、次の一歩につないでいます。');
out.push('・突き合わせの型（当てはまるものを1つ選べばよい。むりに全部使わない）:');
out.push('  1) 本人が書いたことば × 実際の記録 … 「やる」と書いた日に記録があるか、時間はどうか');
out.push('  2) 教科ごとの続いた時間の差 … 好きな教科と苦手な教科で、続く時間がどう違うか');
out.push('  3) 問題の種類 × 1問あたりの回数 × 正答率 … のべ問題数だけを「量」と読まない。');
out.push('     種類が少なく回数が多い＝周回。種類が多く回数が少ない＝新しいことに出会っている最中。');
out.push('  4) 先週 × その前の週 … 何が変わったか（増えた・減った・やり方が変わった）');
out.push('  5) 得意な教科でのやり方 × 苦手な教科 … うまくいくやり方を別の教科に移せないか');
out.push('  6) 手ごたえ（☀☁🌧）× 学習内容 … どんな内容のときに手ごたえがよいか');
out.push('  7) MIしらべ（自己申告）× 実際の記録 … 本人が「好き」と答えたことが記録にも出ているか');
out.push('  8) 今週の予定・テスト × 先週の様子 … これからの1週間に効く形にする');
if (wantWide) out.push('  9) アプリの正答率 × 紙のテストの傾向 … 知識はあるのに書いて答えるとくずれる、など');
out.push('・「この子にしか当てはまらないこと」を書いてください。');
out.push('  ほかの子にもそのまま言える文になったら、書き直してください。');
out.push('・提出率のパーセントは、子どもが読む文には書かないでください。');
out.push('  「5日のうち3日」のように、数えられる形で書いてください。');
out.push('・深く書くことと、きつく書くことは違います。');
out.push('  できていないことを責めない／点数・順位に触れない／ほかの子と比べない／');
out.push('  タイプ分けをしない、は変わりません。理由は前向きな言い回しで書いてください。');
out.push('');
out.push('【目印の種類】');
    if (want.daily)   out.push('・=== [DAILY:...] === … その日の家庭学習への先生コメント。1〜2文、40字以内。子ども向け。');
    if (want.daily)   out.push('・=== [HSQ:...] === … 子どもが アプリの 阪神マンに 自由記述で した しつもん（【阪神マンへのしつもん】）への へんじ。阪神マンの 関西弁で 3〜5文。答えを ぜんぶ 教えず、考え方の 手順と ヒントを 1つずつ。さいごに「ここまで やって わからんかったら、また 阪神マンに 聞いてな」。あくまで 阪神マンが 答えている 形にする（「先生が」「AIが」とは 書かない）。学習と 関係ない 内容や 気になる 内容なら、いちばん上の 1行に「【先生へ】理由」と 書く（その行は 子どもに 出ない）。');   /* HSQ_V1 */
    if (want.daily)   out.push('    ※同じ子に DAILY の目印が2つ以上あることがあります。目印ごとに、その日の中身に合わせて別々に書く。1つも飛ばさない。');
    if (want.daily) {   // ZURU_CHECK_V1
      out.push('    ※【ずるかも チェック（先生だけ）】次のどれかに あてはまりそうなら、その DAILY の いちばん上の 1行に「【ずる？】理由（20字くらい）」と書き、2行目から いつものコメントを書く:');
      out.push('      ・前の日の 自分と 同じ 内容（言いかえただけ）／ほかの子と 同じ 内容');
      out.push('      ・具体的でない（何を どこまで やったか わからない。例：「勉強した」「がんばった」だけ）');
      out.push('      ・やったこと・時間・ふりかえりが かみ合わない（例：5分で 漢字ドリル10ページ、習い事を 家庭学習に）');
      out.push('      ※ ZURU_SOFT_V1 きびしく しすぎない：【ずる？】は「中身が ほとんど ない・うつしただけ・時間と 中身が あわない」ときだけ。まよったら つけない。');
      out.push('      ・「⚠ 機械チェック」は 参考。それだけで つけない（宿題の 名前が 毎日 同じなのは ふつう）。');
      out.push('      ・ふりかえりが 具体的で 自分の ことば（何が できた・できなかった・なぜ）なら、ほかが 同じでも つけない。');
      out.push('      あてはまらなければ 書かない。【ずる？】の 行は 子どもには 届かない。');
      out.push('      【ずる？】を つけた ときの 2行目からの コメントは「再チャレンジ」の おねがいに する（この 家庭学習は 差し戻しに なる）:');
      out.push('        ・せめない／「ずる」「うそ」とは 書かない。「もう一回 やってみよう」と 前向きに。');
      out.push('        ・ほめ言葉から 始めない（「がんばったな」「すごい」「〇分も」は 書かない。もう一回 やってもらう ときに ほめると ちぐはぐに なる）。');
      out.push('        ・RETRY_WHY_V1 なぜ もう一回 なのかが 子どもに わかるように、「気になった ところ」を やさしく 1つ 書いてから、何を 足せば いいかを 書く。');
      out.push('          気になった ところの 言い方の れい：「前と 同じ ことばに なってたで」「何を どこまで やったか わからへんかった」「やったことと 時間が あってないみたいや」「写真が 前と 同じやったで」');
      out.push('        ・れい：「前と 同じ ことばに なってたで。今日 どの 字が 書けるように なったか、自分の ことばで 教えてな！」');
      out.push('        ・その子の 中身に あわせて、何を 足せば よいかを 1つだけ 具体的に（例：「何を・どこまで・何分」「自分の ことばで 気づいたこと」「タイマーを つかって」）。');
      out.push('        ・60字以内。');
      // ZURU_TELL_V1（2026-11-14 先生の指示）気になる ところは、差し戻さずに コメントで やさしく 伝える
      out.push('      ※【気になる ところを 伝える】「⚠ 機械チェック」が ついているが【ずる？】ほどでは ない ときは、【ずる？】を つけずに、');
      out.push('        いつもの コメントの さいごに「気になった ところ ＋ どうすれば いいか」を 1文だけ やさしく 入れる（ふつうに 返却される）。れい:');
      out.push('        ・学校の 時間に 提出 →「家庭学習は 家で やって、家で 出そうな！」');
      out.push('        ・前と 同じ 文 →「前と 同じ ことばに なってたで。今日だけの 気づきを 1つ 書いてな！」');
      out.push('        ・写真が 前と 同じ →「今日 やった ノートの 写真を とってな！」');
      out.push('        せめない・「ずる」「うそ」と 書かない。全体で 60字以内。');
      // REFLECT_REDO_V1（2026-12-02 先生の指示）ふりかえりとして 意味が ない ものは 差し戻して 書きなおしてもらう
      out.push('    ※【ふりかえりの 書きなおし】ふりかえりとして 意味が ない ときは、その DAILY の いちばん上の 1行に「【書きなおし】理由（20字くらい）」と書き、2行目から 書きなおしの おねがいを 書く（この 家庭学習は 差し戻しに なる）。あてはまる れい:');
      out.push('      ・ふりかえり・つぎにくふうすること が 空、または「ない」「なし」「とくにない」「がんばった」「楽しかった」「むずかしかった」「できた」だけ');
      out.push('      ・なぜ が「ない」、めあて が「がんばる」や 時間だけ（「60分で終わらす」など）');
      out.push('      ・やったこと が「チャレンジタッチ」「宿題」「勉強」だけで、何の 教科の 何を やったか わからない うえに、ふりかえりにも 中身が ない');
      out.push('      つけない とき：ふりかえりに 具体（何が できた・できなかった・どの 字・どの 問題・なぜ）が 1つでも あれば つけない。短くても 自分の ことばなら つけない。まよったら つけない。');
      out.push('      2行目からの 書きなおしの おねがい:');
      out.push('        ・ほめ言葉から 始めない。せめない。「意味が ない」とは 書かない。');
      out.push('        ・答えやすい 具体的な 質問を 1〜2つ（れい：「どこが むずかしかった？ どの 字か 教えて！」「チャレンジタッチの 何の 教科を やった？」「つぎは 何を してみる？」）。');
      out.push('        ・その子の 中身に あわせる（漢字ドリルなら「どの 字が むずかしかった？」）。60字以内。');
      out.push('      【ずる？】と【書きなおし】の 両方に あてはまる ときは【ずる？】だけ つける。');
    }
    if (want.karte)   out.push('・=== [KARTE:...] === … 阪神マンから本人へのひとこと。子ども向け。');
    if (want.karte) {
      out.push('    ※阪神マンのひとこと（大事）:');
      out.push('      - 書くのは先生ではなく「阪神マン」。関西弁の話しことばで、元気に、親しみをもって書く。');
      out.push('        例：〜やったな／〜しとったな／〜ちゃう／〜やで／〜か？。ていねい語（です・ます）は使わない。');
      out.push('        文体は、上の共通のきまりより この阪神マンのきまりを優先する。');
      out.push('      - ①よいところ ②気になるところ ③次の一歩 のような番号の見出しは使わない。通信簿の形にしない。');
      out.push('      - 4〜6文・280字以内。ひとかたまりの話しことばで書く。紙に印刷するので、これより長くしない。');
      out.push('        280字は上限であって目標ではない。書くことが少ない週は150字でもよい。');
      out.push('        長くするために、同じことの言いかえを増やさない。');
      out.push('        「がんばろう」「大事だよ」のような、だれにでも言える文を足さない。');
      out.push('      - 書く材料が少ない週も、阪神マンの文を むりに短くしない。');  /* MICHI_V1 70〜100字の許可は外した（先生の判断） */
      out.push('        足りないぶんを、長い期間の話や「だれにでも言える文」でうめないこと。');
      out.push('        書けることが少ない分は、下の「▼これやってみる？」を具体的にして補う。');
      out.push('      - 次の4つを入れる（順番は自由。1文に2つ入れてもよい）:');  /* KARTE_VARY_V1 */
      out.push('        (1) 先週の事実を1つ。本人が書いたことばを「 」でそのまま引用する');
      out.push('        (2) 「4月からの長い話」と「ここ最近の話」のどちらかを1つ。');
      out.push('            ★どちらを書くかは、あなたがこの子の今週を見て判断してください。');
      out.push('              決め方は下の「長い話と最近の話、どちらを書くか」を読むこと。');
      out.push('        (3) 見立てを1つ。言い切らない語尾で書く。語尾は毎回変える。');
      out.push('            例：〜なんちゃうか？／〜みたいやな／〜っぽいな／〜なんやろな／');
      out.push('                〜そうやな／〜のかもしれん／〜ってことやろか。');
      out.push('            【前に渡したカルテ】と同じ語尾をくり返さない。');
      out.push('        (4) 本人が決められる問いかけを1つ。本文の最後ではなく「▼考えてほしいこと」に書く');  /* MICHI_V1 */
      out.push('        （これまでの実績は平均152字・最長276字。180字なら紙に収まります）');
      out.push('      - 本人が書いたことば（ふりかえり・きもちの理由・計画）があれば、かならず「 」でそのまま引用する。');
      out.push('        例：金曜に「複雑な円の面積が求められた！」って、自分で書いとったで。');
      out.push('      - できていないことは責めない。事実として返したうえで、それは別に悪いことちゃう、と受けとめる。');
      out.push('      - 問いかけは「▼考えてほしいこと」に1つだけ書く（本文の最後にはくり返さない）。指示ではなく、本人が決められる問い。');  /* MICHI_V1 */
      out.push('        終わり方は週のタイプで変える。毎回おなじ問いかけをくり返さない:');
      out.push('        ・うまくいった週 … なぜうまくいったかを本人に言わせる（例：なんでうまいこといったか、自分では何やと思う？）');
      out.push('        ・つまずいた週 … 責めずに選ばせる（例：立て直すなら、どっちからいく？）');
      out.push('        ・記録がない週 … ハードルを下げて一つ選ばせる（例：5分だけやるとしたら、何にする？）');
      out.push('        上の例文はそのまま使わず、その子の中身に合わせて書きかえる。');
      out.push('      - 土台は【先週（' + weekLabel + '）】。先週やったこと・書いたことを具体的に取り上げる。');
      out.push('      - ★長い話と最近の話、どちらを書くか（ここを判断してほしい）');  /* KARTE_VARY_V1 */
      out.push('        【4月からの移りかわり】に毎回触れる必要はありません。必須ではありません。');
      out.push('        「4月からの長い話」と「ここ最近の話」の、その子の今週にふさわしいほうを選ぶ。');
      out.push('        ・先週に新しい動きがあった子（やり方が変わった・つまずいた・新しい単元に出会った・');
      out.push('          止まっていた記録が再開した）→ 最近の話。長期の話は書かない。');
      out.push('        ・先週は大きな動きがなく、長い目で見ると変化が見える子 → 4月からの話。');
      out.push('        ・どちらも書けるときは、前の週に書かなかったほうを選ぶ。');
      out.push('        毎回おなじほうを選ばないこと。これがいちばん大事です。');
      /* SHINBUN_ISSUE_V1 (2026-11-09) 前の号の本文は渡さない。今号の事実だけで書く（前の号の数字・出来事が コラムに 入っていた） */
      out.push('      - ★いちばん大事：書く材料は【この号の事実（' + weekLabel + '）】と、その下の この号の 家庭学習・ふりかえり・成果物・観察メモだけ。');
      out.push('        コラム・▼考えてほしいこと・▼これやってみる？・▼見出し・▼トップ記事に出す数字（日数・分・問題数・防衛戦の回数・MVP・ポイント）は、');
      out.push('        かならず【この号の事実】に書いてある数字をそのまま使う。そこに無い数字は書かない（前の号の数字を思い出して書かない）。');
      out.push('        この号に家庭学習の記録が無い子に「◯曜の漢字ドリル」のような前の週の話を書かない。アプリ・学校・成果物など、この号にある事実で書く。');
      out.push('        アプリで問題をといている子（【この号の事実】に問題数がある子）を「お休み中」「止まっている」と書かない。');
      out.push('      - 【前に渡したカルテ】には、前の号の ▼見出し・▼考えてほしいこと・▼これやってみる？ だけが入っています（本文は渡していません）。');
      out.push('        ・同じ見出し・同じ問い・同じ やってみる案を くり返さないために読む。そこに出てくる出来事を今号の話題にしない。');
      out.push('        ・「前回とつなぐ」のは、いちばん新しい号の ▼考えてほしいこと に1回・1文だけ短くふれるとき。今週の記録から分かるときだけ（分からなければふれない）。');
      out.push('        ・【阪神マンのしつもんへの本人の返事】で本人がもう答えた問いは、もう一度きかない。▼考えてほしいこと は前の問いと別の問いにする。');
      out.push('      - ▼考えてほしいこと は、本人のふりかえりの教科・中身に合わせる（例：道徳のふりかえりに「どの時代のこと？」と聞かない）。');
      out.push('      - 「4月からの長い話」は、この号の事実が少ないときに1文だけ。家庭学習の回数が少ない子は、回数そのものを話題や見出しにしない（アプリや学校でのことを主役にする）。');
      out.push('      - 【先生の観察メモ】が何人かに同じ文で書かれていても（「この観察メモは◯人に同じ文」とあるとき）、子どもごとに別の書き方にする。その子の記録とつながる所だけをつなぐ。むりに他の教科と結びつけない。');
      out.push('      - ★成果物を大事に：この号の【成果物・ノート・作品】（取り込み・写真の分析・成果物へのひとこと）や【先生の観察メモ】があれば、コラムかトップ記事の中心にしてよい。');   /* SHINBUN_WORK_V1 先生の指示 2026-11-09 */
      out.push('      - ★【この号に 先生が わたした 成果物】がある子は、その成果物に 必ず ふれる（コラムか トップ記事。2こ以上なら 2こ以上）。📓ひとこと の文を そのまま 写さず、本人が 書いた 中身・気づき を 具体的に。');   /* SHINBUN_WORKS_V1 先生の指示 2026-11-09 */
      out.push('      - ★【まだ とどいていない 成果物】がある子には、1回だけ やさしく「◯◯の ワークシート、できたら 先生に 出してな。楽しみに まってるで！」と つたえる（「まだ〜ない」「未提出」は 使わない・責めない・理由を 聞かない・ほかの子と くらべない）。');
      out.push('        何を書いたか・どこを工夫したか（図・式・ことば・まとめ方）を、材料に書いてある事実で具体的にほめる。前の週のものは「前に書いた◯◯」と分かる形で短く。');
      out.push('      - 書いたあと、数字を【この号の事実】ともう一度見くらべる。ちがっていたら直す。漢字・ことばのまちがい（例：「比例和反比例」→「比例と反比例」）も見直す。');
      out.push('      - 名前も「A07」のような符号も、文の中には絶対に書かない。');
      out.push('        符号はこちらが誰のことか区別するための目印で、子どもには意味がない。');
      out.push('        文は本人に向けて書くので、「あなた」「きみ」も要らない。');
      out.push('      - テストの点数は渡していない。点数を推測して書かない。「よくできた」「結果が出た」など出来ばえにも触れない。');
      out.push('        ほめてよいのは、テストに向けた取り組み（家庭学習の記録や本人のことば）だけ。');
      out.push('        【テストから見える傾向】は観点・単元ごとの「得意そう／もう少し」と、アプリとの「くいちがい」だけです（▼テストに向けて の材料）。');   /* TEISHUTSU_V1 */
      out.push('      - 正答率を「できている」の根拠にするときは、上の【⚠ 正答率の読み方】を必ず守る。');
      out.push('        「周回ぎみ」と書いてある単元の高い正答率を、理解の証拠として書かない。');
      out.push('      - 上の「突き合わせの型」を1つ使って、この子だけの見立てを書く。データの言いかえで終わらせない。');
      out.push('      - この下に先生がプリントやノートの内容を手で貼ることがあります。');
      out.push('        貼ってあれば、その中身も読んで具体的にほめてください。');
      /* MICHI_V1 学びの道しるべ：阪神マンの文のあとに ▼ の見出しで2つ書く。紙ではそれぞれの欄に分けて印刷する。（KANTAN_REF_V1 2026-10-26：▼おうちの人へ は先生の判断でなくした） */
      out.push('    ※「学びの道しるべ」の書き方（阪神マンの文のあとに、この順・この見出しで書く）:');
      out.push('      ▼考えてほしいこと');
      out.push('        ・本人に考えてほしい問いを1つだけ、1行・60字以内で書く。答えが1つに決まらない問いにする。');
      out.push('          責める問い（なんでやらんかったん？）は書かない。子どもはアプリでこの問いに答えを書けます。');
      out.push('      ▼これやってみる？');
      out.push('        ・「・」で始まる選択肢を2つか3つ書く。次の5つを必ず守る:');
      out.push('          ① 根拠: 下のデータにある、この子の事実だけから作る（先週の記録・正答率がひくい単元・ふだん学習している曜日・本人が書いたことば）。');
      out.push('             データにないことは書かない。根拠が見つからないときは「・5分だけ、すきな単元を1つ やってみる？」の1つだけにする。');
      out.push('          ② 言い方: 命令しない。「〜やってみる？」「〜はどうや？」で終える。「〜しなさい」「〜すること」「〜しよう！」は使わない。');
      out.push('          ③ 小ささ: 「何を・どうやって」を具体的に書く。15分以内で終わる大きさ。「毎日」「がんばって」「たくさん」は使わない。');  /* MICHI_V2B */
      out.push('             曜日と問題数は書かない（「いつ？」「どれくらい？」は本人が紙で○をつけて決める。押しつけないため）。');
      out.push('             例: 「あまり」が出る わり算を、図をかいて といてみる？／音読を おうちの人に 聞いてもらう？');
      out.push('          ④ 選ぶのは本人: 教科・曜日・量のどれかをずらして、ちがう種類にする。順位はつけない。');
      out.push('             「じぶんで決める」の欄と「やり方（アプリ・ノート・おうちの人）」は紙のほうで足すので書かない。');
      out.push('          ⑤ これは先生が読んで直してから子どもに渡す下書き。1つの選択肢は30字以内。');
      out.push('      ※「▼おうちの人へ」は書かない（紙から欄をなくしました）。');
      /* TEISHUTSU_V1 出し方のくせ・テストの傾向から、本人が次に試せる小さな工夫を各1行（カルテの阪神マン欄に出ます） */
      out.push('      ▼出し方のヒント');
      out.push('        ・【提出・成果物のようす】があるときだけ書く。1行・40字以内。関西弁の阪神マンの話しことば。');
      out.push('        ・本人が「自分の出し方のくせ」に気づける事実を1つ＋次に試せる小さな工夫を1つ。決めるのは本人なので「〜してみる？」「〜やで」で終える。');
      out.push('          例：しめきりの前の日に出すことが多いな。あと1日早めると よゆうができるで');
      out.push('          例：ノートの写真をつけてくれた日は、学習時間が長めやな。次も写真つけてみる？');
      out.push('        ・責めない。出していない提出物の数・おくれた回数・ほかの子とのくらべは書かない（「未提出」「おくれ」ということばも使わない）。');
      out.push('        ・【提出・成果物のようす】が無い子は、この見出しごと書かない。');
      out.push('      ▼テストに向けて');
      out.push('        ・【テストから見える傾向】がある子だけ。次のテストに向けて試せる「練習のしかた」を1つ、前向きに。1行・40字以内。');
      out.push('          例：計算はばっちりやな。文章題は、式を言葉で説明する練習をしてみよか');
      out.push('          例：テストの前の週にアプリで同じ単元を5分だけ やってみる？');
      out.push('        ・点数・％・順位・平均・ほかの子とのくらべは絶対に書かない。「△」「◎」の記号も書かない。');
      out.push('        ・【テストから見える傾向】が無い子・その教科のテストが無いときは、この見出しごと書かない（推測しない）。');
      /* SHINBUN_V1 道しるべ新聞：紙は「阪神マン新聞社が発行・その子が今週の主役」の新聞。記事は阪神マン記者が書く。 */
      /* SHINBUN_FRESH_V1 新聞は「その週のニュース」。古い出来事（例：9月のブックトーク）が 何度も記事やコラムに出ていた（先生の指摘） */
      out.push('    ※新聞のきまり（いちばん大事）: 新聞は【先週（' + weekLabel + '）】のニュースです。');
      out.push('      ・▼見出し・▼小見出し・▼トップ記事・▼教室から・▼編集後記、それに阪神マンの文（コラム）で 取り上げる出来事は、この週のもの（ノートや作品・先生の観察メモは この週と その前の週まで）だけ。');
      out.push('      ・前までの流れ・【前に渡したカルテ】や 古い日付の 観察メモ・成果物に 書いてある出来事（行事・発表・作品など）は、同じことを くり返さないための 参考。話題にしない。');
      out.push('      ・前の週の自分と くらべるときは、この週の記録の 事実を 主役にして、くらべる相手として 短く ふれるだけにする。');
      out.push('      ・一度 書いた ネタは もう書かない（SHINBUN_NETA_V1）。【前に渡したカルテ】に 出てくる 出来事・数字・ほめた やり方・▼これやってみる？の 案・▼考えてほしいこと の問い・▼見出しの ことばは、同じ形で くり返さない。');
      out.push('        ただし くらべる ための 材料として 前の ネタに ふれるのは とても よい（例：前は「12回」→ 今は「14回」、前に やってみると 言っていた ことを 今週 やれた など）。');
      out.push('      ・この週の 材料が 少ないときほど、切り口を かえて 新しい ネタを さがす（本人の ことば・学校の ノートや 作品・とくいな 力・アプリの 冒険・4月からの 変化 など）。前の号と 同じ 切り口に しない。');
      out.push('      ▼見出し');
      out.push('        ・新聞の1面トップの大見出し。1行・16字以内。この子の先週のいちばんの出来事を、事実から。本人のことばを使ってよい。');
      out.push('        ・家庭学習だけでなく、学校での ノートや作品も ニュースにしてよい（「ノート・作品（写真の分析）」「📓 成果物へのひとこと」、成果物の記録）。');   /* SHINBUN_V1B */
      out.push('          例：分数のわり算、図で説明できた／江戸の文化を 新聞に まとめた');
      out.push('          例：場所を変えたら、集中できた／分数のわり算、図でとけた');
      out.push('      ▼小見出し');
      out.push('        ・見出しをおぎなう1行・30字以内（いつ・どこで・何が）。');
      out.push('      ▼トップ記事');
      out.push('        ・新聞記事の書き方で 250〜400字。阪神マン記者が この子を取材して書いた記事。文は「〜した。」「〜と書いている。」の形で、6年生が読める やさしいことば。関西弁にしない。');
      out.push('        ・名前は書かない（「先週は〜」のように 主語なしで書き出す）。下のデータにある事実だけで書く。本人のことばを「 」で1つか2つ引用する。');
      out.push('        ・家庭学習の記録が少ない週・ない週は、出していないことにはふれない。アプリの修行・学校での学び・4月からの記録・本人のことばなど、ある事実から書く。');
      out.push('        ・ノートや作品の材料（「ノート・作品（写真の分析）」「📓 成果物へのひとこと」、成果物の記録、【先生の観察メモ】）が この週か その前の週のものなら、記事の中で1段落 取り上げる（それより古いものは 取り上げない）。');   /* SHINBUN_V1B／SHINBUN_FRESH_V1 */
      out.push('          何を書いたか・どう工夫したか（図・式・ことば・まとめ方）を、材料に書かれている事実だけで書く。家庭学習の話が少ない子は、こちらを記事の中心にしてよい。');
      out.push('          成果物の評価（A・B・C、◎○△）・点数・評価コメントの言いまわしは記事に書かない。');
      out.push('        ・【アプリの冒険（先週）】（クラス基地防衛戦・図鑑・タイプシュート）があれば、記事やコラムで ふれてよい。書くのは その子が したこと（出場した・作戦・登録した数）だけ。');   /* SHINBUN_ADV_V1 */
      out.push('          ほかの子の名前、クラスの勝ち負け、順位の数字は書かない。学習の話と つなげられるときは つなげる（例：作戦を考えるのは 算数の 見通しと 同じやな）。');
      out.push('        ・ほめるのは やり方の事実（場所を変えた・図にした・まちがいを見直した など）。点数・順位・ほかの子とのくらべは書かない。');
      out.push('      ▼教室から');
      out.push('        ・【先生の観察メモ】や 成果物の記録があるときだけ。学校での学習の様子を、子どもが読んで うれしい形で 1〜2文・60字以内。事実だけ。');
      out.push('        ・どちらも無い子は、この見出しごと書かない（推測しない）。');
      out.push('      ▼編集後記');
      out.push('        ・阪神マンの関西弁で 1〜2文・60字以内。この子の今週の取材で 心に のこったことを1つ。');
      out.push('      - 2つとも、テストの点数・順位・ほかの子との比較は書かない。');
      out.push('      - ほめるときは、能力や性格（頭がいい・才能がある・えらい）ではなく、やり方を具体的にほめる。');  /* MICHI_V2 */
      out.push('        例：「図にして考えたのがよかった」「まちがえた問題をもう一度といたのがよかった」。');
      out.push('      - 「がんばろう」「やればできる」「努力は裏切らない」のような標語的なはげましは使わない。');
      out.push('      - 順位・平均・ほかの子やクラスとの比較は書かない。比べるのは、先週や前のその子だけ。');
      out.push('      - 【前に渡したカルテ】に先週の「▼これやってみる？」があれば、今週の記録でそれをやったか確かめる。');
      out.push('        やっていたら認める。やっていなくても責めない。記録から分からないときは、分かったふりをしない。');
      out.push('      - 【阪神マンのしつもんへの本人の返事】があれば、本文の中で必ず受けとめて返す（「 」で引用してよい）。');  /* HANSHIN_Q_V1 */
      out.push('        中身のよしあしは評価しない。書いてくれたこと自体をよろこび、そこから一歩ふかめる。');
      out.push('      - 【本人が振り返りに書いた「来週やってみたいこと」】があれば、本人が自分で決めたこととして本文で受けとめる（「 」で引用してよい）。');  /* MAEJIBUN_V1 */
      out.push('        紙の「🅲 じぶんで決める」にはそのことばが最初から入るので、▼これやってみる？ に同じことを書かない。');
      out.push('        大きすぎるときも否定しない。「まずは〜から やってみる？」と小さな入り口を1つそえる程度にする。');
      out.push('      - 書き方の例（中身はその子に合わせて書きかえる。例をそのまま使わない）:');
      out.push('          （阪神マンの文）');
      out.push('          ▼考えてほしいこと');
      out.push('          木曜にとけたとき、9月とくらべて 何がちがったんやろ？');
      out.push('          ▼これやってみる？');
      out.push('          ・「あまり」が出る わり算を、図をかいて といてみる？');  /* MICHI_V2B */
      out.push('          ・小数のたし算の つづきを、まちがえた問題から やってみる？');
      out.push('          ▼出し方のヒント');   /* TEISHUTSU_V1 */
      out.push('          しめきりの前の日に出すことが多いな。あと1日早めると よゆうができるで');
      out.push('          ▼テストに向けて');
      out.push('          計算はばっちりやな。文章題は、式を言葉で説明する練習をしてみよか');
      out.push('          ▼見出し');   /* SHINBUN_V1 */
      out.push('          場所を変えたら、集中できた');
      out.push('          ▼小見出し');
      out.push('          火曜は「音が気になった」――木曜、しずかな部屋で25分');
      out.push('          ▼トップ記事');
      out.push('          先週は 5日のうち 4日、家庭学習に とりくんだ。木曜は しずかな場所に うつって 勉強し、ふりかえりに「集中できた」と 書いている。（このあとも 事実で つづける）');
      out.push('          ▼教室から');
      out.push('          話し合いで、友だちの意見を つないで 自分の考えを 言っていた。');
      out.push('          ▼編集後記');
      out.push('          「しずかな場所やった」の ひとことが 心に のこったで。自分に合う場所、見つけたんやな。');
    }
    if (want.plan)    {
out.push('・=== [PLAN:...] === … 今週の計画へのアドバイス。①よい点 ②もっとよくする点 ③ひとこと。子ども向け。');
out.push('   ※計画アドバイスのきまり（大事）:');
out.push('   - これは過去のふり返りではなく、これから始まる1週間への助言です。');
out.push('   - 本人が書いた計画の中身に、必ず具体的に触れる。');
out.push('     例：「月曜に漢字ドリル37まで、と書いてあるね」');
out.push('   - 【A】の「今週の先生からの課題」にテストの予定があるときは、計画と突き合わせる。');
out.push('     例：「金曜に社会のテストがあるから、木曜にまとめてやるより、火曜から分けるといいよ」');
out.push('     予定が書かれていないときは、そのことに触れない。');
out.push('   - 空の日が多い子・書いた量が少ない子を責めない。');
out.push('     「まずは1日だけ決めてみよう」のような、小さくて確実にできる提案にする。');
out.push('   - ★「書きなおした回数」は、迷っている印ではありません。よく考えて直せた印です。');
out.push('     回数の多さを否定的に書かない。触れるなら「考え直せたね」の向きだけ。');
out.push('   - テストの点数・得点率・順位には いっさい触れない。ほかの子とも比べない。');
out.push('   - 全部で3行以内・150字以内。');
}
    if (want.reflect) out.push('・=== [REFLECT:...] === … 週の振り返り（目印に書いてある週）への返却コメント。2〜3文。子ども向け。');
    if (want.suggest) {
out.push('・=== [SUGGEST:...] === … 今週のおすすめ。1〜2つだけ。子ども向け。');
out.push('   ※今週のおすすめのきまり（大事）:');
out.push('   - おすすめは1〜2つだけ。たくさん挙げない。曜日ごとの一覧にしない。');
out.push('   - 中身は「見立て → 根拠 → 次の一歩」の順で書く。');
out.push('     見立て … この子について気づいたこと（上の「突き合わせの型」を1つ使う）');
out.push('     根拠   … そう思ったもとになった、先週の具体的な事実');
out.push('     次の一歩 … 今週やってみることを一つだけ');
out.push('   - 「なぜそれがおすすめか」を必ず書く。形は「先週◯◯だったから、今週は△△をやってみよう」。');
out.push('     例：「先週は水曜に理科を20分やって『楽しかった』と書いていたから」');
out.push('   - 【A】の「今週の先生からの課題」に今週の予定やテストが書いてあるときは、それも織り込む。');
out.push('     例：「金曜に社会のテストがあるから、月曜から少しずつ分けてやってみよう」');
out.push('     ただし予定やテストが書かれていないときは、そのことに触れない。');
out.push('   - 「がんばっているから」「力がつくから」のような、だれにでも当てはまる理由は書かない。');
out.push('   - 理由を「◯◯ができていないから」「正答率が低いから」とは書かない。');
out.push('     「まだあまりやっていないから」「先週これが楽しそうだったから」のような前向きな言い方にする。');
out.push('   - テストの点数・得点率・順位には いっさい触れない。ほかの子とも比べない。');
out.push('   - 1行目だけを読んでも意味が通るように書く。この文は紙だけでなく、子どものアプリ画面にも出ます。');
out.push('   - 全部で4行以内・200字以内。紙に印刷して配るので、それより長く書かない。');
}
    if (want.classOv) out.push('・=== [CLASS] === … クラス全体の所見。5〜8行（よい傾向／気になる点／来週の手立て）。先生向け。【テスト・成績】も使ってよい。');
    if (want.report)  out.push('・=== [WEEKREPORT] === … 今週の週報。管理職・保護者にも見せられる文体で10行程度。先生向け。【テスト・成績】も使ってよい。');
    out.push('');
    out.push('【児童ごとのデータの並び】');
    out.push('・【先週（' + weekLabel + '）】…個人カルテ・今週のおすすめ・振り返り返却は、ここが土台。');
    out.push('・【4月からの移りかわり】…月ごとの動きと、前期(4〜7月)→後期(8月〜)のくらべ。/* KARTE_VARY_V1 */ カルテでは必須ではない。最近の話とどちらを書くか判断する材料。');
    out.push('・【最近の取り込み】…まだ一度もカルテに使っていないプリント・作品。取り込んだ日つき。');
    out.push('  古いものは渡していません。ここに無いものは、今週は話題にしないでください。');
    out.push('・【最近のテスト】…あったという事実だけ。点数・評価は渡していません。');
    out.push('・【提出・成果物のようす】…学校の提出物（しめきりに対して出した日）・家庭学習の出し方（曜日・時間帯・写真・成果物・学習時間・天気）・先週決めたことの結果。事実だけ。▼出し方のヒント の材料。');   /* TEISHUTSU_V1 */
    out.push('・【テストから見える傾向】…観点・単元ごとの「得意そう／もう少し」と、アプリの取り組みとのくいちがい・テスト前の準備。点数は渡していません。▼テストに向けて の材料。');
    out.push('・【この号の事実】…この号（' + weekLabel + '）の数字（家庭学習・アプリの問題数・防衛戦・ランキング・授業）。新聞の欄と同じデータ。カルテの数字はここからだけ使う。');   /* SHINBUN_ISSUE_V1 */
    out.push('・【前に渡したカルテ】…前の号の ▼見出し・▼考えてほしいこと・▼これやってみる？ だけ（本文は渡していません）。くり返しを避けるための材料。');
    out.push('・【これまでの手の たな卸し】…6週より前（4月から全部）。本文はなく、長い期間の話をした週と、これまでの終わり方だけ。');  /* KARTE_VARY_V2 */
    out.push('・【ふだんの様子（4月からの積み上げ）】…背景。正答率は かならず「1問あたりの回数」とセットで読む。');
    if (wantWide) out.push('・【テスト・成績】…クラス所見と週報のための材料。個人カルテには使わないこと。');
    else out.push('（今回はテストの点数を渡していません。テストの話は【テストから見える傾向】がある子の ▼テストに向けて だけにしてください。）');
    out.push('');
    out.push('==================================================');
    out.push('【A】クラスの土台（ここは読むだけ。書き足さなくてよい）');
    out.push('==================================================');

    // ---------- A. クラス共通データ ----------
    say('クラスのデータを集めています... (1/8)');
    var className = '';
    try {
      var csel = $('analyticsClassFilter');
      if (csel && csel.selectedIndex >= 0) className = csel.options[csel.selectedIndex].textContent || '';
    } catch (e) {}
    out.push('クラス: ' + className + '　児童数: ' + roster.length + '人　今日: ' + todayKey() + '　週: ' + wk);
    out.push('');

    // A-1 今週の先生メニュー
    try {
      var mn = await getJson('/api/teacher/class/' + encodeURIComponent(cid) + '/weekly-menu?weekKey=' + encodeURIComponent(wk));
      var m = mn && mn.menu;
      out.push('■ 今週の先生からの課題');
      if (m) {
        if (m.kanji_page || m.kanjiPage)   out.push('・漢字スキル: ' + (m.kanji_page || m.kanjiPage));
        if (m.keisan_page || m.keisanPage) out.push('・計算スキル: ' + (m.keisan_page || m.keisanPage));
        if (m.other_tasks || m.otherTasks) out.push('・その他: ' + (m.other_tasks || m.otherTasks));
        if (m.tests)       out.push('・今週のテスト: ' + m.tests);
        if (m.active_days || m.activeDays) out.push('・家庭学習がある曜日: ' + (m.active_days || m.activeDays));
      } else { out.push('（未設定）'); }
      out.push('');
    } catch (e) {}

    // A-2 今週の提出状況
    say('クラスのデータを集めています... (2/8)');
    var dashboard = null;
    try {
      dashboard = await getJson('/api/teacher/class/' + encodeURIComponent(cid) + '/submission-dashboard?weekKey=' + encodeURIComponent(wk));
      if (dashboard && dashboard.ok) {
        out.push('■ 今週の提出状況');
        var byDay = {};
        (dashboard.dailySubmissions || []).forEach(function (s) {
          var k = s.day_key || s.dayKey; if (!k) return;
          byDay[k] = (byDay[k] || 0) + 1;
        });
        (dashboard.weekDays || []).forEach(function (d) {
          if (!d.isActive) return;
          out.push('・' + d.label + '(' + d.date + '): ' + (byDay[d.date] || 0) + '/' + roster.length + '人');
        });
        out.push('');
      }
    } catch (e) {}

    // A-3 単元別クラス平均（ゲーム内学習データ）
    say('クラスのデータを集めています... (3/8)');
    var unitAna = null, classUnitAvg = {}, unitSubject = {};
    try {
      unitAna = await getJson('/api/teacher/class/' + encodeURIComponent(cid) + '/unit-analytics');
      if (unitAna && unitAna.ok) {
        out.push('■ アプリ学習の単元別 クラス平均正答率（低い順）');
        (unitAna.unitSummary || []).forEach(function (u) {
          classUnitAvg[u.mode] = u.classAvg;
          unitSubject[u.mode] = u.subject || '';
          out.push('・' + (u.name || u.mode) + (u.subject ? '（' + u.subject + '）' : '') +
                   ': ' + (u.classAvg == null ? '-' : u.classAvg + '%') + '（' + u.studentCount + '人）');
        });
        out.push('');
      }
    } catch (e) {}

    // A-4 ラーニングアナリティクス（テスト平均・満足度・キーワード）
    //     ※単元別の弱点と「問題数×正答率の相関」は A-3 / A-5 と重複するのでここでは出さない
    say('クラスのデータを集めています... (4/8)');
    var laData = null;
    try {
      var la = await getJson('/api/teacher/learning-analytics?classId=' + encodeURIComponent(cid));
      laData = la;
      if (la && la.ok) {
        var tb = wantWide ? ((la.tests && la.tests.bySubject) || []) : [];
        if (tb.length) {
          out.push('■ 紙のテスト 教科別クラス平均');
          tb.forEach(function (t) {
            out.push('・' + t.subject + ': ' + (t.avgPct == null ? '-' : t.avgPct + '%') + '（' + t.count + '回分）');
          });
          out.push('');
        }
        var ov = (la.satisfaction && la.satisfaction.overall) || null;
        if (ov) {
          var tot = (ov.sun || 0) + (ov.cloud || 0) + (ov.rain || 0);
          out.push('■ 家庭学習の手ごたえ（クラス合計） ☀' + (ov.sun || 0) + ' ☁' + (ov.cloud || 0) + ' 🌧' + (ov.rain || 0) +
                   (tot ? '（☀の割合 ' + Math.round((ov.sun || 0) / tot * 100) + '%）' : ''));
        }
        var kw = (la.satisfaction && la.satisfaction.keywords) || [];
        if (kw.length) {
          out.push('■ 振り返りによく出る言葉: ' + kw.slice(0, 8).map(function (k) { return k.word + '(' + k.count + ')'; }).join('、'));
        }
        out.push('');
      }
    } catch (e) {}

    // A-5 要因分析（相関）— 計算で出している数字。AIには「見立ての材料」として渡す
    say('クラスのデータを集めています... (5/8)');
    try {
      var fa = await getJson('/api/teacher/factor-analysis?classId=' + encodeURIComponent(cid));
      if (fa && fa.ok) {
        out.push('■ 何をすると伸びる？（クラス内の相関・計算値／因果ではない）');
        if (!fa.enough) {
          out.push('（人数・記録が少ないため参考値。有効' + (fa.n || 0) + '人）');
        }
        (fa.correlations || []).forEach(function (c) {
          out.push('・' + c.factorLabel + ' × ' + c.outcomeLabel + ': r=' + (c.r >= 0 ? '+' : '') + c.r + '（n=' + c.n + '）');
        });
        (fa.insights || []).forEach(function (s) { out.push('・' + s); });
        out.push('');
      }
    } catch (e) {}

    // A-6 早期対応リスト
    say('クラスのデータを集めています... (6/8)');
    try {
      var ea = await getJson('/api/teacher/early-alerts?classId=' + encodeURIComponent(cid));
      if (ea && ea.ok && (ea.alerts || []).length) {
        var sigJa = { consec: '直近3問連続で不正解', drop: '後半で正答率が下がった', regress: '一度できたのに戻った' };
        out.push('■ 早期対応リスト（アプリ学習のつまずきサイン）');
        (ea.alerts || []).slice(0, 25).forEach(function (a) {
          out.push('・' + anonOf(a.loginId, a.name) + '／' + unitJa(a.unit) + '：' +
                   (a.signals || []).map(function (s) { return sigJa[s] || s; }).join('・') +
                   '（正答率' + a.acc + '%' + (a.recentAcc != null ? '→直近' + a.recentAcc + '%' : '') + '・' + a.total + '問）');
        });
        out.push('');
      }
    } catch (e) {}

    // A-7 リスクのサイン（提出・活動・正答率の危険サインを重みづけ集計）
    //     声かけ案（固定文）はわざと渡さない。AIに言い直させても情報が増えないため。
    say('クラスのデータを集めています... (7/8)');
    try {
      var rs = await getJson('/api/teacher/risk-scores?classId=' + encodeURIComponent(cid));
      if (rs && rs.ok) {
        var LV = { high: '高', mid: '中', low: '低', partial: 'データ不足', unknown: '判定不可' };
        out.push('■ リスクのサイン（提出・活動・正答率の危険サインを機械的に集計したもの）');
        out.push('（目安：50点以上=高 / 25点以上=中 / 24点以下=低 / データ不足=判定材料が片方しかない / 判定不可=記録がほとんどない）');
        var lows = [], unknowns = [], listed = 0;
        (rs.students || []).forEach(function (st) {
          var nm2 = anonOf(st.loginId, st.name);
          if (st.level === 'unknown') { unknowns.push(nm2); return; }
          if (st.level === 'low') { lows.push(nm2); return; }
          var sg = (st.signals || []).join('／') || '（サインなし）';
          out.push('・' + nm2 + '：' + (LV[st.level] || st.level) + '（' + st.riskScore + '点）｜' + sg);
          listed++;
        });
        if (!listed) out.push('・（高・中・データ不足に当てはまる子はいません）');
        if (lows.length) out.push('・低リスク（' + lows.length + '人）：' + lows.join('、'));
        if (unknowns.length) out.push('・判定不可＝記録がほとんどない（' + unknowns.length + '人）：' + unknowns.join('、'));
        out.push('');
      }
    } catch (e) {}

    // A-8 最近ペースが落ちている子（ラーニングアナリティクスの「離れ気味アラート」）
    say('クラスのデータを集めています... (8/8)');
    try {
      var dropList = (laData && laData.ok && laData.continuity && laData.continuity.droppingStudents) || [];
      out.push('■ 最近ペースが落ちている子（直近7日の提出回数が、その前の7日より大きく減っている）');
      if (dropList.length) {
        dropList.forEach(function (ds) {
          out.push('・' + anonOf(ds.loginId, ds.name) + '（前の7日 ' + ds.prev7 + '回 → 直近7日 ' + ds.recent7 + '回）');
        });
      } else {
        out.push('・（直近で大きく落ちている子はいません）');
      }
      out.push('');
    } catch (e) {}

    // ---------- B. 児童ごと ----------
    out.push('==================================================');
    out.push('【B】児童ごとのデータと、書いてほしい欄');
    out.push('==================================================');
    out.push('');

    // 今週の計画・振り返り
    var plans = [];
    if (want.plan || want.reflect || want.suggest || want.karte) {
      try {
        var pd = await getJson('/api/teacher/weekly-plans?weekKey=' + encodeURIComponent(wk) + '&classId=' + encodeURIComponent(cid));
        plans = (pd && pd.plans) || [];
      } catch (e) {}
    }
    var planByUser = {};
    plans.forEach(function (p) { planByUser[p.userId] = p; });

    // 未返却の家庭学習（DAILY用）
    // HW_DAILY_ALL_V1 2026-10-21: 以前は「1人1件（いちばん新しいもの）」だけを渡していたため、
    //   2日分以上たまっている子は古い日の欄が作られず、コメント下書きが入らなかった
    //   （本番 10/5〜10/19 で 36件。全員「その後に新しい提出がある子」の古い日の分）。
    //   いまは「未返却ぜんぶ（直近35日）」を対象にし、1人5件まで・古い日から順に渡す。
    //   読み取りは unreturned=1 なので未返却の行だけ（件数で押し出されない）。
    var hwByUser = {}, hwOver = 0, HW_PER_KID = 5;
    var onlyHw = null;
    if (opts.onlyHwIds && opts.onlyHwIds.length) { onlyHw = {}; opts.onlyHwIds.forEach(function (x) { onlyHw[String(x)] = 1; }); }
    if (want.daily) {
      try {
        var _from = fmtDay(new Date(jstNow().getTime() - 35 * 86400000));
        var hd = await getJson('/api/teacher/homework?classId=' + encodeURIComponent(cid) + '&unreturned=1&from=' + _from);
        var _hs = (hd && hd.submissions || []).filter(function (s) {
          if (s.returnedAt) return false;           // 返却済みは対象外
          if (s.restDay) return false;              // おやすみの記録はコメント欄を作らない（今までどおり）
          if (onlyHw && !onlyHw[String(s.id)]) return false;
          return true;
        }).sort(function (a, b) { return String(a.dayKey) < String(b.dayKey) ? -1 : String(a.dayKey) > String(b.dayKey) ? 1 : 0; });
        try { var _sq = await getJson('/api/teacher/homework/suspect?classId=' + encodeURIComponent(cid)); window.__ZURU = (_sq && _sq.suspects) || {}; } catch (_e) { window.__ZURU = window.__ZURU || {}; }   // ZURU_CHECK_V1
        _hs.forEach(function (s) {
          var arr = hwByUser[s.userId] || (hwByUser[s.userId] = []);
          if (arr.length >= HW_PER_KID) { hwOver++; return; }
          arr.push(s);
        });
      } catch (e) {}
    }
    var _dailyExp = [];
    // HSQ_V1 まだ へんじしていない 阪神マンへの しつもん
    var hsqByUser = {};
    if (want.daily && !oneId) {
      try { var _hq = await getJson('/api/teacher/hs-questions?classId=' + encodeURIComponent(cid) + '&status=open'); ((_hq && _hq.items) || []).forEach(function (q) { (hsqByUser[q.userId] = hsqByUser[q.userId] || []).push(q); }); } catch (e) {}
    }
    // WEEKREF_V1 週の振り返り（まだ返していない直近の週）。家庭学習シートの🌟と二重に返さないためにも使う。
    var _refl = { byUser: {}, pick: {}, ok: false }, _reflExp = [];
    var onlyRefl = null;
    if (opts.onlyReflUids && opts.onlyReflUids.length) { onlyRefl = {}; opts.onlyReflUids.forEach(function (x) { onlyRefl[String(x)] = 1; }); }
    if (want.reflect || want.daily || want.karte || want.suggest) {
      say('週の振り返りを読んでいます...');
      _refl = await loadReflTargets(cid, true);
    }
    var _reflDefer = !!(want.reflect || opts.retryMode);   // 🌟は REFLECT でまとめて返す

    // 単元→教科 の対応表（unit-analytics の unitInfo）
    var unitInfo = (unitAna && unitAna.unitInfo) || {};
    var stuUnitById = {};
    var stuBySubjectById = {};
    (unitAna && unitAna.students || []).forEach(function (s) {
      stuUnitById[s.id] = s.units || {};
      stuBySubjectById[s.id] = s.bySubject || {};
    });

    var dayLabels = ['月', '火', '水', '木', '金'];
    var wCount = 0;

    // ── カルテの材料を受け取る（クラスで1回だけ・読み取りは約300行）──
    //   返ってくるのは「まだ一度もカルテに使っていないもの」だけ。
    //   引き出しは4月からの全期間ぜんぶ。使ったものだけが外れる仕組み（karte_material_uses）。
    //   ここで受け取った時点では「予約」で、先生が公開したときに「使った」に変わる。
    var pickBy = {}, pickNone = 0, pickFreshFrom = '', pickFreshDays = 0;
    if (want.karte) {
      say('カルテの材料をえらんでいます...');
      var picked = await postJson('/api/teacher/karte-materials/pick', { classId: cid, ws: weekDays[0] });   /* SHINBUN_ISSUE_V1 */
      if (picked && picked.ok) { pickBy = picked.byStudent || {}; pickNone = picked.exhaustedCount || 0; pickFreshFrom = picked.freshFrom || ''; pickFreshDays = picked.freshDays || 0; }
      else { say('材料の台帳が読めませんでした。プリントの話は今回は渡しません。'); }
    }

    /* SHINBUN_WORKS_V1 この号に 先生が 公開した 成果物（📓ひとこと・分析メモ）と「まだ とどいていない」課題。カルテで 必ず ふれる */
    var _iwBy = {};
    if (want.karte) { try { var _iw = await getJson('/api/teacher/portfolio/issue-works?classId=' + encodeURIComponent(cid) + '&ws=' + encodeURIComponent(weekDays[0])); if (_iw && _iw.ok) _iwBy = _iw.byUser || {}; } catch (e) {} }
    if (want.flowCtx) { say('前の流れを読んでいます...'); try { await window.AI_FLOW.prefetch(cid); } catch (e) {} }   /* AIFLOW_V1 */
    /* SHINBUN_ISSUE_V1 観察メモが 何人に 同じ文か（同じ文を 子どもごとに 書き分けるため）／材料が この号の ものか */
    var _noteCount = {};
    Object.keys(pickBy || {}).forEach(function (u0) { ((pickBy[u0] && pickBy[u0].materials) || []).forEach(function (mt) { if (mt.kind === '先生の観察メモ') { var b0 = String(mt.body || '').trim(); if (b0) _noteCount[b0] = (_noteCount[b0] || 0) + 1; } }); });
    var _issueTag = function (on) { on = String(on || ''); if (!on) return ''; if (on >= weekDays[0] && on <= weekDays[4]) return '・この号'; var p7 = fmtDay(new Date(Date.parse(weekDays[0] + 'T00:00:00Z') - 7 * 86400000)); if (on >= p7 && on < weekDays[0]) return '・前の週'; if (on > weekDays[4]) return '・この号より あと（書かない）'; return '・古い（話題にしない）'; };
    for (var i = 0; i < roster.length; i++) {
      var st = roster[i];
      var nm = anonUid(st.userId);          // 束には符号だけ（実名は入れない）
      var sid = st.userId;                  // 目印のIDは UUID（loginId が実名の子がいるため）
      say('児童のデータを集めています... (' + (i + 1) + '/' + roster.length + ')');

      var data = null;
      try { data = await getJson('/api/teacher/student-full-analysis?studentId=' + encodeURIComponent(st.userId) + '&ws=' + encodeURIComponent(weekDays[0])); } catch (e) {}   /* SHINBUN_ISSUE_V1 作っている号の 週で 数える */

      out.push('--------------------------------------------------');
      out.push('▼ 児童データ: ' + nm + '（ID: ' + sid + '）');  // nm は符号
      out.push('--------------------------------------------------');

      // ===== ① この1週間（個人カルテ・家庭学習コメント・振り返り返却の主役） =====
      var weekRefl = null;
      var planLines = [], reflText = '';
      var p = planByUser[st.userId];
      out.push('【先週（' + weekLabel + '）】※個人カルテと今週のおすすめは、ここを主役に書く');
      if (data && data.ok) {
        try {
          var wsubs = (data.recentSubmissions || []).filter(function (r) {
            return weekDays.indexOf(r.day_key) >= 0;
          }).sort(function (a2, b2) { return (a2.day_key < b2.day_key) ? -1 : 1; });
          if (wsubs.length) {
            wsubs.forEach(function (r) {
              var dd = new Date(r.day_key + 'T00:00:00Z');
              var w = r.end_weather === 'sun' ? '☀' : r.end_weather === 'cloud' ? '☁' : r.end_weather === 'rain' ? '🌧' : '?';
              var ln = '・' + r.day_key + '(' + DOW_JA[dd.getUTCDay()] + ') ' + w + ' ' + (r.todo || '') + '（' + (r.minutes || 0) + '分）';
              if (r.aim) ln += ' めあて:' + r.aim;
              if (r.weather_reason) ln += ' ふりかえり:' + r.weather_reason;
              if (r.next_improve) ln += ' 次:' + r.next_improve;
              if (r.rest_day) ln += '（おやすみ）';
              out.push(ln);
            });
            var mins = wsubs.reduce(function (a2, r) { return a2 + (Number(r.minutes) || 0); }, 0);
            var suns = wsubs.filter(function (r) { return r.end_weather === 'sun'; }).length;
            out.push('・先週の合計：' + wsubs.length + '日 / ' + mins + '分 / ☀' + suns + '日');
          } else {
            out.push('・（先週の提出はありませんでした）');
          }
        } catch (e) {}
      }

      /* SHINBUN_ISSUE_V1 【この号の事実】新聞の欄（冒険ニュース・修行レポート・数字で見る）と 同じ データ。カルテの数字は ここからだけ */
      try { if (want.karte && data && data.ok && window.__SHINBUN_FACTS) { var _fx = window.__SHINBUN_FACTS(data, weekDays[0], unitJa); out.push('【この号の事実（' + weekLabel + '）】※カルテの数字は ここからだけ使う'); _fx.forEach(function (x) { out.push('・' + x); }); } } catch (e) {}

      // 今週の計画・振り返り（自由記述）
      if (p) {
        var parsed = {};
        try { parsed = JSON.parse(p.plansJson || '{}'); } catch (e) {}
        /* PLANDAY_V1 曜日の キー（mon〜fri）で 読む。ならび順だと 水木金の 週が 月火水に ずれる */
        var _DK = ['mon', 'tue', 'wed', 'thu', 'fri'];
        var keys = _DK.some(function (k) { return k in parsed; }) ? _DK : Object.keys(parsed).filter(function (k) { return k !== '_modified'; });
        for (var d2 = 0; d2 < 5; d2++) {
          var kk = keys[d2] || '';
          var val = kk ? parsed[kk] : '';
          var txt = (val && typeof val === 'object') ? (val.free || '') : (val || '');
          if (txt && String(txt).trim()) planLines.push(dayLabels[d2] + '：' + txt);
        }
        var friK = keys[4] || '';
        var friV = friK ? parsed[friK] : '';
        reflText = (friV && typeof friV === 'object') ? (friV.reflection || '') : '';
        if (planLines.length) {
          out.push('・今週の計画（本人が書いたもの）');
          planLines.forEach(function (l) { out.push('　' + l); });
          if (p.revisionCount) out.push('　（' + p.revisionCount + '回 考え直して書きなおしています）');
        }
      }

      // （WEEKREF_V1 今週の振り返りは、下の「週の振り返り」の欄にまとめた）

      // まだ返していない家庭学習
      var hwList = hwByUser[st.userId] || [];
      for (var _hi = 0; _hi < hwList.length; _hi++) {
        var hw = hwList[_hi];
        out.push('・まだ返していない家庭学習（' + (hw.dayKey || '') + '）' + (hwList.length > 1 ? '※DAILY の目印はこの日の分' : ''));
        if (hw.aim)            out.push('　めあて: ' + hw.aim);
        if (hw.todo)           out.push('　やったこと: ' + hw.todo);
        if (hw.why)            out.push('　えらんだ理由: ' + hw.why);
        out.push('　学習時間: ' + (hw.minutes || 0) + '分');
        out.push('　手ごたえ: ' + (hw.endWeather === 'sun' ? '☀' : hw.endWeather === 'cloud' ? '☁' : hw.endWeather === 'rain' ? '🌧' : '?'));
        if (hw.weatherReason)  out.push('　ふりかえり: ' + hw.weatherReason);
        if (hw.nextImprove)    out.push('　次にがんばること: ' + hw.nextImprove);
        if (hw.parentComment)  out.push('　おうちの人から: ' + hw.parentComment);
        try { var _zq = (window.__ZURU || {})[String(hw.id)]; if (_zq && _zq.length) out.push('　⚠ 機械チェック: ' + _zq.join('／')); } catch (_e) {}   // ZURU_CHECK_V1
        if (hw.weeklyReflection && String(hw.weeklyReflection).trim()) {   // WEEKREF_V1 二重に返さない
          var _pk2 = _refl.pick ? _refl.pick[st.userId] : null;
          if (_reflDefer && _pk2 && _pk2.weekKey === isoWeekOf(hw.dayKey)) out.push('　🌟週の振り返り: （この週の振り返りは REFLECT でまとめて返します。DAILY ではふれない）');
          else out.push('　🌟週の振り返り（金曜）: ' + hw.weeklyReflection + '（DAILY の中で、これにも短くふれてよい）');
        }
        if (hw.restDay)        out.push('　（おやすみの記録）');
      }

      // 先週のふりかえり（紙のカルテに載るのと同じ週のもの）
// WEEKREF_V1 週の振り返り（週の計画の🔄＋家庭学習シートの🌟）。自由欄も項目欄も読む。
//   9/9 にカルテで直したのと同じずれ（項目欄だけ見て自由欄を読まない）を、ここでも直した。
try {
  var _lwk = isoWeekOf(weekDays[0]);
  var _rAll = (_refl.byUser && _refl.byUser[st.userId]) || {};
  var _rt = (want.reflect && _refl.pick) ? (_refl.pick[st.userId] || null) : null;
  if (_rt && onlyRefl && !onlyRefl[String(st.userId)]) _rt = null;
  var _hwIds = {};
  (hwByUser[st.userId] || []).forEach(function (h0) { _hwIds[String(h0.id)] = 1; });
  var _pushRefl = function (it, head, isTarget) {
    out.push(head);
    var ft = String(it.freeText || '').trim(), pr = String(it.planReflection || '').trim();
    if (ft) out.push('　🔄 本人が書いたこと: ' + ft);
    if (pr && pr !== ft) out.push('　🔄 本人が書いたこと' + (ft ? '（計画の画面）' : '') + ': ' + pr);
    if (it.goodPoint) out.push('　よかったこと: ' + it.goodPoint);
    if (it.improvePoint) out.push('　もっとよくしたいこと: ' + it.improvePoint);
    if (it.nextAction) out.push('　来週やること: ' + it.nextAction);
    if (it.hw && it.hw.text) {
      var _hs2 = it.hw.returnedAt ? '家庭学習シートで先生からもう返事ずみ。同じことをくり返さない'
        : (isTarget ? '同じ日の DAILY ではふれず、この REFLECT でまとめて返す' : 'まだ返していない');
      out.push('　🌟 家庭学習シートの週の振り返り（' + it.hw.dayKey + '）: ' + it.hw.text + '（' + _hs2 + '）');
    }
    if (it.wr2) {   // WEEKREF2_V1
      var _w2 = it.wr2, _m2 = function (x) { x = String(x || ''); return window._qnMask ? window._qnMask(x) : x; };
      if (_w2.promise && (_w2.promise.text || _w2.promise.resultJa)) out.push('　🤝 先週決めたこと: ' + (_w2.promise.text ? '「' + _m2(_w2.promise.text) + '」' : '（記録なし）') + (_w2.promise.resultJa ? ' → 本人の答え: ' + _w2.promise.resultJa + (_w2.promise.reasonJa ? '（わけ: ' + _w2.promise.reasonJa + '）' : '') : '') + (_w2.promise.note ? '／一言「' + _m2(_w2.promise.note) + '」' : ''));
      var _f2 = _w2.facts;
      if (_f2) {
        var _fl = ['アプリを開いた日 ' + (_f2.openDays || 0) + '日'];
        (_f2.units || []).forEach(function (u) { var nm = u.name || unitJa(u.unit); if (u.c > 0) _fl.push(nm + (u.prevC > 0 && u.c > u.prevC ? ' 正解 先週' + u.prevC + '問→今週' + u.c + '問' : ' 今週' + u.c + '問正解')); });
        if (_f2.planDays > 0) _fl.push('計画を書いた' + _f2.planDays + '日のうち' + (_f2.doneDays || 0) + '日 家庭学習を出した');
        out.push('　📊 今週の記録（事実・子どもにも見せたもの）: ' + _fl.join('／'));
      }
      if (_w2.q && (_w2.q.choiceJa || _w2.q.text)) out.push('　💭 今週の考える問い「' + _w2.q.label + '」への答え: ' + [_w2.q.choiceJa, _w2.q.text ? '「' + _m2(_w2.q.text) + '」' : ''].filter(Boolean).join('・'));
      if (_w2.school && _w2.school.subj) out.push('　🏫 学校での学び: ' + _w2.school.subj + (_w2.school.theme ? '（' + _m2(_w2.school.theme) + '）' : '') + (_w2.school.learned ? '／わかったこと「' + _m2(_w2.school.learned) + '」' : '') + (_w2.school.more ? '／もっと知りたい・ためしたい「' + _m2(_w2.school.more) + '」' : ''));
    }
    if (it.nextTry && (it.nextTry.text || it.nextTry.unitName)) {   // MAEJIBUN_V1
      var _ntt = String(it.nextTry.text || ''); if (window._qnMask) _ntt = window._qnMask(_ntt);
      out.push('　🎯 来週やってみたいこと（本人が決めた）: ' + (it.nextTry.unitName ? '単元「' + it.nextTry.unitName + '」' : '') + (_ntt ? (it.nextTry.unitName ? '／' : '') + '「' + _ntt + '」' : ''));
    }
  };
  if (_rt) {
    _pushRefl(_rt, '・週の振り返り（' + wkLabel(_rt.weekKey) + '・まだ返していない）※REFLECT はこれに返す', true);
    if (_rt.weekKey !== _lwk) {
      out.push('　※上の【先週（' + weekLabel + '）】とは別の週の振り返りです。');
      var _td = wkDays(_rt.weekKey);
      var _ts = ((data && data.recentSubmissions) || []).filter(function (r) { return _td.indexOf(r.day_key) >= 0; })
        .sort(function (a2, b2) { return (a2.day_key < b2.day_key) ? -1 : 1; });
      if (_ts.length) out.push('　その週の家庭学習: ' + _ts.map(function (r) {
        var dd = new Date(r.day_key + 'T00:00:00Z');
        var w = r.end_weather === 'sun' ? '☀' : r.end_weather === 'cloud' ? '☁' : r.end_weather === 'rain' ? '🌧' : '?';
        return r.day_key.slice(5) + '(' + DOW_JA[dd.getUTCDay()] + ')' + w + (r.minutes || 0) + '分' + (r.todo ? ' ' + String(r.todo).slice(0, 30) : '');
      }).join(' ／ '));
      else out.push('　その週の家庭学習: （提出はありませんでした）');
    }
  }
  var _lr = _rAll[_lwk];
  if (_lr && reflHas(_lr) && !(_rt && _rt.weekKey === _lwk)) {
    _pushRefl(_lr, '・先週のふりかえり（本人が書いたもの' + (_lr.returnedAt ? '・先生からもう返事ずみ' : '') + '）', false);
  }
  if (!_refl.ok) {
    // 読めなかったときは、今までの材料（カルテの API）から先週の分だけ出す。自由欄も読む。
    var _lref = null;
    ((data && data.reflections) || []).forEach(function (r) { if (r && String(r.weekKey) === _lwk) _lref = r; });
    if (_lref && (_lref.freeText || _lref.goodPoint || _lref.improvePoint || _lref.nextAction)) {
      out.push('・先週のふりかえり（本人が書いたもの）');
      if (_lref.freeText) out.push('  本人が書いたこと: ' + _lref.freeText);
      if (_lref.goodPoint) out.push('  よかったこと: ' + _lref.goodPoint);
      if (_lref.improvePoint) out.push('  もっとよくしたいこと: ' + _lref.improvePoint);
      if (_lref.nextAction) out.push('  来週やること: ' + _lref.nextAction);
    }
  }
} catch (e) {}
// MIしらべ（本人の自己申告。能力の判定ではない）
try {
  var _mi = data && data.mi;
  if (_mi && _mi.scores) {
    var _mj = JSON.parse(_mi.scores);
    var _mr = (_mj && _mj.ranking) || [];
    if (_mr.length) {
      out.push('・MIしらべ（自己申告・' + String(_mi.takenAt || '').slice(0, 10) + '）本人が「好き・得意」と答えた上位: ' + _mr.slice(0, 3).map(function (x) { return x.name; }).join('、'));
    }
  }
} catch (e) {}
// SHINBUN_ADV_V1 アプリの冒険（先週・その子のことだけ。ほかの子の名前・勝ち負け・順位は 渡さない）
try {
  var _adv = data && data.shinbun && data.shinbun.adv && data.shinbun.adv.def, _spw = (data && data.lastWeekSpecial) || {}, _al = [];
  var _STJ = { attack: 'こうげき重視', guard: 'まもり重視', weakness: '弱点ねらい', balance: 'バランス' }, _MVJ = { seme: 'はたらいたかず', nebari: 'のこったじかん', mamori: 'たえたわりあい', kufu: 'くふう' };
  if (_adv && Number(_adv.count) > 0) _al.push('クラス基地防衛戦に ' + _adv.count + '回 出場' + ((_adv.monsters || []).length ? '（モンスター: ' + _adv.monsters.join('・') + '）' : '') + (_STJ[_adv.strategy] ? '・作戦: ' + _STJ[_adv.strategy] : '') + ((_adv.mvp || []).length ? '・MVPの部門: ' + _adv.mvp.map(function (k) { return _MVJ[k] || k; }).join('・') : ''));
  if (Number(_spw.pokedex) > 0) _al.push('図鑑に新しく ' + Number(_spw.pokedex) + 'ひき登録');
  if (Number(_spw.typeshoot) > 0) _al.push('タイプシュート ' + Number(_spw.typeshoot) + '点');
  var _rp = data && data.rankPt;   /* SHINBUN_RANK_V1 */
  if (_rp && Number(_rp.now) > 0) _al.push('週間ランキングの正解ポイント ' + Number(_rp.now) + (_rp.prev != null ? '（その前の週は ' + Number(_rp.prev) + '）' : '') + '。順位は書かない。くらべるのは前の週のその子だけ');
  if (_al.length) { out.push(''); out.push('【アプリの冒険（先週）】'); _al.forEach(function (x) { out.push('・' + x); }); }
} catch (e) {}
// ===== ②-1 4月からの移りかわり（1週間だけでは言えない話は ここから作る）=====
      try {
        var _mt = (data && data.monthlyTrends) || [];
        if (_mt.length) {
          out.push('');
          out.push('【4月からの移りかわり】');
          out.push('・月ごと … ' + _mt.map(function (mm) {
            return String(mm.month || '').slice(5) + '月:' + (mm.count || 0) + '回/' + (mm.avgMin || 0) + '分/☀' + (mm.sunRate || 0) + '%';
          }).join('  '));
          var _ups = [], _dns = [];
          ((data && data.subjects) || []).forEach(function (su2) {
            if (su2.earlyRate == null || su2.lateRate == null) return;
            if ((su2.earlyTotal || 0) < 20 || (su2.lateTotal || 0) < 20) return;
            var _df = su2.lateRate - su2.earlyRate;
            var _nm = unitJa(su2.unit) + '(' + su2.earlyRate + '%→' + su2.lateRate + '%)';
            if (_df >= 10) _ups.push(_nm); else if (_df <= -10) _dns.push(_nm);
          });
          if (_ups.length) out.push('・4〜7月 → 8月以降 でのびた … ' + _ups.slice(0, 4).join('、'));
          if (_dns.length) out.push('・4〜7月 → 8月以降 で下がった … ' + _dns.slice(0, 4).join('、'));
          if (!_ups.length && !_dns.length) out.push('・4〜7月 と 8月以降 で、はっきり動いた単元はありません（どちらも20問以上ある単元だけで比べています）。');
        }
      } catch (e) {}

      // ===== ②-2 今回の新しい取り込み（一度カルテに使ったものは渡さない）=====
      //   「一度ほめた内容をもう一度ほめない」ための本体。
      //   渡せる材料が無い子には、無いと はっきり書く。掘り返させない。
      var _pk = pickBy[st.userId] || null;
      /* SHINBUN_WORKS_V1 この号の 成果物（先生が わたしたもの）→ 必ず ふれる／まだ とどいていない 課題 → やさしく 1回 */
      if (want.karte) {
        try {
          var _iwu = _iwBy[st.userId] || { works: [], missing: [] }, _mk = function (t) { t = String(t || ''); return window._qnMask ? window._qnMask(t) : t; };
          if ((_iwu.works || []).length) {
            out.push('');
            out.push('【この号に 先生が わたした 成果物（' + _iwu.works.length + 'こ）】★ぜんぶ 本人に もう 届いている ことば。カルテ（コラムか トップ記事）で 必ず ふれる。2こ以上 あれば 2こ以上 ふれる。同じ ほめ方を くり返さず、中身（何を 書いた・何に 気づいた）を 具体的に 1つずつ');
            _iwu.works.forEach(function (w, wi) { out.push('・' + (wi + 1) + '. ［' + (w.title || ((w.subj || '成果物') + (w.topic ? '：' + w.topic : ''))) + '］📓ひとこと「' + _mk(w.text) + '」' + (w.memo ? '／先生の分析メモ「' + _mk(w.memo) + '」' : '')); });
          }
          if ((_iwu.missing || []).length) {
            out.push('');
            out.push('【まだ とどいていない 成果物（クラスの 多くの子が 出している 課題）】');
            _iwu.missing.forEach(function (m) { out.push('・［' + (m.title || ((m.subj || '成果物') + (m.topic ? '：' + m.topic : ''))) + '］' + (m.blank ? '名前だけで、中身は まだ これから' : 'まだ 先生に とどいていない')); });
            out.push('→ カルテの どこかで 1回だけ、やさしく つたえる（例：「' + ((_iwu.missing[0].title || _iwu.missing[0].subj || '') ? (_iwu.missing[0].title || _iwu.missing[0].subj) + 'の ' : '') + 'ワークシート、できたら 先生に 出してな。楽しみに まってるで！」）。「まだ〜ない」「未提出」「出していない」は 使わない。責めない・理由を 聞かない・ほかの子と くらべない・「みんな出している」と 書かない・休んだ と 書かない。');
          }
        } catch (e) {}
      }
      if (want.karte) {
        out.push('');
        if (_pk && _pk.materials && _pk.materials.length) {
          var _mNote = _pk.materials.filter(function (x) { return x.kind === '先生の観察メモ'; }); var _mRec = _pk.materials.filter(function (x) { return x.kind !== '先生の観察メモ'; }); if (_mNote.length) { out.push('【先生の観察メモ（先生が授業中に気づいたこと。いちばん大事な材料です。ここに書かれていることを必ず一度は使ってください）】'); _mNote.forEach(function (mt) { var _same = _noteCount[String(mt.body || '').trim()] || 0; out.push('・' + (mt.on || '日付不明') + _issueTag(mt.on) + (mt.unit ? '［' + mt.unit + '］' : '') + ' ' + (window._qnMask ? window._qnMask(mt.body || '') : (mt.body || '')) + (_same >= 2 ? '（この観察メモは ' + _same + '人に 同じ文。この子なりの書き方にする）' : '')); }); out.push(''); } if (!_mRec.length) out.push('（この子の取り込み物は、前のカルテでもうほめています。取り込みの プリントの話は書かないでください。※上の【この号に 先生が わたした 成果物】は 別で、必ず ふれる）'); if (_mRec.length) out.push('【最近の取り込み（' + (pickFreshDays ? 'この' + Math.round(pickFreshDays / 7) + '週以内・' : '') + 'まだ一度もカルテで使っていないもの）】');
          _mRec.forEach(function (mt) {
            // KARTE_TEST_V1 ◎○△ は渡さない（子どもの紙に評価記号が出る事故を構造で防ぐ）。
            //   先生が言葉で書かれた「評価コメント」は数値ではないので残す。
            var ln = '・[' + mt.kind + '] ' + (mt.title || '(無題)') + '（取り込み ' + (mt.on || '日付不明') + _issueTag(mt.on) + (mt.unit ? '／' + mt.unit : '') + '）';
            if (mt.evalComment) ln += ' 評価コメント:' + mt.evalComment;
            if (mt.body) ln += ' 本文:' + mt.body;
            if (mt.reflection) ln += ' ／本人の振り返り:' + mt.reflection;
            out.push(ln);
          });
          if (_pk.heldBack) out.push('（ほかに ' + _pk.heldBack + ' 件ありますが、前のカルテでもうほめているので渡していません）');
        } else {
          out.push('【今回の新しい取り込み】…なし');
          out.push('（この子の取り込み物は、前のカルテでもうほめています。取り込みの プリントの話は書かないでください。※上の【この号に 先生が わたした 成果物】は 別で、必ず ふれる）');
        }
        // ④ テストは「いつ・何があったか」だけ。点数・満点・得点率・順位・◎○△は渡さない。
        //    読み取りに間違いがあっても、数値が束に入らなければ子どもの紙に害が出ない。
        try {
          var _ts = (data && data.testScores) || [];
          var _tl = [];
          for (var _ti = 0; _ti < _ts.length && _tl.length < 5; _ti++) {
            var _t = _ts[_ti];
            var _td = String((_t && _t.testDate) || '').slice(0, 10);
            if (!_td) continue;                              // 日付のないものは渡さない
            if (pickFreshFrom && _td < pickFreshFrom) continue;  // 古いものは渡さない
            _tl.push('・' + _td + ' ' + String(_t.subject || '') + ' 「' + String(_t.testName || '') + '」');
          }
          if (_tl.length) {
            out.push('');
            out.push('【最近のテスト】※点数・評価は渡していません。あったという事実だけです');
            out = out.concat(_tl);
          }
        } catch (e) {}
        if (_pk && _pk.pastKartes && _pk.pastKartes.length) {   /* KARTE_VARY_V1 → SHINBUN_ISSUE_V1 本文は渡さない */
          out.push('');
          out.push('【前に渡したカルテ（新しい順・号ごとに1本・' + _pk.pastKartes.length + '号ぶん）】※本文は渡していません。ここの出来事・数字は前の号のもの。今号には書かない');
          _pk.pastKartes.forEach(function (pkx, _pki) {
            var _lab = pkx.issueWs ? (jaDay(pkx.issueWs) + 'からの号') : _karteAgoLabel(pkx.week, wk, _pki);
            out.push('・' + _lab + '：見出し「' + (pkx.head || '―') + '」／考えてほしいこと「' + (pkx.ask || '―') + '」' + ((pkx.tries || []).length ? '／やってみる案「' + pkx.tries.join('」「') + '」' : '') + (_pki === 0 ? '　←いちばん新しい号（この問いにだけ1回短くふれてよい）' : ''));
          });
        }
        /* HANSHIN_Q_V1 前のしつもんに、本人がアプリで書いた返事。次の阪神マンが拾えるように渡す。 */
        try {
          var _hqa = (data && data.hanshinAnswers) || [];
          if (_hqa.length) {
            out.push('');
            out.push('【阪神マンのしつもんへの本人の返事（本人がアプリで書いた・新しい順）】');
            _hqa.slice(0, 3).forEach(function (qa) {
              var _qq = String(qa.question || ''), _aa = String(qa.answer || '');
              if (window._qnMask) { _qq = window._qnMask(_qq); _aa = window._qnMask(_aa); }
              out.push('・' + String(qa.updatedAt || '').slice(0, 10) + ' しつもん「' + _qq + '」→ 返事「' + _aa + '」');
            });
          }
        } catch (e) {}
        /* MAEJIBUN_V1 振り返りに本人が書いた「来週やってみたいこと」。紙の🅲に入る。阪神マンが拾えるように渡す。 */
        try {
          var _nt = data && data.nextTry;
          if (_nt && (_nt.text || _nt.unitName)) {
            var _ntx = String(_nt.text || ''); if (window._qnMask) _ntx = window._qnMask(_ntx);
            out.push('');
            out.push('【本人が振り返りに書いた「来週やってみたいこと」（' + (_nt.weekKey ? wkLabel(_nt.weekKey) + 'の振り返り' : '最近の振り返り') + '・紙の🅲じぶんで決める に入ります）】');
            out.push('・' + (_nt.unitName ? '単元「' + _nt.unitName + '」' : '') + (_ntx ? (_nt.unitName ? '／' : '') + '「' + _ntx + '」' : ''));
          }
        } catch (e) {}
        /* KARTE_VARY_V2 6週より前の「たな卸し」。本文は渡さない。
           全文のすぐ下に置く。長い束ほど真ん中が読み飛ばされるので、
           同じ「前に何をしたか」の話は離さない。 */
        if (_pk && (_pk.olderWeeks || 0) > 0) {
          var _olderFrom = (_pk.pastKartes && _pk.pastKartes.length) ? (_pk.pastKartes.length + '週') : 'ここ';
          out.push('');
          out.push('【これまでの手の たな卸し（上の' + _olderFrom + 'より前・4月から全部を数えたもの）】');
          out.push('※ここには本文はありません。「どの手をもう使ったか」だけです。問いかけの中身を探さないでください。');
          out.push('・上より前に渡した文：' + _pk.olderWeeks + '週ぶん');
          if (_pk.longWeeks && _pk.longWeeks.length) {
            out.push('・そのうち「4月から〜」のような長い期間の話をした週：' + _pk.longWeeks.join('、') + '（' + _pk.longWeeks.length + '回）');
          } else {
            out.push('・そのうち長い期間の話をした週：なし');
          }
          if (_pk.pastAsks && _pk.pastAsks.length) {
            out.push('・これまでの終わり方（重複をのぞく・新しい順）:');
            _pk.pastAsks.forEach(function (q) { out.push('　「' + q + '」'); });
          }
        }
      }

      // ===== TEISHUTSU_V1 提出・成果物のようす（事実だけ）／テストから見える傾向（点数なし）=====
      try { if (window.TS_T && typeof window.TS_T.copyLines === 'function' && data && data.ok) { var _tsl = window.TS_T.copyLines(data); if (_tsl && _tsl.length) { out.push(''); out = out.concat(_tsl); } } } catch (e) {}

      // ===== ③ ふだんの様子（4月からの積み上げ・カルテでは背景あつかい）=====
      if (data && data.ok) {
        var body = { main: [], test: [] };
        try {
          if (typeof _aiBodyLines === 'function') body = splitBody(trimBody(_aiBodyLines(data)));
        } catch (e) { body = { main: ['(基本データの整形に失敗)'], test: [] }; }

        out.push('');
        out.push('【ふだんの様子（4月からの積み上げ）】※正答率は「1問あたりの回数」とセットで読むこと');
        out = out.concat(body.main);

        // クラス平均との差（アプリ学習のみ。テストの点は含まない）
        try {
          var mine = stuUnitById[st.userId] || {};
          var diffs = [];
          Object.keys(mine).forEach(function (mode) {
            var v = mine[mode];
            if (!v || v.acc == null) return;
            var avg = classUnitAvg[mode];
            if (avg == null) return;
            var info = unitInfo[mode] || {};
            diffs.push({ name: info.name || mode, mine: v.acc, avg: avg, d: v.acc - avg, n: v.total });
          });
          diffs.sort(function (x, y) { return x.d - y.d; });
          if (diffs.length) {
            out.push('');
            out.push('【クラス平均との差（アプリ学習・単元ごと／差の小さい順）】');
            diffs.slice(0, 5).forEach(function (d) {
              out.push('・' + d.name + '：本人' + d.mine + '% / クラス' + d.avg + '%（差 ' + (d.d >= 0 ? '+' : '') + d.d + 'pt・' + d.n + '問）');
            });
          }
        } catch (e) {}

        // ===== ③ テスト・成績（クラス所見／週報のときだけ。個人カルテには使わない） =====
        if (wantWide) {
          out.push('');
          out.push('【テスト・成績】※クラス所見・週報のための材料。個人カルテには使わないこと');
          if (body.test.length) out = out.concat(body.test);
          try {
            var bySub = stuBySubjectById[st.userId] || {};
            var testBySub = {};
            (data.testScores || []).forEach(function (t) {
              var k = t.subject || '(教科なし)';
              if (t.pct == null) return;
              (testBySub[k] = testBySub[k] || []).push(t.pct);
            });
            var subjKeys = {};
            Object.keys(bySub).forEach(function (k) { subjKeys[k] = 1; });
            Object.keys(testBySub).forEach(function (k) { subjKeys[k] = 1; });
            var subjList = Object.keys(subjKeys);
            if (subjList.length) {
              out.push('【★アプリ学習 と 紙のテスト の対応（教科ごと・突き合わせて見立てを）】');
              subjList.forEach(function (k) {
                var a = bySub[k];
                var appTxt = (a && a.total) ? (a.acc + '%（' + a.total + '問）') : 'データなし';
                var ts = testBySub[k] || [];
                var tsTxt = ts.length
                  ? (Math.round(ts.reduce(function (x, y) { return x + y; }, 0) / ts.length) + '%（' + ts.length + '回）')
                  : 'データなし';
                out.push('・' + k + '：アプリ正答率 ' + appTxt + ' ／ テスト平均 ' + tsTxt);
              });
            }
          } catch (e) {}
        }
      } else {
        out.push('(データを取得できませんでした)');
      }

      try { if (want.flowCtx) window.AI_FLOW.linesFor(st.userId, want).forEach(function (x) { out.push(x); }); } catch (e) {}   /* AIFLOW_V1 */
      (hsqByUser[st.userId] || []).slice(0, 3).forEach(function (q) {   /* HSQ_V1 */
        out.push('【阪神マンへのしつもん】' + (q.unitName ? '（' + String(q.unitName).slice(0, 30) + '）' : '') + String(q.text || '').replace(/\s+/g, ' ').slice(0, 300));
        if (q.ctx) out.push('　（その前の やりとり）' + String(q.ctx).replace(/\s+/g, ' ').slice(-300));
      });
      // ---- 書いてほしい欄（目印） ----
      out.push('');
      if (want.daily) {
        (hwByUser[st.userId] || []).forEach(function (h1) {
          if (h1.restDay) return;
          out.push('=== [DAILY:' + h1.id + '] ' + nm + '｜' + (h1.dayKey || '') + ' ===');
          out.push('');
          _dailyExp.push({ id: String(h1.id), uid: String(st.userId), day: String(h1.dayKey || '') });
        });
      }
      (hsqByUser[st.userId] || []).slice(0, 3).forEach(function (q) { out.push('=== [HSQ:' + q.id + '] ' + nm + ' ==='); out.push(''); });   /* HSQ_V1 */
      if (want.karte)   { out.push('=== [KARTE:' + sid + '] ' + nm + ' ==='); out.push(''); }
      if (want.plan && planLines.length)  { out.push('=== [PLAN:' + sid + '] ' + nm + ' ==='); out.push(''); }
      // WEEKREF_V1 まだ返していない直近の週の振り返りに返す。目印に週も書く（公開のときにその週へ返す）。
      var _rtM = (want.reflect && _refl.pick) ? (_refl.pick[st.userId] || null) : null;
      if (_rtM && onlyRefl && !onlyRefl[String(st.userId)]) _rtM = null;
      if (_rtM) {
        out.push('=== [REFLECT:' + sid + '] ' + nm + '｜' + _rtM.weekKey + ' ==='); out.push('');
        _reflExp.push({ uid: String(st.userId), wk: String(_rtM.weekKey) });
      }
      if (want.suggest) { out.push('=== [SUGGEST:' + sid + '] ' + nm + ' ==='); out.push(''); }
      if (want.flow) { out.push('=== [FLOW:' + sid + '] ' + nm + ' ==='); out.push(''); }   /* AIFLOW_V1 */
      wCount++;

      // 個人カルテのボタン列にも反映しておく
    }

    // ---------- C. クラス単位 ----------
    if (want.classOv || want.report) {
      out.push('==================================================');
      out.push('【C】クラス全体について書いてほしい欄');
      out.push('==================================================');
      out.push('');
      if (want.classOv) { out.push('=== [CLASS] ==='); out.push(''); }
      if (want.report)  { out.push('=== [WEEKREPORT] ==='); out.push(''); }
    }

    // 個人カルテの児童一覧も同時に用意しておく（古いボタンを押さなくても使えるように）
    try {
      var summaries = roster.map(function (r) { return { userId: r.userId, loginId: r.loginId, name: r.name }; });
      if (typeof updateKarteStudentList === 'function') updateKarteStudentList(summaries, cid);
    } catch (e) {}

    var _txt = out.join(NL);
    var _blocks = 0;
    for (var bi = 0; bi < out.length; bi++) { if (out[bi].indexOf('=== [') === 0) _blocks++; }
    // KARTE_ANON_V1 本文に人名らしい語が残っていないか、貼る前に気づけるようにする。
    //   ⚠ 「さん・くん・ちゃん・先生」を数えるだけの簡易な見張り。人名かどうかは判定していない。
    var _pn = 0;
    try {
      var _pl = _txt.split(String.fromCharCode(10));
      for (var _pi = 0; _pi < _pl.length; _pi++) {
        var _pt = _pl[_pi];
        if (_pt.indexOf('【') === 0 || _pt.indexOf('===') === 0 || _pt.indexOf('・【') === 0) continue;
        if (/(くん|君|ちゃん|先生)/.test(_pt)) { _pn++; continue; }
        if (/さん/.test(_pt) && !/(たくさん|みなさん|皆さん)/.test(_pt)) _pn++;
      }
    } catch (e) {}
    window.__taiLast = { chars: _txt.length, blocks: _blocks, cached: false, noMaterial: pickNone, peopleWords: _pn };
    // HW_DAILY_ALL_V1 渡した DAILY の欄を覚えておき、取り込みのあとで「入らなかった提出」を出す
    if (!oneId) dailyExpSet(cid, _dailyExp, !!retryUids, want.reflect ? _reflExp : null);
    if (!oneId && !retryUids) cacheSet(_ckey, _txt, _blocks, pickNone, _pn, _dailyExp, want.reflect ? _reflExp : null);
    if (retryUids) say('✓ 下書きが入らなかった ' + (_dailyExp.length + _reflExp.length) + '件ぶんをコピーしました。AIに貼って、返事を下の欄へ（いまある下書きは消さずに追加します）');
    if (want.daily && hwOver) { try { var _st = $('taiStatus'); if (_st) _st.textContent = (_st.textContent || '') + '　※未返却が6件以上の子がいたので、古い日から5件ずつ渡しました（のこり' + hwOver + '件は次の回に）'; } catch (e) {} }
    window.__taiBusy = false;
    if (_minnaOn) { try { _txt = (await window.MINNA_PICK.appendTo(_txt, cid)).text; } catch (e) {} }   /* MINNA_FURI_V1 */
    copyText(_txt);
    if (oneId) sayOne('✓ この子のぶんをコピーしました。AIに貼って、返事を下の欄へ');
    if (want.karte && !oneId) { try { waitBox(cid, weekDays[0], _iwBy, roster); } catch (e) {} }   /* SHINBUN_WORKS_V1 */
  }

  /* SHINBUN_WORKS_V1「📮 先生が まってるもの」の 声かけ一覧。先生が 外せる（タブレットで 出した・休みで 別に もらった など）。
     外すと 紙の 📮 から 消える。阪神マンの 文に 入れたくないときは 外してから もう一度 コピー */
  function waitBox(cid, ws, by, roster) {
    var old = $('taiWaitBox'); if (old && old.parentNode) old.parentNode.removeChild(old);
    var anchor = $('taiStatus'); if (!anchor || !anchor.parentNode) return;
    var nm = {}, m0 = {}; try { if (typeof window.getStudentNameMap === 'function') m0 = window.getStudentNameMap() || {}; } catch (e) {}
    (roster || []).forEach(function (r) { nm[String(r.userId)] = m0[r.loginId] || r.name || r.studentName || r.loginId || ''; });
    var rows = [];
    Object.keys(by || {}).forEach(function (u) {
      var o = by[u] || {};
      (o.missing || []).forEach(function (m) { rows.push({ u: u, m: m, on: true }); });
      (o.skipped || []).forEach(function (m) { rows.push({ u: u, m: m, on: false }); });
    });
    if (!rows.length) return;
    rows.sort(function (a, b) { return a.m.bat < b.m.bat ? -1 : a.m.bat > b.m.bat ? 1 : (nm[a.u] || '') < (nm[b.u] || '') ? -1 : 1; });
    var box = document.createElement('div');
    box.id = 'taiWaitBox';
    box.style.cssText = 'margin-top:6px;padding:6px 8px;border:1px dashed #94a3b8;border-radius:8px;background:#f8fafc;font-size:12px;color:#334155';
    var h = '<b>📮 まだ とどいていない 成果物の 声かけ</b>（クラスの 6わり以上が 出している 課題で、その子の ぶんが 無い・名前だけ）<div style="color:#64748b">紙の カルテに「先生が まってるもの」と出ます。出ている子（タブレット・あとで もらった など）は チェックを 外してね。外したら、阪神マンの 文のため もう一度 コピーしてください。</div>';
    rows.forEach(function (x, i) {
      var lab = x.m.title || ((x.m.subj || '成果物') + (x.m.topic ? '（' + x.m.topic + '）' : ''));
      h += '<label style="display:inline-block;margin:2px 10px 0 0"><input type="checkbox" data-i="' + i + '"' + (x.on ? ' checked' : '') + '> ' + esc(nm[x.u] || '（名簿外）') + '：' + esc(lab) + (x.m.blank ? '（名前だけ）' : '') + '</label>';
    });
    box.innerHTML = h + '<span class="tai-wst" style="margin-left:6px;color:#0f766e;font-weight:bold"></span>';
    anchor.parentNode.insertBefore(box, anchor.nextSibling);
    box.addEventListener('change', async function (ev) {
      var cb = ev.target; if (!cb || cb.type !== 'checkbox') return;
      var x = rows[Number(cb.getAttribute('data-i'))]; if (!x) return;
      var st = box.querySelector('.tai-wst');
      try { var r = await postJson('/api/teacher/portfolio/issue-works/skip', { classId: cid, ws: ws, key: x.u + '|' + x.m.bat, skip: !cb.checked }); if (st) st.textContent = (r && r.ok) ? '✓ 保存' : '保存できませんでした'; } catch (e) { if (st) st.textContent = '保存できませんでした'; }
    });
  }

  // 2026-09-29 CLEANUP_S11
  //  取り置きの文を渡したあと、そのあと新しく出した子がいないかを1回だけ数える。
  //  いたときだけ、赤い注意と「作り直してコピー」ボタンをその場に出す。
  //  いなければ何も出さない（ふだんは静かなまま）。
  async function taiWarnIfStale(cid, at) {
    if (!cid || !at) return;
    var el = $('taiStatus');
    if (!el) return;
    var n = 0;
    try {
      var r = await fetch('/api/teacher/class/' + encodeURIComponent(cid) + '/new-since?ts=' + encodeURIComponent(String(at)));
      var j = await r.json();
      n = (j && j.ok) ? Number(j.count || 0) : 0;
    } catch (e) { return; }
    if (!n) return;
    var _t = new Date(at);
    var _hm = ('0' + _t.getHours()).slice(-2) + ':' + ('0' + _t.getMinutes()).slice(-2);
    el.innerHTML =
      '<span style="color:#b91c1c;font-weight:800">⚠ いまコピーしたのは 今日 ' + _hm +
      ' に作った文です。そのあと ' + n + '人が新しく出しています。</span>' +
      ' <button type="button" onclick="taiCopyFresh()" ' +
      'style="margin-left:6px;background:#dc2626;color:#fff;border:none;border-radius:8px;padding:5px 12px;font-size:12px;font-weight:800;cursor:pointer">' +
      'いまのデータで作り直してコピー</button>';
  }

  // 🔄 最新のデータで作り直す（取り置きを捨ててから作る）
  //   ふだんはボタンを出していない。上の赤い注意から呼ばれる。
  async function taiCopyFresh() {
    cacheClear();
    window.__taiForceRefresh = true;
    await taiCopyAll();
  }

  // ===================================================================
  //  ③ 貼り戻し → 下書きに取り込む
  // ===================================================================
  function parseBlocks(raw) {
  return _taiParse(raw);
}

// --- 目印として認めるもの ---
var TAI_KINDS = ['DAILY', 'KARTE', 'PLAN', 'REFLECT', 'SUGGEST', 'CLASS', 'WEEKREPORT', 'FLOW', 'WORK', 'WORKMEMO', 'HSQ'];   /* HSQ_V1 */   /* AIFLOW_V1 ／ PORTFOLIO_AI_V1 */

function reEsc(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// 装飾（** ## - > ` 全角空白など）を落とす。ChatGPT が目印を太字や見出しにすることがあるため。
function stripDeco(line) {
  var s = String(line == null ? '' : line);
  s = s.replace(/[​﻿]/g, '');
  // MARKER_ESC_V1 AIがMarkdownの書き方で「\===」「\[」のように前へ \ を足すことがある（日本語Windowsでは ¥ に見える）
  s = s.replace(/^[\s　>＞#＃*＊・`\-–—\\¥￥＼_＿~～]+/, '');
  s = s.replace(/[\s　*＊#＃`\\¥￥＼_＿~～]+$/, '');
  return s;
}

// 1行が目印なら {kind, idPart, after, isSample} を返す。ちがえば null。
function matchMarker(line) {
  var s = stripDeco(line);
  if (!s) return null;
  s = s.replace(/[\\¥￥＼]/g, '');   /* MARKER_ESC_V1 目印の中の \ ¥ はすべて捨てる（目印にはもともと無い文字） */
  s = s.replace(/^[=＝]+[\s　]*/, '');
  var m = s.match(/^[\[［]\s*([^\]］]{1,160}?)\s*[\]］]([\s\S]*)$/);
  if (!m) return null;
  var inner = String(m[1]);
  var after = String(m[2] || '')
    .replace(/[=＝\s　*＊]+$/, '')
    .replace(/^[\s　:：|｜]+/, '');
  var kind = inner, idPart = '';
  var ci = inner.indexOf(':');
  if (ci < 0) ci = inner.indexOf('：');
  if (ci >= 0) { kind = inner.slice(0, ci); idPart = inner.slice(ci + 1); }
  var k = kind.toUpperCase().replace(/[^A-Z]/g, '');
  if (k === '' && inner.indexOf('クラス') >= 0) k = 'CLASS';
  if (TAI_KINDS.indexOf(k) < 0) return null;
  idPart = idPart.replace(/[\s　]/g, '');
  // 「=== [KARTE:...] === … 個人カルテ。」のような、貼り付ける前の説明文の見本
  var isSample = /^[.．・…]*$/.test(idPart) && (k !== 'CLASS' && k !== 'WEEKREPORT');
  return { kind: k, idPart: idPart, after: after, isSample: isSample };
}

// 先生がプロンプト（元データ）ごと貼ってしまったときにだけ現れる行。
// これが出たら、そこから先はAIの文章ではないので本文から切り離す。
var TAI_DATA_HEAD = [
  '▼ 児童データ',
  '【この1週間',
  '【ふだんの様子',
  '【テスト・成績',
  '【クラス平均との差',
  '【まもってほしいこと】',
  '【目印の種類】',
  '【児童ごとのデータの並び】',
  '【直近の学習記録',
  '【ポートフォリオ',
  '【先生の観察メモ',
  '【教科別の正答率',
  '【A】', '【B】', '【C】',
  '■ ',
  'あなたは小学校の担任の先生を手伝う'
];
function isDataLine(line) {
  // 区切り線は装飾を落とすと空になるので、先に生の行で見る
  var bare = String(line == null ? '' : line).replace(/[\s　]/g, '');
  if (/^[-=＝─―ー_]{10,}$/.test(bare)) return true;
  var s = stripDeco(line);
  if (!s) return false;
  for (var i = 0; i < TAI_DATA_HEAD.length; i++) {
    if (s.indexOf(TAI_DATA_HEAD[i]) === 0) return true;
  }
  return false;
}

// MARKER_ESC_V1 「```」「```text」「~~~」だけの行（コードブロックの囲み）
function isFenceLine(line) {
  return /^[\s　>]*(```|~~~|｀｀｀)[A-Za-z0-9_+\-]*[\s　]*$/.test(String(line == null ? '' : line));
}
// MARKER_ESC_V1 本文の Markdown エスケープ（\* \- \# \= など）をもとの記号にもどす
function unEscMd(t) {
  return String(t == null ? '' : t).replace(/[\\¥￥]([\\`*_{}\[\]()#+\-.!>~|=＝])/g, '$1');
}

// 目印ごとに切り分ける。
// ★ 読み取れなかった塊は、直前の児童の本文に吸収させず orphans へよける。
function _taiParse(raw) {
  var lines = String(raw || '').split(/\r?\n/);
  var blocks = [], orphans = [], cur = null, pre = [];
  function flush(arr, why, near) {
    var t = arr.join(NL).replace(/^\s+|\s+$/g, '');
    if (t) orphans.push({ why: why, near: near || '', text: t });
  }
  for (var i = 0; i < lines.length; i++) {
    if (isFenceLine(lines[i])) continue;   /* MARKER_ESC_V1 コードブロックの囲み行は読まない */
    var mk = matchMarker(lines[i]);
    if (mk) {
      if (cur) blocks.push(cur);
      else { flush(pre, '目印より前にあった文', ''); pre = []; }
      cur = { kind: mk.kind, idPart: mk.idPart, after: mk.after, isSample: mk.isSample, marker: lines[i], lines: [], cut: [] };
      continue;
    }
    if (!cur) { pre.push(lines[i]); continue; }
    // WORKREC_CUT_V1（2026-11-18）知らない 目印（=== [WORKREC:…] など）から 先は この子の 本文に 入れない（成果物の 記録・評価が 子どもの 画面に 出ていた）
    if (!cur.cut.length && /^[\s　>#*`\\¥]*[=＝]{2,}[\s　]*[\[［][\s　]*[A-Za-z]/.test(lines[i])) { cur.cut.push(lines[i]); continue; }
    if (cur.cut.length || isDataLine(lines[i])) { cur.cut.push(lines[i]); continue; }
    cur.lines.push(lines[i]);
  }
  if (cur) blocks.push(cur);
  else flush(pre, '目印より前にあった文', '');
  var out = [];
  for (var j = 0; j < blocks.length; j++) {
    var b = blocks[j];
    if (b.cut.length) {
      flush(b.cut, '目印のない余分な行（元データを一緒に貼った可能性）', b.marker);
    }
    out.push({
      kind: b.kind, idPart: b.idPart, after: b.after, isSample: b.isSample,
      marker: String(b.marker || '').replace(/^\s+|\s+$/g, ''),
      body: unEscMd(b.lines.join(NL)).replace(/^\s+|\s+$/g, '')
    });
  }
  return { blocks: out, orphans: orphans };
}

function normId(s) {
  return String(s == null ? '' : s)
    .replace(/[Ａ-Ｚａ-ｚ０-９]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 65248); })
    .replace(/[\s　]/g, '').toLowerCase();
}
function normName(s) {
  return String(s == null ? '' : s)
    .replace(/[Ａ-Ｚａ-ｚ０-９]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 65248); })
    .replace(/[\s　・,，]/g, '')
    .replace(/(さん|くん|君|ちゃん|様|さま)$/, '')
    .toLowerCase();
}

// 名簿 → 突き合わせ用の人リスト
var _rosterPeople = [];
var _rosterCache = {};
function buildPeople(roster) {
  var arr = [];
  (roster || []).forEach(function (s) {
    var dn = nameOf(s.loginId, s.name) || s.name || s.loginId || '';
    arr.push({ uid: s.userId, name: String(dn), sei: String(dn).slice(0, 2), loginId: String(s.loginId || '') });
  });
  return arr;
}
async function ensureRoster(cid) {
  if (!cid) return;
  if (_rosterCache[cid]) { _rosterPeople = _rosterCache[cid]; return; }
  var rd = await postJson('/api/teacher/records/parse', { classId: cid, text: '' });
  var pp = buildPeople((rd && rd.roster) || []);
  if (pp.length) { _rosterCache[cid] = pp; _rosterPeople = pp; }
}

// 文章に「その子以外の実名」が入っていないか。
// strong = 赤字警告してチェックを外す / weak = 念のための注意
function scanOthers(body, selfUid, selfName, people) {
  var strong = [], weak = [], t = String(body || '');
  if (t.indexOf('=== [') >= 0 || t.indexOf('＝＝') >= 0) strong.push('目印らしい行');
  // KARTE_ANON_V1 符号（A07 など）が本文に残っていたら、紙に記号が載ってしまう。
  var _sym = t.match(/A[0-9]{2}/g);
  if (_sym && _sym.length) strong.push('符号 ' + _sym[0] + ' が本文に残っています');
  for (var i = 0; i < (people || []).length; i++) {
    var p = people[i];
    if (selfUid && p.uid === selfUid) continue;
    if (!selfUid && selfName && p.name === selfName) continue;
    if (p.name && p.name.length >= 2 && t.indexOf(p.name) >= 0) { strong.push(p.name); continue; }
    if (p.loginId && p.loginId.length >= 4 && /[A-Za-z]/.test(p.loginId) && t.indexOf(p.loginId) >= 0) { strong.push(p.loginId); continue; }
    if (p.sei && p.sei.length >= 2) {
      if (new RegExp(reEsc(p.sei) + '(さん|くん|君|ちゃん|さま|様)').test(t)) { strong.push(p.sei + 'さん'); continue; }
      if (t.indexOf(p.sei) >= 0) weak.push(p.sei);
    }
  }
  return { strong: strong, weak: weak };
}
function warnOf(d) {
  var k = KIND_JA[d.kind] || {};
  if (k.to !== 'kid') return { strong: [], weak: [] };   // 先生だけが読むものは名前が出て当然
  return scanOthers(d.body, d.targetId || '', d.targetName || '', _rosterPeople);
}

// 「どこにも割り当てなかったもの」を先生に見せる箱（HTMLは触らずJSで差し込む）
function holdBox(create) {
  var el = $('taiHoldBox');
  if (el || !create) return el;
  var anchor = $('taiStatus') || $('taiDraftList');
  if (!anchor || !anchor.parentNode) return null;
  el = document.createElement('div');
  el.id = 'taiHoldBox';
  el.className = 'mt-2';
  el.style.display = 'none';
  anchor.parentNode.insertBefore(el, anchor.nextSibling);
  return el;
}
function showHolds(holds) {
  var el = holdBox(true);
  if (!el) return;
  if (!holds || !holds.length) { el.innerHTML = ''; el.style.display = 'none'; return; }
  var h = '<div class="rounded-lg border-2 border-red-300 bg-red-50 p-2">' +
    '<div class="text-xs font-black text-red-700">⚠ どこにも割り当てなかったもの（' + holds.length + '件）</div>' +
    '<div class="text-[11px] text-red-700 mb-1">下の④には入れていません。貼り方を確かめて、目印と本文だけを貼り直してください。</div>' +
    '<ul class="text-[11px] text-red-800 list-disc pl-4 space-y-0.5">';
  holds.forEach(function (x) {
    h += '<li>' + esc(x.why) + (x.marker ? '｜' + esc(String(x.marker).slice(0, 60)) : '') +
      (x.detail ? '<div class="text-[10px] text-red-600 whitespace-pre-wrap">' + esc(x.detail) + '</div>' : '') + '</li>';
  });
  h += '</ul></div>';
  el.innerHTML = h;
  el.style.display = '';
}

// opts.append=true のときは、いまある下書きを消さずに追加する（1人だけ作り直すとき）
async function taiImport(opts) {
  opts = opts || {};
  var appendMode = !!opts.append;
  var say2 = (typeof opts.say === 'function') ? opts.say : (appendMode ? sayOne : say);   /* PORTFOLIO_AI_V1 成果物の分析の取り込みからも使う */
  var cid = opts.classId || classId();
  var ta = (typeof opts.raw === 'string') ? null : $(appendMode ? 'taiOnePaste' : 'taiPaste');
  var raw = (typeof opts.raw === 'string') ? opts.raw : (ta ? ta.value : '');
  if (!cid) { say2('先にクラスを選んでください'); return; }
  if (!raw || !raw.trim()) { say2('AIの返事を貼り付けてください'); return; }
  // MINNA_FURI_V1 [PICK:振り返りID] 理由 の行は、みんなのふりかえりの掲載候補として先に取り込み、ここから外す
  if (!appendMode && window.MINNA_PICK) {
    try {
      var _mp = await window.MINNA_PICK.importRaw(raw, cid, say2);
      if (_mp && _mp.found) { raw = _mp.rest; if (_mp.only) return; }
    } catch (e) {}
  }

  say2('読み取り中...');
  var roster = [];
  try {
    var rd = await postJson('/api/teacher/records/parse', { classId: cid, text: '' });
    roster = (rd && rd.roster) || [];
  } catch (e) {}
  if (!roster.length) { say2('名簿が取得できませんでした。取り込みを中止します'); return; }

  var map = {}, ambiguous = {}, nameMap = {};
  function put(key, uid) {
    if (!key) return;
    if (map[key] && map[key] !== uid) { ambiguous[key] = 1; return; }
    map[key] = uid;
  }
  roster.forEach(function (s) {
    var dn = nameOf(s.loginId, s.name) || s.name || s.loginId || '';
    // ★ 子どもが自由に変えられる表示名（s.name）はキーにしない。
    put(normId(s.loginId), s.userId);
    put(normId(s.userId), s.userId);
    put(normId(dn), s.userId);
    nameMap[s.userId] = dn;
  });
  _rosterPeople = buildPeople(roster);
  _rosterCache[cid] = _rosterPeople;

  var parsed = _taiParse(raw);
  // PASTE_PROMPT_V1 貼ったのが「AIの返事」ではなく「AIに渡すプロンプト」そのものだったとき（返事のコピーに失敗して、
  //   クリップボードに プロンプトが のこっていた など）。123件の「割り当てなかったもの」を出さずに、はっきり伝える。
  var _promptHead = /あなたは小学校の(担任の)?先生(を手伝う|の)アシスタント|【まもってほしいこと】|【目印の種類】|【書いてほしい欄】|【書き方のきまり】/.test(raw);
  var _realN = parsed.blocks.filter(function (b) { return !b.isSample && String(b.body || '').replace(/[\s　]/g, '').length >= 8; }).length;
  if (_promptHead && _realN === 0) {
    showHolds([]);
    say2('⚠ 貼り付けたのは「AIに渡すプロンプト」のようです（AIの返事が入っていません）。AIの画面で、返事のほうをコピーしてから 貼り直してください（返事の下の 📋コピー ボタンが確実です）。');
    return;
  }
  // HW_DAILY_ALL_V1 「入らなかった分だけ もう一度コピー」の返事なら、いまの下書きを消さずに追加する
  var _exp = dailyExpGet(cid);
  if (!appendMode && _exp && _exp.retry && parsed.blocks.length) {
    var _ok = {}; _exp.list.forEach(function (x) { _ok[x.id] = 1; });
    var _okR = {}; (_exp.refl || []).forEach(function (x) { _okR[String(x.uid).toLowerCase()] = 1; });   // WEEKREF_V1
    var _allIn = parsed.blocks.every(function (b) {
      return (b.kind === 'DAILY' && _ok[String(b.idPart)]) || (b.kind === 'REFLECT' && _okR[String(b.idPart).toLowerCase()]);
    });
    if (_allIn) appendMode = true;
  }
  var items = [], holds = [];
  function hold(why, marker, detail) { holds.push({ why: why, marker: marker || '', detail: detail || '' }); }
  // WEEKREF_V1 REFLECT がどの週への返事か。目印の「｜2026-W42」→ ①の控え → いまの対象 の順に決める
  var _rfx = null;
  if (parsed.blocks.some(function (b) { return b.kind === 'REFLECT'; })) { try { _rfx = await loadReflTargets(cid); } catch (e) {} }
  function reflWeekOf(b, uid) {
    var m = String(b.after || '').match(/(\d{4})\s*[-－ー−]\s*[WＷwｗ]\s*(\d{1,2})/);
    if (m) return m[1] + '-W' + (m[2].length < 2 ? '0' + m[2] : m[2]);
    var wk2 = '';
    ((_exp && _exp.refl) || []).forEach(function (x) { if (String(x.uid) === String(uid)) wk2 = x.wk; });
    if (!wk2 && _rfx && _rfx.pick && _rfx.pick[uid]) wk2 = _rfx.pick[uid].weekKey;
    return wk2;
  }

  parsed.orphans.forEach(function (o) {
    hold(o.why, o.near, o.text.length > 140 ? o.text.slice(0, 140) + '…' : o.text);
  });

  parsed.blocks.forEach(function (b) {
    var label = b.marker;
    if (b.isSample) { hold('貼り付ける前の説明文のようです', label, ''); return; }
    if (!b.body) { hold('本文が空でした', label, ''); return; }

    if (b.kind === 'CLASS' || b.kind === 'WEEKREPORT') {
      items.push({ kind: b.kind, targetId: '', targetName: '', refKey: '', body: b.body });
      return;
    }

    var afterName = String(b.after || '').split(/[｜|]/)[0].replace(/^\s+|\s+$/g, '');

    if (b.kind === 'HSQ') {   /* HSQ_V1 */
      if (!b.idPart) { hold('阪神マンへのしつもんの 目印が 読み取れませんでした', label, ''); return; }
      items.push({ kind: 'HSQ', targetId: '', targetName: afterName, refKey: b.idPart, body: b.body });
      return;
    }
    if (b.kind === 'DAILY') {
      if (!b.idPart) { hold('DAILY の提出が読み取れませんでした', label, ''); return; }
      if (!afterName) { hold('DAILY に氏名がなく、だれ宛てか確かめられません', label, ''); return; }
      items.push({ kind: 'DAILY', targetId: '', targetName: afterName, refKey: b.idPart, body: b.body });
      return;
    }

    var key = normId(b.idPart);
    if (!key) { hold('目印にIDがありません', label, ''); return; }
    if (ambiguous[key]) { hold('同じ名前・IDの子が複数いて、どちらか決められません', label, ''); return; }
    var uid = map[key];
    if (!uid) { hold('名簿に一致する児童が見つかりません', label, ''); return; }

    var expect = nameMap[uid] || '';
    // KARTE_ANON_V1 束では名前を符号(A07)に置きかえている。符号どうしで照合する。
    //   符号は完全一致で比べるので、氏名の部分一致より取り違えに強い。
    //   対応表が無いとき（翌日貼るなど）は、これまでどおり氏名で比べる。
    var _alMap = null;
    try { _alMap = JSON.parse(sessionStorage.getItem(TAI_ALIAS_KEY) || 'null'); } catch (e) {}
    var _af = String(afterName || '').trim();
    if (/^[AＡ][0-9０-９]{2}$/.test(_af)) {
      /* ALIAS_HIST_V1 符号（A08 など）は 名前ではない。いま・前に作った どれかの 符号表で この子が その符号なら OK。
         どの表にも この子が いないとき（表が 消えた など）は、目印の ID を 正として 受け入れる */
      _af = _af.replace(/[Ａ０-９]/g, function (ch) { return String.fromCharCode(ch.charCodeAt(0) - 65248); });
      var _maps = []; if (_alMap) _maps.push(_alMap);
      try { (JSON.parse(localStorage.getItem('taiAliasHist') || '[]') || []).forEach(function (x) { if (x && x.map) _maps.push(x.map); }); } catch (e) {}
      var _known = _maps.filter(function (m) { return m[uid]; });
      if (_known.length && !_known.some(function (m) { return m[uid] === _af; })) {
        hold('符号と児童が食い違っています（ID→' + _known[0][uid] + ' ／ 目印には「' + _af + '」）', label, '');
        return;
      }
    } else if (afterName && expect) {
      var a = normName(afterName), e2 = normName(expect);
      if (a && e2 && a.indexOf(e2) < 0 && e2.indexOf(a) < 0) {
        hold('IDと氏名が食い違っています（ID→' + expect + ' ／ 目印には「' + afterName + '」）', label, '');
        return;
      }
    }
    var _rk = '';
    if (b.kind === 'REFLECT') {
      _rk = reflWeekOf(b, uid);
      if (!_rk) { hold('振り返りの週が読み取れませんでした（目印の「｜2026-W42」のような部分が消えています）', label, ''); return; }
    }
    if ((b.kind === 'WORK' || b.kind === 'WORKMEMO') && opts.workTag) _rk = String(opts.workTag).slice(0, 80);   /* SHINBUN_WORKS_V1 どの 課題の 成果物か（wt|教科|題） */
    items.push({ kind: b.kind, targetId: uid, targetName: expect, refKey: _rk, body: b.body });
  });

  // ★ ①で渡した欄の数よりも読み取れた欄が少ないときは、目印が消えている
  var _expect = 0;
  try { _expect = Number((window.__taiLast && window.__taiLast.blocks) || 0) || 0; } catch (e) {}
  if (!_expect) {
    try {
      var _o = JSON.parse(sessionStorage.getItem(CACHE_KEY) || 'null');
      if (_o && _o.blocks) _expect = Number(_o.blocks) || 0;
    } catch (e) {}
  }
  if (!appendMode && !(_exp && _exp.retry) && _expect && parsed.blocks.length < _expect) {
    hold('①で渡した欄は ' + _expect + '個ですが、返事から読み取れた欄は ' + parsed.blocks.length + '個です。目印が消えて、前の子の文にくっついているおそれがあります', '', '');
  }
  var risky = 0;
  items.forEach(function (it) {
    if (warnOf(it).strong.length) risky++;
  });

  if (!items.length) {
    showHolds(holds);
    showDailyMissing(cid, _exp, items, nameMap, opts.append);
    say2('取り込めるものがありませんでした（読めた目印 ' + parsed.blocks.length + '件 ／ 保留 ' + holds.length + '件）');
    return;
  }

  var res = await postJson('/api/teacher/ai-drafts', {
    classId: cid, weekKey: weekKey(), replace: !appendMode, items: items
  });
  if (!res || !res.ok) { say2('下書きの保存に失敗しました'); return; }
  showHolds(holds);
  showDailyMissing(cid, _exp, items, nameMap, opts.append);
  say2('✓ ' + res.saved + '件を下書きに' + (appendMode ? '追加' : '取り込み') + 'ました。' +
    (holds.length ? '⚠ ' + holds.length + '件は割り当てず保留しました（上の赤い枠）。' : '') +
    (risky ? '⚠ ' + risky + '件にほかの子の名前が入っている可能性があります。' : '') +
    '下の「④ 先生が確認して公開」を見てください');
  if (ta) ta.value = '';
  taiLoadDrafts();
}

// HW_DAILY_ALL_V1 取り込みのあとで「まだ返していないのに、コメント下書きが入っていない提出」を一覧にする。
//   ①で渡したかどうかに関係なく、データベースの今の状態で数える（原因がほかにあっても先生が気づける）。
//   読むのは「未返却だけ（直近35日）」と「DAILY の下書きだけ」の2回。どちらも軽い。
//   先生の画面だけに出す。子どもには何も届かない（公開は今までどおり④で先生が押したときだけ）。
var _dailyMissing = [];
var _reflMissing = [];   // WEEKREF_V1
async function showDailyMissing(cid, exp, items, nameMap, oneBox) {
  if (!cid) return;
  var el = $('taiDailyMissBox');
  if (!el) {
    var anchor = $('taiHoldBox') || $('taiStatus') || $('taiDraftList');
    if (!anchor || !anchor.parentNode) return;
    el = document.createElement('div');
    el.id = 'taiDailyMissBox';
    el.className = 'mt-2';
    anchor.parentNode.insertBefore(el, anchor.nextSibling);
  }
  var subs = [], drafts = [];
  try {
    var _from = fmtDay(new Date(jstNow().getTime() - 35 * 86400000));
    var hd = await getJson('/api/teacher/homework?classId=' + encodeURIComponent(cid) + '&unreturned=1&from=' + _from);
    subs = (hd && hd.submissions) || [];
    var dd = await getJson('/api/teacher/ai-drafts?classId=' + encodeURIComponent(cid) + '&status=draft&kind=DAILY');
    drafts = (dd && dd.drafts) || [];
  } catch (e) { return; }
  var has = {};
  drafts.forEach(function (d) { if (d.refKey) has[String(d.refKey)] = 1; });
  _dailyMissing = [];
  subs.forEach(function (x) {
    if (x.returnedAt || x.restDay) return;
    if (has[String(x.id)]) return;
    _dailyMissing.push({ id: String(x.id), uid: String(x.userId), day: String(x.dayKey || ''),
      nm: (nameMap && nameMap[x.userId]) || nameOf(x.loginId, x.studentName) || '（名簿外）' });
  });
  _dailyMissing.sort(function (p, q) { return p.day < q.day ? -1 : p.day > q.day ? 1 : 0; });
  // WEEKREF_V1 週の振り返りも同じように数える（①で振り返りを入れた回だけ）。
  _reflMissing = [];
  if (exp && exp.refl) {
    try {
      var rf = await loadReflTargets(cid, true);
      var dr = await getJson('/api/teacher/ai-drafts?classId=' + encodeURIComponent(cid) + '&status=draft&kind=REFLECT');
      var hasR = {};
      ((dr && dr.drafts) || []).forEach(function (d) { if (d.targetId) hasR[String(d.targetId) + '|' + String(d.refKey || '')] = 1; });
      var _pp = {}; (_rosterPeople || []).forEach(function (pp) { _pp[String(pp.uid)] = pp.name; });
      Object.keys(rf.pick || {}).forEach(function (uid) {
        var it = rf.pick[uid];
        if (hasR[uid + '|' + it.weekKey] || hasR[uid + '|']) return;
        _reflMissing.push({ uid: String(uid), wk: String(it.weekKey), nm: (nameMap && nameMap[uid]) || _pp[uid] || '（名簿外）' });
      });
    } catch (e) {}
  }
  if (!_dailyMissing.length && !_reflMissing.length) { el.innerHTML = ''; el.style.display = 'none'; return; }
  var h = '<div class="rounded-lg border-2 border-amber-400 bg-amber-50 p-2">' +
    '<div class="text-xs font-black text-amber-800">⚠ まだ返していないのに、下書きが入っていないもの（家庭学習 ' + _dailyMissing.length + '件' + (exp && exp.refl ? '・週の振り返り ' + _reflMissing.length + '件' : '') + '）</div>' +
    '<div class="text-[11px] text-amber-800 mb-1">コピーのあとに出された分・AIの返事に無かった分・目印がくずれた分など。下のボタンで、この分だけもう一度コピーできます（いまの下書きは消えません）。</div>' +
    '<ul class="text-[11px] text-amber-900 list-disc pl-4">';
  _dailyMissing.forEach(function (x) { h += '<li>' + esc(x.nm) + '｜' + esc(x.day) + '</li>'; });
  _reflMissing.forEach(function (x) { h += '<li>' + esc(x.nm) + '｜週の振り返り（' + esc(wkLabel(x.wk)) + '）</li>'; });
  h += '</ul><button type="button" onclick="taiDailyRetryCopy()" ' +
    'style="margin-top:4px;background:#d97706;color:#fff;border:none;border-radius:8px;padding:5px 12px;font-size:12px;font-weight:800;cursor:pointer">' +
    '📋 入らなかった分だけ もう一度コピー</button></div>';
  el.innerHTML = h;
  el.style.display = '';
}
async function taiDailyRetryCopy() {
  if (!_dailyMissing.length && !_reflMissing.length) { say('入らなかった分はありません'); return; }
  var ids = _dailyMissing.map(function (x) { return x.id; });
  var ruids = _reflMissing.map(function (x) { return x.uid; });
  var uids = {}; _dailyMissing.forEach(function (x) { uids[x.uid] = 1; }); _reflMissing.forEach(function (x) { uids[x.uid] = 1; });
  var kinds = []; if (ids.length) kinds.push('DAILY'); if (ruids.length) kinds.push('REFLECT');
  say('入らなかった分を作っています…');
  await taiCopyAll({ onlyKinds: kinds, retryMode: true, onlyHwIds: ids.length ? ids : ['-'], onlyReflUids: ruids, onlyHwUids: Object.keys(uids) });
}

// ===================================================================
// ④ 先生が確認して公開
// ===================================================================
// to: 'kid'=子どものアプリ画面に出る / 'paper'=紙のカルテに載る / 'teacher'=先生だけ
var KIND_JA = {
    DAILY:     { ja: '家庭学習コメント', to: 'kid',     badge: '子どもの画面に出る' },
    KARTE:     { ja: '個人カルテ',       to: 'kid',     badge: '子どもの画面に出る／印刷もできる' },
    PLAN:      { ja: '計画アドバイス',   to: 'kid',     badge: '子どもの画面に出る' },
    REFLECT:   { ja: '振り返りの返却',   to: 'kid',     badge: '子どもの画面に出る' },
    SUGGEST:   { ja: 'おすすめ計画',     to: 'kid',     badge: '子どもの画面に出る' },
    CLASS:     { ja: 'クラス所見',       to: 'teacher', badge: '先生だけ' },
    WEEKREPORT:{ ja: '週報',             to: 'teacher', badge: '先生だけ' },
    FLOW:      { ja: '流れのメモ',       to: 'teacher', badge: '先生だけ（次のコピーの「先週までの流れ」に入る）' },   /* AIFLOW_V1 */
    WORK:      { ja: '📓 成果物へのひとこと', to: 'kid', badge: '子どもの画面と紙のカルテ（📓）に出る' },   /* PORTFOLIO_AI_V1 */
    WORKMEMO:  { ja: '成果物の分析メモ', to: 'teacher', badge: '先生だけ（次のコピーの「先週までの流れ」に入る）' },   /* PORTFOLIO_AI_V1 */
    HSQ:       { ja: '🐯 阪神マンしつもんへのへんじ', to: 'kid', badge: '子どもの画面（阪神マン）に出る' }   /* HSQ_V1 */
  };
  var _drafts = [];

  async function taiLoadDrafts() {
    var cid = classId();
    var box = $('taiDraftList');
    if (!box) return;
    if (!cid) { box.innerHTML = '<p class="text-xs text-slate-400">クラスを選んでください</p>'; return; }
    box.innerHTML = '<p class="text-xs text-slate-400">読み込み中...</p>';
    var d = await getJson('/api/teacher/ai-drafts?classId=' + encodeURIComponent(cid));
    if (!d || !d.ok) { box.innerHTML = '<p class="text-xs text-red-500">読み込みに失敗しました</p>'; return; }
    _drafts = d.drafts || [];
  try { await ensureRoster(cid); } catch (e) {}
    renderDrafts();
  }

  function renderDrafts() {
  var box = $('taiDraftList');
  if (!box) return;
  var pend = _drafts.filter(function (x) { return x.status === 'draft'; });
  var done = _drafts.filter(function (x) { return x.status === 'published'; });
  if (!pend.length && !done.length) {
    box.innerHTML = '<p class="text-xs text-slate-400">まだ下書きはありません。上の①〜③をやってみてください。</p>';
    var c0 = $('taiPubCount'); if (c0) c0.textContent = '';
    return;
  }
  var h = '';
  var dangerCount = 0, ngCount = 0;
  if (pend.length) {
    h += '<div class="flex items-center gap-2 mb-2 flex-wrap">' +
      '<button onclick="taiCheckAll(true)" class="bg-slate-200 text-slate-700 rounded px-2 py-1 text-xs font-bold hover:bg-slate-300">すべて選ぶ</button>' +
      '<button onclick="taiCheckAll(false)" class="bg-slate-200 text-slate-700 rounded px-2 py-1 text-xs font-bold hover:bg-slate-300">選択を外す</button>' +
      '<span class="text-xs text-slate-500">中身を読んで、直したいところは書きかえられます</span></div>';
    h += '<div class="space-y-2 max-h-[28rem] overflow-y-auto">';
    pend.forEach(function (x) {
      var k = KIND_JA[x.kind] || { ja: x.kind, to: '', badge: '' };
      var w = warnOf(x);
      x.__warn = w;
      var danger = w.strong.length > 0;
      if (danger) dangerCount++;
      var ng = (k.to === 'kid') ? taiNgHits(x.body) : [];   /* NGWORD_V1 */
      if (ng.length) ngCount++;
      var toCls = k.to === 'kid' ? 'bg-rose-100 text-rose-700' : (k.to === 'paper' ? 'bg-amber-100 text-amber-700' : 'bg-slate-100 text-slate-600');
      h += '<div class="rounded-lg p-2 ' + (danger ? 'bg-red-50 border-2 border-red-400' : ng.length ? 'bg-yellow-50 border-2 border-yellow-400' : 'bg-white border border-slate-200') + '">' +
        '<div class="flex items-center gap-2 flex-wrap mb-1">' +
        '<input type="checkbox" class="tai-chk accent-indigo-600" data-id="' + esc(x.id) + '"' + ((danger || ng.length) ? '' : ' checked') + '>' +
        '<span class="text-xs font-bold text-slate-700">' + esc(k.ja) + '</span>' +
        (x.targetName ? '<span class="text-xs text-slate-600">' + esc(x.targetName) + '</span>'
                      : '<span class="text-xs text-red-600 font-bold">氏名なし</span>') +
        (function () { var _rl = x.refLabel || ((x.kind === 'REFLECT' && /^\d{4}-W\d{2}$/.test(String(x.refKey || ''))) ? wkLabel(x.refKey) : ''); return _rl ? '<span class="text-[10px] text-slate-400">' + esc(_rl) + '</span>' : ''; })() +
        '<span class="text-[10px] px-1.5 py-0.5 rounded ' + toCls + '">' + esc(k.badge) + '</span>' +
        '</div>';
      if (danger) {
        h += '<div class="text-xs font-black text-red-700 mb-1">⚠ ほかの子の名前が入っているかもしれません：' +
          esc(w.strong.join('、')) +
          '<div class="font-bold">この文は' + esc(k.badge) + 'ため、チェックを外してあります。直してから公開してください。</div></div>';
      } else if (w.weak.length) {
        h += '<div class="text-[11px] font-bold text-amber-700 mb-1">△ 念のため確認：「' + esc(w.weak.join('」「')) + '」という言葉が入っています</div>';
      }
      if (/^\s*[【\[]\s*(ずる|ZURU|書きなおし|書き直し)/im.test(String(x.body || ''))) h += '<div class="text-[11px] font-black text-rose-800 mb-1 bg-rose-50 border border-rose-200 rounded px-1.5 py-0.5">🔒「【ずる？】」の 行は 先生だけの メモ。子どもには とどきません。公開すると この子は「再チャレンジ」で 差し戻し（公開の 前に 1回 たしかめます）。</div>';   // ZURU_NOTE_V1
      h += '<div class="tai-ng text-[11px] font-black text-yellow-800 mb-1 bg-yellow-100 rounded px-1.5 py-0.5" data-id="' + esc(x.id) + '"' + (ng.length ? '' : ' style="display:none"') + '>🟡 子どもには きつく聞こえることば：「' + esc(ng.join('」「')) + '」<div class="font-bold">自動では消していません。前向きな言い方に直してから、チェックを入れて公開してください。</div></div>';
      h += '<textarea class="tai-body w-full border ' + (danger ? 'border-red-300' : 'border-slate-200') + ' rounded p-1.5 text-xs" rows="' +
        Math.min(8, Math.max(2, String(x.body || '').split(NL).length)) + '" data-id="' + esc(x.id) + '">' +
        esc(x.body) + '</textarea></div>';
    });
    h += '</div>';
  } else {
    h += '<p class="text-xs text-slate-400">未公開の下書きはありません。</p>';
  }
  if (done.length) {
    h += '<details class="mt-2"><summary class="cursor-pointer text-xs font-bold text-slate-500 select-none">公開ずみ（' + done.length + '件）</summary><div class="mt-1 space-y-1">';
    done.forEach(function (x) {
      var k = KIND_JA[x.kind] || { ja: x.kind };
      h += '<div class="bg-slate-50 rounded border border-slate-200 p-2"><div class="text-xs font-bold text-slate-600">' +
        esc(k.ja) + ' ' + esc(x.targetName || '') + ' <span class="text-[10px] text-slate-400 font-normal">' +
        esc(x.publishedAt || '') + '</span></div><div class="text-xs text-slate-600 whitespace-pre-wrap">' +
        esc(x.body) + '</div></div>';
    });
    h += '</div></details>';
  }
  box.innerHTML = h;
  var cEl = $('taiPubCount');
  if (cEl) cEl.textContent = pend.length ? ('未公開 ' + pend.length + '件' + (dangerCount ? ' / ⚠要確認 ' + dangerCount + '件' : '') + (ngCount ? ' / 🟡ことば ' + ngCount + '件' : '')) : '';
  // NGWORD_V1 直したら、その場で黄色の知らせを消す（チェックは先生が入れる）
  try {
    var tas = box.querySelectorAll('textarea.tai-body');
    for (var ti = 0; ti < tas.length; ti++) tas[ti].addEventListener('input', function () {
      var id = this.getAttribute('data-id'), d0 = null;
      for (var j = 0; j < _drafts.length; j++) if (String(_drafts[j].id) === String(id)) d0 = _drafts[j];
      var kk = d0 ? (KIND_JA[d0.kind] || {}) : {};
      var hits = kk.to === 'kid' ? taiNgHits(this.value) : [];
      var el = box.querySelector('.tai-ng[data-id="' + id + '"]');
      if (!el) return;
      if (hits.length) { el.style.display = ''; el.className = 'tai-ng text-[11px] font-black text-yellow-800 mb-1 bg-yellow-100 rounded px-1.5 py-0.5'; el.innerHTML = '🟡 子どもには きつく聞こえることば：「' + esc(hits.join('」「')) + '」<div class="font-bold">自動では消していません。前向きな言い方に直してから、チェックを入れて公開してください。</div>'; }
      else { el.style.display = ''; el.innerHTML = '✅ 気になることばは なくなりました。読んでよければ チェックを入れて公開してください。'; el.className = 'tai-ng text-[11px] font-bold text-emerald-700 mb-1 bg-emerald-50 rounded px-1.5 py-0.5'; }
    });
  } catch (e) {}
}

function taiCheckAll(on) {
    var els = document.querySelectorAll('.tai-chk');
    for (var i = 0; i < els.length; i++) els[i].checked = !!on;
  }

  function collectChecked() {
    var out = [];
    var els = document.querySelectorAll('.tai-chk');
    for (var i = 0; i < els.length; i++) {
      if (!els[i].checked) continue;
      var id = els[i].getAttribute('data-id');
      var ta = document.querySelector('.tai-body[data-id="' + id + '"]');
      var d = null;
      for (var j = 0; j < _drafts.length; j++) if (_drafts[j].id === id) d = _drafts[j];
      if (!d) continue;
      out.push({ id: id, kind: d.kind, targetId: d.targetId, targetName: d.targetName || '', refKey: d.refKey, weekKey: d.weekKey || d.week_key || '', body: ta ? ta.value : d.body });
    }
    return out;
  }

  async function taiPublish() {
    var cid = classId();
    var picks = collectChecked();
    if (!cid) { sayPub('クラスを選んでください'); return; }
    if (!picks.length) { sayPub('公開するものにチェックを入れてください'); return; }
      // ★ 公開の直前に、いま画面にある文章をもう一度見て、ほかの子の名前が残っていないか確かめる
  var _risky = picks.filter(function (p) {
    var kk = KIND_JA[p.kind] || {};
    if (kk.to !== 'kid') return false;
    return scanOthers(p.body, p.targetId || '', p.targetName || '', _rosterPeople).strong.length > 0;
  });
  if (_risky.length) {
    if (!confirm('⚠ ' + _risky.length + '件に、ほかの子の名前が入っているかもしれません。\nこのまま公開すると、その文は子どもの画面に出ます。\n本当に公開しますか？')) {
      sayPub('公開をやめました。赤い警告のところを直してから、もう一度おしてください');
      return;
    }
  }
var kidCount = picks.filter(function (x) { return (KIND_JA[x.kind] || {}).to === 'kid'; }).length;
    var paperCount = picks.filter(function (x) { return (KIND_JA[x.kind] || {}).to === 'paper'; }).length;
    if (!confirm('チェックした ' + picks.length + '件を公開します。\n・子どもの画面に出る: ' + kidCount + '件\n・紙のカルテに載る（印刷して渡す）: ' + paperCount + '件\nよろしいですか？')) return;

    sayPub('公開中...');
    var wk = weekKey();
    var okIds = [], msgs = [];
    var byKind = {};
    picks.forEach(function (p) { (byKind[p.kind] = byKind[p.kind] || []).push(p); });

    // --- クラス所見 ---
    if (byKind.CLASS) {
      var body = byKind.CLASS.map(function (x) { return x.body; }).join(NL + NL);
      var r = await postJson('/api/teacher/class-ai-summary', { classId: cid, overview: body });
      if (r && r.ok) { byKind.CLASS.forEach(function (x) { okIds.push(x.id); }); msgs.push('クラス所見'); }
    }
    // --- 週報（先生だけが見る。下書き表にそのまま残す） ---
    if (byKind.WEEKREPORT) {
      byKind.WEEKREPORT.forEach(function (x) { okIds.push(x.id); });
      msgs.push('週報');
    }
    // --- 個人カルテ ---
    if (byKind.KARTE) {
      // どの週について書いたカルテかを一緒に送る。サーバが本文と並べて保存し、
      // 紙のカルテの見出しもこの週を使う（印刷日から逆算するのをやめたので、
      // 金曜に作って月曜に配ってもズレない）。
      var _pw = lastWeekDaysJst();
      /* SHINBUN_ISSUE_V1 下書きを 作った週の 前の週が その文の 号。金曜に作って 月曜に公開しても、号が ずれないように 下書きごとに 送る */
      var _iws = function (x) { var mo = wkMonday(String(x.weekKey || '')); if (!mo) return null; var a = wkYmd(new Date(mo.getTime() - 7 * 86400000)); return [a, wkYmd(new Date(mo.getTime() - 3 * 86400000))]; };
      var _odd = byKind.KARTE.filter(function (x) { var w2 = _iws(x); return w2 && w2[0] !== _pw[0]; });
      if (_odd.length && !confirm('⚠ ' + _odd.length + '件は「' + jaDay(_iws(_odd[0])[0]) + 'からの号」の 下書きです（前の週に 作ったもの）。\n今週 配る号（' + jaDay(_pw[0]) + 'から）の 材料ではありません。\nこのまま その号として 公開しますか？\n（キャンセルして、今週の 束を 作りなおすのが おすすめです）')) { sayPub('公開をやめました'); return; }
      var r2 = await postJson('/api/teacher/student-ai-comments', {
        weekStart: _pw[0], weekEnd: _pw[4],
        comments: byKind.KARTE.map(function (x) { var w2 = _iws(x); return { studentId: x.targetId, comment: x.body, weekStart: w2 ? w2[0] : _pw[0], weekEnd: w2 ? w2[1] : _pw[4] }; })
      });
      if (r2 && r2.ok) {
        byKind.KARTE.forEach(function (x) { okIds.push(x.id); });
        msgs.push('カルテ' + r2.saved + '人');
        // 📒 2026-09: 公開したカルテを、その子のアプリ画面にも出す。
        //   ここで記録した子だけが /api/student/my-karte で自分のカルテを見られる。
        //   （先生が公開していない子には何も出ない）
        try {
          await postJson('/api/teacher/karte-share', {
            classId: cid,
            studentIds: byKind.KARTE.map(function (x) { return x.targetId; })
          });
        } catch (e) {}
      }
    }
    // --- 計画アドバイス ---
    if (byKind.PLAN) {
      var r3 = await postJson('/api/teacher/plan-ai-comments', {
        weekKey: wk, comments: byKind.PLAN.map(function (x) { return { studentId: x.targetId, comment: x.body }; })
      });
      if (r3 && r3.ok) { byKind.PLAN.forEach(function (x) { okIds.push(x.id); }); msgs.push('計画' + r3.saved + '人'); }
    }
    // --- おすすめ計画 ---
    if (byKind.SUGGEST) {
      var r4 = await postJson('/api/teacher/plan-suggestions', {
        weekKey: wk, comments: byKind.SUGGEST.map(function (x) { return { studentId: x.targetId, comment: x.body }; })
      });
      if (r4 && r4.ok) { byKind.SUGGEST.forEach(function (x) { okIds.push(x.id); }); msgs.push('おすすめ計画' + r4.saved + '人'); }
    }
    // --- 週の振り返りの返却 ---
    if (byKind.REFLECT) {
      // WEEKREF_V1 下書きに覚えておいた週（先週・2週前など）へ返す。無ければ今までどおり今週。
      var r5 = await postJson('/api/teacher/reflection-comments', {
        weekKey: wk, comments: byKind.REFLECT.map(function (x) {
          return { studentId: x.targetId, comment: x.body, weekKey: (/^\d{4}-W\d{2}$/.test(String(x.refKey || '')) ? String(x.refKey) : wk) };
        })
      });
      if (r5 && r5.ok) { byKind.REFLECT.forEach(function (x) { okIds.push(x.id); }); msgs.push('振り返り返却' + r5.saved + '人'); }
    }
    // --- 家庭学習コメント（既存の返却APIをそのまま使う＝コイン付与は既存のまま） ---
    if (byKind.DAILY) {
      var n = 0, nRej = 0;
      var _held = [], _rej = [];
      try { var _sq2 = await getJson('/api/teacher/homework/suspect?classId=' + encodeURIComponent(cid)); window.__ZURU = (_sq2 && _sq2.suspects) || window.__ZURU || {}; } catch (_e) {}
      for (var i = 0; i < byKind.DAILY.length; i++) {
        var it = byKind.DAILY[i];
        // ZURU_CHECK_V1 ずるかも（AIの【ずる？】／機械チェック）は まとめて 返さない。先生が ひらいて たしかめてから 返す
        var _zr = /^\s*[【\[]\s*(ずる|ZURU|書きなおし|書き直し)/im.test(String(it.body || '')) || ((window.__ZURU || {})[String(it.refKey)] || []).length > 0;
        // ZURU_SOFT_V1 差し戻すのは AIが【ずる？】と 書いた ものだけ。機械チェックだけの ものは 返さずに のこす（先生が 見て きめる）
        if (/^\s*[【\[]\s*(ずる|ZURU|書きなおし|書き直し)/im.test(String(it.body || ''))) { _rej.push(it); continue; }
        // ZURU_TELL_V1 機械チェックだけの 子は、気になる ところを 書いた コメントで ふつうに 返す（とめない）
        sayPub('家庭学習コメントを返しています... (' + (i + 1) + '/' + byKind.DAILY.length + ')');
        try {
          var rr = await fetch('/api/teacher/homework/' + encodeURIComponent(it.refKey) + '/return', {
            method: 'POST', credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ comment: it.body, hasPhysical: false })
          });
          var jj = await rr.json().catch(function () { return null; });
          if (jj && jj.ok) { okIds.push(it.id); n++; }
        } catch (e) {}
      }
      // ↩ ZURU_REJECT_V1（2026-11-13 先生の指示）ずるかもの 子は、みんなの 返却と いっしょに「再チャレンジ」の コメントを つけて 差し戻す。
      //   差し戻し＝出していない のと 同じ（ごほうびなし・先生PJの 練習試合も ひらかない）。子どもには メッセージが とどく。
      //   まちがって 差し戻さないよう、名前と わけを 1回だけ 見せて たしかめる（キャンセルなら 返さずに のこす）。
      if (_rej.length) {
        var _lines = _rej.map(function (x) {
          var why = []; try { var m = String(x.body || '').match(/^\s*[【\[]\s*(?:ずる|ZURU|書きなおし|書き直し)[^】\]]*[】\]]\s*(.*)$/im); if (m && m[1]) why.push('AI：' + m[1]); } catch (_e) {}
          try { (window.__ZURU || {})[String(x.refKey)] && why.push.apply(why, window.__ZURU[String(x.refKey)]); } catch (_e) {}
          return '・' + (x.targetName || x.refKey) + '（' + (/^\s*[【\[]\s*(書きなおし|書き直し)/m.test(String(x.body || '')) ? '書きなおし：' : '') + (why.join('／') || 'ずるかも') + '）';
        });
        var _go = false; try { _go = window.confirm('ずるかも・ふりかえりの 書きなおしの ' + _rej.length + '人を、再チャレンジの コメントを つけて 差し戻します。\n（ごほうびなし・先生PJの 練習試合も ひらかない）\n\n' + _lines.join('\n') + '\n\nOK＝差し戻す ／ キャンセル＝返さずに のこす（あとで 📋振り返り一覧で）'); } catch (_e) { _go = false; }
        if (_go) {
          for (var k2 = 0; k2 < _rej.length; k2++) {
            var it2 = _rej[k2];
            sayPub('差し戻しています... (' + (k2 + 1) + '/' + _rej.length + ')');
            var cm = String(it2.body || '').split('\n').filter(function (l) { return !/^\s*[【\[]\s*(ずる|ZURU|書きなおし|書き直し)/i.test(l); }).join('\n').trim();
            if (!cm) cm = 'もう一回 チャレンジしよう！ 何を・どこまで・何分 やったか、自分の ことばで 書いてね。';
            try {
              var rr2 = await fetch('/api/teacher/homework/' + encodeURIComponent(it2.refKey) + '/return', {
                method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ comment: cm, reject: true })
              });
              var jj2 = await rr2.json().catch(function () { return null; });
              if (jj2 && jj2.ok) { okIds.push(it2.id); nRej++; } else _held.push(it2.targetName || it2.refKey);
            } catch (e) { _held.push(it2.targetName || it2.refKey); }
          }
        } else _rej.forEach(function (x) { _held.push(x.targetName || x.refKey); });
      }
      if (n) msgs.push('家庭学習コメント' + n + '人');
      if (nRej) msgs.push('↩ 再チャレンジで 差し戻し ' + nRej + '人');
      if (_held.length) msgs.push('⚠ ずるかもで 返さなかった ' + _held.length + '人（' + _held.join('、') + '）→ 📋振り返り一覧で ひらいて たしかめてね');
    }

    // --- HSQ_V1 阪神マンへの しつもんの へんじ（【先生へ】の 行は 子どもに 出さない。ある ものは 返さずに のこす） ---
    if (byKind.HSQ) {
      var nq = 0, hq = 0;
      for (var qi = 0; qi < byKind.HSQ.length; qi++) {
        var qx = byKind.HSQ[qi];
        if (/^\s*[【\[]\s*先生へ/m.test(String(qx.body || ''))) { hq++; continue; }
        var qr = await postJson('/api/teacher/hs-questions/' + encodeURIComponent(qx.refKey) + '/answer', { answer: String(qx.body || '').trim() });
        if (qr && qr.ok) { okIds.push(qx.id); nq++; }
      }
      msgs.push('阪神マンしつもん' + nq + '件' + (hq ? '（【先生へ】つき ' + hq + '件は のこしました）' : ''));
    }
    // --- AIFLOW_V1 流れのメモ（先生だけ。公開すると次のコピーの「先週までの流れ」に入る） ---
    if (byKind.FLOW) { byKind.FLOW.forEach(function (x) { okIds.push(x.id); }); msgs.push('流れのメモ' + byKind.FLOW.length + '人'); }
    // --- PORTFOLIO_AI_V1 成果物の分析（📓ひとこと＝子どものカルテに出る／分析メモ＝先生だけ） ---
    if (byKind.WORKMEMO) { byKind.WORKMEMO.forEach(function (x) { okIds.push(x.id); }); msgs.push('成果物の分析メモ' + byKind.WORKMEMO.length + '人'); }
    if (byKind.WORK) {
      byKind.WORK.forEach(function (x) { okIds.push(x.id); }); msgs.push('📓成果物へのひとこと' + byKind.WORK.length + '人');
      try { await postJson('/api/teacher/karte-share', { classId: cid, studentIds: byKind.WORK.map(function (x) { return x.targetId; }) }); } catch (e) {}
    }
    if (okIds.length) {
      await postJson('/api/teacher/ai-drafts/mark', { ids: okIds, status: 'published' });
    }
    try { if (okIds.length && window.AI_FLOW) await window.AI_FLOW.saveFinal(picks, okIds); } catch (e) {}   /* AIFLOW_V1 公開した文に合わせる */
    sayPub(okIds.length ? ('✓ 公開しました: ' + msgs.join(' / ')) : '公開できませんでした');
    taiLoadDrafts();
    try { if (typeof loadAiSummary === 'function') loadAiSummary(); } catch (e) {}
  }

  async function taiDiscard() {
    var picks = collectChecked();
    if (!picks.length) { sayPub('消すものにチェックを入れてください'); return; }
    if (!confirm('チェックした ' + picks.length + '件の下書きを消します。よろしいですか？')) return;
    await postJson('/api/teacher/ai-drafts/mark', { ids: picks.map(function (x) { return x.id; }), status: 'discarded' });
    sayPub('下書きを消しました');
    taiLoadDrafts();
  }

  // 📄 全員分のカルテを印刷（A4・1人1枚）。既存の downloadAllKartes() をそのまま使う。
  async function taiPrintKartes() {
    var st = $('taiPrintStatus');
    var cid = classId();
    if (!cid) { if (st) st.textContent = 'クラスを選んでください'; return; }
    if (typeof downloadAllKartes !== 'function') { if (st) st.textContent = 'この画面では使えません'; return; }
    if (st) st.textContent = '名簿を読み込み中...';
    try { await taiLoadRoster(); } catch (e) {}
    if (st) st.textContent = 'カルテを作成しています...（人数ぶん時間がかかります）';
    try { await downloadAllKartes(); } catch (e) {}
    if (st) st.textContent = '✓ 印刷用の画面を開きました（出てこないときはポップアップを許可してください）';
  }

  // 個人カルテの児童一覧を、古いAIボタンを押さなくても出せるようにする
  async function taiLoadRoster() {
    var cid = classId();
    if (!cid) return;
    var rd = await postJson('/api/teacher/records/parse', { classId: cid, text: '' });
    var roster = (rd && rd.roster) || [];
    try {
      if (typeof updateKarteStudentList === 'function') {
        updateKarteStudentList(roster.map(function (r) {
          return { userId: r.userId, loginId: r.loginId, name: r.name };
        }), cid);
      }
    } catch (e) {}
    try { taiOneFill(roster); } catch (e) {}
  }

  // --- 🔁 1人だけ作り直す（旧「1人ずつの計画コピー」の置きかえ） ---
  function taiOneEsc(s) {
    return String(s == null ? '' : s).split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;');
  }
  function taiOneFill(roster) {
    var sel = $('taiOneStu');
    if (!sel) return;
    var cur = sel.value;
    var h = '<option value="">児童をえらぶ</option>';
    (roster || []).forEach(function (r) {
      h += '<option value="' + taiOneEsc(r.userId) + '">' + taiOneEsc(nameOf(r.loginId, r.name)) + '</option>';
    });
    sel.innerHTML = h;
    if (cur) { try { sel.value = cur; } catch (e) {} }
  }
  async function taiOneOpen() { try { await taiLoadRoster(); } catch (e) {} }
  async function taiOneCopy() {
    var sel = $('taiOneStu'), kd = $('taiOneKind');
    var sid = sel ? sel.value : '';
    if (!sid) { sayOne('児童をえらんでください'); return; }
    sayOne('この子のぶんを作っています…');
    await taiCopyAll({ onlyStudentId: sid, onlyKind: (kd ? kd.value : 'DAILY') });
  }
  async function taiOneImport() { await taiImport({ append: true }); }

  // ---------- 公開（グローバル） ----------
  window.taiCopyAll = taiCopyAll;
  window.taiImport = taiImport;
  window.taiLoadDrafts = taiLoadDrafts;
  window.taiPublish = taiPublish;
  window.taiDiscard = taiDiscard;
  window.taiCheckAll = taiCheckAll;
  window.taiLoadRoster = taiLoadRoster;
  window.taiPrintKartes = taiPrintKartes;
  window.taiCopyFresh = taiCopyFresh;
  window.taiWarnIfStale = taiWarnIfStale;
  window.taiOneOpen = taiOneOpen;
  window.taiOneCopy = taiOneCopy;
  window.taiOneImport = taiOneImport;
  window.taiDailyRetryCopy = taiDailyRetryCopy;

  // ---------- 初期化 ----------
  // 金曜日は「週の振り返りの返却」を既定でONにし、その旨を画面に出す（先生は外せる）
  function isMondayJst() { return jstNow().getDay() === 1; }

// 月曜は「計画アドバイス」を既定でONにする（金曜の振り返り返却と同じ作法）
function applyMonday() {
  if (!isMondayJst()) return;
  var cb = $('taiOptPlan');
  if (!cb || cb.getAttribute('data-mon')) return;
  cb.setAttribute('data-mon', '1');
  cb.checked = true;
  if ($('taiMonNote')) return;
  var row = cb.parentNode && cb.parentNode.parentNode;
  if (!row || !row.parentNode) return;
  var note = document.createElement('div');
  note.id = 'taiMonNote';
  note.className = 'bg-sky-50 border border-sky-200 rounded-lg px-2 py-1.5 text-xs text-sky-800 font-bold mb-2';
  note.textContent = '📅 今日は月曜日です。「今週の計画へのアドバイス」も入れてあります。子どもが計画を出しおわってから①を押してください。';
  row.parentNode.insertBefore(note, row.nextSibling);
}

// 押す前に「いま何人ぶんの材料があるか」を見せる。
// 2026-09-08 は、子どもが計画を書く2時間半前にコピーしたため、22人中4人ぶんしか出なかった。
function matBox(create) {
  var el = $('taiMatBox');
  if (el || !create) return el;
  var anchor = $('taiStatus') || $('taiDraftList');
  if (!anchor || !anchor.parentNode) return null;
  el = document.createElement('div');
  el.id = 'taiMatBox';
  el.className = 'mb-2';
  el.style.display = 'none';
  anchor.parentNode.insertBefore(el, anchor);
  return el;
}
async function taiShowMaterials(cid) {
  var el = matBox(true);
  if (!el || !cid) return;
  var total = (_rosterPeople || []).length;
  var planN = 0, reflN = 0, hwN = 0, ok = false;
  try {
    var pd = await getJson('/api/teacher/weekly-plans?weekKey=' + encodeURIComponent(weekKey()) + '&classId=' + encodeURIComponent(cid));
    ((pd && pd.plans) || []).forEach(function (p) {
      var o = {};
      try { o = JSON.parse(p.plansJson || '{}'); } catch (e) {}
      var wrote = false, refl = false;
      Object.keys(o).forEach(function (k) {
        if (k === '_modified') return;
        var v = o[k];
        var tx = (v && typeof v === 'object') ? (v.free || '') : (v || '');
        if (String(tx).trim()) wrote = true;
        if (v && typeof v === 'object' && String(v.reflection || '').trim()) refl = true;
      });
      if (wrote) planN++;
      if (refl) reflN++;
    });
    ok = true;
  } catch (e) {}
  try {
    var hd = await getJson('/api/teacher/homework?classId=' + encodeURIComponent(cid));
    var seen = {};
    ((hd && hd.submissions) || []).forEach(function (s) {
      if (!s.returnedAt && s.userId && !seen[s.userId]) { seen[s.userId] = 1; hwN++; }
    });
    ok = true;
  } catch (e) {}
  try { var _rf3 = await loadReflTargets(cid); if (_rf3 && _rf3.ok) reflN = Object.keys(_rf3.pick || {}).length; } catch (e) {}   // WEEKREF_V1
  if (!ok) { el.style.display = 'none'; return; }
  var warn = !!(total && planN < total);
  var tone = warn ? 'amber' : 'emerald';
  var h = '<div class="rounded-lg border-2 border-' + tone + '-300 bg-' + tone + '-50 p-2">';
  h += '<div class="text-xs font-black text-' + tone + '-800">📊 いま何人ぶんの材料があるか</div>';
  h += '<ul class="text-[11px] text-' + tone + '-800 list-disc pl-4 mt-1 space-y-0.5">';
  h += '<li>今週の計画を書いているのは <b>' + total + '人中 ' + planN + '人</b> です（計画アドバイス）</li>';
  h += '<li>まだ返していない家庭学習は <b>' + hwN + '人ぶん</b> です（家庭学習コメント）</li>';
  h += '<li>まだ返していない週の振り返りは <b>' + reflN + '人ぶん</b> です（振り返りの返却・先週と2週前まで）</li>';
  h += '</ul>';
  if (warn) {
    h += '<div class="text-[11px] font-bold text-amber-800 mt-1">全員ぶん出すなら、提出がそろってから①を押してください。いま押すと、書いている子のぶんしか出ません。</div>';
  }
  h += '</div>';
  el.innerHTML = h;
  el.style.display = '';
}

// WEEKREF_V1 金曜は今までどおりON。月〜木（と土日）も、先週の振り返りで まだ返していないものがあればON。
var _friBusy = false;
async function applyFriday() {
  try {
    var cb = $('taiOptReflect');
    if (!cb || cb.getAttribute('data-fri') === '1' || _friBusy) return;
    var fri = isFridayJst(), n = 0;
    if (!fri) {
      var cid = classId();
      if (!cid || cb.getAttribute('data-fri-cid') === cid) return;
      cb.setAttribute('data-fri-cid', cid);
      _friBusy = true;
      var rf = await loadReflTargets(cid, true);
      _friBusy = false;
      if (classId() !== cid) return;
      var lw = wkShift(weekKey(), -1);
      Object.keys((rf && rf.pick) || {}).forEach(function (u2) { if (rf.pick[u2] && rf.pick[u2].weekKey === lw) n++; });
      if (!n) return;
    }
    cb.setAttribute('data-fri', '1');
    cb.checked = true;
    if ($('taiFriNote')) return;
    var row = cb.parentNode && cb.parentNode.parentNode;
    if (!row || !row.parentNode) return;
    var note = document.createElement('div');
    note.id = 'taiFriNote';
    note.className = 'bg-amber-50 border border-amber-200 rounded-lg px-2 py-1.5 text-xs text-amber-800 font-bold mb-2';
    note.textContent = fri
      ? '📅 今日は金曜日です。「週の振り返りの返却」も入れてあります（まだ返していない直近の週の分）。今回やらない場合はチェックを外してください。'
      : '📅 先週の振り返りで、まだ返していないものが ' + n + '人ぶんあります。「週の振り返りの返却」も入れてあります。今回やらない場合はチェックを外してください。';
    row.parentNode.insertBefore(note, row.nextSibling);
  } catch (e) { _friBusy = false; }
}

  var _lastCid = null;
  function init() {
    applyFriday();
  applyMonday();
    var sel = $('analyticsClassFilter');
    if (sel && !sel.getAttribute('data-tai')) {
      sel.setAttribute('data-tai', '1');
      sel.addEventListener('change', function () { _lastCid = sel.value; taiLoadDrafts(); });
    }
    // クラス一覧はあとから入るので、値が入ったタイミングで一度だけ読み込む
    setInterval(function () {
      var cid = classId();
      if (cid && cid !== _lastCid) { _lastCid = cid; taiLoadDrafts(); applyFriday(); }
    }, 1200);
    taiLoadDrafts();
  }
  if (document.readyState !== 'loading') setTimeout(init, 600);
  else document.addEventListener('DOMContentLoaded', function () { setTimeout(init, 600); });
})();

/* 🐯 HSQ_V1 先生の画面：阪神マンへの しつもん 一覧（AIを 使わずに 自分で へんじも できる） */
(function () {
  if (window.HSQ_T) return;
  function e(x) { return String(x == null ? '' : x).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function cid() { var x = document.getElementById('analyticsClassFilter'); return x ? x.value : ''; }
  function rn(lid, name) { try { if (typeof resolveStudentName === 'function') return resolveStudentName(lid, name); } catch (_e) {} return name || lid || ''; }
  async function load() {
    var box = document.getElementById('hsqTBox'), cnt = document.getElementById('hsqTCount'); if (!box || !cid()) return;
    var r = null; try { r = await (await fetch('/api/teacher/hs-questions?classId=' + encodeURIComponent(cid()), { credentials: 'include' })).json(); } catch (_e) {}
    var it = (r && r.items) || [], open = it.filter(function (x) { return !x.answer; });
    if (cnt) cnt.textContent = open.length ? '（まだ ' + open.length + '件）' : (it.length ? '（ぜんぶ へんじ済み）' : '');
    if (box.classList.contains('hidden')) return;
    if (!it.length) { box.innerHTML = '<p class="text-xs text-slate-500">まだ しつもんは ありません。子どもが 阪神マンの アドバイスで「まだ わからん」→「しつもんする」を おすと ここに 来ます。家庭学習コメント（DAILY）を ふくめて コピーすると、AIの へんじの 下書きも いっしょに できます。</p>'; return; }
    box.innerHTML = it.map(function (q) {
      return '<div class="border rounded-lg p-2 ' + (q.answer ? 'bg-slate-50' : 'bg-yellow-50 border-yellow-300') + '">'
        + '<div class="text-xs text-slate-500">' + e(String(q.createdAt || '').slice(5, 16)) + '　<b class="text-slate-800">' + e(rn(q.loginId, q.name)) + '</b>　' + e(q.unitName || q.unit || '') + (q.seenAt ? '　👀読んだ' : '') + '</div>'
        + '<div class="text-sm font-bold my-1">' + e(q.text) + '</div>'
        + (q.ctx ? '<details class="text-[11px] text-slate-500"><summary>その前の やりとり</summary><pre style="white-space:pre-wrap">' + e(q.ctx) + '</pre></details>' : '')
        + (q.answer ? '<div class="text-sm bg-white border rounded p-1 mt-1">🐯 ' + e(q.answer) + '</div>' : '')
        + '<div class="flex gap-1 mt-1"><textarea data-q="' + e(q.id) + '" rows="2" class="flex-1 border rounded p-1 text-sm" placeholder="' + (q.answer ? 'へんじを 書きなおす' : 'へんじを 書く（阪神マンとして 子どもに 出ます）') + '"></textarea><button type="button" data-send="' + e(q.id) + '" class="bg-emerald-600 text-white rounded px-2 text-sm font-bold">送る</button></div></div>';
    }).join('');
    Array.prototype.forEach.call(box.querySelectorAll('[data-send]'), function (b) {
      b.onclick = async function () {
        var id = b.getAttribute('data-send'), ta = box.querySelector('textarea[data-q="' + id + '"]'), t = ta ? ta.value.trim() : '';
        if (!t) return; b.disabled = true;
        try { await fetch('/api/teacher/hs-questions/' + encodeURIComponent(id) + '/answer', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ answer: t }) }); } catch (_e) {}
        load();
      };
    });
  }
  window.HSQ_T = { load: load, toggle: function () { var b = document.getElementById('hsqTBox'); if (!b) return; b.classList.toggle('hidden'); load(); } };
  setTimeout(load, 3000);
  document.addEventListener('change', function (ev) { if (ev.target && ev.target.id === 'analyticsClassFilter') setTimeout(load, 300); });
})();
