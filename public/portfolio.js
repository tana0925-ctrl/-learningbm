/* ===================================================================
   portfolio.js  —  PORTFOLIO_V1 📸 成果物ポートフォリオ（先生の画面だけ）
   ------------------------------------------------------------------
   ・教師ダッシュボード上の「📸 成果物」ボタンで開く全画面のまど。
   ・子どもごと → 月・教科で一覧（小さい写真）→ タップで大きく／2まいを並べてくらべる。
   ・先生が撮ったノート・作品の写真を、子どもを選んで追加（複数まいまとめて可・教科とメモは任意）。
     送る前にこの端末で縮める（長辺1600px・JPEG）。一覧用の小さい版（長辺360px）も作る。
   ・年度末に、その子の分をまとめて ZIP でダウンロード（この端末で作る。サーバに負担をかけない）。
   ・消すのは先生だけ。年度末にまとめて消すときも、先生が確認してから（自動では消さない）。
   ※ 子どもの画面からは読み込まない。写真の道 /api/teacher/portfolio/img/ は先生のログインが要る。
   =================================================================== */
(function () {
  'use strict';
  var SUBJ = ['国語', '算数', '理科', '社会', '英語', '図工', '音楽', '体育', '家庭', '道徳', '総合', '書写', 'その他'];
  var S = { classId: '', sum: null, stu: null, items: [], fM: '', fS: '', cmp: false, pick: [], busy: false };

  function $(id) { return document.getElementById(id); }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function mb(b) { b = Number(b) || 0; return b >= 1048576 ? (b / 1048576).toFixed(1) + 'MB' : Math.max(1, Math.round(b / 1024)) + 'KB'; }
  function jstToday() { return new Date(Date.now() + 9 * 3600000).toISOString().slice(0, 10); }
  function jaDate(s) { var p = String(s || '').split('-'); return p.length < 3 ? s : (Number(p[1]) + '/' + Number(p[2])); }
  async function getJ(u) { try { var r = await fetch(u, { credentials: 'include' }); return await r.json(); } catch (e) { return null; } }
  async function postJ(u, b) { try { var r = await fetch(u, { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) }); return await r.json(); } catch (e) { return null; } }
  function img(id, thumb) { return '/api/teacher/portfolio/img/' + encodeURIComponent(id) + (thumb ? '?t=1' : ''); }
  function stuLabel(s) { return (s.rosterNo ? s.rosterNo + ' ' : '') + (s.name || s.loginId || ''); }
  var ERR = {
    store_not_ready: '写真の置き場がまだ準備できていません（管理者に連絡してください）',
    view_as_active: '「子どもの画面を見る」の最中は写真を出しません。いったん先生の画面を開きなおしてください',
    photo_too_large: '写真が大きすぎます', forbidden: 'この写真は見られません'
  };
  function errJa(d) { return (d && ERR[d.error]) || ('うまくいきませんでした' + (d && d.error ? '（' + d.error + '）' : '')); }

  // ---------- 写真を縮める（長辺 max px・JPEG） ----------
  function loadImage(blob) {
    return new Promise(function (res, rej) {
      var u = URL.createObjectURL(blob), im = new Image();
      im.onload = function () { res({ im: im, u: u }); };
      im.onerror = function () { try { URL.revokeObjectURL(u); } catch (e) {} rej(new Error('読めない画像')); };
      im.src = u;
    });
  }
  function shrinkFrom(im, max, q) {
    return new Promise(function (res) {
      var w = im.naturalWidth || im.width, h = im.naturalHeight || im.height;
      var sc = Math.min(1, max / Math.max(w, h));
      var cw = Math.max(1, Math.round(w * sc)), ch = Math.max(1, Math.round(h * sc));
      var cv = document.createElement('canvas'); cv.width = cw; cv.height = ch;
      var g = cv.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, cw, ch); g.drawImage(im, 0, 0, cw, ch);
      cv.toBlob(function (b) { res(b); }, 'image/jpeg', q);
    });
  }
  async function makeBoth(blob) {
    var L = await loadImage(blob);
    try {
      var big = await shrinkFrom(L.im, 1600, 0.8);
      if (big && big.size > 1800000) big = await shrinkFrom(L.im, 1400, 0.7);
      var th = await shrinkFrom(L.im, 360, 0.7);
      return { big: big, th: th };
    } finally { try { URL.revokeObjectURL(L.u); } catch (e) {} }
  }
  async function upload(fields, big, th) {
    var fd = new FormData();
    Object.keys(fields).forEach(function (k) { fd.append(k, fields[k]); });
    fd.append('photo', new File([big], 'p.jpg', { type: 'image/jpeg' }));
    if (th) fd.append('thumb', new File([th], 't.jpg', { type: 'image/jpeg' }));
    try { var r = await fetch('/api/teacher/portfolio/upload', { method: 'POST', credentials: 'include', body: fd }); return await r.json(); } catch (e) { return null; }
  }

  // ---------- ZIP（無圧縮・この端末で作る） ----------
  var CRC = (function () { var t = new Uint32Array(256); for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[n] = c >>> 0; } return t; })();
  function crc32(u8) { var c = 0xFFFFFFFF; for (var i = 0; i < u8.length; i++) c = CRC[(c ^ u8[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
  function makeZip(files) {   // files: [{name, data:Uint8Array}]
    var enc = new TextEncoder(), parts = [], cen = [], off = 0;
    var now = new Date();
    var dt = ((now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1)) & 0xFFFF;
    var dd = (((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;
    files.forEach(function (f) {
      var nm = enc.encode(f.name), d = f.data, crc = crc32(d);
      var h = new DataView(new ArrayBuffer(30));
      h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(6, 0x0800, true); h.setUint16(8, 0, true);
      h.setUint16(10, dt, true); h.setUint16(12, dd, true); h.setUint32(14, crc, true); h.setUint32(18, d.length, true); h.setUint32(22, d.length, true);
      h.setUint16(26, nm.length, true); h.setUint16(28, 0, true);
      parts.push(h.buffer, nm, d);
      var c = new DataView(new ArrayBuffer(46));
      c.setUint32(0, 0x02014b50, true); c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x0800, true); c.setUint16(10, 0, true);
      c.setUint16(12, dt, true); c.setUint16(14, dd, true); c.setUint32(16, crc, true); c.setUint32(20, d.length, true); c.setUint32(24, d.length, true);
      c.setUint16(28, nm.length, true); c.setUint16(30, 0, true); c.setUint16(32, 0, true); c.setUint16(34, 0, true); c.setUint16(36, 0, true);
      c.setUint32(38, 0, true); c.setUint32(42, off, true);
      cen.push(c.buffer, nm);
      off += 30 + nm.length + d.length;
    });
    var csz = 0; cen.forEach(function (x) { csz += x.byteLength; });
    var e = new DataView(new ArrayBuffer(22));
    e.setUint32(0, 0x06054b50, true); e.setUint16(8, files.length, true); e.setUint16(10, files.length, true);
    e.setUint32(12, csz, true); e.setUint32(16, off, true);
    return new Blob(parts.concat(cen, [e.buffer]), { type: 'application/zip' });
  }
  try { window.__PF_ZIP = { makeZip: makeZip, crc32: crc32 }; } catch (e) {}

  // ---------- 画面 ----------
  function shell() {
    if ($('pfOverlay')) return $('pfOverlay');
    var o = document.createElement('div');
    o.id = 'pfOverlay';
    o.style.cssText = 'position:fixed;inset:0;z-index:9000;background:#f8fafc;overflow:auto;display:none';
    o.innerHTML =
      '<div style="max-width:1000px;margin:0 auto;padding:12px">' +
      '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">' +
      '<b style="font-size:18px">📸 成果物ポートフォリオ</b><span style="font-size:12px;color:#64748b">先生だけが見られます。子どもの画面には出ません。</span>' +
      '<span style="flex:1"></span><select id="pfClass" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px 6px;font-size:13px"></select>' +
      '<button id="pfClose" style="background:#e2e8f0;border-radius:8px;padding:6px 12px;font-weight:bold;font-size:13px">✕ とじる</button></div>' +
      '<div id="pfNotice"></div><div id="pfBody"></div></div>' +
      '<div id="pfLight" style="position:fixed;inset:0;z-index:9100;background:rgba(15,23,42,.92);display:none;overflow:auto"></div>';
    document.body.appendChild(o);
    $('pfClose').onclick = function () { o.style.display = 'none'; document.body.style.overflow = ''; };
    $('pfClass').onchange = function () { S.classId = this.value; S.stu = null; loadSummary(); };
    return o;
  }
  function btn(label, onclick, color) {
    return '<button onclick="' + onclick + '" style="background:' + (color || '#4f46e5') + ';color:#fff;border-radius:8px;padding:6px 10px;font-weight:bold;font-size:12px;margin:2px">' + label + '</button>';
  }

  async function open() {
    var o = shell(); o.style.display = 'block'; document.body.style.overflow = 'hidden';
    if (!S.classId) { try { var cf = $('analyticsClassFilter'); if (cf && cf.value) S.classId = cf.value; } catch (e) {} }
    await loadSummary();
  }

  async function loadSummary() {
    $('pfBody').innerHTML = '<p style="font-size:13px;color:#64748b">読み込み中…</p>';
    var d = await getJ('/api/teacher/portfolio/summary' + (S.classId ? '?classId=' + encodeURIComponent(S.classId) : ''));
    if (!d || !d.ok) { $('pfBody').innerHTML = '<p style="color:#dc2626;font-size:13px">' + esc(errJa(d)) + '</p>'; return; }
    S.sum = d; S.classId = d.classId;
    S.ai = null;   /* SCANPDF_V1 写真が ふえたら ① ② を 作りなおす（前の 一覧を つかいまわさない） */
    $('pfClass').innerHTML = (d.classes || []).map(function (c) { return '<option value="' + esc(c.id) + '"' + (c.id === d.classId ? ' selected' : '') + '>' + esc(c.name) + '</option>'; }).join('');
    renderNotice();
    if (S.stu) { var s2 = (d.students || []).filter(function (x) { return x.userId === S.stu.userId; })[0]; if (s2) { S.stu = s2; return loadItems(); } }
    renderHome();
  }

  function renderNotice() {
    var d = S.sum, h = '';
    if (!d.store) h += '<div style="background:#fee2e2;border:1px solid #fca5a5;border-radius:10px;padding:8px;font-size:12px;margin-bottom:6px">⚠ 写真の置き場がまだ準備できていません。追加はできません。</div>';
    if (d.yearEnd) {
      h += '<div style="background:#fef3c7;border:2px solid #f59e0b;border-radius:10px;padding:10px;font-size:13px;margin-bottom:6px">' +
        '<b>📦 年度末のおかたづけ</b>：' + d.yearEnd.upToFy + '年度までの写真が <b>' + d.yearEnd.count + 'まい</b>（' + mb(d.yearEnd.bytes) + '）あります。<br>' +
        '<span style="font-size:12px">必要な子の分は先に「⬇ ZIPでダウンロード」で保存してください。自動では消えません。</span><br>' +
        btn('🗑 ' + d.yearEnd.upToFy + '年度までの写真を消す', 'PF._yearEnd()', '#dc2626') +
        btn('あとで（2週間後にまた知らせる）', 'PF._snooze(14)', '#64748b') +
        btn('ずっと残す設定にする', 'PF._setKeep(\'keep\')', '#64748b') + '</div>';
    }
    if (d.legacy > 0 && d.store) {
      h += '<div style="background:#e0f2fe;border:1px solid #7dd3fc;border-radius:10px;padding:8px;font-size:12px;margin-bottom:6px">' +
        '📥 前からある家庭学習の写真が <b>' + d.legacy + 'まい</b> まだ入っていません。（家庭学習の写真は180日で自動で消えます。残したいときは とりこんでください。もとの写真はそのまま）' +
        btn('📥 とりこむ', 'PF._legacy()', '#0284c7') + '<span id="pfLegacySt"></span></div>';
    }
    $('pfNotice').innerHTML = h;
  }

  function renderHome() {
    var d = S.sum, st = d.settings || {};
    var h = '';
    // 追加
    h += '<div style="background:#fff;border:2px solid #a5b4fc;border-radius:12px;padding:10px;margin-bottom:10px">' +
      '<b style="font-size:14px">➕ 写真を追加（ノート・作品など）</b>' +
      '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:6px;font-size:13px">' +
      '<select id="pfAddStu" style="border:1px solid #cbd5e1;border-radius:8px;padding:6px"><option value="">子どもをえらぶ</option>' +
      (d.students || []).map(function (s) { return '<option value="' + esc(s.userId) + '">' + esc(stuLabel(s)) + '</option>'; }).join('') + '</select>' +
      '<input id="pfAddDate" type="date" value="' + jstToday() + '" style="border:1px solid #cbd5e1;border-radius:8px;padding:5px">' +
      '<select id="pfAddSubj" style="border:1px solid #cbd5e1;border-radius:8px;padding:6px"><option value="">教科（任意）</option>' + SUBJ.map(function (x) { return '<option>' + x + '</option>'; }).join('') + '</select>' +
      '<input id="pfAddMemo" placeholder="メモ（任意）" maxlength="200" style="border:1px solid #cbd5e1;border-radius:8px;padding:6px;flex:1;min-width:140px">' +
      '</div><div style="margin-top:6px"><label style="display:inline-block;background:#4f46e5;color:#fff;border-radius:8px;padding:8px 14px;font-weight:bold;font-size:13px;cursor:pointer">📷 写真をえらぶ／撮る（何まいでも）' +
      '<input id="pfAddFiles" type="file" accept="image/*" multiple style="display:none"></label> ' +
      '<span id="pfAddSt" style="font-size:12px;font-weight:bold;color:#4338ca"></span></div>' +
      '<details style="margin-top:4px;font-size:11px;color:#64748b"><summary style="cursor:pointer">スキャンしたPDFを アプリにも のこしたいとき（ふだんは 下の 🤖「スキャンPDF用」で OK）</summary>' +
      '<label style="display:inline-block;margin-top:4px;background:#0f766e;color:#fff;border-radius:8px;padding:6px 12px;font-weight:bold;font-size:12px;cursor:pointer">📄 スキャンしたPDFを 写真にして 入れる' +
      '<input id="pfAddPdf" type="file" accept="application/pdf,.pdf" style="display:none"></label></details>' +
      '<div id="pfPdfBox"></div></div>';
    h += aiPanelHtml(d);
    /* WORKS_TABLE_V1 取り込んだ 課題の 提出一覧（子ども × 課題） */
    h += '<div style="background:#fff;border:2px solid #93c5fd;border-radius:12px;padding:10px;margin-bottom:10px">' +
      '<b style="font-size:14px">📋 取り込んだ課題の 提出一覧</b><span style="font-size:11px;color:#64748b;margin-left:6px">AIの返事を取り込んで公開した課題ごとに、出した子・まだの子を表にします（先生だけ）</span>' +
      '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:6px;font-size:12px"><b>期間</b>' +
      '<input id="pfWtFrom" type="date" value="' + ymdAdd(-13) + '" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px">〜' +
      '<input id="pfWtTo" type="date" value="' + jstToday() + '" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px">' +
      btn('📋 表を出す', 'PF._wt()', '#1d4ed8') +
      '<label style="white-space:nowrap"><input type="checkbox" id="pfWtOnly" onchange="PF._wtDraw()"> まだがある子だけ</label>' +
      '<label style="white-space:nowrap" title="出した子が少ない課題も、出していない子を ❌ にします"><input type="checkbox" id="pfWtAll" onchange="PF._wtDraw()"> 出した子が少ない課題も「まだ」に数える</label>' +
      '<span id="pfWtSt" style="font-weight:bold;color:#1d4ed8"></span></div>' +
      '<div id="pfWtBox" style="margin-top:6px"></div></div>';
    // 子どもの一覧
    h += '<div style="background:#fff;border-radius:12px;padding:10px;margin-bottom:10px"><b style="font-size:14px">👧👦 子どもごと</b>' +
      '<span style="font-size:12px;color:#64748b;margin-left:6px">ぜんぶで ' + d.total.count + 'まい（' + mb(d.total.bytes) + '）</span>' +
      '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:6px;margin-top:6px">' +
      (d.students || []).map(function (s) {
        return '<button onclick="PF._stu(\'' + esc(s.userId) + '\')" style="text-align:left;background:#f1f5f9;border:1px solid #e2e8f0;border-radius:10px;padding:8px;font-size:13px">' +
          '<b>' + esc(stuLabel(s)) + '</b><br><span style="font-size:11px;color:#64748b">' + (s.n || 0) + 'まい' + (s.lastOn ? '・さいご ' + jaDate(s.lastOn) : '') + '</span></button>';
      }).join('') + '</div></div>';
    // 設定
    h += '<details style="background:#fff;border-radius:12px;padding:10px;font-size:13px"><summary style="cursor:pointer;font-weight:bold">⚙ 設定（保存期間・家庭学習の写真）</summary>' +
      '<div style="margin-top:6px">保存期間：<select id="pfKeep" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px">' +
      '<option value="fy_end"' + (st.keepMode !== 'keep' ? ' selected' : '') + '>年度末まで（3月に消すかどうか確認を出す）</option>' +
      '<option value="keep"' + (st.keepMode === 'keep' ? ' selected' : '') + '>消さない（確認も出さない）</option></select></div>' +
      '<div style="margin-top:6px"><label><input id="pfAutoHw" type="checkbox"' + (st.autoHw !== false ? ' checked' : '') + '> 家庭学習で子どもが付けた写真を自動で入れる</label></div>' +
      '<div style="margin-top:6px">' + btn('保存', 'PF._saveSettings()', '#0f766e') + '<span id="pfSetSt" style="font-size:12px"></span></div>' +
      '<p style="font-size:11px;color:#64748b;margin-top:6px">※ どの設定でも、自動で消すことはありません。消すのは先生がボタンを押したときだけです。</p></details>';
    $('pfBody').innerHTML = h;
    $('pfAddFiles').onchange = function () { addFiles(this.files); this.value = ''; };
    $('pfAddPdf').onchange = function () { var f = this.files && this.files[0]; this.value = ''; if (f) pdfOpen(f); };
    try { if (S.aiRaw && $('pfAiPaste')) $('pfAiPaste').value = S.aiRaw; } catch (e) {}
  }

  async function addFiles(files) {
    var uid = $('pfAddStu').value;
    var st = $('pfAddSt');
    if (!uid) { st.textContent = '先に子どもをえらんでください'; return; }
    if (!files || !files.length) return;
    if (S.busy) return; S.busy = true;
    var ok = 0, ng = 0;
    for (var i = 0; i < files.length; i++) {
      st.textContent = '📤 ' + (i + 1) + '/' + files.length + 'まい 送っています…';
      try {
        var b = await makeBoth(files[i]);
        var r = await upload({ userId: uid, takenOn: $('pfAddDate').value || jstToday(), subj: $('pfAddSubj').value, memo: $('pfAddMemo').value, src: 'teacher' }, b.big, b.th);
        if (r && r.ok) ok++; else { ng++; st.textContent = errJa(r); if (r && r.error === 'store_not_ready') break; }
      } catch (e) { ng++; }
    }
    S.busy = false;
    st.textContent = '✓ ' + ok + 'まい 入れました' + (ng ? '（' + ng + 'まい できませんでした）' : '');
    var keep = { stu: uid, subj: $('pfAddSubj').value, date: $('pfAddDate').value };
    await loadSummary();
    try { $('pfAddStu').value = keep.stu; $('pfAddSubj').value = keep.subj; $('pfAddDate').value = keep.date; $('pfAddSt').textContent = '✓ ' + ok + 'まい 入れました'; } catch (e) {}
  }

  async function openStu(uid) {
    S.stu = (S.sum.students || []).filter(function (x) { return x.userId === uid; })[0] || null;
    S.fM = ''; S.fS = ''; S.cmp = false; S.pick = [];
    if (S.stu) await loadItems();
  }
  async function loadItems() {
    $('pfBody').innerHTML = '<p style="font-size:13px;color:#64748b">読み込み中…</p>';
    var d = await getJ('/api/teacher/portfolio/items?userId=' + encodeURIComponent(S.stu.userId));
    if (!d || !d.ok) { $('pfBody').innerHTML = '<p style="color:#dc2626">' + esc(errJa(d)) + '</p>'; return; }
    S.items = d.items || [];
    renderStu();
  }
  function filtered() {
    return S.items.filter(function (it) {
      if (S.fM && String(it.takenOn).slice(0, 7) !== S.fM) return false;
      if (S.fS && (it.subj || (it.src === 'hw' ? '家庭学習' : '')) !== S.fS) return false;
      return true;
    });
  }
  function renderStu() {
    var months = [], subs = [];
    S.items.forEach(function (it) {
      var m = String(it.takenOn).slice(0, 7); if (months.indexOf(m) < 0) months.push(m);
      var sj = it.subj || (it.src === 'hw' ? '家庭学習' : ''); if (sj && subs.indexOf(sj) < 0) subs.push(sj);
    });
    var fys = []; S.items.forEach(function (it) { if (fys.indexOf(it.fy) < 0) fys.push(it.fy); });
    var list = filtered();
    var h = '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:8px">' +
      btn('← 一覧へ', 'PF._home()', '#64748b') + '<b style="font-size:16px">' + esc(stuLabel(S.stu)) + '</b><span style="font-size:12px;color:#64748b">' + S.items.length + 'まい</span><span style="flex:1"></span>' +
      '<select id="pfFM" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px;font-size:12px"><option value="">すべての月</option>' + months.map(function (m) { return '<option value="' + m + '"' + (m === S.fM ? ' selected' : '') + '>' + Number(m.slice(5)) + '月（' + m.slice(0, 4) + '）</option>'; }).join('') + '</select>' +
      '<select id="pfFS" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px;font-size:12px"><option value="">すべての教科</option>' + subs.map(function (s) { return '<option' + (s === S.fS ? ' selected' : '') + '>' + esc(s) + '</option>'; }).join('') + '</select>' +
      btn(S.cmp ? '✕ くらべるのをやめる' : '🔀 2まいをくらべる', 'PF._cmp()', S.cmp ? '#be123c' : '#0f766e') +
      '<select id="pfZipFy" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px;font-size:12px">' + fys.map(function (f) { return '<option value="' + f + '">' + f + '年度</option>'; }).join('') + '<option value="">ぜんぶ</option></select>' +
      btn('⬇ ZIPでダウンロード', 'PF._zip()', '#1d4ed8') + '<span id="pfZipSt" style="font-size:12px"></span></div>';
    if (S.cmp) h += '<p style="font-size:12px;background:#ccfbf1;border-radius:8px;padding:6px">くらべたい写真を2まい タップしてください（' + S.pick.length + '/2）</p>';
    if (!list.length) h += '<p style="font-size:13px;color:#64748b">まだ写真はありません。</p>';
    var curM = '';
    list.forEach(function (it) {
      var m = String(it.takenOn).slice(0, 7);
      if (m !== curM) { if (curM) h += '</div>'; curM = m; h += '<div style="font-weight:bold;font-size:13px;margin:10px 0 4px">' + Number(m.slice(5)) + '月</div><div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:6px">'; }
      var picked = S.pick.indexOf(it.id) >= 0;
      h += '<button onclick="PF._tap(\'' + it.id + '\')" style="background:#fff;border:' + (picked ? '3px solid #0d9488' : '1px solid #e2e8f0') + ';border-radius:10px;padding:4px;text-align:left">' +
        '<img loading="lazy" src="' + img(it.id, !!it.hasThumb) + '" alt="" style="width:100%;height:110px;object-fit:cover;border-radius:6px;background:#f1f5f9">' +
        '<div style="font-size:11px;margin-top:2px">' + jaDate(it.takenOn) + ' ' + esc(it.subj || (it.src === 'hw' ? '🏠家庭学習' : '')) + '</div>' +
        (it.memo ? '<div style="font-size:10px;color:#64748b;overflow:hidden;white-space:nowrap;text-overflow:ellipsis">' + esc(it.memo) + '</div>' : '') + '</button>';
    });
    if (curM) h += '</div>';
    $('pfBody').innerHTML = h;
    $('pfFM').onchange = function () { S.fM = this.value; renderStu(); };
    $('pfFS').onchange = function () { S.fS = this.value; renderStu(); };
  }

  function itemOf(id) { return S.items.filter(function (x) { return x.id === id; })[0]; }
  function tap(id) {
    if (S.cmp) {
      var i = S.pick.indexOf(id);
      if (i >= 0) S.pick.splice(i, 1); else S.pick.push(id);
      if (S.pick.length > 2) S.pick.shift();
      if (S.pick.length === 2) { showCompare(S.pick[0], S.pick[1]); }
      renderStu(); return;
    }
    showOne(id);
  }
  function lightOpen(h) { var L = $('pfLight'); L.innerHTML = h; L.style.display = 'block'; }
  function lightClose() { var L = $('pfLight'); L.style.display = 'none'; L.innerHTML = ''; }
  function caption(it) { return jaDate(it.takenOn) + '（' + it.takenOn.slice(0, 4) + '）' + (it.subj ? '・' + esc(it.subj) : '') + (it.src === 'hw' ? '・🏠家庭学習' : '・先生が追加'); }
  function showOne(id) {
    var it = itemOf(id); if (!it) return;
    lightOpen('<div style="max-width:1000px;margin:0 auto;padding:10px;color:#fff">' +
      '<div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:6px"><b>' + caption(it) + '</b><span style="flex:1"></span>' + btn('✕ とじる', 'PF._lc()', '#475569') + '</div>' +
      '<img src="' + img(it.id) + '" alt="" style="max-width:100%;max-height:75vh;display:block;margin:0 auto;background:#fff;border-radius:8px">' +
      '<div style="background:#1e293b;border-radius:10px;padding:8px;margin-top:8px;font-size:13px">' +
      '日付 <input id="pfEdD" type="date" value="' + esc(it.takenOn) + '" style="color:#000;border-radius:6px;padding:3px"> ' +
      '教科 <select id="pfEdS" style="color:#000;border-radius:6px;padding:3px"><option value="">（なし）</option>' + SUBJ.map(function (x) { return '<option' + (x === it.subj ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select> ' +
      'メモ <input id="pfEdM" value="' + esc(it.memo || '') + '" maxlength="200" style="color:#000;border-radius:6px;padding:3px;min-width:200px"> ' +
      btn('💾 直す', 'PF._save(\'' + it.id + '\')', '#0f766e') + btn('🗑 この写真を消す', 'PF._del(\'' + it.id + '\')', '#dc2626') + '<span id="pfEdSt"></span></div></div>');
  }
  function showCompare(a, b) {
    var A = itemOf(a), B = itemOf(b); if (!A || !B) return;
    if (A.takenOn > B.takenOn) { var t = A; A = B; B = t; }
    var col = function (it) { return '<div style="flex:1;min-width:280px"><div style="font-weight:bold;margin-bottom:4px">' + caption(it) + '</div>' +
      '<img src="' + img(it.id) + '" alt="" style="width:100%;max-height:78vh;object-fit:contain;background:#fff;border-radius:8px">' +
      (it.memo ? '<div style="font-size:12px;margin-top:4px">' + esc(it.memo) + '</div>' : '') + '</div>'; };
    lightOpen('<div style="padding:10px;color:#fff"><div style="display:flex;align-items:center;margin-bottom:6px"><b>🔀 くらべる（左が前・右があと）</b><span style="flex:1"></span>' + btn('✕ とじる', 'PF._lc()', '#475569') + '</div>' +
      '<div style="display:flex;gap:10px;flex-wrap:wrap">' + col(A) + col(B) + '</div></div>');
  }

  async function saveItem(id) {
    var r = await postJ('/api/teacher/portfolio/update', { id: id, takenOn: $('pfEdD').value, subj: $('pfEdS').value, memo: $('pfEdM').value });
    if (r && r.ok) { lightClose(); await loadItems(); } else $('pfEdSt').textContent = errJa(r);
  }
  async function delItem(id) {
    if (!confirm('この写真を消します。もとにはもどせません。よろしいですか？')) return;
    var r = await postJ('/api/teacher/portfolio/delete', { ids: [id] });
    if (r && r.ok) { lightClose(); await loadItems(); } else alert(errJa(r));
  }

  async function zip() {
    var fy = $('pfZipFy').value, st = $('pfZipSt');
    var list = S.items.filter(function (it) { return !fy || String(it.fy) === fy; }).slice().sort(function (a, b) { return a.takenOn < b.takenOn ? -1 : 1; });
    if (!list.length) { st.textContent = '写真がありません'; return; }
    var files = [], csv = ['﻿番号,日付,教科,どこから,メモ,ファイル'], n = 0;
    for (var i = 0; i < list.length; i++) {
      var it = list[i];
      st.textContent = '準備中… ' + (i + 1) + '/' + list.length;
      try {
        var r = await fetch(img(it.id), { credentials: 'include' });
        if (!r.ok) continue;
        var u8 = new Uint8Array(await r.arrayBuffer());
        n++;
        var sj = it.subj || (it.src === 'hw' ? '家庭学習' : 'その他');
        var name = String(n).padStart(3, '0') + '_' + it.takenOn + '_' + sj.replace(/[\\/:*?"<>|]/g, '') + '.jpg';
        files.push({ name: name, data: u8 });
        csv.push([n, it.takenOn, sj, it.src === 'hw' ? '家庭学習' : '先生が追加', '"' + String(it.memo || '').replace(/"/g, '""') + '"', name].join(','));
      } catch (e) {}
    }
    files.push({ name: '一覧.csv', data: new TextEncoder().encode(csv.join('\r\n')) });
    var blob = makeZip(files);
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = '成果物_' + stuLabel(S.stu).replace(/[\\/:*?"<>|\s]/g, '') + '_' + (fy ? fy + '年度' : 'ぜんぶ') + '.zip';
    document.body.appendChild(a); a.click();
    setTimeout(function () { try { URL.revokeObjectURL(a.href); a.remove(); } catch (e) {} }, 4000);
    st.textContent = '✓ ' + n + 'まい（' + mb(blob.size) + '）';
  }

  async function legacy() {
    var st = $('pfLegacySt');
    var d = await getJ('/api/teacher/portfolio/legacy?classId=' + encodeURIComponent(S.classId));
    if (!d || !d.ok) { st.textContent = errJa(d); return; }
    var list = d.items || [], ok = 0;
    for (var i = 0; i < list.length; i++) {
      var x = list[i];
      st.textContent = ' 📥 ' + (i + 1) + '/' + list.length + '…';
      try {
        var r = await fetch('/api/photo/' + encodeURIComponent(x.userId) + '/' + encodeURIComponent(x.dayKey) + (x.idx ? '?idx=' + x.idx : ''), { credentials: 'include' });
        if (!r.ok) continue;
        var b = await makeBoth(await r.blob());
        var j = await upload({ userId: x.userId, src: 'hw', hwDayKey: x.dayKey, hwIdx: String(x.idx || 0) }, b.big, b.th);
        if (j && j.ok) ok++;
        else if (j && j.error === 'store_not_ready') break;
      } catch (e) {}
    }
    st.textContent = ' ✓ ' + ok + 'まい とりこみました';
    await loadSummary();
  }

  async function yearEnd() {
    var y = S.sum.yearEnd; if (!y) return;
    if (!confirm(y.upToFy + '年度までの写真 ' + y.count + 'まいを消します。\nZIPでの保存はおわりましたか？\n消すと、もとにはもどせません。')) return;
    var w = prompt('本当に消すときは「けす」と入力してください');
    if (w !== 'けす') return;
    var total = 0;
    for (var k = 0; k < 500; k++) {
      var r = await postJ('/api/teacher/portfolio/year-end', { classId: S.classId, upToFy: y.upToFy, confirm: 'けす' });
      if (!r || !r.ok) { alert(errJa(r)); break; }
      total += r.deleted || 0;
      $('pfNotice').innerHTML = '<p style="font-size:13px">🗑 消しています… ' + total + 'まい</p>';
      if (!r.left || !r.deleted) break;
    }
    alert(total + 'まい消しました');
    await loadSummary();
  }
  async function setSettings(b, msgEl) {
    b.classId = S.classId;
    var r = await postJ('/api/teacher/portfolio/settings', b);
    if (msgEl) msgEl.textContent = (r && r.ok) ? ' ✓ 保存しました' : ' ' + errJa(r);
    await loadSummary();
  }

  // ═════════ 🤖 PORTFOLIO_AI_V1 AIで成果物を分析（外部AI方式：プロンプト＋写真を先生が貼る） ═════════
  //  ①プロンプトをコピー（子どもは C01 などの記号・写真のファイル名も同じ記号）
  //  ②選んだ写真をまとめてダウンロード（ZIP：番号_日付_教科.jpg ／ PDF：1ファイルに見出しつき）
  //  ③AIの返事を貼って取り込む（今日のひと往復と同じ取り込み・同じ ④ 先生が確認して公開）
  //  ※ アプリの中ではAIを動かさない。写真を外部AIに送るかどうかは先生の判断。
  var AI_MAX = 200;
  function ymdAdd(days) { return new Date(Date.now() + 9 * 3600000 + days * 86400000).toISOString().slice(0, 10); }
  function aiPanelHtml(d) {
    var studs = (d.students || []);
    return '<div style="background:#fff;border:2px solid #f0abfc;border-radius:12px;padding:10px;margin-bottom:10px">' +
      '<b style="font-size:14px">🤖 AIで成果物を分析</b><span style="font-size:11px;color:#64748b;margin-left:6px">外部のAI（ChatGPT・Gemini・Claude）に、先生がプロンプトと写真を貼ります。アプリの中ではAIを動かしません。</span>' +
      '<div style="font-size:12px;margin-top:6px"><b>子ども</b> ' + btn('全員', 'PF._aiAll(true)', '#64748b') + btn('はずす', 'PF._aiAll(false)', '#94a3b8') +
      '<div style="display:flex;flex-wrap:wrap;gap:4px 10px;margin-top:4px">' + studs.map(function (s) {
        return '<label style="white-space:nowrap"><input type="checkbox" class="pfAiStu" value="' + esc(s.userId) + '"> ' + esc(stuLabel(s)) + '<span style="color:#94a3b8">（' + (s.n || 0) + '）</span></label>';
      }).join('') + '</div></div>' +
      '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:6px;font-size:12px"><b>期間</b>' +
      '<input id="pfAiFrom" type="date" value="' + ymdAdd(-30) + '" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px">〜' +
      '<input id="pfAiTo" type="date" value="' + jstToday() + '" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px">' +
      '<b style="margin-left:6px">教科</b><select id="pfAiSubj" style="border:1px solid #cbd5e1;border-radius:8px;padding:4px"><option value="">すべて</option><option>家庭学習</option>' + SUBJ.map(function (x) { return '<option>' + x + '</option>'; }).join('') + '</select></div>' +
      '<div style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:6px;margin-top:6px;font-size:12px;color:#991b1b"><b>⚠ 名前が写っている写真は外すか、隠してから貼ってね。</b>' +
      '<div style="color:#475569;margin-top:2px">💡 外部AIは「一時チャット」（履歴に残らないモード）がおすすめです。AIによっては一度に貼れる写真の数に上限があります（目安20まい）。多いときは PDF（1つのファイル）を使ってください。</div></div>' +
      '<label style="display:block;margin-top:6px;font-size:12px"><input type="checkbox" id="pfAiRec" checked> <b>📊 評価（3観点 A・B・C と根拠）も いっしょに読ませる</b><span style="color:#64748b">（先生だけ。確かめてから 成績・記録に保存。子どもには出ません。分析タブの「成果物・振り返り」の取り込みは ここに まとめました）</span></label>' +   /* WORKREC_V1 */
      /* SCANPROMPT_V1 スキャンした PDF を アプリに 入れずに そのまま 外部AIへ。子どもは 紙の「◯番」で 見分ける */
      '<div style="background:#f0fdfa;border:1px solid #99f6e4;border-radius:8px;padding:6px;margin-top:6px;font-size:12px">' +
      '<b>📄 スキャンしたPDFを そのまま AIに（アプリには 入れない）</b>' +
      '<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:4px">日付 <input id="pfScDate" type="date" value="' + jstToday() + '" style="border:1px solid #cbd5e1;border-radius:6px;padding:3px">' +
      '教科 <select id="pfScSubj" style="border:1px solid #cbd5e1;border-radius:6px;padding:3px">' + SUBJ.map(function (x) { return '<option' + (x === '算数' ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select>' +
      '題 <input id="pfScTitle" placeholder="例：データの見方 ルーブリック" style="border:1px solid #cbd5e1;border-radius:6px;padding:3px;min-width:180px">' +
      btn('📋 スキャンPDF用のプロンプトをコピー', 'PF._scCopy()', '#0f766e') + '<span id="pfScSt" style="font-weight:bold;color:#0f766e"></span></div>' +
      '<div style="color:#475569;margin-top:2px">このプロンプトと スキャンPDF を AIに いっしょに 送る → 返事を 下の ③ に 貼る。AIは 紙の「◯番」と「氏名」を 読んで、アプリが 名簿の 子に つなぎます（決められない子は えらんでもらいます）。 <a href="#" onclick="PF._scNoEd();return false" style="color:#b45309">🔢 出席番号を 入れる（任意）</a></div><div id="pfScNo"></div></div>' +
      '<div style="margin-top:6px">' + btn('① AIに渡すプロンプトをコピー', 'PF._aiCopy()', '#a21caf') +
      btn('② 写真をまとめてダウンロード（ZIP）', 'PF._aiZip()', '#1d4ed8') + btn('②’ 1つのPDFで', 'PF._aiPdf()', '#1e40af') +
      '<span id="pfAiSt" style="font-size:12px;font-weight:bold;color:#86198f;margin-left:4px"></span></div>' +
      '<textarea id="pfAiCopyBox" readonly style="display:none;width:100%;height:90px;font-size:11px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px"></textarea>' +
      '<div style="margin-top:8px;font-size:12px"><b>③ AIの返事を貼り付け</b>（=== [ ... ] === の目印ごとに読み取ります）</div>' +
      '<textarea id="pfAiPaste" rows="4" placeholder="AIの返事をぜんぶ貼り付け" style="width:100%;font-size:12px;border:1px solid #cbd5e1;border-radius:8px;padding:6px"></textarea>' +
      '<button type="button" onclick="(function(){var t=document.getElementById(\'pfAiPaste\');if(t){t.value=\'\';t.focus()}})()" style="margin-top:4px;font-size:12px;padding:4px 10px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;cursor:pointer">🧹 全部消す</button>' +   /* TAI_PASTE_CLEAR_V1 */
      '<div>' + btn('🔍 下書きに取り込む', 'PF._aiImport()', '#4f46e5') + '<span id="pfAiImpSt" style="font-size:12px;font-weight:bold;color:#3730a3;margin-left:4px"></span>' +
      '<span id="pfAiGo" style="display:none">' + btn('④ 確認して公開へ →', 'PF._aiGo()', '#e11d48') + '</span></div>' +
      '<div id="pfScFixBox"></div>' +   /* SCANPROMPT_V1 */
      '<div id="pfRecPrev"></div>' +   /* WORKREC_V1 */
      '<p style="font-size:11px;color:#64748b;margin-top:4px">取り込んだ文は「④ 📊分析・カルテ → 📋今日のひと往復 の ④」に下書きとして入ります。先生が確認して公開するまで、子どもには届きません。公開すると「📓 成果物へのひとこと」は子どもの カルテ（アプリ・紙）に、「成果物の分析メモ」は先生だけのメモとして次回のコピーの「先週までの流れ」に入ります。</p>' +
      '</div>';
  }
  function aiSel() {
    var uids = []; var cbs = document.querySelectorAll('.pfAiStu');
    for (var i = 0; i < cbs.length; i++) if (cbs[i].checked) uids.push(cbs[i].value);
    return { classId: S.classId, uids: uids, from: ($('pfAiFrom') || {}).value || ymdAdd(-30), to: ($('pfAiTo') || {}).value || jstToday(), subj: ($('pfAiSubj') || {}).value || '' };
  }
  // 子どもの記号（C01…）。このタブのあいだは同じ子に同じ記号（プロンプトとファイル名をそろえるため）
  function codesFor(uids) {
    var key = 'pfAiCodes:' + S.classId, m = {};
    try { m = JSON.parse(sessionStorage.getItem(key) || '{}') || {}; } catch (e) { m = {}; }
    var used = {}; Object.keys(m).forEach(function (k) { used[m[k]] = 1; });
    var n = Math.max(40, (S.sum && S.sum.students ? S.sum.students.length : 0) + 5);
    uids.forEach(function (u) {
      if (m[u]) return;
      for (var t = 0; t < 500; t++) { var k = 1 + Math.floor(Math.random() * n), c = 'C' + (k < 10 ? '0' + k : '' + k); if (!used[c]) { m[u] = c; used[c] = 1; break; } }
    });
    try { sessionStorage.setItem(key, JSON.stringify(m)); } catch (e) {}
    return m;
  }
  function safeSubj(it) { return String(it.subj || (it.src === 'hw' ? '家庭学習' : 'その他')).replace(/[\\/:*?"<>|\s]/g, ''); }
  async function aiSnap() {
    var sel = aiSel();
    if (!sel.uids.length) {   /* PF_COPYFIX_V1 だれも えらんでいないときは、写真がある子を ぜんぶ えらぶ */
      var cbs = document.querySelectorAll('.pfAiStu'), any = false;
      for (var i = 0; i < cbs.length; i++) { var lb = cbs[i].parentNode, m = /（(\d+)）/.exec(lb ? lb.textContent : ''); if (m && Number(m[1]) > 0) { cbs[i].checked = true; any = true; } }
      sel = aiSel();
      if (!any || !sel.uids.length) throw new Error('写真がある子が いません。子どもに ✓ を 入れてください');
    }
    if (sel.from > sel.to) throw new Error('期間が逆になっています');
    var k = JSON.stringify(sel);
    if (S.ai && S.ai.key === k) return S.ai;
    var d = await getJ('/api/teacher/portfolio/range?classId=' + encodeURIComponent(sel.classId) + '&from=' + sel.from + '&to=' + sel.to + '&subj=' + encodeURIComponent(sel.subj) + '&userIds=' + encodeURIComponent(sel.uids.join(',')));
    if (!d || !d.ok) throw new Error(errJa(d));
    var items = d.items || [];
    if (!items.length) throw new Error('この期間の写真がありません');
    if (items.length > AI_MAX) throw new Error('写真が ' + items.length + 'まい あります。' + AI_MAX + 'まい以下になるよう、子どもか期間をしぼってください');
    var codes = codesFor(sel.uids);
    var groups = {}, order = [];
    items.forEach(function (it) { var u = String(it.userId); if (!groups[u]) { groups[u] = []; order.push(u); } groups[u].push(it); });
    order.sort(function (a, b) { return codes[a] < codes[b] ? -1 : 1; });
    var entries = [];
    order.forEach(function (u) {
      groups[u].forEach(function (it, i) {
        var no = codes[u] + '-' + (i + 1 < 10 ? '0' + (i + 1) : '' + (i + 1));
        entries.push({ uid: u, code: codes[u], no: no, file: no + '_' + it.takenOn + '_' + safeSubj(it) + '.jpg', it: it });
      });
    });
    S.ai = { key: k, sel: sel, codes: codes, order: order, groups: groups, entries: entries };
    return S.ai;
  }
  function maskFor(t, uid) {
    t = String(t || '');
    try { (S.sum.students || []).forEach(function (s) { [s.name, s.loginId].forEach(function (n) { if (n && String(n).length >= 2) t = t.split(String(n)).join('（名前）'); }); }); } catch (e) {}
    try { if (window._qnMask) t = window._qnMask(t); } catch (e) {}
    return t;
  }
  function aiPromptText(sn, prev) {
    var L = [], NL = String.fromCharCode(10);
    L.push('あなたは小学校の先生のアシスタントです。子どものノート・作品の写真を見て、子どもに返す短いことばと、先生用のメモを書いてください。');
    L.push('');
    L.push('【このあと貼る写真】');
    L.push('・ファイル名（または PDF の各ページの見出し）は「番号_日付_教科」です。番号の「C01-02」は「C01 の子の 2まい目」という意味です。');
    L.push('・C01 などは子どもの名前のかわりの記号です。同じ記号は同じ子です。写真の中に名前が写っていても、読まない・書かないでください。');
    L.push('・同じ子の写真は、日付の古い順にならんでいます。');
    L.push('');
    L.push('【見るポイント】（写真から分かることだけ）');
    L.push('・書く量の変化（同じ子の前の写真とくらべて）');
    L.push('・ていねいさ（字の大きさやそろえ方、行のつかい方、消したあと など）');
    L.push('・考え方の書き方（式・ことば・矢印などで、考えた道すじを書いているか）');
    L.push('・図や表、式の使い方');
    L.push('・前回の分析メモ（下にあれば）からの変化');
    L.push('');
    L.push('【書き方のきまり】');
    L.push('・WORK と WORKMEMO の欄には、評価・点数・◎○△・ABC・順位・「よくできた／できていない」の判定は書かない。ほかの子と比べない。' + (sn.rec ? '（評価は WORKREC の欄だけに書く）' : ''));
    L.push('・否定的なことば（できていない・雑・きたない・読みにくい・〜しかない など）は使わない。見えた事実と前向きな言い方で。');
    L.push('・アドバイスは 書くなら 1つだけ。本人が「やってみようかな」と選べる言い方で（命令しない）。');
    L.push('・WORK（子どもに返す文）は、評価が A・B・C のどれでも同じ前向きな声かけにする（見えたよさ＋必要な子だけ「ここ、もっとこうするといい」1つ）。評価の記号やその理由は WORKMEMO や WORKREC に書く。');   /* EVAL_BALANCE_V1 */
    L.push('・【ここ、もっとこうするといい】直したほうがいいところ（単位の書き忘れ・計算の仕組みのまちがい・式や説明がない・ほかの単元との混同 など）が見えたときだけ、WORK の最後に1つ書く。成果物の どこか（例：「2つめの式」「さいごの答え」「図の高さのところ」）を具体的に指して、どうするとよくなるかを やさしく。例：「さいごの答えに m をつけると、もっと伝わるで」「2つめの式で 目の高さを たしてみると、本当の高さに近づくで」。まちがいを責める言い方・「ちがう」「だめ」は使わない。');   /* WORK_HINT_V1 */
    L.push('・直すところが見えない子には、無理に書かない。そのときは よさを ほめて、やってみたい人向けの 次のチャレンジ（ちがう求め方・実際に測ってくらべる など）を1つだけ そっと書くか、なしでもよい。');   /* WORK_HINT_V1 */
    L.push('・写真から読み取れないことは書かない。推しはかるときは「〜かも」と分かる書き方にする。');
    L.push('・写真（または PDF）が 添付されていない・開けないときは、どの欄も 書かずに「写真が見えません」とだけ 返す。前回の分析メモから 想像して 書かない。');   /* NOPHOTO_V1 */
    L.push('・記号（C01 など）は、子どもに返す文の中には書かない。');
    try { (window.TAI_NG_RULE_LINES || []).forEach(function (x) { L.push(x); }); } catch (e) {}
    L.push('【書いてほしい欄】（子どもごとに、下の目印の行のすぐ下に書く）');
    L.push('・WORKMEMO の欄 … 先生用のメモ。事実だけで2〜3文（100字以内）。見えた変化と、次に見たいところ。記号を使ってよい。');
    L.push('・WORK の欄 … 子どもに返すひとこと。やさしい話しことばで3〜4文（120字くらい）。見えたよさ → 前とくらべた変化 →（直すところがあれば）「ここ、もっとこうするといい」を1つ。');
    L.push('・目印の行（=== [...] === ）は1文字も変えずにそのまま残す。行の順番も変えない。前置き・あいさつ・まとめは書かない。');
    L.push('');
    if (sn.rec) recPromptLines(sn).forEach(function (x) { L.push(x); });   /* WORKREC_V1 */
    sn.order.forEach(function (u) {
      var g = sn.groups[u], code = sn.codes[u];
      L.push('--------------------------------------------------');
      L.push('▼ ' + code + '（写真 ' + g.length + 'まい・古い順）');
      sn.entries.filter(function (e) { return e.uid === u; }).forEach(function (e) {
        var memo = e.it.memo ? '／先生のメモ: ' + maskFor(e.it.memo, u) : '';
        L.push('・' + e.file + '（' + (e.it.src === 'hw' ? '家庭学習で本人が出した写真' : '先生が学校で撮った写真') + memo + '）');
      });
      var pv = prev[u];
      L.push('・前回の分析メモ: ' + (pv ? '「' + maskFor(pv.text, u) + '」（' + pv.at + '）' : 'なし（はじめての分析）'));
      L.push('');
      L.push('=== [WORKMEMO:' + u + '] ===');
      L.push('');
      L.push('=== [WORK:' + u + '] ===');
      L.push('');
      if (sn.rec) sn.entries.filter(function (e) { return e.uid === u; }).forEach(function (e) { L.push('=== [WORKREC:' + u + ':' + e.no + '] ==='); L.push(''); });   /* WORKREC_V1 写真1まいごと */
    });
    return L.join(NL);
  }
  async function copyOut(txt) {
    var box = $('pfAiCopyBox');
    try { await navigator.clipboard.writeText(txt); if (box) box.style.display = 'none'; return true; }
    catch (e) { if (box) { box.value = txt; box.style.display = 'block'; box.focus(); box.select(); } return false; }
  }
  // ═════════ 📄 SCANPROMPT_V1 スキャンPDF用の プロンプト（写真の 一覧なし・出席番号で 見分ける） ═════════
  function rosterNos() {
    var m = {}; ((S.sum && S.sum.students) || []).forEach(function (s) { var n = Number(s.rosterNo); if (n > 0) m[n] = s.userId; });
    return m;
  }
  function scanPromptText(rec, grade) {
    var L = [], NL = String.fromCharCode(10), nos = Object.keys(rosterNos()).map(Number).sort(function (a, b) { return a - b; });
    var title = (($('pfScTitle') || {}).value || '').trim();
    L.push('あなたは小学校の先生のアシスタントです。コピー機でスキャンした クラス全員分の ワークシート（PDF）を見て、子どもに返す短いことばと、先生用のメモを書いてください。');
    L.push('');
    L.push('【このあと貼るPDF】');
    L.push('・クラスの子どもの ワークシートを まとめて スキャンしたものです' + (title ? '（題：' + title + '）' : '') + '。1人ぶんが 1〜数ページ（おもて・うら など）です。');
    L.push('・PDF が 添付されていない・開けないときは、どの欄も 書かずに「写真が見えません」とだけ 返す。想像で 書かない。');
    L.push('');
    L.push('【子どもの 見分け方（大事）】');
    L.push('・各ページの 上のほうにある「6年 ◯組 ◯番 氏名」を 読んで 見分ける。番号（出席番号）と 名前の 両方を 目印に 書く。');
    L.push('・番号が 書いていなければ 名前だけ、名前が 書いていなければ 番号だけで よい。どちらも ない ページは、その 前後の ページ（おもて・うら）と 同じ子として よい。');
    L.push('・名前は 氏名らんに 書いてある とおりに 写す（ひらがな なら ひらがなで）。読めない 字は ？に する。');
    L.push('・名前を 書くのは 目印の 行の中 だけ。WORK・WORKMEMO・WORKREC の 本文には 名前を 書かない（「この子」「〜さん」も 使わない）。');
    L.push('・どうしても 分からない 子は「p12」のように PDF の ページ番号を 書く。');
    if (nos.length) L.push('・このクラスの 出席番号：' + nos.join('、'));
    L.push('');
    L.push('【見るポイント】（紙に 書いてあることだけ）');
    L.push('・考え方の書き方（式・ことば・図・表・矢印などで、考えた道すじを書いているか）');
    L.push('・ていねいさ（字の大きさやそろえ方、行のつかい方 など）');
    L.push('・ふりかえり・自己評価の らんに 書いてあること');
    L.push('');
    L.push('【書き方のきまり】');
    L.push('・WORK と WORKMEMO の欄には、評価・点数・◎○△・ABC・順位・「よくできた／できていない」の判定は書かない。ほかの子と比べない。' + (rec ? '（評価は WORKREC の欄だけに書く）' : ''));
    L.push('・否定的なことば（できていない・雑・きたない・読みにくい・〜しかない など）は使わない。見えた事実と前向きな言い方で。');
    L.push('・アドバイスは 書くなら 1つだけ。本人が「やってみようかな」と選べる言い方で（命令しない）。');
    L.push('・WORK（子どもに返す文）は、評価が A・B・C のどれでも同じ前向きな声かけにする（見えたよさ＋必要な子だけ「ここ、もっとこうするといい」1つ）。評価の記号やその理由は WORKMEMO や WORKREC に書く。');   /* EVAL_BALANCE_V1 */
    L.push('・【ここ、もっとこうするといい】直したほうがいいところ（単位の書き忘れ・計算の仕組みのまちがい・式や説明がない・ほかの単元との混同 など）が見えたときだけ、WORK の最後に1つ書く。成果物の どこか（例：「2つめの式」「さいごの答え」「図の高さのところ」）を具体的に指して、どうするとよくなるかを やさしく。例：「さいごの答えに m をつけると、もっと伝わるで」「2つめの式で 目の高さを たしてみると、本当の高さに近づくで」。まちがいを責める言い方・「ちがう」「だめ」は使わない。');   /* WORK_HINT_V1 */
    L.push('・直すところが見えない子には、無理に書かない。そのときは よさを ほめて、やってみたい人向けの 次のチャレンジ（ちがう求め方・実際に測ってくらべる など）を1つだけ そっと書くか、なしでもよい。');   /* WORK_HINT_V1 */
    L.push('・紙から読み取れないことは書かない。推しはかるときは「〜かも」と分かる書き方にする。');
    try { (window.TAI_NG_RULE_LINES || []).forEach(function (x) { L.push(x); }); } catch (e) {}
    L.push('');
    L.push('【書いてほしい欄】子どもごとに、PDF の 順に、次の 目印の行を 書いて、そのすぐ下に 中身を書く。（例は 9番 やまだ たろう の子）');
    L.push('・=== [WORKMEMO:番号9 名前 やまだたろう] === … 先生用のメモ。事実だけで2〜3文（100字以内）。');
    L.push('・=== [WORK:番号9 名前 やまだたろう] === … 子どもに返すひとこと。やさしい話しことば（関西弁の 阪神マン）で3〜4文（120字くらい）。見えたよさ →（直すところがあれば）「ここ、もっとこうするといい」を1つ。');
    if (rec) L.push('・=== [WORKREC:番号9 名前 やまだたろう:p3] === … ページごとの 評価の記録（p3 は PDF の 何ページ目か）。下の【WORKREC の欄】の形で。');
    L.push('・番号が 分からないときは「番号9 」を はぶいて「名前 やまだたろう」だけ、名前が 分からないときは「番号9」だけ。前置き・あいさつ・まとめは書かない。');
    L.push('');
    if (rec) recPromptLines({ grade: grade }).forEach(function (x) { L.push(String(x).replace(/写真1まいごと/g, 'PDF の 1ページごと').replace(/この写真/g, 'このページ').replace(/写真に/g, '紙に')); });
    return L.join(NL);
  }
  async function scCopy() {
    var st = $('pfScSt');
    var done, txtP = new Promise(function (res) { done = res; }), early = null;
    try { if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) early = navigator.clipboard.write([new ClipboardItem({ 'text/plain': txtP.then(function (t) { return new Blob([t], { type: 'text/plain' }); }) })]); } catch (e) { early = null; }
    if (early) early.catch(function () {});
    try {
      try { if (typeof window.loadServerNameMap === 'function' && !window._serverNameMap) window.loadServerNameMap(); } catch (e) {}
      var rec = recOn(), grade = rec ? await classGrade() : '';
      var txt = scanPromptText(rec, grade);
      S.scan = { date: ($('pfScDate') || {}).value || jstToday(), subj: ($('pfScSubj') || {}).value || '', title: (($('pfScTitle') || {}).value || '').trim() };
      var ok2 = false;
      if (early) { done(txt); try { await early; ok2 = true; } catch (e) { ok2 = false; } }
      if (!ok2) ok2 = await copyOut(txt);
      st.textContent = ok2 ? '✓ コピーしました。AIに、このプロンプトと スキャンPDF を いっしょに 送ってください' : '下の枠を 全部えらんで コピーしてください';
    } catch (e) { st.textContent = String(e && e.message || e); }
  }
  // 出席番号が 名簿に ないときの 入力らん（先生の画面だけ。保存は 通知表の 出席番号と 同じ ところ）
  function realName(s) { try { if (typeof window.resolveStudentName === 'function') return window.resolveStudentName(s.loginId, s.name) || s.name; } catch (e) {} return s.name || s.loginId || ''; }
  function noEditor() {
    var box = $('pfScNo'); if (!box) return;
    var ss = (S.sum && S.sum.students) || [];
    box.innerHTML = '<div style="margin-top:6px;background:#fff;border:1px solid #fcd34d;border-radius:8px;padding:6px"><b>🔢 出席番号（紙の「◯番」と 同じ 数字）</b>' +
      '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:3px 10px;margin-top:4px">' +
      ss.map(function (x) { return '<label style="display:flex;gap:4px;align-items:center"><input class="pfScNoIn" data-uid="' + esc(x.userId) + '" type="number" min="1" max="60" value="' + (x.rosterNo || '') + '" style="width:52px;border:1px solid #cbd5e1;border-radius:6px;padding:2px">' + esc(realName(x)) + '</label>'; }).join('') +
      '</div><div style="margin-top:4px">' + btn('💾 出席番号を保存', 'PF._scNoSave()', '#b45309') + '<span id="pfScNoSt" style="font-weight:bold;color:#b45309"></span></div></div>';
  }
  async function noSave() {
    var st = $('pfScNoSt'), ins = document.querySelectorAll('.pfScNoIn'), items = [], seen = {}, dup = [];
    for (var i = 0; i < ins.length; i++) { var v = String(ins[i].value || '').trim(); if (v) { if (seen[v]) dup.push(v); seen[v] = 1; } items.push({ userId: ins[i].getAttribute('data-uid'), rosterNo: v }); }
    if (dup.length) { st.textContent = '同じ 番号が あります：' + dup.join('・'); return; }
    st.textContent = '保存中…';
    var keep = { d: ($('pfScDate') || {}).value, s: ($('pfScSubj') || {}).value, t: ($('pfScTitle') || {}).value };
    var r = await postJ('/api/teacher/class/' + encodeURIComponent(S.classId) + '/roster-no', { items: items });
    if (!r || !r.ok) { st.textContent = '保存できませんでした'; return; }
    await loadSummary();
    try { $('pfScDate').value = keep.d; $('pfScSubj').value = keep.s; $('pfScTitle').value = keep.t; $('pfScSt').textContent = '✓ 出席番号を 保存しました。もう一度「📋 スキャンPDF用のプロンプトをコピー」を おしてください'; $('pfScSt').scrollIntoView({ block: 'center' }); } catch (e) {}
  }
  // 返事の 目印（番号9 名前 やまだたろう ／ p12）を 名簿の 子に おきかえる。AIには 名簿も ID も 渡していない
  function kana(x) { return String(x || '').replace(/[ァ-ヶ]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 96); }); }
  function nmNorm(x) { return kana(String(x || '')).replace(/[\s　・,，.。]/g, '').replace(/(さん|くん|君|ちゃん)$/, '').replace(/[？?]/g, '?'); }
  function nameCands() {
    var nm = {}, fu = window._serverFuriganaMap || {};
    try { nm = (typeof window.getStudentNameMap === 'function' ? window.getStudentNameMap() : null) || {}; } catch (e) { nm = {}; }
    return ((S.sum && S.sum.students) || []).map(function (s) {
      var c = [realName(s), nm[s.loginId], s.name, fu[s.loginId]].map(nmNorm).filter(function (x, i, a) { return x && x.length >= 2 && a.indexOf(x) === i; });
      return { uid: s.userId, no: Number(s.rosterNo) || 0, c: c };
    });
  }
  function nmScore(a, b) {   // ？は どの字とも あう。2文字ずつの 重なり（ダイス係数）
    if (!a || !b) return 0;
    if (a === b) return 1;
    if (a.indexOf('?') < 0 && (a.indexOf(b) >= 0 || b.indexOf(a) >= 0) && Math.min(a.length, b.length) >= 2) return 0.9;
    if (a.length === b.length && a.indexOf('?') >= 0) { var ok = true; for (var i = 0; i < a.length; i++) if (a[i] !== '?' && a[i] !== b[i]) { ok = false; break; } if (ok) return 0.85; }
    var bg = function (x) { var o = {}; for (var i = 0; i < x.length - 1; i++) o[x.slice(i, i + 2)] = 1; return o; };
    var A = bg(a), B = bg(b), h = 0, na = Object.keys(A).length, nb = Object.keys(B).length;
    Object.keys(A).forEach(function (k) { if (B[k]) h++; });
    return na + nb ? 2 * h / (na + nb) : 0;
  }
  function whoOf(label, cands) {
    var t = String(label || '');
    var mN = t.match(/番号?\s*([0-9０-９]+)/), mM = t.match(/名前\s*[:：]?\s*(.+)$/);
    var no = mN ? Number(mN[1].replace(/[０-９]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 65248); })) : 0;
    var nm = mM ? nmNorm(mM[1]) : (!mN && !/^p\s*\d+$/i.test(t) ? nmNorm(t) : '');
    var byNo = no ? cands.filter(function (x) { return x.no === no; })[0] : null;
    var best = null, bs = 0, second = 0;
    if (nm) cands.forEach(function (x) { var sc = 0; x.c.forEach(function (c) { sc = Math.max(sc, nmScore(nm, c)); }); if (sc > bs) { second = bs; bs = sc; best = x; } else if (sc > second) second = sc; });
    var byNm = (best && bs >= 0.6 && bs - second >= 0.15) ? best : null;
    if (byNo && byNm && byNo.uid !== byNm.uid) return { uid: byNm.uid, why: '番号と 名前が ちがう子でした（名前を 優先）' };   // 番号の 書きまちがいより 名前の ほうが たしか
    if (byNm) return { uid: byNm.uid };
    if (byNo) return { uid: byNo.uid };
    return null;
  }
  function resolveScan(raw) {
    var cands = nameCands(), uids = {}, out = { raw: '', unresolved: [], used: false, notes: [] }, memo = {};
    cands.forEach(function (x) { uids[x.uid] = 1; });
    out.raw = String(raw || '').replace(/\[\s*(WORK(?:MEMO|REC)?)\s*[:：]\s*([^\]:：]*?)\s*((?:[:：]\s*[A-Za-z0-9\-]+)?)\s*\]/g, function (all, k, label, tail) {
      label = String(label || '').trim();
      if (uids[label]) return all;   // もう 名簿の ID（ふつうの 成果物の 返事）
      if (!/番号|名前/.test(label) && !/^p\s*\d+$/i.test(label)) return all;
      out.used = true;
      if (S.scanFix && S.scanFix[label] !== undefined) { var f = S.scanFix[label]; return f ? '[' + k + ':' + f + tail + ']' : all; }
      if (!(label in memo)) memo[label] = whoOf(label, cands);
      var w = memo[label];
      if (w) { if (w.why && out.notes.indexOf(label) < 0) out.notes.push(label); return '[' + k + ':' + w.uid + tail + ']'; }
      if (out.unresolved.indexOf(label) < 0) out.unresolved.push(label);
      return all;
    });
    return out;
  }
  function scanFixHtml(list) {
    var ss = (S.sum && S.sum.students) || [];
    var opt = '<option value="">（入れない）</option>' + ss.map(function (x) { return '<option value="' + esc(x.userId) + '">' + esc((x.rosterNo ? x.rosterNo + ' ' : '') + realName(x)) + '</option>'; }).join('');
    return '<div style="margin-top:6px;background:#fffbeb;border:2px solid #fcd34d;border-radius:8px;padding:6px;font-size:12px"><b>🔎 だれか 決められなかった 子（' + list.length + '人）</b>' +
      '<div style="color:#92400e">AIが 紙から 読んだ 番号・名前です。どの子か えらんで「取り込む」を おしてください（先生の 画面だけ）。</div>' +
      list.map(function (l, i) { return '<div style="display:flex;gap:6px;align-items:center;margin-top:3px"><span style="min-width:160px">「' + esc(l) + '」</span><select class="pfScFix" data-l="' + esc(l) + '" style="border:1px solid #cbd5e1;border-radius:6px;padding:2px">' + opt + '</select></div>'; }).join('') +
      '<div style="margin-top:4px">' + btn('この割りあてで 取り込む', 'PF._scFix()', '#b45309') + '</div></div>';
  }
  function scanFixGo() {
    S.scanFix = S.scanFix || {};
    var ss = document.querySelectorAll('.pfScFix');
    for (var i = 0; i < ss.length; i++) S.scanFix[ss[i].getAttribute('data-l')] = ss[i].value;
    var ta = $('pfAiPaste'); if (ta && S.scanRaw) ta.value = S.scanRaw;
    aiImport();
  }

  async function aiCopy() {
    var st = $('pfAiSt');
    /* PF_COPYFIX_V1 ボタンを おした その場で クリップボードを 予約する（文を 作るのに 時間が かかると、ブラウザが コピーを ことわるため） */
    var done, fail, txtP = new Promise(function (res, rej) { done = res; fail = rej; }), early = null;
    try { if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) early = navigator.clipboard.write([new ClipboardItem({ 'text/plain': txtP.then(function (t) { return new Blob([t], { type: 'text/plain' }); }) })]); } catch (e) { early = null; }
    if (early) early.catch(function () {});
    try {
      st.textContent = '作っています…';
      var sn = await aiSnap();
      sn.rec = recOn(); if (sn.rec) sn.grade = await classGrade();   /* WORKREC_V1 */
      var prev = {};
      var f = await getJ('/api/teacher/ai-flow?classId=' + encodeURIComponent(S.classId) + '&days=42');
      if (f && f.ok) Object.keys(f.byUser || {}).forEach(function (u) { var m = (f.byUser[u] || []).filter(function (x) { return x.kind === 'WORKMEMO'; })[0]; if (m) prev[u] = m; });
      var txt = aiPromptText(sn, prev);
      var ok2 = false;
      if (early) { done(txt); try { await early; ok2 = true; var bx = $('pfAiCopyBox'); if (bx) bx.style.display = 'none'; } catch (e) { ok2 = false; } }
      if (!ok2) ok2 = await copyOut(txt);
      st.textContent = (ok2 ? '✓ コピーしました' : '下の枠を全部えらんでコピーしてください') + '（' + sn.order.length + '人・写真 ' + sn.entries.length + 'まい）。次に ② で写真をダウンロードして、AIにプロンプトと写真を貼ってください';
    } catch (e) { try { fail(e); } catch (_e) {} st.textContent = String(e && e.message || e); }
  }
  async function aiFetchAll(st, each) {
    var sn = await aiSnap();
    for (var i = 0; i < sn.entries.length; i++) {
      st.textContent = 'ダウンロードの準備… ' + (i + 1) + '/' + sn.entries.length;
      var r = await fetch(img(sn.entries[i].it.id), { credentials: 'include' });
      if (!r.ok) continue;
      await each(sn.entries[i], r);
    }
    return sn;
  }
  function saveBlob(blob, name) {
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click();
    setTimeout(function () { try { URL.revokeObjectURL(a.href); a.remove(); } catch (e) {} }, 4000);
  }
  async function aiZip() {
    var st = $('pfAiSt'), files = [];
    try {
      var sn = await aiFetchAll(st, async function (e, r) { files.push({ name: e.file, data: new Uint8Array(await r.arrayBuffer()) }); });
      if (!files.length) { st.textContent = '写真を読めませんでした'; return; }
      var blob = makeZip(files);
      saveBlob(blob, 'AI用_成果物_' + jstToday() + '.zip');
      st.textContent = '✓ ' + files.length + 'まい（' + mb(blob.size) + '）。ZIPを開いて、中の写真をAIにまとめて貼ってください';
    } catch (e) { st.textContent = String(e && e.message || e); }
  }
  // 写真の上に見出し（番号_日付_教科）をつけて1ページずつ。PDF は JPEG をそのまま入れる最小の形
  async function labeled(blob, label) {
    var L = await loadImage(blob);
    try {
      var im = L.im, w0 = im.naturalWidth || im.width, h0 = im.naturalHeight || im.height;
      var sc = Math.min(1, 1400 / Math.max(w0, h0)), w = Math.max(1, Math.round(w0 * sc)), h = Math.max(1, Math.round(h0 * sc));
      var band = Math.max(40, Math.round(w * 0.05));
      var cv = document.createElement('canvas'); cv.width = w; cv.height = h + band;
      var g = cv.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, w, h + band);
      g.fillStyle = '#111'; g.font = 'bold ' + Math.round(band * 0.55) + 'px sans-serif'; g.textBaseline = 'middle'; g.fillText(label, 10, band / 2);
      g.drawImage(im, 0, band, w, h);
      var b = await new Promise(function (res) { cv.toBlob(res, 'image/jpeg', 0.8); });
      return { jpg: new Uint8Array(await b.arrayBuffer()), w: w, h: h + band };
    } finally { try { URL.revokeObjectURL(L.u); } catch (e) {} }
  }
  function makePdf(pages) {   // pages: [{jpg:Uint8Array, w, h}]
    var enc = new TextEncoder(), parts = [], off = 0, offs = [];
    function add(x) { var u = typeof x === 'string' ? enc.encode(x) : x; parts.push(u); off += u.length; }
    var n = pages.length, total = 2 + n * 3;
    add('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n'.replace(/[\u0080-ÿ]/g, 'x'));
    offs[1] = off; add('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
    var kids = []; for (var i = 0; i < n; i++) kids.push((3 + i * 3) + ' 0 R');
    offs[2] = off; add('2 0 obj\n<< /Type /Pages /Count ' + n + ' /Kids [' + kids.join(' ') + '] >>\nendobj\n');
    pages.forEach(function (p, i) {
      var po = 3 + i * 3, co = po + 1, io = po + 2;
      var pw = 595, ph = Math.round(p.h * 595 / p.w * 100) / 100;
      var cs = 'q ' + pw + ' 0 0 ' + ph + ' 0 0 cm /Im0 Do Q';
      offs[po] = off; add(po + ' 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + pw + ' ' + ph + '] /Resources << /XObject << /Im0 ' + io + ' 0 R >> >> /Contents ' + co + ' 0 R >>\nendobj\n');
      offs[co] = off; add(co + ' 0 obj\n<< /Length ' + cs.length + ' >>\nstream\n' + cs + '\nendstream\nendobj\n');
      offs[io] = off; add(io + ' 0 obj\n<< /Type /XObject /Subtype /Image /Width ' + p.w + ' /Height ' + p.h + ' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ' + p.jpg.length + ' >>\nstream\n');
      add(p.jpg); add('\nendstream\nendobj\n');
    });
    var xref = off;
    var x = 'xref\n0 ' + (total + 1) + '\n0000000000 65535 f \n';
    for (var k = 1; k <= total; k++) x += String(offs[k]).padStart(10, '0') + ' 00000 n \n';
    add(x + 'trailer\n<< /Size ' + (total + 1) + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF\n');
    return new Blob(parts, { type: 'application/pdf' });
  }
  try { window.__PF_PDF = makePdf; } catch (e) {}
  async function aiPdf() {
    var st = $('pfAiSt'), pages = [];
    try {
      await aiFetchAll(st, async function (e, r) { pages.push(await labeled(await r.blob(), e.file.replace(/\.jpg$/, ''))); });
      if (!pages.length) { st.textContent = '写真を読めませんでした'; return; }
      var blob = makePdf(pages);
      saveBlob(blob, 'AI用_成果物_' + jstToday() + '.pdf');
      st.textContent = '✓ ' + pages.length + 'ページ（' + mb(blob.size) + '）。このPDFを1つ、AIに貼ってください';
    } catch (e) { st.textContent = String(e && e.message || e); }
  }

  // ═════════ 📊 WORKREC_V1 成果物の評価も ここで（分析タブの「成果物・振り返り」の取り込みを まとめた） ═════════
  //  ・同じ写真・同じAIの返事から、子どもへの 📓ひとこと（WORK）・先生のメモ（WORKMEMO）・評価の記録（WORKREC）を作る。
  //  ・WORKREC は 先生だけ。/api/teacher/records/save（分析タブの取り込みと同じ記録）に入る。子どもの画面・紙には出さない。
  //  ・評価のきまり（3観点・B が標準・根拠を書く・読み取れない観点は付けない・先生の印は写すだけ）は 分析タブのプロンプトと同じ。
  function recOn() { var c = $('pfAiRec'); return !c || !!c.checked; }
  async function classGrade() {
    try {
      var d = await getJ('/api/teacher/class/' + encodeURIComponent(S.classId) + '/members');
      var ms = (d && d.members) || [], gc = {}, best = '', bn = 0;
      ms.forEach(function (m) { var g = m.grade; if (g) { gc[g] = (gc[g] || 0) + 1; if (gc[g] > bn) { bn = gc[g]; best = String(g); } } });
      return best;
    } catch (e) { return ''; }
  }
  function recPromptLines(sn) {
    var L = [];
    L.push('【WORKREC の欄】先生用の評価の記録（子どもには出ません）。写真1まいごとに、目印の行のすぐ下に 次の形で書く。');
    L.push('題: （成果物の題。なければ内容を短く要約）');
    L.push('教科: （国語・算数・理科・社会 など。わからなければ空欄）');
    L.push('単元: （わかれば。なければ空欄）');
    L.push('本文: （子どもが書いた中身を、読み取れる範囲で。長いときは要約してよい。複数行でよい）');
    L.push('振り返り: （子どもの振り返りが書いてあれば。なければ空欄）');
    L.push('先生の印: （写真に先生が書いた ◎ / ○ / △ があれば写す。無ければ空欄。あなたが新しく付けないこと）');
    L.push('評価コメント:');
    L.push('知識・技能：A / B / C のどれか');
    L.push('　「そう判断した根拠を、成果物に書かれていることで示す」');
    L.push('思考・判断・表現：A / B / C のどれか');
    L.push('　「そう判断した根拠を、成果物に書かれていることで示す」');
    L.push('主体的に学習に取り組む態度：A / B / C のどれか');
    L.push('　「そう判断した根拠を、成果物に書かれていることで示す」');
    L.push('');
    L.push('【評価のきまり】小学校学習指導要領の観点別学習状況の評価と同じ3観点。');
    L.push('・A … その単元の目標を十分に達成している／B … おおむね達成している／C … 達成に向けて支援が必要');
    /* EVAL_BALANCE_V1（2026-12-07 先生の指示）B を基本・小さなミスは B・核の抜け落ちと混同は確実に C・A は厳選 */
    L.push('【A・B・C の線引き】（小学校の学習評価として妥当なバランスにする）');
    L.push('■ B（おおむね達成）を基本にする');
    L.push('・単元の基本的な考え方や手順がおおむね分かっていれば B（例：縮図をかいて、縮尺の倍率をかけて、高さを求める流れが書けている）。');
    L.push('・次のような小さなミスでは C にしない。B にして、根拠に「惜しい点」と次へのアドバイスを書く：単位の書き忘れ／ちょっとした計算ミス／最後の答えの写しまちがい／ことばの説明が少し短い／字の乱れ。');
    L.push('■ C（達成に向けて支援が必要）は、単元の核の抜け落ちや、考え方の混同が見えるときだけ。そのときは「B にしておく」で見逃さず、はっきり C にする。');
    L.push('・知識・技能の C：単元の中心になる操作そのものがない（例：縮図をかいていない）／計算の仕組みが根本からまちがっている（例：縮尺の倍率をかけていない、必要な「目の高さ」を足していない）。');
    L.push('・思考・判断・表現の C：式や説明が空欄で、どうやって答えを出したのか道すじがまったく追えない／ほかの単元の知識と混同している（例：長さを求める場面で面積の公式を使っている）。');
    L.push('・主体的に学習に取り組む態度：この成果物から読み取れなければ評定をつけない（「この成果物からは分かりません」）。C は、振り返りや見直しの欄が空欄のままなど、支援の必要が成果物にはっきり出ているときだけ。');
    L.push('■ A（十分達成）は厳選する');
    L.push('・図・式・ことばを筋道立てて結びつけて分かりやすく説明している、実測値とくらべて考察している など、「目標を十分にこえている」と言えるときだけ。');
    L.push('■ まよったとき');
    L.push('・A か B でまよったら B。');
    L.push('・B か C でまよったら、上の「C の基準」に当てはまるかで決める。当てはまれば C、当てはまらなければ B。ミスの数の多さだけで C にしない。');
    L.push('■ 根拠の書き方（かぎかっこ「」の中）');
    L.push('・B：「できていること。惜しい点：〇〇（小さなミス）」');
    L.push('・C：「抜けている・混同している点。指導のポイント：次にどこを支援するか」');
    L.push('・A：「目標をこえていると判断した、成果物の具体的な記述」');
    L.push('・子どもへの文（WORK など）は、評価が A・B・C のどれでも同じ書き方：見えたよさ（事実）＋（直すところがある子だけ）成果物の場所を指した「ここ、もっとこうするといい」1つ。B の惜しい点・C の指導ポイントは、子ども向けのやさしい言い方に直して伝える。評価の記号や「C だから」は書かない。');
    L.push('・この写真から読み取れる範囲だけで書く。その観点が読み取れないときは、評定をつけず「この成果物からは分かりません」と書く（計算プリント1枚から 主体的な態度は読み取れない など）。');
    L.push('・評定だけで終わらせず、次の行に かぎかっこ「」で根拠を書く。性格や人柄を否定しない（「雑」「やる気がない」などは使わない）。');
    L.push('・教科と単元が分かるときは、その単元の目標に照らして判断する。');
    try {
      var EK = (typeof window._ekTable === 'function') ? window._ekTable() : null, g = EK && sn.grade ? EK[String(sn.grade)] : null;
      if (g) {
        L.push('【' + sn.grade + '年の評価規準（本校教育課程より）／教科に合うものに照らして判断する】');
        ['国語', '算数', '理科', '社会'].forEach(function (k) { var e = g[k]; if (e) L.push('■' + k + '／知識・技能：' + e.kt + '／思考・判断・表現：' + e.sh + '／主体的に学習に取り組む態度：' + e.st); });
      }
    } catch (e) {}
    L.push('');
    return L;
  }
  var REC_KEYS = { '題': 'title', 'タイトル': 'title', '日付': 'day', '教科': 'subject', '単元': 'unit', '本文': 'body', '振り返り': 'reflection', 'ふりかえり': 'reflection', '先生の印': 'evalRank', '評価': 'evalRank', '評価コメント': 'evalComment' };
  // AIの返事から WORKREC の欄を取り出す（rows）。のこり（rest）は 今日のひと往復の取り込みへ。
  function splitRec(raw) {
    var lines = String(raw || '').replace(/\r/g, '').split('\n'), rest = [], rows = [], cur = null, key = '';
    var mk = /^\s*={2,}\s*\[\s*([A-Za-z]+)\s*[:：]\s*([^\]]*?)\s*\]\s*={2,}\s*$/;
    lines.forEach(function (ln) {
      var m = ln.match(mk);
      if (m) {
        if (cur) rows.push(cur);
        cur = null; key = '';
        if (m[1].toUpperCase() === 'WORKREC') {
          var parts = m[2].split(/[:：]/);
          cur = { userId: String(parts[0] || '').trim(), no: String(parts[1] || '').trim(), title: '', day: '', subject: '', unit: '', body: '', reflection: '', evalRank: '', evalComment: '' };
          return;
        }
        rest.push(ln); return;
      }
      if (!cur) { rest.push(ln); return; }
      var km = ln.match(/^\s*([^:：\s]{1,6})\s*[:：]\s*(.*)$/);
      if (km && REC_KEYS[km[1]] && !(key === 'evalComment' && /^(知識|思考|主体)/.test(km[1]))) { key = REC_KEYS[km[1]]; cur[key] = km[2].trim(); return; }
      if (key) cur[key] = cur[key] ? cur[key] + '\n' + ln.replace(/\s+$/, '') : ln.trim();
    });
    if (cur) rows.push(cur);
    rows = rows.map(function (r) {
      Object.keys(r).forEach(function (k) { r[k] = String(r[k] || '').replace(/^\s+|\s+$/g, ''); });
      var mk2 = r.evalRank.match(/[◎○△]/); r.evalRank = mk2 ? mk2[0] : '';
      if (/^[（(]?(なし|空欄|ない)[)）]?$/.test(r.reflection)) r.reflection = '';
      return r;
    }).filter(function (r) { return r.userId && (r.title || r.body || r.reflection || r.evalComment); });
    return { rows: rows, rest: rest.join('\n') };
  }
  // 写真の 日付・教科で 足りないところを うめる
  function fillFromPhoto(rows) {
    var sn = S.ai, by = {};
    if (sn && sn.entries) sn.entries.forEach(function (e) { by[e.uid + ':' + e.no] = e.it; });
    rows.forEach(function (r) {
      var it = by[r.userId + ':' + r.no];
      if (it) { if (!/^\d{4}-\d{2}-\d{2}$/.test(r.day)) r.day = it.takenOn || ''; if (!r.subject) r.subject = it.subj || (it.src === 'hw' ? '家庭学習' : ''); }
      if (!it && S.scan && /^p[0-9]+$/i.test(String(r.no || ''))) { if (!/^\d{4}-\d{2}-\d{2}$/.test(r.day)) r.day = S.scan.date; if (!r.subject) r.subject = S.scan.subj; if (!r.title && S.scan.title) r.title = S.scan.title; }   /* SCANPROMPT_V1 */
      if (!/^\d{4}-\d{2}-\d{2}$/.test(r.day)) r.day = '';
      r.title = (r.title || r.body.split('\n')[0] || '成果物').slice(0, 200);
    });
    return rows;
  }
  // 3観点を 評価コメントから読む（「この成果物からは分かりません」は 空）
  function kanten(txt) {
    var t = String(txt || ''), o = {};
    [['k', /知識[・･]?技能\s*[：:]\s*([ABCＡＢＣ])/], ['t', /思考[・･]?判断[・･]?表現\s*[：:]\s*([ABCＡＢＣ])/], ['a', /主体的に学習に取り組む態度\s*[：:]\s*([ABCＡＢＣ])/]].forEach(function (x) {
      var m = t.match(x[1]); o[x[0]] = m ? String.fromCharCode(m[1].charCodeAt(0) > 255 ? m[1].charCodeAt(0) - 65248 : m[1].charCodeAt(0)) : '';
    });
    return o;
  }
  // 行き先は 分析タブの取り込みと同じ決まり：観点別（A・B・C）があれば「成績」（通知表が読む表）、なければ「記録」
  function recDest(r) { var k = kanten(r.evalComment); r.k = k.k; r.t = k.t; r.a = k.a; return (k.k || k.t || k.a) ? 'score' : 'record'; }
  function stuName(uid) { try { var s = (S.sum.students || []).filter(function (x) { return String(x.userId) === String(uid); })[0]; return s ? stuLabel(s) : uid; } catch (e) { return uid; } }
  function recPreviewHtml(rows) {
    var h = '<div style="margin-top:8px;border:2px solid #a855f7;border-radius:10px;padding:8px;background:#faf5ff">' +
      '<b style="font-size:13px">📊 評価の記録（先生だけ）… 確かめてから保存</b><span style="font-size:11px;color:#64748b;margin-left:6px">A・B・C が入っている行は「成績」（通知表・分析が読む表）へ、入っていない行は「記録」へ。分析タブの取り込みと同じ決まりです。</span>' +
      '<div style="overflow-x:auto"><table style="border-collapse:collapse;font-size:11.5px;margin-top:4px;width:100%"><tr style="background:#ede9fe">' +
      ['保存', '子ども', '写真', '題', '教科', '知技', '思判表', '主体', '先生の印', '行き先', '根拠（評価コメント）'].map(function (x) { return '<th style="border:1px solid #c4b5fd;padding:2px 4px;white-space:nowrap">' + x + '</th>'; }).join('') + '</tr>';
    rows.forEach(function (r, i) {
      var d = recDest(r), cm = String(r.evalComment || '').replace(/\s+/g, ' ');
      h += '<tr><td style="border:1px solid #ddd;text-align:center"><input type="checkbox" class="pfRecOk" data-i="' + i + '" checked></td>' +
        '<td style="border:1px solid #ddd;padding:2px 4px;white-space:nowrap">' + esc(stuName(r.userId)) + '</td>' +
        '<td style="border:1px solid #ddd;padding:2px 4px;white-space:nowrap">' + esc(r.no) + '</td>' +
        '<td style="border:1px solid #ddd;padding:2px 4px">' + esc(r.title) + '</td>' +
        '<td style="border:1px solid #ddd;padding:2px 4px;white-space:nowrap">' + esc(r.subject) + '</td>' +
        ['k', 't', 'a'].map(function (k) { return '<td style="border:1px solid #ddd;text-align:center;font-weight:bold">' + esc(r[k] || '－') + '</td>'; }).join('') +
        '<td style="border:1px solid #ddd;text-align:center">' + esc(r.evalRank || '') + '</td>' +
        '<td style="border:1px solid #ddd;padding:2px 4px;white-space:nowrap">' + (d === 'score' ? '成績' : '記録') + '</td>' +
        '<td style="border:1px solid #ddd;padding:2px 4px;min-width:240px">' + esc(cm.length > 140 ? cm.slice(0, 139) + '…' : cm) + '</td></tr>';
    });
    return h + '</table></div><div style="margin-top:6px">' + btn('💾 チェックした評価を保存', 'PF._recSave()', '#7c3aed') + '<span id="pfRecSt" style="font-size:12px;font-weight:bold;color:#6d28d9;margin-left:4px"></span></div></div>';
  }
  async function saveRec(rows) {
    var recs = [], groups = {}, order = [], out = { record: 0, score: 0 };
    rows.forEach(function (r) {
      if (recDest(r) === 'record') { recs.push({ userId: r.userId, title: r.title, body: r.body, reflection: r.reflection, evalRank: r.evalRank, evalComment: r.evalComment, subject: r.subject, unit: r.unit, day: r.day }); return; }
      var key = [r.title, r.day, r.subject].join('|');   // 同じ成果物（題・日・教科）ごとに1つの「成績」にまとめる
      if (!groups[key]) { groups[key] = { testName: r.title, testDate: r.day, subject: r.subject, rows: [] }; order.push(key); }
      groups[key].rows.push({ userId: r.userId, score: null, evalRank: r.evalRank || '', evalKnowledge: r.k, evalThinking: r.t, evalAttitude: r.a, comment: r.evalComment });
    });
    for (var i = 0; i < order.length; i++) {
      var g = groups[order[i]];
      var d = await postJ('/api/teacher/test-scores/save', { classId: S.classId, testName: g.testName, testDate: g.testDate, subject: g.subject, maxScore: 100, rows: g.rows });
      if (!d || !d.ok) throw new Error('成績を保存できませんでした' + (d && d.error ? '（' + d.error + '）' : ''));
      out.score += d.saved || 0;
    }
    if (recs.length) {
      var d2 = await postJ('/api/teacher/records/save', { classId: S.classId, rows: recs });
      if (!d2 || !d2.ok) throw new Error('記録を保存できませんでした' + (d2 && d2.error ? '（' + d2.error + '）' : ''));
      out.record += d2.saved || 0;
    }
    return out;
  }
  async function recSave() {
    var st = $('pfRecSt'), rows = S.recRows || [], pick = [];
    var cbs = document.querySelectorAll('.pfRecOk');
    for (var i = 0; i < cbs.length; i++) if (cbs[i].checked) pick.push(rows[Number(cbs[i].getAttribute('data-i'))]);
    if (!pick.length) { st.textContent = '保存する行に チェックを入れてください'; return; }
    st.textContent = '保存中…';
    try {
      var o = await saveRec(pick);
      st.textContent = '✓ 成績に ' + o.score + '件・記録に ' + o.record + '件 保存しました（同じものは 二重に入りません）';
      S.recRows = null;
    } catch (e) { st.textContent = String(e && e.message || e); }
  }
  async function aiImport() {
    var st = $('pfAiImpSt'), ta = $('pfAiPaste');
    var raw = ta ? ta.value : '';
    S.aiRaw = raw;
    if (!raw.trim()) { st.textContent = 'AIの返事を貼り付けてください'; return; }
    if (typeof window.taiImport !== 'function') { st.textContent = 'この画面では取り込めません（今日のひと往復が読み込まれていません）'; return; }
    if (!/\[\s*WORK(MEMO|REC)?\s*[:：]/i.test(raw)) { st.textContent = '成果物の目印（=== [WORK:…] === など）が見つかりません'; return; }
    var _scMiss = '', _fx = $('pfScFixBox');   /* SCANPROMPT_V1 番号・名前 → 名簿の 子 */
    var _scm = resolveScan(raw);
    if (_scm.used) {
      if (_scm.unresolved.length) { S.scanRaw = raw; if (_fx) _fx.innerHTML = scanFixHtml(_scm.unresolved); st.textContent = '⚠ だれか 決められなかった 子が ' + _scm.unresolved.length + '人 います。下で えらんでください'; return; }
      if (_fx) _fx.innerHTML = '';
      raw = _scm.raw; S.scanFix = null;
      if (_scm.notes.length) _scMiss = '／番号と 名前が くいちがった 子は 名前で 決めました：' + _scm.notes.join('、');
    }
    /* NOPHOTO_V1 AIが 写真を 見られていない 返事（PDF・写真の 添付わすれ）は 取り込まない。前のメモから 想像で 書いた文が 子どもに 届いてしまうため */
    var _pre = raw.split(/===\s*\[/)[0];   // 目印より前の まえおき だけを 見る（本文の「この写真は 字が 読めません」などで 止めない）
    var noPh = /(写真|画像|PDF|ＰＤＦ)[^\n。]{0,12}(添付されていない|添付がない|見え(ない|ません)|開け(ない|ません)|読み込め(ない|ません)|確認できない|確認できません)/.test(_pre);
    /* 目印の 中身が ほとんど「写真が見えません」だけの 返事も 同じ（プロンプトの きまりどおりに AIが 答えたとき） */
    var _bodies = raw.split(/===\s*\[[^\]]*\]\s*[^\n]*===/).slice(1).map(function (b) { return b.replace(/\s+/g, ''); }).filter(Boolean);
    var _nos = _bodies.filter(function (b) { return /^写真が見えません。?$/.test(b); }).length;
    if (_bodies.length && _nos * 2 >= _bodies.length) noPh = true;
    if (noPh) {
      st.textContent = '⚠ この返事は、AIが 写真を 見られていません（「写真が添付されていない」と 書いてあります）。取り込みませんでした。AIに ① のプロンプトと いっしょに ②’ の PDF（または ② の 写真）を 添付して、もう一度 送ってください。';
      return;
    }
    st.textContent = '読み取り中…';
    /* WORKREC_V1 評価の記録（先生だけ）は ここで保存。のこり（📓ひとこと・メモ）は これまでどおり ひと往復の下書きへ */
    var sp = splitRec(raw), recMsg = '', box = $('pfRecPrev');
    if (sp.rows.length) {
      S.recRows = fillFromPhoto(sp.rows);
      if (box) box.innerHTML = recPreviewHtml(S.recRows);
      recMsg = '📊 評価 ' + S.recRows.length + '件は 下の表で 確かめてから保存してね（先生だけ）';
    } else if (box) box.innerHTML = '';
    if (_scMiss) recMsg = (recMsg ? recMsg : '') + _scMiss;
    var last = '';
    if (/\[\s*WORK(MEMO)?\s*[:：]/i.test(sp.rest)) {
      var _wt = '';   /* SHINBUN_WORKS_V1 どの 課題か（新聞の「まだ とどいていない」を 課題ごとに 見るため） */
      try {
        if (_scm.used && S.scan) _wt = 'wt|' + String(S.scan.subj || '').replace(/\|/g, '') + '|' + String(S.scan.title || '').replace(/\|/g, '').slice(0, 30);
        else { var _sj = String((($('pfAiSubj') || {}).value) || ''); if (!_sj && S.ai && S.ai.entries) { var _ss = {}; S.ai.entries.forEach(function (e) { if (e.it && e.it.subj) _ss[e.it.subj] = 1; }); var _k = Object.keys(_ss); if (_k.length === 1) _sj = _k[0]; } if (_sj && _sj !== '家庭学習') _wt = 'wt|' + _sj + '|'; }
      } catch (e) {}
      await window.taiImport({ append: true, raw: sp.rest, classId: S.classId, workTag: _wt, say: function (m) { last = String(m || ''); st.textContent = last + (recMsg ? '／' + recMsg : ''); } });
    } else { last = '✓'; st.textContent = recMsg || '取り込むものがありませんでした'; }
    if (/^✓/.test(last)) { if (ta) ta.value = ''; S.aiRaw = ''; var go = $('pfAiGo'); if (go && /WORK(MEMO)?\s*[:：]/i.test(sp.rest)) go.style.display = 'inline'; }
  }
  function aiGo() {
    var o = $('pfOverlay'); if (o) o.style.display = 'none'; document.body.style.overflow = '';
    try { var cf = $('analyticsClassFilter'); if (cf && cf.querySelector('option[value="' + S.classId + '"]')) cf.value = S.classId; } catch (e) {}
    try { if (typeof window.switchTab === 'function') window.switchTab('analytics'); } catch (e) {}
    try { if (typeof window.taiLoadDrafts === 'function') window.taiLoadDrafts(); } catch (e) {}
    setTimeout(function () { try { var b = $('taiDraftList'); if (b && b.scrollIntoView) b.scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch (e) {} }, 300);
  }

  // ── 点数・評価・比べることばも 🟡 で知らせる（今日のひと往復の NG 語に足す。自動では消さない） ──
  try {
    var NGP = ['点数', '得点', '満点', '何点', '点やった', '点だった', '点でした', '点とれ', '点取れ', 'パーセント', '％', '◎', '△', '評価', 'Aランク',
      '下手', 'へた', '汚い', 'きたない', '読みにくい', '雑やな', '雑だ', 'ざつ', '上手じゃない', '上手やない', 'ていねいじゃない', 'ていねいやない', 'ほかの子', '友だちより', 'クラスで一番', 'いちばん上手'];
    var _ngw = window.TAI_NG_WORDS;
    if (_ngw && _ngw.push) NGP.forEach(function (w) { if (_ngw.indexOf(w) < 0) _ngw.push(w); });
  } catch (e) {}

  // ── 📓 紙のカルテ：うらの「🎯 来週の めあて」の前に「📓 ノート・作品から」を入れる ──
  //    MICHI_V1（karte-michi.js）が作りかえたあとの HTML に足す。michi が入ったのを待ってから外側に包む。
  var _work = {}, _workAt = 0;
  async function loadWork(force) {
    if (!force && Date.now() - _workAt < 60000) return;
    _workAt = Date.now();
    var d = await getJ('/api/teacher/portfolio/work-notes');
    if (d && d.ok) _work = d.byUser || {};
  }
  // ── 📓 SHINBUN_WORKS_V1 この号の 成果物（先生が 公開した 📓ひとこと ぜんぶ）と「先生が まってるもの」──
  var _iws = {}, _iwsAt = {};
  async function loadIssueWorks(classId, ws, force) {
    if (!classId) return;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(ws || ''))) ws = issueWsDefault();
    var k = classId + '|' + ws;
    if (!force && _iwsAt[k] && Date.now() - _iwsAt[k] < 60000) return;
    _iwsAt[k] = Date.now();
    var d = await getJ('/api/teacher/portfolio/issue-works?classId=' + encodeURIComponent(classId) + '&ws=' + encodeURIComponent(ws));
    if (d && d.ok) _iws[ws] = d.byUser || {};
  }
  function cutW(t, n) { t = String(t || '').replace(/\s+/g, ' ').trim(); if (t.length <= n) return t; var c = t.slice(0, n); var k = Math.max(c.lastIndexOf('！'), c.lastIndexOf('。'), c.lastIndexOf('？')); return (k >= n * 0.55 ? c.slice(0, k + 1) : c.slice(0, n - 1) + '…'); }
  function waitLabel(m) { return m.title ? m.title : ((m.subj || '') + (m.topic ? '（' + m.topic + '）' : '') + (m.subj || m.topic ? 'の ' : '') + 'ワークシート'); }
  function worksHtml(iw) {
    var all = (iw && iw.works) || [], ms = (iw && iw.missing) || [], h = '';
    /* 1つの 課題から 1つ。のせきれないときは 教科が かたよらないように えらぶ（新しい 課題から） */
    var seenB = {}, uniq = []; all.forEach(function (w) { var kb = w.b + '|' + (w.subj || ''); if (!seenB[kb]) { seenB[kb] = 1; uniq.push(w); } });   /* SUBJ_FIX_V1 1つの 取りこみに 教科が まざっていたら 教科ごとに 1つ */
    var bySj = {}, sjs = []; uniq.slice().reverse().forEach(function (w) { var k = w.subj || '?'; if (!bySj[k]) { bySj[k] = []; sjs.push(k); } bySj[k].push(w); });
    var ws2 = [], more = 0; for (var r = 0; ws2.length < uniq.length; r++) { var got = false; sjs.forEach(function (k) { if (bySj[k][r]) { ws2.push(bySj[k][r]); got = true; } }); if (!got) break; }
    if (ws2.length > 3) { more = ws2.length - 3; ws2 = ws2.slice(0, 3); }
    ws2.sort(function (x, y) { return uniq.indexOf(x) - uniq.indexOf(y); });
    if (ws2.length) {
      var per = ws2.length === 1 ? 200 : ws2.length === 2 ? 120 : 82;
      ws2.forEach(function (w) { h += '<div class="pf-wk" style="margin:2px 0"><b>［' + esc(w.title || w.subj || '成果物') + '］</b>' + esc(cutW(w.text, per)) + '</div>'; });
      if (more) h += '<div class="pf-wk" style="font-size:.9em">ほかにも ' + more + 'つ、先生に とどいているよ。</div>';
    }
    if (ms.length) {
      var labs = []; ms.forEach(function (m) { var l = waitLabel(m) + (m.blank ? 'の つづき' : ''); if (labs.indexOf(l) < 0) labs.push(l); });
      h += '<div class="pf-wait" style="margin-top:3px;padding:2px 4px;border:1px dashed #94a3b8;border-radius:4px">📮 先生が まってるもの：' + esc(labs.slice(0, 3).join('・')) + '。できたら 出してな、楽しみに まってるで！</div>';
    }
    return h;
  }
  // ── 📸 SHINBUN_PHOTO_V1 新聞の「写真で見る」：その子の いちばん新しい成果物の写真（3週間以内・1まい）──
  //    印刷の窓で 読みこみが まにあわないことがないよう、小さい版（長辺360px）を 前もって data: にしておく。
  //    先生の画面で その子を ひらいたとき／全員ぶんを 印刷する前に 読む。写真は 子どもの画面には 出さない（先生の印刷だけ）。
  var _photo = {}, _photoTried = {};
  function blobToData(b) { return new Promise(function (res) { var r = new FileReader(); r.onload = function () { res(String(r.result || '')); }; r.onerror = function () { res(''); }; r.readAsDataURL(b); }); }
  /* SHINBUN_FIX32_V1 写真は「その号の 期間（月〜金）」の ものだけ。前の週の 写真（10/26・10/27 など）が のっていた。
     ws（号の 月曜）が わからないときは「先週の 月曜」。期間の 中で いちばん 新しい 1まいを 使う */
  function issueWsDefault() { var t = Date.now() + 9 * 3600000, wd = (new Date(t).getUTCDay() + 6) % 7; return new Date(t - (wd + 7) * 86400000).toISOString().slice(0, 10); }
  function addDays(ymd, n) { return new Date(Date.parse(ymd + 'T00:00:00Z') + n * 86400000).toISOString().slice(0, 10); }
  async function loadPhotos(classId, uids, ws) {
    if (!classId) return;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(ws || ''))) ws = issueWsDefault();
    var from = ws, to = addDays(ws, 4);
    var d = await getJ('/api/teacher/portfolio/range?classId=' + encodeURIComponent(classId) + '&from=' + from + '&to=' + to + (uids && uids.length ? '&userIds=' + encodeURIComponent(uids.join(',')) : ''));
    if (!d || !d.ok) return;
    var latest = {};
    (d.items || []).forEach(function (it) { if (!Number(it.hasThumb)) return; var tk = String(it.takenOn || ''); if (tk && (tk < from || tk > to)) return; latest[String(it.userId)] = it; });   // 古い順に来るので 最後が いちばん新しい
    var us = Object.keys(latest);
    for (var i = 0; i < us.length; i++) {
      var it = latest[us[i]];
      if (_photo[us[i]] && _photo[us[i]].id === it.id) continue;
      try {
        var r = await fetch(img(it.id, true), { credentials: 'include' });
        if (!r.ok) continue;
        var du = await blobToData(await r.blob());
        if (/^data:image\//.test(du)) _photo[us[i]] = { id: it.id, src: du, takenOn: it.takenOn || '', subj: it.subj || '', hw: it.src === 'hw' };
      } catch (e) {}
    }
  }
  function watchPhoto() {   // 先生が 子どもを ひらいたら、その子の写真を 読んでおく
    try {
      var fd = window._faData || {}, uid = String((fd.student && fd.student.id) || ''), cid = String(fd.classId || '');
      if (!uid || !cid || _photoTried[uid]) return;
      _photoTried[uid] = Date.now();
      loadPhotos(cid, [uid], (fd.issue && fd.issue.ws) || (fd.aiCommentMeta && fd.aiCommentMeta.weekStart) || '');
      loadIssueWorks(cid, (fd.issue && fd.issue.ws) || (fd.aiCommentMeta && fd.aiCommentMeta.weekStart) || '');   /* SHINBUN_WORKS_V1 */
    } catch (e) {}
  }
  function photoHtml(p) {
    if (!p || !p.src) return '';
    var cap = jaDate(p.takenOn) + (p.subj ? '・' + p.subj : (p.hw ? '・家庭学習' : ''));
    return '<figure class="pf-ph"><img src="' + p.src + '" alt="成果物の写真"><figcaption>' + esc(cap) + '</figcaption></figure>';
  }
  function karteWithWork(html) {
    try {
      var fd = window._faData || {};
      var uid = String((fd.student && fd.student.id) || fd.studentId || '');
      var w = uid && _work[uid];
      if (html.indexOf('<!--PF_WORK-->') >= 0) {   /* SHINBUN_V1／SHINBUN_PHOTO_V1 新聞：2面の決まった場所に 写真と ことば */
        /* SHINBUN_FRESH_V1 新聞の週の その前の週より 古い 写真・ひとことは のせない */
        /* SHINBUN_FIX32_V1 写真・ひとことは この号の 期間（月〜金）の ものだけ */
        var ws0 = String((fd.issue && fd.issue.ws) || (fd.aiCommentMeta && fd.aiCommentMeta.weekStart) || (fd.lastWeek && fd.lastWeek.from) || ''), lo0 = '', hi0 = '';
        if (/^\d{4}-\d{2}-\d{2}$/.test(ws0)) { lo0 = ws0; hi0 = addDays(ws0, 4); }
        var pp = uid && _photo[uid]; if (pp && lo0 && (String(pp.takenOn || '') < lo0 || String(pp.takenOn || '') > hi0)) pp = null;
        if (w && lo0 && w.at && String(w.at).slice(0, 10) < lo0) w = null;   // 成果物への ひとこと（先生が 公開した日）は この号の 月曜より 前の ものは のせない（号を 作るまでに 公開した ものは のせる：成果物を 多めに 取り上げる・先生の 指示 2026-11-09）
        var ph = photoHtml(pp), tx = (w && w.text) ? String(w.text).replace(/\s+/g, ' ') : '';
        if (tx.length > 200) tx = tx.slice(0, 199) + '…';
        var iw = (lo0 && _iws[lo0]) ? (_iws[lo0][uid] || { works: [], missing: [] }) : null;   /* SHINBUN_WORKS_V1 読めていれば この号の 成果物 ぜんぶ */
        if (iw) {
          var wh = worksHtml(iw);
          if (!ph && !wh) return html.replace('<!--PF_WORK-->', '');
          return html.replace('<!--PF_WORK-->', '<div class="sec"><h2>' + ((iw.works || []).length ? '📓 この号の 成果物' : (ph ? '📸 写真で見る 成果物' : '📓 成果物')) + '</h2>' + ph + wh + '</div>');
        }
        if (!ph && !tx) return html.replace('<!--PF_WORK-->', '');
        return html.replace('<!--PF_WORK-->', '<div class="sec"><h2>' + (tx ? '📓 ノート・作品から' : '📸 写真で見る 成果物') + '</h2>' + ph + (tx ? '<div>' + esc(tx) + '</div>' : '') + '</div>');
      }
      if (!w || !w.text) return html;
      var t = String(w.text).replace(/\s+/g, ' ');
      if (t.length > 200) t = t.slice(0, 199) + '…';
      var sec = '<div class="sec" style="border-color:#bae6fd;background:#f0f9ff"><h2>📓 ノート・作品から</h2><div style="font-size:12.5px;color:#334155">' + esc(t) + '</div></div>';
      var anchors = ['<div class="sec" style="border-color:#fcd34d"><h2>🎯', '<div class="foot">', '</body>'];
      for (var i = 0; i < anchors.length; i++) { var k = html.indexOf(anchors[i]); if (k >= 0) return html.slice(0, k) + sec + html.slice(k); }
      return html + sec;
    } catch (e) { return html; }
  }
  function installKarte(force) {
    var cur = window._buildKarteHtml;
    if (typeof cur !== 'function' || cur.__pfwork) return !!(cur && cur.__pfwork);
    if (!cur.__michi && !force) return false;   // michi が先
    var wrapped = function () { return karteWithWork(cur.apply(this, arguments)); };
    wrapped.__pfwork = true; wrapped.__michi = true; wrapped.__orig = cur;
    window._buildKarteHtml = wrapped;
    var oa = window.downloadAllKartes;
    if (typeof oa === 'function' && !oa.__pfwork) {
      var wa = async function () {
        try { await loadWork(true); } catch (e) {}
        try { var cf = $('analyticsClassFilter'); var cid = (cf && cf.value) || String((window._faData || {}).classId || ''); var fd0 = window._faData || {}; await loadPhotos(cid, null, (fd0.issue && fd0.issue.ws) || (fd0.aiCommentMeta && fd0.aiCommentMeta.weekStart) || ''); } catch (e) {}   /* SHINBUN_PHOTO_V1 */
        try { var cf2 = $('analyticsClassFilter'); var cid2 = (cf2 && cf2.value) || String((window._faData || {}).classId || ''); var fd2 = window._faData || {}; await loadIssueWorks(cid2, (fd2.issue && fd2.issue.ws) || (fd2.aiCommentMeta && fd2.aiCommentMeta.weekStart) || '', true); } catch (e) {}   /* SHINBUN_WORKS_V1 */
        return oa.apply(this, arguments);
      };
      wa.__pfwork = true; wa.__michi = true; window.downloadAllKartes = wa;
    }
    return true;
  }
  (function bootKarte() {
    var tries = 0;
    var tm = setInterval(function () { tries++; if (installKarte(tries >= 40) || tries >= 45) clearInterval(tm); }, 1000);
    setTimeout(function () { loadWork(true); }, 1500);
    setInterval(watchPhoto, 2000);   /* SHINBUN_PHOTO_V1 */
  })();
  try { window.__PF_KARTE = { karteWithWork: karteWithWork, setWork: function (m) { _work = m || {}; }, setPhoto: function (m) { _photo = m || {}; }, setIssueWorks: function (ws, m) { _iws[ws] = m || {}; }, loadIssueWorks: loadIssueWorks, loadPhotos: loadPhotos, install: installKarte }; } catch (e) {}

  // ═════════ 📄 SCANPDF_V1 コピー機で スキャンした PDF（クラス分）を 1ページずつ 写真にして 子どもに 割りあてる ═════════
  //  ・PDF を 読むのは この端末（pdf.js）。サーバーには 1ページずつ JPEG で 送る（ふつうの 写真と 同じ 入り口）。
  //  ・ならびは 名簿（出席番号）順に「1人 N ページ」で 自動で 割りあて、先生が 名前らんの 拡大を 見て なおせる。
  //  ・外部AIに 名前を 渡さないため、入れる ときに 右上の 名前らんを 白く ぬれる（ふつうは オン）。
  var PDFJS = 'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/';
  var P = null;   // { pages:[{cv, url, nameUrl}], per, start, mask }
  function loadPdfJs() {
    if (window.pdfjsLib) return Promise.resolve(window.pdfjsLib);
    return new Promise(function (res, rej) {
      var sc = document.createElement('script'); sc.src = PDFJS + 'pdf.min.js';
      sc.onload = function () { try { window.pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS + 'pdf.worker.min.js'; res(window.pdfjsLib); } catch (e) { rej(e); } };
      sc.onerror = function () { rej(new Error('PDFを読む道具を読みこめませんでした（ネットにつながっているか 確かめてください）')); };
      document.head.appendChild(sc);
    });
  }
  var MASK = { y: 0, h: 0.075, x: 0.46, w: 0.54 };   // 右上（「6年 組 番 氏名」の らん）
  var NAMEVIEW = { y: 0.012, h: 0.05, x: 0.55, w: 0.34 };   // 先生が 見て たしかめる ための 拡大（紙には 入れない）
  function cropUrl(cv, r, outW) {
    var sx = Math.round(cv.width * r.x), sy = Math.round(cv.height * r.y), sw = Math.round(cv.width * r.w), sh = Math.round(cv.height * r.h);
    var c2 = document.createElement('canvas'); c2.width = outW; c2.height = Math.max(1, Math.round(outW * sh / sw));
    c2.getContext('2d').drawImage(cv, sx, sy, sw, sh, 0, 0, c2.width, c2.height);
    return c2.toDataURL('image/jpeg', 0.7);
  }
  async function pdfOpen(file) {
    var st = $('pfAddSt'), box = $('pfPdfBox');
    try {
      st.textContent = 'PDFを ひらいています…';
      var lib = await loadPdfJs();
      var doc = await lib.getDocument({ data: new Uint8Array(await file.arrayBuffer()) }).promise;
      if (doc.numPages > 120) throw new Error('ページが ' + doc.numPages + 'ページ あります。120ページまでに 分けてください');
      var pages = [];
      for (var i = 1; i <= doc.numPages; i++) {
        st.textContent = '📄 ' + i + '/' + doc.numPages + 'ページ 読みこみ中…';
        var pg = await doc.getPage(i), vp0 = pg.getViewport({ scale: 1 });
        var sc = 1700 / Math.max(vp0.width, vp0.height), vp = pg.getViewport({ scale: sc });
        var cv = document.createElement('canvas'); cv.width = Math.round(vp.width); cv.height = Math.round(vp.height);
        var g = cv.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, cv.width, cv.height);
        await pg.render({ canvasContext: g, viewport: vp }).promise;
        var th = document.createElement('canvas'); th.width = 150; th.height = Math.round(150 * cv.height / cv.width);
        th.getContext('2d').drawImage(cv, 0, 0, th.width, th.height);
        pages.push({ cv: cv, url: th.toDataURL('image/jpeg', 0.6), nameUrl: cropUrl(cv, NAMEVIEW, 320) });
      }
      P = { pages: pages, per: pages.length >= 2 && pages.length % 2 === 0 ? 2 : 1, start: 0, mask: true, name: file.name };
      st.textContent = '';
      pdfRender();
      try { box.scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch (e) {}
    } catch (e) { st.textContent = '⚠ ' + String(e && e.message || e); }
  }
  function pdfAssign() {
    var studs = (S.sum && S.sum.students) || [];
    P.pages.forEach(function (p, i) { var k = P.start + Math.floor(i / P.per); p.uid = studs[k] ? studs[k].userId : ''; });
  }
  function pdfRender() {
    var box = $('pfPdfBox'); if (!box || !P) return;
    var studs = (S.sum && S.sum.students) || [];
    if (P.pages[0] && P.pages[0].uid === undefined) pdfAssign();
    var opt = function (sel) { return '<option value="">（入れない）</option>' + studs.map(function (s, i) { return '<option value="' + esc(s.userId) + '"' + (s.userId === sel ? ' selected' : '') + '>' + esc(stuLabel(s)) + '</option>'; }).join(''); };
    var n = P.pages.filter(function (p) { return p.uid; }).length, kids = {};
    P.pages.forEach(function (p) { if (p.uid) kids[p.uid] = 1; });
    var h = '<div style="margin-top:8px;border:2px solid #0f766e;border-radius:10px;padding:8px;background:#f0fdfa">' +
      '<b>📄 ' + esc(P.name) + '（' + P.pages.length + 'ページ）を 子どもに 割りあてる</b>' +
      '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:6px;font-size:12px">' +
      '1人 <select id="pfPdfPer" style="border:1px solid #cbd5e1;border-radius:6px;padding:3px">' + [1, 2, 3, 4].map(function (k) { return '<option' + (k === P.per ? ' selected' : '') + '>' + k + '</option>'; }).join('') + '</select> ページずつ、' +
      'はじめの子 <select id="pfPdfStart" style="border:1px solid #cbd5e1;border-radius:6px;padding:3px">' + studs.map(function (s, i) { return '<option value="' + i + '"' + (i === P.start ? ' selected' : '') + '>' + esc(stuLabel(s)) + '</option>'; }).join('') + '</select> から 名簿順' +
      '<label><input type="checkbox" id="pfPdfMask"' + (P.mask ? ' checked' : '') + '> 右上の 名前らんを 白く ぬって 入れる（AIに 名前を 渡さない）</label></div>' +
      '<div style="font-size:11px;color:#0f766e;margin-top:3px">下の 名前らんの 拡大を 見て、ちがう子は えらびなおしてください。白紙や いらない ページは「（入れない）」に。</div>' +
      '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:6px;margin-top:6px">' +
      P.pages.map(function (p, i) {
        return '<div style="background:#fff;border:1px solid ' + (p.uid ? '#99f6e4' : '#e2e8f0') + ';border-radius:8px;padding:4px;font-size:11px">' +
          '<b>p.' + (i + 1) + '</b><img src="' + p.nameUrl + '" style="display:block;width:100%;border:1px solid #fca5a5;margin:2px 0" title="名前らん（先生だけ）">' +
          '<img src="' + p.url + '" style="display:block;width:70px;float:right;margin-left:4px;border:1px solid #e2e8f0">' +
          '<select data-pg="' + i + '" class="pfPdfStu" style="width:100%;border:1px solid #cbd5e1;border-radius:6px;padding:2px;font-size:11px">' + opt(p.uid) + '</select><div style="clear:both"></div></div>';
      }).join('') + '</div>' +
      '<div style="margin-top:8px">' + btn('📤 この割りあてで 入れる（' + Object.keys(kids).length + '人・' + n + 'まい）', 'PF._pdfGo()', '#0f766e') + btn('やめる', 'PF._pdfX()', '#94a3b8') +
      '<span id="pfPdfSt" style="font-size:12px;font-weight:bold;color:#0f766e;margin-left:4px"></span></div></div>';
    box.innerHTML = h;
    $('pfPdfPer').onchange = function () { P.per = Number(this.value) || 1; pdfAssign(); pdfRender(); };
    $('pfPdfStart').onchange = function () { P.start = Number(this.value) || 0; pdfAssign(); pdfRender(); };
    $('pfPdfMask').onchange = function () { P.mask = this.checked; };
    var ss = box.querySelectorAll('.pfPdfStu');
    for (var i = 0; i < ss.length; i++) ss[i].onchange = function () {
      var k = Number(this.getAttribute('data-pg')), g0 = Math.floor(k / P.per) * P.per, v = this.value;
      for (var j = g0; j < Math.min(P.pages.length, g0 + P.per); j++) P.pages[j].uid = v;   // 同じ子の ページ（1人 N ページの くみ）は いっしょに かえる
      pdfRender();
    };
  }
  async function pdfGo() {
    if (!P || S.busy) return;
    var st = $('pfPdfSt'), todo = P.pages.filter(function (p) { return p.uid; });
    if (!todo.length) { st.textContent = '入れる ページが ありません'; return; }
    S.busy = true;
    var date = ($('pfAddDate') || {}).value || jstToday(), subj = ($('pfAddSubj') || {}).value || '', memo = ($('pfAddMemo') || {}).value || '';
    var ok = 0, ng = 0, kids = {}, seq = {};
    for (var i = 0; i < todo.length; i++) {
      var p = todo[i];
      st.textContent = '📤 ' + (i + 1) + '/' + todo.length + 'まい 送っています…';
      try {
        var cv = document.createElement('canvas'); cv.width = p.cv.width; cv.height = p.cv.height;
        var g = cv.getContext('2d'); g.drawImage(p.cv, 0, 0);
        if (P.mask) { g.fillStyle = '#fff'; g.fillRect(Math.round(cv.width * MASK.x), Math.round(cv.height * MASK.y), Math.round(cv.width * MASK.w), Math.round(cv.height * MASK.h)); }
        var blob = await new Promise(function (res) { cv.toBlob(res, 'image/jpeg', 0.85); });
        var b = await makeBoth(blob);
        seq[p.uid] = (seq[p.uid] || 0) + 1;
        var r = await upload({ userId: p.uid, takenOn: date, subj: subj, memo: (memo ? memo + '／' : '') + 'スキャン ' + seq[p.uid] + 'まい目', src: 'teacher' }, b.big, b.th);
        if (r && r.ok) { ok++; kids[p.uid] = 1; } else { ng++; if (r && r.error === 'store_not_ready') { st.textContent = errJa(r); break; } }
      } catch (e) { ng++; }
    }
    S.busy = false;
    var uids = Object.keys(kids);
    P = null;
    await loadSummary();
    // 🤖 の らんを この子たち・この日に そろえておく（すぐ ① ②’ へ）
    try {
      var cbs = document.querySelectorAll('.pfAiStu'); for (var j = 0; j < cbs.length; j++) cbs[j].checked = uids.indexOf(cbs[j].value) >= 0;
      if ($('pfAiFrom')) $('pfAiFrom').value = date; if ($('pfAiTo')) $('pfAiTo').value = date;
      if (subj && $('pfAiSubj')) $('pfAiSubj').value = subj;
      $('pfAddSt').textContent = '✓ ' + uids.length + '人に ' + ok + 'まい 入れました' + (ng ? '（' + ng + 'まい できませんでした）' : '') + '。下の 🤖 は この子たち・この日に そろえました → ① と ②’ へ';
      var ap = $('pfAiSt'); if (ap) ap.scrollIntoView({ behavior: 'smooth', block: 'center' });
    } catch (e) {}
  }

  // ═════════ 📋 WORKS_TABLE_V1 取り込んだ 課題の 提出一覧 ═════════
  var WT = null;
  async function wtLoad() {
    var st = $('pfWtSt'), f = ($('pfWtFrom') || {}).value, t = ($('pfWtTo') || {}).value;
    if (!S.classId) return;
    if (st) st.textContent = '読みこみ中…';
    var d = await getJ('/api/teacher/portfolio/works-table?classId=' + encodeURIComponent(S.classId) + '&from=' + encodeURIComponent(f || '') + '&to=' + encodeURIComponent(t || ''));
    if (!d || !d.ok) { if (st) st.textContent = '読みこめませんでした' + (d && d.error === 'too_long' ? '（期間は120日まで）' : ''); return; }
    WT = d; if (st) st.textContent = ''; wtDraw();
  }
  // おくれて出した子だけの 取り込み（前に 同じ 題の 課題が ある）は 列に しない（その子は 前の 列で 🕒）
  function wtBatches() {
    var all = (WT && WT.batches) || [];
    return all.filter(function (b, i) { return b.classWide || !all.slice(0, i).some(function (a) { return a.classWide && a.label === b.label; }); });
  }
  function wtCells() {
    var d = WT, bs = wtBatches();
    var studs = ((S.sum && S.sum.students) || []).slice();
    return studs.map(function (s) {
      var by = (d.byUser || {})[s.userId] || {}, late = by.late || [], miss = (by.missing || []).map(function (m) { return m.b; });
      var cells = bs.map(function (b) {
        if ((b.done || []).indexOf(s.userId) >= 0) return 'ok';
        if (late.indexOf(b.id) >= 0) return 'late';
        if ((b.blank || []).indexOf(s.userId) >= 0) return 'blank';
        if (miss.indexOf(b.id) >= 0) return 'miss';
        return (b.classWide || ($('pfWtAll') && $('pfWtAll').checked)) ? 'miss' : 'na';
      });
      return { s: s, cells: cells, nMiss: cells.filter(function (c) { return c === 'miss' || c === 'blank'; }).length };
    });
  }
  var WT_MARK = { ok: ['✅', '#dcfce7', '出した'], late: ['🕒', '#fef9c3', 'おくれて出した'], blank: ['📄', '#ffedd5', '白紙・名前だけ'], miss: ['❌', '#fee2e2', 'まだ'], na: ['－', '#f8fafc', '出した子が少ない課題（取り込んでいない）'] };
  function wtLabel(b) { var dd = String(b.at || '').slice(0, 19).replace(' ', 'T') + 'Z', t = Date.parse(dd); var md = t ? new Date(t + 9 * 3600000).toISOString().slice(5, 10).replace('-', '/') : ''; return md + ' ' + (b.label || '成果物'); }
  function wtDraw() {
    var box = $('pfWtBox'); if (!box || !WT) return;
    var bs = wtBatches();
    if (!bs.length) { box.innerHTML = '<div style="font-size:12px;color:#64748b">この期間に 取り込んで公開した課題は ありません。</div>'; return; }
    var rows = wtCells(), only = $('pfWtOnly') && $('pfWtOnly').checked;
    var th = 'style="border:1px solid #cbd5e1;padding:4px;background:#eff6ff;font-size:11px;vertical-align:bottom;min-width:64px;max-width:110px"';
    var h = '<div style="overflow-x:auto;max-height:70vh;overflow-y:auto"><table style="border-collapse:collapse;font-size:12px">' +
      '<thead><tr><th style="border:1px solid #cbd5e1;padding:4px;background:#eff6ff;position:sticky;left:0;top:0;z-index:2;text-align:left">子ども</th>' +
      bs.map(function (b) { return '<th ' + th.replace('style="', 'style="position:sticky;top:0;z-index:1;') + ' title="' + esc(wtLabel(b)) + '">' + esc(wtLabel(b)) + '<div style="color:#1d4ed8;font-weight:normal">' + (b.n || 0) + '/' + (WT.rosterN || 0) + '人</div></th>'; }).join('') +
      '<th style="border:1px solid #cbd5e1;padding:4px;background:#fee2e2;position:sticky;top:0;z-index:1">まだ</th></tr></thead><tbody>';
    rows.forEach(function (r) {
      if (only && !r.nMiss) return;
      h += '<tr><td style="border:1px solid #cbd5e1;padding:4px;background:#fff;position:sticky;left:0;white-space:nowrap">' + esc((r.s.rosterNo ? r.s.rosterNo + ' ' : '') + realName(r.s)) + '</td>' +
        r.cells.map(function (c) { var m = WT_MARK[c]; return '<td title="' + m[2] + '" style="border:1px solid #cbd5e1;padding:4px;text-align:center;background:' + m[1] + '">' + m[0] + '</td>'; }).join('') +
        '<td style="border:1px solid #cbd5e1;padding:4px;text-align:center;font-weight:bold;color:' + (r.nMiss ? '#b91c1c' : '#94a3b8') + '">' + (r.nMiss || '') + '</td></tr>';
    });
    h += '</tbody></table></div>' +
      '<div style="font-size:11px;color:#475569;margin-top:4px">✅ 出した　🕒 おくれて出した　📄 白紙・名前だけ　❌ まだ　－ 出した子が少ない課題（クラスの6わり未満。上のチェックで「まだ」に数えられます）</div>' +
      '<div style="margin-top:4px">' + btn('📋 表をコピー（Excel・スプレッドシートに貼れる）', 'PF._wtCopy()', '#0f766e') + '<span id="pfWtCp" style="font-size:12px;font-weight:bold;color:#0f766e"></span></div>';
    box.innerHTML = h;
  }
  function wtCopy() {
    if (!WT) return;
    var NL = String.fromCharCode(10), TB = String.fromCharCode(9), bs = wtBatches(), only = $('pfWtOnly') && $('pfWtOnly').checked;
    var txt = { ok: '○', late: 'おくれ', blank: '白紙', miss: '×', na: '－' };
    var L = [['番号', '名前'].concat(bs.map(wtLabel)).concat(['まだ']).join(TB)];
    wtCells().forEach(function (r) { if (only && !r.nMiss) return; L.push([r.s.rosterNo || '', realName(r.s)].concat(r.cells.map(function (c) { return txt[c]; })).concat([r.nMiss || '']).join(TB)); });
    var s2 = L.join(NL), cp = $('pfWtCp');
    try { navigator.clipboard.writeText(s2).then(function () { if (cp) cp.textContent = 'コピーしました'; }, function () { if (cp) cp.textContent = 'コピーできませんでした'; }); } catch (e) { if (cp) cp.textContent = 'コピーできませんでした'; }
  }

  window.PF = {
    _wt: wtLoad, _wtDraw: wtDraw, _wtCopy: wtCopy,
    _scCopy: scCopy, _scNoSave: noSave, _scNoEd: function () { noEditor(); }, _scFix: scanFixGo, _scan: { scanPromptText: scanPromptText, resolveScan: resolveScan, whoOf: whoOf, rosterNos: rosterNos },
    _pdfGo: pdfGo, _pdfX: function () { P = null; var b = $('pfPdfBox'); if (b) b.innerHTML = ''; },
    open: open,
    _aiAll: function (on) { var cbs = document.querySelectorAll('.pfAiStu'); for (var i = 0; i < cbs.length; i++) cbs[i].checked = !!on; },
    _aiCopy: aiCopy, _aiZip: aiZip, _aiPdf: aiPdf, _aiImport: aiImport, _aiGo: aiGo,
    _recSave: recSave,
    _rec: { splitRec: splitRec, fillFromPhoto: fillFromPhoto, recPromptLines: recPromptLines, kanten: kanten, recDest: recDest, saveRec: saveRec, recPreviewHtml: recPreviewHtml },   /* WORKREC_V1 テスト用 */
    _home: function () { S.stu = null; renderHome(); },
    _stu: openStu, _tap: tap, _lc: lightClose, _save: saveItem, _del: delItem, _zip: zip,
    _cmp: function () { S.cmp = !S.cmp; S.pick = []; renderStu(); },
    _legacy: legacy, _yearEnd: yearEnd,
    _snooze: function (d) { setSettings({ snoozeDays: d }); },
    _setKeep: function (k) { setSettings({ keepMode: k }); },
    _saveSettings: function () { setSettings({ keepMode: $('pfKeep').value, autoHw: $('pfAutoHw').checked }, $('pfSetSt')); }
  };
  window.PF_OPEN = open;
})();
