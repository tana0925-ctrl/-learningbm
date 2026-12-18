// ⚾⚽ __PJ_V1__ 先生PJ「野球・サッカー人気アップ」— スカウト券・チーム・契約・図鑑（サーバ権威）
//   ・クラスごとの ON/OFF（pj_class）。はじめは OFF。OFF のクラスの子には 何も 出さない。
//   ・先生（teacher/admin）は いつでも「ためしモード」で さわれる（ためし用コイン・日を進める）。本物のコインは うごかない。
//   ・選手データは リポジトリに 平文で 置かない。public/pjd/*.bin は 暗号化してあり、鍵は D1（pj_meta.catkey）にだけ ある。
//     先生が はじめて ひらいたときに 1まいずつ ほどいて pj_players に 入れる（1回の リクエストは 小さく）。
//   ・子どもに わたすのは じぶんの 選手の データだけ。ぜんぶを まとめて 出す 道は 作らない。
//   ・きまり：スカウトは 3しゅるい（ノーマル200・ポジション別250・レア600）、1日の まい数の 上限なし、学校の日だけ。チーム30人まで。契約は 学校の日で20日。
//     かぶったら 契約が10日のびる。20日たつと 引退して 図鑑に「殿堂入り」で のこる。
// @ts-nocheck
/* eslint-disable */

type Deps = {
  coinStmt: (env: any, userId: string, delta: number) => any
  classRest: (env: any, classId: string) => Promise<any>
  isRest: (dk: string, extra: any) => boolean
  addDay: (dk: string, n: number) => string
  ownsClass: (c: any, u: any, classId: string) => Promise<any>
  weekKey: (offsetDays?: number) => string
  weekOf: (dk: string) => string
}

const PRICES = [200, 300, 400]   // （むかしの 1日の だんだん 高くなる 値段。いまは つかわない）
// 🎟 PJ_TIERS_V1 スカウトの しゅるい（2026-11-09）：ノーマル＝ポジションも わからないけど 安い／ポジション別＝少し 高いけど えらべる／レア＝高いけど ★2・★3が 出やすい
const TIERS: any = { normal: { price: 200 }, pos: { price: 250 }, rare: { price: 600, w: { 3: 25, 2: 45, 1: 30 } }, super: { price: 0 } }   // 🌟 PJ_SUPER_V1 super＝先生が おくる 券だけ（コインでは 買えない）
const TEAM_MAX = 30
const CONTRACT = 20
const DUP_EXT = 10
const PRACTICE_MAX = 3   // 練習試合は 1日 3回まで（PJ_PRACTICE3_V1）
const PRACTICE_WIN: any = { weak: 50, mid: 100, strong: 200 }   // 練習試合で 勝ったら もらえる コイン（よわい・ふつう・つよい）
const LG_PRIZE = [2000, 1000, 500]   // リーグの 1〜3位の コイン（PJ_LG_PRIZE_V1）
const LG_PRIZE_JOIN = 200            // 4位より下（参加賞）
const EXT_DAYS = 10   // 🤝 契約延長券 1まいで のびる 日数（PJ_TICKETS_V1）
const EXT_MAX = 2     // 1回の 契約で 券を つかえるのは 2回まで
const TEST_COINS = 3000

function jstToday(): string { return new Date(Date.now() + 9 * 3600 * 1000).toISOString().slice(0, 10) }
function err(c: any, s: number, e: string, extra?: any) { return c.json(Object.assign({ ok: false, error: e }, extra || {}), s) }

let _ready = false
async function ensure(env: any) {
  if (_ready) return
  const q = [
    "CREATE TABLE IF NOT EXISTS pj_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS pj_players (k TEXT PRIMARY KEY, s TEXT NOT NULL, j TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_pj_players_s ON pj_players(s)",
    "CREATE TABLE IF NOT EXISTS pj_class (class_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0, updated_at TEXT)",
    "CREATE TABLE IF NOT EXISTS pj_user (user_id TEXT PRIMARY KEY, st TEXT NOT NULL, ver INTEGER NOT NULL DEFAULT 1, updated_at TEXT)"
  ]
  for (const s of q) { try { await env.DB.prepare(s).run() } catch (_e) {} }
  _ready = true
}

async function manifest(env: any) {
  try {
    const r = await env.ASSETS.fetch(new Request('https://assets/pjd/m.json'))
    if (r && r.status === 200) return await r.json()
  } catch (_e) {}
  return null
}
async function catVer(env: any) {
  try { const r = await env.DB.prepare("SELECT v FROM pj_meta WHERE k='catver'").first(); return r ? String(r.v) : '' } catch (_e) { return '' }
}

function hexBytes(h: string) { const a = new Uint8Array(h.length / 2); for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16); return a }

async function importPart(env: any, part: number) {
  const m = await manifest(env)
  if (!m) return { ok: false, error: 'no_manifest' }
  if (!(part >= 0 && part < m.parts)) return { ok: false, error: 'part' }
  const kr = await env.DB.prepare("SELECT v FROM pj_meta WHERE k='catkey'").first()
  if (!kr) return { ok: false, error: 'no_key' }
  const res = await env.ASSETS.fetch(new Request('https://assets/pjd/p' + String(part).padStart(2, '0') + '.bin'))
  if (!res || res.status !== 200) return { ok: false, error: 'no_part' }
  const buf = new Uint8Array(await res.arrayBuffer())
  const key = await crypto.subtle.importKey('raw', hexBytes(String(kr.v)), { name: 'AES-GCM' }, false, ['decrypt'])
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
  const txt = await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).text()
  const rows = JSON.parse(txt)
  const stmts = []
  for (let i = 0; i < rows.length; i += 30) {
    const g = rows.slice(i, i + 30)
    const vals = g.map(() => '(?,?,?)').join(',')
    const args = []
    g.forEach((r) => { args.push(String(r.k), String(r.s), JSON.stringify(r.j)) })
    stmts.push(env.DB.prepare('INSERT OR REPLACE INTO pj_players (k,s,j) VALUES ' + vals).bind(...args))
  }
  await env.DB.batch(stmts)
  if (part === m.parts - 1) await env.DB.prepare("INSERT OR REPLACE INTO pj_meta (k,v) VALUES ('catver', ?)").bind(String(m.v)).run()
  return { ok: true, part, parts: m.parts, rows: rows.length }
}

// 🔄 PJ_AUTOIMPORT_V1（2026-12-07）選手データが 新しくなったら、子どもが ひらいても 1まいずつ 入れる（先生が ひらくのを またない）
async function autoImport(env: any, m: any) {
  try {
    const r: any = await env.DB.prepare("SELECT v FROM pj_meta WHERE k='catprog'").first()
    const raw = r ? String(r.v) : ''
    let pg: any = {}; try { pg = raw ? JSON.parse(raw) : {} } catch (_e) {}
    if (pg.v !== String(m.v)) pg = { v: String(m.v), next: 0, at: 0 }
    if (pg.next >= m.parts) return { prog: m.parts }
    if (pg.at && Date.now() - pg.at < 25000) return { prog: pg.next }   // ほかの 子が いま 入れている
    const claim = JSON.stringify({ v: pg.v, next: pg.next, at: Date.now() })
    const u = raw
      ? await env.DB.prepare("UPDATE pj_meta SET v=? WHERE k='catprog' AND v=?").bind(claim, raw).run()
      : await env.DB.prepare("INSERT OR IGNORE INTO pj_meta (k,v) VALUES ('catprog', ?)").bind(claim).run()
    if (!u || !u.meta || !u.meta.changes) return { prog: pg.next }
    const res: any = await importPart(env, pg.next)
    const next = res && res.ok ? pg.next + 1 : pg.next
    await env.DB.prepare("UPDATE pj_meta SET v=? WHERE k='catprog'").bind(JSON.stringify({ v: pg.v, next, at: 0 })).run()
    return { prog: next }
  } catch (_e) { return { prog: 0 } }
}

// 監督の データ（PJ_MGR_V1）。小さいので、ひつようなら その場で 入れる
let _mgOk = ''
let _catOk = '', _catAt = 0, _total = 0, _totalAt = 0
async function ensureMgr(env: any) {
  try {
    const r = await env.ASSETS.fetch(new Request('https://assets/pjd/mg.json'))
    if (!r || r.status !== 200) return
    const m = await r.json()
    if (_mgOk === m.v) return
    const cur = await env.DB.prepare("SELECT v FROM pj_meta WHERE k='mgver'").first()
    if (cur && String(cur.v) === String(m.v)) { _mgOk = m.v; return }
    const kr = await env.DB.prepare("SELECT v FROM pj_meta WHERE k='catkey'").first()
    if (!kr) return
    const res = await env.ASSETS.fetch(new Request('https://assets/pjd/mg.bin'))
    const buf = new Uint8Array(await res.arrayBuffer())
    const key = await crypto.subtle.importKey('raw', hexBytes(String(kr.v)), { name: 'AES-GCM' }, false, ['decrypt'])
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12))
    const rows = JSON.parse(await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).text())
    const stmts = []
    for (let i = 0; i < rows.length; i += 30) {
      const g = rows.slice(i, i + 30), args = []
      g.forEach((x) => { args.push(String(x.k), String(x.s), JSON.stringify(x.j)) })
      stmts.push(env.DB.prepare('INSERT OR REPLACE INTO pj_players (k,s,j) VALUES ' + g.map(() => '(?,?,?)').join(',')).bind(...args))
    }
    await env.DB.batch(stmts)
    await env.DB.prepare("INSERT OR REPLACE INTO pj_meta (k,v) VALUES ('mgver', ?)").bind(String(m.v)).run()
    _mgOk = m.v
  } catch (_e) {}
}

async function players(env: any, keys: string[]) {
  const out: any = {}
  const ks = Array.from(new Set(keys.filter(Boolean).map(String)))
  const gs: string[][] = []
  for (let i = 0; i < ks.length; i += 90) gs.push(ks.slice(i, i + 90))
  // ⚡ 何回かに 分ける ときも 同時に とりにいく
  await Promise.all(gs.map(async (g) => {
    try {
      const r = await env.DB.prepare('SELECT k, s, j FROM pj_players WHERE k IN (' + g.map(() => '?').join(',') + ')').bind(...g).all()
      for (const x of ((r && r.results) || [])) { try { out[x.k] = Object.assign({ s: x.s }, JSON.parse(String(x.j))) } catch (_e) {} }
    } catch (_e) {}
  }))
  return out
}

// ---- だれが 使うか ----
async function who(c: any, d: any) {
  const u = c.get('user')
  if (!u) return { error: 'login' }
  if (u.role === 'teacher' || u.role === 'admin') {
    // 🔥 PJ_GACHI_V1 先生の「がちモード」：本物の コイン・本物の 日づけ・1日の 回数制限で あそぶ（ためしとは べつの セーブ）。
    //    先生は 学習計画・家庭学習を 出さないので、その 2つの 条件だけは みたしている あつかい。リーグは 先生 1人＋CPU。
    // PJ_NOTEST_V1 ためしモードは なし。先生は いつも 本物の コイン（がちモード）で あそぶ
    let rc = ''
    try { const r2 = await c.env.DB.prepare('SELECT id FROM classes WHERE teacher_id=? ORDER BY created_at DESC LIMIT 1').bind(String(u.id)).first(); rc = r2 && r2.id ? String(r2.id) : '' } catch (_e) { rc = '' }
    return { u, test: false, gachi: true, teacher: true, classId: '', restCid: rc, plan: true, apw: [], sid: String(u.id) + '#g' }
  }
  if (u.role !== 'student') return { error: 'forbidden' }
  // ⚡ PJ_FAST_V1 データベースへの 行き来を 1回に まとめる（クラス・ON/OFF・承認された 週）
  let m: any = null
  try {
    m = await c.env.DB.prepare("SELECT cm.class_id AS cid, (SELECT enabled FROM pj_class WHERE class_id=cm.class_id) AS en, (SELECT group_concat(week_key) FROM student_weekly_plans WHERE user_id=cm.user_id AND plan_approved=1) AS apw FROM class_members cm WHERE cm.user_id=? LIMIT 1").bind(String(u.id)).first()
  } catch (_e) { m = null }
  if (!m || !m.cid) return { error: 'off' }   // クラスに 入っていない子には 出さない
  if (Number(m.en) !== 1) return { error: 'off' }
  // 承認された 週（契約の 日数を 数えるのに つかう：つかえない 週は 日数を へらさない＝PJ_PAUSE_CONTRACT_V1）
  const apw: string[] = String(m.apw || '').split(',').filter(Boolean)
  // 先週 か 今週、どちらかの 学習計画が 承認された子が つかえる（PJ_PLANGATE_V3）
  const plan = apw.indexOf(d.weekKey(-7)) >= 0 || apw.indexOf(d.weekKey(0)) >= 0
  return { u, test: false, classId: String(m.cid), plan, apw, sid: String(u.id) }
}

function blank() { return { ro: [], zk: {}, by: { d: '', n: 0 }, pd: null, nw: [], tc: TEST_COINS, off: 0, mg: {}, cm: {} } }

async function load(env: any, uid: string) {
  const r = await env.DB.prepare('SELECT st, ver FROM pj_user WHERE user_id=?').bind(String(uid)).first()
  if (!r) return { st: blank(), ver: 0 }
  let st = null
  try { st = JSON.parse(String(r.st)) } catch (_e) { st = null }
  st = Object.assign(blank(), st || {})
  return { st, ver: Number(r.ver) || 1 }
}
async function save(env: any, uid: string, st: any, ver: number) {
  const js = JSON.stringify(st)
  if (!ver) {
    try { await env.DB.prepare("INSERT INTO pj_user (user_id, st, ver, updated_at) VALUES (?, ?, 1, datetime('now'))").bind(String(uid), js).run(); return true } catch (_e) { return false }
  }
  const r = await env.DB.prepare("UPDATE pj_user SET st=?, ver=ver+1, updated_at=datetime('now') WHERE user_id=? AND ver=?").bind(js, String(uid), ver).run()
  return !!(r && r.meta && Number(r.meta.changes) === 1)
}

// 📋 オーダー（PJ_ORDER_V1）：野球＝スタメン9（打順・守備）＋先発2・中継ぎ3・抑え1・控え野手3／サッカー＝フォーメーション＋11人＋ベンチ5
const BB_POS = ['C', '1B', '2B', '3B', 'SS', 'LF', 'CF', 'RF', 'DH']
const SC_FORMS = ['4-4-2', '4-3-3', '4-2-3-1', '3-5-2', '3-4-2-1']
const LIM: any = { SP: 2, RP: 3, CL: 1, BN: 3, B: 5 }
function cleanOrder(st: any) {
  const have: any = {}; (st.ro || []).forEach((r: any) => { have[r.k] = 1 })
  const od = st.od || {}, out: any = {}
  const bb = od.bb || {}, used: any = {}
  const ok = (k: any, b: boolean) => typeof k === 'string' && have[k] && (k[0] === 'b') === b && !used[k] && (used[k] = 1)
  out.bb = { L: (bb.L || []).filter((x: any) => x && BB_POS.indexOf(x.p) >= 0 && ok(x.k, true)).slice(0, 9) }
  ;['SP', 'RP', 'CL', 'BN'].forEach((g) => { out.bb[g] = (bb[g] || []).filter((k: any) => ok(k, true)).slice(0, LIM[g]) })
  const sc = od.sc || {}
  out.sc = { f: SC_FORMS.indexOf(sc.f) >= 0 ? sc.f : '4-3-3', L: (sc.L || []).slice(0, 11).map((k: any) => (k && ok(k, false)) ? k : null), B: (sc.B || []).filter((k: any) => ok(k, false)).slice(0, LIM.B) }
  return out
}

// 🏷 チーム名（PJ_TEAMNAME_V1）：ことばを 2つ えらんで くみあわせる（自由入力は しない＝本名・からかいが 入らない）
const TN_A = ['ひかり', 'かぜ', 'そら', 'ほのお', 'いなずま', 'にじ', 'ほし', 'たいよう', 'つき', 'うみ', 'もり', 'さくら', 'ゆき', 'あおぞら', 'みらい', 'ゆうき', 'きぼう', 'はやぶさ', 'サンダー', 'スター', 'ブレイブ', 'ミラクル', 'ドリーム', 'ロケット', 'ギャラクシー', 'ゴールデン', 'スーパー', 'ファイヤー', 'アクア', 'シャイン']
const TN_B: any = {
  bb: ['イーグルス', 'タイガース', 'ドラゴンズ', 'スターズ', 'ホークス', 'ライオンズ', 'マリンズ', 'ベアーズ', 'ファルコンズ', 'ウェーブズ', 'サンダーズ', 'フェニックス', 'ジャガーズ', 'パイレーツ', 'ブルース', 'ファイターズ'],
  sc: ['FC', 'ユナイテッド', 'シティ', 'ローヴァーズ', 'ワンダラーズ', 'アスレチック', 'レンジャーズ', 'ウィングス', 'ヴィクトリー', 'ドリームズ', 'スターズ', 'ファイターズ', 'SC', 'ユース']
}
function tnName(sp: string, v: any) {
  if (!Array.isArray(v)) return ''
  const a = TN_A[Number(v[0])], b = (TN_B[sp] || [])[Number(v[1])]
  if (!a || !b) return ''
  return b === 'FC' || b === 'SC' ? b + a : a + b
}

// 🏅 MISSION_TOP_SUPER_V1 クラスミッションの トップ3に スーパーレア券を とどける（ほかの ファイルから よぶ）
export async function pjPushGift(env: any, uid: string, gift: any): Promise<boolean> {
  try {
    await ensure(env)
    for (let t = 0; t < 3; t++) {
      const L = await load(env, uid)
      if ((L.st.pg || []).some((x: any) => x && x.id === gift.id)) return true
      L.st.pg = (L.st.pg || []).concat([gift]).slice(-20)
      if (await save(env, uid, L.st, L.ver)) return true
    }
  } catch (_e) {}
  return false
}
export function installPj(app: any, d: Deps) {
  // 練習試合が できるか（家庭学習の「学習日」＝朝8:30 区切り。先生の ためしモードは いつでも）
  async function practiceInfo(c: any, w: any, st: any, ctx: any) {
    const day = new Date(Date.now() + 30 * 60 * 1000).toISOString().slice(0, 10)
    if (w.test) return { can: true, hw: true, used: false, day, test: true }
    let hw = !!w.gachi, wait = false
    // PJ_HW_PREV_V1 家庭学習は 家で 夜に 出すので、「前の 学校の日の 夜から きょうまで」に 出していれば OK。
    //   → きのうの 夜に 出した子は、きょうの お昼（学校）に 練習試合・リーグ観戦が できる。月曜は 金曜〜日曜に 出した分で OK。
    if (!hw) try {
      const t = (ctx && ctx.today) || day
      let p = d.addDay(t, -1)
      for (let i = 0; i < 14 && ctx && ctx.rest && ctx.rest(p); i++) p = d.addDay(p, -1)
      const hi = day > t ? day : t
      // PJ_HW_RETURN_V1（2026-11-12 先生の指示）出した だけでは なく、先生が 返却（承認）した 家庭学習が あれば OK。
      //   出したけど まだ 返却されていない ときは wait=true（「先生の 返却を まってね」と 出す）。
      const r: any = await c.env.DB.prepare('SELECT MAX(CASE WHEN returned_at IS NOT NULL AND rejected_at IS NULL THEN 1 ELSE 0 END) AS ok, COUNT(CASE WHEN returned_at IS NULL THEN 1 END) AS n FROM homework_submissions WHERE user_id=? AND day_key>=? AND day_key<=?').bind(String(w.u.id), p, hi).first()
      hw = !!(r && Number(r.ok)); wait = !hw && !!(r && Number(r.n))
    } catch (_e) { hw = false }
    // PJ_PRACTICE3_V1 1日 3回まで（2026-11-10）
    const n = st.pr && st.pr.d === day ? Number(st.pr.n) || 0 : 0
    const used = n >= PRACTICE_MAX
    return { can: hw && !used, hw, wait, used, day, n, max: PRACTICE_MAX, left: Math.max(0, PRACTICE_MAX - n), win: PRACTICE_WIN }
  }

  // その子の「きょう」と 休みの日
  async function dayCtx(c: any, w: any, st: any) {
    let today = jstToday()
    if (w.test && st.off) today = d.addDay(today, Number(st.off) || 0)
    const rc = w.classId || w.restCid || ''
    const rest = rc ? await d.classRest(c.env, rc) : {}
    // 子どもは「先週か今週の 計画が 承認された 週」の 学校の日だけ 数える（つかえない 週は 契約が へらない）
    const ap: any = {}; (w.apw || []).forEach((x: string) => { ap[x] = 1 })
    const okWeek: any = {}
    const allowed = (dk: string) => { if (w.test || w.gachi) return true; const wk = d.weekOf(dk); if (!(wk in okWeek)) okWeek[wk] = !!(ap[wk] || ap[d.weekOf(d.addDay(dk, -7))]); return okWeek[wk] }
    const school = (dk: string) => !d.isRest(dk, rest) && allowed(dk)
    return { today, school, rest: (dk: string) => !!d.isRest(dk, rest) }
  }
  // 🎫 PJ_TICKETS_V1（2026-11-10）家庭学習の ごほうびの 券（コインは つかわない）
  //   ・自分が その週の 学校の日（月〜金・休みの日を のぞく）に 毎日 家庭学習を 出したら →「🤝 契約延長券」1まい
  //   ・クラスで 1日の 家庭学習の 提出が 100% →「💎 レア券」、95%以上 →「🎯 ポジション券」、90%以上 →「🎟 ノーマル券」を クラス全員に 1まい
  //     （その日が おわってから＝つぎの 朝8:30 すぎ。いちばん 上の 1まいだけ）
  //   ・2026-11-09 の 週から。1日に 1回だけ しらべる（st.rw.ck）。先生の がちモード（クラスなし）は なし
  const TK_FROM = '2026-11-09'
  const COIN_EQ: any = { ext: 200, normal: 200, pos: 250, rare: 600, super: 1500 }   // PJ_SUPER_V1 スーパーレア券は 1500コインと えらべる   // 券の かわりに えらべる コイン
  function hwDayNow() { return new Date(Date.now() + 9 * 3600000 - (8 * 60 + 30) * 60000).toISOString().slice(0, 10) }
  async function grantTickets(c: any, w: any, st: any, ctx: any) {
    if (w.test || !w.classId || !w.u) return null
    const now = hwDayNow()
    st.rw = st.rw || { w: {}, d: {} }
    if (st.rw.ck === now) return null
    st.rw.ck = now
    st.tk = st.tk || {}
    const from = d.addDay(now, -14) > TK_FROM ? d.addDay(now, -14) : TK_FROM
    const isSchool = (dk: string) => !ctx.rest(dk)
    const gifts: any[] = []
    try {
      // 自分の 週
      const mine = await c.env.DB.prepare('SELECT day_key AS k FROM homework_submissions WHERE user_id=? AND day_key>=? AND day_key<=?').bind(String(w.u.id), from, now).all()
      const have: any = {}; ((mine && mine.results) || []).forEach((r: any) => { have[String(r.k)] = 1 })
      const monOf = (dk: string) => { const g = new Date(dk + 'T12:00:00Z').getUTCDay(); return d.addDay(dk, -((g + 6) % 7)) }
      for (let ws = monOf(from); ws <= now; ws = d.addDay(ws, 7)) {
        if (ws < TK_FROM || st.rw.w[ws]) continue
        const days = [0, 1, 2, 3, 4].map((i) => d.addDay(ws, i)).filter(isSchool)
        if (!days.length || days[days.length - 1] > now) continue
        if (days.every((k) => have[k])) { st.rw.w[ws] = 1; gifts.push({ id: 'w' + ws, t: 'ext', why: 'week', ws }) }
      }
      // クラスの 1日
      const ros: any = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM class_members cm JOIN users u ON u.id=cm.user_id AND u.role='student' WHERE cm.class_id=?").bind(w.classId).first()
      const N = Number(ros && ros.n) || 0
      if (N >= 3) {
        const rr = await c.env.DB.prepare("SELECT h.day_key AS k, COUNT(DISTINCT h.user_id) AS n FROM homework_submissions h JOIN class_members cm ON cm.user_id=h.user_id AND cm.class_id=? JOIN users u ON u.id=h.user_id AND u.role='student' WHERE h.day_key>=? AND h.day_key<? GROUP BY h.day_key").bind(w.classId, from, now).all()
        ;((rr && rr.results) || []).forEach((r: any) => {
          const k = String(r.k), n = Number(r.n) || 0
          if (k < TK_FROM || st.rw.d[k] || !isSchool(k)) return
          const tier = n >= N ? 'rare' : n >= Math.ceil(N * 0.95) ? 'pos' : n >= Math.ceil(N * 0.9) ? 'normal' : ''
          if (!tier) return
          st.rw.d[k] = tier; gifts.push({ id: 'd' + k, t: tier, why: 'class', day: k, n, N })
        })
      }
      // 古い 記録は すてる
      Object.keys(st.rw.w).forEach((k) => { if (k < d.addDay(now, -35)) delete st.rw.w[k] })
      Object.keys(st.rw.d).forEach((k) => { if (k < d.addDay(now, -35)) delete st.rw.d[k] })
    } catch (_e) { return null }
    // PJ_REWARD_PICK_V1 券は すぐ わたさず「券 か コイン」を 本人が えらぶ（先生PJを やらない子も いるので）
    if (gifts.length) st.pg = (st.pg || []).concat(gifts).slice(-20)
    return gifts
  }

  function used(start: string, today: string, school: any) {
    let n = 0, dk = start
    for (let i = 0; i < 400 && dk <= today; i++) { if (school(dk)) n++; dk = d.addDay(dk, 1) }
    return n
  }
  function leftOf(r: any, ctx: any) { return CONTRACT + (Number(r.e) || 0) - Math.max(0, used(r.s, ctx.today, ctx.school) - 1) }

  // 引退の しょり（20日 たった 選手を 殿堂へ）
  function retire(st: any, ctx: any) {
    let ch = false
    const keep = []
    for (const r of st.ro) {
      if (leftOf(r, ctx) <= 0) {
        const z = st.zk[r.k] || (st.zk[r.k] = { n: 1, f: r.s })
        z.h = 1
        st.nw.push({ k: r.k, d: ctx.today, days: CONTRACT + (Number(r.e) || 0) })
        ch = true
      } else keep.push(r)
    }
    st.ro = keep
    if (st.nw.length > 20) st.nw = st.nw.slice(-20)
    return ch
  }

  async function coinsOf(c: any, w: any, st: any) {
    if (w.test) return Number(st.tc) || 0
    try { const r = await c.env.DB.prepare("SELECT CAST(json_extract(state_json,'$.coins') AS INTEGER) AS c FROM progress WHERE user_id=?").bind(String(w.u.id)).first(); return Number(r && r.c) || 0 } catch (_e) { return 0 }
  }

  async function view(c: any, w: any, st: any, ctx: any, extra?: any) {
    const bought = st.by && st.by.d === ctx.today ? Number(st.by.n) || 0 : 0
    const cm = st.cm || {}
    const keys = st.ro.map((r: any) => r.k).concat(st.pd ? [st.pd] : [], st.nw.map((n: any) => n.k), extra && extra.k ? [extra.k] : [], extra && extra.pull && extra.pull.k ? [extra.pull.k] : [], cm.bb ? [cm.bb] : [], cm.sc ? [cm.sc] : [])
    // ⚡ 選手・コイン・練習試合を 同時に しらべる。全選手の 人数は 10分 おぼえておく
    const totalP = (_total && Date.now() - _totalAt < 600000) ? Promise.resolve(_total) : c.env.DB.prepare('SELECT COUNT(*) AS n FROM pj_players WHERE s IN (\'bb\',\'sc\')').first().then((t: any) => { _total = Number(t && t.n) || 0; _totalAt = Date.now(); return _total }).catch(() => 0)
    const [pl, total, coins, prac] = await Promise.all([players(c.env, keys), totalP, coinsOf(c, w, st), practiceInfo(c, w, st, ctx)])
    return Object.assign({
      ok: true, test: !!w.test, teacher: !!w.teacher, gachi: !!w.gachi, today: ctx.today, school: ctx.school(ctx.today),
      coins, bought, max: 0, price: TIERS.normal.price, prices: { normal: TIERS.normal.price, pos: TIERS.pos.price, rare: TIERS.rare.price }, rareW: TIERS.rare.w,   // PJ_NOLIMIT_V1 上限なし／PJ_TIERS_V1
      tk: { ext: Number((st.tk || {}).ext) || 0, normal: Number((st.tk || {}).normal) || 0, pos: Number((st.tk || {}).pos) || 0, rare: Number((st.tk || {}).rare) || 0, super: Number((st.tk || {}).super) || 0 }, gifts: [], pend: st.pg || [], coinEq: COIN_EQ, extMax: EXT_MAX, extDays: EXT_DAYS,
      teamMax: TEAM_MAX, roster: st.ro.map((r: any) => ({ k: r.k, left: leftOf(r, ctx), x: Number(r.x) || 0 })).sort((a: any, b: any) => a.left - b.left),
      teamName: { bb: tnName('bb', (st.tn || {}).bb), sc: tnName('sc', (st.tn || {}).sc) }, tnOpts: { a: TN_A, bb: TN_B.bb, sc: TN_B.sc }, tnSel: st.tn || {},
      order: cleanOrder(st), starterGot: st.sg || {}, practice: prac,
      mgr: { bb: cm.bb || null, sc: cm.sc || null }, mgN: { bb: Object.keys(st.mg || {}).filter((k) => k.indexOf('mb:') === 0).length, sc: Object.keys(st.mg || {}).filter((k) => k.indexOf('ms:') === 0).length },
      pending: st.pd, news: st.nw, zukan: Object.keys(st.zk).length, zb: Object.keys(st.zk).filter((k) => k[0] === 'b').length, total, players: pl
    }, extra || {})
  }

  async function begin(c: any) {
    await ensure(c.env)
    const w = await who(c, d)
    if (w.error) return { res: err(c, w.error === 'login' ? 401 : 403, w.error) }
    if (!w.test && !w.plan) return { res: err(c, 403, 'plan') }
    const m = await manifest(c.env)
    // ⚡ 選手データの 版は、いちど 合っていたら この サーバの あいだ 10分は 見なおさない。のこりは 同時に しらべる
    const needCat = !!m && !(_catOk === String(m.v) && Date.now() - _catAt < 600000)
    const [cv, L] = await Promise.all([needCat ? catVer(c.env) : Promise.resolve(m ? String(m.v) : ''), load(c.env, w.sid), ensureMgr(c.env)])
    if (m && cv !== String(m.v)) { const ai: any = (w.test || w.teacher) ? { prog: 0 } : await autoImport(c.env, m); return { res: c.json({ ok: false, error: 'import', test: !!w.test, teacher: !!w.teacher, parts: m.parts, prog: ai.prog }) } }   // PJ_AUTOIMPORT_V1
    if (m && needCat) { _catOk = String(m.v); _catAt = Date.now() }
    const ctx = await dayCtx(c, w, L.st)
    return { w, st: L.st, ver: L.ver, ctx }
  }

  // 子どもの アプリに 入口を 出すか（OFF なら 何も 出さない）
  app.get('/api/pj/status', async (c: any) => {
    // ⚡ 子どもの アプリが ひらくたびに よばれる。表を つくる しょりは しない（データベースへ 1回だけ）
    const w = await who(c, d)
    return c.json({ ok: true, on: !w.error, plan: !!(w.test || w.plan) })
  })

  // 🔥 先生だけ：ためし ⇄ がち を きりかえる
  app.post('/api/pj/mode', async (c: any) => {
    await ensure(c.env)
    const u = c.get('user')
    if (!u || !(u.role === 'teacher' || u.role === 'admin')) return err(c, 403, 'teacher_only')
    const body = await c.req.json().catch(() => ({}))
    await c.env.DB.prepare('INSERT OR REPLACE INTO pj_meta (k, v) VALUES (?, ?)').bind('gm:' + String(u.id), body && body.gachi ? '1' : '0').run()
    return c.json({ ok: true, gachi: !!(body && body.gachi) })
  })

  app.get('/api/pj/state', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const ck0 = b.st.rw && b.st.rw.ck
    const ch1 = retire(b.st, b.ctx)
    await grantTickets(c, b.w, b.st, b.ctx)   // PJ_TICKETS_V1
    const seen = !b.w.test && b.st.vd !== b.ctx.today; if (seen) b.st.vd = b.ctx.today   // PJ_LG_ACTIVE_V1 先生PJを ひらいた 日
    if (ch1 || seen || (b.st.rw && b.st.rw.ck) !== ck0) await save(c.env, b.w.sid, b.st, b.ver)
    return c.json(await view(c, b.w, b.st, b.ctx))
  })

  // 💰 コインを わたす（「サーバ累計 vs 端末の累計」＝ _pjGiftCoins 方式。端末の 全置換保存でも 消えない）
  async function giftCoins(env: any, uid: string, amt: number) {
    await env.DB.prepare("UPDATE progress SET state_json = json_set(json_set(state_json, '$.coins', COALESCE(CAST(json_extract(state_json, '$.coins') AS INTEGER), 0) + ?), '$._pjGiftCoins', COALESCE(CAST(json_extract(state_json, '$._pjGiftCoins') AS INTEGER), 0) + ?), updated_at=datetime('now') WHERE user_id=? AND json_valid(state_json)").bind(amt, amt, uid).run()
    const r: any = await env.DB.prepare("SELECT CAST(json_extract(state_json,'$.coins') AS INTEGER) AS c, CAST(json_extract(state_json,'$._pjGiftCoins') AS INTEGER) AS g FROM progress WHERE user_id=?").bind(uid).first()
    return r ? { c: Number(r.c), g: Number(r.g) } : null
  }

  // 🎁 PJ_REWARD_PICK_V1 ごほうびの 一覧（アプリの ふつうの 画面からも よぶ。先生PJを ひらいていない子にも 出す）
  // 🎅 SANTA_GIFT_V1（2026-12-15 先生の指示）サンタ様を バトルで 仲間にしたら（はじめての 1回だけ）スーパーレアスカウト券 5まい。
  //   よぶのは サンタ戦に 勝って はじめて 仲間に なった ときだけ（交換では よばない）。サーバでも 1人1回（st.santaG）
  // 🥇 SANTA_FIRST_V1（12/16 先生）いちばん はじめに サンタ様を 仲間にした 子（全体で 1人）には 追加で 券 2まい（コインなら 3000）
  async function santaFirst(env: any, uid: string) {
    try { const r: any = await env.DB.prepare("INSERT OR IGNORE INTO pj_meta (k, v) SELECT 'santaFirst2026', ? WHERE EXISTS (SELECT 1 FROM users WHERE id = ? AND role = 'student')").bind(uid, uid).run()   /* SANTA_PITY_V1 先生・admin の テストでは 「さいしょの 1人」に ならない */; return !!(r && r.meta && r.meta.changes) } catch (_e) { return false }
  }
  // 📢 SANTA_ANNOUNCE_V2（12/16 先生「数えなくていい。出会った・仲間にした の 2つ」）クラスごとに それぞれ 1回だけ（名前は 出さない）
  async function santaAnnounce(env: any, uid: string, kind: 'met' | 'join') {
    try {
      const cm: any = await env.DB.prepare('SELECT cm.class_id AS cid, c.teacher_id AS tid FROM class_members cm JOIN classes c ON c.id = cm.class_id WHERE cm.user_id = ? LIMIT 1').bind(uid).first()
      if (!cm || !cm.cid) return false
      const r: any = await env.DB.prepare("INSERT OR IGNORE INTO pj_meta (k, v) VALUES (?, ?)").bind('santa' + (kind === 'met' ? 'Met' : 'Join') + '2026:' + cm.cid, uid).run()
      if (!(r && r.meta && r.meta.changes)) return false   // この クラスでは もう 出した
      const title = kind === 'met' ? '🎅 このクラスで サンタ様に 出会った 人が あらわれた！' : '🎅 このクラスで サンタ様を 仲間にした 人が あらわれた！'
      const body = (kind === 'met' ? 'このクラスで、サンタ様に 出会った 人が いるらしい…！' : 'このクラスで、サンタ様を 仲間にした 人が あらわれたよ！')
        + '\n\nだれかは … ないしょ🤫\nきみも さがしてみてね！（1月10日まで）'
      await env.DB.prepare('INSERT INTO announcements (id, class_id, teacher_id, title, body) VALUES (?,?,?,?,?)').bind(crypto.randomUUID(), String(cm.cid), String(cm.tid), title, body).run()
      return true
    } catch (_e) { return false }
  }
  app.post('/api/pj/santa-met', async (c: any) => {
    const u: any = c.get('user')
    if (!u || u.role !== 'student') return c.json({ ok: false })
    try { await ensure(c.env) } catch (_e) {}
    return c.json({ ok: true, posted: await santaAnnounce(c.env, String(u.id), 'met') })
  })
  async function addCoins(env: any, uid: string, amt: number) {
    await env.DB.prepare("UPDATE progress SET state_json = json_set(json_set(state_json, '$.coins', COALESCE(CAST(json_extract(state_json, '$.coins') AS INTEGER), 0) + ?), '$._pjGiftCoins', COALESCE(CAST(json_extract(state_json, '$._pjGiftCoins') AS INTEGER), 0) + ?), updated_at=datetime('now') WHERE user_id=? AND json_valid(state_json)").bind(amt, amt, uid).run()
    const r: any = await env.DB.prepare("SELECT CAST(json_extract(state_json,'$._pjGiftCoins') AS INTEGER) AS g FROM progress WHERE user_id=?").bind(uid).first()
    return r ? Number(r.g) : null
  }
  // SANTA_FIRST_V2（12/16 先生「取られたら けす」）1番乗りが もう 出たか（うわさを 出し分ける ため）
  app.get('/api/pj/santa-first', async (c: any) => {
    try { await ensure(c.env); const r: any = await c.env.DB.prepare("SELECT 1 AS x FROM pj_meta WHERE k='santaFirst2026'").first(); return c.json({ ok: true, taken: !!r }) } catch (_e) { return c.json({ ok: false, taken: false }) }
  })
  app.post('/api/pj/santa-gift', async (c: any) => {
    await ensure(c.env)
    const w: any = await who(c, d)
    // SANTA_GIFT_V2（12/15 先生）先生PJを やっていない 子（クラスで 先生PJが つかえない・クラスに いない）には 5000コイン（1人1回）
    const u0: any = c.get('user')
    if (w.error === 'off' && u0 && u0.role === 'student') {
      const uid = String(u0.id)
      for (let t = 0; t < 3; t++) {
        const L = await load(c.env, uid)
        if (L.st.santaG) return c.json({ ok: true, already: true })
        L.st.santaG = jstToday() + ':coin'
        if (!(await save(c.env, uid, L.st, L.ver))) continue
        try {
          const first = await santaFirst(c.env, uid), amt = 5000 + (first ? 3000 : 0)
          const g = await addCoins(c.env, uid, amt)
          await santaAnnounce(c.env, uid, 'join')
          return c.json({ ok: true, coins: amt, first, pjGiftCoins: g })
        } catch (_e) {
          try { const L2 = await load(c.env, uid); delete L2.st.santaG; await save(c.env, uid, L2.st, L2.ver) } catch (_e2) {}
          return c.json({ ok: false, error: 'coin' })
        }
      }
      return c.json({ ok: false, error: 'busy' })
    }
    if (w.error || w.test || w.teacher) return c.json({ ok: false, error: 'skip' })
    // SANTA_GIFT_V3（12/15 先生「5000コインか 5まいか えらばせて」）先生PJの 子は えらぶ。pick が ないときは「えらんでね」を かえす
    let body: any = {}; try { body = await c.req.json() } catch (_e) { body = {} }
    const pick = body && (body.pick === 'coin' || body.pick === 'tk') ? body.pick : ''
    if (!pick) { const L0 = await load(c.env, w.sid); return c.json(L0.st.santaG ? { ok: true, already: true } : { ok: true, choose: true }) }
    if (pick === 'coin') {
      const uid = String(w.u.id)
      for (let t = 0; t < 3; t++) {
        const L = await load(c.env, w.sid)
        if (L.st.santaG) return c.json({ ok: true, already: true })
        L.st.santaG = jstToday() + ':coin'
        if (!(await save(c.env, w.sid, L.st, L.ver))) continue
        try {
          const first = await santaFirst(c.env, uid), amt = 5000 + (first ? 3000 : 0)
          const g = await addCoins(c.env, uid, amt)
          await santaAnnounce(c.env, uid, 'join')
          return c.json({ ok: true, coins: amt, first, pjGiftCoins: g })
        } catch (_e) {
          try { const L2 = await load(c.env, w.sid); delete L2.st.santaG; await save(c.env, w.sid, L2.st, L2.ver) } catch (_e2) {}
          return c.json({ ok: false, error: 'coin' })
        }
      }
      return c.json({ ok: false, error: 'busy' })
    }
    for (let t = 0; t < 3; t++) {
      const L = await load(c.env, w.sid)
      if (L.st.santaG) return c.json({ ok: true, already: true })
      L.st.santaG = jstToday()
      const add: any[] = []
      for (let i = 1; i <= 5; i++) add.push({ id: 'santa' + i, t: 'super', why: 'special', note: 'サンタ様を 仲間にした おいわい' })
      L.st.pg = (L.st.pg || []).filter((x: any) => !(x && /^santa[1-5]$/.test(String(x.id)))).concat(add).slice(-25)
      if (await save(c.env, w.sid, L.st, L.ver)) {
        let n = 5, first = false
        if (await santaFirst(c.env, String(w.u.id))) {
          first = true; n = 7
          for (let i = 1; i <= 2; i++) await pjPushGift(c.env, w.sid, { id: 'santaF' + i, t: 'super', why: 'special', note: '🥇 いちばん はじめに サンタ様を 見つけた ボーナス' })
        }
        await santaAnnounce(c.env, String(w.u.id), 'join')
        return c.json({ ok: true, n, first })
      }
    }
    return c.json({ ok: false, error: 'busy' })
  })
  app.get('/api/pj/rewards', async (c: any) => {
    await ensure(c.env)
    const w: any = await who(c, d)
    if (w.error || !w.classId) return c.json({ ok: true, list: [], eq: COIN_EQ })
    // PJ_LG_PRIZE_AUTO_V1（11/30）先週の リーグの 賞金は、だれかが 前の週の リーグ画面を 開かないと 決まらなかった（野球が 未配布だった）。
    //   アプリを 開いた ときにも 野球・サッカー 両方 決める（もう 決まって いれば 何もしない）
    try {
      await ensureLg(c.env)
      const cid = lgCid(w), pwk = d.addDay(mondayOf(jstToday()), -7)
      for (const sp of ['bb', 'sc']) { const r2 = await lgLoad(c.env, cid, pwk, sp); if (r2 && !r2.L.pz) await lgPrize(c, w, cid, pwk, sp, r2) }
      // 🌟 PJ_LG_DOUBLE_V1（2026-12-02 先生の指示・12/7の 週から）野球と サッカーの 両方で 1位 → スーパーレアスカウト券（家庭学習が たりない 週は 🔒）
      if (pwk >= '2026-12-07') {
        const rb = await lgLoad(c.env, cid, pwk, 'bb'), rs = await lgLoad(c.env, cid, pwk, 'sc')
        if (rb && rs && rb.L.pz && rs.L.pz && !rb.L.dw) {
          rb.L.dw = 1
          if (await lgSave(c.env, cid, pwk, 'bb', rb.L, rb.ver)) {
            for (const u of Object.keys(rb.L.pz)) {
              const A = rb.L.pz[u], B = rs.L.pz[u]
              if (!A || !B || A.rank !== 1 || B.rank !== 1) continue
              const lk = (A.nohw || B.nohw) ? { need: Math.max(1, Math.max((Number(A.need) || 1) - (Number(A.hw) || 0), (Number(B.need) || 1) - (Number(B.hw) || 0))), from: jstToday() } : null
              await pjPushGift(c.env, u, Object.assign({ id: 'lgW' + pwk, t: 'super', why: 'special', note: '野球と サッカーで ダブル優勝' }, lk ? { lock: lk } : {}))
            }
          }
        }
      }
    } catch (_e) {}
    const L = await load(c.env, w.sid)
    const ctx = await dayCtx(c, w, L.st)
    const ck0 = L.st.rw && L.st.rw.ck
    await grantTickets(c, w, L.st, ctx)
    let dirty = (L.st.rw && L.st.rw.ck) !== ck0
    // PJ_LG_LOCK_V1 🔒の ごほうび：from の日から 出した 家庭学習の 日数を 数えて、たりたら 🔓
    for (const g of (L.st.pg || [])) {
      if (!g || !g.lock) continue
      try {
        const r: any = await c.env.DB.prepare('SELECT count(DISTINCT day_key) AS n FROM homework_submissions WHERE user_id=? AND day_key>=? AND COALESCE(rest_day,0)=0').bind(String(w.sid), String(g.lock.from || '')).first()
        g.have = Math.min(Number(g.lock.need) || 0, Number(r && r.n) || 0)
        if (g.have >= (Number(g.lock.need) || 0)) { delete g.lock; delete g.have; dirty = true }
      } catch (_e) {}
    }
    if (dirty) await save(c.env, w.sid, L.st, L.ver)
    return c.json({ ok: true, list: L.st.pg || [], eq: COIN_EQ })
  })
  // 📣 PJ_REWARD_PROGRESS_V1（2026-11-12）家庭学習の ごほうびまで あと どれくらい（阪神マンが 提出の あとに 言う）
  app.get('/api/pj/reward-progress', async (c: any) => {
    await ensure(c.env)
    const w: any = await who(c, d)
    if (w.error || !w.classId || !w.u) return c.json({ ok: false })
    const L = await load(c.env, w.sid)
    const ctx = await dayCtx(c, w, L.st)
    const now = hwDayNow()
    const g = new Date(now + 'T12:00:00Z').getUTCDay()
    const ws = d.addDay(now, -((g + 6) % 7))
    const days = [0, 1, 2, 3, 4].map((i) => d.addDay(ws, i)).filter((k) => !ctx.rest(k))
    const mine = await c.env.DB.prepare('SELECT day_key AS k FROM homework_submissions WHERE user_id=? AND day_key>=? AND day_key<=?').bind(String(w.u.id), ws, d.addDay(ws, 4)).all()
    const have: any = {}; ((mine && mine.results) || []).forEach((r: any) => { have[String(r.k)] = 1 })
    const done = days.filter((k) => have[k]).length
    const missed = days.filter((k) => k < now && !have[k])
    const left = days.filter((k) => k >= now && !have[k]).length
    const ros: any = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM class_members cm JOIN users u ON u.id=cm.user_id AND u.role='student' WHERE cm.class_id=?").bind(w.classId).first()
    const N = Number(ros && ros.n) || 0
    const tr: any = await c.env.DB.prepare("SELECT COUNT(DISTINCT h.user_id) AS n FROM homework_submissions h JOIN class_members cm ON cm.user_id=h.user_id AND cm.class_id=? JOIN users u ON u.id=h.user_id AND u.role='student' WHERE h.day_key=?").bind(w.classId, now).first()
    const n = Number(tr && tr.n) || 0
    return c.json({ ok: true, today: now, week: { ws, school: days.length, done, missed, left, got: !!(L.st.rw && L.st.rw.w && L.st.rw.w[ws]) }, cls: { N, n, school: !ctx.rest(now), t90: Math.ceil(N * 0.9), t95: Math.ceil(N * 0.95) } })
  })
  // 🎁 えらぶ：pick='tk'（券）／'coin'（コイン）
  app.post('/api/pj/rewards/claim', async (c: any) => {
    await ensure(c.env)
    const w: any = await who(c, d)
    if (w.error || !w.classId) return err(c, 403, 'off')
    const body = await c.req.json().catch(() => ({}))
    const id = String((body && body.id) || ''), pick0 = body && body.pick === 'coin' ? 'coin' : 'tk'
    const L = await load(c.env, w.sid), st = L.st
    const i = (st.pg || []).findIndex((g: any) => g.id === id)
    if (i < 0) return err(c, 404, 'none')
    const g = st.pg[i]
    if (g.lock) return err(c, 403, 'locked')   // PJ_LG_LOCK_V1 まだ 🔒（家庭学習が たりない）
    const pick = g.t === 'lg' ? 'coin' : pick0   // リーグの 賞は コインだけ
    st.pg.splice(i, 1)
    st.tk = st.tk || {}
    if (pick === 'tk') st.tk[g.t] = (Number(st.tk[g.t]) || 0) + 1
    if (!(await save(c.env, w.sid, st, L.ver))) return err(c, 409, 'busy')
    let coins: any = null, applied: any = null
    if (pick === 'coin') {
      const amt = g.t === 'lg' ? Math.max(0, Math.min(5000, Number(g.coins) || 0)) : (Number(COIN_EQ[g.t]) || 0)
      try {
        // コインは「サーバ累計 vs 端末の累計」方式（_pjGiftCoins）。端末の 全置換保存でも 消えない
        await c.env.DB.prepare("UPDATE progress SET state_json = json_set(json_set(state_json, '$.coins', COALESCE(CAST(json_extract(state_json, '$.coins') AS INTEGER), 0) + ?), '$._pjGiftCoins', COALESCE(CAST(json_extract(state_json, '$._pjGiftCoins') AS INTEGER), 0) + ?), updated_at=datetime('now') WHERE user_id=? AND json_valid(state_json)").bind(amt, amt, String(w.u.id)).run()
        const r: any = await c.env.DB.prepare("SELECT CAST(json_extract(state_json,'$.coins') AS INTEGER) AS c, CAST(json_extract(state_json,'$._pjGiftCoins') AS INTEGER) AS g FROM progress WHERE user_id=?").bind(String(w.u.id)).first()
        coins = r ? Number(r.c) : null; applied = r ? Number(r.g) : null
      } catch (_e) {
        // コインを わたせなかったら 元に もどす
        try { const L2 = await load(c.env, w.sid); L2.st.pg = (L2.st.pg || []).concat([g]); await save(c.env, w.sid, L2.st, L2.ver) } catch (_e2) {}
        return err(c, 500, 'coin')
      }
    }
    return c.json({ ok: true, pick, t: g.t, amount: pick === 'coin' ? (g.t === 'lg' ? Number(g.coins) || 0 : COIN_EQ[g.t]) : 0, coins, pjGiftCoins: applied, list: st.pg, tk: st.tk })
  })

  // 🎫 もらった 券の お知らせを 見た
  app.post('/api/pj/gift-seen', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    if (!b.st.gf || !b.st.gf.length) return c.json({ ok: true })
    b.st.gf = []
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    return c.json({ ok: true })
  })

  // 🤝 契約延長券で 契約を 10日 のばす（1回の 契約で 2回まで）
  app.post('/api/pj/extend', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const { w, st, ctx } = b
    retire(st, ctx)
    const body = await c.req.json().catch(() => ({}))
    const r = st.ro.find((x: any) => x.k === String((body && body.k) || ''))
    if (!r) return err(c, 400, 'player')
    st.tk = st.tk || {}
    if (!(Number(st.tk.ext) > 0)) return err(c, 402, 'no_ticket')
    if ((Number(r.x) || 0) >= EXT_MAX) return err(c, 409, 'ext_max')
    st.tk.ext = Number(st.tk.ext) - 1
    r.e = (Number(r.e) || 0) + EXT_DAYS
    r.x = (Number(r.x) || 0) + 1
    if (!(await save(c.env, w.sid, st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, w, st, ctx, { extended: { k: r.k, days: EXT_DAYS } }))
  })

  // スカウト券を 買って 1回 ひく
  app.post('/api/pj/scout', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const { w, st, ctx } = b
    retire(st, ctx)
    if (!ctx.school(ctx.today)) return err(c, 409, 'rest_day')
    if (st.pd) return err(c, 409, 'pending')
    const bought = st.by && st.by.d === ctx.today ? Number(st.by.n) || 0 : 0
    // どちらを ひくか えらべる（PJ_SPORT_V1）。えらばなければ はんぶんずつ
    const body0 = await c.req.json().catch(() => ({}))
    // PJ_TIERS_V1 しゅるい：pos が あれば ポジション別（むかしの 画面からも）。rare は ポジションなし
    const tier = body0 && body0.tier === 'super' ? 'super' : body0 && body0.tier === 'rare' ? 'rare' : (body0 && body0.pos) ? 'pos' : 'normal'
    if (tier === 'super' && !(body0 && body0.ticket)) return err(c, 402, 'no_ticket')   // PJ_SUPER_V1 券だけ
    if (tier !== 'pos' && body0) body0.pos = ''
    // 🎫 PJ_TICKETS_V1 券を つかうなら コインは 0（券を 1まい へらす）
    st.tk = st.tk || {}
    const useTk = !!(body0 && body0.ticket) && Number(st.tk[tier]) > 0
    if (body0 && body0.ticket && !useTk) return err(c, 402, 'no_ticket')
    const price = useTk ? 0 : TIERS[tier].price
    if (useTk) st.tk[tier] = Number(st.tk[tier]) - 1
    const sport = body0 && (body0.sport === 'bb' || body0.sport === 'sc') ? body0.sport : (Math.random() < 0.5 ? 'bb' : 'sc')
    // ポジションを えらんで ひける（PJ_POS_V1）。えらばなければ だれでも
    const POS: any = {
      bb: { P: ['投手'], C: ['捕手'], IF: ['一塁手', '二塁手', '三塁手', '遊撃手'], OF: ['外野手'] },
      sc: { GK: ['ゴールキーパー'], DF: ['センターバック', 'サイドバック'], MF: ['守備的MF', '攻撃的MF'], FW: ['ウイング', 'センターフォワード'] }
    }
    const want = POS[sport] && body0 && POS[sport][String(body0.pos || '')]
    // 🎩 監督（引退しない・どんどん ふえる）。まだ いない 監督から ひく
    if (body0 && body0.pos === 'MG') {
      st.mg = st.mg || {}; st.cm = st.cm || {}
      const pre = sport === 'bb' ? 'mb:' : 'ms:'
      const have = Object.keys(st.mg).filter((x) => x.indexOf(pre) === 0)
      let mr = null
      if (have.length) {
        const hv = have.slice(0, 600)
        mr = await c.env.DB.prepare('SELECT k FROM pj_players WHERE s=? AND k NOT IN (' + hv.map(() => '?').join(',') + ') ORDER BY RANDOM() LIMIT 1').bind(sport + 'm', ...hv).first()
      }
      if (!mr) mr = await c.env.DB.prepare('SELECT k FROM pj_players WHERE s=? ORDER BY RANDOM() LIMIT 1').bind(sport + 'm').first()
      if (!mr) return err(c, 503, 'no_players')
      if (price <= 0) { /* 🎫 券 */ } else if (w.test) {
        if ((Number(st.tc) || 0) < price) return err(c, 402, 'coins')
        st.tc = (Number(st.tc) || 0) - price
      } else {
        const r = await d.coinStmt(c.env, w.u.id, -price).run()
        if (!(r && r.meta && Number(r.meta.changes) === 1)) return err(c, 402, 'coins')
      }
      const mk = String(mr.k), dupM = !!st.mg[mk]
      st.by = { d: ctx.today, n: bought + 1 }
      st.mg[mk] = { f: dupM ? st.mg[mk].f : ctx.today }
      if (!st.cm[sport]) st.cm[sport] = mk
      if (!(await save(c.env, w.sid, st, b.ver))) {
        if (!w.test && price > 0) { try { await d.coinStmt(c.env, w.u.id, price).run() } catch (_e) {} }
        return err(c, 409, 'busy')
      }
      return c.json(await view(c, w, st, ctx, { pull: { k: mk, kind: dupM ? 'mgr_dup' : 'mgr', first: !dupM } }))
    }
    let pr = null
    if (want) {
      const cond = want.map(() => "json_extract(j,'$.pos') LIKE ?").join(' OR ')
      pr = await c.env.DB.prepare('SELECT k FROM pj_players WHERE s=? AND (' + cond + ') ORDER BY RANDOM() LIMIT 1').bind(sport, ...want.map((w: string) => '%' + w + '%')).first()
    } else if (tier === 'super') {
      // 🌟 PJ_SUPER_V1 ★3の 中でも 能力が 上の 選手だけから（野球：投手4割・野手6割／サッカー：GK1割・フィールド9割。FWは 守備、DFは シュートを のぞいて 比べる→メッシ・Cロナウドも 入る）
      const S3 = "CAST(json_extract(j,'$.st') AS INTEGER) = 3"
      let q = ''
      if (sport === 'bb') q = Math.random() < 0.4
        ? "SELECT k FROM (SELECT k FROM pj_players WHERE s='bb' AND " + S3 + " AND json_extract(j,'$.ab.velo') IS NOT NULL ORDER BY (json_extract(j,'$.ab.ctrl')+json_extract(j,'$.ab.stam')+json_extract(j,'$.ab.velo')) DESC LIMIT 40) ORDER BY RANDOM() LIMIT 1"
        : "SELECT k FROM (SELECT k FROM pj_players WHERE s='bb' AND " + S3 + " AND json_extract(j,'$.ab.meet') IS NOT NULL ORDER BY (json_extract(j,'$.ab.meet')+json_extract(j,'$.ab.power')+json_extract(j,'$.ab.run')+json_extract(j,'$.ab.arm')+json_extract(j,'$.ab.field')) DESC LIMIT 60) ORDER BY RANDOM() LIMIT 1"
      else q = Math.random() < 0.1
        ? "SELECT k FROM (SELECT k FROM pj_players WHERE s='sc' AND " + S3 + " AND json_extract(j,'$.ab.gk') IS NOT NULL ORDER BY json_extract(j,'$.ab.gk') DESC LIMIT 15) ORDER BY RANDOM() LIMIT 1"
        : "SELECT k FROM (SELECT k FROM pj_players WHERE s='sc' AND " + S3 + " AND json_extract(j,'$.ab.sho') IS NOT NULL ORDER BY (json_extract(j,'$.ab.sho')+json_extract(j,'$.ab.pas')+json_extract(j,'$.ab.dri')+json_extract(j,'$.ab.spd')+json_extract(j,'$.ab.phy')+json_extract(j,'$.ab.def') - CASE WHEN json_extract(j,'$.pos') IN ('センターフォワード','ウイング','攻撃的MF') THEN json_extract(j,'$.ab.def') ELSE json_extract(j,'$.ab.sho') END) DESC LIMIT 100) ORDER BY RANDOM() LIMIT 1"
      pr = await c.env.DB.prepare(q).first()
      if (!pr) pr = await c.env.DB.prepare("SELECT k FROM pj_players WHERE s=? AND " + S3 + " ORDER BY RANDOM() LIMIT 1").bind(sport).first()
    } else if (tier === 'rare') {
      // ★を 先に きめて、その ★の 中から ランダム（★3 25%・★2 45%・★1 30%）
      const W = TIERS.rare.w, r0 = Math.random() * 100, star = r0 < W[3] ? 3 : r0 < W[3] + W[2] ? 2 : 1
      pr = await c.env.DB.prepare("SELECT k FROM pj_players WHERE s=? AND CAST(json_extract(j,'$.st') AS INTEGER) = ? ORDER BY RANDOM() LIMIT 1").bind(sport, star).first()
      if (!pr) pr = await c.env.DB.prepare('SELECT k FROM pj_players WHERE s=? ORDER BY RANDOM() LIMIT 1').bind(sport).first()
    } else pr = await c.env.DB.prepare('SELECT k FROM pj_players WHERE s=? ORDER BY RANDOM() LIMIT 1').bind(sport).first()
    if (!pr) return err(c, 503, 'no_players')
    // お金を 先に 引く（足りなければ ここで 止まる）
    if (price <= 0) { /* 🎫 券で ひく：コインは つかわない */ } else if (w.test) {
      if ((Number(st.tc) || 0) < price) return err(c, 402, 'coins')
      st.tc = (Number(st.tc) || 0) - price
    } else {
      const r = await d.coinStmt(c.env, w.u.id, -price).run()
      if (!(r && r.meta && Number(r.meta.changes) === 1)) return err(c, 402, 'coins')
    }
    const k = String(pr.k)
    st.by = { d: ctx.today, n: bought + 1 }
    const z = st.zk[k]
    st.zk[k] = { n: (z ? Number(z.n) || 0 : 0) + 1, f: z ? z.f : ctx.today }
    if (z && z.h) st.zk[k].h = 1
    let kind = 'new'
    const mine = st.ro.find((r: any) => r.k === k)
    if (mine) { mine.e = (Number(mine.e) || 0) + DUP_EXT; kind = 'dup' }
    // チームは 野球・サッカー それぞれ 30人まで（PJ_SPORTMODE_V1）
    else if (st.ro.filter((r: any) => (r.k[0] === 'b') === (k[0] === 'b')).length < TEAM_MAX) { st.ro.push({ k, s: ctx.today, e: 0 }); kind = z ? 'back' : 'new' }
    else { st.pd = k; kind = 'full' }
    const okSave = await save(c.env, w.sid, st, b.ver)
    if (!okSave) {
      if (!w.test && price > 0) { try { await d.coinStmt(c.env, w.u.id, price).run() } catch (_e) {} }   // 保存できなければ 返す
      return err(c, 409, 'busy')
    }
    let spent = null
    if (!w.test) { try { const s = await c.env.DB.prepare("SELECT CAST(json_extract(state_json,'$._serverSpentCoins') AS INTEGER) AS v FROM progress WHERE user_id=?").bind(String(w.u.id)).first(); spent = Number(s && s.v) || 0 } catch (_e) {} }
    return c.json(await view(c, w, st, ctx, { pull: { k, kind, first: !z }, serverSpentCoins: spent }))
  })

  // チームが いっぱいの ときに：だれかを 自由契約にして 入れる／見送る
  app.post('/api/pj/keep', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const { w, st, ctx } = b
    const body = await c.req.json().catch(() => ({}))
    if (!st.pd) return err(c, 409, 'none')
    if (body && body.release) {
      const i = st.ro.findIndex((r: any) => r.k === String(body.release) && (r.k[0] === 'b') === (String(st.pd)[0] === 'b'))
      if (i < 0) return err(c, 400, 'release')
      st.ro.splice(i, 1)
      st.ro.push({ k: st.pd, s: ctx.today, e: 0 })
    }
    st.pd = null
    if (!(await save(c.env, w.sid, st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, w, st, ctx))
  })

  // 自由契約（チームから 外す。図鑑には のこる）
  app.post('/api/pj/release', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const { w, st, ctx } = b
    const body = await c.req.json().catch(() => ({}))
    const i = st.ro.findIndex((r: any) => r.k === String(body && body.k))
    if (i < 0) return err(c, 400, 'k')
    st.ro.splice(i, 1)
    if (!(await save(c.env, w.sid, st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, w, st, ctx))
  })

  // 監督：持っている 監督の 一覧と、つかう 監督を きめる
  app.get('/api/pj/managers', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const sp = c.req.query('s') === 'sc' ? 'sc' : 'bb', pre = sp === 'bb' ? 'mb:' : 'ms:'
    const ks = Object.keys(b.st.mg || {}).filter((k) => k.indexOf(pre) === 0)
    const pl = await players(c.env, ks)
    return c.json({ ok: true, cur: (b.st.cm || {})[sp] || null, items: ks.map((k) => ({ k, p: pl[k] || null })) })
  })
  app.post('/api/pj/manager', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const k = String(body && body.k || ''), sp = k.indexOf('mb:') === 0 ? 'bb' : (k.indexOf('ms:') === 0 ? 'sc' : '')
    if (!sp || !(b.st.mg || {})[k]) return err(c, 400, 'k')
    b.st.cm = b.st.cm || {}; b.st.cm[sp] = k
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, b.w, b.st, b.ctx))
  })

  app.post('/api/pj/order', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb'
    b.st.od = b.st.od || {}
    b.st.od[sp] = body && body.od && typeof body.od === 'object' ? body.od : {}
    b.st.od = cleanOrder(b.st)
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, b.w, b.st, b.ctx))
  })

  // 🎁 さいしょの 選手（PJ_STARTER_V1）：はじめて その スポーツを ひらいたら、弱めの 選手 15人と 監督 1人
  const STARTER: any = {
    bb: [['投手', '先発', 2], ['投手', '中継ぎ', 2], ['投手', '抑え', 1], ['捕手', '', 1], ['一塁手', '', 1], ['二塁手', '', 1], ['三塁手', '', 1], ['遊撃手', '', 1], ['外野手', '', 3], ['', '', 2]],
    sc: [['ゴールキーパー', '', 2], ['センターバック', '', 3], ['サイドバック', '', 2], ['守備的MF', '', 2], ['攻撃的MF', '', 2], ['ウイング', '', 2], ['センターフォワード', '', 2]]
  }
  function weakScore(j: any) { const a = (j && j.ab) || {}; let t = 0; Object.keys(a).forEach((k) => { t += Number(a[k]) || 0 }); return t }
  app.post('/api/pj/starter', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb'
    const st = b.st, ctx = b.ctx
    st.sg = st.sg || {}
    if (st.sg[sp]) return c.json(await view(c, b.w, st, ctx))
    const got: string[] = [], seen: any = {}
    st.ro.forEach((r: any) => { seen[r.k] = 1 })
    for (const [pos, role, n] of STARTER[sp]) {
      let q = 'SELECT k, j FROM pj_players WHERE s=? AND json_extract(j,\'$.st\')=1', args: any[] = [sp]
      if (pos) { q += " AND json_extract(j,'$.pos') LIKE ?"; args.push('%' + pos + '%') }
      if (role) { q += " AND json_extract(j,'$.pos') LIKE ?"; args.push('%' + role + '%') }
      if (sp === 'bb' && !pos) q += " AND json_extract(j,'$.pos') NOT LIKE '投手%'"
      const r = await c.env.DB.prepare(q + ' ORDER BY RANDOM() LIMIT 24').bind(...args).all()
      const cand = ((r && r.results) || []).map((x: any) => ({ k: String(x.k), sc: weakScore(JSON.parse(String(x.j))) })).filter((x: any) => !seen[x.k]).sort((x: any, y: any) => x.sc - y.sc)
      cand.slice(0, Math.max(n, Math.ceil(cand.length / 2))).sort(() => Math.random() - 0.5).slice(0, n).forEach((x: any) => { seen[x.k] = 1; got.push(x.k) })
    }
    got.forEach((k) => {
      if (st.ro.filter((r: any) => (r.k[0] === 'b') === (sp === 'bb')).length >= TEAM_MAX) return
      st.ro.push({ k, s: ctx.today, e: 0 })
      const z = st.zk[k]; st.zk[k] = { n: (z ? Number(z.n) || 0 : 0) + 1, f: z ? z.f : ctx.today }
    })
    st.mg = st.mg || {}; st.cm = st.cm || {}
    if (!st.cm[sp]) {
      const m = await c.env.DB.prepare('SELECT k FROM pj_players WHERE s=? ORDER BY RANDOM() LIMIT 1').bind(sp + 'm').first()
      if (m) { st.mg[String(m.k)] = { f: ctx.today }; st.cm[sp] = String(m.k) }
    }
    st.sg[sp] = ctx.today
    if (!(await save(c.env, b.w.sid, st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, b.w, st, ctx, { starter: { sport: sp, n: got.length } }))
  })

  // 🤖 CPUの チーム（練習試合の あいて）：ポジションが そろうように ★1〜2の 選手から
  app.get('/api/pj/cpu-team', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const sp = c.req.query('s') === 'sc' ? 'sc' : 'bb'
    const lv = ['weak', 'mid', 'strong'].indexOf(String(c.req.query('lv'))) >= 0 ? String(c.req.query('lv')) : 'mid'
    // PJ_PRACTICE_LOCK_V1 練習試合が できない日は 相手チームも わたさない（1日1回・家庭学習を サーバで まもる）
    const p = await practiceInfo(c, b.w, b.st, b.ctx)
    if (!p.can) return err(c, 403, p.hw ? 'practice_used' : 'practice_hw')
    const r = await cpuRoster(c.env, sp, lv)
    // つぎの 練習試合の あいての つよさを おぼえておく（勝ったときの コインは これで きめる。端末の 言いぶんは つかわない）
    b.st.pq = { sp, lv, at: Date.now() }
    await save(c.env, b.w.sid, b.st, b.ver)
    return c.json(Object.assign({ ok: true, coach: await cpuCoach(c.env, sp) }, r))
  })

  // 🏟 練習試合（PJ_PRACTICE_V1）：その日に 家庭学習を 出した子だけ、1日 1回
  app.post('/api/pj/practice/use', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const p = await practiceInfo(c, b.w, b.st, b.ctx)
    if (!p.can) return err(c, 403, p.hw ? 'practice_used' : 'practice_hw')
    const q = b.st.pq || {}
    const pid = Math.random().toString(36).slice(2, 10)
    b.st.pr = { d: p.day, n: (b.st.pr && b.st.pr.d === p.day ? Number(b.st.pr.n) || 0 : 0) + (b.w.test ? 0 : 1), tk: { id: pid, sp: q.sp || 'bb', lv: q.lv || 'mid', at: Date.now(), done: 0 } }
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    return c.json({ ok: true, pid, left: Math.max(0, PRACTICE_MAX - b.st.pr.n) })
  })

  // 🏆 PJ_PRACTICE3_V1 練習試合の 結果：勝ったら コイン（よわい 50・ふつう 100・つよい 200）。1試合 1回だけ
  app.post('/api/pj/practice/result', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const tk = b.st.pr && b.st.pr.tk
    if (!tk || tk.id !== String((body && body.pid) || '') || tk.done) return err(c, 409, 'done')
    if (Date.now() - Number(tk.at || 0) > 3 * 3600000) return err(c, 409, 'old')
    const my = Math.floor(Number(body.my)), op = Math.floor(Number(body.op))
    if (!(my >= 0 && op >= 0 && my < 60 && op < 60)) return err(c, 400, 'score')
    tk.done = 1; tk.my = my; tk.op = op
    const win = my > op, amt = win ? (Number(PRACTICE_WIN[tk.lv]) || 0) : 0
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    let coins: any = null
    if (amt > 0) {
      if (b.w.test) { b.st.tc = (Number(b.st.tc) || 0) + amt; await save(c.env, b.w.sid, b.st, b.ver + 1) }
      else coins = await giftCoins(c.env, String(b.w.u.id), amt)
    }
    return c.json({ ok: true, win, coins: amt, total: coins && coins.c, pjGiftCoins: coins && coins.g, lv: tk.lv })
  })

  app.post('/api/pj/teamname', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb', v = [Math.floor(Number(body && body.a)), Math.floor(Number(body && body.b))]
    if (!tnName(sp, v)) return err(c, 400, 'name')
    b.st.tn = b.st.tn || {}; b.st.tn[sp] = v
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    return c.json(await view(c, b.w, b.st, b.ctx))
  })

  app.post('/api/pj/news-seen', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    b.st.nw = []
    await save(c.env, b.w.sid, b.st, b.ver)
    return c.json({ ok: true })
  })

  // 図鑑：60人ずつ（重くしない）
  app.get('/api/pj/zukan', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const sport = c.req.query('s') === 'sc' ? 'sc' : (c.req.query('s') === 'bb' ? 'bb' : '')
    const page = Math.max(0, Math.floor(Number(c.req.query('p') || 0)))
    let ks = Object.keys(b.st.zk)
    ks.sort((a, x) => String(b.st.zk[x].f || '').localeCompare(String(b.st.zk[a].f || '')) || a.localeCompare(x))
    if (sport) ks = ks.filter((k) => sport === 'bb' ? k[0] === 'b' : k[0] !== 'b')
    const slice = ks.slice(page * 60, page * 60 + 60)
    const pl = await players(c.env, slice)
    const inTeam: any = {}; b.st.ro.forEach((r: any) => { inTeam[r.k] = 1 })
    return c.json({ ok: true, count: ks.length, page, more: ks.length > page * 60 + 60, items: slice.map((k) => ({ k, n: b.st.zk[k].n, f: b.st.zk[k].f, h: !!b.st.zk[k].h, team: !!inTeam[k], p: pl[k] || null })) })
  })

  // 元の 選手名鑑（手作りアプリの 野球・サッカー）を ひらく じゅんび（PJ_MEIKAN_V1）
  //   ・ページは 暗号化して 置いてあり、ここで 鍵と「その子が 持っている 選手」だけを わたす。
  app.get('/api/pj/meikan', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const kr = await c.env.DB.prepare("SELECT v FROM pj_meta WHERE k='gkey'").first()
    let ver: any = {}
    try { const r = await c.env.ASSETS.fetch(new Request('https://assets/pjd/g.json')); if (r && r.status === 200) ver = await r.json() } catch (_e) {}
    const ks = Object.keys(b.st.zk)
    const bb = ks.filter((k) => k[0] === 'b').map((k) => Number(k.slice(1))).filter((n) => n >= 0)
    const scK = ks.filter((k) => k[0] !== 'b')
    const pl = await players(c.env, scK)
    const sc = scK.map((k) => pl[k] && pl[k].mk).filter(Boolean)
    return c.json({ ok: true, key: kr ? String(kr.v) : '', v: ver, bb, sc })
  })
  // ⚽ PJ_SCOVR_V1 サッカー選手の 本来の ポジションと 適性（試合の データから 取りだした もの）
  app.get('/api/pj/apt', async (c: any) => {
    const w: any = await who(c, d)
    if (w.error) return err(c, 403, w.error)
    const r = await c.env.ASSETS.fetch(new Request('https://assets/pjd/apt.json'))
    if (!r || r.status !== 200) return err(c, 404, 'no_apt')
    return new Response(r.body, { headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'private, max-age=86400' } })
  })
  // 🩺 PJ_ERRLOG_V1 子どもの 画面で おきた エラーを のこす（「真っ白に なった」の 原因さがし用。100件まで）
  app.post('/api/pj/log', async (c: any) => {
    const u = c.get('user'); if (!u) return err(c, 401, 'login')
    const b: any = await c.req.json().catch(() => ({}))
    try {
      await c.env.DB.prepare('CREATE TABLE IF NOT EXISTS pj_err (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, at TEXT, kind TEXT, msg TEXT, ua TEXT)').run()
      await c.env.DB.prepare("INSERT INTO pj_err (user_id, at, kind, msg, ua) VALUES (?, datetime('now'), ?, ?, ?)").bind(String(u.id), String(b.kind || '').slice(0, 30), String(b.msg || '').slice(0, 500), String(c.req.header('user-agent') || '').slice(0, 200)).run()
      await c.env.DB.prepare('DELETE FROM pj_err WHERE id <= (SELECT MAX(id) - 100 FROM pj_err)').run()
    } catch (_e) {}
    return c.json({ ok: true })
  })

  app.get('/api/pj/game/:f', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    const f = c.req.param('f') === 'sc' ? 'sc' : 'bb'
    const r = await c.env.ASSETS.fetch(new Request('https://assets/pjd/g' + f + '.bin'))
    if (!r || r.status !== 200) return err(c, 404, 'no_game')
    return new Response(r.body, { headers: { 'content-type': 'application/octet-stream', 'cache-control': 'private, max-age=2592000' } })
  })

  // ===================== 🏆 リーグ戦（PJ_LEAGUE_V1） =====================
  //  ・野球と サッカーは べつべつ。両方でも 片方でも 参加できる。参加したい子だけ。
  //  ・1週間（月〜金の 学校の日）。6チームずつの グループ（足りない ぶんは CPU）。1日 1試合、12:40 に 試合。
  //  ・試合は「たね（seed）」と その日の オーダー（12:40 の 時点で こおらせる）で きまる → だれが 見ても 同じ 試合。
  //  ・結果は 見た人の 画面（元の ゲームの 計算）で 出して サーバに 1回だけ のこす。
  //  ・見られるのは その日に 家庭学習を 出した子だけ、同じ 試合は 2回まで。結果だけなら だれでも 見られる。
  const LG_TIME = '12:40', LG_BUILD = '12:30', LG_SIZE = 6
  function nowHM() { const d = new Date(Date.now() + 9 * 3600 * 1000); return String(d.getUTCHours()).padStart(2, '0') + ':' + String(d.getUTCMinutes()).padStart(2, '0') }
  function mondayOf(dk: string) { const w = new Date(dk + 'T00:00:00Z').getUTCDay(); return d.addDay(dk, w === 0 ? -6 : 1 - w) }
  function lgCid(w: any) { return w.test ? 'T:' + w.u.id : w.gachi ? 'G:' + w.u.id : w.classId }
  function seedOf(...xs: any[]) { let h = 2166136261; for (const ch of xs.join('|')) { h ^= ch.charCodeAt(0); h = Math.imul(h, 16777619) } return h >>> 0 }
  async function ensureLg(env: any) {
    for (const q of ["CREATE TABLE IF NOT EXISTS pj_league (cid TEXT NOT NULL, wk TEXT NOT NULL, sp TEXT NOT NULL, j TEXT NOT NULL, ver INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (cid, wk, sp))",
      "CREATE TABLE IF NOT EXISTS pj_lentry (cid TEXT NOT NULL, wk TEXT NOT NULL, sp TEXT NOT NULL, uid TEXT NOT NULL, created_at TEXT, PRIMARY KEY (cid, wk, sp, uid))"]) { try { await env.DB.prepare(q).run() } catch (_e) {} }
  }
  async function lgLoad(env: any, cid: string, wk: string, sp: string) {
    const r = await env.DB.prepare('SELECT j, ver FROM pj_league WHERE cid=? AND wk=? AND sp=?').bind(cid, wk, sp).first()
    if (!r) return null
    try { return { L: JSON.parse(String(r.j)), ver: Number(r.ver) } } catch (_e) { return null }
  }
  async function lgSave(env: any, cid: string, wk: string, sp: string, L: any, ver: number) {
    if (!ver) { try { await env.DB.prepare('INSERT INTO pj_league (cid, wk, sp, j, ver) VALUES (?,?,?,?,1)').bind(cid, wk, sp, JSON.stringify(L)).run(); return true } catch (_e) { return false } }
    const r = await env.DB.prepare('UPDATE pj_league SET j=?, ver=ver+1 WHERE cid=? AND wk=? AND sp=? AND ver=?').bind(JSON.stringify(L), cid, wk, sp, ver).run()
    return !!(r && r.meta && Number(r.meta.changes) === 1)
  }
  // 名前（子どもの 本名は 出さない）：チーム名は「〇〇の 名前を つかわない」きまった 名前
  const TN = { bb: ['イーグルス', 'タイガース', 'ドラゴンズ', 'スターズ', 'ホークス', 'ライオンズ', 'マリンズ', 'ベアーズ', 'ファルコンズ', 'ウェーブズ', 'サンダーズ', 'フェニックス'], sc: ['FCブルー', 'FCレッド', 'ユナイテッド', 'シティ', 'ローヴァーズ', 'ワンダラーズ', 'アスレチック', 'レンジャーズ', 'FCグリーン', 'スターズFC', 'ウィングス', 'ヴィクトリー'] }
  // lv: weak＝★1の 中でも 弱め／mid＝★1〜2／strong＝★2〜3（練習試合の つよさ）
  async function cpuRoster(env: any, sp: string, lv?: string) {
    const ST = lv === 'strong' ? "CAST(json_extract(j,'$.st') AS INTEGER) >= 2" : lv === 'weak' ? "CAST(json_extract(j,'$.st') AS INTEGER) = 1" : "CAST(json_extract(j,'$.st') AS INTEGER) <= 2"
    const pickK = (rows: any[], seen: any) => { const c = rows.filter((x: any) => !seen[x.k]); if (lv === 'weak') c.sort((a: any, b: any) => weakScore(JSON.parse(String(a.j))) - weakScore(JSON.parse(String(b.j)))); return c[0] || null }
    if (sp === 'bb') {
      const want: any[] = [['捕手'], ['一塁手'], ['二塁手'], ['三塁手'], ['遊撃手'], ['外野手'], ['外野手'], ['外野手'], [''], [''], [''], [''], ['投手', '先発'], ['投手', '先発'], ['投手', '中継ぎ'], ['投手', '中継ぎ'], ['投手', '中継ぎ'], ['投手', '抑え']]
      const ids: any[] = [], seen: any = {}
      for (const w of want) {
        let q = "SELECT k, j FROM pj_players WHERE s='bb' AND " + ST, args: any[] = []
        if (w[0]) { q += " AND json_extract(j,'$.pos') LIKE ?"; args.push('%' + w[0] + '%') }
        if (w[1]) { q += " AND json_extract(j,'$.pos') LIKE ?"; args.push('%' + w[1] + '%') }
        if (w[0] !== '投手') q += " AND json_extract(j,'$.pos') NOT LIKE '投手%'"
        const r = await env.DB.prepare(q + ' ORDER BY RANDOM() LIMIT 12').bind(...args).all()
        const x = pickK((r && r.results) || [], seen), k = x ? String(x.k) : null
        if (k) seen[k] = 1
        ids.push(k ? Number(k.slice(1)) : null)
      }
      return { ids, order: [0, 1, 2, 3, 4, 5, 6, 7, 8] }
    }
    const roles: any[] = [['ゴールキーパー'], ['サイドバック'], ['センターバック'], ['センターバック'], ['サイドバック'], ['守備的MF'], ['攻撃的MF'], ['守備的MF'], ['ウイング'], ['センターフォワード'], ['ウイング'], [''], [''], [''], [''], ['']]
    const out: any[] = [], seen: any = {}
    for (const w of roles) {
      let q = "SELECT k, j FROM pj_players WHERE s='sc' AND " + ST, args: any[] = []
      if (w[0]) { q += " AND json_extract(j,'$.pos') = ?"; args.push(w[0]) } else q += " AND json_extract(j,'$.pos') <> 'ゴールキーパー'"
      const r = await env.DB.prepare(q + ' ORDER BY RANDOM() LIMIT 12').bind(...args).all()
      const x = pickK((r && r.results) || [], seen)
      if (x) { seen[x.k] = 1; try { out.push(String(JSON.parse(String(x.j)).mk || '').slice(1) || null) } catch (_e) { out.push(null) } } else out.push(null)
    }
    return { f: '4-3-3', L: out.slice(0, 11), B: out.slice(11).filter(Boolean) }
  }
  async function cpuCoach(env: any, sp: string) { const m = await env.DB.prepare('SELECT j FROM pj_players WHERE s=? ORDER BY RANDOM() LIMIT 1').bind(sp + 'm').first(); try { return m ? String(JSON.parse(String(m.j)).n) : '' } catch (_e) { return '' } }
  function schedule(n: number) {
    // 円の まわし方（6チーム → 5回戦 × 3試合）
    const t = Array.from({ length: n }, (_, i) => i), R: any[] = []
    for (let r = 0; r < n - 1; r++) { const m: any[] = []; for (let i = 0; i < n / 2; i++) m.push(r % 2 ? [t[n - 1 - i], t[i]] : [t[i], t[n - 1 - i]]); R.push(m); t.splice(1, 0, t.pop()) }
    return R
  }
  async function weekDays(c: any, w: any, wk: string) {
    const rc = w.classId || w.restCid || ''
    const rest = rc ? await d.classRest(c.env, rc) : {}
    const out: string[] = []
    for (let i = 0; i < 5; i++) { const dk = d.addDay(wk, i); if (!d.isRest(dk, rest)) out.push(dk) }
    return out
  }
  // 🏆 PJ_LG_AUTO_V1 自動で リーグに 出る 子：その スポーツの 選手が そろっている（サッカー 11人・野球 野手9人＋投手1人）、「休む」に していない
  function hasTeam(st: any, sp: string, P: any) {
    const ks = (st.ro || []).map((r: any) => r.k).filter((k: string) => (k[0] === 'b') === (sp === 'bb'))
    if (sp === 'sc') return ks.length >= 11
    let pit = 0, bat = 0; ks.forEach((k: string) => { if (/^投手/.test((P && P[k] && P[k].pos) || '')) pit++; else bat++ })
    return P ? (pit >= 1 && bat >= 9) : ks.length >= 12
  }
  async function autoMembers(c: any, cid: string, sp: string, wk?: string, have?: string[]) {
    if (!cid || /^[GT]:/.test(cid)) return []
    const r = await c.env.DB.prepare("SELECT p.user_id AS u, p.st AS st FROM pj_user p JOIN class_members cm ON cm.user_id=p.user_id AND cm.class_id=? JOIN users u ON u.id=p.user_id AND u.role='student'").bind(cid).all()
    const out: string[] = [], idle: any[] = []
    for (const x of ((r && r.results) || []) as any[]) {
      let st: any = {}; try { st = JSON.parse(String(x.st || '{}')) } catch (_e) { continue }
      if (st.lgOff && st.lgOff[sp]) continue
      // 🏆 PJ_LG_ACTIVE_V1（2026-12-09 先生の指示）この 2週間 先生PJを やっていない 子は 自動では 出さない（自分で「参加」を おせば 出られる）
      if (wk) {
        const cut = d.addDay(wk, -14), lvMax = Object.keys(st.lv || {}).sort().pop() || ''
        const last = [st.vd, st.by && st.by.d, st.pr && st.pr.d, lvMax].map((x: any) => String(x || '')).sort().pop() || ''
        if (last < cut) { idle.push({ u: String(x.u), st, last }); continue }
      }
      let P: any = null
      if (sp === 'bb') { const ks = (st.ro || []).map((q: any) => q.k).filter((k: string) => k[0] === 'b'); if (ks.length < 10) continue; P = await players(c.env, ks) }
      if (hasTeam(st, sp, P)) out.push(String(x.u))
    }
    // PJ_LG_ACTIVE_V1（12/9 先生：最低でも 1リーグは 維持）やっている 子が 6チームに たりなければ、チームの ある 子を 最近 やった じゅんに たす
    const cnt = () => { const m: any = {}; out.concat(have || []).forEach((u) => { m[u] = 1 }); return Object.keys(m).length }
    if (cnt() < LG_SIZE && idle.length) {
      idle.sort((a: any, b: any) => (a.last < b.last ? 1 : a.last > b.last ? -1 : 0))
      for (const y of idle) {
        if (cnt() >= LG_SIZE) break
        let P: any = null
        if (sp === 'bb') { const ks = (y.st.ro || []).map((q: any) => q.k).filter((k: string) => k[0] === 'b'); if (ks.length < 10) continue; P = await players(c.env, ks) }
        if ((have || []).indexOf(y.u) < 0 && hasTeam(y.st, sp, P)) out.push(y.u)
      }
    }
    return out
  }
  async function buildLeague(c: any, w: any, cid: string, wk: string, sp: string) {
    const er = await c.env.DB.prepare('SELECT uid FROM pj_lentry WHERE cid=? AND wk=? AND sp=? ORDER BY created_at, uid').bind(cid, wk, sp).all()
    let uids = ((er && er.results) || []).map((x: any) => String(x.uid))
    // 🏆 PJ_LG_AUTO_V1 チームが ある 子は 自動で 参加（「休む」に している 子は のぞく）。クラスの リーグだけ
    try { (await autoMembers(c, cid, sp, wk, uids)).forEach((u: string) => { if (uids.indexOf(u) < 0) uids.push(u) }) } catch (_e) {}
    if (!uids.length) return null
    const seed = seedOf(cid, wk, sp)
    uids = uids.map((u: string, i: number) => ({ u, r: seedOf(seed, u, i) })).sort((a: any, b: any) => a.r - b.r).map((x: any) => x.u)
    const ng = Math.ceil(uids.length / LG_SIZE), groups: any[] = []
    const names = (TN as any)[sp].slice()
    let ni = 0
    for (let g = 0; g < ng; g++) {
      const mem = uids.filter((_: any, i: number) => i % ng === g)
      const teams: any[] = []
      for (const u of mem) { let nm = ''; try { const L0 = await load(c.env, u); nm = tnName(sp, (L0.st.tn || {})[sp]) } catch (_e) {} if (!nm) nm = names[(ni++) % names.length]; let k = 2, base = nm; while (teams.some((t: any) => t.name === nm)) nm = base + '②③④⑤⑥'.charAt(k++ - 2); teams.push({ uid: u, name: nm }) }
      while (teams.length < LG_SIZE) teams.push({ cpu: 1, name: 'CPU ' + names[(ni++) % names.length], roster: await cpuRoster(c.env, sp), coach: await cpuCoach(c.env, sp) })
      groups.push({ teams })
    }
    const days = await weekDays(c, w, wk)
    const sch = schedule(LG_SIZE), matches: any[] = []
    groups.forEach((g: any, gi: number) => sch.forEach((round: any, r: number) => { if (r >= days.length) return; round.forEach((p: any, m: number) => matches.push({ id: 'g' + gi + 'r' + r + 'm' + m, g: gi, r, a: p[0], b: p[1], day: days[r], seed: seedOf(seed, gi, r, m) & 2147483647 })) }))
    return { sp, wk, groups, matches, days, snap: {}, res: {}, t: LG_TIME }
  }
  function played(L: any, m: any, ctx: any, w: any) { if (m.day < ctx.today) return true; if (m.day > ctx.today) return false; return w.test || nowHM() >= L.t }
  // その日の オーダーを こおらせる（子どもの オーダーが たりなければ サーバで おまかせ）
  // 🩹 PJ_LG_HELP_V1（2026-12-09）引退で 選手が たりない チーム → あいている 所に CPUの 助っ人（弱め）を 入れる。null の まま だと 試合が うごかず リーグが 止まっていた
  async function patchHoles(env: any, sp: string, s: any) {
    if (!s) return 0
    let cpu: any = null, n = 0
    const get = async () => cpu || (cpu = await cpuRoster(env, sp, 'weak'))
    if (sp === 'bb') {
      const ids: any[] = Array.isArray(s.ids) ? s.ids.slice(0, 18) : []
      while (ids.length < 18) ids.push(null)
      if (!ids.some((x: any) => x == null)) return 0
      const C = await get(), have: any = {}; ids.forEach((x: any) => { if (x != null) have[x] = 1 })
      for (let i = 0; i < 18; i++) {
        if (ids[i] != null) continue
        let k = C.ids[i]
        if (k == null || have[k]) k = (C.ids as any[]).filter((x: any) => x != null && !have[x] && (i < 12 ? C.ids.indexOf(x) < 12 : C.ids.indexOf(x) >= 12))[0]
        if (k != null) { ids[i] = k; have[k] = 1; n++ }
      }
      if (ids[13] == null && ids[12] != null) ids[13] = ids[12]
      s.ids = ids
      if (!Array.isArray(s.order) || s.order.length !== 9) s.order = [0, 1, 2, 3, 4, 5, 6, 7, 8]
    } else {
      const Lx: any[] = Array.isArray(s.L) ? s.L.slice(0, 11) : []
      while (Lx.length < 11) Lx.push(null)
      const B: any[] = Array.isArray(s.B) ? s.B.filter(Boolean) : []
      if (!Lx.some((x: any) => !x) && B.length >= 5) return 0
      const C = await get(), have: any = {}; Lx.concat(B).forEach((x: any) => { if (x) have[x] = 1 })
      const pool = (C.L as any[]).slice(1).concat(C.B as any[]).filter((x: any) => x)
      for (let i = 0; i < 11; i++) {
        if (Lx[i]) continue
        let k = i === 0 ? C.L[0] : C.L[i]
        if (!k || have[k]) k = i === 0 ? null : pool.filter((x: any) => !have[x])[0]
        if (k) { Lx[i] = k; have[k] = 1; n++ }
      }
      while (B.length < 5) { const k = pool.filter((x: any) => !have[x])[0]; if (!k) break; B.push(k); have[k] = 1; n++ }
      s.L = Lx; s.B = B
      if (!s.f) s.f = '4-3-3'
    }
    if (n) s.help = (Number(s.help) || 0) + n
    return n
  }
  async function lineupOf(c: any, sp: string, uid: string) {
    const s = await lineupRaw(c, sp, uid)
    try { await patchHoles(c.env, sp, s) } catch (_e) {}
    return s
  }
  async function lineupRaw(c: any, sp: string, uid: string) {
    const L0 = await load(c.env, uid)
    const st = L0.st, od = cleanOrder(st)[sp] || {}
    const coach = st.cm && st.cm[sp] ? String(st.cm[sp]).slice(3) : ''
    const keys = st.ro.map((r: any) => r.k).filter((k: string) => (k[0] === 'b') === (sp === 'bb'))
    const P = await players(c.env, keys)
    const isP = (k: string) => /^投手/.test((P[k] && P[k].pos) || '')
    const score = (k: string) => { const a = (P[k] && P[k].ab) || {}; let s = 0; Object.keys(a).forEach((x) => { s += Number(a[x]) || 0 }); return s + ((P[k] && P[k].st) || 1) * 30 }
    const used: any = {}
    const best = (f: any) => { const k = keys.filter((x: string) => !used[x] && P[x] && f(x)).sort((a: string, b: string) => score(b) - score(a))[0]; if (k) used[k] = 1; return k || null }
    if (sp === 'bb') {
      const POS = ['C', '1B', '2B', '3B', 'SS', 'LF', 'CF', 'RF', 'DH'], RE: any = { C: /捕手/, '1B': /一塁手/, '2B': /二塁手/, '3B': /三塁手/, SS: /遊撃手/, LF: /外野手/, CF: /外野手/, RF: /外野手/, DH: null }
      const field: any = {}; (od.L || []).forEach((x: any) => { field[x.p] = x.k; used[x.k] = 1 })
      const grp: any = {}; ['SP', 'RP', 'CL', 'BN'].forEach((g) => { grp[g] = (od[g] || []).slice(); grp[g].forEach((k: string) => { used[k] = 1 }) })
      POS.forEach((p) => { if (!field[p]) field[p] = best((k: string) => !isP(k) && (!RE[p] || RE[p].test(P[k].pos))) || best((k: string) => !isP(k)) })
      while (grp.SP.length < 2) { const k = best((x: string) => isP(x) && /先発/.test(P[x].pos)) || best(isP); if (!k) break; grp.SP.push(k) }
      if (!grp.CL.length) { const k = best((x: string) => isP(x) && /抑え/.test(P[x].pos)) || best(isP); if (k) grp.CL.push(k) }
      while (grp.RP.length < 3) { const k = best(isP); if (!k) break; grp.RP.push(k) }
      while (grp.BN.length < 3) { const k = best((x: string) => !isP(x)); if (!k) break; grp.BN.push(k) }
      if (grp.SP.length === 1) grp.SP.push(grp.SP[0])
      const num = (k: any) => k ? Number(String(k).slice(1)) : null
      const ids = POS.map((p) => num(field[p])).concat([0, 1, 2].map((i) => num(grp.BN[i])), [0, 1].map((i) => num(grp.SP[i])), [0, 1, 2].map((i) => num(grp.RP[i])), [num(grp.CL[0])])
      const ord = (od.L || []).length === 9 ? od.L.map((x: any) => POS.indexOf(x.p)) : [0, 1, 2, 3, 4, 5, 6, 7, 8]
      return { ids, order: ord, coach }
    }
    const F: any = { '4-4-2': ['GK', 'D', 'D', 'D', 'D', 'M', 'M', 'M', 'M', 'F', 'F'], '4-3-3': ['GK', 'D', 'D', 'D', 'D', 'M', 'M', 'M', 'F', 'F', 'F'], '4-2-3-1': ['GK', 'D', 'D', 'D', 'D', 'M', 'M', 'F', 'M', 'F', 'F'], '3-5-2': ['GK', 'D', 'D', 'D', 'D', 'M', 'M', 'M', 'D', 'F', 'F'], '3-4-2-1': ['GK', 'D', 'D', 'D', 'D', 'M', 'M', 'D', 'M', 'M', 'F'] }
    const f = F[od.f] ? od.f : '4-3-3', L = (od.L || []).slice(0, 11), B = (od.B || []).slice()
    L.forEach((k: any) => { if (k) used[k] = 1 }); B.forEach((k: any) => { used[k] = 1 })
    const G: any = { GK: /ゴールキーパー/, D: /センターバック|サイドバック/, M: /守備的MF|攻撃的MF/, F: /ウイング|センターフォワード/ }
    F[f].forEach((r: string, i: number) => { if (!L[i]) L[i] = best((k: string) => G[r].test(P[k].pos)) || (r === 'GK' ? null : best((k: string) => !G.GK.test(P[k].pos))) })
    while (B.length < 5) { const k = best(() => true); if (!k) break; B.push(k) }
    const mk = (k: any) => k && P[k] && P[k].mk ? String(P[k].mk).slice(1) : null
    return { f, L: L.map(mk), B: B.map(mk).filter(Boolean), coach }
  }
  async function freeze(c: any, w: any, L: any, ctx: any) {
    let ch = false
    for (const m of L.matches) {
      if (!played(L, m, ctx, w) || L.snap[m.r + ':' + m.g]) continue
      const g = L.groups[m.g], snap: any[] = []
      for (const t of g.teams) snap.push(t.cpu ? Object.assign({}, t.roster, { coach: t.coach }) : await lineupOf(c, L.sp, t.uid))
      L.snap[m.r + ':' + m.g] = snap; ch = true
    }
    return ch
  }
  function standings(L: any, gi: number) {
    const g = L.groups[gi], T = g.teams.map((t: any, i: number) => ({ i, name: t.name, cpu: !!t.cpu, w: 0, l: 0, dr: 0, gf: 0, ga: 0, pt: 0 }))
    L.matches.filter((m: any) => m.g === gi && L.res[m.id]).forEach((m: any) => {
      const [x, y] = L.res[m.id], A = T[m.a], B = T[m.b]
      A.gf += x; A.ga += y; B.gf += y; B.ga += x
      if (x > y) { A.w++; B.l++; A.pt += 3 } else if (x < y) { B.w++; A.l++; B.pt += 3 } else { A.dr++; B.dr++; A.pt++; B.pt++ }
    })
    return T.sort((a: any, b: any) => b.pt - a.pt || (b.gf - b.ga) - (a.gf - a.ga) || b.gf - a.gf || a.i - b.i)
  }
  // 🏆 PJ_LG_FINAL_V1（2026-12-02 先生の指示・12/7の 週から）リーグが おわったら 各グループの 1位（CPUでも）どうしで 決勝戦。優勝で +1000コイン（CPUが 優勝したら なし）
  const LG_FINAL_T = '13:05', LG_FINAL_PRIZE = 1000, LG_FINAL_GROUP = 200, LG_FINAL_FROM = '2026-12-07'
  function finPlayed(L: any, ctx: any, w: any) { const f = L.fin; if (!f) return false; if (f.day < ctx.today) return true; if (f.day > ctx.today) return false; return w.test || nowHM() >= f.t }
  function tryFinal(L: any, wk: string) {
    if (L.fin || wk < LG_FINAL_FROM || !L.groups || L.groups.length < 2 || !L.matches.length) return false
    if (L.matches.some((m: any) => !L.res[m.id])) return false
    const tops: any[] = []
    L.groups.forEach((_g: any, gi: number) => { const t = standings(L, gi)[0]; if (t) tops.push({ g: gi, i: t.i, pt: t.pt, gd: t.gf - t.ga, gf: t.gf }) })   // 12/2 先生：CPUが 1位なら CPUが 決勝に 出る
    if (tops.length < 2) return false
    tops.sort((a: any, b: any) => b.pt - a.pt || b.gd - a.gd || b.gf - a.gf || a.g - b.g)
    L.fin = { a: tops[0], b: tops[1], day: L.days[L.days.length - 1], t: LG_FINAL_T, seed: seedOf(wk, L.sp, 'final') }
    return true
  }
  function finTeam(L: any, x: any) { return L.groups[x.g] && L.groups[x.g].teams[x.i] }
  async function finFreeze(c: any, L: any) {
    if (L.fsnap || !L.fin) return false
    const one = async (x: any) => { const t = finTeam(L, x); return t.cpu ? Object.assign({}, t.roster, { coach: t.coach }) : await lineupOf(c, L.sp, t.uid) }
    L.fsnap = [await one(L.fin.a), await one(L.fin.b)]
    return true
  }
  // 決勝の 優勝 +1000。優勝チームと 同じ グループの ほかの 子にも +200（PJ_LG_FINAL_V1・先生の指示）。家庭学習が たりないと 🔒
  async function finPrize(c: any, L: any, wk: string, sp: string) {
    const win = L.fwin === 1 ? L.fin.b : L.fin.a, g = L.groups[win.g]
    if (!g) return
    const days: string[] = (L.days || []).slice(), need = Math.ceil(days.length / 2)
    for (let i = 0; i < g.teams.length; i++) {
      const tm = g.teams[i]
      if (!tm || tm.cpu || !tm.uid) continue
      const champ = i === win.i
      let lock: any = null
      try {
        if (days.length) {
          const r: any = await c.env.DB.prepare('SELECT count(DISTINCT day_key) AS n FROM homework_submissions WHERE user_id=? AND day_key IN (' + days.map(() => '?').join(',') + ') AND COALESCE(rest_day,0)=0').bind(String(tm.uid), ...days).first()
          const n = Number(r && r.n) || 0
          if (n < need) lock = { need: Math.max(1, need - n), from: jstToday() }
        }
      } catch (_e) {}
      await pjPushGift(c.env, String(tm.uid), Object.assign({ id: (champ ? 'lgF' : 'lgFg') + sp + wk, t: 'lg', sp, wk, rank: champ ? 'final' : 'finalg', coins: champ ? LG_FINAL_PRIZE : LG_FINAL_GROUP }, lock ? { lock } : {}))
    }
  }
  function finView(L: any, ctx: any, w: any, wk: string) {
    if (!L.fin) return (wk >= LG_FINAL_FROM && L.groups && L.groups.length >= 2) ? { pending: true, t: LG_FINAL_T, prize: LG_FINAL_PRIZE, gp: LG_FINAL_GROUP, day: L.days && L.days[L.days.length - 1] } : null
    const A = finTeam(L, L.fin.a), B = finTeam(L, L.fin.b)
    return { a: A && A.name, b: B && B.name, ga: L.fin.a.g, gb: L.fin.b.g, day: L.fin.day, t: L.fin.t, done: finPlayed(L, ctx, w), res: L.fres || null, win: L.fres ? (L.fwin || 0) : null, me: (A && A.uid === String(w.sid)) ? 0 : (B && B.uid === String(w.sid)) ? 1 : -1, prize: LG_FINAL_PRIZE, gp: LG_FINAL_GROUP }
  }
  async function lgCtx(c: any) {
    await ensureLg(c.env)
    const b = await begin(c); if (b.res) return b
    const sp = (c.req.query('s') || '') === 'sc' ? 'sc' : 'bb'
    const prev = c.req.query('prev') === '1'   // PJ_LG_PRIZE_V1 先週の リーグ（結果の のこりを 出して、賞を わたす）
    return Object.assign(b, { sp, cid: lgCid(b.w), wk: prev ? d.addDay(mondayOf(b.ctx.today), -7) : mondayOf(b.ctx.today), prev })
  }
  // 🏆 PJ_LG_PRIZE_V1（2026-11-10）リーグの 順位で コイン：優勝 2000・2位 1000・3位 500・参加 200（CPUは なし）
  //   週が おわって、ぜんぶの 試合の 結果が そろったら、子どもの「ごほうび」に 入れる（アプリでも 先生PJでも うけとれる）。1回だけ（L.pz）
  async function lgPrize(c: any, w: any, cid: string, wk: string, sp: string, row: any) {
    if (w.test || !row || /^[GT]:/.test(cid)) return false
    const L = row.L
    if (L.pz) return false
    if (wk >= mondayOf(jstToday())) return false
    if (L.matches.some((m: any) => !L.res[m.id])) return false
    const pz: any = {}
    L.groups.forEach((g: any, gi: number) => {
      standings(L, gi).forEach((t: any, rk: number) => { const tm = g.teams[t.i]; if (tm && !tm.cpu && tm.uid) pz[tm.uid] = { rank: rk + 1, coins: LG_PRIZE[rk] || LG_PRIZE_JOIN, g: gi } })
    })
    // 📚 PJ_LG_HW_V1（2026-11-25 先生の指示）その週の 学校の日の 半分以上 家庭学習を 出した子だけ 賞金。出していない子は 順位だけ（コイン 0）
    try {
      const days: string[] = (L.days || []).slice(), need = Math.ceil(days.length / 2)
      const ids = Object.keys(pz)
      if (days.length && ids.length) {
        const r: any = await c.env.DB.prepare('SELECT user_id AS u, count(DISTINCT day_key) AS n FROM homework_submissions WHERE user_id IN (' + ids.map(() => '?').join(',') + ') AND day_key IN (' + days.map(() => '?').join(',') + ') AND COALESCE(rest_day,0)=0 GROUP BY user_id').bind(...ids, ...days).all()
        const hn: any = {}; ((r && r.results) || []).forEach((x: any) => { hn[String(x.u)] = Number(x.n) || 0 })
        ids.forEach((u) => { const n = hn[u] || 0; pz[u].hw = n; pz[u].need = need; if (n < need) { pz[u].orig = pz[u].coins; pz[u].coins = 0; pz[u].nohw = 1 } })
      }
    } catch (_e) {}
    L.pz = pz
    if (!(await lgSave(c.env, cid, wk, sp, L, row.ver))) return false
    for (const u of Object.keys(pz)) {
      // PJ_LG_LOCK_V1（11/30 先生の指示）家庭学習が 足りない子にも ごほうびは とどく。ただし 🔒。これから 家庭学習を あと N日 出すと 受け取れる
      const lock = pz[u].nohw ? { need: Math.max(1, (Number(pz[u].need) || 1) - (Number(pz[u].hw) || 0)), from: jstToday() } : null
      const amt = lock ? (Number(pz[u].orig) || 0) : pz[u].coins
      if (!amt) continue
      for (let i = 0; i < 3; i++) {
        const U = await load(c.env, u)
        U.st.pg = (U.st.pg || []).filter((x: any) => x.id !== 'lg' + sp + wk).concat([Object.assign({ id: 'lg' + sp + wk, t: 'lg', sp, wk, rank: pz[u].rank, coins: amt }, lock ? { lock } : {})]).slice(-20)
        if (await save(c.env, u, U.st, U.ver)) break
      }
    }
    return true
  }
  async function lgView(c: any, b: any, sp: string) {
    const { w, ctx, cid, wk } = b
    let row = await lgLoad(c.env, cid, wk, sp)
    const buildOk = w.test || ctx.today > wk || nowHM() >= LG_BUILD
    if (!row && buildOk && !b.prev) {
      const L = await buildLeague(c, w, cid, wk, sp)
      if (L) { await lgSave(c.env, cid, wk, sp, L, 0); row = await lgLoad(c.env, cid, wk, sp) }
    }
    const nwk = d.addDay(wk, 7)
    const ent = await c.env.DB.prepare('SELECT wk FROM pj_lentry WHERE cid=? AND sp=? AND uid=? AND wk IN (?,?)').bind(cid, sp, String(w.sid), wk, nwk).all()
    const myE: any = {}; ((ent && ent.results) || []).forEach((x: any) => { myE[x.wk] = 1 })
    const out: any = { ok: true, sp, wk, today: ctx.today, now: nowHM(), time: LG_TIME, entryThis: !!myE[wk], entryNext: !!myE[nwk], canEnterThis: !row && !buildOk, test: !!w.test, league: null }
    // PJ_LG_AUTO_V1 自動参加の ようす（クラスの 子だけ）
    if (!w.test && cid && !/^[GT]:/.test(cid)) { out.autoOn = true; out.autoOff = !!(b.st.lgOff && b.st.lgOff[sp]); out.hasTeam = hasTeam(b.st, sp, null) }
    if (!row) return out
    const L = row.L
    // PJ_LG_REST_V1 リーグを 作った あとで 先生が 休みの日を 入れたら、まだ 来ていない 休みの日の 試合を とりのぞく
    try {
      const wd = await weekDays(c, w, wk)
      const drop = (L.days || []).filter((dk: string) => wd.indexOf(dk) < 0 && dk > ctx.today)
      if (drop.length) {
        L.days = L.days.filter((dk: string) => drop.indexOf(dk) < 0)
        L.matches = L.matches.filter((m: any) => drop.indexOf(m.day) < 0)
        if (await lgSave(c.env, cid, wk, sp, L, row.ver)) row.ver++
      }
    } catch (_e) {}
    if (await freeze(c, w, L, ctx)) { if (await lgSave(c.env, cid, wk, sp, L, row.ver)) row.ver++ }
    // PJ_LG_HELP_V1 もう こおらせた ぶんで、まだ 結果の ない 試合に あなが あれば 助っ人で うめる
    try {
      let fx = 0
      for (const key of Object.keys(L.snap || {})) {
        const [r, g] = key.split(':').map(Number)
        if (!L.matches.some((m: any) => m.r === r && m.g === g && !L.res[m.id])) continue
        for (let i = 0; i < (L.snap[key] || []).length; i++) { const t = L.groups[g] && L.groups[g].teams[i]; if (t && !t.cpu) fx += await patchHoles(c.env, sp, L.snap[key][i]) }
      }
      if (L.fsnap && !L.fres) for (const s2 of L.fsnap) fx += await patchHoles(c.env, sp, s2)
      if (fx) { if (await lgSave(c.env, cid, wk, sp, L, row.ver)) row.ver++ }
    } catch (_e) {}
    if (b.prev) { try { if (await lgPrize(c, w, cid, wk, sp, row)) row = await lgLoad(c.env, cid, wk, sp) } catch (_e) {} }   // PJ_LG_PRIZE_V1
    try { const L2 = row.L; if (tryFinal(L2, wk)) { if (await lgSave(c.env, cid, wk, sp, L2, row.ver)) row.ver++ } out.final = finView(row.L, ctx, w, wk) } catch (_e) {}   // PJ_LG_FINAL_V1
    const gi = L.groups.findIndex((g: any) => g.teams.some((t: any) => t.uid === String(w.sid)))
    if (gi < 0) { out.league = { joined: false, groups: L.groups.length }; return out }
    const me = L.groups[gi].teams.findIndex((t: any) => t.uid === String(w.sid))
    const views = ((b.st.lv || {})[wk] || {})
    out.league = {
      joined: true, g: gi, groups: L.groups.length, me, teams: L.groups[gi].teams.map((t: any) => ({ name: t.name, cpu: !!t.cpu })),
      days: L.days, table: standings(L, gi),
      matches: L.matches.filter((m: any) => m.g === gi).map((m: any) => ({ id: m.id, r: m.r, a: m.a, b: m.b, day: m.day, done: played(L, m, ctx, w), res: L.res[m.id] || null, frozen: !!L.snap[m.r + ':' + m.g], views: Number(views[sp + ':' + m.id]) || 0 }))
    }
    return out
  }
  app.get('/api/pj/league', async (c: any) => {
    const b = await lgCtx(c); if (b.res) return b.res
    return c.json(await lgView(c, b, b.sp))
  })
  // PJ_LG_AUTO_V1 自動参加を 休む／また 出る
  app.post('/api/pj/league/auto', async (c: any) => {
    await ensureLg(c.env)
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb', cid = lgCid(b.w), wk0 = mondayOf(b.ctx.today)
    b.st.lgOff = b.st.lgOff || {}
    if (body && body.on === false) { b.st.lgOff[sp] = 1; await c.env.DB.prepare('DELETE FROM pj_lentry WHERE cid=? AND wk>? AND sp=? AND uid=?').bind(cid, wk0, sp, String(b.w.sid)).run() }
    else delete b.st.lgOff[sp]
    if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
    return c.json(await lgView(c, Object.assign(b, { cid, wk: wk0 }), sp))
  })
  app.post('/api/pj/league/enter', async (c: any) => {
    await ensureLg(c.env)
    const b = await begin(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb', cid = lgCid(b.w), wk0 = mondayOf(b.ctx.today)
    const wk = body && body.week === 'this' ? wk0 : d.addDay(wk0, 7)
    if (body && body.week === 'this') { const row = await lgLoad(c.env, cid, wk0, sp); if (row || (!b.w.test && (b.ctx.today > wk0 || nowHM() >= LG_BUILD))) return err(c, 409, 'closed') }
    if (body && body.on === false) await c.env.DB.prepare('DELETE FROM pj_lentry WHERE cid=? AND wk=? AND sp=? AND uid=?').bind(cid, wk, sp, String(b.w.sid)).run()
    else await c.env.DB.prepare("INSERT OR IGNORE INTO pj_lentry (cid, wk, sp, uid, created_at) VALUES (?,?,?,?,datetime('now'))").bind(cid, wk, sp, String(b.w.sid)).run()
    return c.json(await lgView(c, Object.assign(b, { cid, wk: wk0 }), sp))
  })
  // 試合の じゅんび（計算 または 観戦）：両チームの こおらせた オーダーと たねを わたす
  async function fixture(c: any, b: any, sp: string, mid: string) {
    const row = await lgLoad(c.env, b.cid, b.wk, sp)
    if (!row) return null
    const L = row.L
    if (mid === 'final') {   // PJ_LG_FINAL_V1
      if (!L.fin || !finPlayed(L, b.ctx, b.w)) return null
      let ff = await finFreeze(c, L)
      if (!L.fres) { try { for (const i of [0, 1]) { const t = finTeam(L, i ? L.fin.b : L.fin.a); if (t && !t.cpu && await patchHoles(c.env, sp, L.fsnap[i])) ff = true } } catch (_e) {} }   // PJ_LG_HELP_V1
      if (ff) await lgSave(c.env, b.cid, b.wk, sp, L, row.ver)
      return { id: 'final', r: 9, seed: L.fin.seed, names: [finTeam(L, L.fin.a).name, finTeam(L, L.fin.b).name], A: L.fsnap[0], B: L.fsnap[1], res: L.fres || null, day: L.fin.day }
    }
    const m = L.matches.find((x: any) => x.id === mid)
    if (!m || !played(L, m, b.ctx, b.w)) return null
    let fz = await freeze(c, b.w, L, b.ctx)
    const snap = L.snap[m.r + ':' + m.g]; if (!snap) return null
    const g = L.groups[m.g]
    if (!L.res[m.id]) { try { for (const i of [m.a, m.b]) if (!g.teams[i].cpu && await patchHoles(c.env, sp, snap[i])) fz = true } catch (_e) {} }   // PJ_LG_HELP_V1
    if (fz) await lgSave(c.env, b.cid, b.wk, sp, L, row.ver)
    return { id: m.id, r: m.r, seed: m.seed, names: [g.teams[m.a].name, g.teams[m.b].name], A: snap[m.a], B: snap[m.b], res: L.res[m.id] || null }
  }
  app.post('/api/pj/league/fixture', async (c: any) => {
    const b = await lgCtx(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb'
    const fx = await fixture(c, b, sp, String(body && body.mid || ''))
    if (!fx) return err(c, 409, 'not_ready')
    if (body && body.watch) {
      const day = (L0: any) => L0
      const pr = await practiceInfo(c, b.w, b.st, b.ctx)
      const m = fx.id === 'final' ? { day: (fx as any).day } : (await lgLoad(c.env, b.cid, b.wk, sp)).L.matches.find((x: any) => x.id === fx.id)
      if (!b.w.test) {
        if (m.day !== b.ctx.today) return err(c, 403, 'not_today')
        if (!pr.hw) return err(c, 403, 'practice_hw')
      }
      b.st.lv = b.st.lv || {}; Object.keys(b.st.lv).forEach((k) => { if (k < d.addDay(b.wk, -14)) delete b.st.lv[k] })
      const v = b.st.lv[b.wk] = b.st.lv[b.wk] || {}, key = sp + ':' + fx.id
      if (!b.w.test && (Number(v[key]) || 0) >= 2) return err(c, 403, 'watch_limit')
      v[key] = (Number(v[key]) || 0) + 1
      if (!(await save(c.env, b.w.sid, b.st, b.ver))) return err(c, 409, 'busy')
      void day
    }
    return c.json(Object.assign({ ok: true }, fx))
  })
  app.post('/api/pj/league/result', async (c: any) => {
    const b = await lgCtx(c); if (b.res) return b.res
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb'
    const sc = body && Array.isArray(body.sc) ? body.sc.map((x: any) => Math.max(0, Math.min(99, Math.floor(Number(x) || 0)))) : null
    if (!sc || sc.length !== 2) return err(c, 400, 'sc')
    for (let i = 0; i < 3; i++) {
      const row = await lgLoad(c.env, b.cid, b.wk, sp); if (!row) return err(c, 404, 'league')
      if (String(body.mid || '') === 'final') {   // PJ_LG_FINAL_V1 引き分けなら リーグの 成績が 上の チーム（a）が 優勝
        const L = row.L
        if (!L.fin || !finPlayed(L, b.ctx, b.w) || !L.fsnap) return err(c, 409, 'not_ready')
        if (L.fres) return c.json({ ok: true, res: L.fres })
        L.fres = sc; L.fwin = sc[1] > sc[0] ? 1 : 0
        if (await lgSave(c.env, b.cid, b.wk, sp, L, row.ver)) { if (!b.w.test) { try { await finPrize(c, L, b.wk, sp) } catch (_e) {} } return c.json({ ok: true, res: sc }) }
        continue
      }
      const L = row.L, m = L.matches.find((x: any) => x.id === String(body.mid || ''))
      if (!m || !played(L, m, b.ctx, b.w) || !L.snap[m.r + ':' + m.g]) return err(c, 409, 'not_ready')
      if (L.res[m.id]) return c.json({ ok: true, res: L.res[m.id] })
      L.res[m.id] = sc
      if (await lgSave(c.env, b.cid, b.wk, sp, L, row.ver)) {
        if (b.prev) { try { const r2 = await lgLoad(c.env, b.cid, b.wk, sp); await lgPrize(c, b.w, b.cid, b.wk, sp, r2) } catch (_e) {} }
        return c.json({ ok: true, res: sc })
      }
    }
    return err(c, 409, 'busy')
  })
  // 先生の ためし：今週の テストリーグを 作りなおす（先生 ＋ CPU 5）
  app.post('/api/pj/league/test-reset', async (c: any) => {
    const b = await lgCtx(c); if (b.res) return b.res
    if (!b.w.test) return err(c, 403, 'teacher_only')
    const body = await c.req.json().catch(() => ({}))
    const sp = body && body.sport === 'sc' ? 'sc' : 'bb'
    await c.env.DB.prepare('DELETE FROM pj_league WHERE cid=? AND sp=?').bind(b.cid, sp).run()
    await c.env.DB.prepare("INSERT OR IGNORE INTO pj_lentry (cid, wk, sp, uid, created_at) VALUES (?,?,?,?,datetime('now'))").bind(b.cid, b.wk, sp, String(b.w.sid)).run()
    return c.json(await lgView(c, b, sp))
  })

  // 先生の ためしモード（ためし用コインと 日付だけ。本物は うごかない）
  app.post('/api/pj/test', async (c: any) => {
    const b = await begin(c); if (b.res) return b.res
    if (!b.w.test) return err(c, 403, 'teacher_only')
    const body = await c.req.json().catch(() => ({}))
    const st = b.st
    if (body.act === 'day') st.off = (Number(st.off) || 0) + Math.max(1, Math.min(30, Math.floor(Number(body.n) || 1)))
    else if (body.act === 'coins') st.tc = (Number(st.tc) || 0) + 1000
    else if (body.act === 'reset') { const n = blank(); Object.keys(st).forEach((k) => delete st[k]); Object.assign(st, n) }
    else return err(c, 400, 'act')
    if (!(await save(c.env, b.w.sid, st, b.ver))) return err(c, 409, 'busy')
    const ctx = await dayCtx(c, b.w, st)
    retire(st, ctx); await save(c.env, b.w.sid, st, b.ver + 1)
    return c.json(await view(c, b.w, st, ctx))
  })

  // 選手データを D1 に 入れる（先生だけ。1回に 1まい）
  app.post('/api/pj/admin/import', async (c: any) => {
    await ensure(c.env)
    const u = c.get('user')
    if (!u || (u.role !== 'teacher' && u.role !== 'admin')) return err(c, 403, 'forbidden')
    const body = await c.req.json().catch(() => ({}))
    try { return c.json(await importPart(c.env, Math.floor(Number(body.part)))) } catch (e) { return err(c, 500, 'import_failed', { detail: String(e && e.message || e).slice(0, 200) }) }
  })

  // 🌟 PJ_SUPER_V1 先生が「スーパーレアスカウト券」を おくる（コンクールで えらばれた・とくべつな ときなど）
  //   本人の ごほうび一覧（st.pg）に 入る → 子どもが「券」か「1500コイン」を えらぶ（先生PJを やらない子は コインに できる）
  app.get('/api/teacher/pj/gift/:classId', async (c: any) => {
    await ensure(c.env)
    const u = c.get('user')
    if (!u || (u.role !== 'teacher' && u.role !== 'admin')) return err(c, 403, 'forbidden')
    const cid = c.req.param('classId')
    if (!(await d.ownsClass(c, u, cid))) return err(c, 404, 'class')
    const r: any = await c.env.DB.prepare("SELECT u.id AS id, u.name AS name, u.login_id AS lid, u.roster_no AS no FROM class_members cm JOIN users u ON u.id=cm.user_id AND u.role='student' WHERE cm.class_id=?").bind(cid).all()
    // 先生には 本名で 見せる（名簿の 本名マップ）。出席番号じゅん
    let rn: any = {}
    try { const m: any = await c.env.DB.prepare("SELECT value FROM admin_settings WHERE key='real_name_map' LIMIT 1").first(); rn = m ? JSON.parse(String(m.value)) : {} } catch (_e) {}
    const list = ((r && r.results) || []).map((x: any) => ({ id: String(x.id), name: String(rn[x.lid] || x.name || ''), nick: rn[x.lid] && x.name && rn[x.lid] !== x.name ? String(x.name) : '', no: x.no }))
    list.sort((a: any, b: any) => (Number(a.no) || 999) - (Number(b.no) || 999) || a.name.localeCompare(b.name, 'ja'))
    return c.json({ ok: true, students: list, coin: COIN_EQ.super })
  })
  app.post('/api/teacher/pj/gift', async (c: any) => {
    await ensure(c.env)
    const u = c.get('user')
    if (!u || (u.role !== 'teacher' && u.role !== 'admin')) return err(c, 403, 'forbidden')
    const body = await c.req.json().catch(() => ({}))
    const cid = String((body && body.classId) || '')
    if (!(await d.ownsClass(c, u, cid))) return err(c, 404, 'class')
    const ids: string[] = Array.isArray(body && body.userIds) ? body.userIds.map((x: any) => String(x)).slice(0, 60) : []
    const note = String((body && body.note) || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 40)
    let sent = 0
    const fail: string[] = []
    for (const sid of ids) {
      const m: any = await c.env.DB.prepare("SELECT 1 AS x FROM class_members cm JOIN users u ON u.id=cm.user_id AND u.role='student' WHERE cm.class_id=? AND cm.user_id=?").bind(cid, sid).first()
      if (!m) { fail.push(sid); continue }
      let ok = false
      for (let t = 0; t < 3 && !ok; t++) {
        const L = await load(c.env, sid)
        L.st.pg = (L.st.pg || []).concat([{ id: 's' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6), t: 'super', why: 'special', note }]).slice(-20)
        ok = await save(c.env, sid, L.st, L.ver)
      }
      if (ok) sent++; else fail.push(sid)
    }
    return c.json({ ok: true, sent, fail })
  })

  // 💰 COINLOG_V1 先生が 子どもの コインの 動き（何で ふえた・へった）を 見る
  app.get('/api/teacher/coinlog/:classId/:uid', async (c: any) => {
    const u = c.get('user')
    if (!u || (u.role !== 'teacher' && u.role !== 'admin')) return err(c, 403, 'forbidden')
    const cid = c.req.param('classId'), sid = c.req.param('uid')
    if (!(await d.ownsClass(c, u, cid))) return err(c, 404, 'class')
    const m: any = await c.env.DB.prepare("SELECT 1 AS x FROM class_members WHERE class_id=? AND user_id=?").bind(cid, sid).first()
    if (!m) return err(c, 404, 'student')
    const r: any = await c.env.DB.prepare("SELECT json_extract(state_json,'$.coins') AS coins, json_extract(state_json,'$.coinLog') AS log, json_extract(state_json,'$.oldCoinDailyStart') AS start, updated_at AS at FROM progress WHERE user_id=?").bind(sid).first()
    let log: any[] = []
    try { log = r && r.log ? JSON.parse(String(r.log)) : [] } catch (_e) {}
    return c.json({ ok: true, coins: r ? Number(r.coins) || 0 : 0, start: r ? r.start : null, at: r ? r.at : '', log: Array.isArray(log) ? log.slice(-200) : [] })
  })

  // クラスの ON/OFF（先生）
  app.get('/api/teacher/pj/class/:classId', async (c: any) => {
    await ensure(c.env)
    const u = c.get('user')
    if (!u || (u.role !== 'teacher' && u.role !== 'admin')) return err(c, 403, 'forbidden')
    const cid = c.req.param('classId')
    if (!(await d.ownsClass(c, u, cid))) return err(c, 404, 'class')
    const r = await c.env.DB.prepare('SELECT enabled FROM pj_class WHERE class_id=?').bind(cid).first()
    return c.json({ ok: true, enabled: !!(r && Number(r.enabled) === 1) })
  })
  app.put('/api/teacher/pj/class/:classId', async (c: any) => {
    await ensure(c.env)
    const u = c.get('user')
    if (!u || (u.role !== 'teacher' && u.role !== 'admin')) return err(c, 403, 'forbidden')
    const cid = c.req.param('classId')
    if (!(await d.ownsClass(c, u, cid))) return err(c, 404, 'class')
    const body = await c.req.json().catch(() => ({}))
    const en = body && body.enabled ? 1 : 0
    await c.env.DB.prepare("INSERT INTO pj_class (class_id, enabled, updated_at) VALUES (?, ?, datetime('now')) ON CONFLICT(class_id) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at").bind(cid, en).run()
    return c.json({ ok: true, enabled: !!en })
  })
}
