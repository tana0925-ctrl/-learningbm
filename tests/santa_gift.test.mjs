// 🎅 SANTA_GIFT_V1 のテスト：サンタ様を はじめて 仲間にしたら 先生PJの スーパーレアスカウト券 5まい（1人1回）
//   使い方: node tests/santa_gift.test.mjs ./app.after.mjs
import { FakeD1, SCHEMA } from './d1.mjs'
const BUNDLE = process.argv[2] || './app.after.mjs'
const SECRET = 'test-session-secret'
let pass = 0, fail = 0
const ok = (c, m) => { if (c) { pass++; console.log('PASS | ' + m) } else { fail++; console.log('FAIL | ' + m) } }
function b64u(buf) { return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') }
async function sign(p) { const e = new TextEncoder(); const d = b64u(e.encode(JSON.stringify(p))); const k = await crypto.subtle.importKey('raw', e.encode(SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return `v1.${d}.${b64u(new Uint8Array(await crypto.subtle.sign('HMAC', k, e.encode(d))))}` }
const db = new FakeD1(); db.db.exec(SCHEMA)
db.db.exec(`CREATE TABLE IF NOT EXISTS announcements (id TEXT PRIMARY KEY, class_id TEXT, teacher_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')))`)
db.db.exec(`CREATE TABLE IF NOT EXISTS student_weekly_plans (user_id TEXT, week_key TEXT, plan_approved INTEGER)`)
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('s1','student','s1','A',6,'')")
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('s2','student','s2','B',6,'')")
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('t1','teacher','t1','T',6,'')")
db._run("INSERT INTO classes (id, teacher_id, name) VALUES ('c1','t1','6-2')")
db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c1','s1')")
const app = (await import(BUNDLE)).default
const env = { DB: db, SESSION_SECRET: SECRET, AI: null, ASSETS: { fetch: async () => new Response('nf', { status: 404 }) } }
async function call(method, path, uid, role = 'student', body = {}) {
  const headers = { cookie: 'session=' + await sign({ id: uid, role, loginId: uid, isActive: true, iat: Math.floor(Date.now() / 1000) }), 'content-type': 'application/json' }
  const r = await app.fetch(new Request('http://x' + path, { method, headers, body: method === 'POST' ? JSON.stringify(body) : undefined }), env, { waitUntil() {}, passThroughOnException() {} })
  let j = null; try { j = await r.json() } catch (e) {}
  return { status: r.status, j }
}
// 先生PJの クラスの 子が すでに 券を もらっていたら、あとで クラスが OFF に なっても コインは 出ない（1人1回）
const gifts = (uid) => { const r = db._get('SELECT st FROM pj_user WHERE user_id=?', uid); return r ? (JSON.parse(r.st).pg || []) : [] }
// 先生PJが OFF の クラス
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('s3','student','s3','C',6,'')")
db._run("INSERT INTO classes (id, teacher_id, name) VALUES ('c2','t1','6-1')"); db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c2','s3')")
db._run("INSERT INTO progress (user_id, state_json) VALUES ('s3', ?)", JSON.stringify({ coins: 0 }))
let r = await call('POST', '/api/pj/santa-gift', 's3'); ok(r.j && r.j.ok && r.j.coins === 8000 && r.j.first, 'いちばん はじめ（先生PJなし）→ 5000＋ボーナス3000コイン（' + JSON.stringify(r.j) + '）')
db._run("INSERT INTO pj_class (class_id, enabled) VALUES ('c1', 1)")
r = await call('POST', '/api/pj/santa-gift', 's1'); ok(r.j && r.j.ok && r.j.choose, '先生PJの 子は まず「えらんでね」（' + JSON.stringify(r.j) + '）')
ok(gifts('s1').length === 0, 'えらぶ 前は まだ 何も わたさない')
r = await call('POST', '/api/pj/santa-gift', 's1', 'student', { pick: 'tk' }); ok(r.j && r.j.ok && r.j.n === 5 && !r.j.first, '券を えらぶ → 5まい（2番目なので ボーナスなし）（' + JSON.stringify(r.j) + '）')
let g = gifts('s1'); ok(g.filter((x) => x.t === 'super' && /^santa/.test(x.id)).length === 5, 'ごほうびに スーパーレアスカウト券が 5まい ある')
r = await call('POST', '/api/pj/santa-gift', 's1'); ok(r.j && r.j.already, '2回目：もう もらっている')
r = await call('POST', '/api/pj/santa-gift', 's1', 'student', { pick: 'coin' }); ok(r.j && r.j.already, '券の あとに コインを えらびなおしても 出ない')
// 先生PJの 子が コインを えらぶ
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('s4','student','s4','D',6,'')"); db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c1','s4')")
db._run("INSERT INTO progress (user_id, state_json) VALUES ('s4', ?)", JSON.stringify({ coins: 10 }))
r = await call('POST', '/api/pj/santa-gift', 's4', 'student', { pick: 'coin' }); const p4 = JSON.parse(db._get("SELECT state_json FROM progress WHERE user_id='s4'").state_json)
ok(r.j && r.j.coins === 5000 && p4.coins === 5010 && gifts('s4').length === 0, '先生PJの 子が コインを えらぶ → 5000コイン・券は なし')
r = await call('POST', '/api/pj/santa-gift', 's4', 'student', { pick: 'tk' }); ok(r.j && r.j.already && gifts('s4').length === 0, 'コインの あとに 券を えらびなおしても 出ない')
// 受けとったあと（ごほうびから 消えたあと）でも 2回目は 出ない
const st = JSON.parse(db._get('SELECT st FROM pj_user WHERE user_id=?', 's1').st); st.pg = []; db._run('UPDATE pj_user SET st=? WHERE user_id=?', JSON.stringify(st), 's1')
r = await call('POST', '/api/pj/santa-gift', 's1'); ok(r.j && r.j.already && gifts('s1').length === 0, '受けとった あとに もう一度 よんでも ふえない')
// 受けとり（claim）で 券が ふえる
db._run('UPDATE pj_user SET st=? WHERE user_id=?', JSON.stringify(Object.assign(st, { pg: [{ id: 'santa1', t: 'super', why: 'special', note: 'x' }] })), 's1')
r = await call('POST', '/api/pj/rewards/claim', 's1'); 
const r2 = await app.fetch(new Request('http://x/api/pj/rewards/claim', { method: 'POST', headers: { cookie: 'session=' + await sign({ id: 's1', role: 'student', loginId: 's1', isActive: true, iat: Math.floor(Date.now() / 1000) }), 'content-type': 'application/json' }, body: JSON.stringify({ id: 'santa1', pick: 'tk' }) }), env, { waitUntil() {}, passThroughOnException() {} })
const cj = await r2.json(); const st2 = JSON.parse(db._get('SELECT st FROM pj_user WHERE user_id=?', 's1').st)
ok(cj && cj.ok && Number((st2.tk || {}).super) >= 1, '受けとると スーパーレアスカウト券が ふえる（' + JSON.stringify(st2.tk) + '）')
// クラスに いない子・先生
db._run("INSERT INTO progress (user_id, state_json) VALUES ('s2', ?)", JSON.stringify({ coins: 100 }))
r = await call('POST', '/api/pj/santa-gift', 's2'); ok(r.j && r.j.ok && r.j.coins === 5000 && gifts('s2').length === 0, '先生PJを やっていない子 → 5000コイン（' + JSON.stringify(r.j) + '）')
const pr = JSON.parse(db._get("SELECT state_json FROM progress WHERE user_id='s2'").state_json); ok(pr.coins === 5100 && pr._pjGiftCoins === 5000, 'コインが サーバで ふえる（' + pr.coins + '）')
r = await call('POST', '/api/pj/santa-gift', 's2'); ok(r.j && r.j.already, '2回目は 出ない')
const pr2 = JSON.parse(db._get("SELECT state_json FROM progress WHERE user_id='s2'").state_json); ok(pr2.coins === 5100, 'コインは ふえない')
r = await call('POST', '/api/pj/santa-gift', 't1', 'teacher'); ok(r.j && r.j.ok === false, '先生 → 出ない')
// 🥇 いちばん はじめの 子が 券を えらぶ 場合（ためしに 1番の 記録を けして やりなおす）
db._run("DELETE FROM pj_meta WHERE k='santaFirst2026'")
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('s0','student','s0','Z',6,'')"); db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c1','s0')")
r = await call('POST', '/api/pj/santa-gift', 's0', 'student', { pick: 'tk' }); const g0 = gifts('s0')
ok(r.j && r.j.n === 7 && r.j.first && g0.filter((x) => x.t === 'super').length === 7 && g0.some((x) => x.id === 'santaF1'), 'いちばん はじめ（券）→ 5＋ボーナス2＝7まい（' + JSON.stringify(r.j) + '）')
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('s9','student','s9','Y',6,'')"); db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c1','s9')")
r = await call('POST', '/api/pj/santa-gift', 's9', 'student', { pick: 'tk' }); ok(r.j && r.j.n === 5 && !r.j.first, '2番目からは ボーナスなし')
// 📢 クラスへの おしらせ（出会った・仲間にした の 2つ。クラスごとに 1回だけ・名前なし）
const ann = (cid) => db.db.prepare('SELECT title, body FROM announcements WHERE class_id = ? ORDER BY rowid').all(cid)
ok(ann('c2').length === 1 && /仲間にした/.test(ann('c2')[0].title), 'クラスc2：「仲間にした」が 1つ')
ok(ann('c1').length === 1 && /仲間にした/.test(ann('c1')[0].title), 'クラスc1：何人 仲間にしても 1つだけ')
r = await call('POST', '/api/pj/santa-met', 's1'); ok(r.j && r.j.posted === true, '出会った → おしらせ')
r = await call('POST', '/api/pj/santa-met', 's4'); ok(r.j && r.j.posted === false, '同じ クラスで 2人目が 出会っても 出さない')
ok(ann('c1').length === 2 && /出会った/.test(ann('c1')[1].title), 'クラスc1：「出会った」も 1つ')
ok(!ann('c1').concat(ann('c2')).some((x) => /\bA\b|\bD\b|s1|s4/.test(x.title + x.body)), 'おしらせに 名前や IDは 出ない')
r = await call('POST', '/api/pj/santa-met', 's2'); ok(r.j && !r.j.posted && db.db.prepare("SELECT count(*) n FROM announcements WHERE class_id IS NULL").get().n === 0, 'クラスに いない子は 出さない')
console.log(`\n${pass}/${pass + fail} passed`); process.exit(fail ? 1 : 0)
