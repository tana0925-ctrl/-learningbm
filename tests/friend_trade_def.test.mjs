// 友達通信（交換・バトル）と 防衛戦ごほうび のテスト（12/18）
//   使い方: node tests/friend_trade_def.test.mjs ./app.after.mjs
import { FakeD1, SCHEMA } from './d1.mjs'
const BUNDLE = process.argv[2] || './app.after.mjs'
const SECRET = 'test-session-secret'
let pass = 0, fail = 0
const ok = (c, m) => { if (c) { pass++; console.log('PASS | ' + m) } else { fail++; console.log('FAIL | ' + m) } }
function b64u(buf) { return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') }
async function sign(p) { const e = new TextEncoder(); const d = b64u(e.encode(JSON.stringify(p))); const k = await crypto.subtle.importKey('raw', e.encode(SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return `v1.${d}.${b64u(new Uint8Array(await crypto.subtle.sign('HMAC', k, e.encode(d))))}` }
const db = new FakeD1(); db.db.exec(SCHEMA)
db.db.exec(`CREATE TABLE IF NOT EXISTS trade_offers (id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, from_user_id TEXT NOT NULL, from_user_name TEXT NOT NULL, from_monster_json TEXT NOT NULL, to_user_id TEXT, to_monster_json TEXT, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, completed_at INTEGER)`)
db.db.exec("DROP TABLE IF EXISTS trade_deliveries"); db.db.exec(`CREATE TABLE IF NOT EXISTS trade_deliveries (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, offer_id TEXT, give_uid TEXT, recv_monster_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER, delivered_at INTEGER)`)
db.db.exec(`CREATE TABLE IF NOT EXISTS rt_rooms (id TEXT PRIMARY KEY, host_user_id TEXT NOT NULL, host_name TEXT NOT NULL, host_party_json TEXT NOT NULL, host_area TEXT NOT NULL DEFAULT 'rounding', host_hp INTEGER NOT NULL DEFAULT 100, host_ready INTEGER NOT NULL DEFAULT 0, guest_user_id TEXT, guest_name TEXT, guest_party_json TEXT, guest_hp INTEGER NOT NULL DEFAULT 100, guest_ready INTEGER NOT NULL DEFAULT 0, battle_type TEXT NOT NULL DEFAULT 'normal', status TEXT NOT NULL DEFAULT 'waiting', winner TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')), host_grade INTEGER NOT NULL DEFAULT 0)`)
db.db.exec(`CREATE TABLE IF NOT EXISTS rt_events (id INTEGER PRIMARY KEY AUTOINCREMENT, room_id TEXT NOT NULL, user_id TEXT NOT NULL, event_type TEXT NOT NULL, value INTEGER NOT NULL DEFAULT 0, monster_id INTEGER, created_at TEXT NOT NULL DEFAULT (datetime('now')), meta_json TEXT)`)
db.db.exec(`CREATE TABLE IF NOT EXISTS defense_rewards (event_key TEXT NOT NULL, class_id TEXT NOT NULL, user_id TEXT NOT NULL, coins INTEGER DEFAULT 0, seen INTEGER DEFAULT 0, created_at TEXT, PRIMARY KEY(event_key, class_id, user_id))`)
for (const u of ['a', 'b']) db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES (?,'student',?,?,6,'')", u, u, u.toUpperCase())
db._run("INSERT INTO users (id, role, login_id, name, grade, class_name) VALUES ('t1','teacher','t1','T',6,'')")
db._run("INSERT INTO classes (id, teacher_id, name) VALUES ('c1','t1','6-2')")
db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c1','a')"); db._run("INSERT INTO class_members (class_id, user_id) VALUES ('c1','b')")
const box = (m) => { const b = Array.from({ length: 2 }, () => Array(100).fill(null)); b[0][0] = m; return b }
const mA = { uid: 'ua1', monsterId: 10, level: 5 }, mB = { uid: 'ub1', monsterId: 20, level: 7 }
db._run("INSERT INTO progress (user_id, state_json) VALUES ('a', ?)", JSON.stringify({ coins: 0, boxes: box(mA), monsters: { 10: {} }, party: [] }))
db._run("INSERT INTO progress (user_id, state_json) VALUES ('b', ?)", JSON.stringify({ coins: 0, boxes: box(mB), monsters: { 20: {} }, party: [] }))
const app = (await import(BUNDLE)).default
const env = { DB: db, SESSION_SECRET: SECRET, AI: null, ASSETS: { fetch: async () => new Response('nf', { status: 404 }) } }
async function call(method, path, uid, body) {
  const headers = { cookie: 'session=' + await sign({ id: uid, role: 'student', loginId: uid, isActive: true, iat: Math.floor(Date.now() / 1000) }), 'content-type': 'application/json' }
  const r = await app.fetch(new Request('http://x' + path, { method, headers, body: body ? JSON.stringify(body) : undefined }), env, { waitUntil() {}, passThroughOnException() {} })
  let j = null; try { j = await r.json() } catch (e) {}
  return { status: r.status, j }
}
const boxesOf = (u) => JSON.parse(db._get('SELECT state_json FROM progress WHERE user_id=?', u).state_json).boxes.flat().filter(Boolean).map((x) => x.uid).sort().join(',')

// --- 交換 ---
let r = await call('POST', '/api/trade/offer', 'a', { monster: { ...mA, id: 10, name: 'X' }, name: 'A' })
ok(r.j && r.j.ok && r.j.code, '交換コードを つくれる（' + JSON.stringify(r.j) + '）')
const code = r.j.code
r = await call('GET', '/api/trade/offer/' + code, 'b'); ok(r.j && r.j.ok, 'コードを 見られる')
// れんだ：5回 同時に
const rs = await Promise.all([0, 1, 2, 3, 4].map(() => call('POST', '/api/trade/complete', 'b', { code, monster: { ...mB, id: 20 } })))
const okN = rs.filter((x) => x.j && x.j.ok).length
ok(okN === 1, '5回 れんだしても 交換は 1回だけ（成功 ' + okN + '）')
ok(db._get("SELECT COUNT(*) n FROM trade_deliveries").n === 2, '受けとりは 2件だけ（' + db._get("SELECT COUNT(*) n FROM trade_deliveries").n + '）')
ok(boxesOf('a') === 'ub1' && boxesOf('b') === 'ua1', 'モンスターが 入れかわる（A:' + boxesOf('a') + ' B:' + boxesOf('b') + '）')
ok(db._get("SELECT status FROM trade_offers WHERE code=?", code).status === 'completed', 'オファーは completed')
r = await call('POST', '/api/trade/complete', 'b', { code, monster: { ...mB, id: 20 } }); ok(!r.j.ok, '終わった コードは もう 使えない')
// とちゅうで しっぱい → pending に もどる
r = await call('POST', '/api/trade/offer', 'a', { monster: { uid: 'ub1', id: 20, monsterId: 20, level: 7, name: 'Y' }, name: 'A' })
const code2 = r.j.code
r = await call('POST', '/api/trade/complete', 'b', { code: code2, monster: { uid: 'nope', id: 99, monsterId: 99, level: 1 } })
ok(!r.j.ok && db._get("SELECT status FROM trade_offers WHERE code=?", code2).status === 'pending', 'しっぱいしたら オファーは pending に もどる（' + JSON.stringify(r.j) + '）')

// --- 友達バトル ---
db._run("INSERT INTO rt_rooms (id, host_user_id, host_name, host_party_json, status, created_at, updated_at) VALUES ('OLD1','b','B','[]','playing', datetime('now','-5 days'), datetime('now','-5 days'))")
db._run("INSERT INTO rt_rooms (id, host_user_id, host_name, host_party_json, status, created_at, updated_at) VALUES ('TBAAAA','b','B','[]','waiting', datetime('now','-5 days'), datetime('now','-5 days'))")
r = await call('POST', '/api/rt/create', 'a', { party: [1], name: 'A', battleType: 'normal', code: 'OLD1' })
ok(r.j && r.j.ok && r.j.roomId === 'OLD1', '古い へやと 同じ 合言葉でも つくれる（' + JSON.stringify(r.j) + '）')
ok(!db._get("SELECT id FROM rt_rooms WHERE id='TBAAAA'"), '古い へやは かたづく')
r = await call('POST', '/api/rt/join/OLD1', 'b', { party: [2], name: 'B' }); ok(r.j && r.j.ok, 'ともだちが 入れる')
r = await call('POST', '/api/rt/ready/OLD1', 'a', {}); ok(db._get("SELECT status FROM rt_rooms WHERE id='OLD1'").status === 'playing', 'ふたり そろうと playing')
r = await call('POST', '/api/rt/damage/OLD1', 'a', { damage: 60 }); ok(r.j && r.j.guestHp === 40, 'こうげきで 相手HPが へる')
r = await call('POST', '/api/rt/damage/OLD1', 'a', { damage: 60 }); const fin = db._get("SELECT status, winner FROM rt_rooms WHERE id='OLD1'")
ok(fin.status === 'finished' && fin.winner === 'host', 'HP0で 勝ち決定（' + JSON.stringify(fin) + '）')
r = await call('GET', '/api/rt/room/OLD1?after=0', 'b'); ok(r.j && r.j.ok && r.j.events.length === 2 && r.j.room.winner === 'host', 'ともだち側にも 結果が とどく')
db._run("INSERT INTO rt_rooms (id, host_user_id, host_name, host_party_json, status, created_at, updated_at) VALUES ('STALE2','b','B','[]','waiting', datetime('now','-1 days'), datetime('now','-1 days'))")
r = await call('POST', '/api/rt/join/STALE2', 'a', { party: [1], name: 'A' }); ok(!r.j.ok && r.j.error === 'room_not_found', '1日まえの へやには 入れない')

// --- 防衛戦ごほうび ---
db._run("INSERT INTO defense_rewards VALUES ('k1','c1','a',20,0,'x')"); db._run("INSERT INTO defense_rewards VALUES ('k2','c1','a',30,0,'x')"); db._run("INSERT INTO defense_rewards VALUES ('k3','c1','a',40,1,'x')")
r = await call('POST', '/api/defense/reward-claim', 'a', { event_key: 'k2' })
ok(r.j && r.j.coins === 50 && r.j.today === 30 && r.j.earlier === 20, 'まだの ごほうびを まとめて もらえる（' + JSON.stringify(r.j) + '）')
r = await call('POST', '/api/defense/reward-claim', 'a', { event_key: 'k2' }); ok(r.j && r.j.coins === 0, '2回目は 0')
const rr = await Promise.all([0, 1, 2].map(() => (db._run("UPDATE defense_rewards SET seen=0 WHERE user_id='a' AND event_key='k1'"), call('POST', '/api/defense/reward-claim', 'b', { event_key: 'k1' }))))
ok(rr.every((x) => x.j.coins === 0), 'ほかの子の ぶんは もらえない')
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0)
