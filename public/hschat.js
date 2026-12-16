/* 💬 HSCHAT_V1 阪神マンと はじめる家庭学習（子どもの画面）— 2026-10-26
 *
 *  ・いまの「家庭学習シート」はそのまま。入口「💬 阪神マンとはじめる」を足すだけ（どちらで出してもOK）。
 *  ・LINE のように 吹き出しが上から順に出る。子どもは下のボタンか入力欄で答える。
 *      はじめる前：今日はなにやるん？ → なんでそれにしたん？ → 何分やる？ → よっしゃ、がんばってな！（タイマー開始）
 *      とちゅう  ：時間になったら 音と画面で「時間やで！まだやる？」（もう少し＝延長／おわる）
 *                  時間より前の「おわる」→「もうおわるん？ほかにやれることさがしてみる？」
 *                  一時停止 →「緊急事態か！？ちょっと待ってるな」→ 再開
 *      おわったら：今の気もちは？☀️☁️☂️ → なんで？ → 次もっといい天気にするには？ → おつかれさん！（写真をつけて提出）
 *  ・答えは いつもの家庭学習の下書き（player.homeStudy.sheetSession）の項目にそのまま入れる：
 *      todo＝今日やること／why＝なんで／aim＝めあて（〇分）／endWeather・weatherReason・nextImprove／やった時間＝タイマー
 *    タイマーも いつもの下書きの startTs・elapsedMs を使う（開始時刻から計算するので スリープや画面切り替えでもずれない）。
 *  ・提出は いつもの hsSubmitAndExport() をそのまま呼ぶ（同じコイン・同じ返却・同じ写真。新しいコインの道は作らない）。
 *  ・お知らせ（はじめて開いたとき1回だけ）：端末に記録。先生の「見るだけ」モード中は出さない・記録しない。
 *  ・ことばは NGWORD_V1 に合わせる（責める・否定的なことばは使わない）。
 *  ・index.html は手で編集しない。
 *
 *  🔐 HSAUTH_V1（2026-10-27）提出で「ログインの有効期限が切れていました」と出たときの見分けと続き
 *    ・先生のアカウント（teacher/admin）で子どもの画面を開いているときは、提出の前に
 *      「👀 先生のアカウントで開いているので、提出はされないよ（先生用）」と出して送らない（サーバも 403 student_only）。
 *    ・見るだけモードは「👀 見るだけモードなので、提出はされないよ（先生用）」。
 *    ・ほんとうにログインが切れた（401）ときは、index.html が今日の下書き（対話の続きごと）を端末に控えて ログインへ。
 *      ログインしなおすと ここで控えを戻し、対話なら 提出の直前の画面を ひらく（同じ子・同じ日・12時間以内だけ）。
 *      控えは 提出できたら消す。コインは いつもの提出の1回だけ（サーバに もう提出があれば 二重に出さない）。
 *
 *  ▶ READY_V1（2026-10-28）何分かえらんだら すぐ始めず「じゅんびが できたら スタートしよか？」→ ▶スタート／時間を えらびなおす。
 *  🗣 HSTALK_V1（2026-10-28）答えに 阪神マンが ひとこと返す（受け止め）・前の「次どうする」と天気で 前の自分とつなぐ・
 *    理由をえらんだら「もう一歩」を1問（とばせる）。答えは いつもの weatherReason に「理由：答え」。くわしくは REACT・DEEP・PREV のところ。
 *
 *  📮 TEISHUTSU_V1（2026-10-27）対話の最初（おっ、来たな！の次）に、今週の家庭学習の提出状況を一言（teishutsu.js・1日1回まで・責めない）。
 *
 *  ✍️ HSSIGN_V1（2026-10-26）サポーター（おうちの人）のサイン
 *    おわったら（次どうする？の あと）・提出の前に「おうちの人に見せて、サインもらってきてな！」
 *    →「🏠 おうちの人に見せる」で おうちの方むけの大きい文字の画面（今日やったこと・時間・天気の要約）
 *    →「👍 見たよ」＋ひとこと（任意）→「サインもろたで！ほな提出しよか」→ いつもの提出。
 *    サインは いつもの「🏠サポーターから」（parentComment）にそのまま入る（シートで書くのと同じ欄・同じ形）。
 *    「あとでもらう」で先に提出でき、その日のうちなら「✍️ おうちの人のサインをもらう」から足せる
 *    （/api/homework/parent-sign・欄が空のときだけ）。サインの有無でコインは変えない。シートの欄の動きは そのまま。
 */
(function () {
  'use strict';
  if (window.__HSCHAT_V1__) return; window.__HSCHAT_V1__ = 1;

  var INTRO_KEY = 'hsChatIntroV1:';
  var EXT_MIN = 5;

  // ───────── ことば（ここに集める：テストで NG語を確かめる） ─────────
  var SAY = {
    hello: 'おっ、来たな！ 今日の家庭学習、いっしょに すすめよか！',
    todo: '今日は なにやるん？',
    todoOther: 'ええな！ なにやるか 書いてな',
    why: 'なんで それにしたん？',
    whyOther: 'ほうほう、わけを 書いてな',
    min: '何分 やる？',
    minOther: '何分にする？ 数字で 書いてな（1〜180）',
    ready: '{n}分やな！ じゅんびが できたら タイマーを スタートしよか？',   // READY_V1 スタートの前に聞く
    readyBtn: '▶ スタート',
    readyBack: '↩️ 時間を えらびなおす',
    go: 'よっしゃ、がんばってな！ タイマー スタートや！',
    running: 'いま がんばり中やで。終わったら「おわる」を おしてな',
    timeUp: '⏰ 時間やで！ まだ やる？',
    extend: 'ええやん！ あと {n}分 いこか！',
    early: 'もう おわるん？ ほかに やれること さがしてみる？',
    search: 'これなんか どうや？',
    searchPick: 'ええな！ それも やってみよか！ タイマーは そのまま つづいてるで',
    searchNone: 'いまは ほかの候補が 見つからへんかった。自分で 書いてもええで',
    pause: '緊急事態か！？ ちょっと 待ってるな',
    resume: 'おかえり！ つづき いこか！',
    done: 'おつかれ！ {m}分 がんばったな！',
    feel: 'やってみて、今の 気もちは？',
    reason: 'なんで？',
    reasonOther: 'ことばで 書いてな',
    nextSun: 'この晴れを 続けるには？',
    nextElse: '次 もっといい天気に するには？',
    nextOther: 'どうする？ 書いてな',
    bye: 'おつかれさん！ 写真が あったら つけて、先生に 出そう！',
    sending: '先生に 送ってるで…',
    sent: '提出できたで！ {msg} また あした 話そな！',
    sendRetry: 'うまく 送れんかったみたいや。もう一度 おしてみてな',
    already: '今日の家庭学習は もう 提出ずみやで！ また あした 話そな！',
    sheetStarted: 'シートで もう はじめてるみたいやな！ このまま つづけよか',
    viewOnly: '👀 見るだけモードなので、提出はされないよ（先生用）',
    teacherOnly: '👀 先生のアカウントで開いているので、提出はされないよ（先生用）。子どもの提出を ためすときは、子どもの IDで ログインしてな',
    resume: 'おかえり！ 書いたことは のこってるで。もう一度「📤 先生に 提出」を おしてな',
    resumePhoto: '写真は もう一度 えらんでな',
    introTitle: '家庭学習を阪神マンと対話しながらできるようになったで！',
    sign: 'おつかれさん！ おうちの人に見せて、サインもらってきてな！',
    wplan: '月曜日やから、まず 今週の 計画を 立てよか！ 今週の 自主学習、何を どこまで やる？',   // WEEKCHAT_V1
    wplan2: 'ええやん！ ほかにも 今週 やりたいこと ある？',
    wplanOther: '今週 やることを 書いてな（例：漢字スキル p.20まで、読書 30分×3日）',
    wplanDone: '📋 今週の 計画は「{plan}」で いこか！ 金曜に いっしょに ふりかえろな。ほな 今日の 分や！',
    wplanSkip: 'オッケー、週の 計画は シートで 書いてな。ほな 今日の 分や！',
    wref: '金曜日やから、今週 1週間を ふりかえろう！ 今週 いちばん がんばったことは？',
    wref2: 'ええな！ ほな、来週 がんばりたいことは？',
    wrefOther: '思ったことを そのまま 書いてな',
    wrefDone: '🌟 今週の ふりかえり、ばっちりや！ 来週も いっしょに がんばろな。',
    wrefSkip: 'オッケー、週の ふりかえりは シートで 書いてな。',
    minnaAsk: 'さいごに ひとつ！ 今日の ふりかえり、クラスの「みんなのふりかえり」に のせても ええ？ 先生が えらんで、いくつか しょうかいするで。',   // MINNA_CHAT_V1
    minnaNamed: 'ありがとう！ 名前ありで のせても ええ、やな。先生が えらんだら のるで！ ほな 提出しよか',
    minnaAnon: 'ありがとう！ 名前なしで のせても ええ、やな。先生が えらんだら のるで！ ほな 提出しよか',
    minnaSkip: 'オッケー！ 今回は のせへんで。のせたい日が あったら えらんでな。ほな 提出しよか',
    signDone: 'サインもろたで！ ほな提出しよか！ 写真が あったら つけてな',
    signLater: 'オッケー！ サインは 提出したあとでも もらえるで。ほな提出しよか！ 写真が あったら つけてな',
    signAfter: 'サインもろたで！ 先生にも とどけたで。おうちの人に ありがとうって 言うといてな',
    signAgain: 'サインは もう 入ってるで！ ありがとうな',
    signRetry: 'うまく 送れんかったみたいや。また あとで おしてみてな',
    signHead: 'おうちの方へ',
    signLead: 'お子さんの今日の取り組みです',
    signOk: '👍 見たよ',
    signPh: 'ひとこと（なくても大丈夫です）',
    signBtn: '✍️ おうちの人の サインを もらう',
    introSub: 'やることを えらんで、タイマーで がんばって、さいごに ふりかえる。ぜんぶ 話しながら すすめられるで。いつものシートも そのまま 使えるで。'
  };
  // 🎲 HSVARY_V1（2026-11-12 先生の指示）同じ 中身でも 言い方を かえる。日が かわると べつの 言い方（同じ日は そろう）。
  var SAY_ALT = {
    hello: ['よう来たな！ 今日の家庭学習、いっしょに やっていこか！', 'おかえり！ さあ、今日の家庭学習 はじめよか！', 'まってたで！ 今日も いっしょに がんばろな！', 'おっ、ええとこに 来たな！ 今日の家庭学習、作戦 立てよか！'],
    todo: ['今日は なにから やる？', '今日の メニュー、なににする？', 'さて、今日は なにを がんばる？', '今日 やること、えらんでみよか！'],
    why: ['それに した わけは？', 'お、なんで それに したん？ 教えて！', 'それを えらんだ わけ、聞かせてな', 'ええな！ どうして それに したん？'],
    min: ['何分 がんばる？', '時間は どれくらいに する？', 'タイマー、何分に しとこか？', '何分 集中してみる？'],
    ready: ['{n}分やな！ じゅんび できたら スタートしよか？', '{n}分で いこか！ 用意が できたら スタートや！', 'よっしゃ {n}分！ えんぴつ もったら スタートおしてな'],
    go: ['よっしゃ、スタートや！ 応援してるで！', 'いってらっしゃい！ 集中モード オンや！', 'タイマー スタート！ じぶんの ペースで いこな！', 'はじめ！ 終わったら また 話そな！'],
    running: ['がんばり中やな！ 終わったら「おわる」を おしてな', 'いい調子や！ 終わったら「おわる」で 教えてな', '集中しとるな〜！ 終わったら「おわる」やで'],
    timeUp: ['⏰ 時間やで！ もう少し やる？', '⏰ ピピピ！ 時間や！ まだ いけそう？', '⏰ 時間に なったで！ つづける？ おわる？'],
    extend: ['ええやん！ あと {n}分 いこか！', 'その意気や！ もう {n}分 がんばろ！', 'すごいな！ あと {n}分 つづけよか！'],
    done: ['おつかれ！ {m}分 がんばったな！', 'ようやった！ {m}分 やりきったで！', '{m}分 おつかれさん！ ええ集中やったで！', 'やったな！ {m}分 がんばったで！'],
    feel: ['やってみて、今の 気もちは？', '今日の きもちの 天気は どうや？', 'おわってみて、どんな 気もち？', '今の こころの 天気、教えて！'],
    reason: ['なんで？', 'どうして そう 思ったん？', 'そう 感じた わけは？', 'へえ、なにが あったん？'],
    nextSun: ['この晴れを 続けるには？', '明日も 晴れに するには どうする？', 'ええ天気やな！ 明日も 晴れに する コツは？'],
    nextElse: ['次 もっといい天気に するには？', '明日 晴れに するには、どうしたら ええかな？', 'つぎは どうしたら もっと よく なりそう？'],
    bye: ['おつかれさん！ 写真が あったら つけて、先生に 出そう！', 'ようがんばった！ 写真が あったら つけて、提出しよか！', 'ばっちりや！ さいごに 写真を つけて（なくても OK）先生に 出そな！'],
    sent: ['提出できたで！ {msg} また あした 話そな！', '先生に とどいたで！ {msg} あしたも まってるで！', 'とどけたで！ {msg} 今日も おつかれさん！'],
    already: ['今日の家庭学習は もう 提出ずみやで！ また あした 話そな！', '今日は もう 出してるで！ ゆっくり 休んでな。また あしたな！'],
    wplan: ['月曜日やから、まず 今週の 計画を 立てよか！ 今週の 自主学習、何を どこまで やる？', '新しい 週の はじまりや！ 今週は 何を どこまで やる？', '月曜日は 作戦会議や！ 今週の 自主学習、どこまで いく？'],
    wref: ['金曜日やから、今週 1週間を ふりかえろう！ 今週 いちばん がんばったことは？', '1週間 おつかれさん！ 今週 いちばん がんばったことは なに？', '金曜日や！ 今週を ふりかえろか。いちばん がんばったことは？'],
    minnaAsk: ['さいごに ひとつ！ 今日の ふりかえり、クラスの「みんなのふりかえり」に のせても ええ？ 先生が えらんで、いくつか しょうかいするで。', 'あと ひとつだけ！ 今日の ふりかえり、「みんなのふりかえり」で 友だちに 見せても ええ？（先生が えらんだら のるで）']
  };
  Object.keys(SAY_ALT).forEach(function (k) {
    var base = SAY[k]; if (typeof base !== 'string') return;
    var list = [base].concat(SAY_ALT[k]);
    try { Object.defineProperty(SAY, k, { get: function () { return window.__HS_NOVARY__ ? base : vary(list, 'say:' + k); }, enumerable: true, configurable: true }); } catch (e) {}
  });
  var TODO_FIXED = [
    { k: 'school', label: '🏫 学校の宿題（漢字・計算など）' },
    { k: 'app', label: '🎮 アプリの修行', text: 'アプリの修行' },
    { k: 'other', label: '✍️ その他（自分で書く）', other: true }
  ];
  var WHYS = [
    { k: 'test', label: '📝 テストがあるから', text: 'テストがあるから' },
    { k: 'nigate', label: '💪 苦手をなくしたい', text: '苦手をなくしたい' },
    { k: 'plan', label: '📋 計画に書いたから', text: '計画に書いたから' },
    { k: 'fun', label: '😊 楽しいから', text: '楽しいから' },
    { k: 'other', label: '✍️ その他（自分で書く）', other: true }
  ];
  var MINS = [10, 15, 20, 30];
  var WEATHERS = [
    { k: 'sun', icon: '☀️', label: '☀️ はれ' },
    { k: 'cloud', icon: '☁️', label: '☁️ くもり' },
    { k: 'rain', icon: '☂️', label: '☂️ あめ' }
  ];
  var REASONS = {
    sun: ['集中できた', 'わかった', '時間どおりできた'],
    cloud: ['ちょっと集中が切れた', '半分くらいわかった'],
    rain: ['むずかしかった', '気が散った', 'つかれた']
  };
  var NEXTS = ['⏰ 時間を変える', '🏠 場所を変える', '📏 量を変える', '🔧 やり方を変える', '👍 このままでOK'];

  // ───────── 🗣 HSTALK_V1（2026-10-28）受け止め・前の自分とつなぐ・もう一歩 ─────────
  //  ・答えたら 阪神マンが ひとこと返す（REACT）。同じ答えでも 日によって ことばが かわる（vary）。
  //  ・前の提出（今日より前・休みの日はのぞく・14日以内）の「次どうする」と天気を使って話す（PREV）。
  //  ・理由をボタンでえらんだら「もう一歩」を1問だけ（DEEP）。ボタン・自分で書く・とばす。
  //    答えは いつもの weatherReason に「理由：もう一歩の答え」で入る（buildText と同じ形）。項目もコインも ふやさない。
  //  ・ことばは NGWORD_V1 に合わせる（テスト10で確かめる）。自分との比べっこは よくなったときだけ話す。
  var REACT = {
    todo: {
      ka: ['カルテのおすすめやな！ もう一回やると しっかり 身につくで', 'おさらいからやな。くり返しは 力になるで'],
      kb: ['次に すすむんやな！ チャレンジや', '新しいところやな！ わくわくするな'],
      plan: ['計画どおりやな！ 自分で 決めたことを やるの、ええやん', '計画に 書いたことからやな。ええ スタートや'],
      school: ['宿題からやな。まずは ここから いこか', '学校の宿題やな！ 一つずつ いこか'],
      app: ['アプリの修行やな！ 楽しみながら いこか', '修行やな！ 強くなって もどってきてな'],
      other: ['ええな！ 自分で 決めたんやな', '自分で 考えたんやな、ええやん']
    },
    why: {
      test: ['テストに そなえるんやな。じゅんびは 大事やで', 'テストまでに 力を ためとこな'],
      nigate: ['苦手に 向かっていくの、かっこええで', '苦手を なくしたいって 思えるのが すごいで'],
      plan: ['決めたことを やるって、ほんまに 大事やで', '自分の 計画を まもるんやな、ええやん'],
      fun: ['楽しいのが いちばんや！', '楽しいと どんどん 力が つくで'],
      other: ['なるほどな、自分の 理由が あるのが ええな', 'そういう 理由なんやな。ええやん']
    },
    reason: {
      '集中できた': ['集中できたん、ええな！ その感じ、おぼえとこな', '集中できた日は 気もちええよな！'],
      'わかった': ['わかった！の しゅんかんは さいこうやな', 'わかると 楽しなるよな！'],
      '時間どおりできた': ['時間どおりは かっこええで！', '決めた時間で できたんやな、ええやん'],
      'ちょっと集中が切れた': ['そういうときも あるで。気づけたのが えらい', '切れたところに 気づけたんは 大事やで'],
      '半分くらいわかった': ['半分わかったら 前に すすんでるで！', 'わかったところが ふえてるで'],
      'むずかしかった': ['むずかしいのに 最後までやったんやな。それが いちばん大事や', 'むずかしいことに 向かっていったんやな、かっこええで'],
      '気が散った': ['正直に 言えて えらいで', '気が散ったって 気づけたら、次に 生かせるで'],
      'つかれた': ['つかれても やったんやな、おつかれさん', 'よう がんばったな。体も だいじにしてな'],
      other: ['そうなんや、教えてくれて ありがとうな', 'なるほどな、ようわかったで']
    },
    next: {
      '時間を変える': ['時間を 変えてみるんやな。いつが ええか 考えとこな', 'やる時間を くふうするんやな、ええ作戦や'],
      '場所を変える': ['場所を 変えると 気分も 変わるで！', 'ええ場所 見つけてな！'],
      '量を変える': ['量を 決めなおすのも 大事な 作戦やな', 'ちょうどええ量を さがすんやな、ええやん'],
      'やり方を変える': ['やり方を くふうするんやな、ええ作戦や', '新しい やり方、ためしてみよな！'],
      'このままでOK': ['このままで いけるって 言えるの、ええな！', 'ええ調子なんやな！ その感じで いこか'],
      other: ['ええ作戦やな！ 次 ためしてみてな', '自分で 考えた作戦やな、ええやん'],
      same: ['前と おなじ作戦を つづけるんやな。つづけるのが 力になるで']
    }
  };
  var DEEP = {
    '集中できた': { q: '何が よかったから 集中できたと思う？', opts: ['しずかな場所やった', '時間を決めた', 'すきなことやった', 'やることを しぼった'] },
    'わかった': { q: 'どこで「わかった！」って なった？', opts: ['教科書や ノートを 見て', '問題を といてみて', '人に 聞いて', '自分で 考えて'] },
    '時間どおりできた': { q: '時間どおりに できた ひけつは？', opts: ['タイマーを 見てた', '量が ちょうどよかった', 'すぐ はじめた'] },
    'ちょっと集中が切れた': { q: 'どんなときに 切れた？', opts: ['音が 気になった', 'つかれてきた', 'むずかしいところで', 'ほかのことを 考えた'] },
    '半分くらいわかった': { q: 'どのへんから むずかしく なった？', opts: ['はじめのほう', 'とちゅうから', 'さいごのほう'] },
    'むずかしかった': { q: 'どこが いちばん むずかしかった？', opts: ['問題の 意味', 'とくところ（計算・書く）', 'おぼえるところ'] },
    '気が散った': { q: '何に 気が散ったん？', opts: ['テレビ・音', 'ゲーム・スマホ', '家のこと', '考えごと'] },
    'つかれた': { q: 'どんな つかれ？', opts: ['体が つかれた', '頭が つかれた', 'ねむかった'] }
  };
  var DEEP_OTHER = '✍️ 自分で書く', DEEP_SKIP = '⏭ とばす';
  var PREV = {
    start: '前は「{next}」って 決めてたな。今日は それ、ためしてみよか！',
    startOk: '前は「このままでOK」やったな。今日も その調子で いこか！',
    up: '前は {a} やったけど、今日は {b} や！',
    upPlan: '「{next}」作戦が きいたかもな。',
    sameSun: '今日も {b} や！ ええ調子やな。',
    why: '何が よかったと思う？'
  };
  var PREV_DAYS = 14;

  // ───────── 小道具 ─────────
  function esc(s) { return String(s == null ? '' : s).split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;').split('"').join('&quot;'); }
  function cut(s, n) { var a = Array.from(String(s == null ? '' : s)); return a.length > n ? a.slice(0, n).join('') : a.join(''); }
  function fill(s, o) { s = String(s); Object.keys(o || {}).forEach(function (k) { s = s.split('{' + k + '}').join(String(o[k])); }); return s; }
  function stripIcon(label) { return String(label || '').replace(/^[^\u3040-\u30ff\u4e00-\u9fffA-Za-z0-9\u{1F170}\u{1F171}]+\s*/u, '').trim(); }   // HSTALK_V1 u をつけて 🏠 なども とれるように
  function curP() { try { if (typeof player !== 'undefined' && player) return player; } catch (e) {} return window.player || null; }
  function viewOnly() { return !!window.__VIEWAS_ON__; }
  function teacherAcct() { var r = String(window.__loggedInRole || ''); return !viewOnly() && (r === 'teacher' || r === 'admin'); }   // HSAUTH_V1
  function jget(url) { return fetch(url, { credentials: 'include' }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }); }
  // index.html の関数は「名前で」さがす（window にのらない書き方でも見つかるように typeof で）
  function fn(name) {
    try {
      switch (name) {
        case 'hsGetDayKey830': return typeof hsGetDayKey830 === 'function' ? hsGetDayKey830 : null;
        case 'hsLogs': return typeof hsLogs === 'function' ? hsLogs : null;
        case 'hsHasLogForDay': return typeof hsHasLogForDay === 'function' ? hsHasLogForDay : null;
        case 'hsGetSession': return typeof hsGetSession === 'function' ? hsGetSession : null;
        case 'hsSetSession': return typeof hsSetSession === 'function' ? hsSetSession : null;
        case 'hsEnsureSessionForToday': return typeof hsEnsureSessionForToday === 'function' ? hsEnsureSessionForToday : null;
        case 'hsGetElapsedMs': return typeof hsGetElapsedMs === 'function' ? hsGetElapsedMs : null;
        case 'hsStartStudy': return typeof hsStartStudy === 'function' ? hsStartStudy : null;
        case 'hsTogglePause': return typeof hsTogglePause === 'function' ? hsTogglePause : null;
        case 'hsSubmitAndExport': return typeof hsSubmitAndExport === 'function' ? hsSubmitAndExport : null;
        case 'hsPhotosSelected': return typeof hsPhotosSelected === 'function' ? hsPhotosSelected : null;
        case 'hsFetchWeeklyMenu': return typeof hsFetchWeeklyMenu === 'function' ? hsFetchWeeklyMenu : null;
        case 'hsGetDayOfWeek': return typeof hsGetDayOfWeek === 'function' ? hsGetDayOfWeek : null;   // WEEKCHAT_V1
        case 'hsIsRestDay': return typeof hsIsRestDay === 'function' ? hsIsRestDay : null;   // HSHONEST_V1
        case 'hsGetWeekKey': return typeof hsGetWeekKey === 'function' ? hsGetWeekKey : null;
        case 'hsGetWeekDayKey830': return typeof hsGetWeekDayKey830 === 'function' ? hsGetWeekDayKey830 : null;
        case 'hwGetPlanForWeek': return typeof hwGetPlanForWeek === 'function' ? hwGetPlanForWeek : null;
        case 'hsParseDayKey': return typeof hsParseDayKey === 'function' ? hsParseDayKey : null;
      }
    } catch (e) {}
    try { var f = window[name]; if (typeof f === 'function') return f; } catch (e) {}
    return null;
  }
  function photoCount() { try { if (typeof _hsPhotoFiles !== 'undefined' && _hsPhotoFiles) return _hsPhotoFiles.length || 0; } catch (e) {} return 0; }
  function call(name) { var f = fn(name); if (!f) return undefined; try { return f.apply(null, Array.prototype.slice.call(arguments, 1)); } catch (e) { return undefined; } }
  function dayKey() { var v = call('hsGetDayKey830', new Date()); if (v) return v; var d = new Date(Date.now() - 8.5 * 3600000); var p = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()); }
  function submittedToday() { try { var logs = call('hsLogs') || []; return !!call('hsHasLogForDay', logs, dayKey()); } catch (e) { return false; } }
  function getSess() { var s = call('hsGetSession'); return (s && s.dayKey === dayKey()) ? s : null; }
  // 💾 HSKEEP_V1（2026-11-12）対話の とちゅうを 端末にも 控える。サーバの 保存が おくれて／とどかずに、ひらきなおしたら
  //   とちゅうから 消えていた ときは、この 控えから もどす（同じ 日・同じ 人・控えの ほうが 先まで 進んでいる ときだけ）。
  function keepKey() { try { return 'hsKeepV1:' + String((window.player && (player.userId || player.name)) || ''); } catch (e) { return 'hsKeepV1:'; } }
  function keepPut(s) { try { if (s && s.dayKey && s._chat && !viewOnly()) localStorage.setItem(keepKey(), JSON.stringify({ dk: s.dayKey, at: Date.now(), s: s })); } catch (e) {} }
  function keepFix(s) {
    try {
      if (!s || viewOnly()) return s;
      var k = JSON.parse(localStorage.getItem(keepKey()) || 'null');
      if (!k || k.dk !== s.dayKey || !k.s || !k.s._chat) return s;
      var mine = (s._chat && s._chat.log) ? s._chat.log.length : 0, kept = (k.s._chat.log || []).length;
      if (kept > mine && !(submittedToday && submittedToday())) { call('hsSetSession', k.s); return k.s; }
    } catch (e) {}
    return s;
  }
  function ensureSess() { return keepFix(call('hsEnsureSessionForToday') || getSess()); }
  function saveSess(s) { call('hsSetSession', s); keepPut(s); }
  function elapsedMs(s) { var v = call('hsGetElapsedMs', s); if (typeof v === 'number') return v; if (!s || !s.started) return 0; var b = Number(s.elapsedMs || 0) || 0; return s.paused || !s.startTs ? b : b + (Date.now() - s.startTs); }
  function mmss(ms) { var t = Math.max(0, Math.floor(ms / 1000)); var m = Math.floor(t / 60), r = t % 60; return m + ':' + (r < 10 ? '0' : '') + r; }

  // 答え → いつもの項目（テストでも使う）
  function buildAim(min) { return min + '分 がんばる'; }
  function buildText(main, extra) { main = String(main || '').trim(); extra = String(extra || '').trim(); return cut(extra ? (main ? main + '：' + extra : extra) : main, 480); }
  function targetMs(c) { return ((Number(c.goalMin) || 0) + (Number(c.extMin) || 0)) * 60000; }

  // 🗣 HSTALK_V1 小道具
  function dayNum(dk) { var t = Date.parse(String(dk || '') + 'T00:00:00Z'); return isNaN(t) ? 0 : Math.floor(t / 86400000); }
  function vary(list, key) {   // 同じ日・同じ答えなら同じことば／日がかわると べつのことば
    if (!list || !list.length) return '';
    var h = 0, k = String(key || ''); for (var i = 0; i < k.length; i++) h = (h + k.charCodeAt(i)) % 9973;
    return list[(dayNum(dayKey()) + h) % list.length];
  }
  function react(group, key) { var g = REACT[group] || {}; return vary(g[key] || g.other, group + ':' + key); }
  var W_RANK = { sun: 3, cloud: 2, rain: 1 }, W_ICON = { sun: '☀️', cloud: '☁️', rain: '☂️' };
  function prevRec() {   // 今日より前の いちばん新しい提出（休みの日はのぞく・14日以内）
    try {
      var today = dayKey(), best = null;
      (call('hsLogs') || []).forEach(function (l) {
        if (!l || l.restDay || !l.dayKey) return;
        var dk = String(l.dayKey); if (!(dk < today)) return;
        if (dayNum(today) - dayNum(dk) > PREV_DAYS) return;
        if (!best || dk > String(best.dayKey)) best = l;
      });
      return best;
    } catch (e) { return null; }
  }
  // 🔁 HSSAME_V2（2026-11-13 先生の指示）この 2週間の 自分の 提出と「まったく 同じ」答えを 見つける。
  //   えらぶボタンは 入り口。同じに なったら 阪神マンが「◯/◯と まったく 同じ やで」と 教えて、今日だけの ことを 1つ 書いてもらう。
  function normT(x) { return stripIcon(String(x || '')).replace(/[\s　、。,.！!？?…・「」『』()（）]/g, ''); }
  function sameRecent(field, val, mainOnly) {
    try {
      var v = normT(mainOnly ? String(val || '').split('：')[0] : val); if (!v) return '';
      var today = dayKey(), hit = '';
      (call('hsLogs') || []).forEach(function (l) {
        if (!l || l.restDay || !l.dayKey) return;
        var dk = String(l.dayKey); if (!(dk < today) || dayNum(today) - dayNum(dk) > PREV_DAYS) return;
        var x = normT(mainOnly ? String(l[field] || '').split('：')[0] : l[field]);
        if (x && x === v && (!hit || dk > hit)) hit = dk;
      });
      return hit;
    } catch (e) { return ''; }
  }
  function mdOf(dk) { var p = String(dk || '').split('-'); return p.length === 3 ? (Number(p[1]) + '/' + Number(p[2])) : dk; }
  var SAME_TIP = {
    todo: '今日は 何を・どこまで やる？ 今日だけの ことを 教えて（例：漢字テストの 3〜5番を 2回ずつ・ドリル 14ページ）',
    why: '同じ わけでも ええけど、今日だけの わけを 足してみよ（例：どの テスト？ 何が 不安？ 前に まちがえたから？）',
    ref: '今日 ほんまに あったことを 1つ 書いてみて。コツは「どこで・どうなった・なんで」や。（例：15分に 決めたら、さいごまで ゲームを 気にせず できた）'
  };
  // 同じだったら 深掘り：1回目＝「同じやで」＋コツ、2回目＝ちがう 角度の 質問（前と くらべる）。それでも 同じなら そのまま 出す（先生の ずるチェックに かかる）
  var SAME_DEEP = {
    todo: '前と 同じ ところを もう一回 やるんやな？ それなら、前の ときと くらべて 今日は 何を ふやす・かえる？（例：まちがえた 3問だけ・時間を はかって）',
    why: 'じゃあ 聞くで。それを やったら、何が できるように なりたい？（例：テストで 80点・漢字を 見ないで 書ける）',
    ref: '前の 日と くらべて、今日 ちがった ことを 1つだけ さがしてみて。どんな 小さな ことでも ええで（例：はじめるのが 早かった・2問 多く とけた）'
  };
  function sameAsk(c, field, val, dk) {
    c.sm = c.sm || {};
    var n = Number(c.sm[field]) || 0;
    if (n >= 2) return false;
    c.sm[field] = n + 1;
    if (n === 0) {
      say(c, 'b', '「' + cut(stripIcon(val), 30) + '」は ' + mdOf(dk) + ' と まったく 同じ やで！ 毎日 同じ ことばだと、何が できるように なったか 見えへんのや。');
      say(c, 'b', SAME_TIP[field]);
    } else {
      say(c, 'b', 'うーん、まだ ' + mdOf(dk) + ' と 同じやな。');
      say(c, 'b', SAME_DEEP[field]);
    }
    c.waiting = field + 'More';
    return true;
  }
  // ✍️ HSWRITE_V1（2026-11-13 先生の指示）ボタンを えらんだ あとは かならず ひとこと 書く（えらぶだけだと 毎日 同じに なる）
  var MORE_Q = {
    todo: { _: '今日は どこまで やる？ 何を・どこまで 書いてな（例：ドリル 12〜13ページ・漢字 5こを 3回ずつ）', app: 'アプリで 何の 修行を どこまで やる？（例：分数の わり算を 20問）' },
    why: { test: '何の テスト？ どこが 不安？（例：漢字テストの 5〜8番が まだ 書けない）', nigate: 'どこが 苦手？（例：わり算の ひっ算で くり下がりを まちがえる）', plan: '計画の どこ？ 今日は どこまで？（例：計画の 算数プリント 2まい目）', fun: 'どんな ところが 楽しい？（例：問題が とけた ときの すっきり感）', _: 'もう少し くわしく 教えて！' },
    ref: { _: 'その ときの ようすを 1つ 書いてな。「どこで・どうなった」が わかると ええで（例：15分に 決めたら さいごまで ゲームを 気にせず できた）' }
  };
  var MORE_ACK = {
    todo: ['ええやん！ 今日の やることが はっきりしたな。', 'よっしゃ、そこまで いこか！', 'ゴールが 見えたな！'],
    why: ['なるほどな！ 今日の わけが よう わかったで。', 'それなら やる気も 出るな！', 'ええ わけや！'],
    ref: ['それや！ そういう 今日だけの 気づきが 力に なるんや。', 'よう 見とるな！ その 気づき、大事にしよ。', 'ええ ふりかえりや！']
  };
  function askMore(c, field, k) {
    var q = MORE_Q[field] || {}; var t = q[k] || (field === 'todo' && /修行|アプリ/.test(String(c.todoText || '')) ? q.app : '') || q._;
    c.mb = c.mb || {}; c.mb[field] = field === 'todo' ? (c.todoText || '') : field === 'why' ? (c.whyText || '') : (c.deep || '');   // 書く 前の 中身（書きなおしは ここに つなぎなおす）
    c.waiting = field + 'More'; say(c, 'b', t);
  }
  function prevNext(p) { return cut(stripIcon(String((p && p.nextImprove) || '').replace(/[\r\n]+/g, ' ')), 24); }
  function startLine() {   // はじめる前：前の「次どうする」
    var nx = prevNext(prevRec()); if (!nx) return '';
    return nx === 'このままでOK' ? PREV.startOk : fill(PREV.start, { next: nx });
  }
  function weatherLines(w) {   // おわったら：前の天気とくらべて よくなったときだけ話す
    var p = prevRec(), pw = p ? String(p.endWeather || '') : '';
    if (!W_RANK[pw] || !W_RANK[w]) return [SAY.reason];
    if (W_RANK[w] > W_RANK[pw]) {
      var nx = prevNext(p), plan = nx && nx !== 'このままでOK' ? fill(PREV.upPlan, { next: nx }) : '';
      return [fill(PREV.up, { a: W_ICON[pw], b: W_ICON[w] }) + plan, PREV.why];
    }
    if (w === 'sun' && pw === 'sun') return [fill(PREV.sameSun, { b: W_ICON[w] }) + SAY.reason];
    return [SAY.reason];
  }
  function nextAsk(c) { return c.weather === 'sun' ? SAY.nextSun : SAY.nextElse; }

  // ───────── 音 ─────────
  var _ac = null;
  function unlockAudio() { try { if (!_ac) { var A = window.AudioContext || window.webkitAudioContext; if (A) _ac = new A(); } if (_ac && _ac.state === 'suspended') _ac.resume(); } catch (e) {} }
  function beep() {
    try {
      unlockAudio(); if (!_ac) return;
      var t0 = _ac.currentTime;
      [0, 0.35, 0.7, 1.4, 1.75, 2.1].forEach(function (d, i) {
        var o = _ac.createOscillator(), g = _ac.createGain();
        o.type = 'sine'; o.frequency.value = i % 3 === 2 ? 1175 : 880;
        g.gain.setValueAtTime(0.0001, t0 + d); g.gain.exponentialRampToValueAtTime(0.35, t0 + d + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t0 + d + 0.28);
        o.connect(g); g.connect(_ac.destination); o.start(t0 + d); o.stop(t0 + d + 0.3);
      });
    } catch (e) {}
    try { if (navigator.vibrate) navigator.vibrate([300, 150, 300]); } catch (e) {}
  }

  // ───────── 状態（下書きの中に _chat として置く＝端末とサーバの保存にのる） ─────────
  function chat(s) { return s && s._chat && s._chat.v === 1 ? s._chat : null; }
  function newChat() { return { v: 1, step: 'todo', log: [], goalMin: 0, extMin: 0, alarmAt: 0, todoText: '', whyText: '', weather: '', reason: '', next: '', minutes: 0, waiting: '' }; }
  function say(c, who, text) { c.log.push({ w: who, t: cut(text, 300) }); if (c.log.length > 80) c.log = c.log.slice(-80); }

  // ───────── 画面 ─────────
  var CSS = '#hsChat{position:fixed;top:0;right:0;bottom:0;left:0;z-index:9990;background:rgba(15,23,42,.45);display:flex;justify-content:center;align-items:stretch;font-family:inherit}'
    + '#hsChat .hc-box{width:100%;max-width:780px;background:#fef9f0;display:flex;flex-direction:column;height:100%;box-shadow:0 0 30px rgba(0,0,0,.25)}'
    + '#hsChat .hc-head{display:flex;align-items:center;gap:10px;padding:10px 14px;background:#facc15;color:#1f2937;font-weight:900;font-size:18px}'
    + '#hsChat .hc-head .hc-x{margin-left:auto;background:#fff;border:2px solid #a16207;border-radius:12px;padding:8px 14px;font-size:15px;font-weight:800;color:#713f12;min-height:44px}'
    + '#hsChat .hc-log{flex:1;overflow-y:auto;padding:14px 14px 6px;-webkit-overflow-scrolling:touch}'
    + '#hsChat .hc-row{display:flex;gap:8px;margin:8px 0;align-items:flex-end}'
    + '#hsChat .hc-row.me{justify-content:flex-end}'
    + '#hsChat .hc-face{width:44px;height:44px;flex:0 0 44px;display:flex;align-items:center;justify-content:center;font-size:30px;background:#fff;border-radius:50%;border:2px solid #fde68a;overflow:hidden}'
    + '#hsChat .hc-face img{max-width:40px;max-height:40px}'
    + '#hsChat .hc-b{max-width:74%;padding:10px 14px;border-radius:18px;font-size:17px;line-height:1.55;white-space:pre-wrap;word-break:break-word}'
    + '#hsChat .bot .hc-b{background:#fff;border:2px solid #fde68a;border-bottom-left-radius:6px;color:#1f2937}'
    + '#hsChat .me .hc-b{background:#86efac;border-bottom-right-radius:6px;color:#14532d;font-weight:700}'
    + '#hsChat .hc-foot{border-top:2px solid #fde68a;background:#fffbeb;padding:10px 12px 14px}'
    + '#hsChat .hc-ch{display:grid;grid-template-columns:1fr 1fr;gap:8px}'
    + '#hsChat .hc-ch.one{grid-template-columns:1fr}'
    + '#hsChat .hc-ch.three{grid-template-columns:1fr 1fr 1fr}'
    + '#hsChat .hc-btn{min-height:56px;border-radius:16px;border:2px solid #f59e0b;background:#fff;color:#78350f;font-size:17px;font-weight:800;padding:8px 10px;text-align:center;cursor:pointer;touch-action:manipulation}'
    + '#hsChat .hc-btn:active{transform:scale(.98)}'
    + '#hsChat .hc-btn.main{background:#f97316;border-color:#c2410c;color:#fff}'
    + '#hsChat .hc-btn.sub{background:#f1f5f9;border-color:#cbd5e1;color:#334155}'
    + '#hsChat .hc-btn.big{font-size:26px}'
    + '#hsChat .hc-in{display:flex;gap:8px;margin-top:8px}'
    + '#hsChat .hc-in input{flex:1;min-height:52px;border:2px solid #f59e0b;border-radius:14px;padding:0 12px;font-size:17px;background:#fff}'
    + '#hsChat .hc-in button{min-width:96px}'
    + '#hsChat .hc-timer{text-align:center;margin-bottom:10px}'
    + '#hsChat .hc-tnum{font-size:46px;font-weight:900;color:#0f766e;font-variant-numeric:tabular-nums;line-height:1.1}'
    + '#hsChat .hc-tsub{font-size:14px;color:#64748b;font-weight:700}'
    + '#hsChat .hc-bar{height:12px;background:#e2e8f0;border-radius:8px;overflow:hidden;margin:6px auto 0;max-width:420px}'
    + '#hsChat .hc-bar i{display:block;height:100%;background:linear-gradient(90deg,#34d399,#10b981)}'
    + '#hsChat.ring .hc-timer{animation:hcRing .6s ease-in-out infinite alternate}'
    + '@keyframes hcRing{from{background:#fef3c7}to{background:#fecaca}}'
    + '#hsChat .hc-note{font-size:13px;color:#92400e;margin-top:6px;text-align:center;min-height:16px}'
    + '#hsChatPill{position:fixed;right:14px;bottom:16px;z-index:9989;background:#facc15;border:3px solid #a16207;color:#1f2937;border-radius:999px;padding:10px 16px;font-weight:900;font-size:17px;box-shadow:0 6px 18px rgba(0,0,0,.2);cursor:pointer;min-height:52px}'
    + '#hsChatPill.ring{background:#f87171;color:#fff;border-color:#b91c1c;animation:hcPulse .8s ease-in-out infinite alternate}'
    + '@keyframes hcPulse{from{transform:scale(1)}to{transform:scale(1.08)}}'
    + '.hsChatEntry{display:block;width:100%;margin:0 0 8px;min-height:54px;border-radius:14px;border:3px solid #a16207;background:linear-gradient(135deg,#fde047,#facc15);color:#422006;font-weight:900;font-size:17px;box-shadow:0 4px 12px rgba(161,98,7,.25);cursor:pointer}'
    + '.hsSignEntry{background:linear-gradient(135deg,#fbcfe8,#f9a8d4);border-color:#be185d;color:#831843}'
    + '#hsSign{position:fixed;top:0;right:0;bottom:0;left:0;z-index:9996;background:rgba(15,23,42,.55);display:flex;align-items:center;justify-content:center;padding:14px}'
    + '#hsSign .hs-box{background:#fff;border:4px solid #f9a8d4;border-radius:24px;width:100%;max-width:700px;max-height:100%;overflow-y:auto;padding:20px 24px 18px;color:#1f2937;box-shadow:0 12px 40px rgba(0,0,0,.3)}'
    + '#hsSign .hs-h{font-size:30px;font-weight:900;color:#9d174d}'
    + '#hsSign .hs-l{font-size:22px;font-weight:800;margin-top:2px;color:#831843}'
    + '#hsSign .hs-sum{margin-top:12px;background:#fdf2f8;border-radius:16px;padding:10px 16px}'
    + '#hsSign .hs-r{display:flex;gap:12px;padding:7px 0;border-bottom:1px dashed #f9a8d4;font-size:21px;line-height:1.5}'
    + '#hsSign .hs-r:last-child{border-bottom:none}'
    + '#hsSign .hs-k{flex:0 0 205px;font-weight:800;color:#9d174d}'
    + '#hsSign .hs-v{flex:1;word-break:break-word}'
    + '#hsSign textarea{display:block;width:100%;box-sizing:border-box;margin-top:12px;min-height:70px;border:2px solid #f9a8d4;border-radius:14px;padding:10px 12px;font-size:20px;font-family:inherit;resize:none}'
    + '#hsSign .hs-ok{display:block;width:100%;margin-top:12px;min-height:70px;border-radius:18px;border:3px solid #be185d;background:#ec4899;color:#fff;font-size:30px;font-weight:900;cursor:pointer}'
    + '#hsSign .hs-back{display:block;margin:10px auto 0;min-height:44px;padding:6px 22px;border-radius:12px;border:2px solid #cbd5e1;background:#f8fafc;color:#475569;font-size:16px;font-weight:700;cursor:pointer}'
    + '#hsChatIntro{position:fixed;top:0;right:0;bottom:0;left:0;z-index:9995;background:rgba(15,23,42,.5);display:flex;align-items:center;justify-content:center;padding:16px}'
    + '#hsChatIntro .hi-box{background:#fffbeb;border:3px solid #f59e0b;border-radius:22px;max-width:520px;width:100%;padding:18px 18px 16px;box-shadow:0 12px 40px rgba(0,0,0,.3);color:#422006}'
    + '#hsChatIntro .hi-t{font-size:20px;font-weight:900;line-height:1.5}'
    + '#hsChatIntro .hi-s{font-size:15px;line-height:1.7;margin-top:6px;color:#78350f}'
    + '#hsChatIntro .hi-bs{display:flex;gap:10px;margin-top:14px}'
    + '#hsChatIntro .hi-bs button{flex:1;min-height:56px;border-radius:16px;font-size:17px;font-weight:900;cursor:pointer}';
  function ensureCss() { if (document.getElementById('hsChatCss')) return; var st = document.createElement('style'); st.id = 'hsChatCss'; st.textContent = CSS; document.head.appendChild(st); }
  function face() { var f = '🐯'; try { if (typeof window.monSpriteHtml === 'function') f = window.monSpriteHtml(154, '🐯'); } catch (e) {} return f; }

  var _open = false, _cands = null, _candBusy = false, _tick = null, _sending = false;

  function open() {
    ensureCss(); unlockAudio();
    var root = document.getElementById('hsChat');
    if (!root) {
      root = document.createElement('div'); root.id = 'hsChat';
      root.innerHTML = '<div class="hc-box"><div class="hc-head"><span class="hc-face">' + face() + '</span><span>阪神マン</span>'
        + '<button type="button" class="hc-x" id="hsChatX">とじる（あとで つづき）</button></div>'
        + '<div class="hc-log" id="hsChatLog"></div><div class="hc-foot" id="hsChatFoot"></div></div>';
      document.body.appendChild(root);
      document.getElementById('hsChatX').onclick = close;
    }
    root.style.display = 'flex'; _open = true;
    var pill = document.getElementById('hsChatPill'); if (pill) pill.style.display = 'none';
    boot(); loadCands(); draw();
  }
  function close() { var r = document.getElementById('hsChat'); if (r) r.style.display = 'none'; _open = false; drawPill(); }

  // はじめて開いたとき／続きから
  function boot() {
    if (submittedToday()) { var s0 = getSess(); var c0 = chat(s0); if (!c0 || c0.step !== 'done') _static = 'already'; return; }
    _static = '';
    var s = ensureSess(); if (!s) { _static = 'already'; return; }
    var c = chat(s);
    if (!c) {
      c = newChat();
      say(c, 'b', SAY.hello);
      try { var _ts = (typeof window.TEISHUTSU_CHAT_LINE === 'function') ? window.TEISHUTSU_CHAT_LINE() : ''; if (_ts) say(c, 'b', _ts); } catch (_e) {}   /* TEISHUTSU_V1 今週の家庭学習の提出状況（1日1回まで） */
      if (s.started) { c.step = 'run'; c.goalMin = 0; say(c, 'b', SAY.sheetStarted); }
      else if (needPlan(s)) { c.step = 'wplan'; say(c, 'b', SAY.wplan); loadMenu(); }   /* 📋 WEEKCHAT_V1 月曜は 先に 週の計画 */
      else { var _pl = startLine(); if (_pl) say(c, 'b', _pl); say(c, 'b', SAY.todo); }   /* HSTALK_V1 前の「次どうする」 */
      s._chat = c; saveSess(s);
    } else if (s.started && (c.step === 'todo' || c.step === 'why' || c.step === 'min' || c.step === 'ready')) {
      // シートの「スタート」で先に始まっていたら、タイマーはそのまま使う（やり直さない）
      c.step = 'run'; c.waiting = ''; say(c, 'b', SAY.sheetStarted);
      s._chat = c; saveSess(s);
    }
  }
  var _static = '';

  // ───────── 今日やることの候補（カルテのおすすめ・今週の計画・学校の宿題） ─────────
  function planToday() {
    try {
      var wk = call('hsGetWeekKey', call('hsGetWeekDayKey830', new Date()));
      var plan = call('hwGetPlanForWeek', wk) || {};
      var dow = new Date(Date.now() - 8.5 * 3600000).getDay();
      try { var pd = call('hsParseDayKey', dayKey()); if (pd) dow = pd.getDay(); } catch (e) {}
      if (dow < 1 || dow > 5) return '';
      var raw = plan[['mon', 'tue', 'wed', 'thu', 'fri'][dow - 1]] || '';
      return String(typeof raw === 'object' ? (raw.free || '') : raw).trim();
    } catch (e) { return ''; }
  }
  function loadCands() {
    if (_cands || _candBusy) return;
    _candBusy = true;
    var menuP = Promise.resolve(null);
    try { var mf = fn('hsFetchWeeklyMenu'); if (mf) menuP = Promise.resolve(mf(dayKey())).catch(function () { return null; }); } catch (e) {}
    Promise.all([jget('/api/student/my-karte'), jget('/api/student/karte-reco'), menuP]).then(function (a) {
      _candBusy = false;
      var out = [];
      var mk = a[0] || {}, rc = a[1] || {}, m = a[2] || null;
      if (mk.published && rc.reco && rc.reco.a && rc.reco.a.name) {
        out.push({ k: 'ka', label: '🅰「' + rc.reco.a.name + '」を もう一度', text: '🅰「' + rc.reco.a.name + '」をもう一度（カルテのおすすめ）' });
        if (rc.reco.b && rc.reco.b.name) out.push({ k: 'kb', label: '🅱「' + rc.reco.b.name + '」に すすむ', text: '🅱「' + rc.reco.b.name + '」にすすむ（カルテのおすすめ）' });
      }
      var pl = planToday();
      if (pl) out.push({ k: 'plan', label: '📋 計画：' + cut(pl, 24), text: cut(pl, 300) + '（今週の計画）' });
      var parts = [];
      if (m && m.kanjiPage) parts.push('漢字スキル ' + m.kanjiPage);
      if (m && m.keisanPage) parts.push('計算スキル ' + m.keisanPage);
      if (m && m.otherTasks) parts.push(cut(m.otherTasks, 30));
      TODO_FIXED.forEach(function (o) {
        if (o.k === 'school') out.push({ k: 'school', label: parts.length ? '🏫 学校の宿題（' + cut(parts.join('／'), 30) + '）' : o.label, text: '学校の宿題' + (parts.length ? '（' + parts.join('／') + '）' : '（漢字・計算など）') });
        else out.push(o);
      });
      _cands = out;
      draw();
    });
  }
  function todoOpts() {
    if (_cands) return _cands;
    return TODO_FIXED.map(function (o) { return o.k === 'school' ? { k: 'school', label: o.label, text: '学校の宿題（漢字・計算など）' } : o; });
  }

  // ───────── 進め方 ─────────
  // ↩ HSUNDO_V1（2026-12-16 フィードバック「まちがえて 別の ところを タッチ」）ひとつ 前に もどせる。
  //   タイマーを 始める 前（todo〜ready）どうし、とめた あとの ふりかえり（weather〜photo）どうし の 中だけ。タイマーや 提出を またいでは もどせない
  var UNDO_PRE = { todo: 1, why: 1, min: 1, ready: 1 }, UNDO_POST = { weather: 1, reason: 1, deep: 1, next: 1, wplan: 1, wplan2: 1, wref: 1, wref2: 1, minna: 1, sign: 1, photo: 1 };
  function undoGroup(st) { return UNDO_PRE[st] ? 'pre' : (UNDO_POST[st] ? 'post' : ''); }
  function act(fnc) {
    var s = getSess(); var c = chat(s);
    if (!s || !c) { boot(); draw(); return; }
    var g0 = undoGroup(c.step), snap = '';
    if (g0) { try { var u0 = c._undo; c._undo = undefined; snap = JSON.stringify(s); c._undo = u0; } catch (e) { snap = ''; } }
    try { fnc(s, c); } catch (e) { try { console.warn('[hschat]', e); } catch (_) {} }
    var g1 = undoGroup(c.step);
    if (!g1 || g1 !== g0) c._undo = [];
    else if (snap) { c._undo = (c._undo || []).concat([snap]).slice(-8); }
    s._chat = c; saveSess(s); draw();
  }
  function canUndo(c) { return !!(c && c._undo && c._undo.length && undoGroup(c.step)); }
  window.__hcUndo = function () {
    var s = getSess(); var c = chat(s);
    if (!canUndo(c)) return;
    var rest = c._undo.slice(0, -1), last = c._undo[c._undo.length - 1], r = null;
    try { r = JSON.parse(last); } catch (e) { r = null; }
    if (!r || !r._chat || undoGroup(r._chat.step) !== undoGroup(c.step)) { c._undo = []; s._chat = c; saveSess(s); draw(); return; }
    r._chat._undo = rest;
    saveSess(r);
    try { var f = document.getElementById('hsChatFoot'); if (f) { f._w = ''; f.innerHTML = ''; } } catch (e) {}
    draw();
  };
  function pickTodo(o) {
    if (o.other) { act(function (s, c) { say(c, 'm', o.label); say(c, 'b', SAY.todoOther); c.waiting = 'todo'; }); return; }
    act(function (s, c) { say(c, 'm', o.label); c.todoText = o.text || stripIcon(o.label); s.todo = c.todoText; c.step = 'why'; say(c, 'b', react('todo', o.k)); askMore(c, 'todo', o.k); });   // HSWRITE_V1
  }
  function pickWhy(o) {
    if (o.other) { act(function (s, c) { say(c, 'm', o.label); say(c, 'b', SAY.whyOther); c.waiting = 'why'; }); return; }
    act(function (s, c) { say(c, 'm', o.label); c.whyText = o.text; s.why = c.whyText; c.step = 'min'; say(c, 'b', react('why', o.k)); askMore(c, 'why', o.k); });   // HSWRITE_V1
  }
  function pickMin(n) {   // READY_V1 分をえらんだら すぐ始めず「スタートしよか？」と聞く
    n = Math.max(1, Math.min(180, parseInt(n, 10) || 0));
    if (!n) return;
    act(function (s, c) {
      say(c, 'm', n + '分');
      c.goalMin = n; c.extMin = 0; c.alarmAt = 0;
      s.todo = c.todoText || s.todo; s.why = c.whyText || s.why; s.aim = buildAim(n);
      c.step = 'ready'; say(c, 'b', fill(SAY.ready, { n: n }));
    });
  }
  function reMin() { act(function (s, c) { say(c, 'm', SAY.readyBack); c.step = 'min'; say(c, 'b', SAY.min); }); }
  function schoolNow() { try { return !call('hsIsRestDay', dayKey()) && typeof window.hsIsSchoolTimeNow === 'function' && window.hsIsSchoolTimeNow() && !viewOnly(); } catch (e) { return false; } }
  // 🔁 HSSAME_V1（2026-11-12 先生の指示）前回と 同じ 答えを えらんだら、阪神マンが「今日は どうやった？」と もう一歩 聞く（毎日 同じに ならないように）
  // 🔎 HSVAGUE_V2 子どもが 書いた ことばに あわせて 聞きかえす（「がんばる」→ 何を がんばる？／「算数」→ 算数の 何を？／「たのしかった」→ 何が？）
  var VAGUE_FIELDS = { todo: 'todo', why: 'why', reason: 'ref', deep: 'ref', next: 'next', nextMore: 'next', todoMore: 'todo', refMore: 'ref' };
  var SUBJ = /算数|国語|社会|理科|英語|外国語|音楽|図工|体育|家庭科|書写|道徳/;
  var SUBJ_EX = { 算数: 'ドリル 12ページ・計算 10問', 国語: '漢字 10こ・音読 2回', 社会: 'ノートまとめ 1ページ・年表を かく', 理科: '教科書を 読んで まとめる 1ページ', 英語: '単語 5こを 3回ずつ', 外国語: '単語 5こを 3回ずつ' };
  var DETAIL = /[0-9０-９一二三四五六七八九十百]|ページ|問|分|回|個|行|ドリル|漢字|計算|音読|プリント|ノート|教科書|単語|まとめ|割合|分数|筆算|算|図|式|字|読み|書き|ワーク|テスト/;
  function vagueAsk(w, raw) {
    var kind = VAGUE_FIELDS[w]; if (!kind) return '';
    if (kind === 'why') { var wq = window.hsVague ? window.hsVague('why', raw) : ''; return wq ? 'なんで それに したん？ 理由を 教えて（例：テストが あるから・にがてを へらしたいから）' : ''; }
    var v = cut(stripIcon(raw).trim(), 20), t = stripIcon(raw).replace(/[\s　、。,.！!？?…・〜～]/g, ''), n = Array.from(t).length;
    var sm = t.match(SUBJ), sub = sm ? sm[0] : '';
    if (DETAIL.test(t.replace(new RegExp(SUBJ.source, 'g'), ''))) return '';
    if (n >= 15) return '';
    var g = function (re) { var m = t.match(re); return m ? m[0] : ''; };
    if (kind === 'todo') {
      if (sub) return sub + 'やな！ ' + sub + 'の 何を どこまで やる？' + (SUBJ_EX[sub] ? '（例：' + SUBJ_EX[sub] + '）' : '');
      if (g(/がんば|頑張/)) return '「' + v + '」ええな！ 何を がんばる？ 教科と、どこまで やるか 教えて（例：算数ドリル 12ページ）';
      if (g(/宿題|しゅくだい/)) return '宿題やな！ 何の 宿題？ どこまで ある？（例：漢字ドリル 1ページ・計算 10問）';
      if ((g(/べんきょう|勉強|やる/) && n < 8) || n < 4) return '「' + v + '」やな。もうちょい くわしく！ 何の 教科の、何を どこまで やる？';
      return '';
    }
    if (kind === 'ref') {
      if (g(/たのしかった|楽しかった|おもしろかった|面白かった/)) return '「' + v + '」って ええな！ 何が たのしかった？ どの 問題・どんな ところ？';
      if (g(/できた/)) return 'できたんや！ どの 問題が できた？ どうやったら できたん？';
      if (g(/わからな|わからん|わかんな|むずかし|難し/)) return 'そうか、「' + v + '」やったんやな。どこが？ 何ページの 何番か、どんな ところか 教えて';
      if (g(/よかった|うまくいった/)) return '何が よかった？ 前と くらべて どう ちがった？';
      if (g(/ふつう|普通|まあまあ/)) return '「' + v + '」かぁ。うまく いった ところと、むずかしかった ところ、1つずつ 言うてみ';
      if (g(/とくに|特に|べつに|別に|なんとなく|わからない/)) return 'ちょっと 思い出してみよ。今日 いちばん 時間が かかったのは どこやった？';
      if (g(/がんば|頑張/)) return '何を がんばった？ どの 問題・どの ところ？';
      if (n < 4) return '「' + v + '」やな。もう少し くわしく！ どの 問題・どの ところで そう 思った？';
      return '';
    }
    // next
    if (sub) return sub + 'の 何を どれだけ やる？ 数で 言えたら 最高や（例：' + (SUBJ_EX[sub] || '10分 ふやす') + '）';
    if (g(/はやく|早く/)) return '早く やるの ええな！ 何時に はじめる？（例：5時から・帰って すぐ）';
    if (g(/集中/)) return '集中するために 何する？（例：テレビを けす・つくえを 片づける・タイマーを 15分に する）';
    var gg = g(/がんば|頑張|ちゃんと|しっかり|もっと|いっぱい|たくさん/);
    if (gg) return '「' + v + '」って、何を どれだけ やったら OKや？ 数で 言うてみ（例：10分 ふやす・漢字 10こ）';
    if ((g(/べんきょう|勉強|やる/) && n < 8) || n < 4) return '「' + v + '」やな。具体的に いこか！ 何を どれだけ やる？（例：音読 2回・まちがえた 問題を もう1回）';
    return '';
  }
  function prevMain(field) { try { var r = prevRec(); return r ? stripIcon(String(r[field] || '').split('：')[0]).trim() : ''; } catch (e) { return ''; } }
  function startNow() {
    unlockAudio();
    act(function (s, c) {
      if (c.step !== 'ready' || !c.goalMin) return;
      say(c, 'm', SAY.readyBtn);
      if (schoolNow()) { say(c, 'b', '🏫 いまは 学校の 時間やで！ 家庭学習の タイマーは おうちに 帰ってから スタートしよな。計画は のこしとくで！' + ((window.HSLATE && window.HSLATE.missing && window.HSLATE.missing().length) ? '\n📮 前の日の 分なら、家庭学習の 画面の「おくれて 出す」から 出せるで（ごほうびは 半分）。' : '')); return; }   // HSHONEST_V1
      s.todo = c.todoText || s.todo; s.why = c.whyText || s.why; s.aim = buildAim(c.goalMin);
      saveSess(s);
      call('hsStartStudy');
      var s2 = getSess() || s;
      if (!s2.started) { s2.started = true; s2.elapsedMs = 0; s2.paused = false; s2.startTs = Date.now(); s2.unlocked = false; }
      s2._chat = c;
      c.step = 'run';
      say(c, 'b', SAY.go);
      // act() の最後で保存するのは s。hsStartStudy が同じ物を書きかえているので s2 を正にする
      if (s2 !== s) { for (var k in s2) s[k] = s2[k]; }
    });
  }
  function typed(v) {
    v = String(v || '').trim(); if (!v) return;
    var s0 = getSess(), c0 = chat(s0);
    if (c0 && c0.waiting === 'min') {
      var n = parseInt(String(v).replace(/[^0-9]/g, ''), 10) || 0;
      if (n < 1 || n > 180) { act(function (s, c) { say(c, 'b', SAY.minOther); }); return; }
      c0.waiting = ''; pickMin(n); return;
    }
    act(function (s, c) {
      var w = c.waiting; c.waiting = '';
      say(c, 'm', v);
      // 🔎 HSVAGUE_V1/V2 ぼんやりした 答え（「がんばる」「ふつう」など）は、書いた ことばに あわせて 1回だけ 聞きかえす。2回目の 答えは つなげて のこす
      // HSCONCRETE_V1（12/2 先生の指示）1回で なく、具体を 答えるまで 聞きかえす（前の 答えは つなげて のこす）
      if (VAGUE_FIELDS[w]) {
        c.vq = c.vq || {};
        var vqA = vagueAsk(w, v);
        if (vqA) { c.vq[w] = (c.vq[w] && c.vq[w] !== 1) ? cut(buildText(c.vq[w], v), 200) : cut(v, 150); c.waiting = w; say(c, 'b', vqA); return; }
        if (c.vq[w] && c.vq[w] !== 1) v = buildText(c.vq[w], v);
        c.vq[w] = 0;
      }
      if (w === 'todo') { c.todoText = cut(v, 300); s.todo = c.todoText; c.step = 'why'; var dk1 = sameRecent('todo', c.todoText); if (dk1 && sameAsk(c, 'todo', c.todoText, dk1)) return; say(c, 'b', react('todo', 'other')); say(c, 'b', SAY.why); }
      else if (w === 'why') { c.whyText = cut(v, 300); s.why = c.whyText; c.step = 'min'; var dk2 = sameRecent('why', c.whyText); if (dk2 && sameAsk(c, 'why', c.whyText, dk2)) return; say(c, 'b', react('why', 'other')); say(c, 'b', SAY.min); }
      else if (w === 'reason') { c.reason = cut(v, 300); s.weatherReason = c.reason; c.step = 'next'; var dk3 = sameRecent('weatherReason', c.reason); if (dk3 && sameAsk(c, 'ref', c.reason, dk3)) return; say(c, 'b', react('reason', 'other')); say(c, 'b', nextAsk(c)); }
      // HSSAME_V2 「まったく 同じ」の あとの 今日だけの ひとこと（つなげて のこす）
      // HSWRITE_V1 ボタンの あとの 記述（みじかすぎたら もう1回）→ つなげて のこす → 2週間の 自分と まったく 同じなら 深掘り（HSSAME_V2）
      else if (w === 'todoMore' || w === 'whyMore' || w === 'refMore') {
        var f = w.replace('More', '');
        if (Array.from(stripIcon(v).replace(/\s/g, '')).length < 4) { c.waiting = w; say(c, 'b', 'もうちょっとだけ くわしく 書いてな！'); return; }
        var mb = (c.mb && c.mb[f] != null) ? c.mb[f] : null;
        if (f === 'todo') { c.todoText = buildText(mb != null ? mb : c.todoText, cut(v, 200)); s.todo = c.todoText; }
        else if (f === 'why') { c.whyText = buildText(mb != null ? mb : c.whyText, cut(v, 200)); s.why = c.whyText; }
        else { c.deep = buildText(mb != null ? mb : c.deep, cut(v, 200)); s.weatherReason = buildText(c.reason, c.deep); }   // 提出の ときに c.reason＋c.deep で 組みなおすので deep に 足す
        var full = f === 'todo' ? s.todo : f === 'why' ? s.why : s.weatherReason;
        var dkS = sameRecent(f === 'ref' ? 'weatherReason' : f, full);
        if (dkS && sameAsk(c, f, full, dkS)) return;
        say(c, 'b', vary(MORE_ACK[f], f + 'ack'));
        if (f === 'todo') say(c, 'b', SAY.why); else if (f === 'why') say(c, 'b', SAY.min); else say(c, 'b', nextAsk(c));
      }
      else if (w === 'deep') { deepDone(s, c, v); }
      else if (w === 'next') { c.next = cut(v, 300); s.nextImprove = c.next; nextReact(c); afterNext(s, c); }
      else if (w === 'nextMore') { if (Array.from(stripIcon(v).replace(/\s/g, '')).length < 4) { c.waiting = w; say(c, 'b', 'もうちょっとだけ くわしく 書いてな！'); return; } s.nextImprove = buildText(c.next, v); c.next = s.nextImprove; say(c, 'b', 'ええやん、具体的や！ それなら きっと できるで！'); afterNext(s, c); }
      else if (w === 'wplan') { s.weeklyPlan = cut(v, 300); c.step = 'wplan2'; say(c, 'b', SAY.wplan2); }
      else if (w === 'wplan2') { s.weeklyPlan = cut(String(s.weeklyPlan || '') + (s.weeklyPlan ? '、' : '') + cut(v, 100), 300); say(c, 'b', fill(SAY.wplanDone, { plan: cut(s.weeklyPlan || '', 80) })); c.step = 'todo'; say(c, 'b', SAY.todo); }
      else if (w === 'wref') { c.wrGood = cut(v, 140); c.step = 'wref2'; say(c, 'b', SAY.wref2); }
      else if (w === 'wref2') { c.wrNext = cut(v, 140); s.weeklyReflection = cut('今週がんばったこと：' + (c.wrGood || '') + '／来週がんばりたいこと：' + c.wrNext, 300); say(c, 'b', SAY.wrefDone); toBye(s, c); }
      else if (w === 'more') { s.todo = cut(String(s.todo || '') + '＋' + cut(v, 100), 480); c.todoText = s.todo; say(c, 'b', SAY.searchPick); c.step = 'run'; }
    });
  }
  function togglePause() {
    act(function (s, c) {
      var was = !!s.paused;
      call('hsTogglePause');
      var s2 = getSess() || s; for (var k in s2) s[k] = s2[k];
      if (!was && s.paused) say(c, 'b', SAY.pause);
      else if (was && !s.paused) say(c, 'b', SAY.resume);
    });
  }
  function askEnd() {
    act(function (s, c) {
      say(c, 'm', '✅ おわる');
      if (c.goalMin && elapsedMs(s) < targetMs(c)) { c.step = 'early'; say(c, 'b', SAY.early); }
      else finish(s, c);
    });
  }
  function finish(s, c) {
    if (!s.paused) { call('hsTogglePause'); var s2 = getSess() || s; for (var k in s2) s[k] = s2[k]; }
    if (!s.paused) { var base = Number(s.elapsedMs || 0) || 0; if (s.startTs) s.elapsedMs = base + Math.max(0, Date.now() - s.startTs); s.paused = true; s.startTs = null; }
    c.minutes = Math.max(0, Math.floor(elapsedMs(s) / 60000));
    s.minutesManual = String(c.minutes);
    c.step = 'weather'; ring(false);
    say(c, 'b', fill(SAY.done, { m: c.minutes }));
    say(c, 'b', SAY.feel);
  }
  function extend(n) {
    act(function (s, c) { say(c, 'm', '💪 もう少しやる（' + n + '分）'); c.extMin = (Number(c.extMin) || 0) + n; c.step = 'run'; ring(false); say(c, 'b', fill(SAY.extend, { n: n })); });
  }
  function pickWeather(o) {
    act(function (s, c) { say(c, 'm', o.label); c.weather = o.k; s.endWeather = o.k; c.step = 'reason'; weatherLines(o.k).forEach(function (t) { say(c, 'b', t); }); });
  }
  function pickReason(t, other) {
    if (other) { act(function (s, c) { say(c, 'm', '✍️ その他'); say(c, 'b', SAY.reasonOther); c.waiting = 'reason'; }); return; }
    act(function (s, c) {
      say(c, 'm', t); c.reason = t; c.deep = ''; s.weatherReason = t;
      c.sameR = !!(prevMain('weatherReason') && prevMain('weatherReason') === stripIcon(t).trim());
      if (c.sameR) { say(c, 'b', '前回も「' + stripIcon(t) + '」やったな！ 今日は どんなふうに？ 前と ちがう ところを 教えて'); if (!DEEP[t]) { c.step = 'deep'; c.waiting = 'deep'; return; } }
      if (DEEP[t]) { c.step = 'deep'; say(c, 'b', DEEP[t].q); return; }   // HSTALK_V1 もう一歩
      c.step = 'next'; say(c, 'b', react('reason', t)); askMore(c, 'ref', t);   // HSWRITE_V1
    });
  }
  // 🗣 HSTALK_V1 もう一歩の答え（ボタン・自分で書く・とばす）→ 受け止め → 次どうする
  function deepDone(s, c, ans, picked) {
    ans = cut(String(ans || '').trim(), 200);
    if (ans) { c.deep = ans; s.weatherReason = buildText(c.reason, ans); }
    c.step = 'next';
    if (picked) { say(c, 'b', react('reason', c.reason)); askMore(c, 'ref', c.deep || c.reason); return; }   // HSWRITE_V1 ボタンで えらんだら、今日の ようすを 書いてもらう
    var dk = sameRecent('weatherReason', s.weatherReason || c.reason); if (dk && sameAsk(c, 'ref', s.weatherReason || c.reason, dk)) return;   // HSSAME_V2
    say(c, 'b', react('reason', c.reason)); say(c, 'b', nextAsk(c));
  }
  function pickDeep(label, mode) {
    if (mode === 'other') { act(function (s, c) { say(c, 'm', DEEP_OTHER); say(c, 'b', SAY.reasonOther); c.waiting = 'deep'; }); return; }
    if (mode === 'skip') { act(function (s, c) { say(c, 'm', DEEP_SKIP); deepDone(s, c, '', true); }); return; }
    act(function (s, c) { say(c, 'm', label); deepDone(s, c, label, true); });
  }
  function nextReact(c) {
    var nx = stripIcon(c.next), pn = prevNext(prevRec());
    var key = REACT.next[nx] ? nx : 'other';
    if (pn && pn !== 'このままでOK' && pn === nx) key = 'same';
    say(c, 'b', react('next', key));
  }
  function pickNext(label, other) {
    if (other) { act(function (s, c) { say(c, 'm', '✍️ その他'); say(c, 'b', SAY.nextOther); c.waiting = 'next'; }); return; }
    act(function (s, c) {
      say(c, 'm', label); c.next = stripIcon(label); s.nextImprove = c.next;
      var pn = prevMain('nextImprove');
      // HSSAME_V2「このままでOK」が つづいたら、1つだけ レベルアップを 考えてもらう
      if (stripIcon(label).trim() === 'このままでOK' && pn === 'このままでOK') { c.step = 'next'; c.waiting = 'nextMore'; say(c, 'b', '「このままでOK」が つづいとるな！ ええ調子なら、つぎは 1つだけ レベルアップしよか。何を どれだけ？（例：問題を 5問 ふやす・まちがえた 問題を もう1回・10分 早く はじめる）'); return; }
      if (!pn || pn === 'このままでOK') { var dkn = sameRecent('nextImprove', label, true); if (dkn && stripIcon(label).trim() !== 'このままでOK') pn = stripIcon(label).trim(); }
      if (pn && pn !== 'このままでOK' && pn === stripIcon(label).trim()) { nextReact(c); c.step = 'next'; c.waiting = 'nextMore'; say(c, 'b', '今度は 具体的に どう する？（例：10分 ふやす・2ページ やる）'); return; }   // HSSAME_V1
      // HSWRITE_V1 えらんだ 作戦も かならず 具体的に 書く
      nextReact(c); c.step = 'next'; c.waiting = 'nextMore';
      say(c, 'b', stripIcon(label).trim() === 'このままでOK' ? 'つぎも つづけたい、今日 うまく いった やり方を 1つ 書いてな（例：帰って すぐ はじめた・15分 タイマー）' : '具体的に 何を どれだけ する？（例：10分 ふやす・まちがえた 3問を もう1回）');
    });
  }
  // ───────── 📋🌟 WEEKCHAT_V1（2026-11-10）月曜の「週の計画」・金曜の「週の振り返り」も 対話で ─────────
  //   シートの 同じ 欄（weeklyPlan・weeklyReflection）に 入る。シートで もう 書いてあれば 聞かない。
  function isDow(n) { try { return call('hsGetDayOfWeek', dayKey()) === n; } catch (e) { return false; } }
  function needPlan(s) { return isDow(1) && !String((s && s.weeklyPlan) || '').trim(); }
  function needRef(s) { return isDow(5) && !String((s && s.weeklyReflection) || '').trim(); }
  var _menu = null;
  function loadMenu() {
    if (_menu) return;
    try {
      var p = call('hsFetchWeeklyMenu', dayKey());
      if (p && p.then) p.then(function (m) { _menu = m || {}; draw(); }).catch(function () { _menu = {}; draw(); }); else _menu = {};
    } catch (e) { _menu = {}; }
  }
  function menuItems() {
    var m = _menu || {}, out = [];
    if (m.kanjiPage) out.push('漢字スキル ' + m.kanjiPage);
    if (m.keisanPage) out.push('計算スキル ' + m.keisanPage);
    if (m.otherTasks) out.push(String(m.otherTasks));
    if (m.tests) out.push('テスト勉強（' + m.tests + '）');
    return out.map(function (t) { return cut(t, 60); });
  }
  function planOpts() {
    var mi = menuItems(), o = [];
    if (mi.length) o.push({ label: '📚 先生メニューを ぜんぶ やる', text: mi.join('、') });
    mi.forEach(function (t) { o.push({ label: '📘 ' + t, text: t }); });
    return o;
  }
  var PLAN_PLUS = ['📖 読書', '🎮 アプリの 修行', '📝 テスト勉強', '🔁 にがてな ところの 復習'];
  function pickPlan(o) {
    act(function (s, c) { say(c, 'm', o.label); s.weeklyPlan = cut(o.text || stripIcon(o.label), 300); c.step = 'wplan2'; say(c, 'b', SAY.wplan2); });
  }
  function pickPlan2(label, done) {
    act(function (s, c) {
      say(c, 'm', label);
      if (!done) s.weeklyPlan = cut(String(s.weeklyPlan || '') + (s.weeklyPlan ? '、' : '') + stripIcon(label), 300);
      say(c, 'b', fill(SAY.wplanDone, { plan: cut(s.weeklyPlan || '', 80) }));
      var _pl = startLine(); if (_pl) say(c, 'b', _pl);
      c.step = 'todo'; say(c, 'b', SAY.todo);
    });
  }
  function skipPlan() {
    act(function (s, c) { say(c, 'm', '⏭ シートで 書く'); say(c, 'b', SAY.wplanSkip); c.step = 'todo'; say(c, 'b', SAY.todo); });
  }
  var REF_GOOD = ['📚 毎日 つづけられた', '📝 テストに むけて がんばった', '🔁 わからない ところを なおした', '⏱ 時間を きめて 集中できた'];
  var REF_NEXT = ['📅 毎日 出す', '📝 テスト勉強を はやめに', '🔁 にがてを 復習する', '⏱ 時間を きめて やる'];
  function afterNext(s, c) { if (needRef(s)) { c.step = 'wref'; say(c, 'b', SAY.wref); return; } toBye(s, c); }
  function pickRef(label) { act(function (s, c) { say(c, 'm', label); c.wrGood = stripIcon(label); c.step = 'wref2'; say(c, 'b', SAY.wref2); }); }
  function pickRef2(label) {
    act(function (s, c) {
      say(c, 'm', label); c.wrNext = stripIcon(label);
      s.weeklyReflection = cut('今週がんばったこと：' + (c.wrGood || '') + '／来週がんばりたいこと：' + c.wrNext, 300);
      say(c, 'b', SAY.wrefDone); toBye(s, c);
    });
  }
  function skipRef() { act(function (s, c) { say(c, 'm', '⏭ シートで 書く'); say(c, 'b', SAY.wrefSkip); toBye(s, c); }); }

  function toBye(s, c) {
    if (String((s && s.parentComment) || '').trim()) { say(c, 'b', SAY.bye); minnaAsk(c); return; }   // シートで もう書いてもらっていたら そのまま（MINNA_CHAT_V1 のせてもいい？を 聞いてから 写真へ）
    c.step = 'sign'; say(c, 'b', SAY.sign);
  }

  // ───────── ✍️ HSSIGN_V1 サポーター（おうちの人）のサイン ─────────
  var SIGN_WEATHER = { sun: '☀️ はれ', cloud: '☁️ くもり', rain: '☂️ あめ' };
  function signText(comment) { var t = cut(String(comment || '').replace(/[\r\n\t]+/g, ' ').trim(), 200); return t ? SAY.signOk + '　' + t : SAY.signOk; }
  function sumOf(o) {   // o … 下書き（session）でも 提出ずみの記録（log）でも同じ項目名
    o = o || {};
    var min = (o.minutesManual != null && o.minutesManual !== '') ? o.minutesManual : o.minutes;
    return {
      todo: String(o.todo || o.text || '').trim(),
      min: Math.max(0, parseInt(min, 10) || 0),
      aim: String(o.aim || '').trim(),
      weather: SIGN_WEATHER[String(o.endWeather || o.weather || '')] || '',
      reason: String(o.weatherReason || '').trim(),
      next: String(o.nextImprove || '').trim()
    };
  }
  function openSign(sum, onOk) {
    ensureCss();
    var old = document.getElementById('hsSign'); if (old && old.parentNode) old.parentNode.removeChild(old);
    var row = function (k, v) { return v ? '<div class="hs-r"><span class="hs-k">' + esc(k) + '</span><span class="hs-v">' + esc(v) + '</span></div>' : ''; };
    var el = document.createElement('div'); el.id = 'hsSign';
    el.innerHTML = '<div class="hs-box">'
      + '<div class="hs-h">' + esc(SAY.signHead) + '</div><div class="hs-l">' + esc(SAY.signLead) + '</div>'
      + '<div class="hs-sum">'
      + row('📚 やったこと', sum.todo)
      + row('⏱ 時間', sum.min + '分' + (sum.aim ? '（めあて：' + sum.aim + '）' : ''))
      + row('🌤 やってみた気もち', sum.weather + (sum.reason ? '　' + sum.reason : ''))
      + row('➡️ 次は', sum.next)
      + '</div>'
      + '<textarea id="hsSignTa" maxlength="200" placeholder="' + esc(SAY.signPh) + '"></textarea>'
      + '<button type="button" class="hs-ok" id="hsSignOk">' + esc(SAY.signOk) + '</button>'
      + '<button type="button" class="hs-back" id="hsSignBack">もどる</button>'
      + '</div>';
    document.body.appendChild(el);
    var rm = function () { if (el.parentNode) el.parentNode.removeChild(el); };
    document.getElementById('hsSignBack').onclick = rm;
    document.getElementById('hsSignOk').onclick = function () { var v = String((document.getElementById('hsSignTa') || {}).value || ''); rm(); onOk(signText(v)); };
  }
  function putSheetSign(text) { try { var ta = document.getElementById('hsParentComment'); if (ta && !String(ta.value || '').trim()) ta.value = text; } catch (e) {} }
  function signNow() {   // 提出の前（対話の中）
    var s = getSess(); if (!s) return;
    openSign(sumOf(s), function (text) {
      act(function (s2, c2) {
        say(c2, 'm', '👍 おうちの人が 見たよ');
        s2.parentComment = text; c2.signed = 1;
        putSheetSign(text);
        say(c2, 'b', SAY.signDone); minnaAsk(c2);
      });
    });
  }
  function signSkip() { act(function (s, c) { say(c, 'm', '⏭ あとで もらう'); say(c, 'b', SAY.signLater); minnaAsk(c); }); }
  // 📖 MINNA_CHAT_V1（2026-11-09）対話で 出す子にも「みんなのふりかえり」に のせてもいいか 聞く（シートの 下の 欄と 同じ 同意）。
  //   えらんだら 出したあとに /api/student/minna/consent へ（出す前は サーバが うけつけない）。えらばなくても 出せる・のらない。
  function minnaAsk(c) { c.step = 'minna'; say(c, 'b', SAY.minnaAsk); }
  function pickMinna(mode, label) {
    act(function (s, c) { say(c, 'm', label); c.minna = mode; say(c, 'b', mode === 'named' ? SAY.minnaNamed : mode === 'anon' ? SAY.minnaAnon : SAY.minnaSkip); c.step = 'photo'; });
  }
  function sendMinna(mode) {
    if (!mode || viewOnly() || teacherAcct()) return;
    try {
      fetch('/api/student/minna/consent', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: 'day', ref: dayKey(), mode: mode }) })
        .then(function (r) { return r.json(); }).catch(function () { return null; })
        .then(function (j) { if (!(j && j.ok && j.saved)) setTimeout(function () { sendMinna2(mode); }, 1500); });
    } catch (e) {}
  }
  function sendMinna2(mode) { try { fetch('/api/student/minna/consent', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: 'day', ref: dayKey(), mode: mode }) }); } catch (e) {} }
  function todayLog() {
    try { var logs = call('hsLogs') || [], dk = dayKey(); for (var i = 0; i < logs.length; i++) { var l = logs[i]; if (l && l.dayKey === dk && !l.restDay) return l; } } catch (e) {}
    return null;
  }
  function canSignLater() { var l = todayLog(); return !!(l && !String(l.parentComment || '').trim()); }
  var _signBusy = false;
  function signAfterSubmit() {   // 提出したあと（その日のうち）
    var l = todayLog(); if (!l || _signBusy) return;
    if (String(l.parentComment || '').trim()) { afterSay(SAY.signAgain); return; }
    openSign(sumOf(l), function (text) {
      if (viewOnly()) { afterSay(SAY.viewOnly); return; }
      if (teacherAcct()) { afterSay(SAY.teacherOnly); return; }   // HSAUTH_V1
      _signBusy = true;
      fetch('/api/homework/parent-sign', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ dayKey: l.dayKey, text: text }) })
        .then(function (r) { return r.json(); }).catch(function () { return null; })
        .then(function (j) {
          _signBusy = false;
          if (j && j.ok && (j.signed || j.already)) {
            l.parentComment = String(j.parentComment || text);
            try { if (typeof saveData === 'function') saveData(); } catch (e) {}
            putSheetSign(l.parentComment);
            try { if (typeof hsRender === 'function') hsRender(); } catch (e) {}
            afterSay(j.signed ? SAY.signAfter : SAY.signAgain);
          } else afterSay(SAY.signRetry);
          placeEntries();
        });
    });
  }
  function afterSay(t) {   // 提出したあとの ひとこと（対話の画面を ひらいて 見せる）
    if (!_done) { _done = newChat(); _done.step = 'done'; }
    say(_done, 'b', t);
    if (!_open) open(); else draw();
  }

  async function submit() {
    if (_sending) return;
    if (viewOnly()) { act(function (s, c) { say(c, 'b', SAY.viewOnly); }); return; }
    if (teacherAcct()) { act(function (s, c) { say(c, 'b', SAY.teacherOnly); }); return; }   // HSAUTH_V1 先生のアカウントは送らない
    _sending = true;
    act(function (s, c) {
      s.endWeather = c.weather || s.endWeather || 'sun';
      s.weatherReason = (c.reason ? buildText(c.reason, c.deep) : '') || s.weatherReason || '';   // HSTALK_V1 もう一歩の答えも
      s.nextImprove = c.next || s.nextImprove || '';
      s.minutesManual = String(c.minutes || 0);
      s.minutes = s.minutes || String(c.minutes || 0);
      s.unlocked = true;
      s.zeroMinAsked = true;   // 時間はタイマーで はかったので「0分のままだよ」の確認は出さない（シートの欄は かくれている）
      say(c, 'b', SAY.sending);
    });
    try { var me = document.getElementById('hsMinutes'); var s0 = getSess(); if (me && s0 && s0._chat) me.value = String(s0._chat.minutes || 0); } catch (e) {}
    var keep = null; try { keep = JSON.parse(JSON.stringify(getSess()._chat)); } catch (e) {}
    window.__hsVia = 'hschat';   /* VIA_V1 */
    try { var f = fn('hsSubmitAndExport'); if (f) await f(); } catch (e) {}
    window.__hsVia = '';
    _sending = false;
    if (submittedToday()) {
      var msg = ''; try { msg = String((window.__plainText ? window.__plainText(document.getElementById('hsRewardMsg')) : (document.getElementById('hsRewardMsg') || {}).textContent) || '').replace(/^✅\s*/, '').trim(); } catch (e) {}
      resumeDrop();   // HSAUTH_V1 控えは もういらない
      try { if (keep && keep.minna) sendMinna(keep.minna); } catch (e) {}   // MINNA_CHAT_V1
      _done = keep || newChat();
      _done.step = 'done'; _done.waiting = '';
      _done.log = (_done.log || []).filter(function (x) { return x.t !== SAY.sending; });
      say(_done, 'b', fill(SAY.sent, { msg: msg }));
      draw(); drawPill();
      rewardTalk(function (t) { if (_done && t) { say(_done, 'b', t); draw(); } });   // PJ_REWARD_PROGRESS_V1
    } else {
      act(function (s, c) { c.log = c.log.filter(function (x) { return x.t !== SAY.sending; }); say(c, 'b', SAY.sendRetry); });
    }
  }
  var _done = null;   // 提出したあと（下書きは消える）の画面はメモリだけ

  // 🎁 PJ_REWARD_PROGRESS_V1（2026-11-12）提出の あとに「ごほうびまで あと どれくらい」を 阪神マンが 言う
  //   自分：1週間（学校の日）毎日 出すと 🤝契約延長券（か200コイン）／クラス：その日 90%・95%・ぜんいんで みんなに 券（か コイン）
  function rewardText(j) {
    if (!j || !j.ok) return '';
    var w = j.week || {}, c = j.cls || {}, out = [];
    if (w.got) out.push('今週の 🤝契約延長券は もう とどいてるで！');
    else if (w.missed && w.missed.length) out.push('今週は 出せへんかった日が あったから、🤝契約延長券は 来週 また チャレンジやな。来週は 学校の日 毎日 いこな！');
    else if (!w.left && w.school) out.push('🎉 今週は 学校の日 ぜんぶ 出せたで！ あしたには 🎁「🤝契約延長券 か 200コイン」が とどくで！');
    else if (w.left > 0) out.push('今週 あと ' + w.left + '日 出したら 🎁「🤝契約延長券 か 200コイン」が もらえるで！');
    if (c.school && c.N >= 3) {
      var n = c.n || 0, N = c.N;
      if (n >= N) out.push('それに きょうは クラス ぜんいん そろったで！ みんなに 🎁「💎レア券 か 600コイン」や！');
      else if (n < c.t90) out.push('きょうの クラスは ' + n + '/' + N + '人。あと ' + (c.t90 - n) + '人 出したら、みんなに 🎁「🎟ノーマル券 か 200コイン」やで！ 友だちにも 声かけてみよか！');
      else if (n < c.t95) out.push('きょうの クラスは ' + n + '/' + N + '人。もう 🎟ノーマル券は きまり！ あと ' + (c.t95 - n) + '人で 🎯ポジション券（か 250コイン）やで！');
      else out.push('きょうの クラスは ' + n + '/' + N + '人。あと ' + (N - n) + '人で ぜんいん！ 💎レア券（か 600コイン）まで もうちょっとや！');
    }
    return out.join('\n');
  }
  function rewardTalk(cb) {
    if (viewOnly() || teacherAcct()) return;
    fetch('/api/pj/reward-progress', { credentials: 'include', cache: 'no-store' }).then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { var t = rewardText(j); if (t) cb(t); }).catch(function () {});
  }
  // シート（対話を つかわない）で 出した ときも、阪神マンが 言う
  (function hookSheet() {
    var n = 0;
    var t = setInterval(function () {
      var f = window.hsSubmitAndExport;
      if (typeof f === 'function' && !f.__rw) {
        var w = async function () {
          var before = submittedToday();
          var r = await f.apply(this, arguments);
          try { if (!_sending && !before && submittedToday()) rewardTalk(function (t) { afterSay(t); }); } catch (e) {}
          return r;
        };
        w.__rw = 1; window.hsSubmitAndExport = w; clearInterval(t);
      } else if (++n > 60) clearInterval(t);
    }, 500);
  })();

  // ───────── 描く ─────────
  function bubble(x) {
    if (x.w === 'm') return '<div class="hc-row me"><div class="hc-b">' + esc(x.t) + '</div></div>';
    return '<div class="hc-row bot"><span class="hc-face">' + face() + '</span><div class="hc-b">' + esc(x.t) + '</div></div>';
  }
  // HSLATE_CHAT_V1（12/4 先生「まだ 出せないって 言ってる」）阪神マンの チャットからも 前の日の 分を おくれて 出せる ボタン
  function lateHtml() {
    try {
      var L = (window.HSLATE && window.HSLATE.missing) ? window.HSLATE.missing() : [];
      if (!L.length) return '';
      var md = function (dk) { var a = String(dk).split('-'); return Number(a[1]) + '/' + Number(a[2]); };
      return '<div class="hc-row bot"><span class="hc-face">' + face() + '</span><div class="hc-b">📮 まだ 出して へん 家庭学習が あるで！ おうちで やった 分は、学校の 時間でも ここから おくれて 出せるで（ごほうびは 半分）。<div style="margin-top:6px">'
        + L.map(function (dk) { return '<button type="button" class="hc-btn main" style="margin:3px 0;width:100%" onclick="window.HSLATE&&window.HSLATE.open(\'' + dk + '\')">⏰ ' + md(dk) + ' の 分を おくれて 出す</button>'; }).join('') + '</div></div></div>';
    } catch (e) { return ''; }
  }
  try { window.addEventListener('hslate-done', function () { try { draw(); } catch (e) {} }); } catch (e) {}
  function btns(list, cls) {
    return '<div class="hc-ch ' + (cls || '') + '">' + list.map(function (b, i) { return '<button type="button" class="hc-btn ' + (b.cls || '') + '" data-i="' + i + '">' + esc(b.label) + '</button>'; }).join('') + '</div>';
  }
  function inputRow(ph, num) { return '<div class="hc-in"><input id="hsChatIn" ' + (num ? 'inputmode="numeric" pattern="[0-9]*" maxlength="3"' : 'maxlength="120"') + ' placeholder="' + esc(ph) + '"><button type="button" class="hc-btn main" id="hsChatSend">送る</button></div>'; }

  function draw() {
    if (!_open) return;
    var logEl = document.getElementById('hsChatLog'), foot = document.getElementById('hsChatFoot');
    if (!logEl || !foot) return;
    var c, s = null, actions = [], h = '', cls = '';
    if (_done) c = _done;
    else if (_static === 'already') {
      logEl.innerHTML = lateHtml() + bubble({ w: 'b', t: SAY.already });
      if (canSignLater()) { foot.innerHTML = btns([{ label: SAY.signBtn, cls: 'main' }, { label: 'とじる', cls: 'sub' }]); bind(foot, [signAfterSubmit, close]); }
      else { foot.innerHTML = btns([{ label: 'とじる', cls: 'sub' }], 'one'); bind(foot, [close]); }
      return;
    }
    else { s = getSess(); c = chat(s); }
    if (!c) { boot(); s = getSess(); c = chat(s); if (!c) { logEl.innerHTML = bubble({ w: 'b', t: SAY.already }); foot.innerHTML = ''; return; } }
    var html = lateHtml() + c.log.map(bubble).join('')
      + (canUndo(c) ? '<div class="hc-row me" style="justify-content:flex-end"><button type="button" class="hc-btn sub" style="font-size:12px;padding:4px 10px;min-height:0;width:auto" onclick="window.__hcUndo&&window.__hcUndo()">↩ まちがえた！ ひとつ もどる</button></div>' : '');   // HSUNDO_V1
    if (logEl._n !== c.log.length || logEl._h !== html.length) { logEl.innerHTML = html; logEl._n = c.log.length; logEl._h = html.length; logEl.scrollTop = logEl.scrollHeight; }
    var step = c.step;
    if (c.waiting) {
      var noBack = /More$/.test(String(c.waiting));   // HSSAME_V2 同じ 答えの あとは 書いて すすむ（もどって とばせない）
      // HSKEEPIN_V1（2026-12-10「送るが おせない」）よみこみ（候補・メニューなど）が あとから とどいて 画面を かきなおすと、
      //   書いている とちゅうの 文が 消えて「送る」を おしても 何も おきなかった → 書いた 文と カーソルを のこす
      var _oldIn = document.getElementById('hsChatIn');
      var _keepV = (_oldIn && foot._w === c.waiting) ? _oldIn.value : '', _hadFocus = !!(_oldIn && document.activeElement === _oldIn);
      if (_oldIn && foot._w === c.waiting && foot._noBack === noBack) return;   // 同じ 入力らんの ままなら かきなおさない
      foot._w = c.waiting; foot._noBack = noBack;
      foot.innerHTML = inputRow(c.waiting === 'min' ? '例：25' : (noBack ? '今日だけの ことを 書いてな' : 'ここに書いてな'), c.waiting === 'min')
        + (noBack ? '' : btns([{ label: 'もどる（ボタンでえらぶ）', cls: 'sub' }], 'one'));
      var inp = document.getElementById('hsChatIn');
      if (_keepV) inp.value = _keepV;
      var _send = function () {
        if (!String(inp.value || '').trim()) { inp.placeholder = '✏️ ここに 書いてから「送る」を おしてな'; inp.style.borderColor = '#ef4444'; try { inp.focus(); } catch (e) {} return; }
        var _v = inp.value; inp.value = ''; inp.style.borderColor = ''; typed(_v);
      };
      document.getElementById('hsChatSend').onclick = _send;
      inp.onkeydown = function (e) { if (e.key === 'Enter' && !e.isComposing) _send(); };
      if (!noBack) bind(foot.querySelector('.hc-ch'), [function () { act(function (s2, c2) { c2.waiting = ''; }); }]);
      if (!_oldIn || _hadFocus || !_keepV) setTimeout(function () { try { inp.focus(); } catch (e) {} }, 50);
      return;
    }
    foot._w = '';
    if (step === 'todo') {
      var o = todoOpts();
      h = btns(o) + (_cands ? '' : '<div class="hc-note">カルテと計画を よみこみ中…</div>');
      foot.innerHTML = h; bind(foot, o.map(function (x) { return function () { pickTodo(x); }; }));
    } else if (step === 'why') {
      foot.innerHTML = btns(WHYS); bind(foot, WHYS.map(function (x) { return function () { pickWhy(x); }; }));
    } else if (step === 'min') {
      var ms = MINS.map(function (n) { return { label: n + '分' }; }).concat([{ label: '✍️ その他' }]);
      foot.innerHTML = btns(ms, 'three');
      bind(foot, MINS.map(function (n) { return function () { pickMin(n); }; }).concat([function () { act(function (s2, c2) { say(c2, 'm', '✍️ その他'); say(c2, 'b', SAY.minOther); c2.waiting = 'min'; }); }]));
    } else if (step === 'ready') {   // READY_V1
      foot.innerHTML = btns([{ label: SAY.readyBtn, cls: 'main big' }, { label: SAY.readyBack, cls: 'sub' }]);
      bind(foot, [startNow, reMin]);
    } else if (step === 'run' || step === 'alarm' || step === 'early' || step === 'search') {
      var el = elapsedMs(s), tg = targetMs(c), paused = !!(s && s.paused);
      var left = tg ? tg - el : 0;
      var big = tg ? (left >= 0 ? mmss(left) : '+' + mmss(-left)) : mmss(el);
      var sub = tg ? (left >= 0 ? 'のこり（めあて ' + (c.goalMin + (c.extMin || 0)) + '分）' : '時間を こえて がんばり中') : 'がんばった時間';
      var pct = tg ? Math.min(100, Math.round(el / tg * 100)) : 0;
      h = '<div class="hc-timer"><div class="hc-tnum" id="hsChatT">' + big + '</div><div class="hc-tsub" id="hsChatTs">' + esc(sub) + (paused ? '（いま 止まってるで）' : '') + '</div>'
        + (tg ? '<div class="hc-bar"><i id="hsChatBar" style="width:' + pct + '%"></i></div>' : '') + '</div>';
      if (step === 'alarm') {
        actions = [{ label: '💪 もう少しやる（5分）', cls: '', f: function () { extend(EXT_MIN); } }, { label: '💪 もう少しやる（10分）', f: function () { extend(10); } }, { label: '✅ おわる', cls: 'main', f: function () { act(function (s2, c2) { say(c2, 'm', '✅ おわる'); finish(s2, c2); }); } }];
        foot.innerHTML = h + btns(actions, 'three');
      } else if (step === 'early') {
        actions = [{ label: '🔍 さがす', cls: 'main', f: search }, { label: '🌙 今日はここまで', f: function () { act(function (s2, c2) { say(c2, 'm', '🌙 今日はここまで'); finish(s2, c2); }); } }, { label: '↩️ やっぱり つづける', cls: 'sub', f: function () { act(function (s2, c2) { say(c2, 'm', '↩️ やっぱり つづける'); c2.step = 'run'; say(c2, 'b', SAY.resume); }); } }];
        foot.innerHTML = h + btns(actions, 'three');
      } else if (step === 'search') {
        var cs = moreCands(s, c);
        actions = cs.map(function (x) { return { label: x.label, f: function () { pickMore(x); } }; });
        actions.push({ label: '✍️ 自分で書く', f: function () { act(function (s2, c2) { say(c2, 'm', '✍️ 自分で書く'); say(c2, 'b', SAY.todoOther); c2.waiting = 'more'; }); } });
        actions.push({ label: '🌙 今日はここまで', cls: 'sub', f: function () { act(function (s2, c2) { say(c2, 'm', '🌙 今日はここまで'); finish(s2, c2); }); } });
        foot.innerHTML = h + btns(actions);
      } else {
        actions = [{ label: paused ? '▶ 再開' : '⏸ 一時停止', cls: paused ? 'main' : 'sub', f: togglePause }, { label: '✅ おわる', cls: 'main', f: askEnd }];
        foot.innerHTML = h + btns(actions);
      }
      bind(foot.querySelector('.hc-ch'), actions.map(function (a) { return a.f; }));
    } else if (step === 'weather') {
      foot.innerHTML = btns(WEATHERS.map(function (w) { return { label: w.label, cls: 'big' }; }), 'three');
      bind(foot, WEATHERS.map(function (w) { return function () { pickWeather(w); }; }));
    } else if (step === 'reason') {
      var rs = (REASONS[c.weather] || REASONS.sun).map(function (t) { return { label: t }; }).concat([{ label: '✍️ その他' }]);
      foot.innerHTML = btns(rs);
      bind(foot, rs.map(function (r, i) { return function () { if (i === rs.length - 1) pickReason('', true); else pickReason(r.label); }; }));
    } else if (step === 'deep') {   // 🗣 HSTALK_V1 もう一歩
      var dp = DEEP[c.reason] || { opts: [] };
      var ds = dp.opts.map(function (t) { return { label: t }; }).concat([{ label: DEEP_OTHER }].concat(c.sameR ? [] : [{ label: DEEP_SKIP, cls: 'sub' }]));
      if (!dp.opts.length && c.sameR) { foot.innerHTML = '<div class="hc-note">✏️ 下の らんに 書いてな</div>'; }
      else {
        foot.innerHTML = btns(ds);
        bind(foot, ds.map(function (r, i) { return function () { if (!c.sameR && i === ds.length - 1) pickDeep('', 'skip'); else if (i === dp.opts.length) pickDeep('', 'other'); else pickDeep(r.label); }; }));
      }
    } else if (step === 'next' && c.waiting === 'nextMore') {   // HSSAME_V1
      foot.innerHTML = '<div class="hc-note">✏️ 下の らんに 書いてな</div>';
    } else if (step === 'next') {
      var ns = NEXTS.map(function (t) { return { label: t }; }).concat([{ label: '✍️ その他' }]);
      foot.innerHTML = btns(ns);
      bind(foot, ns.map(function (r, i) { return function () { if (i === ns.length - 1) pickNext('', true); else pickNext(r.label); }; }));
    } else if (step === 'wplan') {   // 📋 WEEKCHAT_V1
      if (!_menu) loadMenu();
      var po = planOpts(), all = po.map(function (x) { return { label: x.label, cls: /ぜんぶ/.test(x.label) ? 'main' : '' }; }).concat([{ label: '✍️ 自分で 書く' }, { label: '⏭ シートで 書く', cls: 'sub' }]);
      foot.innerHTML = btns(all) + (_menu ? (po.length ? '' : '<div class="hc-note">今週の 先生メニューは まだ ないみたい。自分で 書いてみよう！</div>') : '<div class="hc-note">先生メニューを よみこみ中…</div>');
      bind(foot, po.map(function (x) { return function () { pickPlan(x); }; }).concat([function () { act(function (s2, c2) { say(c2, 'm', '✍️ 自分で 書く'); say(c2, 'b', SAY.wplanOther); c2.waiting = 'wplan'; }); }, skipPlan]));
    } else if (step === 'wplan2') {
      var p2 = PLAN_PLUS.map(function (t) { return { label: t }; }).concat([{ label: '✍️ 自分で 書く' }, { label: '👍 これで OK', cls: 'main' }]);
      foot.innerHTML = btns(p2);
      bind(foot, PLAN_PLUS.map(function (t) { return function () { pickPlan2(t); }; }).concat([function () { act(function (s2, c2) { say(c2, 'm', '✍️ 自分で 書く'); say(c2, 'b', SAY.wplanOther); c2.waiting = 'wplan2'; }); }, function () { pickPlan2('👍 これで OK', true); }]));
    } else if (step === 'wref' || step === 'wref2') {   // 🌟 WEEKCHAT_V1
      var L2 = step === 'wref' ? REF_GOOD : REF_NEXT, rr = L2.map(function (t) { return { label: t }; }).concat([{ label: '✍️ 自分で 書く' }].concat(step === 'wref' ? [{ label: '⏭ シートで 書く', cls: 'sub' }] : []));
      foot.innerHTML = btns(rr);
      bind(foot, L2.map(function (t) { return function () { if (step === 'wref') pickRef(t); else pickRef2(t); }; }).concat([function () { act(function (s2, c2) { say(c2, 'm', '✍️ 自分で 書く'); say(c2, 'b', SAY.wrefOther); c2.waiting = step; }); }].concat(step === 'wref' ? [skipRef] : [])));
    } else if (step === 'minna') {   // MINNA_CHAT_V1
      foot.innerHTML = btns([{ label: '📛 名前ありで のせて ええよ' }, { label: '🙈 名前なしで のせて ええよ' }, { label: '⏭ 今回は いい', cls: 'sub' }], 'three');
      bind(foot, [function () { pickMinna('named', '📛 名前ありで のせて ええよ'); }, function () { pickMinna('anon', '🙈 名前なしで のせて ええよ'); }, function () { pickMinna('', '⏭ 今回は いい'); }]);
    } else if (step === 'sign') {
      foot.innerHTML = btns([{ label: '🏠 おうちの人に 見せる', cls: 'main' }, { label: '⏭ あとで もらう', cls: 'sub' }]);
      bind(foot, [signNow, signSkip]);
    } else if (step === 'photo') {
      var cnt = photoCount();
      foot.innerHTML = '<div class="hc-ch">'
        + '<label class="hc-btn" style="display:flex;align-items:center;justify-content:center">📷 写真を えらぶ（3まいまで）<input type="file" id="hsChatPhoto" accept="image/*" multiple style="display:none"></label>'
        + '<button type="button" class="hc-btn main" id="hsChatSubmit">' + (_sending ? '送ってるで…' : '📤 先生に 提出') + '</button></div>'
        + '<div class="hc-note" id="hsChatPhotoN">' + (cnt ? '📎 ' + cnt + 'まい つけたで' : '写真は なくても 出せるで') + '</div>';
      var pi = document.getElementById('hsChatPhoto');
      pi.onchange = function () { var f = fn('hsPhotosSelected'); if (f) { try { f(pi); } catch (e) {} } setTimeout(draw, 300); };
      document.getElementById('hsChatSubmit').onclick = submit;
    } else if (step === 'done') {
      if (canSignLater()) { foot.innerHTML = btns([{ label: SAY.signBtn, cls: 'main' }, { label: 'とじる', cls: 'sub' }]); bind(foot, [signAfterSubmit, function () { _done = null; close(); }]); }
      else { foot.innerHTML = btns([{ label: 'とじる', cls: 'main' }], 'one'); bind(foot, [function () { _done = null; close(); }]); }
    } else foot.innerHTML = '';
  }
  function bind(root, fns) {
    if (!root) return;
    var bs = root.querySelectorAll('button.hc-btn[data-i]');
    for (var i = 0; i < bs.length; i++) (function (b) { b.onclick = function () { var f = fns[Number(b.getAttribute('data-i'))]; if (f) f(); }; })(bs[i]);
  }

  // ほかに やれること（えらんだもの以外の候補）
  function moreCands(s, c) {
    var cur = String((s && s.todo) || '');
    return todoOpts().filter(function (o) { return !o.other && cur.indexOf(o.text || stripIcon(o.label)) < 0; }).slice(0, 5);
  }
  function search() {
    act(function (s, c) {
      say(c, 'm', '🔍 さがす');
      var cs = moreCands(s, c);
      say(c, 'b', cs.length ? SAY.search : SAY.searchNone);
      c.step = 'search';
    });
  }
  function pickMore(o) {
    act(function (s, c) { say(c, 'm', o.label); s.todo = cut(String(s.todo || '') + '＋' + (o.text || stripIcon(o.label)), 480); c.todoText = s.todo; say(c, 'b', SAY.searchPick); c.step = 'run'; });
  }

  // ───────── タイマー（1秒ごと・画面にもどったときも すぐ確かめる） ─────────
  function ring(on) { var r = document.getElementById('hsChat'); if (r) r.classList.toggle('ring', !!on); }
  function tick() {
    var s = getSess(), c = chat(s);
    if (!s || !c) { drawPill(); return; }
    if (c.step === 'run' && c.goalMin && s.started && !s.paused) {
      var tg = targetMs(c);
      if (elapsedMs(s) >= tg && c.alarmAt !== tg) {
        c.alarmAt = tg; c.step = 'alarm';
        say(c, 'b', SAY.timeUp);
        s._chat = c; saveSess(s);
        beep();
        if (!_open) open(); else draw();
        ring(true);
        return;
      }
    }
    if (_open && (c.step === 'run' || c.step === 'alarm' || c.step === 'early' || c.step === 'search')) {
      var el = elapsedMs(s), t2 = targetMs(c), left = t2 - el;
      var tn = document.getElementById('hsChatT'); if (tn) tn.textContent = t2 ? (left >= 0 ? mmss(left) : '+' + mmss(-left)) : mmss(el);
      var bar = document.getElementById('hsChatBar'); if (bar && t2) bar.style.width = Math.min(100, Math.round(el / t2 * 100)) + '%';
    }
    drawPill();
  }
  function drawPill() {
    var s = getSess(), c = chat(s);
    var show = !_open && c && s && s.started && ['run', 'alarm', 'early', 'search'].indexOf(c.step) >= 0;
    var p = document.getElementById('hsChatPill');
    if (!show) { if (p) p.style.display = 'none'; return; }
    ensureCss();
    if (!p) { p = document.createElement('button'); p.type = 'button'; p.id = 'hsChatPill'; p.onclick = open; document.body.appendChild(p); }
    p.style.display = 'block';
    var el = elapsedMs(s), tg = targetMs(c);
    p.classList.toggle('ring', c.step === 'alarm');
    p.textContent = c.step === 'alarm' ? '⏰ 時間やで！' : ('🐯 ' + (tg ? 'のこり ' + mmss(Math.max(0, tg - el)) : mmss(el)) + (s.paused ? ' ⏸' : ''));
  }
  function startTick() { if (_tick) return; _tick = setInterval(tick, 1000); document.addEventListener('visibilitychange', function () { if (!document.hidden) tick(); }); window.addEventListener('focus', tick); window.addEventListener('pageshow', tick); }

  // ───────── 入口ボタン（家庭学習の週の画面・今日のシートの上） ─────────
  function entryBtn(id) {
    var b = document.createElement('button'); b.type = 'button'; b.id = id; b.className = 'hsChatEntry';
    b.textContent = '💬 阪神マンとはじめる'; b.onclick = open; return b;
  }
  function placeEntries() {
    ensureCss();
    var sub = submittedToday();
    var label = '💬 阪神マンとはじめる';
    try { var s = getSess(), c = chat(s); if (c && c.step !== 'todo' && !sub) label = '💬 阪神マンと つづきから'; } catch (e) {}
    var wk = document.getElementById('hwOpenTodayBtn');
    if (wk && wk.parentNode) {
      var a = document.getElementById('hsChatEntryW');
      if (!a) { a = entryBtn('hsChatEntryW'); a.style.margin = '0'; a.style.flex = '1'; wk.parentNode.insertBefore(a, wk); }
      var hide = sub || wk.classList.contains('hidden');
      a.style.display = hide ? 'none' : 'block'; if (a.textContent !== label) a.textContent = label;
    }
    var scr = document.getElementById('screen-homestudy');
    if (scr) {
      var b2 = document.getElementById('hsChatEntryS');
      if (!b2) { b2 = entryBtn('hsChatEntryS'); scr.insertBefore(b2, scr.firstChild); }
      b2.style.display = sub ? 'none' : 'block'; if (b2.textContent !== label) b2.textContent = label;
    }
    // ✍️ HSSIGN_V1 提出したあと（その日のうち・サポーター欄が空）は「おうちの人のサインをもらう」
    var later = sub && canSignLater();
    [['hsSignLaterW', wk ? wk.parentNode : null, wk], ['hsSignLaterS', scr, scr ? scr.firstChild : null]].forEach(function (x) {
      var b3 = document.getElementById(x[0]);
      if (!b3 && later && x[1]) { b3 = document.createElement('button'); b3.type = 'button'; b3.id = x[0]; b3.className = 'hsChatEntry hsSignEntry'; b3.textContent = SAY.signBtn; b3.onclick = signAfterSubmit; if (x[0] === 'hsSignLaterW') { b3.style.margin = '0'; b3.style.flex = '1'; } x[1].insertBefore(b3, x[2]); }
      if (b3) b3.style.display = later ? 'block' : 'none';
    });
  }

  // ───────── お知らせ（その子に1回だけ・見るだけモードでは出さない） ─────────
  function introKey() { var p = curP(); return p && p.userId ? INTRO_KEY + p.userId : ''; }
  function introSeen(k) { try { return localStorage.getItem(k) === '1'; } catch (e) { return true; } }
  function introMark(k) { if (viewOnly()) return; try { localStorage.setItem(k, '1'); } catch (e) {} }
  function maybeIntro() {
    if (viewOnly()) return;
    var k = introKey(); if (!k || introSeen(k)) return;
    if (document.getElementById('hsChatIntro')) return;
    introMark(k);
    ensureCss();
    var el = document.createElement('div'); el.id = 'hsChatIntro';
    el.innerHTML = '<div class="hi-box"><div style="display:flex;gap:10px;align-items:flex-start"><span class="hc-face" style="width:52px;height:52px;flex:0 0 52px;display:flex;align-items:center;justify-content:center;font-size:34px;background:#fff;border-radius:50%;border:2px solid #fde68a;overflow:hidden">' + face() + '</span>'
      + '<div><div class="hi-t">' + esc(SAY.introTitle) + '</div><div class="hi-s">' + esc(SAY.introSub) + '</div></div></div>'
      + '<div class="hi-bs"><button type="button" id="hsChatIntroLater" style="background:#fff;border:2px solid #f59e0b;color:#92400e">あとで</button>'
      + '<button type="button" id="hsChatIntroGo" style="background:#f97316;border:2px solid #c2410c;color:#fff">💬 阪神マンとはじめる</button></div></div>';
    document.body.appendChild(el);
    var rm = function () { if (el.parentNode) el.parentNode.removeChild(el); };
    document.getElementById('hsChatIntroLater').onclick = rm;
    document.getElementById('hsChatIntroGo').onclick = function () { rm(); open(); };
  }

  // ───────── 🔐 HSAUTH_V1 ログインが切れたあとの続き ─────────
  var RESUME_KEY = 'hsResumeV1', RESUME_MS = 12 * 3600000, _resumed = false;
  function hasResume() { try { return !!localStorage.getItem(RESUME_KEY); } catch (e) { return false; } }
  function resumeDrop() { if (viewOnly()) return; try { localStorage.removeItem(RESUME_KEY); } catch (e) {} }
  function loadingNow() { try { return typeof _loadingData !== 'undefined' && !!_loadingData; } catch (e) { return false; } }
  function resumeCheck() {
    if (viewOnly() || loadingNow()) return;
    var raw = null; try { raw = localStorage.getItem(RESUME_KEY); } catch (e) { return; }
    if (!raw) return;
    var r = null; try { r = JSON.parse(raw); } catch (e) { resumeDrop(); return; }
    var p = curP(); if (!p || !p.userId) return;
    if (!r || !r.sess || r.v !== 1 || !(Date.now() - Number(r.ts || 0) < RESUME_MS) || r.dayKey !== dayKey()) { resumeDrop(); return; }
    if (String(r.uid) !== String(p.userId)) return;   // ほかの子の控え（同じ端末を使う子）は さわらない
    if (submittedToday()) { resumeDrop(); return; }
    var cur = getSess();
    // いまの下書きが 控えより すすんでいない（サーバの保存が古い）ときだけ 控えを戻す
    if (!cur || !cur.unlocked || !String(cur.todo || '').trim()) {
      var s = JSON.parse(JSON.stringify(r.sess)); s.dayKey = dayKey();
      var c = chat(s);
      if (c) { c.log = (c.log || []).filter(function (x) { return x.t !== SAY.sending; }); c.waiting = ''; }
      saveSess(s);
    }
    if (_resumed) return;
    _resumed = true;
    var s2 = getSess(), c2 = chat(s2);
    if (r.chat && c2) {
      act(function (s, c) {
        c.log = c.log.filter(function (x) { return x.t !== SAY.sending; });
        say(c, 'b', SAY.resume + (c.step === 'photo' ? '（' + SAY.resumePhoto + '）' : ''));
      });
      open();
    } else {
      try { alert('おかえり！ 書いたことは のこっているよ。\n家庭学習のシートから もう一度「📤 先生に提出」を おしてね。（写真は もう一度 えらんでね）'); } catch (e) {}
    }
  }

  // ───────── 起動 ─────────
  var tries = 0, introDone = false;
  var boot0 = setInterval(function () {
    tries++;
    var p = curP();
    if (p && p.userId && fn('hsGetSession')) {
      startTick();
      if (tries <= 60) { try { resumeCheck(); } catch (e) {} }   // HSAUTH_V1（読みこみで下書きが上書きされても 戻せるよう しばらく見る）
      if (!introDone) { introDone = true; setTimeout(maybeIntro, 3500); }
    }
    if (_tick && tries > 3 && (tries > 60 || !hasResume())) { clearInterval(boot0); setInterval(placeEntries, 1500); }
    placeEntries();
    if (tries > 120) clearInterval(boot0);
  }, 1000);

  window.HSCHAT = {
    open: open,
    _t: { SAY: SAY, TODO_FIXED: TODO_FIXED, WHYS: WHYS, MINS: MINS, WEATHERS: WEATHERS, REASONS: REASONS, NEXTS: NEXTS, REACT: REACT, DEEP: DEEP, PREV: PREV, prevRec: prevRec, buildAim: buildAim, buildText: buildText, signText: signText, sumOf: sumOf, canSignLater: canSignLater, targetMs: targetMs, mmss: mmss, stripIcon: stripIcon, introKey: introKey, maybeIntro: maybeIntro, tick: tick, resumeCheck: resumeCheck }
  };
})();
