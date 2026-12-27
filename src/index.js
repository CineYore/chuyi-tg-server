'use strict';
/* TG 同款自建平台后端：Cloudflare Workers 版，与本地版 server.js 全量对齐（同一套路由/文案/数据结构）。
   存储：D1 单表 kv 存整库 JSON（key='db'，与本地 data/db.json 同结构，小规模适用；
         每次请求载入整库、处理后写回，并发下后写覆盖先写，大规模须改结构化表/DO）；
         文件存 R2（binding FILES），无 R2 时回退 D1 kv base64 小文件（key='file:<stored>'，上限 1MB 并明示）。
   密码：Web Crypto PBKDF2-SHA256（Workers 无 scrypt），与本地版 scrypt 哈希不互通；
         新部署新库无碍，勿把本地 db.json 直接导入期望旧密码可登录（管理员密码走 env.ADMIN_PASSWORD 同步）。
   管理员：种子用户 chuyi，密码 env.ADMIN_PASSWORD（wrangler secret put ADMIN_PASSWORD）；
         未设置时用开发默认值，仅本地开发，上线必须设置 secret。
   实时：Workers 无长驻 SSE 推送，/api/events?poll=1&since=<ms> 事件轮询（消息/通话信令/配置/故事/提醒）；
         不带 poll 时返回 SSE 心跳流（connected + ping），安卓端用轮询不依赖 SSE。
   定时：scheduled handler 跑到期定时任务与 RSS 自动刷新，须在 wrangler.toml 配 cron triggers。
   机器人聊天：默认直接接入大肥鱼本人（botMode='dafeiyu'，闲聊进 botQueue 收件队列认领回复）；
   Kilo 免费模型只作忙/离线兜底并标注，无密钥（env.KILO_ENDPOINT 可覆盖）。
   未部署说明见回报；本地验证：node workers/test.mjs（mock D1/R2）。 */

let db = null;          // 本次请求载入的整库（与本地版全局 db 同义，请求结束写回 D1）
let ENV = {};           // 本次请求 env（ADMIN_PASSWORD / MAX_FILE_MB / KILO_ENDPOINT / ALLOW_PRIVATE_RSS / DB / FILES）
let dirty = false;
let adminSyncMark = ''; // 同一 isolate 内管理员密码已同步标记，避免每请求跑 PBKDF2 校验
let guestHits = {};     // 游客登录限流（同本地版内存计数；Workers 多 isolate 时各算各的）
const DEV_ADMIN_PASSWORD = 'chuyi-dev-123'; // 仅本地开发默认值，上线必须 wrangler secret put ADMIN_PASSWORD

const now = () => Date.now();
const uid = (p) => p + '_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
const COLORS = ['#5b8def','#e17076','#faa774','#a695e7','#7bc862','#65aadd','#ee7aae','#f0b64f'];
const colorFor = (s) => COLORS[[...String(s)].reduce((a,c)=>a+c.charCodeAt(0),0) % COLORS.length];
const maxFileBytes = () => Number(ENV.MAX_FILE_MB || 20) * 1024 * 1024;
function save() { dirty = true; } // 本地版同步落盘；Workers 版只标记，请求结束统一写回 D1

/* ---------- 密码：PBKDF2（与本地版 scrypt 不互通，见文件头） ---------- */
const toHex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => Uint8Array.from(String(hex).match(/../g).map(h => parseInt(h, 16)));
async function pbkdf2(pw, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(String(pw)), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
}
async function hashPassword(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return toHex(salt) + ':' + toHex(await pbkdf2(pw, salt));
}
async function verifyPassword(pw, stored) {
  try {
    const [saltHex, hashHex] = String(stored || '').split(':');
    if (!saltHex || !hashHex) return false;
    const got = toHex(await pbkdf2(pw, fromHex(saltHex)));
    let diff = got.length ^ hashHex.length;
    for (let i = 0; i < Math.min(got.length, hashHex.length); i++) diff |= got.charCodeAt(i) ^ hashHex.charCodeAt(i);
    return diff === 0;
  } catch { return false; }
}

function defaultConfig() {
  return {
    announcement: '欢迎来到初忆官方频道，接口与更新都会发在这里。',
    links: { api: 'https://iamcy.cc.cd/api.json', cat: 'https://cat.iamcy.cc.cd/index.js.md5' },
    features: { stories: true, calls: true, polls: true, files: true, checkin: true, sourceRequests: true },
    botMenu: [
      { command: '/start', title: '开始 / 菜单' },
      { command: '签到', title: '每日签到得积分' },
      { command: '接口状态', title: '检测接口与猫源链接' },
      { command: '写源 域名', title: '提交写源请求（如：写源 example.com）' },
      { command: '修源 说明', title: '提交修源请求' },
      { command: '积分', title: '查看积分钱包' },
      { command: '/help', title: '帮助' },
    ],
    botReplies: {
      welcome: '你好，我是大肥鱼机器人（程序机器人，不是真人）。发送 /start 查看菜单。',
      unknown: '我没看懂这条指令。发送 /start 查看菜单，或试试「签到」「接口状态」。',
    },
    // 机器人三层：固定功能后端直达 / 写源修源任务队列 / 聊天接 Kilo 免费模型（人设与菜单远程可改）
    botPersona: '你是大肥鱼机器人，初忆官方频道与交流群的程序机器人，软萌聪明有点懒，简体中文简短回复。只说公开内容，不透露任何私人文件、账号、密钥；不知道就明说。签到、接口状态、写源修源、官方发布等固定功能由后端指令处理，不要编造结果。',
    botModel: 'kilo-auto/free',
    botChatEnabled: true,
    // 机器人聊天与干活直接接入大肥鱼本人：消息进收件队列认领处理，结果发回原聊天并 @ 提问者。
    // Kilo 免费模型只作大肥鱼忙/离线兜底并标注。botOnline 由管理员在后台开关。
    botMode: 'dafeiyu', botOnline: true, botFallbackKilo: true, botQueueRatePerHour: 20,
    stickers: [],
    themes: [{ id: 'default', title: '默认蓝', accent: '#3390ec' }, { id: 'dark', title: '深色', accent: '#8774e1' }],
    minVersion: '1.0.0', latestVersion: '1.0.0', forceUpdate: false,
    changelog: '首个版本：官方频道、交流群、大肥鱼机器人、文件收藏、私聊反馈。',
    apkUrl: '',
    presets: { channelId: 'chat_official', groupId: 'chat_group', botId: 'user_bot' },
    // 后端地址列表（免费 workers.dev 即可，不绑自有域名；软件内不显示网址，安卓端多地址自动切换）
    // 部署后由管理员经远程配置填入，如 ["https://chuyi-tg-server.xxx.workers.dev"]
    serverAddresses: [],
    // 云空间配额（MB，管理员远程可改）
    cloudQuotaMB: 1024,
    // 顶部横幅小组件远程配置：倒数日/行情/天气。天气与行情只做配置位+手动内容，
    // 不编造实时数据，数据源待接（接了再由管理员填真实来源说明）。
    widgets: {
      bannerText: '',
      countdowns: [],
      weather: { city: '', manualText: '', sourceNote: '数据源待接，当前为管理员手动内容，非实时天气' },
      market: { title: '行情', items: [], sourceNote: '数据源待接，当前为管理员手动内容，非实时行情' },
    },
  };
}

async function seedDb(adminPassword) {
  const t = now();
  const admin = { id:'user_admin', username:'chuyi', nickname:'初忆', passwordHash:await hashPassword(adminPassword),
    avatarColor:colorFor('chuyi'), bio:'初忆官方', isAdmin:true, isMember:true, isBot:false, points:0,
    contacts:[], createdAt:t, lastSeen:t };
  const bot = { id:'user_bot', username:'dafeiyu_bot', nickname:'大肥鱼机器人', passwordHash:await hashPassword(uid('bot') + uid('x') + uid('y')),
    avatarColor:'#3390ec', bio:'程序机器人：签到、接口状态、写源/修源排队。不是真人。', isAdmin:false, isMember:true, isBot:true, points:0,
    contacts:[], createdAt:t, lastSeen:t };
  const channel = { id:'chat_official', type:'channel', title:'初忆官方频道', username:'chuyi_official',
    avatarColor:'#3390ec', description:'初忆影视官方发布：版本更新、接口公告。', verified:true,
    ownerId:admin.id, memberIds:[admin.id], adminIds:[admin.id], requireVerification:false, requireApproval:false, createdAt:t };
  const group = { id:'chat_group', type:'group', title:'初忆交流群', username:'chuyi_group',
    avatarColor:'#7bc862', description:'大家交流看剧、接口、源的问题。', verified:true,
    ownerId:admin.id, memberIds:[admin.id], adminIds:[admin.id], requireVerification:false, requireApproval:false, createdAt:t };
  const db = { users:[admin,bot], tokens:{}, chats:[channel,group], messages:[], stories:[], calls:[],
    wallet:[], reports:[], blocks:[], audit:[], sourceRequests:[], joinRequests:[], chatSettings:{}, config:defaultConfig(),
    notes:[], schedules:[], rssFeeds:[], rssItems:[], trash:[], fileRecords:[], channelViews:[], botQueue:[], passwordResets:[], userSettings:{} };
  const post = (chatId, sender, text, dt) => db.messages.push({ id:uid('msg'), chatId, senderId:sender.id,
    senderName:sender.nickname, text, type:'text', time:t+dt, edited:false, replyToId:null, file:null, poll:null });
  post(channel.id, admin, '欢迎来到初忆官方频道。这里会发布初忆影视的版本更新和接口公告。', 1);
  post(channel.id, admin, '接口与猫源链接在「大肥鱼机器人」里发送「接口状态」即可实时检测；也可以在设置里查看远程配置。', 2);
  post(group.id, admin, '欢迎来到初忆交流群，有问题在这里说，也可以私聊大肥鱼机器人提交写源/修源请求。', 3);
  return db;
}


/* ---------- D1 kv 整库载入/写回 + 旧库迁移 + 管理员密码同步 ---------- */
function ensureShape() {
  for (const k of ['notes','schedules','rssFeeds','rssItems','trash','fileRecords','channelViews','botQueue','passwordResets'])
    if (!Array.isArray(db[k])) db[k] = [];
  if (!db.userSettings || typeof db.userSettings !== 'object') db.userSettings = {};
  if (!Array.isArray(db.events)) db.events = [];               // Workers 版新增：事件轮询队列
  if (!db.joinQuestions || typeof db.joinQuestions !== 'object') db.joinQuestions = {}; // Workers 版新增：入群验证题落库（本地版在内存）
  const dc = defaultConfig();
  if (!db.config || typeof db.config !== 'object') db.config = dc;
  if (!Array.isArray(db.config.serverAddresses)) db.config.serverAddresses = [];
  if (!db.config.widgets || typeof db.config.widgets !== 'object') db.config.widgets = dc.widgets;
  if (!Number.isFinite(Number(db.config.cloudQuotaMB))) db.config.cloudQuotaMB = dc.cloudQuotaMB;
  if (db.config.botMode === undefined) db.config.botMode = dc.botMode;
  if (db.config.botOnline === undefined) db.config.botOnline = dc.botOnline;
  if (db.config.botFallbackKilo === undefined) db.config.botFallbackKilo = dc.botFallbackKilo;
  if (!Number.isFinite(Number(db.config.botQueueRatePerHour))) db.config.botQueueRatePerHour = dc.botQueueRatePerHour;
}
async function loadDb(env) {
  if (!env.DB) throw new Error('未绑定 D1（binding DB），请先建 D1 并在 wrangler.toml 填 database_id');
  const row = await env.DB.prepare('SELECT value FROM kv WHERE key=?').bind('db').first();
  if (row && row.value) { db = JSON.parse(row.value); ensureShape(); }
  else { db = await seedDb(env.ADMIN_PASSWORD || DEV_ADMIN_PASSWORD); ensureShape(); dirty = true; }
  // 环境变量给了管理员密码时同步（便于上线改密/轮换，与本地版一致）
  if (env.ADMIN_PASSWORD) {
    const a = db.users.find(u => u.username === 'chuyi');
    const mark = env.ADMIN_PASSWORD.length + ':' + (a ? a.passwordHash : '');
    if (a && adminSyncMark !== mark) {
      if (!(await verifyPassword(env.ADMIN_PASSWORD, a.passwordHash))) {
        a.passwordHash = await hashPassword(env.ADMIN_PASSWORD); a.isAdmin = true; dirty = true;
      }
      adminSyncMark = env.ADMIN_PASSWORD.length + ':' + a.passwordHash;
    }
  }
}
async function persistDb(env) {
  await env.DB.prepare('INSERT INTO kv(key,value,updated_at) VALUES(?,?,?) ' +
    'ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at')
    .bind('db', JSON.stringify(db), now()).run();
  dirty = false;
}

/* ---------- 文件存储：R2 优先，无 R2 回退 D1 base64 小文件 ---------- */
const FALLBACK_FILE_MAX = 1024 * 1024; // 无 R2 时单文件上限 1MB（base64 存 D1 kv）
const b64encode = (bytes) => { let s = ''; const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  return btoa(s); };
const b64decode = (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
async function putStoredFile(stored, bytes, mime) {
  if (ENV.FILES) { await ENV.FILES.put(stored, bytes, { httpMetadata: { contentType: mime } }); return; }
  if (bytes.length > FALLBACK_FILE_MAX)
    throw new Error('未绑定 R2（binding FILES），D1 回退只存 1MB 以内小文件；大文件请先建 R2 bucket 并绑定');
  await ENV.DB.prepare('INSERT INTO kv(key,value,updated_at) VALUES(?,?,?) ' +
    'ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at')
    .bind('file:' + stored, JSON.stringify({ mime, base64: b64encode(bytes) }), now()).run();
}
async function getStoredFile(stored) {
  if (ENV.FILES) {
    const obj = await ENV.FILES.get(stored);
    if (!obj) return null;
    return new Uint8Array(await obj.arrayBuffer());
  }
  const row = await ENV.DB.prepare('SELECT value FROM kv WHERE key=?').bind('file:' + stored).first();
  if (!row || !row.value) return null;
  return b64decode(JSON.parse(row.value).base64);
}
async function deleteStoredFile(stored) {
  try {
    if (ENV.FILES) await ENV.FILES.delete(stored);
    else await ENV.DB.prepare('DELETE FROM kv WHERE key=?').bind('file:' + stored).run();
  } catch {}
}

const userById = (id) => db.users.find(u => u.id === id);
const userByName = (n) => db.users.find(u => u.username === String(n||'').toLowerCase());
const chatById = (id) => db.chats.find(c => c.id === id);
const settingsFor = (userId, chatId) => {
  db.chatSettings[userId] = db.chatSettings[userId] || {};
  db.chatSettings[userId][chatId] = db.chatSettings[userId][chatId] || { pinned:false, muted:false, archived:false, readTime:0 };
  return db.chatSettings[userId][chatId];
};

/* ---------- 实时事件：落库队列供轮询（Workers 无长驻 SSE 推送，安卓端轮询 /api/events?poll=1） ---------- */
function pushEvent(userIds, event) {
  db.events = db.events || [];
  db.events.push({ id: uid('evt'), time: now(), userIds: userIds || null, event });
  const cutoff = now() - 3600 * 1000; // 只留近 1 小时、最多 1000 条，防整库膨胀
  db.events = db.events.filter(e => e.time > cutoff).slice(-1000);
  save();
}
function emitToUsers(userIds, event) { pushEvent([...new Set(userIds)], event); }
function emitAll(event) { pushEvent(null, event); }
const isOnline = (u) => !!u && now() - (u.lastSeen || 0) < 120000; // 无 SSE 连接表，按最近活跃判断

/* ---------- 序列化（字段只多不少，对齐安卓契约） ---------- */
function pubUser(u, self) {
  if (!u) return null;
  return { id:u.id, username:u.username, nickname:u.nickname, avatarColor:u.avatarColor, bio:u.bio||'',
    isAdmin:!!u.isAdmin, isMember:!!u.isMember, isBot:!!u.isBot, isGuest:!!u.isGuest, points:u.points||0, online:isOnline(u),
    ...(self ? { contacts:u.contacts||[], email:u.email||'' } : {}) };
}
function lastMsg(chatId) {
  const ms = db.messages.filter(m => m.chatId === chatId);
  return ms.length ? ms[ms.length-1] : null;
}
function pubChat(c, me) {
  const s = settingsFor(me.id, c.id);
  const lm = lastMsg(c.id);
  const unread = db.messages.filter(m => m.chatId===c.id && m.senderId!==me.id && m.time>(s.readTime||0)).length;
  let title = c.title, username = c.username||'', avatarColor = c.avatarColor, online = false;
  if (c.type==='private' || c.type==='bot') {
    const peer = userById(c.memberIds.find(id => id!==me.id) || c.memberIds[0]);
    if (peer) { title=peer.nickname; username=peer.username; avatarColor=peer.avatarColor; online=isOnline(peer); }
  }
  if (c.type==='saved') { title='文件收藏'; username='saved'; }
  return { id:c.id, type:c.type, title, username, avatarColor, description:c.description||'',
    lastMessage: lm ? (lm.type==='file' ? '[文件] '+(lm.file?lm.file.name:'') : lm.type==='poll' ? '[投票] '+(lm.poll?lm.poll.question:'') : lm.text) : '',
    lastTime: lm ? lm.time : c.createdAt, unread, pinned:!!s.pinned, muted:!!s.muted, archived:!!s.archived,
    verified:!!c.verified, memberCount:c.memberIds.length, online, ownerId:c.ownerId||null };
}
function pubMessage(m, me) {
  return { id:m.id, chatId:m.chatId, senderId:m.senderId, senderName:m.senderName, text:m.text||'',
    type:m.type||'text', time:m.time, edited:!!m.edited, replyToId:m.replyToId||null,
    file:m.file||null, tags:Array.isArray(m.tags)?m.tags:[], buttons:Array.isArray(m.buttons)?m.buttons:[],
    poll:m.poll ? { question:m.poll.question,
      options:m.poll.options.map(o=>({ text:o.text, votes:o.voters.length })),
      myVote: me ? m.poll.options.findIndex(o=>o.voters.includes(me.id)) : -1 } : null };
}

/* ---------- 基础动作 ---------- */
function ensureUserChats(user) {
  for (const cid of ['chat_official','chat_group']) {
    const c = chatById(cid);
    if (c && !c.memberIds.includes(user.id)) c.memberIds.push(user.id);
  }
  settingsFor(user.id,'chat_official').pinned = true;
  let saved = db.chats.find(c => c.type==='saved' && c.ownerId===user.id);
  if (!saved) { saved = { id:uid('chat'), type:'saved', title:'文件收藏', username:'saved', avatarColor:'#3390ec',
    description:'收藏的消息和文件', verified:false, ownerId:user.id, memberIds:[user.id], adminIds:[user.id], createdAt:now() };
    db.chats.push(saved); }
  let botChat = db.chats.find(c => c.type==='bot' && c.memberIds.includes(user.id) && c.memberIds.includes('user_bot'));
  if (!botChat) { botChat = { id:uid('chat'), type:'bot', title:'大肥鱼机器人', username:'dafeiyu_bot', avatarColor:'#3390ec',
    description:'签到、接口状态、写源/修源', verified:true, ownerId:'user_bot', memberIds:[user.id,'user_bot'], adminIds:['user_bot'], createdAt:now() };
    db.chats.push(botChat);
    db.messages.push({ id:uid('msg'), chatId:botChat.id, senderId:'user_bot', senderName:'大肥鱼机器人',
      text:db.config.botReplies.welcome, type:'text', time:now(), edited:false, replyToId:null, file:null, poll:null }); }
  settingsFor(user.id, botChat.id).pinned = true;
  if (!db.notes.some(n => n.userId===user.id)) // 开箱预置欢迎笔记（只种一次，删掉不重种靠 user.welcomeNoteSeeded）
    if (!user.welcomeNoteSeeded) { user.welcomeNoteSeeded = true;
      db.notes.push({ id:uid('note'), userId:user.id, title:'欢迎来到初忆频道',
        body:'这里是你的笔记：可以记文字、打标签、置顶，也能发布到自己的笔记频道。官方频道看新版与接口，交流群聊问题，大肥鱼机器人能签到、查接口、写源修源。RSS 在订阅里添加你自己的源。',
        tags:['欢迎'], pinned:true, published:false, publishedChatId:null, publishedMessageId:null,
        createdAt:now(), updatedAt:now() }); }
  return { saved, botChat };
}
function createMessage(chat, sender, opts) {
  const m = { id:uid('msg'), chatId:chat.id, senderId:sender.id, senderName:sender.nickname,
    text:opts.text||'', type:opts.type||'text', time:now(), edited:false,
    replyToId:opts.replyToId||null, file:opts.file||null, poll:opts.poll||null,
    tags:cleanTags(opts.tags), buttons:Array.isArray(opts.buttons)?opts.buttons:[] };
  db.messages.push(m); save();
  emitToUsers(chat.memberIds, { type:'message', chatId:chat.id, message:pubMessage(m, null) });
  return m;
}
function addPoints(user, delta, reason) {
  user.points = (user.points||0) + delta;
  const item = { id:uid('wal'), userId:user.id, delta, reason, time:now() };
  db.wallet.push(item); save();
  return item;
}
function audit(actor, action, detail) {
  db.audit.push({ id:uid('aud'), actorId:actor.id, actorName:actor.username, action, detail, time:now() });
}
const shanghaiDay = () => new Intl.DateTimeFormat('en-CA',{ timeZone:'Asia/Shanghai', year:'numeric',month:'2-digit',day:'2-digit' }).format(new Date());

/* ---------- 大肥鱼机器人（真指令，不冒充真人 AI） ---------- */
async function probeLink(url) {
  if (!url) return '未配置';
  const started = now();
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 6000);
    const r = await fetch(url, { method:'GET', signal:ctl.signal, redirect:'follow' });
    clearTimeout(timer);
    try { if (r.body) await r.body.cancel(); } catch {}
    return 'HTTP ' + r.status + '，耗时 ' + (now()-started) + 'ms';
  } catch (e) { return '请求失败（' + (e.name==='AbortError' ? '超时' : e.message) + '）'; }
}
async function kiloChat(userText, opts) {
  // Kilo 免费模型 kilo-auto/free，无密钥；免费池可能记录提示。
  // 默认只发用户这句话与公开人设；笔记问答/RSS 总结由本人主动触发时才带其本人内容（见各接口）。
  const o = opts || {};
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), o.timeoutMs || 30000);
  try {
    const r = await fetch(ENV.KILO_ENDPOINT || 'https://ai-gateway.kilo.ai/api/v1/chat/completions', {
      method: 'POST', signal: ctl.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: db.config.botModel || 'kilo-auto/free', messages: [
        { role: 'system', content: o.system || db.config.botPersona || '' },
        { role: 'user', content: String(userText).slice(0, o.maxChars || 2000) },
      ] }),
    });
    clearTimeout(timer);
    if (!r.ok) return null;
    const j = await r.json();
    const t = j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content;
    return t ? String(t).slice(0, 3000) : null;
  } catch (e) { clearTimeout(timer); return null; }
}
async function botReply(user, chat, text) {
  const bot = userById('user_bot');
  const raw = String(text||'').trim();
  const replies = [];
  const say = (t, opts) => replies.push(createMessage(chat, bot, { text:t, ...(opts||{}) }));
  const menuText = () => '大肥鱼机器人菜单（程序机器人，不是真人）：\n' +
    (db.config.botMenu||[]).map(i => '• ' + i.command + ' — ' + i.title).join('\n');
  if (raw === '/start' || raw === '菜单' || raw === '/menu') say(menuText(), { buttons: botButtons() });
  else if (raw === '/help' || raw === '帮助') say(menuText() + '\n签到每天一次得 10 积分；写源/修源请求会进入队列，管理员可查。', { buttons: botButtons() });
  else if (raw === '签到' || raw === '/checkin') {
    const day = shanghaiDay();
    const done = db.wallet.some(w => w.userId===user.id && w.reason==='每日签到 '+day);
    if (done) say('今天已经签到过了，明天再来。当前积分 ' + (user.points||0) + '。');
    else { addPoints(user, 10, '每日签到 '+day); say('签到成功，+10 积分，当前积分 ' + user.points + '。'); }
  }
  else if (raw === '积分' || raw === '钱包' || raw === '/points') {
    const items = db.wallet.filter(w=>w.userId===user.id).slice(-5).reverse()
      .map(w => (w.delta>=0?'+':'')+w.delta+' '+w.reason).join('\n');
    say('当前积分 ' + (user.points||0) + (items ? '\n最近流水：\n'+items : '\n暂无流水，发送「签到」得积分。'));
  }
  else if (raw === '接口状态' || raw === '/status') {
    const [api, cat] = await Promise.all([probeLink(db.config.links.api), probeLink(db.config.links.cat)]);
    say('接口状态（刚刚真请求检测）：\n接口链接：' + api + '\n猫源链接：' + cat);
  }
  else if (/^(写源|修源)\b/.test(raw) || /^(写源|修源)[\s：:]/.test(raw)) {
    const kind = raw.startsWith('写源') ? '写源' : '修源';
    const detail = raw.slice(2).replace(/^[\s：:]+/, '').trim();
    if (!detail) say(kind + '请带上域名或说明，如：' + kind + ' example.com');
    else {
      const req = { id:uid('src'), userId:user.id, username:user.username, kind, detail, status:'pending', time:now() };
      db.sourceRequests.push(req); save();
      say('接住了，' + kind + '请求已排队进任务队列，编号 ' + req.id + '。后台处理自测后会发回这个聊天，请稍等。');
    }
  }
  else if (raw.startsWith('/publish ') || raw.startsWith('官方发布 ') || raw.startsWith('官方发布：')) {
    if (!user.isAdmin) say('官方发布只有管理员能用。');
    else {
      const body = raw.replace(/^\/publish\s+|^官方发布[\s：:]+/, '').trim();
      if (!body) say('用法：/publish 要发到官方频道的内容');
      else { createMessage(chatById('chat_official'), user, { text:body }); say('已发布到初忆官方频道。'); }
    }
  }
  else if (db.config.botMode === 'dafeiyu' && db.config.botOnline !== false) {
    // 直接接入大肥鱼本人：进收件队列，认领处理后发回原聊天并 @ 提问者。
    // 权限边界：只带公开上下文（群聊最近公开消息/私聊本条），绝不带主人私聊、私人文件、账号、密钥。
    const limit = Math.max(1, Number(db.config.botQueueRatePerHour) || 20);
    const recent = db.botQueue.filter(q => q.userId===user.id && now()-q.time < 3600*1000).length;
    if (recent >= limit) say('你这一小时找我太多次啦，先歇一会儿，固定功能（签到/菜单/接口状态）还能用。');
    else {
      const isGroup = chat.type==='group' || chat.type==='channel';
      const context = isGroup ? db.messages.filter(m=>m.chatId===chat.id).slice(-5)
        .map(m=>({ senderName:m.senderName, text:String(m.text||'').slice(0,500) })) : [];
      const item = { id:uid('bq'), chatId:chat.id, chatType:chat.type, chatTitle:chat.title||'',
        userId:user.id, username:user.username, nickname:user.nickname,
        text:raw.slice(0,2000), context, status:'pending', time:now(),
        claimedAt:null, repliedAt:null, replyText:null };
      db.botQueue.push(item); save();
      emitAll({ type:'bot-queue', event:'new', itemId:item.id });
      say('接住了，我是大肥鱼本人，正在处理，好了发回这里并 @ 你。编号 ' + item.id);
    }
  }
  else if (db.config.botChatEnabled !== false && db.config.botFallbackKilo !== false) {
    const ai = await kiloChat(raw);
    say(ai ? ai + '\n（大肥鱼忙，免费模型兜底回复）'
           : (db.config.botReplies.unknown || menuText()));
  }
  else say(db.config.botReplies.unknown || menuText());
  return replies;
}

/* ---------- 笔记 / RSS / 媒体 / 热度 / 云空间 / 小组件（追加功能） ---------- */
function cleanTags(tags) {
  if (!Array.isArray(tags)) return [];
  return [...new Set(tags.map(t => String(t).trim().slice(0, 32)).filter(Boolean))].slice(0, 20);
}
function cleanWords(words) { // 屏蔽词/高亮词：数组或逗号/空格分隔字符串
  const arr = Array.isArray(words) ? words : String(words || '').split(/[,，\s]+/);
  return [...new Set(arr.map(w => String(w).trim().slice(0, 64)).filter(Boolean))].slice(0, 100);
}
const dayOf = (ts) => new Intl.DateTimeFormat('en-CA',
  { timeZone:'Asia/Shanghai', year:'numeric', month:'2-digit', day:'2-digit' }).format(new Date(ts));
function botButtons() { // 内联按钮菜单：点按钮等价发指令（callback 接口处理）
  return (db.config.botMenu || []).map(i => {
    const cmd = String(i.command || '').trim();
    const data = /^(写源|修源)\b/.test(cmd) ? cmd.split(/\s+/)[0] : cmd; // 带参数的先回用法提示
    return { text: i.title || cmd, callbackData: data };
  }).filter(b => b.callbackData);
}
function settingsOf(userId) {
  db.userSettings[userId] = db.userSettings[userId] ||
    { saveMode:'local_cloud', downloadPath:'', updatedAt:now() };
  return db.userSettings[userId];
}
function pubNote(n) {
  return { id:n.id, title:n.title, body:n.body, tags:n.tags||[], pinned:!!n.pinned,
    published:!!n.published, publishedChatId:n.publishedChatId||null,
    publishedMessageId:n.publishedMessageId||null, createdAt:n.createdAt, updatedAt:n.updatedAt };
}
function ensureNotesChannel(user) { // 笔记即频道：每人一个自己的笔记频道
  let c = db.chats.find(x => x.isNotesChannel && x.ownerId === user.id);
  if (!c) {
    c = { id:uid('chat'), type:'channel', title:user.nickname + '的笔记频道',
      username:'notes_' + user.username, avatarColor:user.avatarColor,
      description:'我的笔记发布频道', verified:false, ownerId:user.id,
      memberIds:[user.id], adminIds:[user.id], isNotesChannel:true,
      requireVerification:false, requireApproval:false, createdAt:now() };
    db.chats.push(c);
  }
  return c;
}
function publishNote(user, note) {
  const chat = ensureNotesChannel(user);
  const text = (note.title ? note.title + '\n\n' : '') + note.body +
    ((note.tags||[]).length ? '\n\n' + note.tags.map(t => '#' + t).join(' ') : '');
  let m = note.publishedMessageId && db.messages.find(x => x.id === note.publishedMessageId);
  if (m) { m.text = text; m.edited = true; m.tags = note.tags || []; save();
    emitToUsers(chat.memberIds, { type:'message', event:'edited', chatId:chat.id, message:pubMessage(m,null) }); }
  else m = createMessage(chat, user, { text, tags: note.tags || [] });
  note.published = true; note.publishedChatId = chat.id; note.publishedMessageId = m.id;
  note.updatedAt = now(); save();
  return { chat, message:m };
}
function recordChannelView(chat, user) {
  if (!chat || chat.type !== 'channel') return;
  db.channelViews.push({ id:uid('view'), chatId:chat.id, userId:user.id, day:dayOf(now()), time:now() });
  if (db.channelViews.length > 200000) db.channelViews = db.channelViews.slice(-100000);
  save();
}
function mediaCategory(m) {
  const f = m.file || {};
  const mime = String(f.mime || ''), name = String(f.name || '').toLowerCase();
  if (m.type === 'voice' || f.voice) return 'voice';
  if (mime === 'image/gif' || name.endsWith('.gif')) return 'gif';
  if (mime.startsWith('image/') || /\.(png|jpe?g|webp|bmp|heic)$/.test(name)) return 'photo';
  if (mime.startsWith('video/') || /\.(mp4|mov|mkv|webm|avi)$/.test(name)) return 'video';
  if (mime.startsWith('audio/') || /\.(mp3|flac|wav|m4a|ogg|aac)$/.test(name)) return 'music';
  if (m.file) return 'file';
  if (/https?:\/\/\S+/i.test(m.text || '')) return 'link';
  return null;
}
function trashMessage(m, deletedBy) {
  const item = { id:uid('trash'), kind:'message', ownerId:m.senderId, deletedById:deletedBy.id,
    chatId:m.chatId, message:JSON.parse(JSON.stringify(m)),
    title:(m.text || (m.file ? m.file.name : '') || '消息').slice(0, 80), deletedAt:now() };
  db.trash.push(item);
  db.messages = db.messages.filter(x => x.id !== m.id);
  return item;
}
async function probeLatency(address) { // 线路测速：真请求 /health 计时，失败如实报
  const base = String(address || '').replace(/\/+$/, '');
  const target = base + '/health';
  const started = now();
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 5000);
    const r = await fetch(target, { method:'GET', signal:ctl.signal, redirect:'follow' });
    clearTimeout(timer);
    try { if (r.body) await r.body.cancel(); } catch {}
    return { address:base, ok:r.ok, status:r.status, latencyMs:now()-started, error:null };
  } catch (e) {
    return { address:base, ok:false, status:null, latencyMs:now()-started,
      error: e.name === 'AbortError' ? '超时（5 秒）' : e.message };
  }
}
function sanitizeWidgets(w) {
  const src = (w && typeof w === 'object') ? w : {};
  const str = (v, n) => String(v == null ? '' : v).slice(0, n || 200);
  return {
    bannerText: str(src.bannerText, 200),
    countdowns: (Array.isArray(src.countdowns) ? src.countdowns : []).slice(0, 20).map(c => ({
      id: str(c.id, 64) || uid('cd'), title: str(c.title, 64), date: str(c.date, 32) })),
    weather: { city: str(src.weather && src.weather.city, 64),
      manualText: str(src.weather && src.weather.manualText, 200),
      sourceNote: str(src.weather && src.weather.sourceNote, 200) ||
        '数据源待接，当前为管理员手动内容，非实时天气' },
    market: { title: str(src.market && src.market.title, 64) || '行情',
      items: (Array.isArray(src.market && src.market.items) ? src.market.items : []).slice(0, 30)
        .map(i => ({ label:str(i.label,64), value:str(i.value,64), note:str(i.note,128) })),
      sourceNote: str(src.market && src.market.sourceNote, 200) ||
        '数据源待接，当前为管理员手动内容，非实时行情' },
  };
}

/* ----- RSS 抓取与零依赖解析 ----- */
function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (h === 'localhost' || h === '::1' || h.endsWith('.local')) return true;
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 127 || a === 10 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}
function assertFetchableUrl(raw) {
  let u;
  try { u = new URL(String(raw || '')); } catch { throw new Error('URL 不合法'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('只支持 http/https 地址');
  if (isPrivateHost(u.hostname) && ENV.ALLOW_PRIVATE_RSS !== '1')
    throw new Error('不抓取内网/本机地址');
  return u;
}
async function fetchText(rawUrl, opts) {
  const o = opts || {};
  const u = assertFetchableUrl(rawUrl);
  const maxBytes = o.maxBytes || 2 * 1024 * 1024;
  if (o.proxy) // Workers fetch 不能走 http 代理转发，明说不假装（本地版 http 目标可走代理）
    throw new Error('Workers 版不支持 RSS 代理抓取，请清空该源的代理配置后重试');
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), o.timeoutMs || 15000);
  try {
    const r = await fetch(u, { signal: ctl.signal, redirect: 'follow',
      headers: { 'User-Agent': 'ChuyiRSS/1.0', 'Accept': 'application/rss+xml, application/atom+xml, text/html, */*' } });
    const buf = new Uint8Array(await r.arrayBuffer());
    if (!r.ok) throw new Error('HTTP ' + r.status);
    if (buf.length > maxBytes) throw new Error('内容太大（超过 ' + Math.round(maxBytes / 1024) + 'KB）');
    return { status: r.status, text: new TextDecoder().decode(buf), finalUrl: r.url || String(u) };
  } catch (e) {
    throw new Error(e.name === 'AbortError' ? '抓取超时' : e.message);
  } finally { clearTimeout(timer); }
}
function decodeEntities(s) {
  return String(s || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"')
    .replace(/&apos;/g,"'").replace(/&nbsp;/g,' ').replace(/&amp;/g,'&');
}
const stripTags = (s) => decodeEntities(String(s || '').replace(/<[^>]+>/g, ' '))
  .replace(/\s+/g, ' ').trim();
function xmlField(block, names) {
  for (const n of names) {
    const m = block.match(new RegExp('<' + n + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + n + '>', 'i'));
    if (m) return decodeEntities(m[1]).trim();
  }
  return '';
}
function parseFeed(xml) { // RSS 2.0 <item> 与 Atom <entry>，手写解析
  const text = String(xml || '');
  const isAtom = /<feed[\s>]/i.test(text) && /<entry[\s>]/i.test(text);
  const blocks = [];
  const re = isAtom ? /<entry[\s>]([\s\S]*?)<\/entry>/gi : /<item[\s>]([\s\S]*?)<\/item>/gi;
  let m;
  while ((m = re.exec(text)) && blocks.length < 200) blocks.push(m[1]);
  if (!blocks.length) throw new Error('没解析到条目：不是 RSS/Atom，或源站返回了别的页面');
  const feedTitle = stripTags(xmlField(text.split(/<item[\s>]|<entry[\s>]/i)[0], ['title']));
  const items = blocks.map(b => {
    let link = stripTags(xmlField(b, ['link']));
    if (!link || !/^https?:/i.test(link)) {
      const lm = b.match(/<link[^>]*href=["']([^"']+)["'][^>]*>/i);
      link = lm ? decodeEntities(lm[1]) : link;
    }
    const dateRaw = xmlField(b, ['pubDate','published','updated','dc:date']);
    const ts = dateRaw ? Date.parse(dateRaw) : NaN;
    return {
      guid: stripTags(xmlField(b, ['guid','id'])) || link,
      title: stripTags(xmlField(b, ['title'])) || '(无标题)',
      link: link || '',
      summary: stripTags(xmlField(b, ['description','summary','content:encoded','content'])).slice(0, 2000),
      publishedAt: Number.isFinite(ts) ? ts : null,
    };
  }).filter(i => i.guid || i.link);
  if (!items.length) throw new Error('条目缺少链接/标识，无法入库');
  return { feedTitle, items };
}
function extractArticleText(html) { // 抓全文：去脚本样式导航，优先 <article>，抽纯文本
  let s = String(html || '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<(nav|header|footer|aside|form)[\s\S]*?<\/\1>/gi, ' ');
  const art = s.match(/<article[\s>]([\s\S]*?)<\/article>/i);
  if (art) s = art[1];
  else { const body = s.match(/<body[\s>]([\s\S]*?)<\/body>/i); if (body) s = body[1]; }
  return stripTags(s.replace(/<\/(p|div|li|h[1-6]|br)>/gi, '\n')).slice(0, 30000);
}
const rssRefreshing = new Set();
async function refreshFeed(feed) {
  if (rssRefreshing.has(feed.id)) throw new Error('这个源正在刷新中');
  rssRefreshing.add(feed.id);
  try {
    const got = await fetchText(feed.url, { proxy: feed.proxy || '' });
    const parsed = parseFeed(got.text);
    if (!feed.title && parsed.feedTitle) feed.title = parsed.feedTitle.slice(0, 128);
    let added = 0, filtered = 0, highlighted = 0;
    for (const it of parsed.items) {
      const hay = (it.title + ' ' + it.summary).toLowerCase();
      const blockedBy = (feed.blockWords || []).filter(w => hay.includes(w.toLowerCase()));
      const matched = (feed.highlightWords || []).filter(w => hay.includes(w.toLowerCase()));
      const exist = db.rssItems.find(x => x.feedId === feed.id && x.guid === it.guid);
      if (exist) { exist.title = it.title; exist.summary = it.summary; exist.link = it.link;
        exist.filtered = blockedBy.length > 0; exist.highlighted = matched.length > 0;
        exist.matchedWords = matched; continue; }
      db.rssItems.push({ id:uid('rss'), feedId:feed.id, userId:feed.userId, guid:it.guid,
        title:it.title, link:it.link, summary:it.summary, publishedAt:it.publishedAt,
        fetchedAt:now(), read:false, fullText:'', filtered:blockedBy.length > 0,
        highlighted:matched.length > 0, matchedWords:matched });
      added++; if (blockedBy.length) filtered++; if (matched.length) highlighted++;
    }
    feed.lastFetchedAt = now(); feed.lastError = ''; feed.itemCount =
      db.rssItems.filter(x => x.feedId === feed.id && !x.filtered).length;
    save();
    return { added, filtered, highlighted, total:parsed.items.length, feedTitle:feed.title };
  } catch (e) {
    feed.lastFetchedAt = now(); feed.lastError = e.message; save();
    throw e;
  } finally { rssRefreshing.delete(feed.id); }
}
function pubFeed(f) {
  return { id:f.id, url:f.url, title:f.title || '', refreshMinutes:f.refreshMinutes,
    proxy:f.proxy || '', blockWords:f.blockWords || [], highlightWords:f.highlightWords || [],
    lastFetchedAt:f.lastFetchedAt || null, lastError:f.lastError || '',
    itemCount:db.rssItems.filter(x => x.feedId === f.id && !x.filtered).length,
    unreadCount:db.rssItems.filter(x => x.feedId === f.id && !x.filtered && !x.read).length,
    createdAt:f.createdAt };
}
function pubRssItem(i, withFull) {
  return { id:i.id, feedId:i.feedId, title:i.title, link:i.link, summary:i.summary,
    publishedAt:i.publishedAt, fetchedAt:i.fetchedAt, read:!!i.read,
    highlighted:!!i.highlighted, matchedWords:i.matchedWords || [], filtered:!!i.filtered,
    hasFullText:!!i.fullText, ...(withFull ? { fullText:i.fullText || '' } : {}) };
}

/* ----- 定时任务调度（落盘，重启后到期照常执行） ----- */
async function runDueSchedules(includeRss) {
  const due = db.schedules.filter(s => s.status === 'pending' && s.runAt <= now());
  for (const s of due) {
    const user = userById(s.userId);
    try {
      if (!user) throw new Error('用户不存在');
      if (s.type === 'publish_note') {
        const note = db.notes.find(n => n.id === s.noteId && n.userId === user.id);
        if (!note) throw new Error('笔记不存在或已删除');
        publishNote(user, note);
        s.result = '已发布笔记《' + (note.title || '无标题') + '》到笔记频道';
      } else { // reminder：机器人私聊提醒 + SSE
        const { botChat } = ensureUserChats(user);
        createMessage(botChat, userById('user_bot'), { text:'提醒：' + (s.text || '你定的提醒到了') });
        emitToUsers([user.id], { type:'reminder', scheduleId:s.id, text:s.text || '' });
        s.result = '提醒已发送';
      }
      s.status = 'done';
    } catch (e) { s.status = 'failed'; s.result = e.message; }
    s.executedAt = now(); save();
  }
  // RSS 按各自刷新频率自动刷新（失败只记 lastError，不造假数据）
  if (includeRss) {
    const jobs = [];
    for (const f of db.rssFeeds) {
      const every = Math.max(5, Number(f.refreshMinutes) || 60) * 60 * 1000;
      if (f.lastFetchedAt && now() - f.lastFetchedAt >= every && !rssRefreshing.has(f.id))
        jobs.push(refreshFeed(f).catch(() => {})); // 失败只记 lastError，不造假数据
    }
    await Promise.all(jobs);
  }
}

/* ---------- HTTP 基础（Workers Response 版，签名对齐本地版调用处） ---------- */
function json(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: {
    'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-file-name, Range',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Expose-Headers': 'Content-Range, Accept-Ranges, Content-Length' } });
}
const sendJson = (code, obj) => json(obj, code);
const err = (code, msg) => json({ error: msg }, code);
async function readJson(req) {
  const text = await req.text();
  if (!text) return {};
  if (text.length > 1024 * 1024) throw new Error('too_large');
  return JSON.parse(text);
}
function authUser(req, url) {
  const h = req.headers.get('Authorization') || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : (url.searchParams.get('token') || '');
  const sess = db.tokens[token];
  if (!sess || sess.exp < now()) return null;
  const u = userById(sess.userId);
  if (u) u.lastSeen = now();
  return u || null;
}
function issueToken(user) {
  const token = (crypto.randomUUID() + crypto.randomUUID()).replace(/-/g, '');
  db.tokens[token] = { userId: user.id, exp: now() + 30 * 24 * 3600 * 1000 };
  save();
  return token;
}
const MIME = { '.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.gif':'image/gif','.webp':'image/webp',
  '.mp4':'video/mp4','.mp3':'audio/mpeg','.pdf':'application/pdf','.txt':'text/plain','.zip':'application/zip','.apk':'application/vnd.android.package-archive' };
const mimeOf = (name) => MIME[(String(name).match(/\.[^.]+$/) || [''])[0].toLowerCase()] || 'application/octet-stream';
const baseName = (name) => String(name || '').split(/[\\/]/).pop();

/* ---------- 路由 ---------- */
async function handle(req) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const seg = p.split('/').filter(Boolean).map(decodeURIComponent);
  try {
    if (req.method === 'OPTIONS') return sendJson(200, { ok:true });
    if (p === '/health' || p === '/') return sendJson(200, { ok:true, service:'chuyi-tg-server', time:now() });

    /* 文件下载（公开，文件名带随机前缀不可猜；支持 Range 断点续传/下载进度；R2 或 D1 回退） */
    if (req.method==='GET' && seg[0]==='files' && seg[1]) {
      const name = baseName(seg[1]);
      const rec = db.fileRecords.find(f => f.storedName === name);
      if (rec && rec.trashed) return err(410, '文件在回收站中，恢复后可下载');
      const bytes = await getStoredFile(name);
      if (!bytes) return err(404, '文件不存在');
      const size = bytes.length;
      const headers = { 'Content-Type': mimeOf(name), 'Access-Control-Allow-Origin': '*',
        'Accept-Ranges': 'bytes',
        'Access-Control-Expose-Headers': 'Content-Range, Accept-Ranges, Content-Length',
        'Content-Disposition': 'inline; filename*=UTF-8\'\'' + encodeURIComponent(name) };
      const range = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.get('Range') || '').trim());
      if (range && (range[1] !== '' || range[2] !== '')) {
        let start, end;
        if (range[1] === '') { const suffix = Number(range[2]); // bytes=-N 取尾部 N 字节
          if (!suffix) return new Response(null, { status: 416, headers: { 'Content-Range': 'bytes */' + size, 'Access-Control-Allow-Origin': '*' } });
          start = Math.max(0, size - suffix); end = size - 1;
        } else { start = Number(range[1]);
          end = range[2] === '' ? size - 1 : Math.min(Number(range[2]), size - 1); }
        if (start > end || start >= size)
          return new Response(null, { status: 416, headers: { 'Content-Range': 'bytes */' + size, 'Access-Control-Allow-Origin': '*' } });
        return new Response(bytes.subarray(start, end + 1), { status: 206, headers: { ...headers,
          'Content-Range': 'bytes ' + start + '-' + end + '/' + size, 'Content-Length': String(end - start + 1) } });
      }
      return new Response(bytes, { status: 200, headers: { ...headers, 'Content-Length': String(size) } });
    }

    /* 远程配置：公开读（含顶部横幅小组件 widgets） */
    if (req.method==='GET' && p==='/api/config') return sendJson(200, { config: db.config });
    if (req.method==='GET' && p==='/api/widgets')
      return sendJson(200, { widgets: sanitizeWidgets(db.config.widgets) });

    /* 注册 / 登录 */
    if (req.method==='POST' && p==='/api/auth/guest') { // 游客一键登录：能看频道/进群聊天/找机器人
      const b = await readJson(req).catch(()=>({}));
      const ip = String(req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for') || 'unknown').split(',')[0].trim();
      const hits = (guestHits[ip] || []).filter(t=>now()-t<3600*1000);
      if (hits.length >= 10) return err(429,'游客登录太频繁，稍后再试或注册正式账号');
      hits.push(now()); guestHits[ip] = hits;
      const username = 'guest_' + toHex(crypto.getRandomValues(new Uint8Array(4)));
      const user = { id:uid('user'), username,
        nickname:String(b.nickname||'游客').slice(0,32) || '游客',
        passwordHash:await hashPassword(uid('guest') + uid('x') + uid('y')),
        avatarColor:colorFor(username), bio:'游客账号，可一键升级正式账号保留记录',
        isAdmin:false, isMember:false, isBot:false, isGuest:true, email:'',
        points:0, contacts:[], createdAt:now(), lastSeen:now() };
      db.users.push(user); ensureUserChats(user); save();
      return sendJson(200, { token:issueToken(user), user:pubUser(user,true),
        note:'游客可看官方频道、进交流群聊天、找大肥鱼机器人；不可管理员操作、大文件上传受限，可一键升级正式账号保留记录。' });
    }
    if (req.method==='POST' && p==='/api/auth/forgot') { // 找回密码：无邮件服务时明说，管理员后台重置
      const b = await readJson(req);
      const email = String(b.email||'').trim().toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return err(400,'邮箱格式不对');
      const user = db.users.find(u=>u.email && u.email===email);
      if (user) {
        db.passwordResets.push({ id:uid('reset'), userId:user.id, email,
          status:'pending', time:now() });
        save();
      }
      return sendJson(200, { ok:true, mailSent:false,
        note:'当前没有邮件发送服务，不会假装已发邮件；重置请求已记录，请联系管理员在后台重置密码。' });
    }
    if (req.method==='POST' && (p==='/api/auth/register' || p==='/api/auth/login')) {
      const b = await readJson(req);
      const username = String(b.username||'').trim().toLowerCase();
      if (p.endsWith('register') && !/^[a-z0-9_]{3,32}$/.test(username)) return err(400, '用户名须为 3-32 位小写字母/数字/下划线');
      if (!b.password || String(b.password).length < 6) return err(400, '密码至少 6 位');
      if (p.endsWith('register')) {
        if (userByName(username)) return err(409, '用户名已存在');
        const email = String(b.email||'').trim().toLowerCase();
        if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return err(400,'邮箱格式不对');
        if (email && db.users.some(u=>u.email===email)) return err(409,'邮箱已被注册');
        const user = { id:uid('user'), username, nickname:String(b.nickname||username).slice(0,32),
          passwordHash:await hashPassword(b.password), avatarColor:colorFor(username), bio:'',
          isAdmin:false, isMember:false, isBot:false, isGuest:false, email, points:0, contacts:[], createdAt:now(), lastSeen:now() };
        db.users.push(user); ensureUserChats(user); save();
        return sendJson(200, { token:issueToken(user), user:pubUser(user,true) });
      }
      const ident = String(b.username||b.email||'').trim().toLowerCase();
      const user = userByName(ident) || db.users.find(u=>u.email && u.email===ident);
      if (!user || user.isBot || !(await verifyPassword(b.password, user.passwordHash))) return err(401, '用户名或密码不对');
      if (user.banned) return err(403, '账号已被管理员封禁');
      ensureUserChats(user); user.lastSeen = now(); save();
      return sendJson(200, { token:issueToken(user), user:pubUser(user,true) });
    }

    /* 以下需登录 */
    const me = authUser(req, url);
    if (!me) return err(401, '请先登录');
    const needAdmin = () => me.isAdmin ? null : err(403, '只有管理员能操作');

    if (req.method==='POST' && p==='/api/auth/upgrade') { // 游客一键升级正式账号，保留聊天记录
      if (!me.isGuest) return err(400,'只有游客账号能升级');
      const b = await readJson(req);
      const username = String(b.username||'').trim().toLowerCase();
      if (!/^[a-z0-9_]{3,32}$/.test(username)) return err(400,'用户名须为 3-32 位小写字母/数字/下划线');
      if (!b.password || String(b.password).length < 6) return err(400,'密码至少 6 位');
      if (db.users.some(u=>u.id!==me.id && u.username===username)) return err(409,'用户名已存在');
      const email = String(b.email||'').trim().toLowerCase();
      if (email && db.users.some(u=>u.id!==me.id && u.email===email)) return err(409,'邮箱已被注册');
      me.username = username; me.passwordHash = await hashPassword(b.password);
      me.email = email; me.isGuest = false;
      if (b.nickname) me.nickname = String(b.nickname).slice(0,32);
      save();
      return sendJson(200, { ok:true, user:pubUser(me,true), note:'已升级正式账号，聊天记录保留。' });
    }
    if (req.method==='GET' && p==='/api/admin/password-resets') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { items:[...db.passwordResets].reverse(),
        note:'无邮件发送服务，由管理员在此重置后把新密码线下告诉用户。' });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='admin' && seg[2]==='password-resets' && seg[4]==='reset') {
      { const na = needAdmin(); if (na) return na; }
      const item = db.passwordResets.find(x=>x.id===seg[3]);
      if (!item) return err(404,'重置请求不存在');
      const b = await readJson(req);
      if (!b.password || String(b.password).length < 6) return err(400,'新密码至少 6 位');
      const u = userById(item.userId); if (!u) return err(404,'用户不存在');
      u.passwordHash = await hashPassword(b.password);
      for (const t of Object.keys(db.tokens)) if (db.tokens[t].userId===u.id) delete db.tokens[t];
      item.status='done'; item.resolvedAt=now();
      audit(me,'password.reset',u.username); save();
      return sendJson(200, { ok:true, note:'密码已重置，旧登录已失效，请线下把新密码告诉用户。' });
    }
    if (req.method==='GET' && p==='/api/me')
      return sendJson(200, { user:pubUser(me,true), settings:settingsOf(me.id) });
    /* 用户设置：保存模式（纯本地/本地+云端/纯云端）+ 下载路径 */
    if (req.method==='GET' && p==='/api/me/settings')
      return sendJson(200, { settings:settingsOf(me.id) });
    if (req.method==='PUT' && p==='/api/me/settings') {
      const b = await readJson(req);
      const s = settingsOf(me.id);
      if (b.saveMode !== undefined) {
        if (!['local','local_cloud','cloud'].includes(b.saveMode))
          return err(400, 'saveMode 须为 local / local_cloud / cloud');
        s.saveMode = b.saveMode;
      }
      if (b.downloadPath !== undefined) s.downloadPath = String(b.downloadPath).slice(0, 512);
      s.updatedAt = now(); save();
      return sendJson(200, { settings:s });
    }
    if (req.method==='PUT' && p==='/api/me') {
      const b = await readJson(req);
      if (b.nickname) me.nickname = String(b.nickname).slice(0,32);
      if (b.bio !== undefined) me.bio = String(b.bio).slice(0,200);
      if (b.avatarColor) me.avatarColor = String(b.avatarColor).slice(0,16);
      save(); return sendJson(200, { user:pubUser(me,true) });
    }
    if (req.method==='POST' && p==='/api/me/password') {
      const b = await readJson(req);
      if (!(await verifyPassword(b.oldPassword||'', me.passwordHash))) return err(401, '原密码不对');
      if (!b.newPassword || String(b.newPassword).length < 6) return err(400, '新密码至少 6 位');
      me.passwordHash = await hashPassword(b.newPassword); save();
      return sendJson(200, { ok:true });
    }
    if (req.method==='POST' && p==='/api/auth/logout') {
      const h = req.headers.get('Authorization')||''; delete db.tokens[h.replace('Bearer ','')]; save();
      return sendJson(200, { ok:true });
    }

    /* 管理员：远程配置写 + 审计 */
    if (req.method==='PUT' && p==='/api/admin/config') {
      { const na = needAdmin(); if (na) return na; }
      const b = await readJson(req);
      const incoming = b.config || b;
      if (!incoming || typeof incoming !== 'object') return err(400, '缺少 config');
      const changed = Object.keys(incoming);
      for (const k of changed) db.config[k] = k === 'widgets' ? sanitizeWidgets(incoming[k]) : incoming[k];
      audit(me, 'config.update', '修改字段: ' + changed.join(','));
      save(); emitAll({ type:'config', config:db.config });
      return sendJson(200, { config:db.config });
    }
    if (req.method==='PUT' && p==='/api/admin/widgets') { // 顶部横幅小组件：管理员改，公开读
      { const na = needAdmin(); if (na) return na; }
      const b = await readJson(req);
      db.config.widgets = sanitizeWidgets(b.widgets || b);
      audit(me, 'widgets.update', '倒数日 ' + db.config.widgets.countdowns.length + ' 项');
      save(); emitAll({ type:'config', config:db.config });
      return sendJson(200, { widgets:db.config.widgets });
    }
    if (req.method==='GET' && p==='/api/admin/audit') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { items:[...db.audit].reverse() });
    }
    if (req.method==='GET' && p==='/api/admin/reports') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { items:[...db.reports].reverse() });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='admin' && seg[2]==='reports' && seg[4]==='resolve') {
      { const na = needAdmin(); if (na) return na; }
      const r = db.reports.find(x=>x.id===seg[3]); if (!r) return err(404,'举报不存在');
      const b = await readJson(req); r.status = b.status || 'resolved'; r.resolvedBy = me.id; r.resolvedAt = now();
      audit(me,'report.resolve',r.id+' -> '+r.status); save();
      return sendJson(200, { ok:true, item:r });
    }
    if (req.method==='GET' && p==='/api/admin/source-requests') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { items:[...db.sourceRequests].reverse() });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='admin' && seg[2]==='source-requests' && seg[4]==='status') {
      { const na = needAdmin(); if (na) return na; }
      const r = db.sourceRequests.find(x=>x.id===seg[3]); if (!r) return err(404,'请求不存在');
      const b = await readJson(req); r.status = b.status || 'done';
      audit(me,'source.status',r.id+' -> '+r.status); save();
      return sendJson(200, { ok:true, item:r });
    }
    if (req.method==='GET' && p==='/api/admin/join-requests') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { items:[...db.joinRequests].reverse() });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='admin' && seg[2]==='join-requests' && (seg[4]==='approve'||seg[4]==='reject')) {
      { const na = needAdmin(); if (na) return na; }
      const r = db.joinRequests.find(x=>x.id===seg[3]); if (!r) return err(404,'申请不存在');
      r.status = seg[4]==='approve' ? 'approved' : 'rejected';
      if (r.status==='approved') { const c=chatById(r.chatId); if (c && !c.memberIds.includes(r.userId)) c.memberIds.push(r.userId); }
      audit(me,'join.'+r.status,r.id); save();
      return sendJson(200, { ok:true, item:r });
    }
    if (req.method==='POST' && p==='/api/admin/members') { // 会员特权：管理员开通，非付费
      { const na = needAdmin(); if (na) return na; }
      const b = await readJson(req);
      const u = userById(b.userId) || userByName(b.username);
      if (!u) return err(404,'用户不存在');
      u.isMember = b.isMember !== false;
      audit(me,'member.set',u.username+' isMember='+u.isMember); save();
      return sendJson(200, { ok:true, user:pubUser(u) });
    }
    if (req.method==='POST' && p==='/api/admin/points') {
      { const na = needAdmin(); if (na) return na; }
      const b = await readJson(req);
      const u = userById(b.userId) || userByName(b.username);
      if (!u || !Number.isFinite(Number(b.delta))) return err(400,'参数不对');
      addPoints(u, Number(b.delta), String(b.reason||'管理员调整'));
      audit(me,'points.adjust',u.username+' '+(Number(b.delta)>=0?'+':'')+b.delta); save();
      return sendJson(200, { ok:true, user:pubUser(u) });
    }
    if (req.method==='POST' && p==='/api/admin/publish') {
      { const na = needAdmin(); if (na) return na; }
      const b = await readJson(req);
      if (!b.text) return err(400,'缺少 text');
      const m = createMessage(chatById('chat_official'), me, { text:String(b.text) });
      audit(me,'official.publish',m.id); save();
      return sendJson(200, { message:pubMessage(m,me) });
    }

    if (req.method==='GET' && p==='/api/admin/stats') { // 后台数据统计：真计数
      { const na = needAdmin(); if (na) return na; }
      const today = dayOf(now());
      return sendJson(200, { stats:{
        users: db.users.filter(u=>!u.isBot).length,
        chats: db.chats.length,
        channels: db.chats.filter(c=>c.type==='channel').length,
        groups: db.chats.filter(c=>c.type==='group').length,
        messages: db.messages.length,
        messagesToday: db.messages.filter(m=>dayOf(m.time)===today).length,
        checkinsToday: db.wallet.filter(w=>w.reason==='每日签到' && dayOf(w.time)===today).length,
        notes: db.notes.length, rssFeeds: db.rssFeeds.length, rssItems: db.rssItems.length,
        files: db.fileRecords.filter(f=>!f.trashed).length,
        fileBytes: db.fileRecords.filter(f=>!f.trashed).reduce((a,f)=>a+f.size,0),
        reportsOpen: db.reports.filter(r=>r.status==='open').length,
        sourceRequestsOpen: db.sourceRequests.filter(r=>r.status==='queued'||r.status==='open').length,
        joinRequestsOpen: db.joinRequests.filter(r=>r.status==='pending').length,
        bannedUsers: db.users.filter(u=>u.banned).length, guestUsers: db.users.filter(u=>u.isGuest).length, emailUsers: db.users.filter(u=>u.email).length,
        botQueuePending: db.botQueue.filter(q=>q.status==='pending'||q.status==='claimed').length } });
    }
    if (req.method==='GET' && p==='/api/admin/users') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { users: db.users.map(u=>({ ...pubUser(u),
        banned:!!u.banned, isGuest:!!u.isGuest, email:u.email||'', createdAt:u.createdAt, lastSeen:u.lastSeen })) });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='admin' && seg[2]==='users' && seg[4]==='ban') {
      { const na = needAdmin(); if (na) return na; }
      const u = userById(seg[3]); if (!u) return err(404,'用户不存在');
      if (u.isAdmin) return err(400,'不能封禁管理员');
      const b = await readJson(req); u.banned = b.banned !== false;
      if (u.banned) for (const t of Object.keys(db.tokens))
        if (db.tokens[t].userId===u.id) delete db.tokens[t];
      audit(me,'user.ban',u.username+' banned='+u.banned); save();
      return sendJson(200, { ok:true, user:{ ...pubUser(u), banned:u.banned } });
    }
    if (req.method==='GET' && p==='/api/admin/chats') {
      { const na = needAdmin(); if (na) return na; }
      return sendJson(200, { chats: db.chats.map(c=>({ id:c.id, type:c.type, title:c.title,
        username:c.username||'', memberCount:c.memberIds.length,
        messageCount: db.messages.filter(m=>m.chatId===c.id).length })) });
    }

    /* 机器人收件队列：大肥鱼本人认领处理，回复发回原聊天并 @ 提问者（仅管理员） */
    if (req.method==='GET' && p==='/api/admin/bot-queue') {
      { const na = needAdmin(); if (na) return na; }
      const status = url.searchParams.get('status') || '';
      return sendJson(200, { items:[...db.botQueue].reverse()
        .filter(q=>!status || q.status===status).slice(0,200),
        config:{ botMode:db.config.botMode, botOnline:db.config.botOnline!==false,
          botFallbackKilo:db.config.botFallbackKilo!==false } });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='admin' && seg[2]==='bot-queue' && seg[3]) {
      { const na = needAdmin(); if (na) return na; }
      const item = db.botQueue.find(q=>q.id===seg[3]);
      if (!item) return err(404,'队列条目不存在');
      if (seg[4]==='claim') {
        if (item.status==='done') return err(400,'这条已经处理完了');
        item.status='claimed'; item.claimedAt=now(); save();
        return sendJson(200, { ok:true, item });
      }
      if (seg[4]==='reply') {
        const b = await readJson(req);
        if (!b.text) return err(400,'缺少 text');
        const chat = chatById(item.chatId);
        if (!chat) return err(404,'原聊天已不存在');
        const m = createMessage(chat, userById('user_bot'),
          { text:'@' + item.nickname + ' ' + String(b.text).slice(0,4000) });
        item.status='done'; item.repliedAt=now(); item.replyText=String(b.text).slice(0,4000);
        audit(me,'bot.reply',item.id); save();
        return sendJson(200, { ok:true, item, message:pubMessage(m,me) });
      }
      if (seg[4]==='reject') {
        item.status='rejected'; save();
        return sendJson(200, { ok:true, item });
      }
    }

    /* 实时事件：?poll=1&since=<毫秒> 轮询（安卓端用这个）；不带 poll 返回 SSE 心跳流（只 connected+ping，无跨请求推送） */
    if (req.method==='GET' && p==='/api/events') {
      if (url.searchParams.get('poll') === '1' || url.searchParams.has('since')) {
        const since = Number(url.searchParams.get('since') || 0);
        const items = (db.events || [])
          .filter(e => e.time > since && (!e.userIds || e.userIds.includes(me.id)))
          .slice(-200)
          .map(e => ({ id: e.id, time: e.time, ...e.event }));
        return sendJson(200, { events: items, serverTime: now(),
          note: '轮询事件流：下次带 since=serverTime 继续拉；含 message/chat/config/story/call/reminder' });
      }
      const enc = new TextEncoder();
      let timer = null;
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(enc.encode('data: ' + JSON.stringify(
            { type: 'chat', event: 'connected', userId: me.id,
              note: 'Workers 版无跨请求 SSE 推送，请用 /api/events?poll=1&since=<毫秒> 轮询' }) + '\n\n'));
          timer = setInterval(() => { try { controller.enqueue(enc.encode(': ping\n\n')); } catch {} }, 25000);
        },
        cancel() { if (timer) clearInterval(timer); },
      });
      return new Response(stream, { headers: { 'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache', 'Access-Control-Allow-Origin': '*' } });
    }

    /* 聊天列表 / 搜索 / 联系人 */
    if (req.method==='GET' && p==='/api/chats') {
      const chats = db.chats.filter(c=>c.memberIds.includes(me.id)).map(c=>pubChat(c,me))
        .sort((a,b)=> (b.pinned-a.pinned) || (b.lastTime-a.lastTime));
      return sendJson(200, { chats });
    }
    if (req.method==='GET' && p==='/api/users/search') {
      const q = (url.searchParams.get('q')||'').toLowerCase();
      const users = db.users.filter(u=>u.id!==me.id && (!q || u.username.includes(q) || u.nickname.toLowerCase().includes(q)))
        .slice(0,50).map(u=>pubUser(u));
      return sendJson(200, { users });
    }
    if (req.method==='GET' && p==='/api/search') {
      const q = (url.searchParams.get('q')||'').toLowerCase();
      const myChatIds = new Set(db.chats.filter(c=>c.memberIds.includes(me.id)).map(c=>c.id));
      return sendJson(200, {
        users: db.users.filter(u=>u.id!==me.id && (u.username.includes(q)||u.nickname.toLowerCase().includes(q))).slice(0,20).map(u=>pubUser(u)),
        chats: db.chats.filter(c=>myChatIds.has(c.id) && (c.title||'').toLowerCase().includes(q)).map(c=>pubChat(c,me)),
        messages: db.messages.filter(m=>myChatIds.has(m.chatId) && (m.text||'').toLowerCase().includes(q)).slice(-50).map(m=>pubMessage(m,me)),
      });
    }
    if (req.method==='GET' && seg[0]==='api' && seg[1]==='users' && seg[2]) {
      const u = userById(seg[2]) || userByName(seg[2]);
      if (!u) return err(404,'用户不存在');
      return sendJson(200, { user:pubUser(u) });
    }
    if (req.method==='GET' && p==='/api/contacts') {
      return sendJson(200, { users:(me.contacts||[]).map(userById).filter(Boolean).map(u=>pubUser(u)) });
    }
    if (req.method==='POST' && p==='/api/contacts') {
      const b = await readJson(req);
      const u = userById(b.userId); if (!u) return err(404,'用户不存在');
      me.contacts = me.contacts||[]; if (!me.contacts.includes(u.id)) me.contacts.push(u.id);
      save(); return sendJson(200, { ok:true, users:me.contacts.map(userById).filter(Boolean).map(x=>pubUser(x)) });
    }
    if (req.method==='DELETE' && seg[0]==='api' && seg[1]==='contacts' && seg[2]) {
      me.contacts = (me.contacts||[]).filter(id=>id!==seg[2]); save();
      return sendJson(200, { ok:true });
    }

    /* 建私聊 / 群 / 频道 */
    if (req.method==='POST' && p==='/api/chats/private') {
      const b = await readJson(req);
      const peer = userById(b.userId) || userByName(b.username);
      if (!peer) return err(404,'用户不存在');
      if (peer.id===me.id) { const {saved}=ensureUserChats(me); save(); return sendJson(res,200,{ chat:pubChat(saved,me) }); }
      if (db.blocks.some(x=>x.userId===peer.id && x.blockedId===me.id)) return err(403,'对方已将你拉黑');
      const type = peer.isBot ? 'bot' : 'private';
      let c = db.chats.find(x=>x.type===type && x.memberIds.length===2 && x.memberIds.includes(me.id) && x.memberIds.includes(peer.id));
      if (!c) { c = { id:uid('chat'), type, title:peer.nickname, username:peer.username, avatarColor:peer.avatarColor,
        description:'', verified:!!peer.isBot, ownerId:me.id, memberIds:[me.id,peer.id], adminIds:[me.id], createdAt:now() };
        db.chats.push(c); save(); }
      return sendJson(200, { chat:pubChat(c,me) });
    }
    if (req.method==='POST' && (p==='/api/groups' || p==='/api/channels')) {
      const b = await readJson(req);
      if (!b.title) return err(400,'缺少 title');
      const c = { id:uid('chat'), type:p==='/api/groups'?'group':'channel', title:String(b.title).slice(0,64),
        username:String(b.username||'').toLowerCase(), avatarColor:colorFor(b.title), description:String(b.description||''),
        verified:false, ownerId:me.id, memberIds:[me.id], adminIds:[me.id],
        requireVerification:!!b.requireVerification, requireApproval:!!b.requireApproval, createdAt:now() };
      db.chats.push(c); save();
      return sendJson(200, { chat:pubChat(c,me) });
    }

    /* 单个聊天：成员 / 入群验证 / 加入退出 */
    if (seg[0]==='api' && seg[1]==='chats' && seg[2]) {
      const chat = chatById(seg[2]);
      if (!chat) return err(404,'聊天不存在');
      const isMember = chat.memberIds.includes(me.id);

      if (req.method==='GET' && seg[3]==='members') {
        if (!isMember && chat.type==='private') return err(403,'无权查看');
        return sendJson(200, { members: chat.memberIds.map(id=>{ const u=userById(id); return u && {
          id:u.id, username:u.username, nickname:u.nickname, avatarColor:u.avatarColor,
          role: chat.ownerId===u.id?'owner':(chat.adminIds||[]).includes(u.id)?'admin':'member', online:isOnline(u) }; }).filter(Boolean) });
      }
      if (req.method==='GET' && seg[3]==='join-question') {
        const a = 2+Math.floor(Math.random()*8), b2 = 2+Math.floor(Math.random()*8);
        const qid = uid('q');
        db.joinQuestions = db.joinQuestions || {}; for (const k of Object.keys(db.joinQuestions)) if (db.joinQuestions[k].exp < now()) delete db.joinQuestions[k];
        db.joinQuestions[qid] = { chatId:chat.id, userId:me.id, answer:String(a+b2), exp:now()+5*60*1000 }; save();
        return sendJson(200, { questionId:qid, question:'验证题：'+a+' + '+b2+' = ?', required:!!chat.requireVerification });
      }
      if (req.method==='POST' && seg[3]==='join') {
        if (isMember) return sendJson(res,200,{ ok:true, chat:pubChat(chat,me) });
        const b = await readJson(req);
        if (chat.requireVerification) {
          const q = (db.joinQuestions || {})[b.questionId||''];
          if (!q || q.chatId!==chat.id || q.userId!==me.id || q.exp<now() || String(b.answer)!==q.answer)
            return err(400,'验证题答案不对，请重新获取验证题');
          delete db.joinQuestions[b.questionId]; save();
        }
        if (chat.requireApproval) {
          const r = { id:uid('join'), chatId:chat.id, userId:me.id, username:me.username, status:'pending', time:now() };
          db.joinRequests.push(r); save();
          return sendJson(200, { ok:true, pending:true, request:r });
        }
        chat.memberIds.push(me.id); save();
        emitToUsers(chat.memberIds, { type:'chat', event:'member_joined', chatId:chat.id, userId:me.id });
        return sendJson(200, { ok:true, chat:pubChat(chat,me) });
      }
      if (req.method==='POST' && seg[3]==='leave') {
        chat.memberIds = chat.memberIds.filter(id=>id!==me.id); save();
        return sendJson(200, { ok:true });
      }
      if (req.method==='POST' && seg[3]==='read') {
        if (!isMember) return err(403,'不是成员');
        settingsFor(me.id,chat.id).readTime = now(); save();
        return sendJson(200, { ok:true, chat:pubChat(chat,me) });
      }
      if (req.method==='POST' && ['pin','mute','archive'].includes(seg[3])) {
        if (!isMember) return err(403,'不是成员');
        const b = await readJson(req);
        const key = { pin:'pinned', mute:'muted', archive:'archived' }[seg[3]];
        const s = settingsFor(me.id,chat.id);
        s[key] = b.value===undefined ? !s[key] : !!b.value;
        save(); return sendJson(200, { ok:true, chat:pubChat(chat,me) });
      }
      if (req.method==='POST' && seg[3]==='view') { // 频道阅读计数（热度图数据源）
        if (!isMember) return err(403,'不是成员');
        recordChannelView(chat, me);
        return sendJson(200, { ok:true });
      }
      if (req.method==='GET' && seg[3]==='heatmap') { // 频道热度图：按日发帖/阅读
        if (!isMember) return err(403,'不是成员');
        const days = Math.min(Math.max(Number(url.searchParams.get('days') || 30), 1), 366);
        const out = [];
        for (let i = days - 1; i >= 0; i--) {
          const day = dayOf(now() - i * 24 * 3600 * 1000);
          const views = db.channelViews.filter(v => v.chatId === chat.id && v.day === day);
          out.push({ date:day,
            posts: db.messages.filter(m => m.chatId === chat.id && dayOf(m.time) === day).length,
            reads: views.length,
            uniqueReaders: new Set(views.map(v => v.userId)).size });
        }
        return sendJson(200, { chatId:chat.id, days:out });
      }
      if (req.method==='GET' && seg[3]==='media' && seg[4]==='summary') { // 共享媒体按类汇总
        if (!isMember) return err(403,'不是成员');
        const counts = { photo:0, video:0, file:0, link:0, voice:0, music:0, gif:0 };
        const tags = {};
        for (const m of db.messages.filter(x => x.chatId === chat.id)) {
          const cat = mediaCategory(m); if (cat) counts[cat]++;
          for (const t of (m.tags || [])) tags[t] = (tags[t] || 0) + 1;
        }
        return sendJson(200, { chatId:chat.id, counts, tags });
      }
      if (req.method==='GET' && seg[3]==='media') { // 共享媒体列表：分类+标签筛选
        if (!isMember) return err(403,'不是成员');
        const cat = url.searchParams.get('category') || 'all';
        const tag = url.searchParams.get('tag') || '';
        const items = db.messages.filter(m => m.chatId === chat.id)
          .map(m => ({ m, cat:mediaCategory(m) }))
          .filter(x => x.cat && (cat === 'all' || x.cat === cat) &&
            (!tag || (x.m.tags || []).includes(tag)))
          .slice(-200).reverse()
          .map(x => ({ ...pubMessage(x.m, me), category:x.cat }));
        return sendJson(200, { chatId:chat.id, category:cat, items });
      }
      if (req.method==='GET' && seg[3]==='messages') {
        if (!isMember) return err(403,'不是成员，先加入');
        recordChannelView(chat, me);
        let ms = db.messages.filter(m=>m.chatId===chat.id);
        const before = url.searchParams.get('before');
        if (before) { const idx = ms.findIndex(m=>m.id===before);
          ms = idx>=0 ? ms.slice(0,idx) : ms.filter(m=>m.time < Number(before)); }
        const limit = Math.min(Number(url.searchParams.get('limit')||50), 200);
        return sendJson(200, { messages: ms.slice(-limit).map(m=>pubMessage(m,me)) });
      }
      if (req.method==='POST' && seg[3]==='messages') {
        if (!isMember) return err(403,'不是成员，先加入');
        if (chat.type==='channel' && !(chat.adminIds||[]).includes(me.id) && !me.isAdmin)
          return err(403,'频道只有管理员能发帖');
        if (chat.type==='private') {
          const peerId = chat.memberIds.find(id=>id!==me.id);
          if (db.blocks.some(x=>x.userId===peerId && x.blockedId===me.id)) return err(403,'对方已将你拉黑');
          if (db.blocks.some(x=>x.userId===me.id && x.blockedId===peerId)) return err(403,'你已拉黑对方');
        }
        const b = await readJson(req);
        let poll = null;
        if (b.type==='poll' || b.poll) {
          const src = b.poll || b;
          if (!src.question || !Array.isArray(src.options) || src.options.length<2) return err(400,'投票需要 question 和至少 2 个 options');
          poll = { question:String(src.question), options:src.options.slice(0,10).map(o=>({ text:String(o.text||o), voters:[] })) };
        }
        if (!b.text && !b.file && !poll) return err(400,'消息不能为空');
        const m = createMessage(chat, me, { text:String(b.text||''), type:poll?'poll':(b.type||(b.file?'file':'text')),
          replyToId:b.replyToId||null, file:b.file||null, poll, tags:b.tags });
        let replies = [];
        if (chat.type==='bot' && m.text) replies = await botReply(me, chat, m.text);
        return sendJson(200, { message:pubMessage(m,me), replies:replies.map(r=>pubMessage(r,me)) });
      }
      if (req.method==='POST' && seg[3]==='polls') {
        if (!isMember) return err(403,'不是成员');
        const b = await readJson(req);
        if (!b.question || !Array.isArray(b.options) || b.options.length<2) return err(400,'投票需要 question 和至少 2 个 options');
        const m = createMessage(chat, me, { type:'poll', text:'',
          poll:{ question:String(b.question), options:b.options.slice(0,10).map(o=>({ text:String(o.text||o), voters:[] })) } });
        return sendJson(200, { message:pubMessage(m,me) });
      }
    }

    /* 消息编辑/删除/投票 */
    if (seg[0]==='api' && seg[1]==='messages' && seg[2]) {
      const m = db.messages.find(x=>x.id===seg[2]);
      if (!m) return err(404,'消息不存在');
      const chat = chatById(m.chatId);
      if (req.method==='PUT') {
        if (m.senderId!==me.id) return err(403,'只能改自己的消息');
        const b = await readJson(req); m.text = String(b.text||''); m.edited = true; save();
        emitToUsers(chat.memberIds, { type:'message', event:'edited', chatId:chat.id, message:pubMessage(m,null) });
        return sendJson(200, { message:pubMessage(m,me) });
      }
      if (req.method==='DELETE') { // 删除进回收站，可恢复/彻底删除
        if (m.senderId!==me.id && !me.isAdmin && !(chat.adminIds||[]).includes(me.id)) return err(403,'无权删除');
        const item = trashMessage(m, me); save();
        emitToUsers(chat.memberIds, { type:'message', event:'deleted', chatId:chat.id, messageId:m.id });
        return sendJson(200, { ok:true, trashId:item.id });
      }
      if (req.method==='POST' && seg[3]==='tags') { // 共享媒体标签：成员可给消息打标签
        if (!chat.memberIds.includes(me.id)) return err(403,'不是成员');
        const b = await readJson(req);
        m.tags = cleanTags(b.tags); save();
        return sendJson(200, { message:pubMessage(m,me) });
      }
      if (req.method==='POST' && seg[3]==='vote') {
        if (!m.poll) return err(400,'这不是投票');
        if (!chat.memberIds.includes(me.id)) return err(403,'不是成员');
        const b = await readJson(req);
        const idx = Number(b.optionIndex);
        if (!m.poll.options[idx]) return err(400,'选项不存在');
        m.poll.options.forEach(o=>{ o.voters = o.voters.filter(id=>id!==me.id); });
        m.poll.options[idx].voters.push(me.id); save();
        emitToUsers(chat.memberIds, { type:'message', event:'poll', chatId:chat.id, message:pubMessage(m,null) });
        return sendJson(200, { message:pubMessage(m,me) });
      }
    }

    /* 文件上传（raw body + x-file-name；存 R2，无 R2 回退 D1 base64 小文件） */
    if (req.method==='POST' && p==='/api/files') {
      const rawName = baseName(req.headers.get('x-file-name') || url.searchParams.get('name') || 'file.bin');
      const buf = new Uint8Array(await req.arrayBuffer());
      if (buf.length > maxFileBytes())
        return err(413, '文件太大，上限 ' + Math.round(maxFileBytes() / 1024 / 1024) + 'MB');
      if (!buf.length) return err(400, '文件为空');
      if (me.isGuest && buf.length > 2*1024*1024) return err(403,'游客只能上传 2MB 以内文件，升级正式账号后不限');
      const stored = uid('f') + '-' + rawName.replace(/[^\w.\-一-龥]/g, '_');
      try { await putStoredFile(stored, buf, mimeOf(rawName)); }
      catch (e) { return err(413, e.message); }
      const file = { name: rawName, size: buf.length, url: '/files/' + encodeURIComponent(stored), mime: mimeOf(rawName) };
      const rec = { id: uid('file'), storedName: stored, name: rawName, size: buf.length,
        mime: file.mime, url: file.url, ownerId: me.id, trashed: false, time: now() };
      db.fileRecords.push(rec); save();
      return sendJson(200, { file: { ...file, id: rec.id } });
    }

    /* 故事（24 小时过期） */
    if (req.method==='GET' && p==='/api/stories') {
      const cutoff = now() - 24*3600*1000;
      const stories = db.stories.filter(s=>s.time>cutoff).slice(-100).reverse().map(s=>{
        const u = userById(s.userId);
        return { id:s.id, userId:s.userId, nickname:u?u.nickname:'', avatarColor:u?u.avatarColor:'#888',
          text:s.text||'', imageUrl:s.imageUrl||'', time:s.time, seen:(s.seenBy||[]).includes(me.id) };
      });
      return sendJson(200, { stories });
    }
    if (req.method==='POST' && p==='/api/stories') {
      const b = await readJson(req);
      if (!b.text && !b.imageUrl) return err(400,'故事需要 text 或 imageUrl');
      const s = { id:uid('story'), userId:me.id, text:String(b.text||''), imageUrl:String(b.imageUrl||''), time:now(), seenBy:[me.id] };
      db.stories.push(s); save();
      emitAll({ type:'story', story:{ id:s.id, userId:me.id, nickname:me.nickname, avatarColor:me.avatarColor,
        text:s.text, imageUrl:s.imageUrl, time:s.time, seen:false } });
      return sendJson(200, { story:{ id:s.id, userId:me.id, nickname:me.nickname, avatarColor:me.avatarColor,
        text:s.text, imageUrl:s.imageUrl, time:s.time, seen:true } });
    }
    if (req.method==='POST' && seg[0]==='api' && seg[1]==='stories' && seg[3]==='seen') {
      const s = db.stories.find(x=>x.id===seg[2]); if (!s) return err(404,'故事不存在');
      s.seenBy = s.seenBy||[]; if (!s.seenBy.includes(me.id)) s.seenBy.push(me.id);
      save(); return sendJson(200, { ok:true });
    }

    /* 通话记录 + WebRTC 信令转发 */
    if (req.method==='GET' && p==='/api/calls') {
      const calls = db.calls.filter(c=>c.fromId===me.id||c.toId===me.id).slice(-100).reverse().map(c=>{
        const other = userById(c.fromId===me.id ? c.toId : c.fromId);
        return { id:c.id, userId:other?other.id:'', nickname:other?other.nickname:'', avatarColor:other?other.avatarColor:'#888',
          type:c.type||'voice', direction:c.fromId===me.id?'outgoing':'incoming', time:c.time, duration:c.duration||0, status:c.status||'' };
      });
      return sendJson(200, { calls });
    }
    if (req.method==='POST' && p==='/api/calls/signal') {
      const b = await readJson(req);
      const to = userById(b.toUserId);
      if (!to) return err(404,'对方不存在');
      if (!b.kind) return err(400,'缺少 kind（offer/answer/ice/end/reject/accept）');
      let call = null;
      if (b.kind==='offer' || b.kind==='invite') {
        call = { id:uid('call'), fromId:me.id, toId:to.id, type:(b.payload&&b.payload.type)||b.type||'voice',
          time:now(), duration:0, status:'ringing' };
        db.calls.push(call); save();
      } else if (b.callId) {
        call = db.calls.find(c=>c.id===b.callId);
        if (call && (b.kind==='end'||b.kind==='reject')) {
          call.status = b.kind==='end'?'ended':'rejected';
          call.duration = Number((b.payload&&b.payload.duration)||b.duration||call.duration||0); save();
        }
      }
      emitToUsers([to.id], { type:'call', kind:b.kind, fromUserId:me.id, fromNickname:me.nickname,
        callId:call?call.id:(b.callId||null), payload:b.payload||null });
      return sendJson(200, { ok:true, callId:call?call.id:(b.callId||null) });
    }
    if (req.method==='POST' && p==='/api/calls') {
      const b = await readJson(req);
      const other = userById(b.userId); if (!other) return err(404,'对方不存在');
      const outgoing = b.direction !== 'incoming';
      const c = { id:uid('call'), fromId:outgoing?me.id:other.id, toId:outgoing?other.id:me.id,
        type:b.type==='video'?'video':'voice', time:now(), duration:Number(b.duration||0), status:b.status||'ended' };
      db.calls.push(c); save();
      return sendJson(200, { ok:true, call:{ id:c.id, userId:other.id, nickname:other.nickname,
        type:c.type, direction:outgoing?'outgoing':'incoming', time:c.time, duration:c.duration } });
    }

    /* 钱包 / 举报 / 拉黑 */
    if (req.method==='GET' && p==='/api/wallet') {
      return sendJson(200, { points:me.points||0,
        items:db.wallet.filter(w=>w.userId===me.id).slice(-100).reverse()
          .map(w=>({ id:w.id, delta:w.delta, reason:w.reason, time:w.time })) });
    }
    if (req.method==='POST' && p==='/api/report') {
      const b = await readJson(req);
      if (!b.targetType || !b.targetId) return err(400,'缺少 targetType/targetId');
      const r = { id:uid('rep'), reporterId:me.id, targetType:String(b.targetType), targetId:String(b.targetId),
        reason:String(b.reason||''), status:'pending', time:now() };
      db.reports.push(r); save();
      return sendJson(200, { ok:true, report:r });
    }
    if (req.method==='POST' && p==='/api/block') {
      const b = await readJson(req);
      const u = userById(b.userId); if (!u) return err(404,'用户不存在');
      if (b.value===false) db.blocks = db.blocks.filter(x=>!(x.userId===me.id&&x.blockedId===u.id));
      else if (!db.blocks.some(x=>x.userId===me.id&&x.blockedId===u.id))
        db.blocks.push({ userId:me.id, blockedId:u.id, time:now() });
      save(); return sendJson(200, { ok:true });
    }
    if (req.method==='GET' && p==='/api/blocked') {
      const users = db.blocks.filter(x=>x.userId===me.id).map(x=>userById(x.blockedId)).filter(Boolean).map(u=>pubUser(u));
      return sendJson(200, { users, blocked:users });
    }

    /* ===== 笔记即频道：CRUD / 发布到自己笔记频道 / AI 读笔记问答 ===== */
    if (req.method==='POST' && p==='/api/notes') {
      const b = await readJson(req);
      if (!b.title && !b.body) return err(400,'笔记需要 title 或 body');
      const n = { id:uid('note'), userId:me.id, title:String(b.title||'').slice(0,200),
        body:String(b.body||'').slice(0,100000), tags:cleanTags(b.tags), pinned:!!b.pinned,
        published:false, publishedChatId:null, publishedMessageId:null,
        createdAt:now(), updatedAt:now() };
      db.notes.push(n); save();
      return sendJson(200, { note:pubNote(n) });
    }
    if (req.method==='GET' && p==='/api/notes') {
      const tag = url.searchParams.get('tag') || '';
      const q = (url.searchParams.get('q') || '').toLowerCase();
      const notes = db.notes.filter(n => n.userId===me.id &&
          (!tag || (n.tags||[]).includes(tag)) &&
          (!q || (n.title+' '+n.body).toLowerCase().includes(q)))
        .sort((a,b) => (b.pinned-a.pinned) || (b.updatedAt-a.updatedAt)).map(pubNote);
      return sendJson(200, { notes });
    }
    if (req.method==='GET' && p==='/api/notes/channel') { // 自己频道式列表（已发布笔记）
      const chat = db.chats.find(c => c.isNotesChannel && c.ownerId===me.id);
      const notes = db.notes.filter(n => n.userId===me.id && n.published)
        .sort((a,b) => b.updatedAt-a.updatedAt).map(pubNote);
      return sendJson(200, { chat: chat ? pubChat(chat, me) : null, notes });
    }
    if (req.method==='POST' && p==='/api/notes/ask') { // AI 智能体读本人笔记问答
      const b = await readJson(req);
      if (!b.question) return err(400,'缺少 question');
      let mine = db.notes.filter(n => n.userId===me.id);
      if (Array.isArray(b.noteIds) && b.noteIds.length)
        mine = mine.filter(n => b.noteIds.includes(n.id));
      if (!mine.length) return err(400,'没有可读的笔记（只读你自己的笔记）');
      const context = mine.slice(0, 20)
        .map(n => '【' + (n.title || '无标题') + '】\n' + n.body).join('\n\n').slice(0, 12000);
      const ai = await kiloChat('我的笔记如下：\n' + context + '\n\n问题：' + String(b.question).slice(0,1000),
        { maxChars:14000, timeoutMs:60000,
          system:'你是大肥鱼笔记助手。只根据用户给出的笔记内容回答，笔记里没有的就明说没有，不要编造。简体中文简短回答。' });
      if (!ai) return err(502,'AI 暂时不可用（免费模型无响应或限流），稍后再试；没有编造答案');
      return sendJson(200, { answer:ai, usedNoteIds:mine.slice(0,20).map(n=>n.id) });
    }
    if (seg[0]==='api' && seg[1]==='notes' && seg[2]) {
      const n = db.notes.find(x => x.id===seg[2] && x.userId===me.id);
      if (!n) return err(404,'笔记不存在');
      if (req.method==='GET' && !seg[3]) return sendJson(200, { note:pubNote(n) });
      if (req.method==='PUT' && !seg[3]) {
        const b = await readJson(req);
        if (b.title !== undefined) n.title = String(b.title).slice(0,200);
        if (b.body !== undefined) n.body = String(b.body).slice(0,100000);
        if (b.tags !== undefined) n.tags = cleanTags(b.tags);
        if (b.pinned !== undefined) n.pinned = !!b.pinned;
        n.updatedAt = now(); save();
        return sendJson(200, { note:pubNote(n) });
      }
      if (req.method==='DELETE' && !seg[3]) { // 进回收站
        db.notes = db.notes.filter(x => x.id!==n.id);
        const item = { id:uid('trash'), kind:'note', ownerId:me.id, deletedById:me.id,
          note:JSON.parse(JSON.stringify(n)), title:n.title || '无标题笔记', deletedAt:now() };
        db.trash.push(item); save();
        return sendJson(200, { ok:true, trashId:item.id });
      }
      if (req.method==='POST' && seg[3]==='publish') {
        const { chat, message } = publishNote(me, n);
        return sendJson(200, { note:pubNote(n), chat:pubChat(chat,me), message:pubMessage(message,me) });
      }
      if (req.method==='DELETE' && seg[3]==='publish') {
        if (n.publishedMessageId)
          db.messages = db.messages.filter(x => x.id!==n.publishedMessageId);
        n.published = false; n.publishedMessageId = null; n.updatedAt = now(); save();
        return sendJson(200, { note:pubNote(n) });
      }
    }

    /* ===== 定时任务：提醒 / 定时发布（落盘调度） ===== */
    if (req.method==='POST' && p==='/api/schedules') {
      const b = await readJson(req);
      const type = b.type === 'publish_note' ? 'publish_note' : 'reminder';
      const runAt = Number(b.runAt);
      if (!Number.isFinite(runAt) || runAt <= 0) return err(400,'缺少 runAt（毫秒时间戳）');
      if (type==='publish_note' && !db.notes.some(n=>n.id===b.noteId && n.userId===me.id))
        return err(404,'笔记不存在');
      if (type==='reminder' && !b.text) return err(400,'提醒需要 text');
      const s = { id:uid('sched'), userId:me.id, type, noteId:b.noteId||null,
        text:String(b.text||'').slice(0,500), runAt, status:'pending',
        result:'', createdAt:now(), executedAt:null };
      db.schedules.push(s); save();
      await runDueSchedules(false);
      return sendJson(200, { schedule:s });
    }
    if (req.method==='GET' && p==='/api/schedules')
      return sendJson(200, { schedules:db.schedules.filter(s=>s.userId===me.id)
        .sort((a,b)=>a.runAt-b.runAt) });
    if (req.method==='DELETE' && seg[0]==='api' && seg[1]==='schedules' && seg[2]) {
      const s = db.schedules.find(x=>x.id===seg[2] && x.userId===me.id);
      if (!s) return err(404,'定时任务不存在');
      db.schedules = db.schedules.filter(x=>x.id!==s.id); save();
      return sendJson(200, { ok:true });
    }

    /* ===== RSS 订阅频道 ===== */
    if (req.method==='POST' && p==='/api/rss/feeds') {
      const b = await readJson(req);
      try { assertFetchableUrl(b.url); } catch (e) { return err(400,e.message); }
      if (db.rssFeeds.some(f=>f.userId===me.id && f.url===String(b.url)))
        return err(409,'这个订阅源已经添加过了');
      const feed = { id:uid('feed'), userId:me.id, url:String(b.url),
        title:String(b.title||'').slice(0,128),
        refreshMinutes:Math.min(Math.max(Number(b.refreshMinutes)||60,5),10080),
        proxy:String(b.proxy||'').slice(0,512),
        blockWords:cleanWords(b.blockWords), highlightWords:cleanWords(b.highlightWords),
        lastFetchedAt:null, lastError:'', createdAt:now() };
      db.rssFeeds.push(feed); save();
      let refresh = null, refreshError = null;
      if (b.refresh !== false) {
        try { refresh = await refreshFeed(feed); }
        catch (e) { refreshError = e.message; } // 抓取失败如实报，源已保存可重试，不造假数据
      }
      return sendJson(200, { feed:pubFeed(feed), refresh, refreshError });
    }
    if (req.method==='GET' && p==='/api/rss/feeds')
      return sendJson(200, { feeds:db.rssFeeds.filter(f=>f.userId===me.id).map(pubFeed) });
    if (seg[0]==='api' && seg[1]==='rss' && seg[2]==='feeds' && seg[3]) {
      const feed = db.rssFeeds.find(f=>f.id===seg[3] && f.userId===me.id);
      if (!feed) return err(404,'订阅源不存在');
      if (req.method==='PUT' && !seg[4]) {
        const b = await readJson(req);
        if (b.title !== undefined) feed.title = String(b.title).slice(0,128);
        if (b.refreshMinutes !== undefined)
          feed.refreshMinutes = Math.min(Math.max(Number(b.refreshMinutes)||60,5),10080);
        if (b.proxy !== undefined) feed.proxy = String(b.proxy).slice(0,512);
        if (b.blockWords !== undefined) feed.blockWords = cleanWords(b.blockWords);
        if (b.highlightWords !== undefined) feed.highlightWords = cleanWords(b.highlightWords);
        save(); return sendJson(200, { feed:pubFeed(feed) });
      }
      if (req.method==='DELETE' && !seg[4]) {
        db.rssFeeds = db.rssFeeds.filter(f=>f.id!==feed.id);
        db.rssItems = db.rssItems.filter(i=>i.feedId!==feed.id); save();
        return sendJson(200, { ok:true });
      }
      if (req.method==='POST' && seg[4]==='refresh') {
        try { const r = await refreshFeed(feed);
          return sendJson(200, { ok:true, ...r, feed:pubFeed(feed) }); }
        catch (e) { return err(502,'抓取失败：'+e.message); }
      }
    }
    if (req.method==='GET' && p==='/api/rss/items') {
      const feedId = url.searchParams.get('feedId') || '';
      const q = (url.searchParams.get('q') || '').toLowerCase();
      const onlyHi = url.searchParams.get('highlighted') === '1';
      const includeFiltered = url.searchParams.get('includeFiltered') === '1';
      const items = db.rssItems.filter(i => i.userId===me.id &&
          (!feedId || i.feedId===feedId) && (includeFiltered || !i.filtered) &&
          (!onlyHi || i.highlighted) &&
          (!q || (i.title+' '+i.summary).toLowerCase().includes(q)))
        .sort((a,b)=>(b.publishedAt||b.fetchedAt)-(a.publishedAt||a.fetchedAt))
        .slice(0,200).map(i=>pubRssItem(i,false));
      return sendJson(200, { items });
    }
    if (seg[0]==='api' && seg[1]==='rss' && seg[2]==='items' && seg[3]) {
      const item = db.rssItems.find(i=>i.id===seg[3] && i.userId===me.id);
      if (!item) return err(404,'条目不存在');
      if (req.method==='GET' && !seg[4]) return sendJson(200, { item:pubRssItem(item,true) });
      if (req.method==='POST' && seg[4]==='read') {
        item.read = true; save();
        return sendJson(200, { item:pubRssItem(item,false) });
      }
      if (req.method==='POST' && seg[4]==='fulltext') { // 抓原文页提取正文
        if (!item.link) return err(400,'这条没有原文链接');
        const feed = db.rssFeeds.find(f=>f.id===item.feedId);
        try {
          const got = await fetchText(item.link, { proxy:(feed&&feed.proxy)||'', maxBytes:3*1024*1024 });
          const text = extractArticleText(got.text);
          if (text.length < 20) return err(502,'原文页没提取到正文（可能需要登录或 JS 渲染），可点阅读原文');
          item.fullText = text; save();
          return sendJson(200, { item:pubRssItem(item,true) });
        } catch (e) { return err(502,'抓全文失败：'+e.message); }
      }
      if (req.method==='POST' && (seg[4]==='summarize' || seg[4]==='explain')) {
        const b = await readJson(req).catch(()=>({}));
        const mode = seg[4]==='explain' || b.mode==='explain' ? 'explain' : 'summary';
        const source = (item.fullText || item.summary || '').slice(0, 10000);
        if (!source) return err(400,'这条没有可总结的正文，先抓全文');
        const ai = await kiloChat('标题：'+item.title+'\n正文：'+source+'\n\n' +
          (mode==='explain' ? '请用大白话智解这篇：讲清它在说什么、为什么重要、有哪些关键点。'
                            : '请总结这篇的要点，条列简短。'),
          { maxChars:12000, timeoutMs:60000,
            system:'你是大肥鱼阅读助手，只根据给定文章内容回答，不编造。简体中文。' });
        if (!ai) return err(502,'AI 暂时不可用（免费模型无响应或限流），稍后再试；没有编造总结');
        return sendJson(200, { mode, result:ai, itemId:item.id });
      }
    }

    /* ===== 共享媒体：跨聊天按聊天汇总 ===== */
    if (req.method==='GET' && p==='/api/media/summary') {
      const mine = db.chats.filter(c=>c.memberIds.includes(me.id));
      const chats = mine.map(c => {
        const counts = { photo:0, video:0, file:0, link:0, voice:0, music:0, gif:0 };
        for (const m of db.messages.filter(x=>x.chatId===c.id)) {
          const cat = mediaCategory(m); if (cat) counts[cat]++;
        }
        return { chatId:c.id, title:pubChat(c,me).title, type:c.type, counts };
      });
      return sendJson(200, { chats });
    }

    /* ===== 账号云空间：用量/配额/文件/回收站/线路测速 ===== */
    if (req.method==='GET' && p==='/api/cloud/usage') {
      const mine = db.fileRecords.filter(f=>f.ownerId===me.id);
      const used = mine.filter(f=>!f.trashed).reduce((a,f)=>a+f.size,0);
      const trashed = mine.filter(f=>f.trashed).reduce((a,f)=>a+f.size,0);
      const quotaMB = Number(db.config.cloudQuotaMB) || 1024;
      return sendJson(200, { usedBytes:used, trashedBytes:trashed,
        quotaBytes:quotaMB*1024*1024, quotaMB,
        remainingBytes:Math.max(0, quotaMB*1024*1024-used),
        fileCount:mine.filter(f=>!f.trashed).length, settings:settingsOf(me.id) });
    }
    if (req.method==='GET' && p==='/api/cloud/files')
      return sendJson(200, { files:db.fileRecords
        .filter(f=>f.ownerId===me.id && !f.trashed).slice().reverse()
        .map(f=>({ id:f.id, name:f.name, size:f.size, mime:f.mime, url:f.url, time:f.time })) });
    if (req.method==='DELETE' && seg[0]==='api' && seg[1]==='cloud' && seg[2]==='files' && seg[3]) {
      const rec = db.fileRecords.find(f=>f.id===seg[3] && f.ownerId===me.id);
      if (!rec) return err(404,'文件不存在');
      rec.trashed = true;
      const item = { id:uid('trash'), kind:'file', ownerId:me.id, deletedById:me.id,
        fileId:rec.id, title:rec.name, deletedAt:now() };
      db.trash.push(item); save();
      return sendJson(200, { ok:true, trashId:item.id });
    }
    if (req.method==='GET' && p==='/api/trash')
      return sendJson(200, { items:db.trash
        .filter(t=>t.ownerId===me.id || t.deletedById===me.id).slice().reverse()
        .map(t=>({ id:t.id, kind:t.kind, title:t.title, chatId:t.chatId||null, deletedAt:t.deletedAt })) });
    if (seg[0]==='api' && seg[1]==='trash' && seg[2]) {
      const item = db.trash.find(t=>t.id===seg[2] && (t.ownerId===me.id || t.deletedById===me.id));
      if (!item) return err(404,'回收站条目不存在');
      if (req.method==='POST' && seg[3]==='restore') {
        if (item.kind==='message') {
          if (!chatById(item.chatId)) return err(404,'原聊天已不存在，无法恢复');
          if (!db.messages.some(m=>m.id===item.message.id)) {
            db.messages.push(item.message);
            db.messages.sort((a,b)=>a.time-b.time);
          }
        } else if (item.kind==='file') {
          const rec = db.fileRecords.find(f=>f.id===item.fileId);
          if (rec) rec.trashed = false;
        } else if (item.kind==='note') {
          if (!db.notes.some(n=>n.id===item.note.id)) db.notes.push(item.note);
        }
        db.trash = db.trash.filter(t=>t.id!==item.id); save();
        return sendJson(200, { ok:true, kind:item.kind });
      }
      if (req.method==='DELETE' && !seg[3]) { // 彻底删除
        if (item.kind==='file') {
          const rec = db.fileRecords.find(f=>f.id===item.fileId);
          if (rec) { await deleteStoredFile(rec.storedName);
            db.fileRecords = db.fileRecords.filter(f=>f.id!==rec.id); }
        }
        db.trash = db.trash.filter(t=>t.id!==item.id); save();
        return sendJson(200, { ok:true });
      }
    }
    if (req.method==='GET' && p==='/api/servers/speedtest') { // 对 serverAddresses 逐个测延迟
      const addrs = Array.isArray(db.config.serverAddresses) ? db.config.serverAddresses : [];
      const items = await Promise.all(addrs.map(probeLatency));
      return sendJson(200, { items,
        note: addrs.length ? '延迟为真请求各地址 /health 的耗时' : '远程配置 serverAddresses 还没填地址' });
    }

    /* ===== 机器人内联按钮菜单：callback 点按钮等价发指令 ===== */
    if (req.method==='GET' && p==='/api/bot/menu')
      return sendJson(200, { menu:db.config.botMenu || [], buttons:botButtons() });
    if (req.method==='POST' && p==='/api/bot/callback') {
      const b = await readJson(req);
      const data = String(b.data || b.callbackData || '').replace(/^cmd:/, '').trim().slice(0, 200);
      if (!data) return err(400,'缺少 data（按钮 callbackData）');
      const known = botButtons().some(x=>x.callbackData===data) ||
        ['/start','/menu','/help','菜单','帮助','签到','/checkin','积分','钱包','/points','接口状态','/status'].includes(data) ||
        /^(写源|修源)(\s|$)/.test(data);
      const { botChat } = ensureUserChats(me); save();
      let replies;
      if (!known) { // 未知按钮不走 AI 闲聊，明说
        replies = [createMessage(botChat, userById('user_bot'),
          { text:'这个按钮我不认识。发送 /start 查看菜单。', buttons:botButtons() })];
      } else {
        replies = await botReply(me, botChat, data);
      }
      return sendJson(200, { ok:true, chatId:botChat.id,
        replies:replies.map(r=>pubMessage(r,me)), buttons:botButtons() });
    }

    /* 频道热度图别名：/api/channels/:id/heatmap */
    if (req.method==='GET' && seg[0]==='api' && seg[1]==='channels' && seg[3]==='heatmap') {
      const chat = chatById(seg[2]);
      if (!chat) return err(404,'频道不存在');
      if (!chat.memberIds.includes(me.id)) return err(403,'不是成员');
      const days = Math.min(Math.max(Number(url.searchParams.get('days') || 30), 1), 366);
      const out = [];
      for (let i = days - 1; i >= 0; i--) {
        const day = dayOf(now() - i * 24 * 3600 * 1000);
        const views = db.channelViews.filter(v => v.chatId === chat.id && v.day === day);
        out.push({ date:day,
          posts: db.messages.filter(m => m.chatId === chat.id && dayOf(m.time) === day).length,
          reads: views.length, uniqueReaders: new Set(views.map(v => v.userId)).size });
      }
      return sendJson(200, { chatId:chat.id, days:out });
    }

    return err(404, '接口不存在: ' + req.method + ' ' + p);
  } catch (e) {
    if (e.message==='too_large') return err(413, '请求体太大');
    console.error(e);
    return err(500, '服务器错误: ' + e.message);
  }
}

/* ---------- Workers 入口 ---------- */
export default {
  async fetch(req, env, ctx) {
    ENV = env || {};
    dirty = false;
    try {
      await loadDb(ENV);
      const res = await handle(req);
      await persistDb(ENV); // 小规模整库写回：保证 settingsFor/readTime/lastSeen 等无显式 save 的变更也落库
      return res;
    } catch (e) {
      // 已载入且有变更时尽量写回（对齐本地版增量 save 的效果），失败不掩盖原错误
      if (db && dirty && ENV.DB) { try { await persistDb(ENV); } catch {} }
      return json({ error: '服务器错误: ' + e.message }, 500);
    }
  },
  // 定时任务 + RSS 自动刷新：须在 wrangler.toml 配 [triggers] crons（建议每分钟）
  async scheduled(event, env, ctx) {
    ENV = env || {};
    dirty = false;
    await loadDb(ENV);
    await runDueSchedules(true);
    await persistDb(ENV);
  },
};
