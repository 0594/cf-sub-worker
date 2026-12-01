/**
 * vps-sub — VPS 订阅分发 + 简易管理后台
 * 部署：Cloudflare Worker，KV 绑定变量名 KV
 * 数据结构：KV["config"] = 配置，KV["nodes"] = 节点数组
 *
 * 节点以「原始分享链接 raw」为准，支持 vless / vmess / trojan / ss / hysteria2 / tuic 等全部协议；
 * 旧字段模式（type=vless-reality 且无 raw）保留兜底生成。
 */

const enc = new TextEncoder();
const dec = new TextDecoder();

/* ---------- 基础工具 ---------- */
function hexToBytes(hex) {
  const a = new Uint8Array(hex.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(hex.substr(i * 2, 2), 16);
  return a;
}
function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}
function randHex(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return bytesToHex(a);
}
function b64url(bytes) {
  let s = btoa(String.fromCharCode.apply(null, bytes));
  return s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64url(str) {
  str = String(str).replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  while (str.length % 4) str += '=';
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function toB64Utf8(str) {
  const bytes = enc.encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
function safeDecode(s) {
  try { return decodeURIComponent(s); } catch (e) { return s; }
}

async function pbkdf2(pw, saltHex, iter) {
  iter = iter || 100000;
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: iter, hash: 'SHA-256' },
    key, 256
  );
  return bytesToHex(new Uint8Array(bits));
}
async function hmacSign(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return b64url(new Uint8Array(sig));
}
async function makeSession(cfg) {
  const payload = b64url(enc.encode(JSON.stringify({ exp: Date.now() + 7 * 864e5 })));
  const sig = await hmacSign(cfg.secret, payload);
  return payload + '.' + sig;
}
async function checkSession(cfg, tok) {
  if (!tok) return false;
  const i = tok.lastIndexOf('.');
  if (i < 0) return false;
  const payload = tok.slice(0, i), sig = tok.slice(i + 1);
  const expect = await hmacSign(cfg.secret, payload);
  if (!timingSafeEqual(sig, expect)) return false;
  try {
    const d = JSON.parse(dec.decode(unb64url(payload)));
    return Date.now() < d.exp;
  } catch (e) { return false; }
}

/* ---------- 分享链接解析 ---------- */
function parseShareLink(line) {
  let s = String(line || '').replace(/^\uFEFF/, '').trim();
  if (!s) return null;
  s = s.replace(/^["'<]+/, '').replace(/["'>]+$/, '');
  const m = s.match(/^([a-zA-Z0-9]+):\/\//);
  if (!m) return null;
  const scheme = m[1].toLowerCase();

  let name = '';
  let body = s;
  const hi = s.indexOf('#');
  if (hi >= 0) {
    name = safeDecode(s.slice(hi + 1));
    body = s.slice(0, hi);
  }
  body = body.trim();

  let address = '';
  let port = 0;

  if (scheme === 'vmess') {
    try {
      const j = JSON.parse(dec.decode(unb64url(body.slice('vmess://'.length))));
      address = String(j.add || '');
      port = parseInt(j.port, 10) || 0;
      if (!name) name = String(j.ps || '');
    } catch (e) { return null; }
  } else if (scheme === 'ss') {
    const rest = body.slice('ss://'.length);
    const at = rest.lastIndexOf('@');
    if (at >= 0) {
      const hp = rest.slice(at + 1).split(/[\/?#]/)[0];
      const idx = hp.lastIndexOf(':');
      if (idx > 0) { address = hp.slice(0, idx); port = parseInt(hp.slice(idx + 1), 10) || 0; }
    } else {
      try {
        const plain = dec.decode(unb64url(rest));
        const at2 = plain.lastIndexOf('@');
        if (at2 >= 0) {
          const hp = plain.slice(at2 + 1).split('/')[0];
          const idx = hp.lastIndexOf(':');
          if (idx > 0) { address = hp.slice(0, idx); port = parseInt(hp.slice(idx + 1), 10) || 0; }
        }
      } catch (e) { return null; }
    }
    if (!name) name = address ? (address + ':' + port) : 'ss';
  } else {
    const afterScheme = body.slice(scheme.length + 3);
    let hostPart = afterScheme;
    const at = afterScheme.lastIndexOf('@');
    if (at >= 0) hostPart = afterScheme.slice(at + 1);
    hostPart = hostPart.split(/[\/?#]/)[0];
    if (hostPart.charAt(0) === '[') {
      const close = hostPart.indexOf(']');
      if (close > 0) {
        address = hostPart.slice(0, close + 1);
        const rest2 = hostPart.slice(close + 1);
        if (rest2.charAt(0) === ':') port = parseInt(rest2.slice(1), 10) || 0;
      }
    } else {
      const idx = hostPart.lastIndexOf(':');
      if (idx > 0) {
        address = hostPart.slice(0, idx);
        port = parseInt(hostPart.slice(idx + 1), 10) || 0;
      } else {
        address = hostPart;
      }
    }
    if (!name) name = address ? (address + (port ? ':' + port : '')) : scheme;
  }

  if (!address && !port) return null;

  return {
    name: String(name || scheme).slice(0, 40),
    type: scheme,
    raw: body,
    address: address,
    port: port,
    enabled: true
  };
}

/* ---------- 订阅生成 ---------- */
function buildLinkFromFields(n) {
  if (!n || n.type !== 'vless-reality') return null;
  if (!n.address || !n.port || !n.uuid) return null;
  const q = new URLSearchParams();
  q.set('encryption', 'none');
  q.set('security', 'reality');
  q.set('sni', n.sni || '');
  q.set('fp', n.fp || 'chrome');
  q.set('pbk', n.pbk || '');
  if (n.sid) q.set('sid', n.sid);
  q.set('type', 'tcp');
  q.set('headerType', 'none');
  if (n.flow) q.set('flow', n.flow);
  if (n.mldsa65Verify) q.set('mldsa65Verify', n.mldsa65Verify);
  return 'vless://' + n.uuid + '@' + n.address + ':' + n.port + '?' + q.toString() + '#' + encodeURIComponent(n.name || 'node');
}

function buildNodeUri(n) {
  if (!n) return null;
  if (n.type === 'vmess' && n.raw) {
    try {
      const j = JSON.parse(dec.decode(unb64url(n.raw.slice('vmess://'.length))));
      j.ps = n.name || j.ps || '';
      return 'vmess://' + toB64Utf8(JSON.stringify(j));
    } catch (e) {
      return n.raw;
    }
  }
  if (n.raw && n.raw.indexOf('://') > 0) {
    const base = n.raw.split('#')[0];
    return base + '#' + encodeURIComponent(n.name || 'node');
  }
  return buildLinkFromFields(n);
}

function nf() { return new Response('', { status: 404 }); }
function jres(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}

/* ---------- 订阅 ---------- */
async function handleSub(request, env, cfg, url) {
  if (url.searchParams.get('k') !== cfg.token) return nf();
  if (cfg.uaCheck) {
    const ua = request.headers.get('User-Agent') || '';
    const list = cfg.uaList || [];
    if (!list.some(x => ua.indexOf(x) >= 0)) return nf();
  }
  const nodes = (await env.KV.get('nodes', 'json')) || [];
  const lines = nodes.filter(n => n && n.enabled !== false).map(buildNodeUri).filter(Boolean);
  const body = toB64Utf8(lines.join('\n'));
  return new Response(body, {
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      'content-disposition': 'inline'
    }
  });
}

/* ---------- 管理 API ---------- */
const KEEP_FIELDS = ['uuid', 'sni', 'pbk', 'sid', 'flow', 'fp', 'mldsa65Verify'];

async function handleApi(request, env, cfg, action) {
  if (action === 'login') {
    if (request.method !== 'POST') return jres({ ok: false, msg: 'method' }, 405);
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const lockKey = 'bf:' + ip;
    const fails = parseInt((await env.KV.get(lockKey)) || '0', 10) || 0;
    if (fails >= 5) return jres({ ok: false, msg: '尝试次数过多，请 15 分钟后再试' }, 429);

    let body = {};
    try { body = await request.json(); } catch (e) {}
    const pw = (body && body.password) || '';
    const hash = await pbkdf2(pw, cfg.passSalt);
    if (!timingSafeEqual(hash, cfg.passHash)) {
      await env.KV.put(lockKey, String(fails + 1), { expirationTtl: 900 });
      await sleep(700);
      return jres({ ok: false, msg: '密码错误' }, 401);
    }
    if (fails > 0) await env.KV.put(lockKey, '0', { expirationTtl: 60 });
    return jres({ ok: true, token: await makeSession(cfg) });
  }

  const auth = request.headers.get('Authorization') || '';
  const tok = auth.replace(/^Bearer\s+/i, '');
  if (!(await checkSession(cfg, tok))) return jres({ ok: false, msg: '未登录或已过期' }, 401);

  if (action === 'data') {
    return jres({
      ok: true,
      config: {
        path: cfg.path,
        token: cfg.token,
        adminPath: cfg.adminPath,
        uaCheck: cfg.uaCheck,
        uaList: cfg.uaList || []
      },
      nodes: (await env.KV.get('nodes', 'json')) || []
    });
  }

  if (action === 'parse') {
    let body = {};
    try { body = await request.json(); } catch (e) {}
    const text = String(body.text || '');
    const out = [];
    const failed = [];
    text.split(/[\r\n]+/).forEach(function (line) {
      if (!line.trim()) return;
      const n = parseShareLink(line);
      if (n) out.push(n); else failed.push(line.trim().slice(0, 80));
    });
    return jres({ ok: true, nodes: out, failed: failed });
  }

  if (action === 'nodes') {
    let body = {};
    try { body = await request.json(); } catch (e) {}
    if (!Array.isArray(body.nodes)) return jres({ ok: false, msg: '数据格式错误' }, 400);
    const clean = body.nodes.map(function (n) {
      const o = {
        name: String(n.name || '').slice(0, 40),
        type: String(n.type || 'vless-reality').toLowerCase(),
        raw: String(n.raw || '').trim(),
        address: String(n.address || '').trim(),
        port: parseInt(n.port, 10) || 0,
        enabled: n.enabled !== false
      };
      KEEP_FIELDS.forEach(function (k) { if (n[k]) o[k] = String(n[k]); });
      return o;
    }).filter(function (n) {
      return (n.raw && n.raw.indexOf('://') > 0) || (n.address && n.port > 0 && n.uuid);
    });
    await env.KV.put('nodes', JSON.stringify(clean));
    return jres({ ok: true, count: clean.length });
  }

  if (action === 'password') {
    let body = {};
    try { body = await request.json(); } catch (e) {}
    const oldPass = body.oldPass || '', newPass = body.newPass || '';
    const h = await pbkdf2(oldPass, cfg.passSalt);
    if (!timingSafeEqual(h, cfg.passHash)) return jres({ ok: false, msg: '原密码错误' }, 400);
    if (newPass.length < 8) return jres({ ok: false, msg: '新密码至少 8 位' }, 400);
    const salt = randHex(16);
    cfg.passSalt = salt;
    cfg.passHash = await pbkdf2(newPass, salt);
    await env.KV.put('config', JSON.stringify(cfg));
    return jres({ ok: true });
  }

  if (action === 'settings') {
    let body = {};
    try { body = await request.json(); } catch (e) {}
    const re = /^[a-z0-9][a-z0-9\-]{5,63}$/;
    const reAdmin = /^[a-z][a-z0-9\-]{2,31}$/;
    if (body.adminPath) {
      if (!reAdmin.test(body.adminPath)) return jres({ ok: false, msg: '后台路径 3-32 位，小写字母开头，可含数字和短横线' }, 400);
      if (body.adminPath === cfg.path) return jres({ ok: false, msg: '后台路径不能与订阅路径相同' }, 400);
      cfg.adminPath = body.adminPath;
    }
    if (body.path) {
      if (!re.test(body.path)) return jres({ ok: false, msg: '路径只能用小写字母、数字、短横线，6-64 位' }, 400);
      if (body.path === cfg.adminPath) return jres({ ok: false, msg: '订阅路径不能与后台路径相同' }, 400);
      cfg.path = body.path;
    }
    if (body.token) {
      if (!re.test(body.token)) return jres({ ok: false, msg: '口令格式同路径' }, 400);
      cfg.token = body.token;
    }
    if (typeof body.uaCheck === 'boolean') cfg.uaCheck = body.uaCheck;
    if (Array.isArray(body.uaList)) cfg.uaList = body.uaList.map(s => String(s).trim()).filter(Boolean);
    await env.KV.put('config', JSON.stringify(cfg));
    return jres({ ok: true, config: { path: cfg.path, token: cfg.token, adminPath: cfg.adminPath } });
  }

  if (action === 'rotate') {
    cfg.path = randHex(16);
    cfg.token = randHex(10);
    await env.KV.put('config', JSON.stringify(cfg));
    return jres({ ok: true, path: cfg.path, token: cfg.token });
  }

  return jres({ ok: false, msg: 'unknown action' }, 404);
}

/* ---------- 主入口 ---------- */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    const cfg = await env.KV.get('config', 'json');
    if (!cfg) {
      return new Response('服务未初始化：KV 中缺少 config', { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }

    const p = url.pathname;
    const adminBase = '/' + cfg.adminPath;

    if (p === adminBase || p === adminBase + '/') {
      return new Response(ADMIN_HTML, {
        headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }
      });
    }
    if (p.indexOf(adminBase + '/api/') === 0) {
      const action = p.slice((adminBase + '/api/').length);
      return handleApi(request, env, cfg, action);
    }
    if (p === '/' + cfg.path + '/sub.txt') {
      return handleSub(request, env, cfg, url);
    }
    return nf();
  }
};

/* ---------- 管理页面 ---------- */
const ADMIN_HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>订阅管理</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0f1115;color:#e6e8ee;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:24px 18px 60px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
h1{font-size:20px;margin:0}
.sub{color:#8b93a7;font-size:12px;margin-top:2px}
.card{background:#171a21;border:1px solid #242835;border-radius:10px;padding:18px;margin-bottom:16px}
.card h2{font-size:14px;margin:0 0 12px;color:#a9b2c7;font-weight:600;letter-spacing:.3px}
label{display:block;font-size:12px;color:#8b93a7;margin-bottom:4px}
input[type=text],input[type=password],textarea{width:100%;background:#0f1115;border:1px solid #2a2f3d;color:#e6e8ee;border-radius:6px;padding:7px 9px;font-size:13px;font-family:inherit}
textarea{min-height:92px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.55}
input:focus,textarea:focus{outline:none;border-color:#3d7eff}
button{background:#2a2f3d;color:#e6e8ee;border:1px solid #343b4d;border-radius:6px;padding:7px 14px;font-size:13px;cursor:pointer;font-family:inherit}
button:hover{background:#343b4d}
button.primary{background:#2f6bff;border-color:#2f6bff;color:#fff}
button.primary:hover{background:#4a7dff}
button.danger{background:#3a1f24;border-color:#5c2b33;color:#ff8a9a}
button.mini{padding:3px 9px;font-size:12px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.row>div{flex:1;min-width:180px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:8px 6px;text-align:left;border-bottom:1px solid #232733;vertical-align:middle}
th{color:#8b93a7;font-weight:500;white-space:nowrap;font-size:12px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;word-break:break-all}
.urlbox{background:#0f1115;border:1px solid #2a2f3d;border-radius:6px;padding:10px;margin-top:8px}
.tag{display:inline-block;padding:1px 8px;border-radius:4px;font-size:11px;background:#1e2a45;color:#7fb0ff;white-space:nowrap}
.tag.off{background:#2a2020;color:#ff8a9a}
.msg{font-size:12px;margin-top:8px;min-height:18px}
.msg.ok{color:#54d18a}
.msg.err{color:#ff8a9a}
.hide{display:none}
.foot{color:#5f6779;font-size:11px;margin-top:26px;text-align:center}
#loginCard{max-width:360px;margin:80px auto}
.hint{color:#6b7385;font-size:11px;margin-top:6px}
</style>
</head>
<body>
<div class="wrap">

<div id="loginCard" class="card hide">
  <h2>订阅管理登录</h2>
  <label>密码</label>
  <input type="password" id="pw" autocomplete="current-password">
  <div style="margin-top:12px"><button class="primary" onclick="doLogin()">登录</button></div>
  <div class="msg" id="loginMsg"></div>
</div>

<div id="main" class="hide">
  <div class="top">
    <div>
      <h1>订阅管理</h1>
      <div class="sub">VPS 节点订阅分发 · 修改后客户端刷新订阅即可生效</div>
    </div>
    <button onclick="logout()">退出登录</button>
  </div>

  <div class="card">
    <h2>订阅链接</h2>
    <div class="urlbox mono" id="subUrl">—</div>
    <div style="margin-top:10px">
      <button onclick="copySub()">复制链接</button>
      <button class="danger" onclick="rotate()" style="margin-left:8px">重新生成路径与口令</button>
    </div>
    <div class="msg" id="subMsg"></div>
  </div>

  <div class="card">
    <h2>添加节点（粘贴分享链接）</h2>
    <textarea id="paste" placeholder="每行粘一条，支持 vless / vmess / trojan / ss / hysteria2 / tuic / socks 等&#10;例如：vless://uuid@1.2.3.4:443?security=reality&sni=...#名字"></textarea>
    <div style="margin-top:10px">
      <button class="primary" onclick="pasteAdd()">解析并添加</button>
      <span class="msg" id="pasteMsg" style="display:inline-block;margin-left:10px"></span>
    </div>
  </div>

  <div class="card">
    <h2>节点列表<span class="hint" id="nodeCount" style="margin-left:8px"></span></h2>
    <div style="overflow-x:auto">
      <table>
        <thead><tr>
          <th style="width:42px">#</th><th style="min-width:150px">名称</th><th>协议</th><th>地址</th><th>端口</th><th>启用</th><th>操作</th>
        </tr></thead>
        <tbody id="nodes"></tbody>
      </table>
    </div>
    <div style="margin-top:12px">
      <button class="primary" onclick="saveNodes()">保存节点</button>
      <button onclick="copyNodes()" style="margin-left:8px">复制节点数据</button>
      <span class="msg" id="nodeMsg" style="display:inline-block;margin-left:10px"></span>
    </div>
    <div class="hint">名称可直接改；地址/端口来自链接本身，要改请点「改链接」重贴一条。「复制节点数据」导出 JSON，可直接粘回上方「添加节点」框导入。</div>
  </div>

  <div class="card">
    <h2>访问控制</h2>
    <div class="row">
      <div>
        <label>后台路径（打开后台的地址）</label>
        <input type="text" id="setAdmin" placeholder="panel">
      </div>
    </div>
    <div class="row" style="margin-top:12px">
      <div>
        <label>订阅路径（URL 中的随机段）</label>
        <input type="text" id="setPath">
      </div>
      <div>
        <label>访问口令（?k=）</label>
        <input type="text" id="setToken">
      </div>
      <div style="flex:0 0 auto"><button onclick="saveSettings()">保存</button></div>
    </div>
    <div class="hint">改后台路径后会自动跳到新地址，旧地址立即失效。订阅路径和访问口令一改，旧订阅链接立即失效；要换随机值用顶部「重新生成路径与口令」。</div>
    <div class="row" style="margin-top:14px">
      <div>
        <label>User-Agent 校验</label>
        <div><input type="checkbox" id="setUaCheck"> <span style="font-size:12px;color:#8b93a7">开启后仅客户端 UA 可拉取</span></div>
      </div>
    </div>
    <div class="row" style="margin-top:10px">
      <div>
        <label>UA 白名单（逗号分隔）</label>
        <input type="text" id="setUaList">
      </div>
    </div>
    <div class="msg" id="setMsg"></div>
  </div>

  <div class="card">
    <h2>修改密码</h2>
    <div class="row">
      <div><label>原密码</label><input type="password" id="oldPass"></div>
      <div><label>新密码（至少 8 位）</label><input type="password" id="newPass"></div>
      <div style="flex:0 0 auto"><button onclick="changePass()">修改</button></div>
    </div>
    <div class="msg" id="passMsg"></div>
  </div>

  <div class="foot">vps-sub · 数据存于 Cloudflare KV</div>
</div>

</div>
<script>
var BASE = location.pathname.replace(/\\/$/, '');
var API = BASE + '/api/';
var TOKEN = localStorage.getItem('vps_sub_token') || '';
var NODES = [];

function api(action, data) {
  return fetch(API + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + TOKEN },
    body: JSON.stringify(data || {})
  }).then(function (r) {
    if (r.status === 401 && action !== 'login') { logout(); return { ok: false, msg: '登录已过期' }; }
    return r.json();
  }).catch(function () { return { ok: false, msg: '网络错误' }; });
}
function el(id) { return document.getElementById(id); }
function setMsg(id, text, ok) {
  var e = el(id); if (!e) return;
  e.textContent = text; e.className = 'msg ' + (ok ? 'ok' : 'err');
  setTimeout(function () { if (e.textContent === text) e.textContent = ''; }, 4500);
}

function doLogin() {
  var pw = el('pw').value;
  if (!pw) return;
  fetch(API + 'login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: pw }) })
    .then(function (r) { return r.json(); })
    .then(function (r) {
      if (r.ok) { TOKEN = r.token; localStorage.setItem('vps_sub_token', TOKEN); load(); }
      else { setMsg('loginMsg', r.msg || '登录失败', false); }
    })
    .catch(function () { setMsg('loginMsg', '网络错误', false); });
}

function logout() {
  TOKEN = '';
  NODES = [];
  localStorage.removeItem('vps_sub_token');
  el('main').className = 'hide';
  el('loginCard').className = 'card';
  el('pw').value = '';
  el('loginMsg').textContent = '';
  el('nodes').innerHTML = '';
}

function load() {
  api('data', {}).then(function (r) {
    if (!r.ok) {
      el('loginCard').className = 'card';
      el('main').className = 'hide';
      return;
    }
    el('loginCard').className = 'hide';
    el('main').className = '';
    el('subUrl').textContent = location.origin + '/' + r.config.path + '/sub.txt?k=' + r.config.token;
    el('setAdmin').value = r.config.adminPath;
    el('setPath').value = r.config.path;
    el('setToken').value = r.config.token;
    el('setUaCheck').checked = !!r.config.uaCheck;
    el('setUaList').value = (r.config.uaList || []).join(', ');
    NODES = r.nodes || [];
    renderNodes();
  });
}

function renderNodes() {
  var tb = el('nodes');
  tb.innerHTML = '';
  NODES.forEach(function (n, i) { tb.appendChild(rowNode(n, i)); });
  el('nodeCount').textContent = '共 ' + NODES.length + ' 条';
  if (!NODES.length) {
    var tr = document.createElement('tr');
    var td = document.createElement('td');
    td.colSpan = 7;
    td.style.color = '#6b7385';
    td.style.textAlign = 'center';
    td.textContent = '还没有节点，粘贴链接添加';
    tr.appendChild(td);
    tb.appendChild(tr);
  }
}

function rowNode(n, i) {
  var tr = document.createElement('tr');

  var tdNo = document.createElement('td');
  tdNo.className = 'mono';
  tdNo.style.color = '#6b7385';
  tdNo.textContent = i + 1;
  tr.appendChild(tdNo);

  var tdName = document.createElement('td');
  var inp = document.createElement('input');
  inp.type = 'text';
  inp.value = n.name || '';
  inp.oninput = function () { NODES[i].name = inp.value; };
  tdName.appendChild(inp);
  tr.appendChild(tdName);

  var tdType = document.createElement('td');
  var tag = document.createElement('span');
  tag.className = 'tag' + (n.enabled === false ? ' off' : '');
  tag.textContent = n.type || '?';
  tdType.appendChild(tag);
  tr.appendChild(tdType);

  var tdAddr = document.createElement('td');
  tdAddr.className = 'mono';
  tdAddr.textContent = n.address || '-';
  tr.appendChild(tdAddr);

  var tdPort = document.createElement('td');
  tdPort.className = 'mono';
  tdPort.textContent = n.port || '-';
  tr.appendChild(tdPort);

  var tdEn = document.createElement('td');
  var cb = document.createElement('input');
  cb.type = 'checkbox';
  cb.checked = n.enabled !== false;
  cb.onchange = function () { NODES[i].enabled = cb.checked; tag.className = 'tag' + (cb.checked ? '' : ' off'); };
  tdEn.appendChild(cb);
  tr.appendChild(tdEn);

  var tdOp = document.createElement('td');
  tdOp.style.whiteSpace = 'nowrap';
  var bEdit = document.createElement('button');
  bEdit.className = 'mini';
  bEdit.textContent = '改链接';
  bEdit.onclick = function () { editRaw(i); };
  var bDel = document.createElement('button');
  bDel.className = 'mini danger';
  bDel.textContent = '删除';
  bDel.style.marginLeft = '6px';
  bDel.onclick = function () { NODES.splice(i, 1); renderNodes(); setMsg('nodeMsg', '已删除，记得点保存', true); };
  tdOp.appendChild(bEdit);
  tdOp.appendChild(bDel);
  tr.appendChild(tdOp);

  return tr;
}

function pasteAdd() {
  var t = el('paste').value;
  if (!t.trim()) return;
  var first = t.trim().charAt(0);
  if (first === '[' || first === '{') { addNodesJson(t); return; }
  api('parse', { text: t }).then(function (r) {
    if (!r.ok) { setMsg('pasteMsg', r.msg || '解析失败', false); return; }
    if (!r.nodes.length) { setMsg('pasteMsg', '没有识别到有效链接', false); return; }
    NODES = r.nodes.concat(NODES);
    renderNodes();
    el('paste').value = '';
    var extra = (r.failed && r.failed.length) ? ('，' + r.failed.length + ' 行无法识别') : '';
    setMsg('pasteMsg', '解析成功 ' + r.nodes.length + ' 条' + extra + '，记得点保存', true);
  });
}

function addNodesJson(text) {
  var arr;
  try { arr = JSON.parse(text); } catch (e) {
    setMsg('pasteMsg', 'JSON 格式有误：' + e.message, false);
    return;
  }
  if (!Array.isArray(arr)) arr = [arr];
  var ok = [];
  for (var i = 0; i < arr.length; i++) {
    var n = arr[i];
    if (!n || typeof n !== 'object') continue;
    if (!n.raw && !n.address) continue;
    ok.push({
      name: n.name || '未命名',
      type: n.type || 'unknown',
      raw: n.raw || '',
      address: n.address || '',
      port: n.port || 0,
      enabled: n.enabled !== false
    });
  }
  if (!ok.length) {
    setMsg('pasteMsg', 'JSON 里没有可用节点（每条至少要有 raw 或 address）', false);
    return;
  }
  NODES = ok.concat(NODES);
  renderNodes();
  el('paste').value = '';
  var skipped = arr.length - ok.length;
  setMsg('pasteMsg', '导入 ' + ok.length + ' 条' + (skipped ? ('，跳过 ' + skipped + ' 条不完整数据') : '') + '，记得点保存', true);
}

function editRaw(i) {
  var cur = NODES[i].raw || '';
  var v = prompt('编辑该节点的分享链接：', cur);
  if (v === null) return;
  v = v.trim();
  if (!v) return;
  api('parse', { text: v }).then(function (r) {
    if (r.ok && r.nodes.length) {
      var n = r.nodes[0];
      n.name = NODES[i].name || n.name;
      n.enabled = NODES[i].enabled !== false;
      NODES[i] = n;
      renderNodes();
      setMsg('nodeMsg', '链接已更新，记得点保存', true);
    } else {
      setMsg('nodeMsg', '链接解析失败，请检查格式', false);
    }
  });
}

function saveNodes() {
  api('nodes', { nodes: NODES }).then(function (r) {
    setMsg('nodeMsg', r.ok ? ('已保存 ' + r.count + ' 个节点') : (r.msg || '保存失败'), r.ok);
  });
}

function saveSettings() {
  var newAdmin = el('setAdmin').value.trim();
  if (!newAdmin) { setMsg('setMsg', '后台路径不能为空', false); return; }
  var curAdmin = location.pathname.split('/').filter(function (x) { return x; }).pop() || '';
  api('settings', {
    adminPath: newAdmin,
    path: el('setPath').value.trim(),
    token: el('setToken').value.trim(),
    uaCheck: el('setUaCheck').checked,
    uaList: el('setUaList').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean)
  }).then(function (r) {
    if (!r.ok) { setMsg('setMsg', r.msg || '保存失败', false); return; }
    var np = (r.config && r.config.adminPath) || newAdmin;
    if (np !== curAdmin) {
      setMsg('setMsg', '后台地址已改为 /' + np + '，正在跳转…', true);
      setTimeout(function () { location.href = '/' + np; }, 1200);
    } else {
      setMsg('setMsg', '已保存，订阅链接已更新', true);
      load();
    }
  });
}

function changePass() {
  api('password', { oldPass: el('oldPass').value, newPass: el('newPass').value }).then(function (r) {
    if (r.ok) { setMsg('passMsg', '密码已修改', true); el('oldPass').value = ''; el('newPass').value = ''; }
    else setMsg('passMsg', r.msg || '修改失败', false);
  });
}

function rotate() {
  if (!confirm('将重新生成订阅路径和口令，旧链接立即失效，客户端需重新添加。确定？')) return;
  api('rotate', {}).then(function (r) {
    if (r.ok) { setMsg('subMsg', '已重新生成，请复制新链接', true); load(); }
    else setMsg('subMsg', '操作失败', false);
  });
}

function copyText(t, msgId, okText) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(t).then(
      function () { setMsg(msgId, okText, true); },
      function () { fallbackCopy(t, msgId, okText); });
  } else fallbackCopy(t, msgId, okText);
}
function fallbackCopy(t, msgId, okText) {
  var ta = document.createElement('textarea');
  ta.value = t; document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); setMsg(msgId, okText, true); }
  catch (e) { setMsg(msgId, '复制失败，请手动选择', false); }
  document.body.removeChild(ta);
}
function copySub() {
  var t = el('subUrl').textContent;
  if (!t || t === '—') return;
  copyText(t, 'subMsg', '已复制');
}
function copyNodes() {
  if (!NODES.length) { setMsg('nodeMsg', '还没有节点', false); return; }
  copyText(JSON.stringify(NODES, null, 2), 'nodeMsg',
    '已复制 ' + NODES.length + ' 条节点数据，可直接粘回「添加节点」框');
}

el('pw').addEventListener('keydown', function (e) { if (e.key === 'Enter') doLogin(); });
load();
</script>
</body>
</html>`;
