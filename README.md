# CF 节点订阅系统

部署在 Cloudflare Workers 上的轻量节点订阅分发 + 图形后台。单文件 Worker，数据存 KV，无服务器、无数据库，免费额度足够个人使用。

## 特性

- 订阅链接走「路径 + 口令」双校验，可选 UA 白名单
- 图形后台：节点增删改，订阅路径、访问口令、后台路径、登录密码都能在线改
- 粘贴分享链接自动解析，支持 vless / vmess / trojan / ss / hysteria2 / tuic / socks 等
- 节点数据能一键导出成 JSON，再粘回添加框就完成导入，方便备份和迁移实例
- 节点以「原始分享链接」为准，订阅输出原样转发、只替换备注名，新增协议不用改代码
- 登录失败按 IP 计数，连续 5 次锁 15 分钟
- 忘记密码或忘记后台路径时，用 `deploy.py` 直接从 KV 改回，不需要进后台
- 后台密码可一键随机生成（24 位，四类字符齐全），不用自己想

## 目录

| 文件 | 说明 |
|---|---|
| `worker.js` | Worker 源码，唯一需要部署的代码 |
| `deploy.py` | 部署与运维 CLI，纯标准库，不需要 wrangler |
| `deploy.config.example.json` | 配置模板，复制为 `deploy.config.json` 后填写 |
| `nodes.example.json` | 节点数据格式示例 |
| `deploy.config.json` | 你的真实配置（含账号与 Token，**不入库**） |
| `config.json` | 生成的后台配置（含密码哈希，**不入库**） |
| `nodes.json` | 你的真实节点（**不入库**） |

## 前置

1. 域名已托管在 Cloudflare
2. 一个 API Token
3. 一个 KV Namespace

### 创建 API Token

Cloudflare 控制台 → 右上头像 → My Profile → API Tokens → Create Token → Create Custom Token：

| 类型 | 权限 | 范围 |
|---|---|---|
| Account | Workers Scripts · Edit | 你的账号 |
| Account | Workers KV Storage · Edit | 你的账号 |
| Zone | Workers Routes · Edit | 你的域名（要用 Custom Domain 时） |
| Zone | DNS · Edit | 你的域名（要用 Custom Domain 时） |

Token 只在创建时显示一次，复制保存好。

### 创建 KV Namespace

控制台 → Workers & Pages → KV → Create instance，建好后列表里每行都有一个 **ID** 列，那串 32 位十六进制就是 `kvNamespaceId`。

### 拿到 Account ID

三种办法任选：

1. 控制台首页，右侧栏最下方就有 **Account ID**，点一下复制
2. 看地址栏：`https://dash.cloudflare.com/<这一整段>/...`，中间那段 32 位十六进制就是
3. 装了 wrangler 的话：`npx wrangler whoami`，输出里有 Account ID

⚠️ 别拿成 **Zone ID**：域名概览页右侧也有一串 32 位十六进制，长得一样但用途不同。Account ID 在账号层级，Zone ID 在单个域名层级。

## 配置字段说明

`deploy.config.json` 每个字段：

| 字段 | 必填 | 说明 |
|---|---|---|
| `host` | 是 | 对外访问的域名，如 `sub.example.com`。只用于打印链接和执行 `check`，不参与 Worker 运行 |
| `workerName` | 是 | Worker 脚本名，要和 Cloudflare 上那个一致；首次部署时不存在会自动创建 |
| `accountId` | 是 | 账号 ID，32 位十六进制，见上一节 |
| `kvNamespaceId` | 是 | KV 命名空间 ID，见上一节 |
| `apiToken` | 二选一 | 直接写 Token 明文 |
| `apiTokenFile` | 二选一 | 指向存放 Token 的文件，相对本目录解析；文件里有 `cfut_` 开头的行会自动识别。**推荐用这个**，Token 不落在配置里 |
| `compatibilityDate` | 否 | Workers 运行时兼容日期，不填默认 `2024-11-01`，见下 |

### compatibilityDate 是什么

它不是过期时间，也不是创建时间，而是 **Workers 运行时的行为版本号**。

Cloudflare 会持续调整运行时语义（`fetch`、`crypto`、定时器、`nodejs_compat` 的默认行为等）。为了不让老代码被新行为跑崩，Worker 会按这个日期固定到「那一天的行为」。要升级运行时就是改这个日期再重新部署。

- 格式 `YYYY-MM-DD`
- **不能填未来日期**，填了上传会被拒
- 新建实例按惯例填**部署当天**就行；填过去的日期也不等于过期，只是保持更保守的运行时语义
- 填中间日期会回溯到最近一个真正有行为变更的标记，不是随便哪天都有一套独立行为
- 本项目固定 `2024-11-01`，是因为整套链路在该基线上验证过；只用到 `fetch` / `crypto` / KV，这些在这期间没有破坏性变更，填今天或填 `2024-11-01` 行为一致
- 只影响 Worker 的 JS 运行时语义，跟 KV 数据、订阅链接、节点配置都无关

## 部署

```bash
cp deploy.config.example.json deploy.config.json
# 按上一节填好 host / workerName / accountId / kvNamespaceId，Token 填 apiToken 或 apiTokenFile

python deploy.py init          # 不用写密码，自动生成 24 位强密码并打印
python deploy.py push all
```

`init` 会把随机密码打印一次，记得存进密码管理器。想自己指定密码就加 `--password`；想让后台地址不是默认的 `panel`，就加 `--admin-path 你的路径`。

然后绑定域名：Cloudflare → Workers & Pages → 你的 Worker → Settings → Domains & Routes → Add → Custom Domain，填 `sub.你的域名`（或任意子域）。

打开 `https://你的域名/panel` 登录后台。首次进去先在「访问控制」里把后台路径改成自己好记的。

## 后台使用

登录后所有区块在同一页，从上往下依次是：

### 订阅链接

显示当前订阅链接，点「复制链接」直接拿去客户端用。

「重新生成路径与口令」会把 `path` 和 `token` 一起换新，**旧链接立刻 404**，所有客户端都要重新添加。这是订阅链接泄露时的止血手段，平时别乱点。

### 添加节点

每行粘一条分享链接，点「解析并添加」：

- 支持 vless / vmess / trojan / ss / hysteria2 / tuic / socks，一行一条，可批量
- 新增的排到列表**最上面**
- 解析器只提取地址、端口、备注名用于展示；链接原文整条存进 `raw`，订阅输出时原样转发
- 也接受 **JSON**：直接粘「复制节点数据」导出的内容，或自己写 `[{...}]`，会整体导入，缺 `raw` 和 `address` 的条目自动跳过

### 节点列表

| 位置 | 作用 |
|---|---|
| `#` 列 | 行号，方便对照 |
| 名称 | 直接改，改完要点「保存节点」才生效 |
| 协议 / 地址 / 端口 | 只读，来自链接本身 |
| 启用 | 取消勾选后不进订阅，但数据保留 |
| 改链接 | 弹框重贴一条分享链接替换该节点，备注名和启用状态保留 |
| 删除 | 从列表移除，点保存后生效 |
| 复制节点数据 | 把当前列表导出成 JSON 放剪贴板，用于备份或迁移到另一个实例 |

⚠️ 所有改动先落在页面上，**点「保存节点」才写进 KV**。没保存就刷新等于白改。

### 访问控制

| 项 | 说明 |
|---|---|
| 后台路径 | 打开后台的地址段。改完自动跳新地址，旧地址立即 404 |
| 订阅路径 | 订阅 URL 里的随机段 |
| 访问口令 | `?k=` 后面的值 |
| UA 校验 | 开启后只允许白名单内的客户端 UA 拉取 |
| UA 白名单 | 逗号分隔，按子串匹配 |

订阅路径或口令一改，旧链接立即失效；要一次性换随机值，用顶部「重新生成路径与口令」。

### 修改密码 / 退出登录

- 修改密码要填原密码，新密码至少 8 位
- 右上角「退出登录」清掉本地令牌，回到登录页
- 登录失败按 IP 计数，连续 5 次锁 15 分钟

### 忘记后台路径或密码

不用进后台，用 `deploy.py show` 查地址、`deploy.py reset` 重置密码，见下一节。

## 日常运维

```bash
python deploy.py show              # 查后台地址、订阅链接、节点数
python deploy.py reset             # 忘记密码：随机生成新密码并打印
python deploy.py reset 你的新密码    # 或指定一个
python deploy.py check             # 校验线上订阅是否可用
python deploy.py push worker       # 只更新代码
python deploy.py push kv           # 只更新配置和节点
```

⚠️ KV 写入到全球边缘生效有延迟，实测约 **60 秒**。改完密码别立刻反复试，容易触发失败锁定。

随机密码为 24 位，四类字符各至少一个，字符池去掉了 `0O1lI` 这类形近字符，方便手输和认读。

## 节点数据格式

两种写法，推荐第一种。

**1. raw 模式（推荐）**

把分享链接整条放进 `raw`，`address` / `port` 只用于后台列表展示：

```json
{
  "name": "香港",
  "type": "vless-reality",
  "raw": "vless://uuid@1.2.3.4:443?...#香港",
  "address": "1.2.3.4",
  "port": 443,
  "enabled": true
}
```

订阅输出时原样转发，只把 `#` 后面的名称换成 `name`。加新协议不需要改 Worker。

**2. 字段模式（兼容旧数据）**

逐字段写 `type` / `address` / `port` / `uuid` / `sni` / `pbk` 等，仅支持 `vless-reality`，保留给早期数据。

## 安全提示

- `deploy.config.json`、`config.json`、`nodes.json` 含 Token、密码哈希和节点密钥，**不要提交到任何仓库**
- `config.json` 由 `deploy.py init` 生成，别手改里面的 `passSalt` / `passHash`，改坏了只能 `deploy.py reset` 重来或删掉重建
- 后台路径不是安全边界，真正的保护是强密码 + 失败锁定
- 订阅链接等同于密码；泄露后去后台点「重新生成路径与口令」，旧链接立即失效

## License

MIT
