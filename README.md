<div align="center">

# ☁️ Cloud Authenticator

**跑在 Cloudflare Workers 上的 TOTP 双因素验证器**
零服务器 · 数据存 R2 · 自动备份 / 恢复 / 扫码录入

[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)
[![Storage](https://img.shields.io/badge/Storage-R2-2563eb?logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/r2/)
[![Crypto](https://img.shields.io/badge/Password-PBKDF2--SHA256-10b981)](#-安全加固)
[![PWA](https://img.shields.io/badge/PWA-Ready-8b5cf6)](#-功能一览)

个人版 / 多人版，**二选一部署** · 只依赖一个名为 `DB` 的 R2 绑定

</div>

---

## 📑 目录

- [两个版本](#-两个版本)
- [快速部署](#-快速部署)
- [设置中心](#-设置中心)
- [人机验证 (Turnstile)](#-人机验证-turnstile)
- [安全加固](#-安全加固)
- [功能一览](#-功能一览)
- [常见问题](#-常见问题)
- [目录结构](#-目录结构)

---

## 🧩 两个版本

| | 个人版 | 多人版 |
| --- | --- | --- |
| 入口文件 | `workers.js` | `Multiplayer.js` |
| 配置文件 | `wrangler.jsonc` | `wrangler.multiplayer.jsonc` |
| Worker 名称 | `auth-store-personal` | `auth-store-multiplayer` |
| 账号模型 | 单账号，首次打开引导设置用户名 + 主密码 | 开放注册、多用户数据隔离、密保找回 |
| 管理员 | 即你自己 | 首位注册者自动成为管理员，可转移 |
| 人机验证入口 | ⚙️ → 安全 | ⚙️ → 安全（仅管理员） |

> 两个版本的 `name` 不同 → 自动创建的是**两套独立 R2**，数据天然隔离，可以同时部署互不影响。

---

## 🚀 快速部署

### 方式一：Dashboard 连接 GitHub（推荐）

无需手工建 R2 桶，也无需手工配置绑定。

**第 0 步 · 先开通 R2**（最常见的失败原因）

> ⚠️ 首次使用 R2 的账号，先进入 Cloudflare Dashboard → **R2**，点一次同意条款 / 开通。
> 没开通的话，自动创建 bucket 会直接失败。

**第 1 步 · 推送代码到 GitHub**

```bash
git init && git add . && git commit -m "init"
git remote add origin <你的仓库地址>
git push -u origin main
```

**第 2 步 · 创建 Worker 并连接仓库**

进入 **Workers & Pages → Create Application → Connect to Git**，选择仓库后填写：

| 配置项 | 个人版 | 多人版 |
| --- | --- | --- |
| Project name | `auth-store-personal` | `auth-store-multiplayer` |
| Build command | `npm install` | `npm install` |
| Deploy command | `npx wrangler deploy` | `npx wrangler deploy -c wrangler.multiplayer.jsonc` |

> **Project name 必须与配置文件里的 `name` 完全一致**，自动创建的资源才会按预期命名。

**第 3 步 · Deploy**

构建日志会出现自动创建 R2 的提示。完成后进入 Worker → **Settings → Bindings**，可见名为 `DB` 的 R2 绑定已就绪。

**第 4 步 · 打开页面**

访问 `https://<worker-name>.<你的子域>.workers.dev`：

- 个人版：首次打开引导设置用户名 + 主密码；
- 多人版：进入 `/register` 注册，可用安全问题在 `/forgot-password` 找回密码。

<details>
<summary>💡 为什么不用手工建桶？（Automatic Provisioning 原理）</summary>

配置里 R2 绑定故意**不写 `bucket_name`**：

```jsonc
"r2_buckets": [{ "binding": "DB" }]   // ⚠️ 不写 bucket_name 才会自动创建
```

`wrangler deploy` 时会自动创建以 `name` 为前缀的 R2 桶，并绑定到 `env.DB`。
**一旦手动补上 `"bucket_name": "xxx"`，自动供给就失效**，变成必须提前手工建桶。

</details>

### 方式二：本地 wrangler CLI

```bash
npm install

# 个人版
npm run dev                  # 本地开发（R2 落在 .wrangler/，不碰线上）
npm run deploy

# 多人版
npm run dev:multiplayer
npm run deploy:multiplayer
```

本地环境变量：在项目根目录新建 `.dev.vars` 并填入变量（不要提交到 Git）。
线上密钥：`npx wrangler secret put <变量名>`。

> ⚠️ **两种方式不要混用**：Dashboard 部署自动创建的 R2 资源 ID 不会写回仓库。
> 若之后改用本地 `wrangler deploy`，先从 Dashboard → Settings → Bindings 复制实际 bucket 名称填进配置，
> 否则 wrangler 会**再创建一套新桶**，看起来就像「线上数据丢了」（其实还在旧桶里）。

---

## ⚙️ 设置中心

右上角 ⚙️ 打开设置，按用途分为若干分组卡片，危险项单独标红：

| 分组 | 内容 |
| --- | --- |
| 👤 **账户** | 用户卡片与角色徽章（多人版：管理员 / 普通用户）、退出登录 |
| 🎨 **外观** | 跟随系统 / 浅色 / 深色，与头部主题按钮共用同一份偏好 |
| 💾 **数据与备份** | 下载当前数据、备份历史、恢复中心（覆盖前有明确提示） |
| 🛡️ **安全** | 人机验证 (Turnstile)，副标题实时显示启用状态；多人版普通用户只读 |
| 👑 **系统管理**（仅多人版管理员） | 转移管理员（标红 + 二次确认，不可逆） |

- `Esc` 逐层返回：子页面 → 设置页 → 关闭；
- 弹窗最大高度 `88vh`，超出内部滚动，适配小屏。

---

## 🛡️ 人机验证 (Turnstile)

密钥直接存在 R2，**部署后完全不用碰 Cloudflare 控制台**。

```
应用内设置（R2 的 sys/settings.json）
        ↓ 为空时回退
环境变量（TURNSTILE_SITE_KEY / TURNSTILE_SECRET_KEY）
        ↓ 也为空
自动关闭 —— 登录/注册页不显示验证码，不报错
```

**启用规则：两个密钥都填了才算启用。** 没有单独的 `enabled` 开关字段，避免出现「开关开着但密钥为空」的矛盾态。

| 项目 | 说明 |
| --- | --- |
| 权限 | 个人版：登录后可改；多人版：**仅管理员**，非管理员调接口返回 403 |
| Secret 回显 | 永不回显，只返回掩码（如 `0xSECR••••••••tKEY`） |
| 修改语义 | 留空 = 不修改；点「清空密钥」并二次确认 = 清空 |
| 成对校验 | 只填一半直接返回 400，避免「以为配好了、实际验证码永远过不去」 |
| 生效时机 | 密钥由服务端渲染进登录页，**下次打开登录页生效** |

**转移管理员（多人版）**：⚙️ → 系统管理 → 👑 转移管理员，输入一个**已注册**用户名即可（`POST /settings/admin`）。

- 转移后原管理员**立即失去权限，不可逆**；目标用户不存在返回 404，避免指向悬空账号；
- 若 `sys/admin` 指向的用户已被删除，直接在 R2 里编辑 `sys/admin` 的 `username` 为有效用户即可恢复。

> ⚠️ **取舍须知**：Cloudflare 环境变量 Secret 是**加密存储**，而 R2 里存的值**不是**。
> 放进 R2 换来「不用碰控制台」，代价是能读到该桶的人能看到明文 Secret。
> 更看重静态加密？把两个环境变量配上，并在应用内清空密钥即可切回原方案。

---

## 🔐 安全加固

个人版与多人版**开箱即用、无需额外配置**。

| 措施 | 说明 |
| --- | --- |
| 🔑 **密码哈希** | PBKDF2-SHA256 迭代派生（默认 `50000` 次，格式 `pbkdf2$迭代$盐$哈希`）；旧的单轮 SHA-256 与明文密码仍可登录，并在下次登录成功后自动升级 |
| 🧂 **可选 Pepper** | 配置 `PBKDF2_PEPPER` 后先做 `HMAC-SHA256(pepper, password)` 再进 PBKDF2；即使 R2 全量导出，没有 Pepper 也无法离线爆破 |
| 🍪 **会话令牌** | 32 字节随机十六进制（256 位），`HttpOnly; Secure; SameSite=Lax`，30 天有效；个人版最多 5 台设备，多人版登出即删服务端会话 |
| 🚧 **安全响应头** | CSP、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy: same-origin`、HSTS、`Permissions-Policy`、`X-Robots-Tag: noindex` |
| 🛡️ **CSRF 纵深防御** | 所有 POST 做同源校验：`Origin` → 回退 `Referer` → 放行（真正防线是 `SameSite=Lax` Cookie） |
| 👤 **用户名白名单** | 多人版只允许 `[a-z0-9._@+-]`、字母/数字开头、3-64 位，修掉 R2 key 前缀越权（`a` 命中 `a/b` 的备份） |
| 📥 **下载与恢复** | 文件名白名单清洗防响应头注入；恢复限 `backups/` 下对象、上传 ≤ 2MB、校验 `accounts` 为数组 |
| ⏱️ **恒定时间比较** | 哈希比对不用 `===`，消除时序侧信道 |

> ⚠️ **`Referrer-Policy` 用 `same-origin` 而非 `no-referrer`**：`Origin` 头由 referrer policy 派生，设成 `no-referrer` 会让同源 POST 的 `Origin` 变成字面量 `null`，把正常提交全部误杀（403）。
>
> ⚠️ **Pepper 务必长期保管**：它只存在环境变量里 —— 这正是它的价值，但也意味着**丢失 Pepper = 所有人无法登录**。启用后立即备份到密码管理器。

<details>
<summary>进阶：迭代次数与 Workers CPU 上限</summary>

`PBKDF2_ITERATIONS` 位于两个入口文件顶部，默认 `50000`。Workers 免费版单请求 CPU 上限 10ms，实测 50000 次约 6-8ms；付费版（CPU 50ms）可提到 `100000+`。

</details>

---

## ✨ 功能一览

| 功能 | 说明 |
| --- | --- |
| 🔢 **TOTP 验证码** | 浏览器端 `crypto.subtle` 生成，30 秒步长，进度条按剩余时间变色，点击复制 |
| 🗂️ **自动备份** | 每次增删账户前自动写入 `backups/`，最多保留 20 份，超出自动清理最旧 |
| ♻️ **灾难恢复** | 从本地 JSON 上传，或从云端备份列表回滚覆盖 |
| 📷 **扫码录入** | 弹窗内调用摄像头识别 `otpauth://` 二维码，自动填入服务商与密钥 |
| 📱 **PWA** | 可添加到主屏幕；Service Worker 白名单缓存静态资源，**不缓存 HTML 与数据接口** |
| 🎨 **双主题** | 浅色 / 深色 / 跟随系统，深浅配色均用 CSS 变量 |

---

## ❓ 常见问题

<details>
<summary><b>「从云端回滚」显示「加载失败」？</b>（已修复）</summary>

旧版有两类原因都会表现为同一句无信息量的「加载失败」：接口请求被返回登录页 HTML（200），或服务端异常返回 Cloudflare 500 错误页（同为 HTML），前端 `res.json()` 解析失败。

现在的行为：

- 服务端：接口未登录返回 **401 JSON**，异常返回 `{"error":"list_failed","message":"..."}` 的 500 JSON；`/backup` 未登录 302 到登录页；
- 前端：先看状态码再解析，分别提示「登录已过期 / 没有权限 / 服务端错误：具体原因 / 返回了非 JSON 内容」，并提供**重试**按钮；
- 备份列表改为 DOM 构建，消除文件名带来的 XSS 面；时间解析失败时退回显示原始文件名。

> 从旧版本升级后请**强制刷新一次**（`PWA_VERSION` 已升至 `v1.1.3`，新 SW 激活会删除旧缓存）。
> 仍失败时：开发者工具 → Network → 看 `backups/list` 的状态码与 Response 即可定位。

</details>

<details>
<summary><b>备份列表出现空白条目，点「恢复」就失败？</b>（已修复）</summary>

R2 控制台「新建文件夹」会写入 key 以 `/` 结尾的 0 字节占位对象，`list()` 会把它一并返回。

- 服务端 `/backups/list` 只返回备份目录下的直接子文件，排除 0 字节对象；
- 前端再过滤一次，全部被过滤时显示「暂无历史备份」；
- `/restore` 遇到占位符或空文件会提示「该条目不是备份文件」/「该备份文件为空，无法恢复」。

已有的占位对象只会被忽略，**不需要手动删除**。

</details>

<details>
<summary><b>忘记主密码 / 密保答案？</b></summary>

- 个人版：无自助找回。在 R2 中把 `auth_data.json` 的 `password` 改成新密码明文，下次登录成功后会自动升级为 PBKDF2 哈希；建议同时清空 `sessions`，让其他设备重新登录。
- 多人版：用 `/forgot-password` 密保问题重置；若密保也丢失，在 R2 中把 `usr/<用户名>` 的 `password` 改成明文新密码即可，登录后自动重新哈希。

</details>

<details>
<summary><b>升级后要不要清缓存？</b></summary>

页面 HTML 不经过 Service Worker 缓存，通常刷新即可。若看到旧界面，强制刷新一次或清除站点缓存。

</details>

---

## 📁 目录结构

```
.
├── workers.js                  # 个人版入口（单账号）
├── Multiplayer.js              # 多人版入口（多用户 + 管理员）
├── wrangler.jsonc              # 个人版配置（R2 自动创建 + 自动绑定）
├── wrangler.multiplayer.jsonc  # 多人版配置
└── package.json                # dev / deploy / check 脚本
```

<div align="center">

**Cloud Authenticator** · 用 Cloudflare Workers + R2 把验证码握在自己手里

</div>
