# DSH Web Share Gate

给 [DeepSeek Harness](https://github.com/deepseek-ai) 桌面端加一个「网页分享入口」的插件：在本机另开一个端口，把 DSH 的 Web 界面用**用户名 + 密码**保护后转发出去，并对界面做裁剪——访客只能聊天，看不到文件、终端、插件、设置和账号入口。

每个账号拥有**自己的工作区和对话历史**，互相看不见。

> 个人自用项目，**未授权他人使用**，详见文末[许可](#许可)。

---

## 功能

- **账号登录**：用户名 + 密码，密码用 `scrypt` + 每人独立随机盐，只保存哈希；登录票据是 HMAC 签名的 cookie，改一个字符即失效。
- **一人一个工作区**：登录时自动创建 `<工作区根目录>/<用户名>` 并注册进 DSH；网页端没有「新建工作区」入口。
- **记录隔离**：会话列表按 `cwd` 过滤、搜索结果按工作区归属过滤，别人的会话不会出现在列表里。
- **界面裁剪**：隐藏全局面板、个人主页、插件市场、设置、终端、账号菜单、工作区选择器；权限菜单锁死「完全权限 / 工作区内修改 / 自动审查」等项，并强制切到只读。
- **手机 / 老浏览器适配**：注入脚本为纯 ES5 + 按需 polyfill，低端机自动降低轮询频率、关闭动效与阴影；`/__gate/diag` 可自检浏览器支持情况。
- **穿透友好**：登录走 XHR，失败在原地提示并可点「重试」，不会因为内网穿透隧道抖动而丢掉页面。
- **登录有效期**：`0` = 关掉浏览器就要重新登录（默认），正数 = N 分钟无操作失效；支持「让所有设备退出登录」。

## 安装

1. 把本目录放到 DSH 的插件目录下（例如 `<DSH_HOME>/plugins/web-share-gate`）。
2. 编辑 `cordis.patch.yml`，把示例路径换成你自己的：
   ```yaml
   sharedWorkspace: 'C:\Users\you\Documents\deepseek-harness\default-workspace'
   workspaceRoot:   'C:\Users\you\Documents\deepseek-harness\gate-users'
   ```
3. 重载插件或重启 DSH。
4. 打开「设置 → 网页分享网关」，先添加一个账号，再点「启动」。

## 面板

| 卡片 | 能做什么 |
| --- | --- |
| 网关 | 改端口、启停、复制分享链接、设置登录有效期、让所有设备退出 |
| 用户账号 | 新建 / 改密 / 删除；删除时可选是否连磁盘目录一起删 |
| 保存位置 | 账号文件、登录记录、工作区根目录都可改；插件目录只读 |
| 最近访问 | 最近 40 条代理与登录记录 |

默认存放位置（`%DSH_HOME%` 一般是 `C:\Users\<你>\.dsh`）：

- 账号与密码哈希：`%DSH_HOME%\web-share-gate.json`
- 登录记录：`%DSH_HOME%\web-share-gate-logins.jsonl`
- 每个用户的工作区：`<workspaceRoot>\<用户名>`

## 安全模型（请务必读这一段）

网关是**以 owner 身份**反向代理到 DSH 自己的 Web 服务，也就是说 DSH 认为所有请求都来自你本人。因此：

**已经做的**

- 账号口令、签名票据、登录失败限流（同一 IP 每分钟 10 次）
- 网关自身命名空间（`/web-share-gate/*`、`/__gate/*`）禁止经代理访问，防止访客调用面板接口增删账号
- `/api/file` 只允许读取「本人工作区」和 `%DSH_HOME%\attachments`，其余一律 403（DSH 原生的该接口不限制路径）
- 登录页/自检页带 CSP、`X-Frame-Options: DENY`、`nosniff`、`no-referrer`
- 面板接口只接受 `application/json`，并拒绝带网关中转标记的请求
- 500 只返回 `internal error`，堆栈只进宿主日志

**没有做的**

- **不是 DSH 服务端鉴权**。会话读写、文件读写、终端等能力走 WebSocket 上的 RPC 通道，插件不做方法级拦截。会开 DevTools 的人仍然可以调用界面上被隐藏的 RPC。
- `%DSH_HOME%\attachments` 对所有账号只读共享。

**结论**：只把链接分享给信任的人；如果要暴露到公网，请使用强密码，并尽量在前面加一层 TLS（本插件的 cookie 不带 `Secure`，因为它默认跑在 `http://127.0.0.1`）。

## 兼容性

- 宿主：DSH 自带的 Node（18+）。`server.closeAllConnections` 有存在性判断和超时兜底，旧版本也能正常停止。
- 访客：注入脚本是 ES5，按需补 `fetch` / `Promise` / `closest` 等；缺失关键 API 时会显示「浏览器版本过低」而不是白屏。老内核没有在真机上逐一验证。

## 目录结构

```
index.js           宿主端全部逻辑：HTTP 服务、鉴权、反向代理、HTML 注入、面板 API
client.js          设置面板（React，通过 __ModuleLoader__ 注册）
cordis.patch.yml   插件配置补丁（安装时写入 profile）
locale/            插件元信息文案（中/英）
icon.svg           图标
package.json       包声明
```

## 常见问题

**打开链接显示「页面不存在 / Powered By ChmlFrp」？**
那是内网穿透节点自己的 404 页，说明隧道此刻掉线了，不是密码错误。刷新或点「重试」；持续出现就去隧道面板看连接状态。

**手机打开是空白？**
先访问 `/__gate/diag`，它会逐项显示浏览器对 `Promise`、`fetch`、`Map`、`CSS 变量`、`Flex` 等的支持情况，并给出结论。

**忘了密码？**
在桌面端面板里「改密码」即可，不需要知道旧密码。

## 许可

**不是开源软件。** 版权所有 © 2026 jiangzairan，保留所有权利（All Rights Reserved）。

这是作者写给自己用的插件，公开只是方便自己多设备取用与存档：可以浏览、
在 GitHub 内 fork、clone 下来阅读代码，但**没有授权任何人使用、修改、分发或部署**。
完整条款见 [LICENSE](LICENSE)。

如果以后决定允许别人使用，把 `LICENSE` 换成 MIT 之类的开源许可证即可。
