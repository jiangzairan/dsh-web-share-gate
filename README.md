# DSH Web Share Gate

给 [DeepSeek Harness](https://github.com/deepseek-ai) 桌面端加一个「网页分享入口」的插件：在本机另开一个端口，把 DSH 的 Web 界面用**用户名 + 密码**保护后转发出去，并对界面做裁剪——访客只能聊天，看不到文件、终端、插件、设置和账号入口。

每个账号拥有**自己的工作区和对话历史**，互相看不见。

> 可自由使用与修改，**禁止商业用途**（[PolyForm Noncommercial 1.0.0](LICENSE)）。

---

## 功能

- **账号登录**：用户名 + 密码，密码用 `scrypt` + 每人独立随机盐，只保存哈希；登录票据是 HMAC 签名的 cookie，改一个字符即失效。
- **一人一个工作区**：登录时自动创建 `<工作区根目录>/<用户名>` 并注册进 DSH；网页端没有「新建工作区」入口。
- **记录隔离**：会话列表按 `cwd` 过滤、搜索结果按工作区归属过滤，别人的会话不会出现在列表里。
- **界面裁剪**：隐藏全局面板、个人主页、插件市场、设置、终端、账号菜单、工作区选择器；权限菜单锁死「完全权限 / 工作区内修改 / 自动审查」等项，并强制切到只读。
- **工作区锁定**：新建会话时如果出现「选择工作区」，页面会自动选中该账号自己的工作区并收起菜单，访客既不用选也切不走。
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

- 账号口令、签名票据；登录失败按**账号**限流（每分钟 10 次），一个人猜错不会把其他人一起锁在门外
- 用户名同时是工作区目录名：禁止 `.`、`..`、以点开头或结尾，并要求解析后正好是工作区根目录的下一级
- 会话票据绑定当前密码哈希，改密码后该账号的所有旧票据立即失效
- 访客自带的 cookie 若与网关注入的 owner cookie 同名，会被丢弃后再追加 owner 值，无法遮蔽
- 网关自身命名空间（`/web-share-gate/*`、`/__gate/*`）禁止经代理访问，防止访客调用面板接口增删账号
- `/api/file` 只允许读取「本人工作区」和 `%DSH_HOME%\attachments`，其余一律 403；路径会先解码归一化，`/api/%66ile`、`//api/file` 这类变体同样拦下
- 只接受 origin-form 请求目标：绝对形式（`GET http://x/`）和 `//host/path` 直接 400，避免解析器差异
- 转发前剥掉逐跳头（`connection`、`te`、`transfer-encoding`…）和 `x-forwarded-*`、`forwarded`，访客无法伪造来源地址或连接行为
- 登录页/自检页带 CSP、`X-Frame-Options: DENY`、`nosniff`、`no-referrer`；应用页带 `X-Frame-Options: SAMEORIGIN`，不能被别的站点套框
- 面板接口只接受 `application/json`，并拒绝带网关中转标记的请求
- 500 只返回 `internal error`，堆栈只进宿主日志

**没有做的**

- **不是 DSH 服务端鉴权**。会话读写、文件读写、终端等能力走 WebSocket 上的 RPC 通道，插件不做方法级拦截。会开 DevTools 的人仍然可以调用界面上被隐藏的 RPC。
- `%DSH_HOME%\attachments` 对所有账号只读共享。

**结论**：只把链接分享给信任的人；如果要暴露到公网，请使用强密码，并尽量在前面加一层 TLS（本插件的 cookie 不带 `Secure`，因为它默认跑在 `http://127.0.0.1`）。

## 兼容性

- 宿主：DSH 自带的 Node（18+）。`server.closeAllConnections` 有存在性判断和超时兜底，旧版本也能正常停止。
- DSH 版本：**0.2.x 与 0.3.x 都支持**。0.3.0 把 owner 登录票据从 `connection.authenticatedUrl()` 移到了 Token provider，插件改为通过 `webserver/entry-url` 事件取签名地址，旧接口作为回退保留。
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

[PolyForm Noncommercial License 1.0.0](LICENSE) —— **自由使用、自由修改，但不得商用**。

可以：

- 自己用、学习、研究、改着玩、二次开发、fork 后继续维护；
- 分发原版或修改版（需附带本许可证或它的链接，并保留版权声明）；
- 学校、公益机构、政府机构等非营利性使用。

不可以：

- 出售、收费、做成付费服务 / SaaS / 会员制产品；
- 用在公司生产经营、客户交付、外包项目里；
- 拿它做广告、引流等直接或间接获取商业利益的事。

如果需要商业授权，请联系作者。

两点说明：

1. 这是 **source-available**（源码可见）而不是 OSI 认可的开源许可证——开源许可证不允许限制使用领域。所以 GitHub 不会给这个仓库打 MIT 之类的标签，这是正常的。
2. 分发修改版时请保留 `LICENSE` 以及其中的 `Required Notice` 行（这是该许可证的要求）。

