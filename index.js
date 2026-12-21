/**
 * Web Share Gate — Host half (passcode-protected full proxy).
 *
 * Publishes a second HTTP endpoint on a configurable local port that proxies to
 * this process's own DSH web server (HTTP and WebSocket). The main server's
 * signed browser credential is minted in-process through
 * `connection.authenticatedUrl`, so the visitor only ever sees the gate
 * passcode. The visitor page is the real DSH client with a small injected
 * stylesheet/script that trims the UI down to the conversation surface.
 */
import { createServer, request as httpRequest } from 'node:http'
import { connect } from 'node:net'
import { timingSafeEqual, scryptSync, randomBytes, createHmac } from 'node:crypto'
import { readFileSync, writeFileSync, appendFileSync, mkdirSync, existsSync, statSync } from 'node:fs'
import { mkdir as makeDirectory, rm as removePath } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join, resolve as resolvePath } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'

export const name = 'web-share-gate'

export const inject = ['connection', 'webServer', 'agents', 'workspaceRegistry']

const DEFAULT_PORT = 25567
const GATE_PREFIX = '/__gate'
const PASSCODE_COOKIE = 'dsh_gate_passcode'
const SESSION_COOKIE = 'dsh_gate_session'
const LOGIN_LOG_NAME = 'web-share-gate-logins.jsonl'
const PANEL_PATH = '/web-share-gate/api'
const UPSTREAM_HOST = '127.0.0.1'
const COOKIE_MAX_AGE = 60 * 60 * 24 * 30
/**
 * Account sessions are *not* long-lived by default. `sessionMinutes === 0`
 * means "session cookie": the browser drops it when it closes, so every new
 * visit starts at the login page. Any positive value turns the cookie into a
 * sliding window of that many idle minutes. The token itself always carries an
 * absolute expiry; SESSION_FALLBACK_MS is the ceiling used when no minutes are
 * configured (it only bounds a cookie that is still open).
 */
const SESSION_FALLBACK_MS = 12 * 60 * 60 * 1000
const SESSION_MINUTES_MAX = 60 * 24 * 30
const USERNAME_PATTERN = /^[A-Za-z0-9_\u4e00-\u9fa5.-]{1,20}$/

/**
 * A user name doubles as a directory name under the workspace root, so the
 * pattern alone is not enough: `.` and `..` match it, and Windows silently
 * strips a trailing dot (two accounts would share one folder). Keep names to
 * something that can only ever be one plain child directory.
 */
function isSafeUserName(name) {
  const value = String(name ?? '')
  if (!USERNAME_PATTERN.test(value)) return false
  if (value === '.' || value === '..') return false
  if (value.endsWith('.')) return false
  if (value.startsWith('.')) return false
  return true
}
const PLUGIN_DIR = dirname(fileURLToPath(import.meta.url))
const PASSWORD_MIN = 4
const LOGIN_WINDOW_MS = 60_000
const LOGIN_FAILURE_LIMIT = 10

function isLoopback(value) {
  return value === '::1' || /^127\./.test(value)
}

function isAbsolutePath(value) {
  return /^[a-zA-Z]:[\\/]/.test(String(value)) || String(value).startsWith('\\\\')
}

function makeSalt() {
  return randomBytes(16).toString('hex')
}

function hashPassword(password, salt) {
  return scryptSync(String(password), Buffer.from(String(salt), 'hex'), 64).toString('hex')
}

function normalizeName(value) {
  return String(value ?? '').trim()
}

function cleanPathKey(value) {
  return String(value ?? '').replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()
}

/** Resolve a workspace path without importing node:path's full surface. */
function absolutePath(value) {
  const input = String(value)
  if (/^[a-zA-Z]:[\\/]/.test(input) || input.startsWith('\\\\')) return input.replace(/[\\/]+$/, '')
  return input
}

function normalize(value) {
  return String(value ?? '').replace(/[\\/]+/g, '/').replace(/\/+$/, '').toLowerCase()
}

function readBody(req, limit) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = []
    let size = 0
    req.on('data', (chunk) => {
      size += chunk.byteLength
      if (size > limit) {
        rejectPromise(new Error('request body too large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolvePromise(Buffer.concat(chunks)))
    req.on('error', rejectPromise)
  })
}

function parseCookies(header) {
  const out = {}
  if (typeof header !== 'string') return out
  for (const part of header.split(';')) {
    const index = part.indexOf('=')
    if (index < 0) continue
    out[part.slice(0, index).trim()] = part.slice(index + 1).trim()
  }
  return out
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function safeEqual(left, right) {
  const a = Buffer.from(String(left))
  const b = Buffer.from(String(right))
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]
  ))
}

function sanitizeNext(value) {
  if (typeof value !== 'string') return '/'
  // Browsers strip TAB/CR/LF while parsing a URL, so "/\t/evil.com" would reach
  // the wire as "//evil.com" — a protocol-relative redirect off the gate.
  if (/[\u0000-\u0020\u007f]/.test(value)) return '/'
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/'
  return value
}

/**
 * Paths owned by the gate itself. They must never be proxied: the gate forwards
 * the *owner* credential, so a visitor who reaches `/web-share-gate/api` through
 * the proxy would act as the owner (add accounts, read every stored path, stop
 * the service). Compared after repeated decoding so `%2f`, `%2e%2e` and mixed
 * case cannot sneak past.
 */
function isInternalPath(pathname) {
  let value = String(pathname ?? '/')
  for (let round = 0; round < 3; round += 1) {
    let decoded
    try {
      decoded = decodeURIComponent(value)
    } catch {
      break
    }
    if (decoded === value) break
    value = decoded
  }
  const normalized = value.replace(/\\/g, '/').toLowerCase()
  if (normalized.startsWith('/__gate')) return true
  return normalized.split('/').some((segment) => segment === 'web-share-gate')
}

/**
 * Path as a router would most plausibly read it: decoded, lower-cased, duplicate
 * slashes collapsed, trailing slash dropped. Route checks that compare a literal
 * string use this so `/api/%66ile` or `//api/file/` cannot slip past them.
 */
function canonicalPath(pathname) {
  let value = String(pathname ?? '/')
  for (let round = 0; round < 3; round += 1) {
    let decoded
    try {
      decoded = decodeURIComponent(value)
    } catch {
      break
    }
    if (decoded === value) break
    value = decoded
  }
  const normalized = value
    .replace(/\\/g, '/')
    .replace(/\/{2,}/g, '/')
    .replace(/\/+$/, '')
    .toLowerCase()
  return normalized || '/'
}

/** JSON that is safe to paste into an inline `<script>`. */
function jsLiteral(value) {
  return JSON.stringify(value ?? '')
    .replace(/</g, '\\u003c')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029')
}

/**
 * Headers for the gate's own screens. They are same-origin documents with inline
 * styles and no external resources, so a strict policy costs nothing and blocks
 * clickjacking plus any markup that might slip through an escape bug.
 */
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  // `script-src`/`connect-src` exist for the inline submitter on the login page
  // (see LOGIN_JS); everything else stays shut.
  'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
}
/** Same, but the self-test page runs its own inline script. */
const DIAG_HEADERS = {
  ...PAGE_HEADERS,
  'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'",
}

/**
 * Self-test page for phones. Shows what the visiting browser actually supports
 * so "白屏" can be diagnosed without a desktop remote debugger.
 */
function diagPage() {
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>浏览器自检</title>
<style>
body{margin:0;padding:16px 14px 40px;background:#151517;color:#e8e8ea;font:14px/1.6 -apple-system,system-ui,"Microsoft YaHei",sans-serif;-webkit-text-size-adjust:100%}
h1{margin:0 0 6px;font-size:17px;font-weight:600}
p.hint{margin:0 0 14px;font-size:12px;line-height:1.5;color:#9a9aa2}
table{width:100%;border-collapse:collapse;font-size:13px}
td{padding:7px 6px;border-bottom:1px solid #2c2c30;vertical-align:top;word-break:break-all}
td.k{width:42%;color:#9a9aa2}
.ok{color:#5fd08a}
.bad{color:#ff6b6b}
.verdict{margin-top:16px;padding:12px;border-radius:10px;border:1px solid #303034;background:#1c1c1f;font-size:13px}
</style></head><body>
<h1>浏览器自检</h1>
<p class="hint">本页运行在你的手机上，用来判断分享页能否正常打开。把结果截图即可定位问题。</p>
<table><tbody id="rows"></tbody></table>
<div class="verdict" id="verdict">检测中…</div>
<script>
(function () {
  var rows = document.getElementById('rows')
  function add (key, value, ok) {
    var tr = document.createElement('tr')
    var a = document.createElement('td')
    a.className = 'k'
    a.appendChild(document.createTextNode(key))
    var b = document.createElement('td')
    if (ok !== undefined) b.className = ok ? 'ok' : 'bad'
    b.appendChild(document.createTextNode(value))
    tr.appendChild(a)
    tr.appendChild(b)
    rows.appendChild(tr)
  }
  function has (name) { return typeof window[name] !== 'undefined' }
  var ua = navigator.userAgent || ''
  add('User-Agent', ua)
  add('屏幕', (screen.width || 0) + ' x ' + (screen.height || 0) + ' @' + (window.devicePixelRatio || 1) + 'x')
  add('视口', (window.innerWidth || 0) + ' x ' + (window.innerHeight || 0))
  add('触摸', ('ontouchstart' in window) ? '支持' : '不支持', 'ontouchstart' in window)
  var tests = [
    ['Promise', has('Promise')],
    ['fetch', has('fetch')],
    ['Map / Set', has('Map') && has('Set')],
    ['Symbol', has('Symbol')],
    ['Proxy', has('Proxy')],
    ['requestAnimationFrame', has('requestAnimationFrame')],
    ['WebSocket', has('WebSocket')],
    ['localStorage', (function () { try { localStorage.setItem('a', '1'); localStorage.removeItem('a'); return true } catch (e) { return false } })()],
    ['CSS 变量', !!(window.CSS && CSS.supports && CSS.supports('--a', '0'))],
    ['Flexbox', (function () { var d = document.createElement('div'); return !!(d.style && ('flex' in d.style || 'webkitFlex' in d.style)) })()],
    ['Grid', (function () { var d = document.createElement('div'); return !!(d.style && 'grid' in d.style) })()]
  ]
  var critical = true
  for (var i = 0; i < tests.length; i++) {
    var name = tests[i][0]
    var ok = tests[i][1]
    add(name, ok ? '支持' : '缺失', ok)
    if (i < 3 && !ok) critical = false
  }
  var verdict = document.getElementById('verdict')
  verdict.className = 'verdict'
  if (critical) verdict.appendChild(document.createTextNode('核心 API 齐全，分享页应能正常加载。若仍然白屏，请连按两次刷新或换用 Chrome / Edge / Safari 打开。'))
  else verdict.appendChild(document.createTextNode('缺少核心 API（Promise / fetch / Map），分享页无法运行。请升级浏览器后再试。'))
})()
</script>
</body></html>`
}

/**
 * Login page. Deliberately written for very old mobile browsers: table-based
 * centring instead of flex, no min()/clamp()/gap, no CSS variables, 16px input
 * font (stops iOS auto-zoom), tap-highlight removed, viewport locked so the
 * form is not rendered at 980px and zoomed out.
 *
 * @param next - path to return to after login.
 * @param error - message rendered above the fields.
 * @param mode - `users` (account login), `passcode` (legacy single gate), or
 *   `closed` (no account exists yet, nothing to type).
 */
function isTunnelHost(req) {
  const host = String(req.headers?.host ?? '').trim()
  if (!host) return false
  return !/^(127\.0\.0\.1|localhost|\[::1\]|::1)(:\d+)?$/i.test(host)
}

/**
 * Login submitter. Posts the form over XHR instead of letting the browser
 * navigate, so a failed attempt (wrong password, throttled, or the tunnel
 * dropping and answering with its own 404) leaves the page — and everything
 * typed into it — intact. The retry button simply submits again.
 *
 * Deliberately ES5 with no dependencies: this page is also opened by old phone
 * browsers. Without JSON/XMLHttpRequest the handler is never installed and the
 * plain form POST still works.
 */
const LOGIN_JS = `(function(){
  try {
    if (!window.XMLHttpRequest || !window.JSON) return
    var form = document.getElementById('gate-form')
    if (!form) return
    var button = document.getElementById('gate-submit')
    var retry = document.getElementById('gate-retry')
    var box = document.getElementById('gate-error')
    var busy = false
    function text(node, value){
      while (node.firstChild) node.removeChild(node.firstChild)
      node.appendChild(document.createTextNode(value))
    }
    function showError(message){
      if (box){
        text(box, message)
        box.style.display = ''
      }
      if (retry) retry.style.display = ''
    }
    function clearError(){
      if (box) box.style.display = 'none'
      if (retry) retry.style.display = 'none'
    }
    function collect(){
      var parts = []
      var elements = form.elements
      for (var i = 0; i < elements.length; i++){
        var field = elements[i]
        if (!field || !field.name || field.disabled) continue
        parts.push(encodeURIComponent(field.name) + '=' + encodeURIComponent(field.value || ''))
      }
      return parts.join('&')
    }
    function setBusy(value){
      busy = value
      if (!button) return
      button.disabled = value
      text(button, value ? '正在登录…' : '进入')
    }
    function submit(){
      if (busy) return
      setBusy(true)
      var xhr = new XMLHttpRequest()
      xhr.open('POST', form.getAttribute('action') || '/__gate/login', true)
      xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded')
      xhr.setRequestHeader('x-gate-xhr', '1')
      if ('timeout' in xhr) xhr.timeout = 20000
      xhr.onreadystatechange = function(){
        if (xhr.readyState !== 4) return
        setBusy(false)
        var data = null
        try { data = JSON.parse(xhr.responseText) } catch (e) { data = null }
        if (!data){
          showError('连不上服务器：穿透隧道可能掉线了。点「重试」再试一次，不用刷新页面。')
          return
        }
        if (data.ok){
          window.location.replace(data.next || '/')
          return
        }
        showError(data.error || '登录失败，请重试')
      }
      try { xhr.send(collect()) } catch (e) {
        setBusy(false)
        showError('网络中断，请点「重试」')
      }
    }
    form.onsubmit = function(event){
      if (event && event.preventDefault) event.preventDefault()
      submit()
      return false
    }
    if (retry){
      retry.onclick = function(){
        clearError()
        submit()
      }
    }
    clearError()
  } catch (e) {}
})()`

function loginPage(next, error, mode = { kind: 'passcode' }, tunnel = false) {
  const account = mode.kind === 'users'
  const closed = mode.kind === 'closed'
  const title = closed ? '尚未配置访问账号' : account ? '登录以继续' : '需要访问口令'
  const fields = closed
    ? ''
    : account
      ? `<input type="text" name="username" placeholder="用户名" value="${escapeHtml(mode.user ?? '')}" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" required>
<input type="password" name="password" placeholder="密码" autocomplete="current-password" required>`
      : '<input type="password" name="passcode" placeholder="访问口令" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" required>'
  const submit = closed ? '' : '<button type="submit" id="gate-submit">进入</button>'
  const retry = closed ? '' : '<button type="button" id="gate-retry" class="retry" style="display:none">重试</button>'
  const script = closed ? '' : `<script>${LOGIN_JS}</script>`
  const hint = closed
    ? '还没有任何用户，也没有设置口令，所以网关不对外开放。请在 DSH 桌面端「设置 → 网页分享网关」里添加用户后再访问。'
    : account
      ? '每个用户拥有独立的工作区与对话记录，进入后仅保留对话功能。关闭浏览器后需要重新登录。'
      : '进入后仅保留对话功能，系统权限不开放。'
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="format-detection" content="telephone=no,email=no,address=no">
<meta name="theme-color" content="#151517">
<meta name="color-scheme" content="dark">
<title>${title}</title>
<style>
html,body{height:100%}
body{margin:0;background:#151517;color:#e8e8ea;font-family:ui-sans-serif,system-ui,-apple-system,"Microsoft YaHei",sans-serif;-webkit-text-size-adjust:100%;-webkit-tap-highlight-color:rgba(0,0,0,0)}
.wrap{display:table;table-layout:fixed;width:100%;height:100%}
.cell{display:table-cell;vertical-align:middle;text-align:center;padding:18px}
form{display:inline-block;text-align:left;width:100%;max-width:340px;box-sizing:border-box;padding:22px;border:1px solid #303034;border-radius:12px;background:#1c1c1f}
h1{margin:0 0 10px;font-size:17px;font-weight:600;line-height:1.35}
p{margin:0 0 12px;font-size:13px;line-height:1.5;color:#9a9aa2}
input{display:block;width:100%;box-sizing:border-box;padding:12px;margin:0 0 12px;border:1px solid #3a3a40;border-radius:8px;background:#121214;color:#e8e8ea;font-size:16px;line-height:1.2;outline:none}
input:focus{border-color:#4d6bfe}
button{display:block;width:100%;padding:13px;border:0;border-radius:8px;background:#4d6bfe;color:#fff;font-size:16px;cursor:pointer}
button:active{background:#3f5ae0}
button[disabled]{opacity:.6}
button.retry{background:#2a2a30;border:1px solid #3a3a40;margin-top:10px}
.err{color:#ff6b6b;font-size:13px}
.hint{margin:12px 0 0;font-size:12px;line-height:1.5;color:#7a7a82}
</style></head><body>
<div class="wrap"><div class="cell">
<form method="POST" action="${GATE_PREFIX}/login" id="gate-form">
<h1>${title}</h1>
<p class="err" id="gate-error"${error ? '' : ' style="display:none"'}>${error ? escapeHtml(error) : ''}</p>
<input type="hidden" name="next" value="${escapeHtml(next)}">
${fields}
${submit}
${retry}
<p class="hint">${hint}</p>
${tunnel ? '<p class="hint">如果点「进入」后看到「页面不存在」，那是内网穿透隧道掉线了，不是密码问题——点「重试」即可，不用刷新。</p>' : ''}
</form>
</div></div>${script}</body></html>`
}

/** Small GET used to mint the main server's signed browser cookie. */
function httpGet(urlString) {
  return new Promise((resolvePromise, rejectPromise) => {
    const target = new URL(urlString)
    const request = httpRequest({
      host: target.hostname,
      port: target.port,
      path: `${target.pathname}${target.search}`,
      method: 'GET',
      headers: { host: target.host, accept: 'text/html' },
    }, (response) => {
      const chunks = []
      response.on('data', (chunk) => chunks.push(chunk))
      response.on('end', () => resolvePromise({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }))
    })
    request.on('error', rejectPromise)
    request.end()
  })
}

const INJECT_CSS = [
  'nav[aria-label="全局面板"]{display:none!important}',
  '[aria-label="个人主页"],[aria-label="更多"],[aria-label="插件市场"]{display:none!important}',
  '[aria-label*="设置"],[aria-label*="Settings"],[title*="设置"],[title*="Settings"]{display:none!important}',
  '[aria-label*="插件"],[aria-label*="Plugin"],[title*="插件"],[title*="Plugin"]{display:none!important}',
  '[aria-label*="市场"],[aria-label*="Market"],[title*="市场"],[title*="Market"]{display:none!important}',
  '[aria-label*="终端"],[aria-label*="Terminal"],[title*="终端"],[title*="Terminal"]{display:none!important}',
  '[aria-label*="新建工作区"],[aria-label*="添加工作区"],[aria-label*="New workspace"],[aria-label*="Add workspace"]{display:none!important}',
  '[aria-label*="归档"],[aria-label*="Archive"],[title*="归档"],[title*="Archive"]{display:none!important}',
  'button[aria-label="账号菜单"],button[aria-label="Account menu"]{display:none!important}',
  // 每个账号只有一个工作区：选择器直接拿掉，模式选择会顶到它的位置
  'button[aria-label="选择工作区"],button[aria-label="Select workspace"],button[aria-label="切换工作区"],button[aria-label="Switch workspace"]{display:none!important}',
  'div[data-composer-dock]{display:none!important}',
  '[role="menuitem"][data-gate-locked="true"]{opacity:.38!important;pointer-events:none!important;cursor:not-allowed!important}',
  // 退出登录：网页端唯一的账号入口，定位在右下角，不挡输入框
  '#dsh-gate-logout{position:fixed!important;right:10px!important;bottom:10px!important;z-index:2147483000!important;padding:6px 11px!important;border-radius:14px!important;border:1px solid rgba(255,255,255,.18)!important;background:rgba(24,24,27,.72)!important;color:#e8e8ea!important;font:12px/1.2 -apple-system,system-ui,"Microsoft YaHei",sans-serif!important;text-decoration:none!important;opacity:.72!important}',
  '#dsh-gate-logout:active{opacity:1!important}',
].join('')

/**
 * Mobile / low-end styles. Everything is scoped to `html.dsh-gate-mobile` or
 * `html.dsh-gate-lowend`, which the runtime below sets from the UA + touch
 * support, so desktop sessions are untouched.
 *
 * Written for old mobile engines: no CSS variables, no gap, no min()/clamp(),
 * no :is()/:where(), plain vendor prefixes only. Rules use !important because
 * the DSH client ships its own high-specificity styles.
 */
const MOBILE_CSS = [
  // 文字缩放与点击高亮
  'html.dsh-gate-mobile,html.dsh-gate-mobile body{-webkit-text-size-adjust:100%;text-size-adjust:100%}',
  'html.dsh-gate-mobile button,html.dsh-gate-mobile [role="button"],html.dsh-gate-mobile [role="treeitem"],html.dsh-gate-mobile [role="menuitem"]{-webkit-tap-highlight-color:rgba(0,0,0,0)}',
  // 阻止双击缩放 / 去掉 300ms 点击延迟（老 Chrome 36+ 支持，不支持也无害）
  'html.dsh-gate-mobile a,html.dsh-gate-mobile button,html.dsh-gate-mobile [role="button"],html.dsh-gate-mobile [role="treeitem"],html.dsh-gate-mobile [role="menuitem"],html.dsh-gate-mobile [role="tab"]{touch-action:manipulation}',
  // 输入框 16px：iOS 低于 16px 会自动放大页面，老 Android 也会
  'html.dsh-gate-mobile input,html.dsh-gate-mobile textarea,html.dsh-gate-mobile [contenteditable="true"],html.dsh-gate-mobile [contenteditable="plaintext-only"]{font-size:16px!important;line-height:1.45}',
  // 代码块横向滚动，避免撑破视口
  'html.dsh-gate-mobile pre{-webkit-overflow-scrolling:touch;overflow-x:auto;max-width:100%}',
  'html.dsh-gate-mobile code{word-wrap:break-word;white-space:pre-wrap}',
  // 媒体不超出屏幕
  'html.dsh-gate-mobile img,html.dsh-gate-mobile video,html.dsh-gate-mobile iframe{max-width:100%;height:auto}',
  // 长单词 / URL 不撑破对话气泡
  'html.dsh-gate-mobile p,html.dsh-gate-mobile li,html.dsh-gate-mobile td{word-wrap:break-word;overflow-wrap:break-word}',
  // 低端机：关掉动效、毛玻璃、阴影，减少重绘
  'html.dsh-gate-lowend *,html.dsh-gate-lowend *:before,html.dsh-gate-lowend *:after{animation:none!important;transition:none!important;box-shadow:none!important;text-shadow:none!important;-webkit-backdrop-filter:none!important;backdrop-filter:none!important;filter:none!important}',
  'html.dsh-gate-lowend *{background-attachment:scroll!important}',
  // 兼容提示条
  'html.dsh-gate-mobile #dsh-gate-notice{box-sizing:border-box}',
].join('')

/**
 * ES5 shims for engines older than Chrome 49 / iOS 9.3. The DSH bundle is built
 * for modern browsers, so on an old phone the first failure is usually a missing
 * API rather than a rendering problem. Everything is defined only when absent,
 * so a modern browser sees no change at all.
 */
const POLYFILL_JS = `(function (w, d) {
  if (!w || !d) return
  var EP = w.Element && w.Element.prototype
  if (EP) {
    if (!EP.matches) EP.matches = EP.msMatchesSelector || EP.webkitMatchesSelector || EP.mozMatchesSelector
    if (!EP.closest) EP.closest = function (sel) {
      var node = this
      while (node && node.nodeType === 1) {
        if (node.matches && node.matches(sel)) return node
        node = node.parentNode
      }
      return null
    }
  }
  function each (list, fn, self) {
    for (var i = 0; i < list.length; i++) fn.call(self || w, list[i], i, list)
  }
  if (w.NodeList && !w.NodeList.prototype.forEach) w.NodeList.prototype.forEach = function (fn, self) { each(this, fn, self) }
  if (w.HTMLCollection && !w.HTMLCollection.prototype.forEach) w.HTMLCollection.prototype.forEach = function (fn, self) { each(this, fn, self) }
  if (!w.Array.from) w.Array.from = function (obj) { var out = []; if (obj) each(obj, function (v) { out.push(v) }); return out }
  if (!w.Array.prototype.find) w.Array.prototype.find = function (fn, self) {
    for (var i = 0; i < this.length; i++) if (fn.call(self, this[i], i, this)) return this[i]
    return undefined
  }
  if (!w.Object.assign) w.Object.assign = function (target) {
    for (var i = 1; i < arguments.length; i++) {
      var src = arguments[i]
      if (!src) continue
      for (var key in src) if (Object.prototype.hasOwnProperty.call(src, key)) target[key] = src[key]
    }
    return target
  }
  if (!w.String.prototype.includes) w.String.prototype.includes = function (needle, from) { return this.indexOf(needle, from || 0) !== -1 }
  if (!w.String.prototype.startsWith) w.String.prototype.startsWith = function (needle, from) { return this.substr(from || 0, needle.length) === needle }
  if (!w.String.prototype.endsWith) w.String.prototype.endsWith = function (needle, to) {
    var end = to === undefined ? this.length : to
    return this.substring(end - needle.length, end) === needle
  }
  if (!w.CustomEvent) {
    var CE = function (type, params) {
      params = params || {}
      var ev = d.createEvent('CustomEvent')
      ev.initCustomEvent(type, !!params.bubbles, !!params.cancelable, params.detail)
      return ev
    }
    CE.prototype = (w.Event && w.Event.prototype) || {}
    w.CustomEvent = CE
  }
  var raf = w.requestAnimationFrame || w.webkitRequestAnimationFrame || w.mozRequestAnimationFrame
  if (!raf) raf = function (cb) { return w.setTimeout(function () { cb(Date.now()) }, 16) }
  w.requestAnimationFrame = raf
  if (!w.performance || !w.performance.now) w.performance = { now: function () { return Date.now() } }
  if (w.Promise && !w.Headers) {
    var H = function (init) {
      this._m = {}
      if (!init) return
      if (typeof init.forEach === 'function' && typeof init.get === 'function') init.forEach(function (v, k) { this.append(k, v) }, this)
      else for (var k in init) if (Object.prototype.hasOwnProperty.call(init, k)) this.append(k, init[k])
    }
    H.prototype.append = function (k, v) {
      k = String(k).toLowerCase()
      this._m[k] = this._m[k] === undefined ? String(v) : this._m[k] + ', ' + v
    }
    H.prototype.set = function (k, v) { this._m[String(k).toLowerCase()] = String(v) }
    H.prototype.get = function (k) { var v = this._m[String(k).toLowerCase()]; return v === undefined ? null : v }
    H.prototype.has = function (k) { return this._m[String(k).toLowerCase()] !== undefined }
    H.prototype['delete'] = function (k) { delete this._m[String(k).toLowerCase()] }
    H.prototype.forEach = function (fn, self) {
      for (var k in this._m) if (Object.prototype.hasOwnProperty.call(this._m, k)) fn.call(self, this._m[k], k, this)
    }
    w.Headers = H
  }
  if (w.Promise && !w.AbortController) {
    var AC = function () {
      var self = this
      this.signal = { aborted: false, onabort: null, addEventListener: function (type, fn) { if (type === 'abort') self.signal.onabort = fn } }
      this.abort = function () {
        if (self.signal.aborted) return
        self.signal.aborted = true
        if (self.signal.onabort) self.signal.onabort()
      }
    }
    w.AbortController = AC
  }
  if (w.Promise && !w.fetch && w.XMLHttpRequest) {
    w.fetch = function (input, init) {
      init = init || {}
      return new w.Promise(function (resolve, reject) {
        var url = typeof input === 'string' ? input : (input && input.url) || ''
        var method = init.method || (input && input.method) || 'GET'
        var xhr = new w.XMLHttpRequest()
        xhr.open(method, url, true)
        var headers = init.headers || {}
        if (typeof headers.forEach === 'function' && typeof headers.get === 'function') {
          headers.forEach(function (v, k) { try { xhr.setRequestHeader(k, v) } catch (e) {} })
        } else {
          for (var key in headers) if (Object.prototype.hasOwnProperty.call(headers, key)) {
            try { xhr.setRequestHeader(key, headers[key]) } catch (e) {}
          }
        }
        if (init.credentials === 'include') xhr.withCredentials = true
        if (init.signal) {
          if (init.signal.aborted) { try { xhr.abort() } catch (e) {} }
          else if (init.signal.addEventListener) init.signal.addEventListener('abort', function () { try { xhr.abort() } catch (e) {} })
        }
        xhr.onreadystatechange = function () {
          if (xhr.readyState !== 4) return
          var body = xhr.responseText
          resolve({
            ok: xhr.status >= 200 && xhr.status < 300,
            status: xhr.status,
            statusText: xhr.statusText,
            url: url,
            headers: { get: function (name) { return xhr.getResponseHeader(name) } },
            text: function () { return w.Promise.resolve(body) },
            json: function () {
              return new w.Promise(function (res, rej) {
                try { res(JSON.parse(body)) } catch (e) { rej(e) }
              })
            },
            clone: function () { return this }
          })
        }
        xhr.onerror = function () { reject(new Error('network error')) }
        xhr.send(init.body === undefined ? null : init.body)
      })
    }
  }
})(window, document)`

/**
 * Mobile runtime: tags the document so the CSS above can react, warns once when
 * a critical API is missing, and keeps the focused input above the on-screen
 * keyboard (old Android WebViews do not scroll the caret into view reliably).
 */
const MOBILE_RUNTIME_JS = `(function () {
  var d = document, w = window
  if (!d || !w) return
  var html = d.documentElement
  var ua = String((navigator && navigator.userAgent) || '')
  var touch = 'ontouchstart' in w || (navigator && navigator.maxTouchPoints > 0)
  var mobile = touch || /Android|iPhone|iPad|iPod|Mobile|HarmonyOS|MicroMessenger|UCBrowser|QQBrowser|MiuiBrowser|HeyTapBrowser|baidubrowser|SamsungBrowser|OppoBrowser|VivoBrowser|Quark/i.test(ua)
  var oldAndroid = false
  var match = /Android\\s+([0-9]+)/i.exec(ua)
  if (match) oldAndroid = Number(match[1]) < 6
  var lowEnd = false
  if (mobile) {
    lowEnd = oldAndroid ||
      (navigator.deviceMemory && navigator.deviceMemory <= 2) ||
      (navigator.hardwareConcurrency && navigator.hardwareConcurrency <= 4)
  }
  var cls = ' ' + String(html.className || '')
  if (mobile) cls += ' dsh-gate-mobile'
  if (touch) cls += ' dsh-gate-touch'
  if (lowEnd) cls += ' dsh-gate-lowend'
  html.className = cls.replace(/^\\s+/, '').replace(/\\s+$/, '')
  w.__dshGateLowEnd = lowEnd
  w.__dshGateMobile = mobile
  function ready (fn) {
    if (d.body) return fn()
    if (d.addEventListener) d.addEventListener('DOMContentLoaded', fn, false)
    else w.attachEvent('onload', fn)
  }
  var missing = []
  if (!w.Promise) missing.push('Promise')
  if (!w.fetch) missing.push('fetch')
  if (!w.Map) missing.push('Map')
  if (!w.Set) missing.push('Set')
  if (!w.requestAnimationFrame) missing.push('requestAnimationFrame')
  function banner (id, text, withRetry) {
    if (!d.body || d.getElementById(id)) return null
    var box = d.createElement('div')
    box.id = id
    box.title = missing.join(', ')
    box.setAttribute('style', 'position:fixed;left:0;right:0;top:0;z-index:2147483600;padding:10px 40px 10px 12px;background:#7f2b2b;color:#fff;font:13px/1.5 -apple-system,system-ui,sans-serif;text-align:left')
    var close = d.createElement('button')
    close.type = 'button'
    close.appendChild(d.createTextNode('×'))
    close.setAttribute('style', 'position:absolute;right:4px;top:2px;width:30px;height:30px;border:0;background:transparent;color:#fff;font-size:18px;line-height:1')
    close.onclick = function () { if (box.parentNode) box.parentNode.removeChild(box) }
    box.appendChild(close)
    box.appendChild(d.createTextNode(text))
    if (withRetry) {
      var retry = d.createElement('button')
      retry.type = 'button'
      retry.appendChild(d.createTextNode('刷新'))
      retry.setAttribute('style', 'margin-left:8px;padding:2px 10px;border:1px solid rgba(255,255,255,.7);border-radius:6px;background:transparent;color:#fff;font-size:12px')
      retry.onclick = function () { try { w.location.reload() } catch (e) {} }
      box.appendChild(retry)
    }
    d.body.appendChild(box)
    return box
  }
  function mounted () {
    try {
      return !!(d.querySelector('[role="treeitem"]') || d.querySelector('textarea') || d.querySelector('[contenteditable]'))
    } catch (e) {
      return true
    }
  }
  if (missing.length) {
    ready(function () {
      banner('dsh-gate-notice', '浏览器版本过低，页面可能显示不全。建议升级 Chrome / Edge / Safari / 夸克 / UC 后再打开。', false)
    })
  }
  ready(function () {
    d.addEventListener('focusin', function (event) {
      var node = event.target
      if (!node || !node.tagName) return
      var tag = String(node.tagName).toLowerCase()
      if (tag !== 'textarea' && tag !== 'input') return
      w.setTimeout(function () { try { node.scrollIntoView(false) } catch (e) {} }, 320)
    }, true)
    if (missing.length) return
    // 看门狗：前台跑的是 DSH 自带的前端包，老浏览器解析失败时只会白屏。
    // 9 秒后仍未挂载就给一句人话，并在之后内容出现时自动撤掉。
    w.setTimeout(function () {
      if (mounted()) return
      var box = banner('dsh-gate-stalled', '页面似乎没加载出来，可能是网络较慢或浏览器不兼容。', true)
      var checks = 0
      var timer = w.setInterval(function () {
        checks++
        if (mounted()) {
          w.clearInterval(timer)
          if (box && box.parentNode) box.parentNode.removeChild(box)
        } else if (checks > 20) {
          w.clearInterval(timer)
        }
      }, 3000)
    }, 9000)
  })
})()`

function escapeCloseTag(source) {
  return String(source).replace(/<\/script/gi, '<\\/script')
}

const INJECT_JS = `(function(){
  try {
    document.documentElement.setAttribute('data-dsh-gate','true')
    var WS_TITLE = __WS_TITLE__
    var HIDE_TITLES = __HIDE_TITLES__
    function norm(s){ return String(s||'').replace(/\\s+/g,' ').trim() }
    function closestOf(node, selector){
      while (node && node.nodeType === 1){
        if (node.matches ? node.matches(selector) : false) return node
        node = node.parentNode
      }
      return null
    }
    function dismissNotice(){
      var buttons = document.querySelectorAll('button')
      for (var i=0;i<buttons.length;i++){
        if (norm(buttons[i].textContent) === '继续' && closestOf(buttons[i], '[role="dialog"],div[class]')) { buttons[i].click(); return }
      }
    }
    function workspaceRow(){
      var rows = document.querySelectorAll('[role="treeitem"]')
      for (var i=0;i<rows.length;i++){ if (norm(rows[i].textContent) === WS_TITLE) return rows[i] }
      return null
    }
    function newSessionButton(){
      var want = '在“' + WS_TITLE + '”中新建会话'
      var all = document.querySelectorAll('button[aria-label]')
      for (var i=0;i<all.length;i++){ if (all[i].getAttribute('aria-label') === want) return all[i] }
      return null
    }
    function currentTitle(){
      var picker = document.querySelector('button[aria-label="选择工作区"]')
      return picker ? norm(picker.textContent) : ''
    }
    function hideOthers(){
      var rows = document.querySelectorAll('[role="treeitem"]')
      for (var i=0;i<rows.length;i++){
        var row = rows[i]
        var title = norm(row.textContent)
        // 别人的工作区：整行连同所在分组一起隐藏
        if (HIDE_TITLES.indexOf(title) >= 0) {
          var box = row.parentElement
          if (box && /groupSection/.test(String(box.className))) box.style.display = 'none'
          else row.style.display = 'none'
          continue
        }
        if (!/projectRow/.test(String(row.className))) continue
        if (title === WS_TITLE) { row.style.display = ''; continue }
        var parent = row.parentElement
        if (parent && /groupSection/.test(String(parent.className))) parent.style.display = 'none'
        else row.style.display = 'none'
      }
    }
    var READONLY_TEXTS = ['仅可查看','Read Only']
    var LOCKED_TEXTS = ['工作区内修改','完全权限','自动审查','Workspace Write','Full access','Auto review','新建工作区','添加工作区','创建工作区','New workspace','Add workspace','Create workspace']
    var switching = false
    var lastSwitch = 0
    function hideAccount(){
      var labels = ['账号菜单','Account menu']
      var buttons = document.querySelectorAll('button[aria-label]')
      for (var i=0;i<buttons.length;i++){
        var button = buttons[i]
        var label = button.getAttribute('aria-label') || ''
        if (labels.indexOf(label) < 0) continue
        button.style.display = 'none'
        var parent = button.parentElement
        if (!parent || parent === document.body) continue
        var siblings = parent.querySelectorAll('button[aria-label]')
        var visible = 0
        for (var j=0;j<siblings.length;j++){
          if (siblings[j] !== button && siblings[j].style.display !== 'none') visible++
        }
        if (visible === 0) parent.style.display = 'none'
      }
    }
    // 工作区选择器：隐藏按钮本身；若它独占一个外层容器，把空壳也收掉，
    // 这样后面的「模式」选择器自然顶到原来的位置（工具栏是 flex 布局时会自动回流）。
    // ---- 工作区锁定 ---------------------------------------------------
    // 空白会话还没有工作区时，DSH 把输入框本身变成「选择工作区」触发器
    // （role=textbox + aria-label），点开是列出所有工作区的菜单。访客不该
    // 看到这一步：自动点开并选中本账号的工作区，菜单里别人的工作区也点不到。
    var lockBusy = false
    var lockPickedAt = 0
    function workspaceTrigger(){
      // 结构化识别优先：空白会话里输入框带 aria-haspopup="menu"，
      // 普通输入框没有。这样不依赖界面语言。
      var nodes = document.querySelectorAll('[role="textbox"][aria-haspopup="menu"],button[aria-label]')
      var fallback = null
      for (var i=0;i<nodes.length;i++){
        var el = nodes[i]
        var structural = el.getAttribute('role') === 'textbox' && el.getAttribute('aria-haspopup') === 'menu'
        var label = el.getAttribute('aria-label') || ''
        if (!structural && label !== '选择工作区' && label !== 'Choose workspace') continue
        if (el.getAttribute('aria-disabled') === 'true') continue
        if (el.getClientRects && el.getClientRects().length === 0) continue
        if (structural) return el
        if (!fallback) fallback = el
      }
      return fallback
    }
    // 菜单是 portal 出去的，优先在 menu/listbox/dialog 里找；按文字精确匹配
    // 工作区名，取最深的那个节点，点击事件会冒泡到条目自身的 handler。
    function workspaceOption(){
      var scopes = document.querySelectorAll('[role="menu"],[role="listbox"],[role="dialog"]')
      for (var i=0;i<scopes.length;i++){
        var nodes = scopes[i].querySelectorAll('*')
        var best = null
        for (var j=0;j<nodes.length;j++){
          var el = nodes[j]
          if (el.children && el.children.length > 0) continue
          if (norm(el.textContent) !== WS_TITLE) continue
          if (closestOf(el, '[role="treeitem"]')) continue
          best = el
        }
        if (best) return best
      }
      return null
    }
    function lockWorkspace(){
      if (lockBusy) return
      // 选中之后留一段冷静期：万一 DSH 没把触发器收掉，也不至于每 3 秒
      // 把菜单重新弹一次。
      if (Date.now() - lockPickedAt < 8000) return
      var trigger = workspaceTrigger()
      if (!trigger) return
      if (trigger.getAttribute('aria-expanded') === 'true') {
        var pick = workspaceOption()
        if (pick) { try { pick.click() } catch (e) {} ; lockPickedAt = Date.now() }
        return
      }
      lockBusy = true
      try { trigger.click() } catch (e) {}
      setTimeout(function(){
        lockBusy = false
        var again = workspaceTrigger()
        if (!again) return
        var option = workspaceOption()
        if (option) { try { option.click() } catch (e) {} ; lockPickedAt = Date.now() }
      }, 450)
    }
    function hideWorkspacePicker(){
      var pickers = document.querySelectorAll('button[aria-label="选择工作区"],button[aria-label="Select workspace"],button[aria-label="切换工作区"],button[aria-label="Switch workspace"]')
      for (var i=0;i<pickers.length;i++){
        var picker = pickers[i]
        picker.style.display = 'none'
        var box = picker.parentElement
        if (!box || box === document.body) continue
        if (box.style.display === 'none') continue
        var children = box.children
        var visible = 0
        for (var j=0;j<children.length;j++){
          var child = children[j]
          if (child === picker) continue
          if (child.style && child.style.display === 'none') continue
          if (norm(child.textContent) !== '') visible++
        }
        if (visible === 0) box.style.display = 'none'
      }
    }
    function containsAny(text, list){
      for (var i=0;i<list.length;i++){ if (text.indexOf(list[i]) >= 0) return true }
      return false
    }
    function permissionTrigger(){
      var all = document.querySelectorAll('button[aria-label]')
      for (var i=0;i<all.length;i++){
        var button = all[i]
        var label = button.getAttribute('aria-label') || ''
        if (label.indexOf('访问模式') < 0 && label.indexOf('Access mode') < 0) continue
        if (button.getClientRects().length === 0) continue
        return button
      }
      return null
    }
    function lockMenuRows(){
      var rows = document.querySelectorAll('[role="menuitem"]')
      for (var i=0;i<rows.length;i++){
        var row = rows[i]
        if (row.getAttribute('data-gate-locked') === 'true') continue
        if (!containsAny(norm(row.textContent), LOCKED_TEXTS)) continue
        row.setAttribute('data-gate-locked','true')
        row.setAttribute('aria-disabled','true')
      }
    }
    // 访客永远不能新建工作区：菜单项、按钮、列表项一律摘掉（不只是置灰）
    var CREATE_TEXTS = ['新建工作区','添加工作区','创建工作区','New workspace','Add workspace','Create workspace']
    function hideCreateEntries(){
      var nodes = document.querySelectorAll('button,[role="button"],[role="menuitem"],[role="option"],[role="treeitem"],[role="tab"]')
      for (var i=0;i<nodes.length;i++){
        var node = nodes[i]
        if (node.getAttribute('data-gate-gone') === 'true') continue
        var text = norm(node.textContent)
        if (!text || text.length > 24) continue
        if (!containsAny(text, CREATE_TEXTS)) continue
        node.setAttribute('data-gate-gone','true')
        node.style.display = 'none'
      }
    }
    function closeMenu(){
      try {
        document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}))
      } catch (e) {
        try {
          var escape = document.createEvent('Event')
          escape.initEvent('keydown', true, true)
          escape.key = 'Escape'
          document.dispatchEvent(escape)
        } catch (ignored) {}
      }
    }
    function forceReadOnly(){
      if (switching) return
      var trigger = permissionTrigger()
      if (!trigger) return
      var label = trigger.getAttribute('aria-label') || ''
      if (containsAny(label, READONLY_TEXTS)) return
      if (Date.now() - lastSwitch < 4000) return
      if (trigger.disabled) return
      if (document.querySelector('[role="menu"]')) return
      switching = true
      trigger.click()
      var tries = 0
      var poll = setInterval(function(){
        tries++
        var rows = document.querySelectorAll('[role="menuitem"]')
        for (var i=0;i<rows.length;i++){
          if (!containsAny(norm(rows[i].textContent), READONLY_TEXTS)) continue
          rows[i].click()
          clearInterval(poll)
          switching = false
          lastSwitch = Date.now()
          return
        }
        if (tries >= 17) {
          clearInterval(poll)
          switching = false
          lastSwitch = Date.now()
          closeMenu()
          try { console.warn('[dsh-gate] could not lock permission to read-only') } catch (e) {}
        }
      }, 120)
    }
    document.addEventListener('click', function(event){
      var node = event.target
      while (node && node !== document) {
        if (node.nodeType === 1 && node.getAttribute) {
          var blocked = node.getAttribute('data-gate-locked') === 'true'
          if (!blocked && node.getAttribute('role') === 'menuitem') {
            blocked = containsAny(norm(node.textContent), LOCKED_TEXTS)
          }
          if (blocked) {
            event.preventDefault()
            event.stopPropagation()
            if (event.stopImmediatePropagation) event.stopImmediatePropagation()
            return
          }
        }
        node = node.parentNode
      }
    }, true)
    document.addEventListener('keydown', function(event){
      if (event.key !== 'Enter' && event.key !== ' ' && event.key !== 'Spacebar') return
      var node = event.target
      while (node && node !== document) {
        if (node.nodeType === 1 && node.getAttribute && node.getAttribute('role') === 'menuitem' && containsAny(norm(node.textContent), LOCKED_TEXTS)) {
          event.preventDefault()
          event.stopPropagation()
          if (event.stopImmediatePropagation) event.stopImmediatePropagation()
          return
        }
        node = node.parentNode
      }
    }, true)
    // 退出登录：账号菜单被藏起来了，访客需要一条能回到登录页的路。
    function addLogout(){
      if (!document.body) return
      if (document.getElementById('dsh-gate-logout')) return
      var link = document.createElement('a')
      link.id = 'dsh-gate-logout'
      link.href = '/__gate/logout'
      link.title = '退出登录'
      link.appendChild(document.createTextNode('退出'))
      document.body.appendChild(link)
    }
    // 自适应轮询：启动阶段密集（页面正在挂载），稳定后降频到 3s 一次；
    // 标签页不可见时整轮跳过，避免老机型在后台空转耗电。
    var attempts = 0
    var clicks = 0
    var delay = 800
    function tick(){
      attempts++
      if (attempts > 2400) return
      if (!document.hidden){
        addLogout()
        lockWorkspace()
        dismissNotice()
        hideOthers()
        hideAccount()
        hideWorkspacePicker()
        lockMenuRows()
        hideCreateEntries()
        if (attempts < 10 || attempts % 2 === 0) forceReadOnly()
        if (currentTitle().indexOf(WS_TITLE) < 0 && clicks < 4) {
          var nativeNew = newSessionButton()
          if (nativeNew) { nativeNew.click(); clicks++ }
          else {
            var row = workspaceRow()
            if (row) { row.click(); clicks++ }
          }
        }
      }
      if (attempts < 8) delay = 700
      else if (attempts < 40) delay = 1500
      else delay = 3000
      if (window.__dshGateLowEnd) delay = delay * 1.5
      setTimeout(tick, delay)
    }
    setTimeout(tick, 600)
  } catch (e) {}
})()`

/**
 * Inject everything the visitor page needs, in dependency order: styles first,
 * then shims, then the mobile runtime, then the UI-trimming loop (which uses
 * helpers the world already provides).
 */
export function buildInjection(workspaceTitle, hiddenTitles = []) {
  const script = escapeCloseTag(
    INJECT_JS
      .replace('__WS_TITLE__', () => jsLiteral(workspaceTitle))
      .replace('__HIDE_TITLES__', () => jsLiteral(hiddenTitles.map(String))),
  )
  return [
    `<style id="dsh-gate-css">${INJECT_CSS}</style>`,
    `<style id="dsh-gate-mobile-css">${MOBILE_CSS}</style>`,
    `<script id="dsh-gate-polyfill">${escapeCloseTag(POLYFILL_JS)}</script>`,
    `<script id="dsh-gate-mobile">${escapeCloseTag(MOBILE_RUNTIME_JS)}</script>`,
    `<script id="dsh-gate-js">${script}</script>`,
  ].join('')
}

const VIEWPORT_META = /<meta[^>]+name=["']?viewport["']?[^>]*>/i
const VIEWPORT_OK = /<meta[^>]+name=["']?viewport["']?[^>]*content=["'][^"']*device-width/i

/**
 * Ensure a sane viewport on phones, then inject the gate payload into <head>.
 * A desktop-oriented `width=1024` viewport is replaced; an existing
 * `device-width` one is left untouched (the app's own settings win).
 */
export function injectHtml(html, workspaceTitle, hiddenTitles = []) {
  const META = '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
  let output = html
  if (VIEWPORT_META.test(output)) {
    if (!VIEWPORT_OK.test(output)) output = output.replace(VIEWPORT_META, META)
  } else {
    output = output.replace(/<head([^>]*)>/i, (match, attrs) => `<head${attrs}>${META}`)
  }
  const block = buildInjection(workspaceTitle, hiddenTitles)
  if (/<\/head>/i.test(output)) return output.replace(/<\/head>/i, `${block}</head>`)
  if (/<\/body>/i.test(output)) return output.replace(/<\/body>/i, `${block}</body>`)
  return output + block
}

/**
 * Drop Session rows that belong to somebody else's workspace. The visitor page
 * runs with the owner credential, so the Host answers with every Session; this
 * is the layer that makes "one account = one history" true rather than
 * cosmetic.
 *
 * A row is dropped only on positive evidence — a `cwd` outside the caller's
 * workspace, or (for rows that carry no `cwd`, such as search hits) a
 * `sessionId` accounted to another workspace. Anything unrecognised is passed
 * through, so a protocol change can never blank out a visitor's own list.
 */
export function pruneForeignSessions(node, isForeign, foreignIds) {
  if (Array.isArray(node)) {
    for (let index = node.length - 1; index >= 0; index -= 1) {
      const item = node[index]
      if (item && typeof item === 'object' && typeof item.sessionId === 'string') {
        const foreign = typeof item.cwd === 'string'
          ? isForeign(item.cwd)
          : Boolean(foreignIds && foreignIds.has(item.sessionId))
        if (foreign) {
          node.splice(index, 1)
          continue
        }
      }
      pruneForeignSessions(item, isForeign, foreignIds)
    }
    return node
  }
  if (node && typeof node === 'object') {
    for (const key of Object.keys(node)) pruneForeignSessions(node[key], isForeign, foreignIds)
  }
  return node
}

/**
 * Rewrite one API JSON payload so a signed-in visitor only ever receives the
 * Session rows rooted at their own workspace directory.
 */
function filterSessionPayload(raw, user, foreignIds) {
  if (!user || !user.workspace) return raw
  let parsed
  try {
    parsed = JSON.parse(raw.toString('utf8'))
  } catch {
    return raw
  }
  const mine = cleanPathKey(user.workspace)
  const isForeign = (cwd) => {
    const key = cleanPathKey(cwd)
    if (!key) return false
    return !(key === mine || key.startsWith(`${mine}/`))
  }
  try {
    pruneForeignSessions(parsed, isForeign, foreignIds)
  } catch {
    return raw
  }
  return Buffer.from(JSON.stringify(parsed), 'utf8')
}

export function apply(ctx, config) {
  const connection = ctx.connection
  const webServer = ctx.webServer
  const agents = ctx.agents

  const dshHome = process.env.DSH_HOME || join(homedir(), '.dsh')
  // 固定入口文件：可能装着完整状态，也可能只是一条指向自定义路径的指针。
  const bootPath = join(dshHome, 'web-share-gate.json')
  let boot = {}
  try {
    boot = JSON.parse(readFileSync(bootPath, 'utf8')) ?? {}
  } catch {}

  let statePath = absolutePath(String(boot.accountsPath || bootPath))
  let saved = boot
  if (statePath !== bootPath) {
    try {
      saved = JSON.parse(readFileSync(statePath, 'utf8')) ?? {}
    } catch {
      saved = boot
      ctx.logger?.warn?.(`web-share-gate: ${statePath} unreadable, falling back to ${bootPath}`)
    }
  }
  let loginLogPath = absolutePath(String(saved.loginsPath || boot.loginsPath || join(dshHome, LOGIN_LOG_NAME)))

  const pick = (key, fallback) => (saved[key] !== undefined ? saved[key] : fallback)
  let sharedWorkspace = absolutePath(String(pick('sharedWorkspace', config.sharedWorkspace ?? '')))
  const initialPort = Number(pick('port', config.port ?? DEFAULT_PORT))
  const host = String(pick('host', config.host ?? '127.0.0.1'))
  const allowRemote = pick('allowRemote', config.allowRemote === true) === true
  const requirePasscode = pick('requirePasscode', config.requirePasscode === true) === true
  const startEnabled = config.enabled === true || pick('enabled', false) === true
  let passcode = String(pick('passcode', config.passcode ?? ''))
  const sharedSessions = new Set((config.sharedSessions ?? []).map(String))
  for (const id of saved.sharedSessions ?? []) sharedSessions.add(String(id))

  /**
   * Accounts live only in the plugin's own state file — the profile patch never
   * sees a salt or a hash. Each account owns exactly one workspace directory,
   * `<workspaceRoot>/<name>`, which is created (and registered with DSH) on the
   * first successful login.
   */
  const users = (Array.isArray(saved.users) ? saved.users : [])
    .filter((entry) => entry && typeof entry.name === 'string'
      && typeof entry.salt === 'string' && typeof entry.hash === 'string'
      && isSafeUserName(entry.name))
    .map((entry) => ({
      name: entry.name,
      salt: entry.salt,
      hash: entry.hash,
      createdAt: typeof entry.createdAt === 'string' ? entry.createdAt : new Date().toISOString(),
      lastLoginAt: typeof entry.lastLoginAt === 'string' ? entry.lastLoginAt : '',
      workspace: '',
      workspaceId: '',
    }))

  let authSecret = String(pick('authSecret', ''))
  if (authSecret.length !== 64) authSecret = randomBytes(32).toString('hex')

  /**
   * 0 = session cookie (log in again after the browser closes), >0 = idle
   * minutes before the session expires. Default is 0: the gate is a share
   * link, so holding a silent 30-day key in the browser was the wrong default.
   */
  let sessionMinutes = Number(pick('sessionMinutes', config.sessionMinutes ?? 0))
  if (!Number.isFinite(sessionMinutes) || sessionMinutes < 0) sessionMinutes = 0
  sessionMinutes = Math.min(Math.round(sessionMinutes), SESSION_MINUTES_MAX)

  // v1.5.0 and earlier issued 30-day cookies and this key was not in the state
  // file. Rotating the signing key once on upgrade invalidates every one of
  // those old tokens, so the next visit really does land on the login page
  // instead of sliding past it with a month-old cookie.
  const rotateOnUpgrade = saved.sessionMinutes === undefined && saved.authSecret !== undefined
  if (rotateOnUpgrade) {
    authSecret = randomBytes(32).toString('hex')
    ctx.logger?.info?.('web-share-gate: rotated session key, existing login cookies are now invalid')
  }

  let workspaceRoot = absolutePath(String(pick('workspaceRoot', config.workspaceRoot ?? '')))
  if (!workspaceRoot) {
    workspaceRoot = sharedWorkspace
      ? join(dirname(sharedWorkspace), 'gate-users')
      : join(dshHome, 'gate-workspaces')
  }
  for (const user of users) user.workspace = join(workspaceRoot, user.name)

  const loginFailures = new Map()
  /** Salt used to burn the same scrypt work for unknown usernames. */
  const timingSalt = makeSalt()

  if (!isLoopback(host) && !allowRemote) {
    throw new Error(
      `web-share-gate: refusing non-loopback host ${JSON.stringify(host)}; set allowRemote: true only if you accept the exposure`,
    )
  }

  let server
  let listeningPort
  /** Live visitor sockets (HTTP keep-alive + WebSocket), so stop() can cut them. */
  const openSockets = new Set()
  let activePort = initialPort
  let ownerCookie = ''
  let mainPort = 0
  let minting

  /**
   * Signed login URL for this process's own web server.
   *
   * DSH 0.3.0 moved the launch token out of Connection: `authenticatedUrl()` is
   * gone and the Token provider publishes its signed entry through the
   * `webserver/entry-url` event instead. Ask for that entry first, then fall
   * back to the old call so the same build still runs on 0.2.x.
   */
  function ownerLoginUrl(port) {
    const base = `http://${UPSTREAM_HOST}:${port}/`
    try {
      const entries = []
      ctx.emit(webServer, 'webserver/entry-url', base, entries)
      const origin = new URL(base).origin
      for (const entry of entries) {
        const url = entry && typeof entry.url === 'string' ? entry.url : ''
        if (!url) continue
        try {
          const parsed = new URL(url)
          if (parsed.origin === origin && parsed.searchParams.get('token')) return url
        } catch {}
      }
    } catch (error) {
      ctx.logger?.warn?.(`web-share-gate: entry-url lookup failed: ${error?.message ?? error}`)
    }
    if (typeof connection.authenticatedUrl === 'function') return connection.authenticatedUrl(base)
    return ''
  }

  // ---- Owner credential of this process's own web server -----------------
  async function ensureOwner(force = false) {
    const port = webServer.port
    if (!port) throw new Error('web-share-gate: the main web server is not listening')
    if (!force && ownerCookie && mainPort === port) return
    if (minting !== undefined) {
      await minting
      if (!force || (ownerCookie && mainPort === port)) return
    }
    minting = (async () => {
      // 0.3.0 publishes the entry from the Token provider; during startup that
      // provider may still be mounting, so give it a few seconds instead of
      // failing the very first request.
      let url = ''
      for (let attempt = 0; attempt < 20 && !url; attempt += 1) {
        url = ownerLoginUrl(port)
        if (!url) await new Promise((resolve) => setTimeout(resolve, 150))
      }
      if (!url) {
        throw new Error('web-share-gate: this DSH build publishes no owner login URL (0.3.0 needs the Token provider mounted)')
      }
      const result = await httpGet(url)
      const raw = result.headers['set-cookie']
      const list = Array.isArray(raw) ? raw : raw === undefined ? [] : [raw]
      const cookie = list.map((value) => String(value).split(';')[0]).filter(Boolean).join('; ')
      if (!cookie) throw new Error('web-share-gate: could not obtain the owner credential')
      mainPort = port
      ownerCookie = cookie
    })()
    try {
      await minting
    } finally {
      minting = undefined
    }
  }

  function passcodeOk(req, url) {
    if (!passcode) return true
    const header = req.headers['x-dsh-gate-passcode'] ?? req.headers['x-gate-passcode']
    if (typeof header === 'string' && safeEqual(header, passcode)) return true
    const cookie = parseCookies(req.headers.cookie)[PASSCODE_COOKIE]
    if (cookie !== undefined && safeEqual(safeDecode(cookie), passcode)) return true
    const query = url.searchParams.get('passcode')
    if (query !== null && safeEqual(query, passcode)) return true
    return false
  }

  // ---- Accounts -----------------------------------------------------------
  function userByName(name) {
    const key = normalizeName(name).toLowerCase()
    if (!key) return undefined
    return users.find((entry) => entry.name.toLowerCase() === key)
  }

  /** How long a freshly issued session ticket stays valid. */
  function sessionTtlMs() {
    if (sessionMinutes > 0) return sessionMinutes * 60_000
    return SESSION_FALLBACK_MS
  }

  /** Password fingerprint carried by a session ticket; changes when the password does. */
  function tokenVersion(user) {
    return String(user.hash ?? '').slice(0, 16)
  }

  function issueToken(user, ttlMs = sessionTtlMs()) {
    const now = Date.now()
    const payload = Buffer.from(
      JSON.stringify({ u: user.name, v: tokenVersion(user), iat: now, exp: now + ttlMs }),
      'utf8',
    ).toString('base64url')
    const mac = createHmac('sha256', authSecret).update(payload).digest('base64url')
    return `${payload}.${mac}`
  }

  /**
   * `Set-Cookie` value for a signed-in visitor. With `sessionMinutes === 0` the
   * cookie deliberately has no `Max-Age`: it is a session cookie, so closing
   * the browser ends the login. A positive value makes it a sliding window of
   * that many idle minutes instead.
   */
  function sessionCookieHeader(token) {
    const base = `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax`
    if (sessionMinutes > 0) return `${base}; Max-Age=${sessionMinutes * 60}`
    return base
  }

  function readToken(token) {
    if (typeof token !== 'string' || !token.includes('.')) return undefined
    const index = token.lastIndexOf('.')
    const payload = token.slice(0, index)
    const mac = token.slice(index + 1)
    const expected = createHmac('sha256', authSecret).update(payload).digest('base64url')
    if (!safeEqual(mac, expected)) return undefined
    let data
    try {
      data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    } catch {
      return undefined
    }
    if (!data || typeof data.u !== 'string') return undefined
    if (!Number.isFinite(data.exp) || Number(data.exp) < Date.now()) return undefined
    const user = userByName(data.u)
    if (!user) return undefined
    // Binding the ticket to the current password hash means a password reset
    // signs every older ticket for that account out, which is what a user
    // changing their password expects.
    if (typeof data.v !== 'string' || data.v !== tokenVersion(user)) return undefined
    return { user, exp: Number(data.exp) }
  }

  /**
   * Who is making this request: a signed-in account, or the legacy single-gate
   * passcode. Accounts win; once any account exists the shared passcode no
   * longer opens the gate.
   */
  function resolveAccess(req, url) {
    const token = parseCookies(req.headers.cookie)[SESSION_COOKIE]
    if (token !== undefined) {
      const session = readToken(safeDecode(token))
      if (session) return { kind: 'user', user: session.user, exp: session.exp }
    }
    // Legacy single-passcode mode must be *explicitly* configured. Previously an
    // empty passcode meant "no accounts yet, let everyone in", which silently
    // turned the share link into an open door whenever the account file could
    // not be read. Fail closed instead.
    if (users.length === 0 && passcode.length > 0 && passcodeOk(req, url)) {
      return { kind: 'legacy', workspace: sharedWorkspace, title: workspaceTitleOf(sharedWorkspace) }
    }
    return undefined
  }

  function workspaceTitleOf(path) {
    return String(path ?? '').split(/[\\/]/).filter(Boolean).pop() ?? ''
  }

  function logLogin(name, ok, req) {
    try {
      mkdirSync(dirname(loginLogPath), { recursive: true })
      appendFileSync(loginLogPath, `${JSON.stringify({
        at: new Date().toISOString(),
        user: name,
        ok,
        ip: req.socket?.remoteAddress ?? '',
        agent: String(req.headers['user-agent'] ?? '').slice(0, 160),
      })}\n`, 'utf8')
    } catch {}
  }

  /** True when `candidate` is exactly one child directory of the workspace root. */
  function isDirectChildOfRoot(candidate) {
    const target = cleanPathKey(resolvePath(candidate))
    const root = cleanPathKey(resolvePath(workspaceRoot))
    if (!target || !root) return false
    return cleanPathKey(dirname(target)) === root && target !== root
  }

  /** Create `<workspaceRoot>/<name>` and register it with DSH (idempotent). */
  async function ensureWorkspace(user) {
    const directory = join(workspaceRoot, user.name)
    if (!isDirectChildOfRoot(directory)) {
      throw new Error('web-share-gate: 用户名不能作为工作区目录名')
    }
    await makeDirectory(directory, { recursive: true })
    user.workspace = directory
    const registry = ctx.workspaceRegistry
    if (registry && typeof registry.create === 'function') {
      try {
        const workspace = await registry.create(directory, user.name)
        user.workspaceId = stateOfWorkspaceId(workspace)
      } catch (error) {
        ctx.logger?.warn?.(`web-share-gate: cannot register workspace ${directory}: ${error?.message ?? error}`)
      }
    }
    return user
  }

  function stateOfWorkspaceId(workspace) {
    if (!workspace) return ''
    return String(workspace.id ?? workspace.workspaceId ?? '')
  }

  /**
   * Remove the DSH workspace registration for an account. The directory and its
   * Session logs stay on disk — deleting records is a separate, explicit choice.
   */
  async function dropWorkspace(entry, directory) {
    const registry = ctx.workspaceRegistry
    if (!registry || typeof registry.delete !== 'function') return ''
    let id = entry.workspaceId || ''
    try {
      if (!id && typeof registry.resolveByPath === 'function') {
        id = stateOfWorkspaceId(await registry.resolveByPath(directory))
      }
      if (!id && typeof registry.list === 'function') {
        const key = cleanPathKey(directory)
        id = stateOfWorkspaceId(registry.list().find((item) => cleanPathKey(item?.path) === key))
      }
    } catch {}
    if (!id) return ''
    try {
      await registry.delete(id)
      return id
    } catch (error) {
      ctx.logger?.warn?.(`web-share-gate: cannot delete workspace ${id}: ${error?.message ?? error}`)
      return ''
    }
  }

  /** Recursively delete one account's workspace directory — path-guarded. */
  async function removeUserDirectory(directory, name) {
    const target = cleanPathKey(resolvePath(directory))
    const expected = cleanPathKey(resolvePath(join(workspaceRoot, name)))
    if (!target || target !== expected || !isDirectChildOfRoot(directory)) {
      throw new Error('web-share-gate: 拒绝删除：目标不在当前工作区根目录下')
    }
    if (!existsSync(directory)) return false
    await removePath(directory, { recursive: true, force: true })
    return true
  }

  /** Name of the workspace sitting directly under the root, or '' when it is not one of ours. */
  function workspaceNameUnderRoot(path) {
    const key = cleanPathKey(path)
    const root = cleanPathKey(workspaceRoot)
    if (!key || !root || !key.startsWith(`${root}/`)) return ''
    const rest = key.slice(root.length + 1)
    if (!rest || rest.includes('/')) return ''
    return rest
  }

  /** Workspaces under the root whose account no longer exists. */
  function orphanWorkspaces() {
    const registry = ctx.workspaceRegistry
    if (!registry || typeof registry.list !== 'function') return []
    let list = []
    try {
      list = registry.list()
    } catch {
      return []
    }
    const known = new Set(users.map((entry) => entry.name.toLowerCase()))
    const found = []
    for (const entry of list) {
      const name = workspaceNameUnderRoot(entry?.path)
      if (!name || known.has(name)) continue
      found.push({ id: stateOfWorkspaceId(entry), name, path: entry.path })
    }
    return found
  }

  /**
   * 除本人工作区之外、需要在页面里隐藏的所有工作区标题。
   * 除了其他账号的名字，还包括注册表里任何别的工作区（含 owner 自己的
   * default-workspace），否则访客仍能在侧栏看见它们。
   */
  function otherTitles(user) {
    const names = new Set(
      users.filter((entry) => entry.name !== user.name).map((entry) => entry.name),
    )
    const registry = ctx.workspaceRegistry
    const mine = cleanPathKey(user.workspace)
    if (registry && typeof registry.list === 'function') {
      try {
        for (const entry of registry.list()) {
          const title = String(entry?.title ?? '')
          if (!title) continue
          if (mine && cleanPathKey(entry?.path) === mine) continue
          names.add(title)
        }
      } catch {}
    }
    names.delete(user.name)
    return [...names]
  }

  /**
   * Session ids that the registry positively accounts to a workspace other than
   * this caller's. Used to drop `cwd`-less rows (search hits) that would
   * otherwise leak another account's message snippets.
   */
  function foreignSessionIds(access) {
    const ids = new Set()
    const workspace = access?.kind === 'user' ? access.user.workspace : access?.workspace
    const registry = ctx.workspaceRegistry
    if (!workspace || !registry || typeof registry.list !== 'function') return ids
    let workspaces = []
    try {
      workspaces = registry.list()
    } catch {
      return ids
    }
    const mine = cleanPathKey(workspace)
    for (const entry of workspaces) {
      const path = cleanPathKey(entry?.path)
      if (!path || path === mine || path.startsWith(`${mine}/`)) continue
      const sessionIds = entry.sessionIds
      if (!sessionIds || typeof sessionIds.length !== 'number') continue
      for (let index = 0; index < sessionIds.length; index += 1) ids.add(String(sessionIds[index]))
    }
    return ids
  }

  /**
   * `/api/file` returns any absolute path it is handed — its own module docs say
   * paths are deliberately unrestricted because the connection layer is the only
   * gate. Here the caller *is* the owner, so a visitor could read anything on
   * this machine. Allow only the visitor's own workspace and DSH's attachment
   * store; refuse the rest before the request reaches upstream.
   */
  function fileRequestAllowed(url, access) {
    if (canonicalPath(url.pathname) !== '/api/file') return true
    const raw = url.searchParams.get('path')
    if (raw === null || raw === '') return true
    let absolute
    try {
      // resolve() collapses `..`, so `ws/../../secret` cannot ride on the prefix.
      absolute = resolvePath(raw)
    } catch {
      return false
    }
    const key = cleanPathKey(absolute)
    if (!key) return false
    const workspace = access?.kind === 'user' ? access.user.workspace : access?.workspace
    const roots = []
    if (workspace) roots.push(cleanPathKey(resolvePath(workspace)))
    roots.push(cleanPathKey(resolvePath(join(dshHome, 'attachments'))))
    return roots.some((root) => Boolean(root) && (key === root || key.startsWith(`${root}/`)))
  }

  /**
   * Headers for one upstream request.
   *
   * Hop-by-hop headers are stripped (`connection`, `keep-alive`, `te`,
   * `transfer-encoding`, …): they describe *this* hop and forwarding them lets a
   * visitor influence how the upstream connection behaves. `x-forwarded-*` and
   * `forwarded` go too — the gate is the only proxy in the chain, so a visitor
   * must not be able to claim an address or a scheme. WebSocket handshakes keep
   * `connection`/`upgrade` because those are the handshake itself.
   */
  function upstreamHeaders(req, forUpgrade = false) {
    const headers = {}
    for (const [key, value] of Object.entries(req.headers)) headers[key] = value
    headers.host = `${UPSTREAM_HOST}:${mainPort}`
    if (headers.origin !== undefined) headers.origin = `http://${UPSTREAM_HOST}:${mainPort}`
    if (typeof headers.referer === 'string') {
      try {
        const referer = new URL(headers.referer)
        referer.protocol = 'http:'
        referer.host = `${UPSTREAM_HOST}:${mainPort}`
        headers.referer = referer.href
      } catch {}
    }
    delete headers['x-dsh-gate-passcode']
    delete headers['x-gate-passcode']
    delete headers['x-dsh-gate-token']
    delete headers['x-dsh-gate-relay']
    delete headers['accept-encoding']
    for (const name of [
      'expect',
      'te',
      'trailer',
      'transfer-encoding',
      'proxy-authenticate',
      'proxy-authorization',
      'proxy-connection',
      'forwarded',
      'x-forwarded-for',
      'x-forwarded-host',
      'x-forwarded-proto',
      'x-forwarded-port',
      'x-real-ip',
    ]) delete headers[name]
    if (!forUpgrade) {
      delete headers.connection
      delete headers['keep-alive']
      delete headers.upgrade
    }
    // Marks this request as "came through the visitor proxy". The panel API
    // refuses any request carrying it, as a second line of defence behind the
    // path block in handleInner.
    headers['x-dsh-gate-relay'] = '1'
    // A visitor must not be able to shadow the owner credential by sending a
    // cookie with the same name: drop any visitor cookie whose name the owner
    // cookie also uses, then append the owner cookie last.
    const ownerNames = new Set(
      String(ownerCookie || '')
        .split(';')
        .map((part) => part.split('=')[0].trim())
        .filter(Boolean),
    )
    const cookies = []
    for (const [key, value] of Object.entries(parseCookies(headers.cookie))) {
      if (key === PASSCODE_COOKIE || key === SESSION_COOKIE) continue
      if (ownerNames.has(key)) continue
      cookies.push(`${key}=${value}`)
    }
    if (ownerCookie) cookies.push(ownerCookie)
    if (cookies.length > 0) headers.cookie = cookies.join('; ')
    else delete headers.cookie
    return headers
  }

  function proxyRequest(req, res, retried = false) {
    // Use the parsed path, not the raw request line: `new URL()` collapses `..`
    // and drops absolute-form ("GET http://x/ HTTP/1.1"), so neither can be used
    // to walk around the panel-path check above.
    let target
    try {
      target = new URL(req.url ?? '/', 'http://gate.invalid')
    } catch {
      target = new URL('/', 'http://gate.invalid')
    }
    const upstreamPath = `${target.pathname}${target.search}`
    let upstream
    try {
      upstream = httpRequest({
        host: UPSTREAM_HOST,
        port: mainPort,
        method: req.method,
        path: upstreamPath,
        headers: upstreamHeaders(req),
      }, (upstreamRes) => {
        if (upstreamRes.statusCode === 401 && !retried) {
          upstreamRes.resume()
          ensureOwner(true)
            .then(() => proxyRequest(req, res, true))
            .catch((error) => {
              if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
              res.end(`web-share-gate: ${error?.message ?? error}`)
            })
          return
        }
        const headers = {}
        for (const [key, value] of Object.entries(upstreamRes.headers)) {
          if (key === 'set-cookie') continue
          if (key === 'location' && typeof value === 'string' && value.includes(`${UPSTREAM_HOST}:${mainPort}`)) {
            headers[key] = value.replace(`http://${UPSTREAM_HOST}:${mainPort}`, '')
            continue
          }
          headers[key] = value
        }
        const contentType = String(upstreamRes.headers['content-type'] ?? '')
        const access = req.gateAccess
        const user = access?.kind === 'user' ? access.user : undefined
        const wantsHtml = req.method === 'GET' && contentType.includes('text/html')
        // Match on the decoded, lower-cased path we actually forward, so a
        // variant spelling of `/api` cannot carry an unfiltered session list.
        const wantsJson = Boolean(user) && contentType.includes('application/json')
          && canonicalPath(target.pathname).startsWith('/api')
        if (wantsHtml || wantsJson) {
          const limit = wantsHtml ? 8 * 1024 * 1024 : 4 * 1024 * 1024
          const chunks = []
          let size = 0
          upstreamRes.on('data', (chunk) => {
            chunks.push(chunk)
            size += chunk.byteLength
            if (size > limit) upstreamRes.destroy()
          })
          upstreamRes.on('end', () => {
            const raw = Buffer.concat(chunks)
            let body
            delete headers['content-length']
            delete headers['transfer-encoding']
            delete headers['content-encoding']
            if (wantsHtml) {
              const title = user ? user.name : (access?.title ?? workspaceTitleOf(sharedWorkspace))
              const hidden = user ? otherTitles(user) : []
              body = Buffer.from(injectHtml(raw.toString('utf8'), title, hidden), 'utf8')
              // 手机流量敏感：页面重写后体积变大，能压就压（老机型自带 gzip 解压）
              const acceptsGzip = /gzip/i.test(String(req.headers['accept-encoding'] ?? ''))
              if (acceptsGzip && body.length > 1024) {
                try {
                  body = gzipSync(body, { level: 6 })
                  headers['content-encoding'] = 'gzip'
                } catch {}
              }
              headers['vary'] = 'Accept-Encoding'
              // The visitor is signed in, so a hostile page framing the gate
              // could trick them into clicking its own UI. Only this origin may
              // frame it; the app itself is unaffected (it can still frame
              // whatever it likes).
              headers['x-frame-options'] = 'SAMEORIGIN'
            } else {
              body = filterSessionPayload(raw, user, foreignSessionIds(access))
            }
            headers['content-length'] = String(body.length)
            headers['cache-control'] = 'no-store'
            try {
              res.writeHead(upstreamRes.statusCode ?? 200, headers)
              res.end(body)
            } catch {}
          })
          return
        }
        try {
          res.writeHead(upstreamRes.statusCode ?? 200, headers)
        } catch {
          upstreamRes.resume()
          return
        }
        upstreamRes.pipe(res)
      })
    } catch (error) {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
      res.end(`web-share-gate: ${error?.message ?? error}`)
      return
    }
    upstream.on('error', (error) => {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
      if (!res.writableEnded) res.end(`web-share-gate upstream: ${error?.message ?? error}`)
    })
    req.pipe(upstream)
  }

  function proxyUpgrade(req, socket, head) {
    const rawTarget = String(req.url ?? '/')
    if (!rawTarget.startsWith('/') || rawTarget.startsWith('//')) {
      try {
        socket.write('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n')
      } catch {}
      socket.destroy()
      return
    }
    const url = new URL(req.url ?? '/', 'http://gate.invalid')
    if (isInternalPath(url.pathname)) {
      try {
        socket.write('HTTP/1.1 404 Not Found\r\nconnection: close\r\n\r\n')
      } catch {}
      socket.destroy()
      return
    }
    if (!resolveAccess(req, url)) {
      try {
        socket.write('HTTP/1.1 401 Unauthorized\r\nconnection: close\r\n\r\n')
      } catch {}
      socket.destroy()
      return
    }
    if (!mainPort || !ownerCookie) {
      socket.destroy()
      return
    }
    const headers = upstreamHeaders(req, true)
    const lines = [`${req.method} ${url.pathname}${url.search} HTTP/1.1`]
    for (const [key, value] of Object.entries(headers)) {
      if (Array.isArray(value)) for (const item of value) lines.push(`${key}: ${item}`)
      else if (value !== undefined) lines.push(`${key}: ${value}`)
    }
    const upstream = connect(mainPort, UPSTREAM_HOST, () => {
      upstream.write(`${lines.join('\r\n')}\r\n\r\n`)
      if (head && head.length > 0) upstream.write(head)
      upstream.pipe(socket)
      socket.pipe(upstream)
    })
    upstream.on('error', () => { try { socket.destroy() } catch {} })
    socket.on('error', () => { try { upstream.destroy() } catch {} })
    // `destroy()` emits `close`, not `error`, so tie the two ends together
    // explicitly — otherwise stopping the gate leaves an idle upstream socket
    // per visitor behind.
    upstream.on('close', () => { try { socket.destroy() } catch {} })
    socket.on('close', () => { try { upstream.destroy() } catch {} })
  }

  function visitor() {
    return { kind: 'share-viewer', shareId: 'gate' }
  }

  function record(entry) {
    audit.push({ at: Date.now(), ...entry })
    if (audit.length > 200) audit.splice(0, audit.length - 200)
  }

  const audit = []

  // ---- Public gate surface (shared by the panel and any agent tool) -------
  const gate = {
    status() {
      return {
        enabled: Boolean(server),
        host,
        port: listeningPort ?? activePort,
        connections: 0,
        sessions: [...sharedSessions],
        workspace: sharedWorkspace,
        workspaceRoot,
        users: users.map((entry) => ({
          name: entry.name,
          createdAt: entry.createdAt,
          lastLoginAt: entry.lastLoginAt,
          workspace: entry.workspace || join(workspaceRoot, entry.name),
          hasWorkspace: Boolean(entry.workspaceId),
        })),
        paths: {
          accounts: statePath,
          logins: loginLogPath,
          workspaceRoot,
          plugin: PLUGIN_DIR,
        },
        orphans: orphanWorkspaces().map((entry) => entry.name),
        sessionMinutes,
        requirePasscode,
        hasPasscode: passcode.length > 0,
        url: server ? `http://${host === '::1' ? '[::1]' : host}:${listeningPort}/` : null,
        audit: audit.slice(-40),
      }
    },
    /** Unauthenticated projection: no names, no paths, no audit. */
    publicStatus() {
      return {
        ok: true,
        enabled: Boolean(server),
        port: listeningPort ?? activePort,
        url: server ? `http://${host === '::1' ? '[::1]' : host}:${listeningPort}/` : null,
        accounts: users.length,
        legacyPasscode: users.length === 0 && passcode.length > 0,
      }
    },
    async start() {
      if (server) return gate.status()
      if (!sharedWorkspace && users.length === 0) {
        throw new Error('web-share-gate: add a user or set a shared workspace before the gate can start')
      }
      await listen(activePort)
      return gate.status()
    },
    async stop() {
      await closeAll()
      return gate.status()
    },
    async setPort(next) {
      const value = Number(next)
      if (!Number.isInteger(value) || value < 1024 || value > 65535) {
        throw new Error('web-share-gate: port must be an integer between 1024 and 65535')
      }
      const wasRunning = Boolean(server)
      if (wasRunning) {
        await closeAll()
        activePort = value
        await listen(activePort)
      } else {
        activePort = value
      }
      return gate.status()
    },
    setWorkspace(path) {
      sharedWorkspace = path ? absolutePath(path) : ''
      return gate.status()
    },
    setSessions(ids) {
      sharedSessions.clear()
      for (const id of ids ?? []) sharedSessions.add(String(id))
      return gate.status()
    },
    removeSession(id) {
      sharedSessions.delete(String(id))
      return gate.status()
    },
    /** Share the session the desktop user is currently looking at. */
    shareCurrentSession() {
      let agent
      try {
        agent = agents.currentInitiator()
      } catch {
        agent = undefined
      }
      const id = agent?.session?.id ?? agent?.id
      if (typeof id !== 'string' || id === '') {
        throw new Error('web-share-gate: no active session in this window')
      }
      sharedSessions.add(id)
      return gate.status()
    },
    setPasscode(value) {
      passcode = typeof value === 'string' ? value : ''
      return gate.status()
    },
    setRequirePasscode() {
      return gate.status()
    },
    /**
     * How long a login lasts. 0 = session cookie (closing the browser logs the
     * visitor out), anything else = that many idle minutes.
     */
    setSessionMinutes(value) {
      const next = Number(value)
      if (!Number.isFinite(next) || next < 0) {
        throw new Error('web-share-gate: 登录有效期必须是不小于 0 的分钟数')
      }
      sessionMinutes = Math.min(Math.round(next), SESSION_MINUTES_MAX)
      return gate.status()
    },
    /**
     * Invalidate every ticket already handed out. Rotating the signing key is
     * the only way to reach cookies sitting in browsers we cannot touch.
     */
    signOutAll() {
      authSecret = randomBytes(32).toString('hex')
      record({ kind: 'sessions-revoked' })
      return gate.status()
    },
    // ---- accounts -------------------------------------------------------
    /** Change where new per-user workspaces are created (existing dirs stay put). */
    setWorkspaceRoot(value) {
      const next = absolutePath(String(value ?? '').trim())
      if (!next) throw new Error('web-share-gate: 工作区根目录不能为空')
      if (!isAbsolutePath(next)) {
        throw new Error('web-share-gate: 工作区根目录必须是完整路径（如 D:\\user）')
      }
      workspaceRoot = next
      for (const entry of users) entry.workspace = join(workspaceRoot, entry.name)
      return gate.status()
    },
    /**
     * 三项存储位置一次改完：账号文件、登录记录、工作区根目录。
     * 账号文件只接受不存在的目标，避免把旧账号覆盖掉。
     */
    async setPaths(next = {}) {
      const previous = { statePath, loginLogPath }
      if (next.workspaceRoot !== undefined) gate.setWorkspaceRoot(next.workspaceRoot)
      if (next.loginsPath !== undefined) {
        const target = absolutePath(String(next.loginsPath ?? '').trim())
        if (!isAbsolutePath(target)) throw new Error('web-share-gate: 登录记录必须是完整路径')
        if (existsSync(target) && statSync(target).isDirectory()) {
          throw new Error('web-share-gate: 登录记录路径指向了一个目录')
        }
        loginLogPath = target
      }
      if (next.accountsPath !== undefined) {
        const target = absolutePath(String(next.accountsPath ?? '').trim())
        if (!isAbsolutePath(target)) throw new Error('web-share-gate: 账号文件必须是完整路径')
        if (!/\.json$/i.test(target)) throw new Error('web-share-gate: 账号文件必须是 .json 文件')
        if (existsSync(target) && statSync(target).isDirectory()) {
          throw new Error('web-share-gate: 账号文件路径指向了一个目录')
        }
        if (target !== statePath) {
          if (existsSync(target)) {
            // 只允许切到「本插件自己的空账号文件」，绝不覆盖别人的 JSON。
            let existing = {}
            let readable = true
            try {
              existing = JSON.parse(readFileSync(target, 'utf8')) ?? {}
            } catch {
              readable = false
            }
            const ours = readable && (Array.isArray(existing.users) || typeof existing.accountsPath === 'string')
            if (!ours) throw new Error('web-share-gate: 目标文件已存在且不是本插件的账号文件，换个文件名')
            if (Array.isArray(existing.users) && existing.users.length > 0) {
              throw new Error('web-share-gate: 目标文件里已有账号，换个文件名以免覆盖')
            }
          }
          statePath = target
        }
      }
      try {
        await persist()
      } catch (error) {
        statePath = previous.statePath
        loginLogPath = previous.loginLogPath
        throw error
      }
      return gate.status()
    },
    async addUser(name, password) {
      const clean = normalizeName(name)
      if (!isSafeUserName(clean)) {
        throw new Error('web-share-gate: 用户名只能用中英文、数字、下划线、点和短横线（1–20 个字符），且不能以点开头或结尾')
      }
      if (String(password ?? '').length < PASSWORD_MIN) {
        throw new Error(`web-share-gate: 密码至少 ${PASSWORD_MIN} 位`)
      }
      if (userByName(clean)) throw new Error('web-share-gate: 该用户名已存在')
      const salt = makeSalt()
      const entry = {
        name: clean,
        salt,
        hash: hashPassword(password, salt),
        createdAt: new Date().toISOString(),
        lastLoginAt: '',
        workspace: join(workspaceRoot, clean),
        workspaceId: '',
      }
      users.push(entry)
      await ensureWorkspace(entry).catch(() => {})
      return gate.status()
    },
    async removeUser(name, options = {}) {
      const entry = userByName(name)
      if (!entry) throw new Error('web-share-gate: 没有这个用户')
      const directory = entry.workspace || join(workspaceRoot, entry.name)
      const workspaceId = await dropWorkspace(entry, directory)
      let removedFiles = false
      if (options.deleteFiles === true) {
        removedFiles = await removeUserDirectory(directory, entry.name)
      }
      users.splice(users.indexOf(entry), 1)
      record({ kind: 'user-removed', user: entry.name, workspaceId, files: removedFiles })
      return gate.status()
    },
    setUserPassword(name, password) {
      const entry = userByName(name)
      if (!entry) throw new Error('web-share-gate: 没有这个用户')
      if (String(password ?? '').length < PASSWORD_MIN) {
        throw new Error(`web-share-gate: 密码至少 ${PASSWORD_MIN} 位`)
      }
      entry.salt = makeSalt()
      entry.hash = hashPassword(password, entry.salt)
      return gate.status()
    },
    clearLoginLog() {
      try {
        mkdirSync(dirname(loginLogPath), { recursive: true })
        writeFileSync(loginLogPath, '', 'utf8')
      } catch {}
      return gate.status()
    },
    /** 把“账号已删除但工作区还留着”的残留注册清掉（不动磁盘目录）。 */
    async pruneWorkspaces(options = {}) {
      const registry = ctx.workspaceRegistry
      if (!registry || typeof registry.delete !== 'function') {
        throw new Error('web-share-gate: 当前 DSH 没有提供工作区注册表')
      }
      const removed = []
      for (const entry of orphanWorkspaces()) {
        if (!entry.id) continue
        try {
          await registry.delete(entry.id)
          removed.push(entry.name)
          if (options.deleteFiles === true) {
            await removeUserDirectory(entry.path, entry.name).catch(() => false)
          }
        } catch (error) {
          ctx.logger?.warn?.(`web-share-gate: cannot prune ${entry.name}: ${error?.message ?? error}`)
        }
      }
      record({ kind: 'workspaces-pruned', count: removed.length, files: options.deleteFiles === true })
      return gate.status()
    },
  }

  // ---- Second HTTP endpoint ----------------------------------------------
  async function handleLogin(req, res, url) {
    if (req.method !== 'POST') {
      res.writeHead(405, { allow: 'POST' })
      res.end()
      return
    }
    let params
    try {
      const body = await readBody(req, 4096)
      params = new URLSearchParams(body.toString('utf8'))
    } catch {
      if (String(req.headers['x-gate-xhr'] ?? '') === '1') {
        res.writeHead(400, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
        res.end(JSON.stringify({ ok: false, error: '请求格式不正确' }))
      } else {
        res.writeHead(400)
        res.end()
      }
      return
    }
    const next = sanitizeNext(params.get('next'))
    const tunnel = isTunnelHost(req)
    // The login page submits over XHR; that path wants JSON back so a failure
    // can be shown in place instead of replacing the document.
    const wantsJson = String(req.headers['x-gate-xhr'] ?? '') === '1'
    const replyJson = (payload, status = 200, extra = {}) => {
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra })
      res.end(JSON.stringify(payload))
    }

    // ---- account login ---------------------------------------------------
    if (users.length > 0) {
      const name = normalizeName(params.get('username'))
      const password = String(params.get('password') ?? '')
      const user = userByName(name)
      const ip = req.socket?.remoteAddress ?? ''
      // Behind a tunnel every visitor arrives from 127.0.0.1, so an address-only
      // bucket let one stranger lock every account out for a minute. Known
      // accounts get their own bucket; unknown usernames share the per-address
      // one, which is what still caps spraying.
      const throttleKey = user ? `${ip}|${user.name}` : ip
      const lock = loginFailures.get(throttleKey)
      if (lock && lock.count >= LOGIN_FAILURE_LIMIT && Date.now() - lock.at < LOGIN_WINDOW_MS) {
        record({ kind: 'denied', reason: 'throttle', path: url.pathname, ip })
        if (wantsJson) {
          replyJson({ ok: false, error: '尝试次数过多，请等待一分钟后重试' })
          return
        }
        res.writeHead(200, { ...PAGE_HEADERS, 'x-gate-login': 'throttled' })
        res.end(loginPage(next, '尝试次数过多，请一分钟后再试', { kind: 'users', user: name }, tunnel))
        return
      }
      // Hash even for an unknown username, so the response time does not tell
      // an attacker which accounts exist.
      const candidate = hashPassword(password, user ? user.salt : timingSalt)
      const ok = Boolean(user) && safeEqual(candidate, user.hash)
      if (!ok) {
        const entry = lock && Date.now() - lock.at < LOGIN_WINDOW_MS ? lock : { count: 0, at: Date.now() }
        entry.count += 1
        entry.at = Date.now()
        loginFailures.set(throttleKey, entry)
        if (loginFailures.size > 500) {
          const oldest = loginFailures.keys().next()
          if (!oldest.done) loginFailures.delete(oldest.value)
        }
        logLogin(name, false, req)
        record({ kind: 'denied', reason: 'password', user: name, path: url.pathname, ip })
        if (wantsJson) {
          replyJson({ ok: false, error: '用户名或密码不正确' })
          return
        }
        // Answer a failed *form* with a readable page, never a bare 401: the
        // visitor must see 「用户名或密码不正确」, not the browser's error page.
        res.writeHead(200, { ...PAGE_HEADERS, 'x-gate-login': 'failed' })
        res.end(loginPage(next, '用户名或密码不正确', { kind: 'users', user: name }, tunnel))
        return
      }
      loginFailures.delete(throttleKey)
      user.lastLoginAt = new Date().toISOString()
      try {
        await ensureWorkspace(user)
      } catch (error) {
        ctx.logger?.warn?.(`web-share-gate: workspace for ${user.name} failed: ${error?.message ?? error}`)
      }
      logLogin(user.name, true, req)
      await persist()
      record({ kind: 'login', user: user.name, path: url.pathname, ip })
      if (wantsJson) {
        replyJson({ ok: true, next, user: user.name }, 200, { 'set-cookie': sessionCookieHeader(issueToken(user)) })
        return
      }
      res.writeHead(303, {
        'location': next,
        'cache-control': 'no-store',
        'set-cookie': sessionCookieHeader(issueToken(user)),
      })
      res.end()
      return
    }

    // ---- legacy single-passcode gate -------------------------------------
    if (!passcode) {
      record({ kind: 'denied', reason: 'unconfigured', path: url.pathname, ip: req.socket?.remoteAddress })
      if (wantsJson) {
        replyJson({ ok: false, error: '还没有配置任何账号，请联系管理员在 DSH 里添加' })
        return
      }
      res.writeHead(200, { ...PAGE_HEADERS, 'x-gate-login': 'unconfigured' })
      res.end(loginPage(next, undefined, { kind: 'closed' }, tunnel))
      return
    }
    const supplied = params.get('passcode') ?? ''
    const ok = safeEqual(supplied, passcode)
    if (!ok) {
      record({ kind: 'denied', reason: 'passcode', path: url.pathname, ip: req.socket?.remoteAddress })
      logLogin('', false, req)
      if (wantsJson) {
        replyJson({ ok: false, error: '口令不正确' })
        return
      }
      res.writeHead(200, { ...PAGE_HEADERS, 'x-gate-login': 'failed' })
      res.end(loginPage(next, '口令不正确', { kind: 'passcode' }, tunnel))
      return
    }
    logLogin('', true, req)
    if (wantsJson) {
      replyJson({ ok: true, next }, 200, {
        'set-cookie': `${PASSCODE_COOKIE}=${encodeURIComponent(passcode)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${COOKIE_MAX_AGE}`,
      })
      return
    }
    res.writeHead(303, {
      'location': next,
      'cache-control': 'no-store',
      'set-cookie': `${PASSCODE_COOKIE}=${encodeURIComponent(passcode)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${COOKIE_MAX_AGE}`,
    })
    res.end()
  }

  async function handleInner(req, res) {
    // A browser only ever sends origin-form targets. Absolute-form
    // (`GET http://x/ HTTP/1.1`) and network-path (`//host/path`) targets are
    // parsed differently by `new URL()` — `//api/file` becomes host `api`,
    // path `/file` — and that gap between parsers is where request smuggling
    // and path-confusion bugs live. Refuse them instead of guessing.
    const rawTarget = String(req.url ?? '/')
    if (!rawTarget.startsWith('/') || rawTarget.startsWith('//')) {
      record({ kind: 'denied', reason: 'bad-target', path: rawTarget.slice(0, 80), ip: req.socket?.remoteAddress })
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('bad request target')
      return
    }
    const url = new URL(req.url ?? '/', `http://${host}:${listeningPort ?? activePort}`)

    if (url.pathname === `${GATE_PREFIX}/login`) {
      if (req.method !== 'POST') {
        // Opening the login URL directly (bookmark, shared link, reload after a
        // failed POST) used to answer 405 and look like a dead end. Send the
        // browser back to the page it wanted; the auth check decides what it
        // sees there — the login form, or the app.
        res.writeHead(303, {
          'location': sanitizeNext(url.searchParams.get('next')),
          'cache-control': 'no-store',
        })
        res.end()
        return
      }
      await handleLogin(req, res, url)
      return
    }
    if (url.pathname === `${GATE_PREFIX}/logout`) {
      const who = parseCookies(req.headers.cookie)[SESSION_COOKIE]
      const session = who === undefined ? undefined : readToken(safeDecode(who))
      record({ kind: 'logout', user: session?.user?.name ?? '', ip: req.socket?.remoteAddress })
      res.writeHead(303, {
        'location': '/',
        'cache-control': 'no-store',
        'set-cookie': [
          `${PASSCODE_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
          `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
        ],
      })
      res.end()
      return
    }
    if (url.pathname === `${GATE_PREFIX}/health`) {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify(gate.publicStatus()))
      return
    }
    if (url.pathname === `${GATE_PREFIX}/diag`) {
      res.writeHead(200, DIAG_HEADERS)
      res.end(diagPage())
      return
    }

    // The gate's own namespace never goes upstream: the proxy carries the owner
    // credential, so `/web-share-gate/api` through the gate would let a visitor
    // manage accounts. `url.pathname` is already dot-normalised by `new URL`.
    if (isInternalPath(url.pathname)) {
      record({ kind: 'denied', reason: 'internal-path', path: url.pathname, ip: req.socket?.remoteAddress })
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('not found')
      return
    }

    const access = resolveAccess(req, url)
    if (!access) {
      record({ kind: 'denied', reason: 'auth', path: url.pathname, ip: req.socket?.remoteAddress })
      const mode = users.length > 0
        ? { kind: 'users' }
        : passcode.length > 0 ? { kind: 'passcode' } : { kind: 'closed' }
      // A stale ticket is worse than none: it keeps being sent on every request
      // and makes the browser look half-logged-in. Drop it here so the login
      // page is the single, honest state.
      const stale = parseCookies(req.headers.cookie)[SESSION_COOKIE] !== undefined
      const headers = { 'cache-control': 'no-store' }
      if (stale) headers['set-cookie'] = `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
      if (req.method === 'GET' && String(req.headers.accept ?? '').includes('text/html')) {
        // 200, not 401: this is a UI screen, and some mobile browsers replace a
        // 401 navigation body with their own "page can't be reached" error.
        // The gate is still closed — the screen just has to be readable.
        res.writeHead(200, { ...headers, ...PAGE_HEADERS })
        res.end(loginPage(`${url.pathname}${url.search}`, undefined, mode, isTunnelHost(req)))
      } else {
        res.writeHead(401, { ...headers, 'content-type': 'text/plain; charset=utf-8' })
        res.end('login required')
      }
      return
    }

    // `/api/file` reads any absolute path on this machine (DSH itself relies on
    // the connection layer as the only guard). A visitor must not be able to
    // turn the shared link into "read C://Users//...//.dsh//.credentials.yaml".
    if (!fileRequestAllowed(url, access)) {
      record({
        kind: 'denied',
        reason: 'file-scope',
        path: url.pathname,
        user: access.kind === 'user' ? access.user.name : '',
        ip: req.socket?.remoteAddress,
      })
      res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('file outside your workspace')
      return
    }

    await ensureOwner()
    req.gateAccess = access
    if (access.kind === 'user' && access.exp !== undefined) {
      // Sliding window: renew once less than half the ticket's life is left, so
      // an active reader is never kicked out mid-conversation, while an idle
      // visitor still has to log in again.
      const ttl = sessionTtlMs()
      if (access.exp - Date.now() < ttl / 2) {
        try {
          res.setHeader('set-cookie', sessionCookieHeader(issueToken(access.user)))
        } catch {}
      }
    }
    record({
      kind: 'proxy',
      method: req.method,
      path: url.pathname,
      user: access.kind === 'user' ? access.user.name : '',
      ip: req.socket?.remoteAddress,
    })
    proxyRequest(req, res)
  }

  async function listen(port) {
    await ensureOwner().catch(() => {})
    server = createServer((req, res) => {
      handleInner(req, res).catch((error) => {
        // The stack stays in the host log; a visitor gets a bare status so file
        // paths and internals are not published on the shared link.
        ctx.logger?.warn?.(`web-share-gate: request failed: ${error?.stack ?? error}`)
        try {
          if (!res.headersSent) res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
          res.end('internal error')
        } catch {}
      })
    })
    // Keep every live socket so Stop can actually cut visitors off instead of
    // waiting for keep-alive and WebSocket connections to end by themselves.
    server.on('connection', (socket) => {
      openSockets.add(socket)
      socket.on('close', () => openSockets.delete(socket))
      socket.on('error', () => {})
    })
    server.on('upgrade', (req, socket, head) => {
      openSockets.add(socket)
      socket.on('close', () => openSockets.delete(socket))
      try {
        proxyUpgrade(req, socket, head)
      } catch {
        try { socket.destroy() } catch {}
      }
    })
    await new Promise((resolvePromise, rejectPromise) => {
      const onError = (error) => rejectPromise(error)
      server.once('error', onError)
      server.listen(port, host, () => {
        server.off('error', onError)
        listeningPort = server.address().port
        resolvePromise()
      })
    })
    ctx.logger?.info?.(`web-share-gate listening on http://${host}:${listeningPort}`)
  }

  /**
   * Stop listening *now*. `server.close()` on its own only stops accepting new
   * connections and then waits for every keep-alive / WebSocket socket to go
   * away by itself — with a visitor connected that never happens, which is why
   * the Stop button appeared to do nothing. Destroying the tracked sockets is
   * what makes Stop behave like a switch.
   */
  async function closeAll() {
    const closing = server
    server = undefined
    listeningPort = undefined
    const closed = closing
      ? new Promise((resolvePromise) => {
          try {
            closing.close(() => resolvePromise())
          } catch {
            resolvePromise()
          }
        })
      : Promise.resolve()
    if (closing) {
      try {
        closing.closeAllConnections?.()
      } catch {}
    }
    for (const socket of openSockets) {
      try { socket.destroy() } catch {}
    }
    openSockets.clear()
    // A stuck socket must never hold the panel's Stop button hostage.
    await Promise.race([closed, new Promise((resolvePromise) => setTimeout(resolvePromise, 800))])
  }

  // ---- Desktop panel API (owner page only) -------------------------------
  async function handlePanel(req, res, peer) {
    // Belt and braces: `handleInner` already 404s the panel namespace, but if a
    // future route shape slips past that check the relay marker still stops a
    // visitor from managing accounts with the owner's own cookie.
    if (req.headers['x-dsh-gate-relay'] !== undefined) {
      res.writeHead(403, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify({ ok: false, error: 'not available through the share gate' }))
      return
    }
    // DSH 0.3.0 hands the admitted Peer to the handler and its `admit()` reaches
    // into `connection.authentication`, which throws unless that nested service
    // was injected. The route already declares `auth: 'required'`, so use the
    // Peer it passes and only admit by hand on older hosts, which pass none.
    if (peer === undefined) {
      try {
        const admission = connection.admit(req)
        if (admission && 'rejection' in admission) {
          res.writeHead(admission.rejection)
          res.end()
          return
        }
      } catch (error) {
        ctx.logger?.warn?.(`web-share-gate: panel admission failed: ${error?.message ?? error}`)
        res.writeHead(403, { 'content-type': 'application/json', 'cache-control': 'no-store' })
        res.end(JSON.stringify({ ok: false, error: 'forbidden' }))
        return
      }
    }

    // Only JSON is accepted. Without this a cross-site `no-cors` POST with a
    // text/plain body would still be parsed as JSON (and executed as an action).
    if (!String(req.headers['content-type'] ?? '').toLowerCase().includes('application/json')) {
      res.writeHead(415, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify({ ok: false, error: 'content-type must be application/json' }))
      return
    }

    let payload = {}
    try {
      const body = await readBody(req, 256 * 1024)
      payload = body.length === 0 ? {} : JSON.parse(body.toString('utf8'))
    } catch {
      res.writeHead(400, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: false, error: 'invalid JSON body' }))
      return
    }

    const action = typeof payload.action === 'string' ? payload.action : ''
    try {
      let status
      switch (action) {
        case 'status': status = gate.status(); break
        case 'start': status = await gate.start(); break
        case 'stop': status = await gate.stop(); break
        case 'setPort': status = await gate.setPort(payload.port); break
        case 'setWorkspace': status = gate.setWorkspace(payload.workspace); break
        case 'setSessions': status = gate.setSessions(payload.sessions); break
        case 'removeSession': status = gate.removeSession(payload.sessionId); break
        case 'shareCurrentSession': status = gate.shareCurrentSession(); break
        case 'setPasscode': status = gate.setPasscode(payload.passcode); break
        case 'setSessionMinutes': status = gate.setSessionMinutes(payload.sessionMinutes); break
        case 'signOutAll': status = gate.signOutAll(); break
        case 'setWorkspaceRoot': status = gate.setWorkspaceRoot(payload.workspaceRoot); break
        case 'setPaths': status = await gate.setPaths({
          accountsPath: payload.accountsPath,
          loginsPath: payload.loginsPath,
          workspaceRoot: payload.workspaceRoot,
        }); break
        case 'addUser': status = await gate.addUser(payload.name, payload.password); break
        case 'removeUser': status = await gate.removeUser(payload.name, { deleteFiles: payload.deleteFiles === true }); break
        case 'setUserPassword': status = gate.setUserPassword(payload.name, payload.password); break
        case 'clearLoginLog': status = gate.clearLoginLog(); break
        case 'pruneWorkspaces': status = await gate.pruneWorkspaces({ deleteFiles: payload.deleteFiles === true }); break
        default:
          throw new Error(`web-share-gate: unknown panel action ${JSON.stringify(action)}`)
      }
      await persist()
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify({ ok: true, status }))
    } catch (error) {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
      res.end(JSON.stringify({ ok: false, error: error?.message ?? String(error) }))
    }
  }

  async function persist() {
    const snapshot = {
      enabled: Boolean(server),
      port: activePort,
      host,
      allowRemote,
      sharedWorkspace,
      sharedSessions: [...sharedSessions],
      passcode,
      requirePasscode,
      workspaceRoot,
      loginsPath: loginLogPath,
      sessionMinutes,
      authSecret,
      users: users.map((entry) => ({
        name: entry.name,
        salt: entry.salt,
        hash: entry.hash,
        createdAt: entry.createdAt,
        lastLoginAt: entry.lastLoginAt,
      })),
    }
    try {
      mkdirSync(dirname(statePath), { recursive: true })
      writeFileSync(statePath, JSON.stringify(snapshot, null, 2), 'utf8')
      if (statePath !== bootPath) {
        // 自定义账号文件时，入口文件只留一条指针，保证重启后还找得到。
        mkdirSync(dirname(bootPath), { recursive: true })
        writeFileSync(bootPath, JSON.stringify({
          accountsPath: statePath,
          loginsPath: loginLogPath,
        }, null, 2), 'utf8')
      }
    } catch (error) {
      throw new Error(`web-share-gate: cannot write ${statePath}: ${error?.message ?? error}`)
    }
    const entry = ctx.fiber?.entry
    const editor = ctx.get('configEditor')
    if (entry !== undefined && editor !== undefined) {
      // Secrets and password hashes live only in the plugin-owned state file;
      // never mirror them into the profile patch.
      const { passcode: _passcode, authSecret: _authSecret, users: _users, ...row } = snapshot
      try {
        await editor.edit(entry, (current) => ({ ...current, ...row }))
      } catch {}
    }
  }

  const disposePanelRoute = ctx.effect(
    () =>
      webServer.register({
        kind: 'prefix',
        path: PANEL_PATH,
        // DSH 0.3.0 defaults every route to 'required'; keep it explicit.
        auth: 'required',
        handler: (req, res, peer) => {
          handlePanel(req, res, peer).catch((error) => {
            try {
              res.writeHead(500, { 'content-type': 'application/json' })
              res.end(JSON.stringify({ ok: false, error: error?.message ?? 'internal error' }))
            } catch {}
          })
        },
      }),
    'web-share-gate: panel api',
  )

  // ---- Lifecycle ---------------------------------------------------------
  const disposeEndpoint = ctx.effect(() => {
    // Write the rotated key (and the new session policy) straight back, so the
    // upgrade survives a restart instead of re-rotating on every boot.
    if (rotateOnUpgrade) void persist().catch(() => {})
    if (startEnabled && (sharedWorkspace || (users.length > 0 && workspaceRoot))) {
      listen(activePort).catch((error) => {
        ctx.logger?.warn?.(`web-share-gate: could not listen on ${host}:${activePort}: ${error.message}`)
      })
    }
    return () => {
      void closeAll()
    }
  }, 'web-share-gate: endpoint')

  return () => {
    disposePanelRoute()
    disposeEndpoint()
  }
}
