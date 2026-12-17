/**
 * Web Share Gate — Client half (desktop permission panel).
 *
 * Only `react` is a platform seed word here; everything else comes from the
 * injected Cordis context. Host calls go through the plugin's own owner-only
 * HTTP route, never through a module that the browser table does not provide.
 */
window.__ModuleLoader__.load({
  id: '@local/web-share-gate',
  factory(require) {
    var React = require('react')
    var h = React.createElement
    var useState = React.useState
    var useEffect = React.useEffect
    var useCallback = React.useCallback

    var API = '/web-share-gate/api'
    var STYLE_ID = 'web-share-gate-style'

    var STR = {
      en: {
        title: 'Web share gate',
        running: 'Listening',
        stopped: 'Stopped',
        port: 'Port',
        url: 'URL',
        start: 'Start',
        stop: 'Stop',
        save: 'Apply',
        copy: 'Copy link',
        copied: 'Copied',
        users: 'Accounts',
        name: 'Username',
        password: 'Password',
        create: 'Create',
        cancel: 'Cancel',
        resetPassword: 'Reset password',
        remove: 'Delete',
        addUser: 'New account',
        addUserTitle: 'New account',
        editPassTitle: 'Reset password',
        passConfirm: 'Repeat password',
        nameInvalid: 'Use letters, digits, Chinese, _ . - (1–20 chars)',
        passShort: 'Password needs at least 4 characters',
        passMismatch: 'The two passwords differ',
        lastLogin: 'Last login',
        never: 'never',
        noUsers: 'No account yet. Until the first account exists the gate keeps the legacy shared passcode.',
        workspaceRoot: 'Workspace root folder',
        storage: 'Storage locations',
        accountsFile: 'Account file',
        loginFile: 'Login history',
        pluginDir: 'Plugin folder',
        pluginLocked: 'fixed',
        pathsHint: 'Account file must be a new .json path (existing files are never overwritten). The login history is appended to. The plugin folder cannot be moved — the running plugin lives there.',
        clearLog: 'Clear history',
        deleteQuestion: 'Delete this account and remove its workspace from DSH?',
        deleteFiles: 'Also delete the workspace folder on disk (chat history, cannot be undone)',
        confirmDelete: 'Confirm delete',
        orphans: 'stale workspaces',
        prune: 'Clean up',
        audit: 'Recent access',
        noAudit: 'No access yet',
        conn: 'connections',
        throttleHint: 'Login failures are counted per account: 10 wrong tries lock that account for a minute. Other accounts are unaffected.',
        session: 'Login lasts',
        sessionHint: '0 = log in again after the browser closes (default). Any other number = that many idle minutes before the visitor has to log in again.',
        sessionMin: 'min',
        signOutAll: 'Log out every device',
        signOutDone: 'All signed-in devices were logged out',
        hint: 'Visitors only chat. Files, terminals, plugins, settings, account and power stay closed, and every account sees only its own workspace history.',
      },
      zh: {
        title: '网页分享网关',
        running: '监听中',
        stopped: '已停止',
        port: '端口',
        url: 'URL',
        start: '启动',
        stop: '停止',
        save: '应用',
        copy: '复制链接',
        copied: '已复制',
        users: '用户账号',
        name: '用户名',
        password: '密码',
        create: '创建',
        cancel: '取消',
        resetPassword: '改密码',
        remove: '删除',
        addUser: '新建用户',
        addUserTitle: '新建用户',
        editPassTitle: '修改密码',
        passConfirm: '确认密码',
        nameInvalid: '用户名只能包含中英文、数字、下划线、点和短横线（1–20 位）',
        passShort: '密码至少 4 位',
        passMismatch: '两次输入的密码不一致',
        lastLogin: '最近登录',
        never: '从未登录',
        noUsers: '还没有用户。存在第一个用户之前，网关仍按旧版共享口令放行。',
        workspaceRoot: '工作区根目录',
        storage: '保存位置',
        accountsFile: '账号与密码（已加密）',
        loginFile: '登录记录',
        pluginDir: '插件目录',
        pluginLocked: '不可更改',
        pathsHint: '账号文件请填一个尚不存在的 .json 路径（不会覆盖已有文件）；登录记录为追加写入。插件目录是插件运行位置，改了插件就跑不起来。',
        clearLog: '清空记录',
        deleteQuestion: '删除这个账号，并从 DSH 中移除它的工作区？',
        deleteFiles: '同时删除磁盘上的工作区目录（含聊天记录，不可恢复）',
        confirmDelete: '确认删除',
        orphans: '个残留工作区',
        prune: '清理',
        audit: '最近访问',
        noAudit: '暂无访问记录',
        conn: '个连接',
        throttleHint: '登录失败按账号计数：同一账号连错 10 次锁 1 分钟，其他账号不受影响。',
        session: '登录有效期',
        sessionHint: '填 0 = 关掉浏览器就要重新登录（默认）。填其它分钟数 = 该时长内无操作才失效。',
        sessionMin: '分钟',
        signOutAll: '让所有设备退出登录',
        signOutDone: '已让所有已登录设备退出',
        hint: '访客只能对话。文件、终端、插件、设置、账号与关机全部关闭，且每个用户只能看到自己工作区的历史。',
      },
    }

    var lang = 'zh'
    function t(key) {
      var dict = STR[lang] || STR.en
      return dict[key] !== undefined ? dict[key] : (STR.en[key] !== undefined ? STR.en[key] : key)
    }

    var CSS = [
      '.wsg{display:flex;flex-direction:column;gap:16px;max-width:780px;font-size:13px;color:var(--dsw-alias-label-primary)}',
      '.wsg-card{background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l1);border-radius:10px;padding:16px}',
      '.wsg-head{display:flex;align-items:center;gap:10px;margin-bottom:6px}',
      '.wsg-title{font-size:15px;font-weight:650}',
      '.wsg-sub{font-size:13px;font-weight:600}',
      '.wsg-pill{font-size:11px;padding:2px 8px;border-radius:999px;border:1px solid var(--dsw-alias-border-l1)}',
      '.wsg-on{color:var(--dsw-alias-state-success-primary);border-color:var(--dsw-alias-state-success-primary)}',
      '.wsg-off{color:var(--dsw-alias-label-secondary)}',
      '.wsg-row{display:flex;align-items:center;gap:10px;margin-top:10px}',
      '.wsg-label{flex:0 0 150px;font-size:12px;color:var(--dsw-alias-label-secondary)}',
      '.wsg-grow{flex:1;min-width:0}',
      '.wsg-input{width:100%;box-sizing:border-box;padding:6px 10px;border-radius:8px;border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-base);color:inherit;font:inherit}',
      '.wsg-btn{border:1px solid var(--dsw-alias-border-l2);background:transparent;color:inherit;border-radius:8px;padding:6px 14px;font-size:12px;cursor:pointer;white-space:nowrap}',
      '.wsg-btn:hover{border-color:var(--dsw-alias-brand-primary)}',
      '.wsg-btn:disabled{opacity:.45;cursor:not-allowed}',
      // DSH 0.3.0 起 brand-primary 在深色主题下是接近白色，写死 #fff 会白底白字；
      // label-primary-foreground 是配套的前景色（浅色主题白、深色主题黑）。
      '.wsg-primary{background:var(--dsw-alias-brand-primary);border-color:var(--dsw-alias-brand-primary);color:var(--dsw-alias-label-primary-foreground,#fff)}',
      '.wsg-list{display:flex;flex-direction:column;gap:6px;max-height:260px;overflow:auto;margin-top:10px}',
      '.wsg-item{display:flex;align-items:center;gap:10px;padding:7px 10px;border:1px solid var(--dsw-alias-border-l1);border-radius:8px}',
      '.wsg-mono{font-family:ui-monospace,monospace;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
      '.wsg-dim{color:var(--dsw-alias-label-secondary)}',
      '.wsg-err{color:var(--dsw-alias-state-error-primary);font-size:12px;margin-top:10px}',
      '.wsg-hint{font-size:12px;color:var(--dsw-alias-label-secondary);line-height:1.5;margin-top:8px}',
      '.wsg-url{font-family:ui-monospace,monospace;font-size:12px;background:var(--dsw-alias-bg-base);padding:5px 9px;border-radius:6px;border:1px solid var(--dsw-alias-border-l1);overflow:auto}',
      '.wsg-avatar{width:24px;height:24px;border-radius:50%;background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l1);display:flex;align-items:center;justify-content:center;font-size:11px;flex:0 0 auto}',
      '.wsg-warn{font-size:12px;color:var(--dsw-alias-state-error-primary);margin-top:8px;line-height:1.5}',
      '.wsg-backdrop{position:fixed;left:0;top:0;right:0;bottom:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:2147483000}',
      '.wsg-modal{width:min(380px,90vw);background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l1);border-radius:12px;padding:18px;box-shadow:0 12px 40px rgba(0,0,0,.3)}',
      '.wsg-modal-title{font-size:14px;font-weight:600;margin-bottom:12px}',
      '.wsg-field{display:flex;flex-direction:column;gap:6px;margin-bottom:10px;font-size:12px;color:var(--dsw-alias-label-secondary)}',
      '.wsg-modal-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:14px}',
    ].join('')

    function ensureStyles() {
      if (typeof document === 'undefined') return function () {}
      var existing = document.getElementById(STYLE_ID)
      if (existing) return function () {}
      var el = document.createElement('style')
      el.id = STYLE_ID
      el.setAttribute('data-plugin', '@local/web-share-gate')
      el.textContent = CSS
      document.head.appendChild(el)
      return function () {
        if (el.parentNode) el.parentNode.removeChild(el)
      }
    }

    function callApi(action, extra) {
      var body = { action: action }
      if (extra) for (var key in extra) body[key] = extra[key]
      return fetch(API, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      }).then(function (response) {
        return response.json().then(function (payload) {
          if (!payload || payload.ok !== true) throw new Error((payload && payload.error) || 'request failed')
          return payload.status
        })
      })
    }

    function formatTime(value) {
      if (!value) return ''
      var date = new Date(value)
      if (isNaN(date.getTime())) return ''
      return date.toLocaleString()
    }

    function Panel() {
      var state = useState(null)
      var status = state[0]
      var setStatus = state[1]

      var portState = useState('25567')
      var port = portState[0]
      var setPort = portState[1]

      var rootState = useState('')
      var root = rootState[0]
      var setRoot = rootState[1]

      var accState = useState('')
      var accountsPath = accState[0]
      var setAccountsPath = accState[1]

      var logState = useState('')
      var loginsPath = logState[0]
      var setLoginsPath = logState[1]

      var dialogState = useState('')
      var dialog = dialogState[0]
      var setDialog = dialogState[1]

      var dialogUserState = useState('')
      var dialogUser = dialogUserState[0]
      var setDialogUser = dialogUserState[1]

      var dlgNameState = useState('')
      var dlgName = dlgNameState[0]
      var setDlgName = dlgNameState[1]

      var dlgPassState = useState('')
      var dlgPass = dlgPassState[0]
      var setDlgPass = dlgPassState[1]

      var dlgPass2State = useState('')
      var dlgPass2 = dlgPass2State[0]
      var setDlgPass2 = dlgPass2State[1]

      var dlgErrState = useState('')
      var dlgError = dlgErrState[0]
      var setDlgError = dlgErrState[1]

      var delState = useState('')
      var deleting = delState[0]
      var setDeleting = delState[1]

      var delFilesState = useState(false)
      var deleteFiles = delFilesState[0]
      var setDeleteFiles = delFilesState[1]

      var busyState = useState(false)
      var busy = busyState[0]
      var setBusy = busyState[1]

      var errorState = useState(null)
      var error = errorState[0]
      var setError = errorState[1]

      var copiedState = useState(false)
      var copied = copiedState[0]
      var setCopied = copiedState[1]

      var sessionState = useState('0')
      var sessionMinutes = sessionState[0]
      var setSessionMinutes = sessionState[1]

      var noteState = useState('')
      var note = noteState[0]
      var setNote = noteState[1]

      var apply = useCallback(function (next) {
        setStatus(next)
        if (!next) return
        setPort(String(next.port))
        setRoot(next.workspaceRoot || '')
        setSessionMinutes(String(next.sessionMinutes === undefined ? 0 : next.sessionMinutes))
        var paths = next.paths || {}
        setAccountsPath(paths.accounts || '')
        setLoginsPath(paths.logins || '')
      }, [])

      var refresh = useCallback(function () {
        callApi('status').then(function (next) {
          apply(next)
          setError(null)
        }).catch(function (e) {
          setError(String(e && e.message ? e.message : e))
        })
      }, [apply])

      useEffect(function () {
        refresh()
      }, [refresh])

      var run = useCallback(function (action, extra) {
        setBusy(true)
        setError(null)
        return callApi(action, extra).then(function (next) {
          apply(next)
          return true
        }).catch(function (e) {
          setError(String(e && e.message ? e.message : e))
          return false
        }).then(function (ok) {
          setBusy(false)
          return ok
        })
      }, [apply])

      var enabled = Boolean(status && status.enabled)
      var url = status && status.url ? status.url : null
      var users = (status && status.users) || []
      var orphans = (status && status.orphans) || []
      var audit = (status && status.audit) || []
      var paths = (status && status.paths) || {}

      function copyLink() {
        var target = url || ('http://127.0.0.1:' + port + '/')
        if (!navigator.clipboard) {
          setError('clipboard unavailable')
          return
        }
        navigator.clipboard.writeText(target).then(function () {
          setCopied(true)
          setTimeout(function () { setCopied(false) }, 1500)
        }).catch(function () {
          setError('clipboard unavailable')
        })
      }

      function openAdd() {
        setDialog('add')
        setDialogUser('')
        setDlgName('')
        setDlgPass('')
        setDlgPass2('')
        setDlgError('')
        setDeleting('')
      }

      function openPassword(name) {
        setDialog('pass')
        setDialogUser(name)
        setDlgName(name)
        setDlgPass('')
        setDlgPass2('')
        setDlgError('')
        setDeleting('')
      }

      function closeDialog() {
        setDialog('')
        setDlgError('')
        setDlgPass('')
        setDlgPass2('')
      }

      function submitDialog() {
        var adding = dialog === 'add'
        var name = adding ? String(dlgName || '').trim() : dialogUser
        if (!name) { setDlgError(t('name') + ' ?'); return }
        if (!/^[A-Za-z0-9_\u4e00-\u9fa5.-]{1,20}$/.test(name)) { setDlgError(t('nameInvalid')); return }
        if (String(dlgPass || '').length < 4) { setDlgError(t('passShort')); return }
        if (dlgPass !== dlgPass2) { setDlgError(t('passMismatch')); return }
        setBusy(true)
        setDlgError('')
        callApi(adding ? 'addUser' : 'setUserPassword', { name: name, password: dlgPass })
          .then(function (next) {
            apply(next)
            closeDialog()
          })
          .catch(function (e) {
            setDlgError(String(e && e.message ? e.message : e))
          })
          .then(function () {
            setBusy(false)
          })
      }

      function confirmDelete(name) {
        run('removeUser', { name: name, deleteFiles: deleteFiles }).then(function (ok) {
          if (ok) { setDeleting(''); setDeleteFiles(false) }
        })
      }

      function savePaths() {
        run('setPaths', { accountsPath: accountsPath, loginsPath: loginsPath, workspaceRoot: root })
      }

      var rows = []

      rows.push(h('div', { className: 'wsg-card', key: 'head' },
        h('div', { className: 'wsg-head' },
          h('span', { className: 'wsg-title' }, t('title')),
          h('span', { className: 'wsg-pill ' + (enabled ? 'wsg-on' : 'wsg-off') }, enabled ? t('running') : t('stopped')),
          enabled && status ? h('span', { className: 'wsg-dim' }, status.connections + ' ' + t('conn')) : null
        ),
        h('div', { className: 'wsg-hint' }, t('hint')),
        h('div', { className: 'wsg-row' },
          h('span', { className: 'wsg-label' }, t('port')),
          h('div', { className: 'wsg-grow', style: { maxWidth: 150 } },
            h('input', {
              className: 'wsg-input',
              value: port,
              inputMode: 'numeric',
              onChange: function (e) { setPort(String(e.target.value).replace(/[^0-9]/g, '')) },
            })
          ),
          h('button', { className: 'wsg-btn', disabled: busy, onClick: function () { run('setPort', { port: Number(port) }) } }, t('save')),
          h('div', { className: 'wsg-grow' }),
          h('button', {
            className: 'wsg-btn ' + (enabled ? '' : 'wsg-primary'),
            disabled: busy,
            onClick: function () { run(enabled ? 'stop' : 'start') },
          }, enabled ? t('stop') : t('start'))
        ),
        url ? h('div', { className: 'wsg-row' },
          h('span', { className: 'wsg-label' }, t('url')),
          h('div', { className: 'wsg-url wsg-grow' }, url),
          h('button', { className: 'wsg-btn', onClick: copyLink }, copied ? t('copied') : t('copy'))
        ) : null,
        h('div', { className: 'wsg-row', style: { flexWrap: 'wrap' } },
          h('span', { className: 'wsg-label' }, t('session')),
          h('div', { className: 'wsg-grow', style: { maxWidth: 110 } },
            h('input', {
              className: 'wsg-input',
              value: sessionMinutes,
              inputMode: 'numeric',
              onChange: function (e) { setSessionMinutes(String(e.target.value).replace(/[^0-9]/g, '')) },
            })
          ),
          h('span', { className: 'wsg-dim', style: { fontSize: 12 } }, t('sessionMin')),
          h('button', {
            className: 'wsg-btn',
            disabled: busy,
            onClick: function () { run('setSessionMinutes', { sessionMinutes: Number(sessionMinutes) }) },
          }, t('save')),
          h('div', { className: 'wsg-grow' }),
          h('button', {
            className: 'wsg-btn',
            disabled: busy,
            onClick: function () {
              run('signOutAll').then(function (ok) {
                if (!ok) return
                setNote(t('signOutDone'))
                setTimeout(function () { setNote('') }, 3000)
              })
            },
          }, t('signOutAll'))
        ),
        h('div', { className: 'wsg-hint', style: { marginTop: 2 } }, t('sessionHint')),
        note ? h('div', { className: 'wsg-hint' }, note) : null,
        error ? h('div', { className: 'wsg-err' }, error) : null
      ))

      var userRows = users.length === 0
        ? [h('div', { className: 'wsg-dim', key: 'empty', style: { fontSize: 12, marginTop: 8 } }, t('noUsers'))]
        : users.map(function (entry) {
          var initial = String(entry.name || '?').slice(0, 1).toUpperCase()
          var isDeleting = deleting === entry.name
          var actions
          if (isDeleting) {
            actions = h('div', { style: { width: '100%', marginTop: 6 } },
              h('div', { className: 'wsg-warn', style: { marginTop: 0 } }, t('deleteQuestion')),
              h('label', { style: { display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, marginTop: 6, cursor: 'pointer' } },
                h('input', {
                  type: 'checkbox',
                  checked: deleteFiles,
                  onChange: function (e) { setDeleteFiles(e.target.checked) },
                }),
                h('span', null, t('deleteFiles'))
              ),
              h('div', { style: { display: 'flex', gap: 6, marginTop: 8 } },
                h('button', { className: 'wsg-btn wsg-primary', disabled: busy, onClick: function () { confirmDelete(entry.name) } }, t('confirmDelete')),
                h('button', { className: 'wsg-btn', onClick: function () { setDeleting(''); setDeleteFiles(false) } }, t('cancel'))
              )
            )
          } else {
            actions = h('div', { style: { display: 'flex', gap: 6, flex: '0 0 auto' } },
              h('button', { className: 'wsg-btn', disabled: busy, onClick: function () { openPassword(entry.name) } }, t('resetPassword')),
              h('button', { className: 'wsg-btn', disabled: busy, onClick: function () { setDeleting(entry.name); setDeleteFiles(false) } }, t('remove'))
            )
          }
          return h('div', { className: 'wsg-item', key: entry.name, style: { flexWrap: 'wrap' } },
            h('div', { className: 'wsg-avatar' }, initial),
            h('div', { className: 'wsg-grow', style: { minWidth: 120 } },
              h('div', { style: { fontSize: 13 } }, entry.name),
              h('div', { className: 'wsg-mono wsg-dim', style: { fontSize: 11 }, title: entry.workspace }, entry.workspace || '')
            ),
            h('div', { className: 'wsg-dim', style: { fontSize: 11, flex: '0 0 auto' } },
              t('lastLogin') + ': ' + (entry.lastLoginAt ? formatTime(entry.lastLoginAt) : t('never'))),
            actions
          )
        })

      rows.push(h('div', { className: 'wsg-card', key: 'users' },
        h('div', { className: 'wsg-head' },
          h('span', { className: 'wsg-sub' }, t('users')),
          h('div', { className: 'wsg-grow' }),
          orphans.length > 0
            ? h('button', {
                className: 'wsg-btn',
                disabled: busy,
                title: orphans.join(', '),
                onClick: function () { run('pruneWorkspaces') },
              }, t('prune') + ' ' + orphans.length + ' ' + t('orphans'))
            : null,
          h('span', { className: 'wsg-dim', style: { fontSize: 12 } }, String(users.length)),
          h('button', { className: 'wsg-btn wsg-primary', disabled: busy, onClick: openAdd }, t('addUser'))
        ),
        h('div', { className: 'wsg-list' }, userRows),
        h('div', { className: 'wsg-hint', style: { marginTop: 8 } }, t('throttleHint'))
      ))

      rows.push(h('div', { className: 'wsg-card', key: 'storage' },
        h('div', { className: 'wsg-head' },
          h('span', { className: 'wsg-sub' }, t('storage')),
          h('div', { className: 'wsg-grow' }),
          h('button', { className: 'wsg-btn', disabled: busy, onClick: function () { run('clearLoginLog') } }, t('clearLog'))
        ),
        h('div', { className: 'wsg-row' },
          h('span', { className: 'wsg-label' }, t('accountsFile')),
          h('input', {
            className: 'wsg-input wsg-grow',
            value: accountsPath,
            placeholder: paths.accounts || '',
            onChange: function (e) { setAccountsPath(e.target.value) },
          })
        ),
        h('div', { className: 'wsg-row' },
          h('span', { className: 'wsg-label' }, t('loginFile')),
          h('input', {
            className: 'wsg-input wsg-grow',
            value: loginsPath,
            placeholder: paths.logins || '',
            onChange: function (e) { setLoginsPath(e.target.value) },
          })
        ),
        h('div', { className: 'wsg-row' },
          h('span', { className: 'wsg-label' }, t('workspaceRoot')),
          h('input', {
            className: 'wsg-input wsg-grow',
            value: root,
            placeholder: 'C:\\path\\to\\gate-users',
            onChange: function (e) { setRoot(e.target.value) },
          })
        ),
        h('div', { className: 'wsg-row' },
          h('span', { className: 'wsg-label' }, t('pluginDir')),
          h('div', { className: 'wsg-url wsg-grow' }, paths.plugin || ''),
          h('span', { className: 'wsg-dim', style: { fontSize: 11, flex: '0 0 auto' } }, t('pluginLocked'))
        ),
        h('div', { className: 'wsg-row' },
          h('div', { className: 'wsg-grow' }),
          h('button', { className: 'wsg-btn wsg-primary', disabled: busy, onClick: savePaths }, t('save'))
        ),
        h('div', { className: 'wsg-hint' }, t('pathsHint'))
      ))

      rows.push(h('div', { className: 'wsg-card', key: 'audit' },
        h('div', { className: 'wsg-head' }, h('span', { className: 'wsg-sub' }, t('audit'))),
        audit.length === 0
          ? h('div', { className: 'wsg-dim', style: { fontSize: 12, marginTop: 8 } }, t('noAudit'))
          : h('div', { className: 'wsg-list' },
              audit.slice().reverse().map(function (entry, index) {
                return h('div', { className: 'wsg-item', key: String(entry.at) + '-' + index },
                  h('div', { className: 'wsg-grow wsg-mono' }, (entry.kind + ' ' + (entry.user || '') + ' ' + (entry.method || '') + ' ' + (entry.path || '')).trim()),
                  h('div', { className: 'wsg-dim', style: { fontSize: 11 } }, entry.ip || ''),
                  h('div', { className: 'wsg-dim', style: { fontSize: 11 } }, new Date(entry.at).toLocaleTimeString())
                )
              })
            )
      ))

      if (dialog) {
        rows.push(h('div', {
          className: 'wsg-backdrop',
          key: 'modal',
          onClick: function (e) { if (e.target === e.currentTarget) closeDialog() },
        },
          h('div', { className: 'wsg-modal' },
            h('div', { className: 'wsg-modal-title' }, dialog === 'add' ? t('addUserTitle') : t('editPassTitle')),
            dialog === 'pass'
              ? h('div', { className: 'wsg-dim', style: { fontSize: 12, marginBottom: 10 } }, dialogUser)
              : null,
            h('label', { className: 'wsg-field' },
              h('span', null, t('name')),
              h('input', {
                className: 'wsg-input',
                value: dlgName,
                readOnly: dialog !== 'add',
                autoFocus: dialog === 'add',
                onChange: function (e) { setDlgName(e.target.value) },
              })
            ),
            h('label', { className: 'wsg-field' },
              h('span', null, t('password')),
              h('input', {
                className: 'wsg-input',
                type: 'password',
                value: dlgPass,
                autoFocus: dialog !== 'add',
                onChange: function (e) { setDlgPass(e.target.value) },
                onKeyDown: function (e) { if (e.key === 'Enter') submitDialog() },
              })
            ),
            h('label', { className: 'wsg-field' },
              h('span', null, t('passConfirm')),
              h('input', {
                className: 'wsg-input',
                type: 'password',
                value: dlgPass2,
                onChange: function (e) { setDlgPass2(e.target.value) },
                onKeyDown: function (e) { if (e.key === 'Enter') submitDialog() },
              })
            ),
            dlgError ? h('div', { className: 'wsg-err' }, dlgError) : null,
            h('div', { className: 'wsg-modal-actions' },
              h('button', { className: 'wsg-btn', disabled: busy, onClick: closeDialog }, t('cancel')),
              h('button', { className: 'wsg-btn wsg-primary', disabled: busy, onClick: submitDialog }, dialog === 'add' ? t('create') : t('save'))
            )
          )
        ))
      }

      return h('div', { className: 'wsg' }, rows)
    }

    return {
      inject: ['slots', 'locale'],
      apply: function (ctx) {
        var disposeStyles = ensureStyles()

        try {
          var localeService = ctx.get('locale')
          if (localeService && typeof localeService.getSnapshot === 'function') {
            var applyLang = function () {
              var id = String(localeService.getSnapshot().id || '')
              lang = id.indexOf('en') === 0 ? 'en' : 'zh'
            }
            applyLang()
            localeService.subscribe(applyLang)
          }
        } catch (e) {
          lang = 'zh'
        }

        if (!ctx.slots || typeof ctx.slots.inject !== 'function') {
          return function () { disposeStyles() }
        }

        var disposeSlot = ctx.slots.inject('settings.section', function () {
          return ctx.slots.register(
            { name: 'settings.section', id: 'web-share-gate', order: 60, label: function () { return t('title') } },
            Panel
          )
        })

        return function () {
          if (typeof disposeSlot === 'function') disposeSlot()
          disposeStyles()
        }
      },
    }
  },
})
