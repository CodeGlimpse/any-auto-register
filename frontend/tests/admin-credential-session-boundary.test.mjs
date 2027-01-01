import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Execute the actual administrator-only actions and shared status boundary;
// no application startup, provider requests or external credentials.
const source = await readFile(new URL('../src/pages/Settings.tsx', import.meta.url), 'utf8')
const file = ts.createSourceFile('Settings.tsx', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const panel = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'SecurityPanel')
const names = ['returnToLogin', 'handleChangePassword', 'handleRevokeSessions', 'invalidateSecurityContext', 'requireSecuritySession']
const scope = panel.body.statements.filter(node => ts.isVariableStatement(node) &&
  node.declarationList.declarations.some(declaration => names.includes(declaration.name.getText(file))))
assert.equal(scope.length, names.length)
const compiled = ts.transpileModule(scope.map(node => node.getText(file)).join('\n'), {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText
const make = new Function(
  'getToken', 'apiFetch', 'requireAdminPasswordChangeReceipt', 'localStorage', 'window', 'msg',
  'pwForm', 'sessionForm', 'codeForm', 'disableTotpForm',
  'setLoading', 'setRevokingSessions', 'sessionPasswordInput', 'sessionFailureFocusSource',
  'setSessionFailureFocusRequest', 'document', 'statusSession', 'totpSetupSession', 'statusRequest',
  'statusRetryBusy', 'setStatusRetryPending', 'setStatus', 'setStatusLoadFailed',
  'setTotpSecret', 'setTotpUri', 'totpFocusSource', 'setTotpSetupState',
  compiled + '\nreturn { handleChangePassword, handleRevokeSessions }',
)
const receiptText = await readFile(new URL('../src/lib/adminPasswordChangeReceipt.ts', import.meta.url), 'utf8')
const receiptCode = ts.transpileModule(receiptText, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
}).outputText
const { requireAdminPasswordChangeReceipt } = await import(`data:text/javascript;base64,${Buffer.from(receiptCode).toString('base64')}`)
const original = 'inert-original', replacement = 'inert-replacement'
const values = { current_password: 'inert-old-password', new_password: 'inert-new-password', confirm: 'inert-new-password' }
const actions = [
  ['handleChangePassword', '/auth/change-password'],
  ['handleRevokeSessions', '/auth/sessions/revoke-others'],
]

function fixture({ token = original, statusToken = original } = {}) {
  let current = token
  const statusSession = { current: statusToken }
  const totpSetupSession = { current: statusToken }
  const statusRequest = { current: 3 }
  const statusRetryBusy = { current: true }
  const focus = { current: {} }
  const state = {
    status: { has_password: true, has_totp: false }, retryPending: true, failed: false,
    secret: 'inert-preview', uri: 'inert-uri', setup: 'setup',
    passwordLoading: [], revokeLoading: [], requests: [], warnings: [], errors: [], successes: [], paths: [],
    resets: { password: 0, session: 0, code: 0, disable: 0 }, focusCommits: 0,
  }
  const form = name => ({ resetFields() { state.resets[name]++ } })
  const handlers = make(
    () => current,
    (path, options, expectedToken) => new Promise((resolve, reject) =>
      state.requests.push({ path, options, expectedToken, resolve, reject })),
    requireAdminPasswordChangeReceipt,
    { removeItem() { current = '' } },
    { location: { assign(path) { state.paths.push(path) } } },
    { warning(v) { state.warnings.push(v) }, error(v) { state.errors.push(v) }, success(v) { state.successes.push(v) } },
    form('password'), form('session'), form('code'), form('disable'),
    v => state.passwordLoading.push(v), v => state.revokeLoading.push(v), { current: null }, focus,
    fn => { state.focusCommits = fn(state.focusCommits) }, { activeElement: null },
    statusSession, totpSetupSession, statusRequest, statusRetryBusy,
    v => { state.retryPending = v }, v => { state.status = v }, v => { state.failed = v },
    v => { state.secret = v }, v => { state.uri = v }, { current: null }, v => { state.setup = v },
  )
  return { ...handlers, state, statusSession, totpSetupSession, statusRequest, statusRetryBusy, focus,
    token: () => current, replace(v) { current = v } }
}

function assertInvalidated(f) {
  assert.equal(f.token(), replacement)
  assert.equal(f.state.status, null)
  assert.equal(f.state.failed, true)
  assert.equal(f.state.retryPending, false)
  assert.equal(f.statusSession.current, null)
  assert.equal(f.totpSetupSession.current, null)
  assert.equal(f.statusRetryBusy.current, false)
  assert.equal(f.statusRequest.current, 4)
  assert.equal(f.state.secret, '')
  assert.equal(f.state.uri, '')
  assert.equal(f.state.setup, 'idle')
  assert.equal(f.focus.current, null)
  assert.equal(f.state.focusCommits, 0)
  assert.deepEqual(f.state.paths, [])
  assert.deepEqual(f.state.errors, [])
  assert.deepEqual(f.state.successes, [])
  assert.equal(f.state.warnings.length, 1)
  for (const resets of Object.values(f.state.resets)) assert.ok(resets > 0, 'all retained credential forms must be cleared')
}

for (const [action, path] of actions) {
  test(`${action} refuses a stale rendered status before dispatching credentials`, async () => {
    const f = fixture({ token: replacement })
    await f[action](values)
    assert.equal(f.state.requests.length, 0)
    assertInvalidated(f)
  })

  test(`${action} discards both late affirmative and rejected receipts from an older session`, async () => {
    for (const rejected of [false, true]) {
      const f = fixture()
      const pending = f[action](values)
      assert.equal(f.state.requests.length, 1)
      assert.equal(f.state.requests[0].path, path)
      assert.equal(f.state.requests[0].expectedToken, original)
      f.replace(replacement)
      if (rejected) f.state.requests[0].reject(new Error('inert previous error'))
      else f.state.requests[0].resolve({ ok: true })
      await pending
      assertInvalidated(f)
    }
  })

  test(`${action} preserves the explicit confirmation requirement and normal current-session behavior`, async () => {
    for (const accepted of [false, true]) {
      const f = fixture()
      const pending = f[action](values)
      assert.equal(f.state.requests[0].expectedToken, original)
      f.state.requests[0].resolve({ ok: accepted })
      await pending
      assert.equal(f.statusSession.current, original)
      assert.deepEqual(f.state.warnings, [])
      if (accepted && action === 'handleChangePassword') {
        assert.equal(f.token(), '')
        assert.deepEqual(f.state.paths, ['/login'])
      } else {
        assert.equal(f.token(), original)
        assert.deepEqual(f.state.paths, [])
      }
      assert.equal(f.state.errors.length, accepted ? 0 : 1)
      assert.equal(f.state.successes.length, accepted && action === 'handleRevokeSessions' ? 1 : 0)
      assert.equal(f.state.resets[action === 'handleChangePassword' ? 'password' : 'session'], 1)
    }
  })
}
