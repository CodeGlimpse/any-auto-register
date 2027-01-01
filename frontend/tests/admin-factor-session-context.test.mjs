import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Exercise the exact defensive administrator actions in isolation. No app
// startup, credentials, backend or unrelated settings workflows are needed.
const source = await readFile(new URL('../src/pages/Settings.tsx', import.meta.url), 'utf8')
const file = ts.createSourceFile('Settings.tsx', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const panel = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'SecurityPanel')
const selected = [
  'returnToLogin', 'invalidateSecurityContext', 'requireSecuritySession', 'completeFactorChange',
  'handleSetupTotp', 'handleEnableTotp', 'handleDisableTotp',
]
const scope = panel.body.statements.filter(node => ts.isVariableStatement(node) &&
  node.declarationList.declarations.some(declaration => selected.includes(declaration.name.getText(file))))
assert.equal(scope.length, selected.length)
const compiled = ts.transpileModule(scope.map(node => node.getText(file)).join('\n'), {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText
const factory = new Function(
  'getToken', 'apiFetch', 'localStorage', 'window', 'statusSession', 'totpSetupSession',
  'statusRequest', 'statusRetryBusy', 'setStatusRetryPending', 'setStatus', 'setStatusLoadFailed',
  'setTotpSecret', 'setTotpUri', 'totpFocusSource', 'setTotpSetupState', 'msg', 'setLoading',
  'document', 'totpSecret', 'codeForm', 'disableTotpForm', 'pwForm', 'sessionForm', 'sessionFailureFocusSource',
  compiled + '\nreturn { handleSetupTotp, handleEnableTotp, handleDisableTotp }',
)
const original = 'inert-original', replacement = 'inert-replacement'
function fixture({ token = original, statusToken = original, setupToken = original } = {}) {
  let current = token
  const statusSession = { current: statusToken }
  const totpSetupSession = { current: setupToken }
  const state = {
    status: { has_password: true, has_totp: false }, loadFailed: false,
    secret: 'inert-old-preview', uri: 'inert-old-uri', mode: 'setup',
    warnings: [], errors: [], paths: [], requests: [], resets: 0, credentialResets: 0,
  }
  const opener = {}
  const actions = factory(
    () => current,
    (path, options, expectedToken) => new Promise((resolve, reject) => state.requests.push({ path, options, expectedToken, resolve, reject })),
    { removeItem() { current = '' } }, { location: { assign(path) { state.paths.push(path) } } },
    statusSession, totpSetupSession, { current: 1 }, { current: false },
    () => {}, value => { state.status = value }, value => { state.loadFailed = value },
    value => { state.secret = value }, value => { state.uri = value }, { current: null },
    value => { state.mode = value }, {
      warning(value) { state.warnings.push(value) }, error(value) { state.errors.push(value) },
    }, () => {}, { activeElement: opener }, state.secret,
    { resetFields() { state.resets++ } }, { resetFields() { state.resets++ } },
    { resetFields() { state.credentialResets++ } }, { resetFields() { state.credentialResets++ } }, { current: null },
  )
  return { ...actions, state, opener, statusSession, totpSetupSession, token: () => current, replace(value) { current = value } }
}
const values = { current_password: 'inert-only', code: '123456' }
test('confirmed enable and disable receipts can clear only their own submitted session', async () => {
  for (const action of ['handleEnableTotp', 'handleDisableTotp']) {
    for (const replaced of [false, true]) {
      const f = fixture()
      const pending = f[action](values)
      assert.equal(f.state.requests.length, 1)
      assert.equal(f.state.requests[0].expectedToken, original)
      if (replaced) f.replace(replacement)
      f.state.requests[0].resolve({ ok: true })
      await pending
      assert.equal(f.token(), replaced ? replacement : '')
      assert.deepEqual(f.state.paths, replaced ? [] : ['/login'])
      if (replaced) {
        assert.ok(f.state.resets >= 2)
        assert.equal(f.state.credentialResets, 2)
        assert.equal(f.state.status, null)
        assert.equal(f.state.loadFailed, true)
        assert.equal(f.state.secret, '')
        assert.equal(f.state.uri, '')
        assert.equal(f.state.mode, 'idle')
        assert.equal(f.state.warnings.length, 1)
        assert.equal(f.statusSession.current, null)
      } else {
        assert.equal(f.state.resets, 1)
        assert.equal(f.state.credentialResets, 0)
      }
    }
  }
})
test('outdated status or provisional setup cannot send a factor change under the replacement token', async () => {
  for (const action of ['handleEnableTotp', 'handleDisableTotp']) {
    const f = fixture({ token: replacement, statusToken: original })
    await f[action](values)
    assert.equal(f.state.requests.length, 0)
    assert.equal(f.token(), replacement)
    assert.equal(f.state.status, null)
    assert.equal(f.state.secret, '')
  }
  const f = fixture({ token: replacement, statusToken: replacement, setupToken: original })
  await f.handleEnableTotp(values)
  assert.equal(f.state.requests.length, 0)
  assert.equal(f.totpSetupSession.current, null)
})
test('a delayed authenticator setup reply is not displayed for a different session', async () => {
  for (const replaced of [false, true]) {
    const f = fixture({ setupToken: null })
    const pending = f.handleSetupTotp({ currentTarget: f.opener })
    assert.equal(f.state.requests[0].expectedToken, original)
    if (replaced) f.replace(replacement)
    f.state.requests[0].resolve({ secret: 'synthetic-reply', uri: 'synthetic-uri' })
    await pending
    assert.equal(f.state.secret, replaced ? '' : 'synthetic-reply')
    assert.equal(f.totpSetupSession.current, replaced ? null : original)
    assert.equal(f.token(), replaced ? replacement : original)
  }
})
test('an unconfirmed receipt never clears any session or reports a completed change', async () => {
  for (const action of ['handleEnableTotp', 'handleDisableTotp']) {
    const f = fixture()
    const pending = f[action](values)
    f.state.requests[0].resolve({ ok: false })
    await pending
    assert.equal(f.token(), original)
    assert.deepEqual(f.state.paths, [])
    assert.equal(f.state.errors.length, 1)
    assert.equal(f.state.resets, 1)
  }
})

const utilsText = await readFile(new URL('../src/lib/utils.ts', import.meta.url), 'utf8')
const utilsCode = ts.transpileModule(utilsText, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
}).outputText
function transportFixture(token) {
  let current = token
  const calls = []
  const exports = {}
  new Function('exports', 'localStorage', 'fetch', 'window', utilsCode)(
    exports, { getItem: () => current, removeItem: () => { current = '' } },
    (url, options) => new Promise(resolve => calls.push({ url, options, resolve })),
    { location: { pathname: '/', href: '/' } },
  )
  return { ...exports, calls, token: () => current, replace(value) { current = value } }
}
test('a strict request rejects session drift before issuing fetch and keeps a newer token after a late 401', async () => {
  const f = transportFixture(replacement)
  await assert.rejects(f.apiFetch('/auth/2fa/setup', undefined, original), /登录状态已更新/)
  assert.equal(f.calls.length, 0)
  assert.equal(f.token(), replacement)

  const same = transportFixture(original)
  const pending = same.apiFetch('/auth/2fa/setup', undefined, original)
  assert.equal(same.calls[0].options.headers.Authorization, 'Bearer ' + original)
  same.replace(replacement)
  same.calls[0].resolve({ status: 401 })
  await assert.rejects(pending, /登录状态已更新/)
  assert.equal(same.token(), replacement)
})
