import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Use the installed frontend compiler, including on Node versions without
// native TypeScript imports. Run: node --test tests/admin-login-receipt.test.mjs
const source = await readFile(new URL('../src/lib/adminLoginReceipt.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
})
const { parseAdminLoginReceipt, parseAdminVerificationReceipt } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('recognizes the two complete password-login response shapes', () => {
  assert.deepEqual(parseAdminLoginReceipt({ requires_2fa: false, access_token: 'inert-session', token_type: 'bearer' }),
    { step: 'session', accessToken: 'inert-session' })
  assert.deepEqual(parseAdminLoginReceipt({ requires_2fa: true, temp_token: 'inert-challenge' }),
    { step: '2fa', tempToken: 'inert-challenge' })
})

test('rejects incomplete, ambiguous, or malformed response shapes without selecting a step', () => {
  for (const receipt of [
    null, [], 'synthetic gateway response', { access_token: 'inert-session' },
    { requires_2fa: 'false', access_token: 'inert-session' },
    { requires_2fa: false }, { requires_2fa: false, access_token: ' ' },
    { requires_2fa: false, access_token: 'invalid token' },
    { requires_2fa: false, access_token: 'inert-session', temp_token: 'inert-challenge' },
    { requires_2fa: true }, { requires_2fa: true, temp_token: 1 },
    { requires_2fa: true, temp_token: '\t' },
    { requires_2fa: true, temp_token: 'inert-challenge', access_token: 'inert-session' },
  ]) {
    assert.equal(parseAdminLoginReceipt(receipt), null)
  }
})

test('both administrator login steps reject malformed tokens and mismatched token types', () => {
  for (const token of ['bad token', ' leading', 'trailing ', 'bad\u0000token', 'bad\r\ntoken', 'trailing\n', '\r\n', 'invalid\u007ftoken', '非ASCII']) {
    assert.equal(parseAdminLoginReceipt({ requires_2fa: false, access_token: token }), null)
    assert.equal(parseAdminLoginReceipt({ requires_2fa: true, temp_token: token }), null)
    assert.equal(parseAdminVerificationReceipt({ access_token: token }), null)
  }
  assert.equal(parseAdminLoginReceipt({ requires_2fa: false, access_token: 'inert-session', token_type: 'unexpected' }), null)
  assert.equal(parseAdminVerificationReceipt({ access_token: 'inert-session', token_type: 'unexpected' }), null)
})

test('the verification receipt contains only a final session, never another challenge', () => {
  for (const receipt of [null, [], {}, { access_token: '' }, { access_token: 1 },
    { access_token: 'inert-session', temp_token: 'inert-challenge' },
    { access_token: 'inert-session', requires_2fa: true },
    { access_token: 'inert-session', requires_2fa: false },
  ]) assert.equal(parseAdminVerificationReceipt(receipt), null)
  assert.equal(parseAdminVerificationReceipt({ access_token: 'inert_session-123', token_type: 'bearer' }), 'inert_session-123')
  assert.equal(parseAdminVerificationReceipt({ access_token: 'inert-session' }), 'inert-session')
})

// Exercise the actual administrator-only verification handler, extracted from
// the component precisely as in the existing defensive frontend tests.
const login = ts.createSourceFile('Login.tsx', await readFile(new URL('../src/pages/Login.tsx', import.meta.url), 'utf8'),
  ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const loginContent = login.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'LoginContent')
const handler = loginContent.body.statements.find(node => ts.isVariableStatement(node) &&
  node.declarationList.declarations.some(declaration => declaration.name.getText(login) === 'handleTotp'))
assert.ok(handler)
const compiledHandler = ts.transpileModule(handler.getText(login), {
  compilerOptions: { target: ts.ScriptTarget.ES2022 },
}).outputText
const makeHandler = new Function('totpRequest', 'setLoading', 'fetch', 'tempToken', 'setTempToken', 'setStep',
  'parseAdminVerificationReceipt', 'setToken', 'window', 'message', compiledHandler + '\nreturn handleTotp')
function handlerFixture() {
  const ref = { current: null }
  const state = { tokens: [], errors: [], requests: [], loading: false, paths: [] }
  const handler = makeHandler(ref, value => { state.loading = value },
    () => new Promise(resolve => state.requests.push(resolve)), 'inert-challenge', () => {}, () => {},
    parseAdminVerificationReceipt, token => state.tokens.push(token), {
      location: { set href(path) { state.paths.push(path) } },
    }, { error: message => state.errors.push(message) })
  return { ref, state, handler }
}

test('verification stays retryable after an ambiguous success receipt', async () => {
  const f = handlerFixture()
  const pending = f.handler({ code: '123456' })
  f.state.requests[0]({ ok: true, json: async () => ({ access_token: 'bad token', token_type: 'bearer' }) })
  await pending
  assert.deepEqual(f.state.tokens, [])
  assert.deepEqual(f.state.paths, [])
  assert.match(f.state.errors[0], /验证返回不完整/)
  assert.equal(f.state.loading, false)
  assert.equal(f.ref.current, null)
  const retry = f.handler({ code: '123456' })
  f.state.requests[1]({ ok: true, json: async () => ({ access_token: 'inert-session', token_type: 'bearer' }) })
  await retry
  assert.deepEqual(f.state.tokens, ['inert-session'])
  assert.deepEqual(f.state.paths, ['/'])
})

test('a valid verification receipt arriving after cancellation installs no session', async () => {
  const f = handlerFixture()
  const pending = f.handler({ code: '123456' })
  f.ref.current = null
  f.state.requests[0]({ ok: true, json: async () => ({ access_token: 'inert-session', token_type: 'bearer' }) })
  await pending
  assert.deepEqual(f.state.tokens, [])
  assert.deepEqual(f.state.paths, [])
  assert.deepEqual(f.state.errors, [])
})
