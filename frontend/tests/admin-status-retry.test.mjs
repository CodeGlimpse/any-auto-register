import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

// Exercise the administrator-only action without bringing up the application.
const text = await readFile(new URL('../src/pages/Settings.tsx', import.meta.url), 'utf8')
const file = ts.createSourceFile('Settings.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const panel = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'SecurityPanel')
const action = panel.body.statements.find(node => ts.isVariableStatement(node) &&
  node.declarationList.declarations.some(declaration => declaration.name.getText(file) === 'loadStatus'))
assert(action)
const compiled = ts.transpileModule(action.getText(file), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
const makeLoad = new Function('statusRequest', 'statusRetryBusy', 'statusRetryControl', 'statusSummaryRef',
  'apiFetch', 'setStatus', 'setStatusLoadFailed', 'setStatusRetryPending', 'document', 'getToken', 'statusSession', compiled + '\nreturn loadStatus')

function setup() {
  const retry = {}, other = {}, summary = {}
  const document = { activeElement: retry }
  const statusRequest = { current: 0 }
  const statusSession = { current: null }
  let token = 'inert-original'
  const state = { pending: false, failed: true, status: null }
  const requests = []
  const load = makeLoad(statusRequest, { current: false }, { current: { contains: target => target === retry } },
    { current: { focus() { document.activeElement = summary } } },
    path => new Promise((resolve, reject) => { requests.push({ path, resolve, reject }) }),
    value => { state.status = value }, value => { state.failed = value }, value => { state.pending = value }, document, () => token, statusSession)
  return { load, state, requests, document, retry, other, summary, statusRequest, statusSession, replaceToken(value) { token = value } }
}

test('an in-flight retry retains its action, and a failure allows retry without changing focus', async () => {
  const { load, state, requests, document, retry } = setup()
  const pending = load(true)
  assert.deepEqual(state, { pending: true, failed: true, status: null })
  await load(true)
  assert.deepEqual(requests.map(request => request.path), ['/auth/status'])
  requests[0].reject(new Error('synthetic transient error'))
  await pending
  assert.deepEqual(state, { pending: false, failed: true, status: null })
  assert.equal(document.activeElement, retry)
  const next = load(true)
  assert.equal(requests.length, 2)
  requests[1].reject(new Error('synthetic transient error'))
  await next
  assert.equal(document.activeElement, retry)
})

test('a successful retry focuses the status summary only if the action still has focus', async () => {
  for (const moved of [false, true]) {
    const { load, state, requests, document, other, summary } = setup()
    const pending = load(true)
    if (moved) document.activeElement = other
    requests[0].resolve({ has_password: true, has_totp: false })
    await pending
    assert.deepEqual(state, { pending: false, failed: false, status: { has_password: true, has_totp: false } })
    assert.equal(document.activeElement, moved ? other : summary)
  }
})

test('initial status loading and an invalidated reply never move focus', async () => {
  const { load, state, requests, document, retry, statusRequest } = setup()
  const initial = load()
  assert.deepEqual(state, { pending: false, failed: false, status: null })
  requests[0].resolve({ has_password: false })
  await initial
  assert.deepEqual(state.status, { has_password: false, has_totp: false })
  assert.equal(document.activeElement, retry)
  const invalidated = load(true)
  statusRequest.current += 1
  requests[1].resolve({ has_password: true, has_totp: true })
  await invalidated
  assert.equal(state.status, null)
  assert.equal(document.activeElement, retry)
})

test('a late administrator status never binds its factor controls to a new session', async () => {
  const f = setup()
  const pending = f.load()
  f.replaceToken('inert-replacement')
  f.requests[0].resolve({ has_password: true, has_totp: false })
  await pending
  assert.equal(f.state.status, null)
  assert.equal(f.state.failed, true)
  assert.equal(f.statusSession.current, null)
  const retry = f.load(true)
  f.requests[1].resolve({ has_password: true, has_totp: true })
  await retry
  assert.equal(f.statusSession.current, 'inert-replacement')
  assert.deepEqual(f.state.status, { has_password: true, has_totp: true })
})
