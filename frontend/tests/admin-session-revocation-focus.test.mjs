import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const text = await readFile(new URL('../src/pages/Settings.tsx', import.meta.url), 'utf8')
const file = ts.createSourceFile('Settings.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const panel = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'SecurityPanel')
const statements = panel.body.statements
const action = statements.find(node => ts.isVariableStatement(node) &&
  node.declarationList.declarations.some(declaration => declaration.name.getText(file) === 'handleRevokeSessions'))
const effect = statements.find(node => ts.isExpressionStatement(node) && ts.isCallExpression(node.expression) &&
  node.expression.expression.getText(file) === 'useLayoutEffect' && node.getText(file).includes('sessionFailureFocusSource'))
assert(action && effect)
const compiled = ts.transpileModule(action.getText(file) +
  '\nconst applyFocus = ' + effect.expression.arguments[0].getText(file),
{ compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
const scope = new Function('getToken', 'setRevokingSessions', 'apiFetch', 'msg', 'sessionPasswordInput',
  'sessionFailureFocusSource', 'setSessionFailureFocusRequest', 'sessionForm', 'document',
  'requireSecuritySession', 'invalidateSecurityContext',
  compiled + '\nreturn { handleRevokeSessions, applyFocus }')

function fixture() {
  const original = { isConnected: true }, replacement = {}, body = {}, other = {}
  const document = { activeElement: original, body }
  const inputRef = { current: { input: original } }
  const focusSource = { current: null }
  const observations = { resets: 0, focusCommits: 0, pending: [], errors: [], successes: [] }
  let settle
  const api = scope(() => 'inert-current-session', value => observations.pending.push(value),
    () => new Promise((resolve, reject) => { settle = { resolve, reject } }),
    { error(value) { observations.errors.push(value) }, success(value) { observations.successes.push(value) } },
    inputRef, focusSource, update => { observations.focusCommits = update(observations.focusCommits) },
    { resetFields() {
      observations.resets += 1
      original.isConnected = false
      if (document.activeElement === original) document.activeElement = body
      inputRef.current = { input: replacement, focus() { document.activeElement = replacement } }
    } }, document, () => 'inert-current-session', () => assert.fail('unexpected invalidation'))
  return { ...api, document, original, replacement, body, other, focusSource, observations, response: () => settle }
}

test('an ordinary rejected session action resets and refocuses only the former password field', async () => {
  const f = fixture()
  const pending = f.handleRevokeSessions({ current_password: 'inert fixture' })
  f.response().reject(new Error('synthetic wrong password'))
  await pending
  assert.deepEqual(f.observations.errors, ['synthetic wrong password'])
  assert.deepEqual(f.observations.pending, [true, false])
  assert.equal(f.observations.resets, 1)
  assert.equal(f.observations.focusCommits, 1)
  assert.equal(f.document.activeElement, f.body)
  f.applyFocus()
  assert.equal(f.document.activeElement, f.replacement)
  assert.equal(f.focusSource.current, null)
})

test('a voluntarily moved focus is not reclaimed before or after the failed form reset', async () => {
  for (const beforeReceipt of [true, false]) {
    const f = fixture()
    const pending = f.handleRevokeSessions({ current_password: 'inert fixture' })
    if (beforeReceipt) f.document.activeElement = f.other
    f.response().reject(new Error('synthetic rejection'))
    await pending
    if (!beforeReceipt) f.document.activeElement = f.other
    f.applyFocus()
    assert.equal(f.document.activeElement, f.other)
    assert.equal(f.focusSource.current, null)
    assert.equal(f.observations.focusCommits, beforeReceipt ? 0 : 1)
    assert.equal(f.observations.resets, 1)
  }
})

test('a confirmed action still resets the password without scheduling focus restoration', async () => {
  const f = fixture()
  const pending = f.handleRevokeSessions({ current_password: 'inert fixture' })
  f.response().resolve({ ok: true })
  await pending
  f.applyFocus()
  assert.equal(f.observations.resets, 1)
  assert.equal(f.observations.focusCommits, 0)
  assert.equal(f.observations.successes.length, 1)
  assert.equal(f.observations.errors.length, 0)
  assert.equal(f.document.activeElement, f.body)
})
