import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const text = await readFile(new URL('../src/pages/Settings.tsx', import.meta.url), 'utf8')
const file = ts.createSourceFile('Settings.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
const panel = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'SecurityPanel')
const statements = panel.body.statements
const actions = statements.filter(node => ts.isVariableStatement(node) &&
  node.declarationList.declarations.some(declaration => ['handleSetupTotp', 'handleCancelTotp'].includes(declaration.name.getText(file))))
const effect = statements.find(node => ts.isExpressionStatement(node) && ts.isCallExpression(node.expression) &&
  node.expression.expression.getText(file) === 'useLayoutEffect' && node.getText(file).includes('totpFocusSource'))
assert.equal(actions.length, 2)
assert(effect)
const compiled = ts.transpileModule(actions.map(node => node.getText(file)).join('\n') +
  '\nconst applyFocus = ' + effect.expression.arguments[0].getText(file),
{ compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
const scope = new Function('totpFocusSource', 'totpSetupInstructions', 'totpSetupButton', 'document', 'totpSetupState',
  'setLoading', 'apiFetch', 'setTotpSecret', 'setTotpUri', 'setTotpSetupState', 'msg', 'loading', 'codeForm',
  'requireSecuritySession', 'getToken', 'invalidateSecurityContext', 'totpSetupSession',
  compiled + '\nreturn {handleSetupTotp, handleCancelTotp, applyFocus}')

function fixture(from, {busy = false, focused = true} = {}) {
  const body = {}, other = {}, source = { isConnected: true }
  const document = { activeElement: focused ? source : other, body }
  const instructions = { focus() { document.activeElement = this } }
  const opener = { focus() { document.activeElement = this } }
  const focusSource = { current: null }
  const setupSession = { current: from === 'setup' ? 'inert-session' : null }
  const state = { mode: from, secret: '', uri: '', loading: busy, resets: 0, errors: [], requests: [] }
  const deps = mode => scope(focusSource, {current: instructions}, {current: opener}, document, mode,
    value => { state.loading=value }, path => new Promise((resolve, reject) => { state.requests.push({path,resolve,reject}) }),
    value => { state.secret=value }, value => { state.uri=value }, value => { state.mode=value },
    { error(value) { state.errors.push(value) } }, busy, { resetFields() { state.resets += 1 } },
    () => 'inert-session', () => 'inert-session', () => assert.fail('unexpected stale session'), setupSession)
  const done = () => { source.isConnected=false; if (document.activeElement===source) document.activeElement=body; deps(state.mode).applyFocus() }
  return { state, document, source, other, body, instructions, opener, focusSource, ...deps(from), done }
}

test('successful setup moves focus to the instructions if the removed opener owned it', async () => {
  const f=fixture('idle')
  const promise=f.handleSetupTotp({currentTarget:f.source})
  assert.equal(focusPending(f), true)
  assert.equal(f.state.requests[0].path, '/auth/2fa/setup')
  f.state.requests[0].resolve({secret:'inert display text',uri:'mock display only'})
  await promise
  assert.equal(f.state.mode,'setup')
  assert.equal(f.document.activeElement,f.source)
  f.done()
  assert.equal(f.document.activeElement,f.instructions)
  assert.equal(f.focusSource.current,null)
})

function focusPending(f) {
  return f.state.loading && f.focusSource.current===null && f.document.activeElement===f.source
}

test('setup never moves focus away from a voluntarily chosen target or on error', async () => {
  for (const stage of ['before-receipt','before-layout','error']) {
    const f=fixture('idle')
    const promise=f.handleSetupTotp({currentTarget:f.source})
    if(stage==='before-receipt') f.document.activeElement=f.other
    if(stage==='error') {
      f.state.requests[0].reject(new Error('synthetic error'))
      await promise
      assert.equal(f.document.activeElement,f.source)
      assert.deepEqual(f.state.errors,['synthetic error'])
      assert.equal(f.state.mode,'idle')
      assert.equal(f.focusSource.current,null)
    } else {
      f.state.requests[0].resolve({secret:'mock',uri:'mock'})
      await promise
      if(stage==='before-layout') f.document.activeElement=f.other
      f.done()
      assert.equal(f.document.activeElement,f.other)
    }
    assert.equal(f.state.loading,false)
  }
})

test('cancel clears draft fields and returns focus only from the removed Cancel control', () => {
  for (const focused of [true,false]) {
    const f=fixture('setup',{focused})
    f.state.secret='inert display'; f.state.uri='inert URI'
    f.handleCancelTotp({currentTarget:f.source})
    assert.deepEqual({mode:f.state.mode,secret:f.state.secret,uri:f.state.uri,resets:f.state.resets},
      {mode:'idle',secret:'',uri:'',resets:1})
    assert.equal(f.state.requests.length,0)
    f.done()
    assert.equal(f.document.activeElement,focused?f.opener:f.other)
  }
  const pending=fixture('setup',{busy:true})
  pending.handleCancelTotp({currentTarget:pending.source})
  assert.equal(pending.state.mode,'setup')
  assert.equal(pending.state.resets,0)
  assert.equal(pending.focusSource.current,null)
})
