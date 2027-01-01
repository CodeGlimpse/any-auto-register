import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('../src/lib/adminPasswordChangeReceipt.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
})
const { requireAdminPasswordChangeReceipt } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('requires an explicit affirmative password-change receipt', async () => {
  await requireAdminPasswordChangeReceipt(async () => ({ ok: true }))
  for (const receipt of [undefined, null, [], 'ok', true, {}, { ok: false }, { ok: 'true' }]) {
    let requests = 0
    await assert.rejects(requireAdminPasswordChangeReceipt(async () => {
      requests += 1
      return receipt
    }), /未能确认密码是否已更新.*请勿重复提交/)
    assert.equal(requests, 1)
  }
})

test('normalizes an unparseable response without echoing parser details or retrying', async () => {
  let requests = 0
  await assert.rejects(requireAdminPasswordChangeReceipt(async () => {
    requests += 1
    throw new SyntaxError('synthetic response content')
  }), error => /未能确认密码是否已更新/.test(error.message) && !error.message.includes('synthetic'))
  assert.equal(requests, 1)
})

test('preserves an ordinary rejection so the operator can correct it', async () => {
  const rejected = new Error('当前密码错误')
  await assert.rejects(requireAdminPasswordChangeReceipt(async () => { throw rejected }), error => error === rejected)
})

test('a confirmed password change never clears a different current browser session', async () => {
  // Exercise only the administrator form actions, without starting the application.
  const text = await readFile(new URL('../src/pages/Settings.tsx', import.meta.url), 'utf8')
  const file = ts.createSourceFile('Settings.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const panel = file.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === 'SecurityPanel')
  const scope = panel.body.statements.filter(node => ts.isVariableStatement(node) &&
    node.declarationList.declarations.some(declaration => ['returnToLogin', 'handleChangePassword'].includes(declaration.name.getText(file))))
  assert.equal(scope.length, 2)
  const compiled = ts.transpileModule(scope.map(node => node.getText(file)).join('\n'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText
  const makeHandler = new Function('getToken', 'apiFetch', 'requireAdminPasswordChangeReceipt', 'localStorage',
    'window', 'msg', 'pwForm', 'setLoading', 'requireSecuritySession', 'invalidateSecurityContext', compiled + '\nreturn handleChangePassword')
  for (const replaceToken of [false, true]) {
    let token = 'inert-original'
    let finishRequest, resets = 0, requests = 0, invalidations = 0
    const paths = [], errors = []
    const handler = makeHandler(() => token, (_path, _options, expectedToken) => {
      assert.equal(expectedToken, 'inert-original')
      requests += 1
      return new Promise(resolve => { finishRequest = resolve })
    }, requireAdminPasswordChangeReceipt, { removeItem() { token = '' } },
    { location: { assign: path => paths.push(path) } }, { error: error => errors.push(error) },
    { resetFields() { resets += 1 } }, () => {}, () => token, () => { invalidations += 1 })
    const result = handler({ current_password: 'synthetic', new_password: 'synthetic-new', confirm: 'synthetic-new' })
    if (replaceToken) token = 'inert-replacement'
    finishRequest({ ok: true })
    await result
    assert.equal(token, replaceToken ? 'inert-replacement' : '')
    assert.deepEqual(paths, replaceToken ? [] : ['/login'])
    assert.deepEqual(errors, [])
    assert.equal(requests, 1)
    assert.equal(resets, 1)
    assert.equal(invalidations, replaceToken ? 1 : 0)
  }
})
