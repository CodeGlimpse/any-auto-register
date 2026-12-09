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
const { parseAdminLoginReceipt } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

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
