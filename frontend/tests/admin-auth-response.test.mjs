import assert from 'node:assert/strict'
import test from 'node:test'
import { readAdminPasswordResult, readAdminVerificationToken } from '../src/lib/adminAuthResponse.ts'

const invalid = /登录服务响应不完整/
const json = (data, status = 200) => Response.json(data, { status })
const cases = [
  ['missing session', { requires_2fa: false }],
  ['empty session', { requires_2fa: false, access_token: ' ' }],
  ['missing challenge', { requires_2fa: true }],
  ['non-boolean step', { requires_2fa: 'false', access_token: 'local-fixture' }],
  ['unexpected JSON type', []],
]

for (const [label, value] of cases) {
  test(`password result rejects ${label}`, async () => {
    await assert.rejects(readAdminPasswordResult(json(value)), invalid)
  })
}

test('ordinary session and required verification remain distinct', async () => {
  assert.deepEqual(await readAdminPasswordResult(json({ requires_2fa: false, access_token: 'local-session' })),
    { step: 'complete', token: 'local-session' })
  assert.deepEqual(await readAdminPasswordResult(json({ requires_2fa: true, temp_token: 'local-challenge' })),
    { step: '2fa', token: 'local-challenge' })
})

test('verification requires a non-empty session', async () => {
  await assert.rejects(readAdminVerificationToken(json({ access_token: null })), invalid)
  assert.equal(await readAdminVerificationToken(json({ access_token: 'local-session' })), 'local-session')
})

test('maintenance HTML is not displayed as a parser error', async () => {
  await assert.rejects(readAdminPasswordResult(new Response('<html>Maintenance</html>', { status: 503 })), invalid)
})

test('server rejection still shows its message or a safe fallback', async () => {
  await assert.rejects(readAdminPasswordResult(json({ detail: '登录已拒绝' }, 401)), /登录已拒绝/)
  await assert.rejects(readAdminVerificationToken(json({ detail: [] }, 400)), /验证失败/)
})
