import assert from 'node:assert/strict'
import test from 'node:test'
import { readAdminBootstrapStatus } from '../src/lib/adminBootstrapStatus.ts'

for (const [label, response, expected] of [
  ['initialized', Response.json({ has_password: true, has_totp: false }), 'ready'],
  ['not initialized', Response.json({ has_password: false }), 'setup'],
  ['non-OK false flag', Response.json({ has_password: false }, { status: 503 }), 'unavailable'],
  ['missing flag', Response.json({}), 'unavailable'],
  ['string flag', Response.json({ has_password: 'false' }), 'unavailable'],
  ['non-JSON success', new Response('<html>maintenance</html>'), 'unavailable'],
  ['no content', new Response(null, { status: 204 }), 'unavailable'],
]) {
  test(label, async () => {
    assert.equal(await readAdminBootstrapStatus(response), expected)
  })
}
