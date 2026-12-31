import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import ts from 'typescript'

const source = await readFile(new URL('../src/lib/adminBootstrapStatus.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
})
const { readAdminBootstrapStatus } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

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
