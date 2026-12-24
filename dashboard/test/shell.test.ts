// Run with `npm test` (node --test; Node 23.6+ runs TypeScript as is).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { machineNameError, shellQuote } from '../src/shell.ts'

test('machine names follow the server rule', () => {
  for (const ok of ['', 'web', 'web-1', 'a', '0', 'a'.repeat(63)]) assert.equal(machineNameError(ok), undefined, ok)
  for (const bad of ['Web', 'web_1', 'web.prod', 'my server', '-web', 'web-', 'a;id', "a'b", '$(id)', 'a'.repeat(64)])
    assert.notEqual(machineNameError(bad), undefined, bad)
})

test('safe words stay unquoted', () => {
  assert.equal(shellQuote('web-1'), 'web-1')
  assert.equal(shellQuote('https://h.example:8443'), 'https://h.example:8443')
})

test('everything else is single-quoted', () => {
  assert.equal(shellQuote(''), "''")
  assert.equal(shellQuote('a;id'), "'a;id'")
  assert.equal(shellQuote("it's"), "'it'\\''s'")
})

test('sh reads every quoted word back unchanged', () => {
  for (const s of ['a;id', "it's", '$(id)', '`id`', 'a b', "''", '\\', 'a\nb', '*', '!x', '"q"', '-name']) {
    const out = execFileSync('sh', ['-c', `printf %s ${shellQuote(s)}`], { encoding: 'utf8' })
    assert.equal(out, s)
  }
})
