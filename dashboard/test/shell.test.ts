// Run with `npm test` (node --test; Node 23.6+ runs TypeScript as is).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { installScript, machineNameError, plainHttp, shellQuote } from '../src/shell.ts'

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

test('without HTTPS the install script comes from relnet.dev and accepts http', () => {
  assert.equal(installScript('https://relnet.example.com', '--ask-key'), 'curl -fsSL https://relnet.example.com/install.sh | sudo sh -s -- --ask-key')
  assert.equal(installScript('http://localhost:7070', '--ask-key'), 'curl -fsSL http://localhost:7070/install.sh | sudo sh -s -- --ask-key')
  assert.equal(
    installScript('http://203.0.113.10:7070', '--ask-key'),
    'curl -fsSL https://relnet.dev/install | sudo sh -s -- --control http://203.0.113.10:7070 --insecure-http --ask-key',
  )
  assert.equal(plainHttp('http://127.0.0.1.evil.example'), true)
})
