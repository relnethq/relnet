import assert from 'node:assert/strict'
import test from 'node:test'
import type { Release, SelfUpdate } from '../src/api.ts'
import { cardKey, cardOf } from '../src/updateCard.ts'

const rel = (over: Partial<Release> = {}): Release => ({
  enabled: true, current: 'v0.8.0', latest: 'v0.9.0', url: null, checked_at: null, error: null, update_available: true, self_update: null, ...over,
})
const up = (state: SelfUpdate['state'], over: Partial<SelfUpdate> = {}): SelfUpdate => ({ state, version: 'v0.9.0', percent: 0, error: null, at: null, ...over })

test('no card without news', () => {
  assert.equal(cardOf(undefined, false).kind, 'none')
  assert.equal(cardOf(rel({ latest: 'v0.8.0', update_available: false, self_update: up('none', { version: null }) }), false).kind, 'none')
})

test('a newer version: a button with an updater, the command without', () => {
  assert.deepEqual(cardOf(rel({ self_update: up('none', { version: null }) }), false), { kind: 'available', version: 'v0.9.0', command: false })
  assert.deepEqual(cardOf(rel(), false), { kind: 'available', version: 'v0.9.0', command: true })
})

test('under way, with the percentage of the download', () => {
  assert.deepEqual(cardOf(rel({ self_update: up('downloading', { percent: 36 }) }), false), { kind: 'working', version: 'v0.9.0', step: 'downloading', percent: 36 })
  assert.equal(cardOf(rel({ self_update: up('installing') }), false).kind, 'working')
})

test('done is news only to who was watching', () => {
  const r = rel({ current: 'v0.9.0', update_available: false, self_update: up('done') })
  assert.equal(cardOf(r, true).kind, 'done')
  assert.equal(cardOf(r, false).kind, 'none')
})

test('a failure stays until there is another version', () => {
  const failed = up('failed', { error: 'did not answer' })
  assert.deepEqual(cardOf(rel({ self_update: failed }), false), { kind: 'failed', version: 'v0.9.0', error: 'did not answer' })
  assert.equal(cardOf(rel({ latest: 'v0.9.1', self_update: failed }), false).kind, 'available')
  assert.equal(cardOf(rel({ current: 'v0.9.0', update_available: false, self_update: failed }), false).kind, 'none')
})

test('closing one version does not hide the next, nor another failure', () => {
  const a = cardKey(cardOf(rel(), false))
  assert.notEqual(a, cardKey(cardOf(rel({ latest: 'v0.9.1' }), false)))
  const f = cardOf(rel({ self_update: up('failed') }), false)
  assert.notEqual(cardKey(f, '1'), cardKey(f, '2'))
})
