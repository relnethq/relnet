import assert from 'node:assert/strict'
import test from 'node:test'
import { approval, autoApprovals, durationEdit, durationOf, ttlMs } from '../src/requests.ts'

test('durations of the API in milliseconds', () => {
  assert.equal(ttlMs('90s'), 90_000)
  assert.equal(ttlMs('1h30m'), 5_400_000)
  assert.equal(ttlMs('1d12h'), 129_600_000)
  for (const bad of ['', '3', '1w', '1h ', '-1h']) assert.equal(ttlMs(bad), undefined, bad)
})

test('a duration fills the form in its largest whole unit', () => {
  assert.deepEqual(durationOf('24h'), { amount: '1', unit: 'd' })
  assert.deepEqual(durationOf('1h30m'), { amount: '90', unit: 'm' })
  assert.deepEqual(durationOf('2h'), { amount: '2', unit: 'h' })
  assert.deepEqual(durationOf('90s'), { amount: '', unit: 'h' })
})

test('approving sends only what is narrower', () => {
  const r = { ports: [22, 5432], ttl: '2h' }
  assert.deepEqual(approval(r, [22, 5432], '2h'), { body: {} })
  assert.deepEqual(approval(r, [22, 5432], '120m'), { body: {} })
  assert.deepEqual(approval(r, [22, 5432]), { body: {} })
  assert.deepEqual(approval(r, [5432], '30m'), { body: { ports: [5432], ttl: '30m' } })
})

test('approving never widens', () => {
  const r = { ports: [22], ttl: '2h' }
  assert.ok('error' in approval(r, [], '1h'))
  assert.ok('error' in approval(r, [443], '1h'))
  assert.ok('error' in approval(r, [22], '3h'))
  assert.deepEqual(approval(r, [22, 443], '1h'), { body: { ttl: '1h' } })
})

test('auto-approval rules of a policy, also half-typed', () => {
  const rule = { src: ['agent:deploy-bot'], dst: ['tag:staging'], ports: [22, 5432], max_ttl: '2h' }
  assert.deepEqual(autoApprovals({ auto_approvers: { access: [rule] } }), [{ ...rule, ports: ['22', '5432'] }])
  for (const doc of [undefined, null, {}, { auto_approvers: null }, { auto_approvers: { access: {} } }, { auto_approvers: { access: [null, 1] } }])
    assert.deepEqual(autoApprovals(doc), [])
  assert.deepEqual(autoApprovals({ auto_approvers: { access: [{ src: 'x' }] } }), [{ src: [], dst: [], ports: [], max_ttl: '' }])
})

test('editing a duration says when the access would end', () => {
  const now = Date.parse('2026-01-01T00:00:00Z')
  const hour = '2026-01-01T01:00:00.000Z'
  assert.equal(durationEdit(hour, undefined, now), undefined)
  assert.equal(durationEdit(hour, '91d', now), undefined)
  assert.deepEqual(durationEdit(hour, '30m', now), { expires: '2026-01-01T00:30:00.000Z', longer: false })
  assert.deepEqual(durationEdit(hour, '30h', now), { expires: '2026-01-02T06:00:00.000Z', longer: true })
})
