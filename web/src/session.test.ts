import { describe, expect, it } from 'vitest'

import { ApiError, type Session } from './api/client'
import { allows, createSessionStore } from './session'

const alice: Session = { userId: 'u', name: 'Alice', email: 'alice@drydock.test', role: 'operator', via: 'session' }

describe('allows', () => {
  it('orders the roles', () => {
    expect(allows('viewer', 'viewer')).toBe(true)
    expect(allows('viewer', 'operator')).toBe(false)
    expect(allows('operator', 'viewer')).toBe(true)
    expect(allows('operator', 'admin')).toBe(false)
    expect(allows('admin', 'admin')).toBe(true)
  })
})

describe('session store', () => {
  it('starts loading and becomes authenticated', async () => {
    const store = createSessionStore(async () => alice)
    expect(store.state.kind).toBe('loading')
    expect(store.can('viewer')).toBe(false)
    await store.refresh()
    expect(store.state).toEqual({ kind: 'authenticated', session: alice })
    expect(store.can('operator')).toBe(true)
    expect(store.can('admin')).toBe(false)
  })

  it('is anonymous when the server asks for authentication', async () => {
    const store = createSessionStore(async () => {
      throw new ApiError('unauthenticated', 401)
    })
    await store.refresh()
    expect(store.state).toEqual({ kind: 'anonymous' })
  })

  it('does not mistake an outage for a logout', async () => {
    const store = createSessionStore(async () => {
      throw new ApiError('database_unavailable', 503)
    })
    await store.refresh()
    expect(store.state).toEqual({ kind: 'unavailable', code: 'database_unavailable' })
  })

  it('can be expired by a 401 met elsewhere', async () => {
    const store = createSessionStore(async () => alice)
    await store.refresh()
    store.expire()
    expect(store.state.kind).toBe('anonymous')
    expect(store.can('viewer')).toBe(false)
  })
})
