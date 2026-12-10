import { describe, expect, it } from 'vitest'

import { ApiError, createToken, getInfo, listAudit, revokeToken, syncVulnerabilityFeeds } from './client'

interface Seen {
  url: string
  init: RequestInit
}

function respond(status: number, body: string | null, seen?: Seen[]): typeof fetch {
  return async (input, init) => {
    seen?.push({ url: String(input), init: init ?? {} })
    return new Response(body, { status, headers: { 'Content-Type': 'application/json' } })
  }
}

describe('API client', () => {
  it('returns the decoded body', async () => {
    const info = { version: 'v1', instanceId: '7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d', schemaVersion: 1 }
    await expect(getInfo({ fetcher: respond(200, JSON.stringify(info)) })).resolves.toEqual(info)
  })

  it('surfaces the stable error code and the status', async () => {
    const body = JSON.stringify({ code: 'database_unavailable', message: 'the database is unavailable' })
    await expect(getInfo({ fetcher: respond(503, body) })).rejects.toEqual(new ApiError('database_unavailable', 503))
    await expect(getInfo({ fetcher: respond(401, JSON.stringify({ code: 'unauthenticated', message: 'x' })) })).rejects.toMatchObject({
      code: 'unauthenticated',
      status: 401,
    })
  })

  it.each([
    ['an error without a code', 500, '{"oops":true}'],
    ['a non-string code', 500, '{"code":42}'],
    ['a body that is not JSON', 502, '<html>Bad Gateway</html>'],
    ['a success that is not JSON', 200, 'ok'],
  ])('maps %s to "unexpected"', async (_name, status, body) => {
    await expect(getInfo({ fetcher: respond(status, body) })).rejects.toMatchObject({ code: 'unexpected' })
  })

  it('maps a network failure to "network"', async () => {
    const failing: typeof fetch = async () => {
      throw new TypeError('Failed to fetch')
    }
    await expect(getInfo({ fetcher: failing })).rejects.toEqual(new ApiError('network'))
  })

  it('sends JSON bodies and never credentials to another origin', async () => {
    const seen: Seen[] = []
    const created = { id: 'x', name: 'ci', role: 'viewer', createdAt: '', expiresAt: '', secret: 'ddk_s' }
    await createToken({ name: 'ci', role: 'viewer', expiresInDays: 30 }, { fetcher: respond(201, JSON.stringify(created), seen) })
    expect(seen[0]?.url).toBe('/api/v1/tokens')
    expect(seen[0]?.init.method).toBe('POST')
    expect(seen[0]?.init.credentials).toBe('same-origin')
    expect(JSON.parse(String(seen[0]?.init.body))).toEqual({ name: 'ci', role: 'viewer', expiresInDays: 30 })
  })

  it('accepts an empty success', async () => {
    await expect(revokeToken('7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d', { fetcher: respond(204, null) })).resolves.toBeUndefined()
    // 202 Accepted comes without a body, and is not a failure.
    await expect(syncVulnerabilityFeeds({ fetcher: async () => new Response(null, { status: 202 }) })).resolves.toBeUndefined()
    await expect(syncVulnerabilityFeeds({ fetcher: async () => new Response('', { status: 500 }) })).rejects.toMatchObject({ code: 'unexpected' })
  })

  it('escapes identifiers placed in a path', async () => {
    const seen: Seen[] = []
    await revokeToken('../../audit?x=1', { fetcher: respond(204, null, seen) })
    expect(seen[0]?.url).toBe('/api/v1/tokens/..%2F..%2Faudit%3Fx%3D1')
  })

  it('builds the audit page query', async () => {
    const seen: Seen[] = []
    await listAudit({ limit: 50 }, { fetcher: respond(200, '[]', seen) })
    await listAudit({ limit: 50, before: 120 }, { fetcher: respond(200, '[]', seen) })
    expect(seen.map((s) => s.url)).toEqual(['/api/v1/audit?limit=50', '/api/v1/audit?limit=50&before=120'])
  })
})
