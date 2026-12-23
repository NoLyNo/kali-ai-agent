import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, getToken, setToken, setUnauthorizedHandler } from '../api'

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

describe('api client', () => {
  beforeEach(() => {
    setToken(null)
    setUnauthorizedHandler(null)
    vi.unstubAllGlobals()
  })

  it('maps backend error details to ApiError fields', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({ detail: { code: 'POLICY_DENIED', message: 'hors périmètre' } }, 403)))
    await expect(api('/scans/scan')).rejects.toMatchObject({ status: 403, code: 'POLICY_DENIED', message: 'hors périmètre' })
  })

  it('clears the token and notifies on 401 for authenticated calls', async () => {
    setToken('token-123')
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({ detail: { code: 'UNAUTHORIZED', message: 'expired' } }, 401)))
    await expect(api('/hosts')).rejects.toMatchObject({ status: 401 })
    expect(handler).toHaveBeenCalledTimes(1)
    expect(getToken()).toBeNull()
  })

  it('does NOT log out on a failed login attempt', async () => {
    setToken('token-123')
    const handler = vi.fn()
    setUnauthorizedHandler(handler)
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({ detail: { code: 'UNAUTHORIZED', message: 'bad credentials' } }, 401)))
    await expect(api('/auth/login', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 401 })
    expect(handler).not.toHaveBeenCalled()
    expect(getToken()).toBe('token-123')
  })

  it('returns parsed JSON on success and sends the bearer token', async () => {
    setToken('abc')
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ status: 'ok' }))
    vi.stubGlobal('fetch', fetchMock)
    const result = await api('/health')
    expect(result).toEqual({ status: 'ok' })
    const [, options] = fetchMock.mock.calls[0]
    expect(options.headers.Authorization).toBe('Bearer abc')
  })
})
