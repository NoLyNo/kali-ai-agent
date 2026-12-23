export class ApiError extends Error {
  status: number
  code: string
  constructor(status: number, message: string, code = 'ERROR') {
    super(message)
    this.status = status
    this.code = code
  }
}

function readStoredToken(): string | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage.getItem('kali_token')
  } catch {
    return null
  }
}

function persistToken(value: string | null) {
  try {
    if (typeof localStorage === 'undefined') return
    if (value) localStorage.setItem('kali_token', value)
    else localStorage.removeItem('kali_token')
  } catch {
    /* storage unavailable (private mode, tests, SSR): the in-memory token still works */
  }
}

let token: string | null = readStoredToken()
let onUnauthorized: (() => void) | null = null

export function setToken(value: string | null) {
  token = value
  persistToken(value)
}

/** Registered by the app to leave the dashboard cleanly when the session expires. */
export function setUnauthorizedHandler(handler: (() => void) | null) {
  onUnauthorized = handler
}

export function getToken(): string | null {
  return token
}

export async function api<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  }
  const hadToken = Boolean(token)
  if (token) headers.Authorization = `Bearer ${token}`
  const resp = await fetch(`/api/v1${path}`, { ...options, headers })
  if (resp.status === 204) return undefined as T
  let body: any = null
  try { body = await resp.json() } catch { body = null }
  if (!resp.ok) {
    // Session expired/revoked: leave the dashboard instead of spamming 401 errors.
    if (resp.status === 401 && hadToken && !path.startsWith('/auth/login') && !path.startsWith('/auth/mfa/verify')) {
      setToken(null)
      onUnauthorized?.()
    }
    const detail = body?.detail
    throw new ApiError(
      resp.status,
      typeof detail === 'string' ? detail : detail?.message || `HTTP ${resp.status}`,
      typeof detail === 'object' ? detail?.code || 'ERROR' : 'ERROR',
    )
  }
  return body as T
}

export function post<T = any>(path: string, data: unknown) {
  return api<T>(path, { method: 'POST', body: JSON.stringify(data) })
}

/** Multipart upload (logs, samples): Content-Type is set by the browser with its boundary. */
export async function upload<T = any>(path: string, file: File, extra: Record<string, string> = {}): Promise<T> {
  const form = new FormData()
  form.append('file', file)
  for (const [key, value] of Object.entries(extra)) form.append(key, value)
  const headers: Record<string, string> = {}
  if (token) headers.Authorization = `Bearer ${token}`
  const resp = await fetch(`/api/v1${path}`, { method: 'POST', body: form, headers })
  const body = await resp.json().catch(() => null)
  if (!resp.ok) {
    if (resp.status === 401 && token) {
      setToken(null)
      onUnauthorized?.()
    }
    const detail = body?.detail
    throw new ApiError(resp.status, typeof detail === 'string' ? detail : detail?.message || `HTTP ${resp.status}`, typeof detail === 'object' ? detail?.code || 'ERROR' : 'ERROR')
  }
  return body as T
}

export function patch<T = any>(path: string, data: unknown) {
  return api<T>(path, { method: 'PATCH', body: JSON.stringify(data) })
}
