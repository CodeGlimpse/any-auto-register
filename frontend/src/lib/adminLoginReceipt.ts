type AdminLoginReceipt = { step: '2fa'; tempToken: string } | { step: 'session'; accessToken: string }

function isToken(value: unknown): value is string {
  // The local administrator backend uses secrets.token_urlsafe. Control
  // characters, whitespace and other alphabets are not valid bearer values.
  return typeof value === 'string' && value.length > 0 && !/[^A-Za-z0-9_-]/.test(value)
}

export function parseAdminLoginReceipt(value: unknown): AdminLoginReceipt | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const data = value as Record<string, unknown>
  if (data.token_type !== undefined && data.token_type !== 'bearer') return null
  if (data.requires_2fa === true && data.access_token === undefined && isToken(data.temp_token)) {
    return { step: '2fa', tempToken: data.temp_token }
  }
  if (data.requires_2fa === false && data.temp_token === undefined && isToken(data.access_token)) {
    return { step: 'session', accessToken: data.access_token }
  }
  return null
}

// The verification endpoint issues only a final session receipt. A challenge
// or a contradictory response must never be installed as a browser session.
export function parseAdminVerificationReceipt(value: unknown): string | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const data = value as Record<string, unknown>
  if (data.token_type !== undefined && data.token_type !== 'bearer') return null
  if (data.temp_token !== undefined || data.requires_2fa !== undefined) return null
  return isToken(data.access_token) ? data.access_token : null
}
