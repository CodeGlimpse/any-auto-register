type AdminLoginReceipt = { step: '2fa'; tempToken: string } | { step: 'session'; accessToken: string }

function isToken(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/\s/.test(value)
}

export function parseAdminLoginReceipt(value: unknown): AdminLoginReceipt | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const data = value as Record<string, unknown>
  if (data.requires_2fa === true && data.access_token === undefined && isToken(data.temp_token)) {
    return { step: '2fa', tempToken: data.temp_token }
  }
  if (data.requires_2fa === false && data.temp_token === undefined && isToken(data.access_token)) {
    return { step: 'session', accessToken: data.access_token }
  }
  return null
}
