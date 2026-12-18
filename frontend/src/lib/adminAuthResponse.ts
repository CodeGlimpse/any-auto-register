const invalidResponse = '登录服务响应不完整，请重试。'

type PasswordResult =
  | { step: '2fa'; token: string }
  | { step: 'complete'; token: string }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function readToken(value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) throw new Error(invalidResponse)
  return value
}

async function readAuthJson(response: Response, fallback: string): Promise<Record<string, unknown>> {
  let data: unknown
  try {
    data = await response.json()
  } catch {
    throw new Error(invalidResponse)
  }
  if (!response.ok) {
    const detail = isRecord(data) ? data.detail : undefined
    throw new Error(typeof detail === 'string' && detail.trim() ? detail : fallback)
  }
  if (!isRecord(data)) throw new Error(invalidResponse)
  return data
}

export async function readAdminPasswordResult(response: Response): Promise<PasswordResult> {
  const data = await readAuthJson(response, '登录失败')
  if (data.requires_2fa === true) return { step: '2fa', token: readToken(data.temp_token) }
  if (data.requires_2fa === false) return { step: 'complete', token: readToken(data.access_token) }
  throw new Error(invalidResponse)
}

export async function readAdminVerificationToken(response: Response): Promise<string> {
  const data = await readAuthJson(response, '验证失败')
  return readToken(data.access_token)
}
