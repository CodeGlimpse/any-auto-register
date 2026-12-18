type AdminBootstrapStatus = 'ready' | 'setup' | 'unavailable'

export async function readAdminBootstrapStatus(response: Response): Promise<AdminBootstrapStatus> {
  if (!response.ok) return 'unavailable'
  const data: unknown = await response.json().catch(() => null)
  if (typeof data !== 'object' || data === null || !('has_password' in data)) return 'unavailable'
  if (data.has_password === true) return 'ready'
  if (data.has_password === false) return 'setup'
  return 'unavailable'
}
