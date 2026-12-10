const UNCONFIRMED = '未能确认密码是否已更新。请勿重复提交；若需重新登录，请先尝试新密码。'

export async function requireAdminPasswordChangeReceipt(request: () => Promise<unknown>): Promise<void> {
  let receipt: unknown
  try {
    receipt = await request()
  } catch (error) {
    // The request may have reached the server, but invalid JSON cannot confirm it.
    if (error instanceof SyntaxError) throw new Error(UNCONFIRMED)
    throw error
  }

  if (typeof receipt !== 'object' || receipt === null || !('ok' in receipt) || receipt.ok !== true) {
    throw new Error(UNCONFIRMED)
  }
}
