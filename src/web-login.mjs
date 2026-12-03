// Croli Clerk OAuth 2.0 + PKCE 网页授权登录与本机新账号切换检测。
import { readFile } from "node:fs/promises"

import { generatePkce, randomState, startLoopback } from "./oauth-pkce.mjs"
import { CLERK_TOKEN_URL, CLERK_CLIENT_ID } from "./croli-account.mjs"
import { CODES, OFFICIAL_UA, errorText, readBody } from "./http.mjs"
import { defaultCroliAuthFiles } from "./croli.mjs"

export const CLERK_AUTHORIZE_URL = "https://clerk.croli.net/oauth/authorize"
export const CLERK_SCOPE = "profile email offline_access"
export const CALLBACK_PATH = "/callback"
export const DEFAULT_TIMEOUT_MS = 10 * 60_000
export { CLERK_TOKEN_URL, CLERK_CLIENT_ID }

function fail(message, status, code) {
  return Object.assign(new Error(String(message)), { status, code })
}

function abortError(signal) {
  if (signal?.reason instanceof Error) return signal.reason
  return new DOMException("The operation was aborted.", "AbortError")
}

/** 解码 JWT 第二段 payload JSON（不验签），坏 token 返回 {}。 */
export function jwtPayload(token) {
  try {
    const part = String(token ?? "").split(".")[1]
    if (!part) return {}
    const parsed = JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

/** 启动一次 Clerk PKCE 网页授权流程，返回授权地址与本机 loopback 回调句柄。 */
export async function beginWebLogin({
  timeoutMs = DEFAULT_TIMEOUT_MS,
  signal,
  unrefUntilWait = true,
} = {}) {
  const { verifier, challenge, method } = generatePkce()
  const state = randomState()
  const loop = await startLoopback({
    state,
    path: CALLBACK_PATH,
    timeoutMs,
    signal,
    unrefUntilWait,
  })

  const authorize = new URL(CLERK_AUTHORIZE_URL)
  authorize.searchParams.set("response_type", "code")
  authorize.searchParams.set("client_id", CLERK_CLIENT_ID)
  authorize.searchParams.set("redirect_uri", loop.redirectUri)
  authorize.searchParams.set("scope", CLERK_SCOPE)
  authorize.searchParams.set("code_challenge", challenge)
  authorize.searchParams.set("code_challenge_method", method)
  authorize.searchParams.set("state", state)

  return {
    url: authorize.toString(),
    redirectUri: loop.redirectUri,
    port: loop.port,
    state,
    verifier,
    wait: loop.wait,
    close: loop.close,
  }
}

/** 用 PKCE authorization_code 向 Clerk 换取 access_token / refresh_token。 */
export async function exchangeAuthorizationCode({
  code,
  verifier,
  redirectUri,
  fetchImpl = fetch,
  signal,
} = {}) {
  if (signal?.aborted) throw abortError(signal)
  const cleanCode = String(code ?? "").trim()
  if (!cleanCode) {
    throw fail("授权回调里没有 code", 400, CODES.invalidRequest)
  }

  const form = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: CLERK_CLIENT_ID,
    code: cleanCode,
    redirect_uri: String(redirectUri ?? ""),
    code_verifier: String(verifier ?? ""),
  })

  const timeoutSignal = AbortSignal.timeout(30_000)
  const requestSignal = signal ? AbortSignal.any([timeoutSignal, signal]) : timeoutSignal

  let response
  try {
    response = await fetchImpl(CLERK_TOKEN_URL, {
      method: "POST",
      headers: {
        "user-agent": OFFICIAL_UA,
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: form.toString(),
      redirect: "error",
      signal: requestSignal,
    })
  } catch (error) {
    if (signal?.aborted) throw abortError(signal)
    const isTimeout = error?.name === "TimeoutError" || error?.name === "AbortError"
    throw fail(
      `Clerk 授权换取令牌${isTimeout ? "超时" : "网络错误"}：${error?.message ?? error}`,
      isTimeout ? 504 : 503,
      isTimeout ? CODES.upstreamTimeout : CODES.upstreamUnavailable,
    )
  }

  const data = await readBody(response)
  if (!response.ok) {
    const detail = errorText(data)
    const message = detail || `Clerk 授权换取令牌失败（HTTP ${response.status}）`
    const errorCode = response.status === 400 || response.status === 401
      ? CODES.sessionExpired
      : CODES.upstreamError
    throw fail(message, response.status, errorCode)
  }

  const accessToken = typeof data?.access_token === "string" ? data.access_token.trim() : ""
  const refreshToken = typeof data?.refresh_token === "string" ? data.refresh_token.trim() : ""
  const expiresIn = Number(data?.expires_in)
  const tokenType = typeof data?.token_type === "string" && data.token_type.trim() ? data.token_type.trim() : "Bearer"
  if (!accessToken || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw fail("Clerk 授权响应缺少 access_token 或有效 expires_in", 502, CODES.upstreamError)
  }

  return { accessToken, refreshToken, expiresIn, tokenType }
}

/** 读取本机桌面端 auth.json 当前登录账号的快照；读不到或无效返回 null。 */
export async function readDesktopSnapshot(
  env = process.env,
  { platform = process.platform, home, readFileImpl = readFile } = {},
) {
  for (const file of defaultCroliAuthFiles(env, { platform, home })) {
    try {
      const doc = JSON.parse(await readFileImpl(file, "utf8"))
      if (doc && typeof doc === "object" && typeof doc.access_token === "string" && doc.access_token.trim()) {
        const uid = String(jwtPayload(doc.access_token).sub || "").trim()
        return { uid, document: doc, source: file }
      }
    } catch {
      // 文件不存在或 JSON 无法解析，尝试下一个候选位置。
    }
  }
  return null
}

/** 读取本机桌面端 auth.json 当前登录账号的 sub；读不到或无效返回空串。 */
export async function readDesktopUid(env = process.env, options) {
  const snapshot = await readDesktopSnapshot(env, options)
  return snapshot?.uid || ""
}

/** 轮询等待本机桌面端切换到不同于 baselineUid 的新账号，并返回检测那一刻的文件快照。 */
export function waitForNewDesktopAccount({
  baselineUid = "",
  env = process.env,
  pollMs = 1500,
  signal,
  platform,
  home,
  readFileImpl = readFile,
} = {}) {
  if (signal?.aborted) return Promise.reject(abortError(signal))

  const baseline = String(baselineUid ?? "").trim()
  const interval = Number.isFinite(Number(pollMs)) && Number(pollMs) > 0 ? Number(pollMs) : 1500

  return new Promise((resolve, reject) => {
    let done = false
    let timer = null

    const cleanup = () => {
      if (timer) {
        clearTimeout(timer)
        timer = null
      }
      signal?.removeEventListener("abort", onAbort)
    }

    const finish = (ok, value) => {
      if (done) return
      done = true
      cleanup()
      if (ok) resolve(value)
      else reject(value)
    }

    const onAbort = () => finish(false, abortError(signal))
    signal?.addEventListener("abort", onAbort, { once: true })

    const poll = async () => {
      if (done) return
      try {
        const snap = await readDesktopSnapshot(env, { platform, home, readFileImpl })
        if (done) return
        if (snap && snap.uid && snap.uid !== baseline) {
          finish(true, { uid: snap.uid, document: snap.document, source: snap.source })
          return
        }
      } catch {
        // 读取异常忽略，继续下一次轮询。
      }
      if (done) return
      // Keep polling timer referenced while awaited; cleanup() clears it on resolve or signal abort.
      timer = setTimeout(poll, interval)
    }

    void poll()
  })
}
