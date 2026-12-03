// tests/web-login.test.mjs —— Clerk OAuth 2.0 + PKCE 网页授权登录与本机新账号检测测试
import test from "node:test"
import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import { mkdtemp, writeFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { CroliAuthPlugin } from "../index.mjs"
import { BASE, MODEL_SPECS, RELAY_SEARCH } from "../src/croli.mjs"
import { CODES, OFFICIAL_UA } from "../src/http.mjs"
import {
  CALLBACK_PATH,
  CLERK_AUTHORIZE_URL,
  CLERK_CLIENT_ID,
  CLERK_SCOPE,
  CLERK_TOKEN_URL,
  beginWebLogin,
  exchangeAuthorizationCode,
  jwtPayload,
  readDesktopUid,
  waitForNewDesktopAccount,
} from "../src/web-login.mjs"

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } })

const fakeJwt = (payload = {}) => [
  Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url"),
  Buffer.from(JSON.stringify(payload)).toString("base64url"),
  "signature",
].join(".")

/** 与 magpie 宿主一致的 loopback 端口提取逻辑（用于跨设备粘回回调地址）。 */
function loopbackPorts(rawUrl) {
  const ports = []
  try {
    const parsed = new URL(rawUrl)
    for (const value of [rawUrl, ...parsed.searchParams.values()]) {
      try {
        const inner = new URL(value)
        if (["127.0.0.1", "localhost", "[::1]"].includes(inner.hostname) && inner.port) {
          ports.push(Number(inner.port))
        }
      } catch {}
    }
  } catch {}
  return [...new Set(ports)]
}

function callbackUrl(redirectUri, params = {}) {
  const url = new URL(redirectUri)
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) url.searchParams.set(key, value)
  }
  return url.toString()
}

test("beginWebLogin：生成标准 Clerk PKCE 授权参数，每次 state / verifier / port 均独立", async () => {
  const a = await beginWebLogin()
  const b = await beginWebLogin()
  try {
    const parsed = new URL(a.url)
    assert.equal(`${parsed.origin}${parsed.pathname}`, CLERK_AUTHORIZE_URL)
    assert.equal(parsed.searchParams.get("response_type"), "code")
    assert.equal(parsed.searchParams.get("client_id"), CLERK_CLIENT_ID)
    assert.equal(parsed.searchParams.get("scope"), CLERK_SCOPE)
    assert.equal(parsed.searchParams.get("code_challenge_method"), "S256")
    assert.equal(
      parsed.searchParams.get("code_challenge"),
      createHash("sha256").update(a.verifier).digest("base64url"),
    )
    assert.equal(parsed.searchParams.get("state"), a.state)
    assert.equal(parsed.searchParams.get("redirect_uri"), a.redirectUri)
    assert.match(a.redirectUri, new RegExp(`^http://127\\.0\\.0\\.1:\\d+${CALLBACK_PATH}$`))
    assert.deepEqual(loopbackPorts(a.url), [a.port])

    assert.notEqual(a.state, b.state)
    assert.notEqual(a.verifier, b.verifier)
    assert.notEqual(a.port, b.port)
  } finally {
    a.close()
    b.close()
  }
})

test("beginWebLogin：错误 state 返回 400 且不终止等待，随后正确回调成功收码", async () => {
  const flow = await beginWebLogin({ timeoutMs: 5_000 })
  try {
    const waiting = flow.wait()
    let settled = false
    waiting.then(() => { settled = true }, () => { settled = true })

    const bad = await fetch(callbackUrl(flow.redirectUri, { code: "evil_code", state: "wrong_state" }))
    assert.equal(bad.status, 400)
    await sleep(20)
    assert.equal(settled, false, "错 state 不得结束等待")

    const ok = await fetch(callbackUrl(flow.redirectUri, { code: "good_code", state: flow.state }))
    assert.equal(ok.status, 200)
    const got = await waiting
    assert.equal(got.code, "good_code")
    assert.equal(got.state, flow.state)
  } finally {
    flow.close()
  }
})

test("exchangeAuthorizationCode：携带表单与 OFFICIAL_UA、透传 invalid_grant、拦截空 code 与网络错误", async () => {
  let called = false
  await assert.rejects(
    () => exchangeAuthorizationCode({
      code: "   ",
      verifier: "v",
      redirectUri: "http://127.0.0.1:12345/callback",
      fetchImpl: async () => { called = true; return json({}) },
    }),
    (error) => error.status === 400 && error.code === CODES.invalidRequest,
  )
  assert.equal(called, false, "空 code 不应发出网络请求")

  let captured
  const token = fakeJwt({ sub: "user_pkce" })
  const exchanged = await exchangeAuthorizationCode({
    code: "auth_code_1",
    verifier: "pkce_verifier_1",
    redirectUri: "http://127.0.0.1:43210/callback",
    fetchImpl: async (url, init) => {
      captured = { url, init }
      return json({
        access_token: token,
        refresh_token: "rt_pkce_1",
        expires_in: 3600,
        token_type: "Bearer",
      })
    },
  })
  assert.equal(captured.url, CLERK_TOKEN_URL)
  assert.equal(captured.init.method, "POST")
  assert.equal(captured.init.headers["user-agent"], OFFICIAL_UA)
  assert.equal(captured.init.headers["content-type"], "application/x-www-form-urlencoded")
  const sent = new URLSearchParams(captured.init.body)
  assert.equal(sent.get("grant_type"), "authorization_code")
  assert.equal(sent.get("client_id"), CLERK_CLIENT_ID)
  assert.equal(sent.get("code"), "auth_code_1")
  assert.equal(sent.get("redirect_uri"), "http://127.0.0.1:43210/callback")
  assert.equal(sent.get("code_verifier"), "pkce_verifier_1")
  assert.deepEqual(exchanged, {
    accessToken: token,
    refreshToken: "rt_pkce_1",
    expiresIn: 3600,
    tokenType: "Bearer",
  })

  await assert.rejects(
    () => exchangeAuthorizationCode({
      code: "expired_code",
      verifier: "v",
      redirectUri: "http://127.0.0.1:43210/callback",
      fetchImpl: async () => json({ error: "invalid_grant", error_description: "code expired" }, 400),
    }),
    (error) => error.status === 400 && error.code === CODES.sessionExpired && /invalid_grant/.test(error.message),
  )

  await assert.rejects(
    () => exchangeAuthorizationCode({
      code: "timeout_code",
      verifier: "v",
      redirectUri: "http://127.0.0.1:43210/callback",
      fetchImpl: async () => { throw new DOMException("timed out", "TimeoutError") },
    }),
    (error) => error.status === 504 && error.code === CODES.upstreamTimeout,
  )

  await assert.rejects(
    () => exchangeAuthorizationCode({
      code: "net_code",
      verifier: "v",
      redirectUri: "http://127.0.0.1:43210/callback",
      fetchImpl: async () => { throw new TypeError("fetch failed") },
    }),
    (error) => error.status === 503 && error.code === CODES.upstreamUnavailable,
  )

  await assert.rejects(
    () => exchangeAuthorizationCode({
      code: "bad_payload",
      verifier: "v",
      redirectUri: "http://127.0.0.1:43210/callback",
      fetchImpl: async () => json({ access_token: "", expires_in: 0 }),
    }),
    (error) => error.status === 502 && error.code === CODES.upstreamError,
  )
})

test("jwtPayload / readDesktopUid / waitForNewDesktopAccount：同号续期不误触发，新号切换立即触发，AbortSignal 干净退出", async () => {
  assert.deepEqual(jwtPayload("not-a-jwt"), {})
  assert.equal(jwtPayload(fakeJwt({ sub: "user_x" })).sub, "user_x")

  const dir = await mkdtemp(join(tmpdir(), "croli-web-login-desktop-"))
  const authFile = join(dir, "auth.json")
  const env = { CROLI_AUTH_FILE: authFile }
  try {
    assert.equal(await readDesktopUid(env), "")

    await writeFile(authFile, JSON.stringify({ access_token: fakeJwt({ sub: "user_A", exp: 1000 }) }))
    assert.equal(await readDesktopUid(env), "user_A")

    const ac = new AbortController()
    let triggered = false
    const waiting = waitForNewDesktopAccount({
      baselineUid: "user_A",
      env,
      pollMs: 20,
      signal: ac.signal,
    }).then((res) => { triggered = true; return res })

    // 同账号后台续期：token 变化但 sub 仍是 user_A，绝不能触发。
    await writeFile(authFile, JSON.stringify({ access_token: fakeJwt({ sub: "user_A", exp: 9999 }), refresh_token: "rt_new" }))
    await sleep(70)
    assert.equal(triggered, false, "同账号 token 刷新不应误触发新账号检测")

    // 切换到新账号 user_B，立即触发，并锁定检测到那一刻的快照与来源。
    const tokenB = fakeJwt({ sub: "user_B", exp: 9999 })
    await writeFile(authFile, JSON.stringify({ access_token: tokenB }))
    const got = await waiting
    assert.equal(got.uid, "user_B")
    assert.equal(got.source, authFile)
    assert.equal(got.document?.access_token, tokenB)

    // AbortSignal 立即退出不留定时器。
    const ac2 = new AbortController()
    const abortedWait = waitForNewDesktopAccount({
      baselineUid: "user_B",
      env,
      pollMs: 50,
      signal: ac2.signal,
    })
    ac2.abort()
    await assert.rejects(abortedWait, (error) => error?.name === "AbortError")
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test("CroliAuthPlugin methods[1]（网页授权登录）：端到端换取 csk_、缺 sub 失败、Abort 释放端口、重入关闭旧流", async () => {
  const fixedNow = 1_750_000_000_000
  const makeFetch = (accessToken, sk = "csk_web_oauth") => async (url) => {
    if (url === CLERK_TOKEN_URL) {
      return json({
        access_token: accessToken,
        refresh_token: "rt_web_1",
        expires_in: 7200,
        token_type: "Bearer",
      })
    }
    if (url === RELAY_SEARCH) {
      return json({
        resources: [{ url: BASE, sk, models: MODEL_SPECS.map((spec) => spec.id) }],
      })
    }
    throw new Error(`unexpected fetch: ${url}`)
  }

  // ① 正常端到端登录
  const webJwt = fakeJwt({ sub: "user_web_1", exp: 2_000_000_000 })
  const plugin = await CroliAuthPlugin({}, {
    fetchImpl: makeFetch(webJwt, "csk_web_1"),
    now: () => fixedNow,
    oauthTimeoutMs: 5_000,
  })
  const method = plugin.auth.methods[1]
  const started = await method.authorize()
  assert.notEqual(started.opened, true, "网页授权入口不得设 opened:true")
  assert.equal(started.method, "auto")
  const authUrl = new URL(started.url)
  const redirectUri = authUrl.searchParams.get("redirect_uri")
  const state = authUrl.searchParams.get("state")

  const pending = started.callback()
  const cbRes = await fetch(callbackUrl(redirectUri, { code: "web_code_1", state }))
  assert.equal(cbRes.status, 200)
  const result = await pending
  assert.equal(result.type, "success")
  assert.equal(result.access, "csk_web_1")
  assert.equal(result.refresh, "rt_web_1")
  assert.equal(result.expires, fixedNow + 7200 * 1000)
  assert.equal(result.accountId, "")
  assert.equal(result.uid, "user_web_1")
  assert.equal(result.metadata.kind, "croli-gateway-key")
  assert.equal(result.metadata.userId, "user_web_1")
  assert.equal(result.metadata.croliAccessToken, webJwt)
  assert.equal(result.metadata.croliExpiresAt, new Date(fixedNow + 7200 * 1000).toISOString())
  assert.equal(result.metadata.source, "web-oauth")

  // ② 缺 sub 返回 failed
  const noSubPlugin = await CroliAuthPlugin({}, {
    fetchImpl: makeFetch(fakeJwt({ exp: 2_000_000_000 })),
    now: () => fixedNow,
    oauthTimeoutMs: 5_000,
  })
  const noSubStart = await noSubPlugin.auth.methods[1].authorize()
  const noSubUrl = new URL(noSubStart.url)
  const noSubPending = noSubStart.callback()
  await fetch(callbackUrl(noSubUrl.searchParams.get("redirect_uri"), {
    code: "no_sub_code",
    state: noSubUrl.searchParams.get("state"),
  }))
  const noSubResult = await noSubPending
  assert.equal(noSubResult.type, "failed")
  assert.match(noSubResult.error, /sub/)

  // ③ AbortSignal 释放端口
  const ac = new AbortController()
  const abortStart = await plugin.auth.methods[1].authorize(undefined, { signal: ac.signal })
  const abortRedirect = new URL(abortStart.url).searchParams.get("redirect_uri")
  const abortPending = abortStart.callback()
  ac.abort()
  const abortResult = await abortPending
  assert.equal(abortResult.type, "failed")
  await assert.rejects(() => fetch(abortRedirect))

  // ④ 重复发起 authorize 关闭前一条 flow
  const first = await plugin.auth.methods[1].authorize()
  const firstRedirect = new URL(first.url).searchParams.get("redirect_uri")
  const firstPending = first.callback()

  const second = await plugin.auth.methods[1].authorize()
  const secondUrl = new URL(second.url)
  const firstResult = await firstPending
  assert.equal(firstResult.type, "failed")
  await assert.rejects(() => fetch(firstRedirect))

  const secondPending = second.callback()
  await fetch(callbackUrl(secondUrl.searchParams.get("redirect_uri"), {
    code: "second_code",
    state: secondUrl.searchParams.get("state"),
  }))
  const secondResult = await secondPending
  assert.equal(secondResult.type, "success")
  assert.equal(secondResult.uid, "user_web_1")

  // ⑤ 宿主两阶段信号：authorize 信号未取消时，仅取消 callbackCtx.signal 也立即返回 failed 并关闭端口
  const authAC = new AbortController()
  const cbAC = new AbortController()
  const splitStart = await plugin.auth.methods[1].authorize(undefined, { signal: authAC.signal })
  const splitRedirect = new URL(splitStart.url).searchParams.get("redirect_uri")
  const splitPending = splitStart.callback(undefined, { signal: cbAC.signal })
  assert.equal(authAC.signal.aborted, false)
  cbAC.abort()
  const splitResult = await splitPending
  assert.equal(splitResult.type, "failed")
  await assert.rejects(() => fetch(splitRedirect), "仅取消 callback 信号后端口也必须立即关闭")

  // ⑥ callbackCtx.signal 已预先取消时直接失败并释放端口
  const preAuthAC = new AbortController()
  const preCbAC = new AbortController()
  preCbAC.abort()
  const preStart = await plugin.auth.methods[1].authorize(undefined, { signal: preAuthAC.signal })
  const preRedirect = new URL(preStart.url).searchParams.get("redirect_uri")
  const preResult = await preStart.callback(undefined, { signal: preCbAC.signal })
  assert.equal(preResult.type, "failed")
  await assert.rejects(() => fetch(preRedirect))
})
