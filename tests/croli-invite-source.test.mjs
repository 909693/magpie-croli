import test from "node:test"
import assert from "node:assert/strict"
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { CroliAuthPlugin } from "../index.mjs"
import { BASE, MODEL_SPECS, RELAY_SEARCH } from "../src/croli.mjs"
import {
  CLERK_TOKEN_URL,
  ensureInvite,
  parseCroliInviteInput,
  resolveCroliInviteSource,
  writeReservedCroliInvite,
} from "../src/croli-account.mjs"

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))
const json = (data) => new Response(JSON.stringify(data), { status: 200, headers: { "content-type": "application/json" } })
const fakeJwt = (sub, extra = {}) => [
  Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url"),
  Buffer.from(JSON.stringify({ sub, ...extra })).toString("base64url"),
  "sig",
].join(".")
const account = (uid) => ({ type: "oauth", access: `csk_${uid}`, uid, metadata: { userId: uid, croliAccessToken: fakeJwt(uid) } })

async function inviteFetch(url, init = {}) {
  let uid = "user_A"
  try {
    const token = new Headers(init.headers).get("authorization")?.split(" ")[1]
    uid = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString()).sub
  } catch {}
  const code = uid === "user_B" ? "Latest123" : "Preferred123"
  return String(url).includes("/v1/invite/code")
    ? json({ inviteCode: code, inviterRewardCredits: 2500, inviteeRewardCredits: 3000 })
    : json({ completedCount: 0, totalRewardCredits: 0 })
}

async function seedInvites() {
  const cacheDir = await mkdtemp(join(tmpdir(), "croli-invite-cache-"))
  const configDir = await mkdtemp(join(tmpdir(), "croli-invite-config-"))
  for (const [uid, at] of [["user_A", 1000], ["user_B", 2000]]) {
    await ensureInvite(account(uid), { cacheDir, now: () => at, fetchImpl: inviteFetch })
  }
  await writeFile(join(configDir, "logins.json"), JSON.stringify([{ agent: "plugin:croli", home: "croli", first: true }]))
  await writeFile(join(configDir, "plugin-auth.json"), JSON.stringify({ croli: account("user_A"), "croli-b": account("user_B") }))
  return { cacheDir, configDir }
}

const pluginOptions = (cacheDir, configDir, fetchImpl = inviteFetch) => ({ inviteCacheDir: cacheDir, magpieConfigDir: configDir, fetchImpl })

test("邀请输入只接受官方链接或码，拒绝外部 URL 与凭据", () => {
  assert.equal(parseCroliInviteInput("Abc_123").url, "https://www.croli.net/invite/?code=Abc_123")
  assert.equal(parseCroliInviteInput("https://www.croli.net/invite/?code=Abc_123").code, "Abc_123")
  assert.equal(parseCroliInviteInput("").automatic, true)
  assert.equal(parseCroliInviteInput("1").automatic, true)
  assert.equal(parseCroliInviteInput("https://attacker.invalid/?code=Abc_123").ok, false)
  assert.equal(parseCroliInviteInput("csk_secret").ok, false)
  assert.equal(parseCroliInviteInput("eyJabc.def.ghi").ok, false)
})

test("默认首选账号，关闭时最近账号，预留码不被自动覆盖", async () => {
  const { cacheDir, configDir } = await seedInvites()
  try {
    const preferred = resolveCroliInviteSource({ preferFirst: true, cacheDir, configDir })
    assert.equal(preferred.kind, "preferred")
    assert.equal(preferred.code, "Preferred123")
    const latest = resolveCroliInviteSource({ preferFirst: false, cacheDir, configDir })
    assert.equal(latest.kind, "latest")
    assert.equal(latest.code, "Latest123")

    writeReservedCroliInvite("Reserved123", { cacheDir, now: () => 3000 })
    resolveCroliInviteSource({ preferFirst: true, cacheDir, configDir })
    resolveCroliInviteSource({ preferFirst: false, cacheDir, configDir })
    const reservedFile = JSON.parse(await readFile(join(cacheDir, "croli-invite.json"), "utf8"))
    assert.equal(reservedFile.code, "Reserved123")
    assert.equal(reservedFile.source, "chosen")

    const fallback = resolveCroliInviteSource({ preferFirst: true, preferredUid: "missing", cacheDir, configDir })
    assert.equal(fallback.kind, "reserved")
    assert.equal(fallback.code, "Reserved123")
  } finally {
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("登录第一问是邀请来源 select，默认首选账号且 authorize 零网络", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const ac = new AbortController()
  let calls = 0
  const countingFetch = async (...args) => { calls++; return inviteFetch(...args) }
  try {
    const plugin = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir, countingFetch))
    const method = plugin.auth.methods[2]
    assert.equal(method.prompts[0].type, "select")
    assert.equal(method.prompts[0].options[0].value, "user_A")
    const prompt = await method.ask({})
    assert.equal(prompt.type, "select")
    assert.equal(prompt.key, "inviteSource")
    assert.equal(prompt.options[0].value, "user_A")
    assert.ok(prompt.options.some((option) => option.value === "latest"))
    assert.ok(prompt.options.some((option) => option.value === "manual"))
    assert.equal(await method.ask({ inviteSource: "user_A" }), null)
    const before = calls
    const result = await method.authorize(undefined, { signal: ac.signal })
    assert.equal(calls, before, "authorize 不重新取码或重新选账号")
    assert.equal(result.url, "https://www.croli.net/invite/?code=Preferred123")
    assert.notEqual(result.opened, true)
    assert.match(result.instructions, /仅新注册账号有效/)
    assert.match(result.instructions, /https:\/\/clerk\.croli\.net\/oauth\/authorize/)
  } finally {
    ac.abort()
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("指定账号取自己的码并记住选择，下一次仍排第一", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const ac = new AbortController()
  try {
    const plugin = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    const method = plugin.auth.methods[2]
    await method.ask({})
    assert.equal(await method.ask({ inviteSource: "user_B" }), null)
    assert.equal((await method.authorize(undefined, { signal: ac.signal })).url, "https://www.croli.net/invite/?code=Latest123")
    assert.equal(JSON.parse(await readFile(join(cacheDir, "croli-invite-source.json"), "utf8")).code, "user_B")

    const next = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    assert.equal(next.auth.methods[2].prompts[0].options[0].value, "user_B")
  } finally {
    ac.abort()
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("显式选择 latest 记住的是滚动策略而不是当前账号", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const ac = new AbortController()
  try {
    const plugin = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    const method = plugin.auth.methods[2]
    await method.ask({})
    assert.equal(await method.ask({ inviteSource: "latest" }), null)
    assert.equal((await method.authorize(undefined, { signal: ac.signal })).url, "https://www.croli.net/invite/?code=Latest123")
    assert.equal(JSON.parse(await readFile(join(cacheDir, "croli-invite-source.json"), "utf8")).code, "latest")
    const next = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    assert.equal(next.auth.methods[2].prompts[0].options[0].value, "latest")
  } finally {
    ac.abort()
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("关闭首选开关后不提问，自动使用最新账号", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const ac = new AbortController()
  try {
    const plugin = await CroliAuthPlugin({ magpie: { option: () => false } }, pluginOptions(cacheDir, configDir))
    const method = plugin.auth.methods[2]
    assert.deepEqual(method.prompts, [])
    assert.equal(await method.ask({}), null)
    assert.equal((await method.authorize(undefined, { signal: ac.signal })).url, "https://www.croli.net/invite/?code=Latest123")
  } finally {
    ac.abort()
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("手动分支才问邀请码并记住，非法输入不会进入注册链接", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const ac = new AbortController()
  try {
    const plugin = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    const method = plugin.auth.methods[2]
    await method.ask({})
    assert.equal((await method.ask({ inviteSource: "manual" })).key, "invite")
    assert.equal(await method.ask({ inviteSource: "manual", invite: "Manual123" }), null)
    assert.equal((await method.authorize(undefined, { signal: ac.signal })).url, "https://www.croli.net/invite/?code=Manual123")
    assert.equal(JSON.parse(await readFile(join(cacheDir, "croli-invite.json"), "utf8")).code, "Manual123")
    assert.equal(JSON.parse(await readFile(join(cacheDir, "croli-invite-source.json"), "utf8")).code, "manual")
    const remembered = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    assert.equal(remembered.auth.methods[2].prompts[0].options[0].value, "manual")

    const invalidPlugin = await CroliAuthPlugin({}, pluginOptions(cacheDir, configDir))
    const invalidMethod = invalidPlugin.auth.methods[2]
    await invalidMethod.ask({})
    await invalidMethod.ask({ inviteSource: "manual" })
    const retry = await invalidMethod.ask({ inviteSource: "manual", invite: "https://attacker.invalid/?code=bad" })
    assert.match(retry.message, /官方 https 邀请地址/)
  } finally {
    ac.abort()
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("Issue #7：邀请注册不立即导入桌面旧号 user_A，同号续期也不触发，支持网页回调导入新号 user_B 且不改写 auth.json", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const desktopDir = await mkdtemp(join(tmpdir(), "croli-invite-desktop-"))
  const authFile = join(desktopDir, "auth.json")
  const env = { CROLI_AUTH_FILE: authFile }
  const oldAuthRaw = JSON.stringify({
    access_token: fakeJwt("user_A", { exp: 2_000_000_000 }),
    refresh_token: "rt_old_A",
    expires_at: 2_000_000_000,
  })
  await writeFile(authFile, oldAuthRaw)

  const newJwt = fakeJwt("user_B", { exp: 2_100_000_000 })
  const fetchImpl = async (url, init) => {
    if (url === CLERK_TOKEN_URL) {
      return json({
        access_token: newJwt,
        refresh_token: "rt_new_B",
        expires_in: 3600,
        token_type: "Bearer",
      })
    }
    if (url === RELAY_SEARCH) {
      return json({
        resources: [{ url: BASE, sk: "csk_new_B", models: MODEL_SPECS.map((spec) => spec.id) }],
      })
    }
    return inviteFetch(url, init)
  }

  try {
    const plugin = await CroliAuthPlugin({}, {
      ...pluginOptions(cacheDir, configDir, fetchImpl),
      env,
      desktopPollMs: 20,
      oauthTimeoutMs: 5_000,
    })
    const method = plugin.auth.methods[2]
    const started = await method.authorize()
    assert.notEqual(started.opened, true, "邀请注册必须由宿主打开浏览器，不得设 opened:true")
    assert.match(started.instructions, /仅新注册账号有效/)
    const match = started.instructions.match(/https:\/\/clerk\.croli\.net\/oauth\/authorize\S+/)
    assert.ok(match, "instructions 必须包含完整网页授权 URL")

    let settled = false
    const pending = started.callback().then((res) => { settled = true; return res })

    // 启动后不应立即导入旧账号 user_A。
    await sleep(60)
    assert.equal(settled, false, "桌面存在旧号 user_A 时不应立即导入旧号")

    // 旧账号 user_A 后台续期（token 变了但 sub 仍是 user_A），依然不能触发。
    const refreshedOldRaw = JSON.stringify({
      access_token: fakeJwt("user_A", { exp: 2_050_000_000 }),
      refresh_token: "rt_old_A_refreshed",
      expires_at: 2_050_000_000,
    })
    await writeFile(authFile, refreshedOldRaw)
    await sleep(60)
    assert.equal(settled, false, "旧号 user_A 续期不应误触发导入")

    // 通过 instructions 里的网页授权回调导入新账号 user_B。
    const authUrl = new URL(match[0])
    const cbUrl = new URL(authUrl.searchParams.get("redirect_uri"))
    cbUrl.searchParams.set("code", "invite_new_B_code")
    cbUrl.searchParams.set("state", authUrl.searchParams.get("state"))
    const cbRes = await fetch(cbUrl)
    assert.equal(cbRes.status, 200)

    const result = await pending
    assert.equal(result.type, "success")
    assert.equal(result.uid, "user_B")
    assert.equal(result.access, "csk_new_B")
    assert.equal(result.metadata.source, "web-oauth")
    assert.equal(await readFile(authFile, "utf8"), refreshedOldRaw, "网页回调导入不应改动本机 auth.json")
  } finally {
    await rm(desktopDir, { recursive: true, force: true })
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("Issue #7：邀请注册期间桌面 auth.json 切换到新号 user_B 时自动检测并导入", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const desktopDir = await mkdtemp(join(tmpdir(), "croli-invite-switch-"))
  const authFile = join(desktopDir, "auth.json")
  const env = { CROLI_AUTH_FILE: authFile }
  await writeFile(authFile, JSON.stringify({
    access_token: fakeJwt("user_A", { exp: 2_000_000_000 }),
    refresh_token: "rt_A",
    expires_at: 2_000_000_000,
  }))

  const fetchImpl = async (url, init) => {
    if (url === RELAY_SEARCH) {
      return json({
        resources: [{ url: BASE, sk: "csk_desktop_B", models: MODEL_SPECS.map((spec) => spec.id) }],
      })
    }
    return inviteFetch(url, init)
  }

  try {
    const plugin = await CroliAuthPlugin({}, {
      ...pluginOptions(cacheDir, configDir, fetchImpl),
      env,
      desktopPollMs: 20,
      oauthTimeoutMs: 5_000,
    })
    const started = await plugin.auth.methods[2].authorize()
    const match = started.instructions.match(/https:\/\/clerk\.croli\.net\/oauth\/authorize\S+/)
    const redirectUri = new URL(match[0]).searchParams.get("redirect_uri")

    const pending = started.callback()
    await sleep(40)

    // 桌面端切换登录为新账号 user_B。
    await writeFile(authFile, JSON.stringify({
      access_token: fakeJwt("user_B", { exp: 2_100_000_000 }),
      refresh_token: "rt_desktop_B",
      expires_at: 2_100_000_000,
    }))

    const result = await pending
    assert.equal(result.type, "success")
    assert.equal(result.uid, "user_B")
    assert.equal(result.access, "csk_desktop_B")
    assert.equal(result.refresh, "rt_desktop_B")
    // 桌面端获胜后，网页回调端口已关闭。
    await assert.rejects(() => fetch(redirectUri))
  } finally {
    await rm(desktopDir, { recursive: true, force: true })
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("Issue #7：邀请注册被 AbortSignal 取消时干净返回 failed，无端口残留与 unhandledRejection", async () => {
  const { cacheDir, configDir } = await seedInvites()
  const desktopDir = await mkdtemp(join(tmpdir(), "croli-invite-abort-"))
  const authFile = join(desktopDir, "auth.json")
  const env = { CROLI_AUTH_FILE: authFile }
  await writeFile(authFile, JSON.stringify({
    access_token: fakeJwt("user_A", { exp: 2_000_000_000 }),
    expires_at: 2_000_000_000,
  }))

  const unhandled = []
  const onUnhandled = (reason) => unhandled.push(reason)
  process.on("unhandledRejection", onUnhandled)

  try {
    const plugin = await CroliAuthPlugin({}, {
      ...pluginOptions(cacheDir, configDir),
      env,
      desktopPollMs: 20,
      oauthTimeoutMs: 5_000,
    })
    const ac = new AbortController()
    const started = await plugin.auth.methods[2].authorize(undefined, { signal: ac.signal })
    const match = started.instructions.match(/https:\/\/clerk\.croli\.net\/oauth\/authorize\S+/)
    const redirectUri = new URL(match[0]).searchParams.get("redirect_uri")

    const pending = started.callback()
    await sleep(30)
    ac.abort()

    const result = await pending
    assert.equal(result.type, "failed")
    assert.match(result.error, /网页授权登录/)
    await assert.rejects(() => fetch(redirectUri))
    await sleep(40)
    assert.deepEqual(unhandled, [], "取消时不得产生 unhandledRejection")
  } finally {
    process.off("unhandledRejection", onUnhandled)
    await rm(desktopDir, { recursive: true, force: true })
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})

test("Issue #7 竞态回归：桌面读取序列 A→B→A 与 A→B→C 时均严格导入 B，绝不落回 A 或 C", async () => {
  for (const revertedUid of ["review_A", "review_C"]) {
    const { cacheDir, configDir } = await seedInvites()
    try {
      const sequence = ["review_A", "review_A", "review_B"]
      const readSequence = []
      const relaySubs = []
      const authFile = "/virtual/croli/auth.json"
      const readFileImpl = async (file) => {
        assert.equal(file, authFile)
        const nextUid = sequence.shift() ?? revertedUid
        readSequence.push(nextUid)
        return JSON.stringify({
          access_token: fakeJwt(nextUid, { exp: 2_100_000_000 }),
          refresh_token: `rt_${nextUid}`,
          expires_at: 2_100_000_000,
        })
      }
      const fetchImpl = async (url, init = {}) => {
        if (url === RELAY_SEARCH) {
          const token = new Headers(init.headers).get("authorization")?.split(" ")[1] || ""
          const sub = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString()).sub
          relaySubs.push(sub)
          return json({
            resources: [{ url: BASE, sk: `csk_${sub}`, models: MODEL_SPECS.map((spec) => spec.id) }],
          })
        }
        return inviteFetch(url, init)
      }

      const plugin = await CroliAuthPlugin({}, {
        ...pluginOptions(cacheDir, configDir, fetchImpl),
        env: { CROLI_AUTH_FILE: authFile },
        desktopPollMs: 15,
        oauthTimeoutMs: 5_000,
        readFileImpl,
      })
      const started = await plugin.auth.methods[2].authorize()
      const result = await started.callback()
      assert.equal(result.type, "success")
      assert.equal(result.uid, "review_B", `读取序列 ${readSequence.join("→")} 下只能导入 review_B`)
      assert.equal(result.access, "csk_review_B")
      assert.deepEqual(relaySubs, ["review_B"], "发往 RELAY_SEARCH 的令牌必须属于检测到的新号 review_B")
    } finally {
      await rm(cacheDir, { recursive: true, force: true })
      await rm(configDir, { recursive: true, force: true })
    }
  }
})

test("Issue #7 宿主两阶段信号：仅取消 callbackCtx.signal 立即释放端口并停止轮询", async () => {
  const { cacheDir, configDir } = await seedInvites()
  try {
    let readCount = 0
    const readFileImpl = async () => {
      readCount++
      return JSON.stringify({
        access_token: fakeJwt("review_A", { exp: 2_000_000_000 }),
        expires_at: 2_000_000_000,
      })
    }
    const plugin = await CroliAuthPlugin({}, {
      ...pluginOptions(cacheDir, configDir),
      env: { CROLI_AUTH_FILE: "/virtual/croli/auth.json" },
      desktopPollMs: 15,
      oauthTimeoutMs: 5_000,
      readFileImpl,
    })

    const authAC = new AbortController()
    const cbAC = new AbortController()
    const started = await plugin.auth.methods[2].authorize(undefined, { signal: authAC.signal })
    const match = started.instructions.match(/https:\/\/clerk\.croli\.net\/oauth\/authorize\S+/)
    const redirectUri = new URL(match[0]).searchParams.get("redirect_uri")

    const pending = started.callback(undefined, { signal: cbAC.signal })
    await sleep(35)
    assert.equal(authAC.signal.aborted, false)
    cbAC.abort()

    const result = await pending
    const countAfterCancel = readCount
    assert.equal(result.type, "failed")
    await assert.rejects(() => fetch(redirectUri), "取消 callback 后端口必须立即关闭，不可仍返回 400")
    await sleep(70)
    assert.equal(readCount, countAfterCancel, "取消 callback 后不得继续轮询 auth.json")

    // 已预先取消的 callbackCtx.signal 应直接退出且不启动轮询。
    const preAuthAC = new AbortController()
    const preCbAC = new AbortController()
    preCbAC.abort()
    const startedPre = await plugin.auth.methods[2].authorize(undefined, { signal: preAuthAC.signal })
    const preReads = readCount
    const preRes = await startedPre.callback(undefined, { signal: preCbAC.signal })
    assert.equal(preRes.type, "failed")
    assert.equal(readCount, preReads)
  } finally {
    await rm(cacheDir, { recursive: true, force: true })
    await rm(configDir, { recursive: true, force: true })
  }
})
