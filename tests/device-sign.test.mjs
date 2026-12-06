// 设备签名的语义测试：不依赖本机凭据，CI（Linux）也能跑。
import test from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, verify } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import { CroliAuthPlugin } from "../index.mjs"
import { BASE, MODEL_SPECS, RELAY_SEARCH, fetchLiveModels, forwardRequest } from "../src/croli.mjs"
import { CODES, OFFICIAL_UA } from "../src/http.mjs"
import { CLERK_TOKEN_URL } from "../src/web-login.mjs"
import {
  CREDENTIAL_TARGET,
  KEYCHAIN_SERVICE,
  KEYCHAIN_ACCOUNTS,
  DEVICE_CHALLENGE_URL,
  DEVICE_REGISTER_URL,
  deviceIdOf,
  deviceSignHeaders,
  identityFromMaterial,
  readCredentialFromEnv,
  readCredentialFromWindows,
  readCredentialFromMacOS,
  readCredentialFromSecretService,
  readCredential,
  loadDeviceIdentity,
  loadOrCreatePluginDevice,
  loadRegisteredPluginDevice,
  registerPluginDevice,
  ensureRegisteredPluginDevice,
  resolveDeviceIdentity,
  resetDeviceIdentityCache,
} from "../src/device-sign.mjs"

const sha256hex = (data) => createHash("sha256").update(data).digest("hex")

function makeIdentity() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
  return { key: privateKey, publicKey, pkcs8, deviceId: deviceIdOf(publicKey) }
}

test("device_id 是未压缩公钥（0x04‖X‖Y）的 sha256 hex", () => {
  const identity = makeIdentity()
  const jwk = identity.publicKey.export({ format: "jwk" })
  const raw = Buffer.concat([
    Buffer.from("04", "hex"),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ])
  assert.equal(identity.deviceId, sha256hex(raw))
  assert.match(identity.deviceId, /^[0-9a-f]{64}$/)
})

test("签名串是六行 canonical：方法/path/时间戳/nonce/body 摘要/csk 摘要", () => {
  const identity = makeIdentity()
  const fixedNow = 1_700_000_000_000
  const fixedNonce = "0123456789abcdef0123456789abcdef"
  const body = JSON.stringify({ model: "m", messages: [] })
  const headers = deviceSignHeaders({
    sk: "csk_test",
    method: "post",
    url: "https://ds.croli.net/v1/chat/completions?ignored=1",
    body,
    identity,
    now: () => fixedNow,
    nonce: () => fixedNonce,
  })

  const canonical = [
    "POST",
    "/v1/chat/completions",
    "1700000000",
    fixedNonce,
    sha256hex(Buffer.from(body, "utf8")),
    sha256hex(Buffer.from("csk_test", "utf8")),
  ].join("\n")

  assert.equal(headers["x-croli-device-id"], identity.deviceId)
  assert.equal(headers["x-croli-timestamp"], "1700000000")
  assert.equal(headers["x-croli-nonce"], fixedNonce)
  assert.equal(
    verify("sha256", Buffer.from(canonical, "utf8"), identity.publicKey, Buffer.from(headers["x-croli-signature"], "base64url")),
    true,
    "签名必须能被对应公钥验证通过",
  )
})

test("GET 请求把 body 当空字节签", () => {
  const identity = makeIdentity()
  const headers = deviceSignHeaders({
    sk: "csk_test",
    method: "get",
    url: "https://ds.croli.net/v1/models",
    identity,
    now: () => 1_700_000_000_000,
    nonce: () => "0123456789abcdef0123456789abcdef",
  })
  const canonical = [
    "GET",
    "/v1/models",
    "1700000000",
    "0123456789abcdef0123456789abcdef",
    sha256hex(Buffer.alloc(0)),
    sha256hex(Buffer.from("csk_test", "utf8")),
  ].join("\n")
  assert.equal(
    verify("sha256", Buffer.from(canonical, "utf8"), identity.publicKey, Buffer.from(headers["x-croli-signature"], "base64url")),
    true,
  )
})

test("没有凭据时抛出可读错误，不伪造签名", () => {
  assert.throws(
    () => deviceSignHeaders({ sk: "csk_test", method: "GET", url: "https://ds.croli.net/v1/models", identity: null }),
    /设备凭据/,
  )
})

test("缺少网关 Key 时抛错", () => {
  const identity = makeIdentity()
  assert.throws(
    () => deviceSignHeaders({ sk: "", method: "GET", url: "https://ds.croli.net/v1/models", identity }),
    /网关 Key/,
  )
})

test("macOS 钥匙串优先读取 secret:free-device-key，失败时回退 free-device-key", () => {
  assert.equal(CREDENTIAL_TARGET, "secret:free-device-key.croli")
  assert.equal(KEYCHAIN_SERVICE, "croli")
  assert.deepEqual(KEYCHAIN_ACCOUNTS, ["secret:free-device-key", "free-device-key"])

  const primary = makeIdentity().pkcs8
  const primaryCalls = []
  const hitPrimary = readCredentialFromMacOS({
    platform: "darwin",
    exec: (cmd, args, opts) => {
      primaryCalls.push({ cmd, args, opts })
      return `${primary}\n`
    },
  })
  assert.equal(hitPrimary, primary)
  assert.equal(primaryCalls.length, 1)
  assert.equal(primaryCalls[0].cmd, "security")
  assert.deepEqual(primaryCalls[0].args, ["find-generic-password", "-s", "croli", "-a", "secret:free-device-key", "-w"])
  assert.deepEqual(primaryCalls[0].opts.stdio, ["ignore", "pipe", "ignore"])

  const fallback = makeIdentity().pkcs8
  const fallbackCalls = []
  const hitFallback = readCredentialFromMacOS({
    platform: "darwin",
    exec: (cmd, args) => {
      fallbackCalls.push({ cmd, args })
      if (args[4] === "secret:free-device-key") throw new Error("SecKeychainSearchCopyNext: item not found")
      return `  ${fallback}  `
    },
  })
  assert.equal(hitFallback, fallback)
  assert.deepEqual(fallbackCalls.map((call) => call.args[4]), ["secret:free-device-key", "free-device-key"])

  const denied = readCredentialFromMacOS({
    platform: "darwin",
    exec: () => { throw new Error("User interaction is not allowed") },
  })
  assert.equal(denied, null)

  let calledOnNonDarwin = false
  assert.equal(readCredentialFromMacOS({ platform: "linux", exec: () => { calledOnNonDarwin = true; return primary } }), null)
  assert.equal(calledOnNonDarwin, false)
})

test("Linux secret-tool 按序尝试六组属性，ENOENT 或全部失败返回 null", () => {
  const expectedLookups = [
    ["lookup", "service", "croli", "username", "secret:free-device-key", "target", "default"],
    ["lookup", "service", "croli", "username", "secret:free-device-key"],
    ["lookup", "application", "rust-keyring", "service", "croli", "username", "secret:free-device-key"],
    ["lookup", "service", "croli", "username", "free-device-key"],
    ["lookup", "service", "croli", "account", "secret:free-device-key"],
    ["lookup", "service", "croli", "account", "free-device-key"],
  ]
  const pkcs8 = makeIdentity().pkcs8
  const calls = []
  const hit = readCredentialFromSecretService({
    platform: "linux",
    exec: (cmd, args, opts) => {
      calls.push({ cmd, args, opts })
      if (calls.length < expectedLookups.length) throw new Error("not found")
      return `${pkcs8}\n`
    },
  })
  assert.equal(hit, pkcs8)
  assert.equal(calls.length, expectedLookups.length)
  assert.ok(calls.every((call) => call.cmd === "secret-tool"))
  assert.deepEqual(calls.map((call) => call.args), expectedLookups)
  assert.deepEqual(calls[0].opts.stdio, ["ignore", "pipe", "ignore"])

  const missingBin = readCredentialFromSecretService({
    platform: "linux",
    exec: () => { throw Object.assign(new Error("spawnSync secret-tool ENOENT"), { code: "ENOENT" }) },
  })
  assert.equal(missingBin, null)

  let calledOnNonLinux = false
  assert.equal(readCredentialFromSecretService({ platform: "win32", exec: () => { calledOnNonLinux = true; return pkcs8 } }), null)
  assert.equal(calledOnNonLinux, false)
})

test("readCredential 按平台分派且互不串台", () => {
  const pkcs8 = makeIdentity().pkcs8

  const winCmds = []
  assert.equal(readCredential({ platform: "win32", exec: (cmd) => { winCmds.push(cmd); return pkcs8 } }), pkcs8)
  assert.deepEqual(winCmds, ["powershell.exe"])

  const macCmds = []
  assert.equal(readCredential({ platform: "darwin", exec: (cmd) => { macCmds.push(cmd); return pkcs8 } }), pkcs8)
  assert.deepEqual(macCmds, ["security"])

  const linuxCmds = []
  assert.equal(readCredential({ platform: "linux", exec: (cmd) => { linuxCmds.push(cmd); return pkcs8 } }), pkcs8)
  assert.deepEqual(linuxCmds, ["secret-tool"])

  const otherCmds = []
  assert.equal(readCredential({ platform: "freebsd", exec: (cmd) => { otherCmds.push(cmd); return pkcs8 } }), null)
  assert.deepEqual(otherCmds, [])

  let winSkip = false
  assert.equal(readCredentialFromWindows({ platform: "darwin", exec: () => { winSkip = true; return pkcs8 } }), null)
  assert.equal(winSkip, false)
})

test("loadDeviceIdentity 支持跨平台注入且对损坏 PKCS#8 返回 null", () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-device-sign-test-"))
  const cacheFile = join(dir, "device-key.json")
  const sample = makeIdentity()
  try {
    resetDeviceIdentityCache()
    const loaded = loadDeviceIdentity({
      cacheFile,
      platform: "darwin",
      env: {},
      exec: (cmd) => {
        assert.equal(cmd, "security")
        return sample.pkcs8
      },
    })
    assert.ok(loaded)
    assert.equal(loaded.deviceId, sample.deviceId)

    resetDeviceIdentityCache()
    const bad = loadDeviceIdentity({
      cacheFile: join(dir, "bad.json"),
      platform: "linux",
      env: {},
      refresh: true,
      exec: () => "M_not_valid_der_bytes",
    })
    assert.equal(bad, null)

    resetDeviceIdentityCache()
    let disabledExec = false
    const disabled = loadDeviceIdentity({
      cacheFile,
      platform: "darwin",
      env: { CROLI_DEVICE_KEY_DISABLE: "1" },
      exec: () => { disabledExec = true; return sample.pkcs8 },
    })
    assert.equal(disabled, null)
    assert.equal(disabledExec, false)
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("deviceSignHeaders 缺失凭据时按平台给出明确提示文案", () => {
  const cases = [
    ["win32", /Windows 凭据管理器 secret:free-device-key\.croli/],
    ["darwin", /macOS 登录钥匙串（service=croli \/ account=secret:free-device-key）/],
    ["linux", /libsecret-tools（secret-tool）且确保系统钥匙串（gnome-keyring \/ KWallet）已解锁/],
  ]
  for (const [platform, pattern] of cases) {
    assert.throws(
      () => deviceSignHeaders({
        sk: "csk_test",
        method: "GET",
        url: "https://ds.croli.net/v1/models",
        identity: null,
        platform,
      }),
      (error) => error.code === "croli_device_credential_missing" && /设备凭据/.test(error.message) && pattern.test(error.message),
      `platform=${platform}`,
    )
  }
})

const jsonResp = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", ...headers } })

const fakeJwt = (payload = {}) => [
  Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url"),
  Buffer.from(JSON.stringify(payload)).toString("base64url"),
  "signature",
].join(".")

test("环境变量 CROLI_DEVICE_KEY / CROLI_DEVICE_KEY_FILE 支持 base64、PEM 和 JSON，且校验 P-256", () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-device-env-test-"))
  const sample = makeIdentity()
  const pem = sample.key.export({ format: "pem", type: "pkcs8" }).toString()
  const keyFile = join(dir, "device-key.json")
  writeFileSync(keyFile, JSON.stringify({ pkcs8: sample.pkcs8, deviceId: sample.deviceId }))
  try {
    resetDeviceIdentityCache()
    assert.equal(identityFromMaterial(sample.pkcs8).deviceId, sample.deviceId)
    assert.equal(identityFromMaterial(pem).deviceId, sample.deviceId)
    assert.equal(identityFromMaterial(JSON.stringify({ pkcs8: sample.pkcs8 })).deviceId, sample.deviceId)

    // 非 P-256 密钥必须拒绝
    const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" }).privateKey
      .export({ format: "der", type: "pkcs8" })
      .toString("base64")
    assert.throws(() => identityFromMaterial(p384), /P-256/)

    const fromInline = readCredentialFromEnv({ CROLI_DEVICE_KEY: pem })
    assert.equal(fromInline?.deviceId, sample.deviceId)

    const fromFile = readCredentialFromEnv({ CROLI_DEVICE_KEY_FILE: keyFile })
    assert.equal(fromFile?.deviceId, sample.deviceId)

    // loadDeviceIdentity 在无系统钥匙串的 Linux 下可由环境变量直接满足
    let execCalled = false
    const loaded = loadDeviceIdentity({
      cacheFile: join(dir, "missing.json"),
      platform: "linux",
      env: { CROLI_DEVICE_KEY_FILE: keyFile },
      exec: () => { execCalled = true; return null },
    })
    assert.equal(loaded?.deviceId, sample.deviceId)
    assert.equal(execCalled, false)
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("无头 Linux 自动通过 challenge + register 注册独立插件设备，并发单飞且按 uid 隔离持久化", async () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-plugin-device-test-"))
  const storeFile = join(dir, "croli-plugin-devices.json")
  const cacheFile = join(dir, "missing-desktop-key.json")
  const jwtA = fakeJwt({ sub: "user_headless_A", exp: 2_000_000_000 })
  const jwtB = fakeJwt({ sub: "user_headless_B", exp: 2_000_000_000 })
  const calls = []

  const fetchImpl = async (url, init) => {
    calls.push({ url, method: init?.method, headers: init?.headers, body: init?.body })
    assert.equal(init?.headers?.["user-agent"], OFFICIAL_UA)
    if (url === DEVICE_CHALLENGE_URL) {
      return jsonResp({ challenge: "chal_token_123" })
    }
    if (url === DEVICE_REGISTER_URL) {
      const payload = JSON.parse(init.body)
      assert.equal(payload.challenge, "chal_token_123")
      assert.equal(payload.keyStorage, "keychain")
      assert.match(payload.deviceId, /^[0-9a-f]{64}$/)
      assert.match(payload.machineHash, /^[0-9a-f]{64}$/)
      const rawPub = Buffer.from(payload.publicKey, "base64url")
      assert.equal(rawPub.length, 65)
      assert.equal(rawPub[0], 0x04)
      assert.equal(sha256hex(rawPub), payload.deviceId)
      return jsonResp({ success: true, deviceId: payload.deviceId })
    }
    throw new Error(`unexpected ${url}`)
  }

  try {
    resetDeviceIdentityCache()
    const authA = { type: "oauth", access: "csk_a", uid: "user_headless_A", metadata: { userId: "user_headless_A", croliAccessToken: jwtA } }
    const authB = { type: "oauth", access: "csk_b", uid: "user_headless_B", metadata: { userId: "user_headless_B", croliAccessToken: jwtB } }

    // 并发两次只触发一轮 challenge + register
    const [r1, r2] = await Promise.all([
      resolveDeviceIdentity(authA, {
        fetchImpl,
        platform: "linux",
        env: {},
        cacheFile,
        storeFile,
        exec: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }) },
      }),
      resolveDeviceIdentity(authA, {
        fetchImpl,
        platform: "linux",
        env: {},
        cacheFile,
        storeFile,
        exec: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }) },
      }),
    ])
    assert.equal(r1.deviceId, r2.deviceId)
    assert.equal(r1.source, "plugin-device")
    assert.equal(calls.length, 2, "同账号并发注册必须单飞")

    // 验证签名串确实能用对应公钥验签
    const regPayload = JSON.parse(calls[1].body)
    const canonical = `croli-device-register\n${regPayload.challenge}\n${regPayload.machineHash}`
    assert.equal(
      verify("sha256", Buffer.from(canonical, "utf8"), r1.publicKey, Buffer.from(regPayload.signature, "base64url")),
      true,
    )

    // 清掉内存缓存后从磁盘 store 读取，不再发网络请求
    resetDeviceIdentityCache()
    const reloaded = loadRegisteredPluginDevice("user_headless_A", { storeFile, env: {} })
    assert.equal(reloaded?.deviceId, r1.deviceId)
    const diskJson = JSON.parse(readFileSync(storeFile, "utf8"))
    assert.equal(Object.keys(diskJson.devices).length, 1)

    // 第二个账号 B 独立生成并注册另一把设备密钥，不与账号 A 共用
    const rB = await resolveDeviceIdentity(authB, {
      fetchImpl,
      platform: "linux",
      env: {},
      cacheFile,
      storeFile,
      exec: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }) },
    })
    assert.notEqual(rB.deviceId, r1.deviceId)
    assert.equal(calls.length, 4)
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("registerPluginDevice 正确映射设备上限、401 与超时错误", async () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-plugin-device-err-"))
  const storeFile = join(dir, "devices.json")
  try {
    resetDeviceIdentityCache()
    const device = loadOrCreatePluginDevice("user_err", { storeFile, env: {} })

    await assert.rejects(
      () => registerPluginDevice("jwt_x", device, {
        storeFile,
        uid: "user_err",
        fetchImpl: async (url) => {
          if (url === DEVICE_CHALLENGE_URL) return jsonResp({ challenge: "c1" })
          return jsonResp({ error: "account_device_limit" }, 400)
        },
      }),
      (err) => err.status === 400 && err.code === CODES.invalidRequest && /最多 3 台/.test(err.message),
    )

    await assert.rejects(
      () => registerPluginDevice("jwt_x", device, {
        storeFile,
        uid: "user_err",
        fetchImpl: async (url) => {
          if (url === DEVICE_CHALLENGE_URL) return jsonResp({ challenge: "c2" })
          return jsonResp({ error: "device_account_limit" }, 400)
        },
      }),
      (err) => err.status === 400 && err.code === CODES.invalidRequest && /过多 Croli 账号/.test(err.message),
    )

    await assert.rejects(
      () => registerPluginDevice("jwt_expired", device, {
        storeFile,
        uid: "user_err",
        fetchImpl: async () => jsonResp({ error: "unauthorized" }, 401),
      }),
      (err) => err.status === 401 && err.code === CODES.sessionExpired,
    )

    await assert.rejects(
      () => registerPluginDevice("jwt_timeout", device, {
        storeFile,
        uid: "user_err",
        fetchImpl: async () => { throw new DOMException("timed out", "TimeoutError") },
      }),
      (err) => err.status === 504 && err.code === CODES.upstreamTimeout,
    )

    await assert.rejects(
      () => ensureRegisteredPluginDevice("user_err", "jwt_net", {
        storeFile,
        env: {},
        fetchImpl: async () => { throw new TypeError("fetch failed") },
      }),
      (err) => err.status === 503 && err.code === CODES.upstreamUnavailable,
    )
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("forwardRequest / fetchLiveModels 在无头 Linux 自动注册设备；本机设备被 403 拒签时自动回退注册；403 封禁不误重试", async () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-forward-headless-"))
  const storeFile = join(dir, "plugin-devices.json")
  const cacheFile = join(dir, "desktop-device.json")
  const jwt = fakeJwt({ sub: "user_vps_1", exp: 2_000_000_000 })
  const auth = {
    type: "oauth",
    access: "csk_vps_1",
    uid: "user_vps_1",
    metadata: { userId: "user_vps_1", croliAccessToken: jwt },
  }

  try {
    // ① 无头 Linux（无 desktop cache、secret-tool ENOENT）：首次聊天自动注册插件设备并成功 200
    resetDeviceIdentityCache()
    const seenIds = []
    let registerCount = 0
    const headlessFetch = async (url, init) => {
      if (url === DEVICE_CHALLENGE_URL) return jsonResp({ challenge: "c_vps" })
      if (url === DEVICE_REGISTER_URL) {
        registerCount += 1
        const body = JSON.parse(init.body)
        return jsonResp({ success: true, deviceId: body.deviceId })
      }
      if (url === `${BASE}/chat/completions`) {
        seenIds.push(init.headers["x-croli-device-id"])
        return jsonResp({ choices: [{ message: { content: "ok" } }] })
      }
      if (url === `${BASE}/models`) {
        seenIds.push(init.headers["x-croli-device-id"])
        return jsonResp({ data: [{ id: "DeepSeek-V4.1-Flash" }] })
      }
      throw new Error(`unexpected ${url}`)
    }
    const chatRes = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: JSON.stringify({ model: "croli/DeepSeek-V4.1-Flash", messages: [] }) }, auth, {
      fetchImpl: headlessFetch,
      platform: "linux",
      env: {},
      cacheFile,
      storeFile,
      exec: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }) },
    })
    assert.equal(chatRes.status, 200)
    assert.equal(registerCount, 1)

    // 紧接着调 fetchLiveModels 复用刚注册的插件设备，不再注册第二次
    const models = await fetchLiveModels(auth, {
      fetchImpl: headlessFetch,
      platform: "linux",
      env: {},
      cacheFile,
      storeFile,
      exec: () => { throw Object.assign(new Error("ENOENT"), { code: "ENOENT" }) },
    })
    assert.deepEqual(models.map((m) => m.id), ["DeepSeek-V4.1-Flash"])
    assert.equal(registerCount, 1)
    assert.equal(seenIds[0], seenIds[1])

    // ② 显式关掉「插件设备优先」后，存在桌面设备缓存但网关以 x-croli-device-auth 拒绝该账号 → 自动注册该账号插件设备并重试一次成功
    resetDeviceIdentityCache()
    const desktopId = makeIdentity()
    writeFileSync(cacheFile, JSON.stringify({ pkcs8: desktopId.pkcs8, deviceId: desktopId.deviceId }))
    const storeFile2 = join(dir, "plugin-devices-2.json")
    const auth2 = {
      type: "oauth",
      access: "csk_vps_2",
      uid: "user_vps_2",
      metadata: { userId: "user_vps_2", croliAccessToken: fakeJwt({ sub: "user_vps_2", exp: 2_000_000_000 }) },
    }
    const chatDeviceIds = []
    let reg2 = 0
    const fallbackFetch = async (url, init) => {
      if (url === DEVICE_CHALLENGE_URL) return jsonResp({ challenge: "c_fallback" })
      if (url === DEVICE_REGISTER_URL) {
        reg2 += 1
        return jsonResp({ success: true, deviceId: JSON.parse(init.body).deviceId })
      }
      if (url === `${BASE}/chat/completions`) {
        const did = init.headers["x-croli-device-id"]
        chatDeviceIds.push(did)
        if (did === desktopId.deviceId) {
          return jsonResp({ error: { message: "device not registered for this user" } }, 403, { "x-croli-device-auth": "bad_signature" })
        }
        return jsonResp({ choices: [{ message: { content: "recovered" } }] })
      }
      throw new Error(`unexpected ${url}`)
    }
    const fallbackRes = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: JSON.stringify({ model: "DeepSeek-V4.1-Flash", messages: [] }) }, auth2, {
      fetchImpl: fallbackFetch,
      platform: "linux",
      env: { CROLI_PREFER_PLUGIN_DEVICE: "0" },
      cacheFile,
      storeFile: storeFile2,
    })
    assert.equal(fallbackRes.status, 200)
    assert.equal(reg2, 1)
    assert.equal(chatDeviceIds.length, 2)
    assert.equal(chatDeviceIds[0], desktopId.deviceId)
    assert.notEqual(chatDeviceIds[1], desktopId.deviceId)

    // ③ 上游返回 403 User has been banned（无 x-croli-device-auth，非 CLIENT_GATE）→ 降级为模型级 404，不误触发设备注册
    resetDeviceIdentityCache()
    const storeFile3 = join(dir, "plugin-devices-3.json")
    const auth3 = {
      type: "oauth",
      access: "csk_banned",
      uid: "user_banned",
      metadata: { userId: "user_banned", croliAccessToken: fakeJwt({ sub: "user_banned", exp: 2_000_000_000 }) },
    }
    let reg3 = 0
    const bannedRes = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: "{}" }, auth3, {
      platform: "linux",
      env: { CROLI_PREFER_PLUGIN_DEVICE: "0" },
      cacheFile,
      storeFile: storeFile3,
      fetchImpl: async (url) => {
        if (url === DEVICE_CHALLENGE_URL || url === DEVICE_REGISTER_URL) {
          reg3 += 1
          throw new Error("should not register on User has been banned")
        }
        return jsonResp({ error: { message: "User has been banned", type: "new_api_error" } }, 403)
      },
    })
    assert.equal(bannedRes.status, 404)
    const bannedBody = await bannedRes.json()
    assert.equal(bannedBody.error.code, "model_not_found")
    assert.equal(bannedBody.error.type, "croli_account_banned")
    assert.equal(reg3, 0)
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("网页授权登录在首次 relay/search 返回 404 时自动注册插件设备并重试换取 csk_", async () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-weblogin-register-"))
  const storeFile = join(dir, "plugin-devices.json")
  const webJwt = fakeJwt({ sub: "user_brand_new", exp: 2_000_000_000 })
  let registered = false
  let relayAttempts = 0

  try {
    resetDeviceIdentityCache()
    const plugin = await CroliAuthPlugin({}, {
      env: {},
      deviceStoreFile: storeFile,
      oauthTimeoutMs: 5_000,
      fetchImpl: async (url, init) => {
        if (url === CLERK_TOKEN_URL) {
          return jsonResp({ access_token: webJwt, refresh_token: "rt_new", expires_in: 3600, token_type: "Bearer" })
        }
        if (url === DEVICE_CHALLENGE_URL) return jsonResp({ challenge: "chal_web" })
        if (url === DEVICE_REGISTER_URL) {
          registered = true
          return jsonResp({ success: true, deviceId: JSON.parse(init.body).deviceId })
        }
        if (url === RELAY_SEARCH) {
          relayAttempts += 1
          if (!registered) return jsonResp({ resources: [] })
          return jsonResp({ resources: [{ url: BASE, sk: "csk_after_register", models: MODEL_SPECS.map((s) => s.id) }] })
        }
        throw new Error(`unexpected ${url}`)
      },
    })
    const started = await plugin.auth.methods[1].authorize()
    const parsed = new URL(started.url)
    const cbUrl = new URL(parsed.searchParams.get("redirect_uri"))
    cbUrl.searchParams.set("code", "code_new")
    cbUrl.searchParams.set("state", parsed.searchParams.get("state"))
    const pending = started.callback()
    await fetch(cbUrl.toString())
    const result = await pending
    assert.equal(result.type, "success")
    assert.equal(result.access, "csk_after_register")
    assert.equal(registered, true)
    assert.equal(relayAttempts, 2)
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("默认优先按账号隔离的插件设备：不发送本机官方设备身份，每个账号的 machineHash 互相独立", async () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-plugin-device-default-"))
  const cacheFile = join(dir, "desktop-device.json")
  const storeFile = join(dir, "plugin-devices.json")
  const desktopId = makeIdentity()
  writeFileSync(cacheFile, JSON.stringify({ pkcs8: desktopId.pkcs8, deviceId: desktopId.deviceId }))
  const sentIds = []
  const machineHashes = []
  const fetchImpl = async (url, init) => {
    if (url === DEVICE_CHALLENGE_URL) return jsonResp({ challenge: "c_default" })
    if (url === DEVICE_REGISTER_URL) {
      const payload = JSON.parse(init.body)
      machineHashes.push(payload.machineHash)
      return jsonResp({ success: true, deviceId: payload.deviceId })
    }
    if (url === `${BASE}/chat/completions`) {
      sentIds.push(init.headers["x-croli-device-id"])
      return jsonResp({ choices: [{ message: { content: "ok" } }] })
    }
    throw new Error(`unexpected ${url}`)
  }
  try {
    resetDeviceIdentityCache()
    for (const uid of ["user_default_A", "user_default_B"]) {
      const auth = {
        type: "oauth",
        access: `csk_${uid}`,
        uid,
        metadata: { userId: uid, croliAccessToken: fakeJwt({ sub: uid, exp: 2_000_000_000 }) },
      }
      const res = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: "{}" }, auth, {
        fetchImpl,
        platform: "linux",
        env: {},
        cacheFile,
        storeFile,
      })
      assert.equal(res.status, 200)
    }
    assert.equal(sentIds.length, 2)
    assert.ok(sentIds.every((id) => id !== desktopId.deviceId), "默认不能把本机官方设备身份发出去")
    assert.notEqual(sentIds[0], sentIds[1])
    assert.equal(machineHashes.length, 2)
    assert.match(machineHashes[0], /^[0-9a-f]{64}$/)
    assert.notEqual(machineHashes[0], machineHashes[1], "每个账号必须是一台独立的“机器”")
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})

test("插件设备注册失败（账号 JWT 过期）时回退本机官方设备签名，不把整次请求打死", async () => {
  const dir = mkdtempSync(join(tmpdir(), "croli-plugin-device-fallback-"))
  const cacheFile = join(dir, "desktop-device.json")
  const storeFile = join(dir, "plugin-devices.json")
  const desktopId = makeIdentity()
  writeFileSync(cacheFile, JSON.stringify({ pkcs8: desktopId.pkcs8, deviceId: desktopId.deviceId }))
  const sentIds = []
  let challengeCalls = 0
  const fetchImpl = async (url, init) => {
    if (url === DEVICE_CHALLENGE_URL) {
      challengeCalls += 1
      return jsonResp({ error: { code: "unauthenticated", message: "unauthenticated" } }, 401)
    }
    if (url === `${BASE}/chat/completions`) {
      sentIds.push(init.headers["x-croli-device-id"])
      return jsonResp({ choices: [{ message: { content: "still works" } }] })
    }
    throw new Error(`unexpected ${url}`)
  }
  try {
    resetDeviceIdentityCache()
    const auth = {
      type: "oauth",
      access: "csk_stale_jwt",
      uid: "user_stale_jwt",
      metadata: { userId: "user_stale_jwt", croliAccessToken: fakeJwt({ sub: "user_stale_jwt", exp: 2_000_000_000 }) },
    }
    const res = await forwardRequest(`${BASE}/chat/completions`, { method: "POST", body: "{}" }, auth, {
      fetchImpl,
      platform: "linux",
      env: {},
      cacheFile,
      storeFile,
    })
    assert.equal(res.status, 200)
    assert.equal(challengeCalls, 1)
    assert.deepEqual(sentIds, [desktopId.deviceId], "注册失败后用本机官方设备签名")
  } finally {
    resetDeviceIdentityCache()
    rmSync(dir, { recursive: true, force: true })
  }
})
