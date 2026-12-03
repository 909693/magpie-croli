// 设备签名的语义测试：不依赖本机凭据，CI（Linux）也能跑。
import test from "node:test"
import assert from "node:assert/strict"
import { createHash, generateKeyPairSync, verify } from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

import {
  CREDENTIAL_TARGET,
  KEYCHAIN_SERVICE,
  KEYCHAIN_ACCOUNTS,
  deviceIdOf,
  deviceSignHeaders,
  readCredentialFromWindows,
  readCredentialFromMacOS,
  readCredentialFromSecretService,
  readCredential,
  loadDeviceIdentity,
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
