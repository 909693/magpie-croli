// src/device-sign.mjs —— Croli 免费模型的设备签名（0.0.18+ 起网关强制）
//
// 网关 ds.croli.net 在 `Authorization: Bearer csk_...` 之外还要求四个头：
//   x-croli-device-id / x-croli-timestamp / x-croli-nonce / x-croli-signature
// 缺一个回 403 `x-croli-device-auth: missing_signature`，签名串不对回 `bad_signature`。
//
// 设备身份来源按以下优先级解析：
// 1. 显式环境变量：`CROLI_DEVICE_KEY`（PKCS#8 base64 / PEM / JSON）或 `CROLI_DEVICE_KEY_FILE`
// 2. 当前账号已注册的插件设备私钥：`~/.cache/magpie/croli-plugin-devices.json`（或 `CROLI_DEVICE_STORE`）
// 3. 本机 Croli 官方客户端注册的 ECDSA P-256 私钥：
//    - 磁盘缓存 `~/.cache/magpie/croli-device-key.json`
//    - Windows 凭据管理器：`secret:free-device-key.croli`（UTF-16LE 的 PKCS#8 base64）
//    - macOS 登录钥匙串：service=`croli`，account=`secret:free-device-key`（回退 `free-device-key`）
//    - Linux Secret Service（gnome-keyring / KWallet）：通过 `secret-tool lookup` 读取
// 4. 无桌面/无钥匙串环境且存在账号 Clerk JWT 时，按官方客户端协议调用
//    `POST /relay/api/device/challenge` + `POST /relay/api/device/register`
//    为该账号（按 uid 隔离）自动注册一把 P-256 插件设备私钥并持久化。
//
// device_id = sha256(未压缩公钥点 0x04||X||Y) 的 hex，官方客户端本地接口
// `free_device_local_id` 返回的就是这个值。
//
// 签名串是六行、`\n` 连接、末尾不加换行：
//   <METHOD 大写>
//   <pathname，不含 query>
//   <timestamp，Unix 秒>
//   <nonce，16 字节随机数的 hex（32 字符）>
//   <sha256(请求体原始字节) 的 hex>
//   <sha256(csk_ 字符串) 的 hex>
// 签名 = base64url(DER 编码的 ECDSA P-256/SHA-256)。

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign } from "node:crypto"
import { execFileSync } from "node:child_process"
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { arch as osArch, homedir, hostname as osHostname, release as osRelease, type as osType } from "node:os"
import { dirname, join } from "node:path"

import { CODES, OFFICIAL_UA, errorText, readBody } from "./http.mjs"

export const CREDENTIAL_TARGET = "secret:free-device-key.croli"
export const KEYCHAIN_SERVICE = "croli"
export const KEYCHAIN_ACCOUNTS = Object.freeze(["secret:free-device-key", "free-device-key"])

export const DEVICE_CHALLENGE_URL = "https://api.croli.net/relay/api/device/challenge"
export const DEVICE_REGISTER_URL = "https://api.croli.net/relay/api/device/register"
export const DEVICE_KEY_ENV = "CROLI_DEVICE_KEY"
export const DEVICE_KEY_FILE_ENV = "CROLI_DEVICE_KEY_FILE"
export const DEVICE_STORE_ENV = "CROLI_DEVICE_STORE"
/** 默认优先用「按账号隔离的插件设备」而不是本机官方客户端设备；设 `0` 回到旧行为。 */
export const PREFER_PLUGIN_DEVICE_ENV = "CROLI_PREFER_PLUGIN_DEVICE"
/** 设 `1` 时每次解析都作废旧设备、重新注册一把全新的机器身份。 */
export const FORCE_NEW_DEVICE_ENV = "CROLI_FORCE_NEW_DEVICE"
export const PLUGIN_DEVICE_STORE_FILE = "croli-plugin-devices.json"

const SECRET_TOOL_LOOKUPS = Object.freeze([
  ["service", "croli", "username", "secret:free-device-key", "target", "default"],
  ["service", "croli", "username", "secret:free-device-key"],
  ["application", "rust-keyring", "service", "croli", "username", "secret:free-device-key"],
  ["service", "croli", "username", "free-device-key"],
  ["service", "croli", "account", "secret:free-device-key"],
  ["service", "croli", "account", "free-device-key"],
])

function resolveHome(env = process.env) {
  return env?.USERPROFILE || env?.HOME || homedir()
}

/** @returns {string} 用户级缓存文件路径（只存本机设备私钥与 device_id） */
export function defaultCacheFile(env = process.env) {
  return join(resolveHome(env), ".cache", "magpie", "croli-device-key.json")
}

/** @returns {string} 按账号隔离的插件设备私钥存储路径 */
export function defaultPluginDeviceStoreFile(env = process.env) {
  const configured = String(env?.[DEVICE_STORE_ENV] ?? "").trim()
  if (configured) return configured
  return join(resolveHome(env), ".cache", "magpie", PLUGIN_DEVICE_STORE_FILE)
}

function fail(message, status, code) {
  return Object.assign(new Error(String(message)), { status, code })
}

const POWERSHELL_READ = String.raw`
$ErrorActionPreference = "Stop"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class MagpieCredRead {
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  public static extern bool CredRead(string target, int type, int flags, out IntPtr credential);
  [DllImport("advapi32.dll")]
  public static extern void CredFree(IntPtr cred);
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  public struct CREDENTIAL {
    public int Flags; public int Type; public IntPtr TargetName; public IntPtr Comment;
    public long LastWritten; public int CredentialBlobSize; public IntPtr CredentialBlob;
    public int Persist; public int AttributeCount; public IntPtr Attributes;
    public IntPtr TargetAlias; public IntPtr UserName;
  }
  public static string Read(string target) {
    IntPtr p;
    if (!CredRead(target, 1, 0, out p)) return null;
    try {
      CREDENTIAL c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      byte[] b = new byte[c.CredentialBlobSize];
      Marshal.Copy(c.CredentialBlob, b, 0, c.CredentialBlobSize);
      return Encoding.Unicode.GetString(b);
    } finally { CredFree(p); }
  }
}
"@
$value = [MagpieCredRead]::Read("${CREDENTIAL_TARGET}")
if ([string]::IsNullOrWhiteSpace($value)) { exit 3 }
[Console]::Out.Write($value)
`

/** 从 Windows 凭据管理器读出 PKCS#8 base64（失败返回 null）。 */
export function readCredentialFromWindows({ exec = execFileSync, env = process.env, platform = process.platform } = {}) {
  if (platform !== "win32") return null
  const script = POWERSHELL_READ.replace("${CREDENTIAL_TARGET}", CREDENTIAL_TARGET)
  try {
    const out = exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], {
      encoding: "utf8",
      timeout: 20_000,
      windowsHide: true,
      env,
    })
    const value = String(out || "").trim()
    return value.startsWith("M") ? value : null
  } catch {
    return null
  }
}

/** 从 macOS 登录钥匙串读出 PKCS#8 base64（先查 secret:free-device-key，再回退 free-device-key）。 */
export function readCredentialFromMacOS({ exec = execFileSync, env = process.env, platform = process.platform } = {}) {
  if (platform !== "darwin") return null
  for (const account of KEYCHAIN_ACCOUNTS) {
    try {
      const out = exec("security", ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"], {
        encoding: "utf8",
        timeout: 10_000,
        env,
        stdio: ["ignore", "pipe", "ignore"],
      })
      const value = String(out || "").trim()
      if (value.startsWith("M")) return value
    } catch {
      // 钥匙串条目不存在或访问被拒时继续尝试下一项。
    }
  }
  return null
}

/** 从 Linux Secret Service（libsecret / secret-tool）读出 PKCS#8 base64（失败返回 null）。 */
export function readCredentialFromSecretService({ exec = execFileSync, env = process.env, platform = process.platform } = {}) {
  if (platform !== "linux") return null
  for (const attrs of SECRET_TOOL_LOOKUPS) {
    try {
      const out = exec("secret-tool", ["lookup", ...attrs], {
        encoding: "utf8",
        timeout: 10_000,
        env,
        stdio: ["ignore", "pipe", "ignore"],
      })
      const value = String(out || "").trim()
      if (value.startsWith("M")) return value
    } catch {
      // secret-tool 不存在（ENOENT）或当前属性组未命中时继续下一组。
    }
  }
  return null
}

/** 按平台分派读取本机 Croli 设备私钥的 PKCS#8 base64。 */
export function readCredential({ exec, env, platform = process.platform } = {}) {
  if (platform === "win32") return readCredentialFromWindows({ exec, env, platform })
  if (platform === "darwin") return readCredentialFromMacOS({ exec, env, platform })
  return readCredentialFromSecretService({ exec, env, platform })
}

function sha256hex(data) {
  return createHash("sha256").update(data).digest("hex")
}

function uncompressedPublicKeyPoint(publicKey) {
  const jwk = publicKey.export({ format: "jwk" })
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
    throw new Error("Croli 设备私钥必须是 ECDSA P-256 密钥")
  }
  return Buffer.concat([
    Buffer.from("04", "hex"),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ])
}

/** 未压缩公钥点（0x04||X||Y）的 SHA-256 hex。 */
export function deviceIdOf(publicKey) {
  return sha256hex(uncompressedPublicKeyPoint(publicKey))
}

function identityFromKeyObject(key) {
  const publicKey = createPublicKey(key)
  const point = uncompressedPublicKeyPoint(publicKey)
  const pkcs8 = key.export({ format: "der", type: "pkcs8" }).toString("base64")
  return {
    key,
    publicKey,
    pkcs8,
    publicKeyB64Url: point.toString("base64url"),
    deviceId: sha256hex(point),
  }
}

/** 解析 PKCS#8 base64 / base64url / PEM / JSON（{ pkcs8 } 或 { privateKeyPem }）为设备身份。 */
export function identityFromMaterial(raw) {
  let text = String(raw ?? "").trim()
  if (!text) throw new Error("设备私钥为空")
  if (text.startsWith("{")) {
    const parsed = JSON.parse(text)
    const candidate = parsed?.pkcs8 ?? parsed?.privateKeyPem ?? ""
    text = String(candidate).trim()
    if (!text) throw new Error("设备私钥 JSON 缺少 pkcs8 或 privateKeyPem 字段")
  }
  if (text.includes("BEGIN ") && text.includes("PRIVATE KEY")) {
    return identityFromKeyObject(createPrivateKey(text))
  }
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/")
  const der = Buffer.from(normalized, "base64")
  if (der.length < 32) throw new Error("设备私钥长度异常")
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" })
  return identityFromKeyObject(key)
}

/** 从环境变量（CROLI_DEVICE_KEY / CROLI_DEVICE_KEY_FILE）读取设备身份（未配置或无效返回 null）。 */
export function readCredentialFromEnv(env = process.env) {
  if (!env || typeof env !== "object") return null
  const inline = String(env[DEVICE_KEY_ENV] ?? "").trim()
  if (inline) {
    try {
      return identityFromMaterial(inline)
    } catch {
      return null
    }
  }
  const filePath = String(env[DEVICE_KEY_FILE_ENV] ?? "").trim()
  if (filePath && existsSync(filePath)) {
    try {
      return identityFromMaterial(readFileSync(filePath, "utf8"))
    } catch {
      return null
    }
  }
  return null
}

let memo = null
let memoCacheFile = null
const pluginDeviceMemo = new Map()
const inFlightRegistrations = new Map()

function atomicWriteJson(file, payload) {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const temp = `${file}.${process.pid}.${randomUUID()}.tmp`
  try {
    writeFileSync(temp, JSON.stringify(payload, null, 2), { mode: 0o600 })
    try { chmodSync(temp, 0o600) } catch {}
    renameSync(temp, file)
  } catch (error) {
    try { rmSync(temp, { force: true }) } catch {}
    throw error
  }
}

/**
 * 读取本机设备身份。优先环境变量显式覆盖，其次内存缓存、磁盘缓存，最后读本机凭据存储。
 *
 * @param {{ cacheFile?: string, exec?: Function, env?: object, refresh?: boolean, platform?: string }} [options]
 * @returns {{ key: import("node:crypto").KeyObject, publicKey: import("node:crypto").KeyObject, deviceId: string, pkcs8: string, publicKeyB64Url: string } | null}
 */
export function loadDeviceIdentity({ cacheFile, exec, env = process.env, refresh = false, platform = process.platform } = {}) {
  // 测试/CI 用：显式关掉本机凭据，验证「没有设备私钥」的机器也能跑全部用例。
  if (env?.CROLI_DEVICE_KEY_DISABLE === "1") return null
  const fromEnv = readCredentialFromEnv(env)
  if (fromEnv) return fromEnv
  const resolvedCacheFile = cacheFile === undefined ? defaultCacheFile(env) : cacheFile
  if (!refresh && memo && memoCacheFile === resolvedCacheFile) return memo
  if (!refresh && resolvedCacheFile && existsSync(resolvedCacheFile)) {
    try {
      const cached = JSON.parse(readFileSync(resolvedCacheFile, "utf8"))
      const raw = cached?.pkcs8 ?? cached?.privateKeyPem
      if (typeof raw === "string" && raw) {
        const identity = identityFromMaterial(raw)
        memo = identity
        memoCacheFile = resolvedCacheFile
        return identity
      }
    } catch {
      // 缓存坏了就重读本机凭据存储。
    }
  }
  const b64 = readCredential({ exec, env, platform })
  if (!b64) return null
  let identity
  try {
    identity = identityFromMaterial(b64)
  } catch {
    return null
  }
  memo = identity
  memoCacheFile = resolvedCacheFile
  if (resolvedCacheFile) {
    try {
      atomicWriteJson(resolvedCacheFile, { pkcs8: identity.pkcs8, deviceId: identity.deviceId })
    } catch {
      // 缓存写不进去不影响签名。
    }
  }
  return identity
}

function accountStoreKey(uid) {
  return sha256hex(Buffer.from(String(uid ?? ""), "utf8")).slice(0, 32)
}

function readPluginDeviceStore(storeFile) {
  if (!storeFile || !existsSync(storeFile)) return { version: 1, devices: {} }
  try {
    const parsed = JSON.parse(readFileSync(storeFile, "utf8"))
    if (parsed && typeof parsed === "object" && parsed.devices && typeof parsed.devices === "object" && !Array.isArray(parsed.devices)) {
      return { version: 1, ...parsed, devices: parsed.devices }
    }
  } catch {
    // 损坏或旧格式时返回空表，重新生成。
  }
  return { version: 1, devices: {} }
}

function writePluginDeviceEntry(storeFile, uid, entry) {
  if (!storeFile || !uid) return
  const store = readPluginDeviceStore(storeFile)
  store.devices[accountStoreKey(uid)] = entry
  atomicWriteJson(storeFile, store)
}

function defaultDeviceModel() {
  return `Magpie plugin (${osType()} ${osRelease()}; ${osArch()})`
}

function materializePluginDevice(entry) {
  const raw = entry?.pkcs8 ?? entry?.privateKeyPem
  if (typeof raw !== "string" || !raw) return null
  const identity = identityFromMaterial(raw)
  if (entry.deviceId && entry.deviceId !== identity.deviceId) return null
  const publicKeyB64Url = String(entry.publicKey || identity.publicKeyB64Url)
  const machineHash = String(entry.machineHash || "").trim()
  if (!machineHash) return null
  return {
    ...identity,
    publicKeyB64Url,
    machineHash,
    deviceName: String(entry.deviceName || `${osHostname() || "Magpie"} · Magpie`),
    deviceModel: String(entry.deviceModel || defaultDeviceModel()),
    registered: entry.registered === true,
    createdAt: entry.createdAt || new Date().toISOString(),
    registeredAt: entry.registeredAt || "",
    source: "plugin-device",
  }
}

/** 读取某账号已注册的插件设备身份（不存在或未完成注册返回 null）。 */
export function loadRegisteredPluginDevice(uid, { storeFile, env = process.env } = {}) {
  const cleanUid = String(uid ?? "").trim()
  if (!cleanUid || env?.CROLI_DEVICE_KEY_DISABLE === "1") return null
  const resolvedStoreFile = storeFile === undefined ? defaultPluginDeviceStoreFile(env) : storeFile
  const memoKey = `${resolvedStoreFile || ""}\n${cleanUid}`
  const cached = pluginDeviceMemo.get(memoKey)
  if (cached?.registered) return cached
  const store = readPluginDeviceStore(resolvedStoreFile)
  const saved = store.devices[accountStoreKey(cleanUid)]
  if (!saved || saved.registered !== true) return null
  try {
    const device = materializePluginDevice(saved)
    if (!device) return null
    pluginDeviceMemo.set(memoKey, device)
    return device
  } catch {
    return null
  }
}

/** 为指定账号读取或生成一把独立的 P-256 插件设备私钥（按 uid 隔离，避免多账号撞 device_account_limit）。 */
export function loadOrCreatePluginDevice(uid, {
  storeFile,
  env = process.env,
  forceNew = false,
  hostname = osHostname(),
  deviceModel = defaultDeviceModel(),
} = {}) {
  const cleanUid = String(uid ?? "").trim()
  if (!cleanUid) throw fail("缺少 Croli 账号标识（uid），无法创建插件设备", 400, CODES.invalidRequest)
  const resolvedStoreFile = storeFile === undefined ? defaultPluginDeviceStoreFile(env) : storeFile

  if (!forceNew && resolvedStoreFile) {
    const store = readPluginDeviceStore(resolvedStoreFile)
    const saved = store.devices[accountStoreKey(cleanUid)]
    if (saved) {
      try {
        const existing = materializePluginDevice(saved)
        if (existing) return existing
      } catch {
        // 已损坏则重新生成。
      }
    }
  }

  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const identity = identityFromKeyObject(privateKey)
  const host = String(hostname || "Magpie").trim() || "Magpie"
  const publicKey = identity.publicKeyB64Url
  const entry = {
    version: 1,
    pkcs8: identity.pkcs8,
    publicKey,
    deviceId: identity.deviceId,
    // 每把新设备都带一枚随机盐：machineHash 不能被本机名串起来，
    // 一个账号 = 一台「机器」，多账号才不会在本机维度互相拖累。
    machineHash: sha256hex(Buffer.from(`magpie|${host}|${publicKey}|${randomBytes(16).toString("hex")}`, "utf8")),
    deviceName: `${host} · Magpie`,
    deviceModel: String(deviceModel || defaultDeviceModel()),
    registered: false,
    createdAt: new Date().toISOString(),
  }
  if (resolvedStoreFile) {
    try {
      writePluginDeviceEntry(resolvedStoreFile, cleanUid, entry)
    } catch {
      // 落盘失败不阻断本次注册，注册成功后会再次尝试持久化。
    }
  }
  return {
    ...identity,
    publicKeyB64Url: entry.publicKey,
    machineHash: entry.machineHash,
    deviceName: entry.deviceName,
    deviceModel: entry.deviceModel,
    registered: false,
    createdAt: entry.createdAt,
    registeredAt: "",
    source: "plugin-device",
  }
}

async function postDeviceApi(url, body, accessToken, { fetchImpl = fetch, timeoutMs = 20_000 } = {}) {
  let response
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        accept: "application/json",
        "content-type": "application/json",
        "user-agent": OFFICIAL_UA,
      },
      body: JSON.stringify(body ?? {}),
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "error",
    })
  } catch (error) {
    const timeout = error?.name === "TimeoutError" || error?.name === "AbortError"
    throw fail(
      `Croli 设备接口${timeout ? "超时" : "网络错误"}：${error?.message ?? error}`,
      timeout ? 504 : 503,
      timeout ? CODES.upstreamTimeout : CODES.upstreamUnavailable,
    )
  }
  const data = await readBody(response)
  return { ok: response.ok, status: response.status, data }
}

/**
 * 按 Croli 官方客户端协议向服务端注册一把插件设备私钥：
 *   POST /relay/api/device/challenge
 *   canonical = croli-device-register\n<challenge>\n<machineHash>
 *   POST /relay/api/device/register
 */
export async function registerPluginDevice(accessToken, device, {
  fetchImpl = fetch,
  timeoutMs = 20_000,
  storeFile,
  uid,
  env = process.env,
} = {}) {
  const token = String(accessToken ?? "").trim()
  if (!token) {
    throw fail("缺少 Croli 登录令牌，无法自动注册设备凭据", 401, CODES.sessionExpired)
  }
  const publicKeyB64Url = String(device?.publicKeyB64Url || (typeof device?.publicKey === "string" ? device.publicKey : "")).trim()
  if (!device?.key || !device?.deviceId || !publicKeyB64Url || !device?.machineHash) {
    throw fail("缺少插件设备密钥信息，无法注册设备", 400, CODES.invalidRequest)
  }

  const challengeRes = await postDeviceApi(DEVICE_CHALLENGE_URL, {}, token, { fetchImpl, timeoutMs })
  const challenge = typeof challengeRes.data?.challenge === "string" ? challengeRes.data.challenge.trim() : ""
  if (!challengeRes.ok || !challenge) {
    const reason = errorText(challengeRes.data) || `HTTP ${challengeRes.status}`
    throw fail(
      `Croli 设备注册挑战失败：${reason}`,
      challengeRes.status === 401 ? 401 : (challengeRes.ok ? 502 : challengeRes.status || 502),
      challengeRes.status === 401 ? CODES.sessionExpired : CODES.upstreamError,
    )
  }

  const canonical = `croli-device-register\n${challenge}\n${device.machineHash}`
  const signature = sign("sha256", Buffer.from(canonical, "utf8"), {
    key: device.key,
    dsaEncoding: "der",
  }).toString("base64url")

  const registerRes = await postDeviceApi(
    DEVICE_REGISTER_URL,
    {
      deviceId: device.deviceId,
      publicKey: publicKeyB64Url,
      challenge,
      signature,
      keyStorage: "keychain",
      machineHash: device.machineHash,
      deviceName: device.deviceName,
      deviceModel: device.deviceModel,
    },
    token,
    { fetchImpl, timeoutMs },
  )

  if (!registerRes.ok || registerRes.data?.success !== true) {
    const vendorError = String(registerRes.data?.error ?? registerRes.data?.code ?? "").trim()
    if (vendorError === "account_device_limit") {
      throw fail(
        "这个 Croli 账号已达到设备绑定上限（最多 3 台），请先在 Croli 设置里移除一台旧设备后重试",
        400,
        CODES.invalidRequest,
      )
    }
    if (vendorError === "device_account_limit") {
      throw fail(
        "这台设备已绑定过多 Croli 账号，请先在 Croli 设置里清理旧账号后重试",
        400,
        CODES.invalidRequest,
      )
    }
    if (registerRes.status === 401) {
      throw fail("Croli 登录令牌已失效，无法自动注册设备；请重新网页授权登录", 401, CODES.sessionExpired)
    }
    const reason = errorText(registerRes.data) || `HTTP ${registerRes.status}`
    throw fail(
      `Croli 设备注册失败：${reason}`,
      registerRes.ok ? 502 : registerRes.status || 502,
      CODES.upstreamError,
    )
  }

  const resolvedDeviceId = String(registerRes.data?.deviceId || device.deviceId)
  const registeredAt = new Date().toISOString()
  const resolvedStoreFile = storeFile === undefined ? defaultPluginDeviceStoreFile(env) : storeFile
  const persisted = {
    version: 1,
    pkcs8: device.pkcs8,
    publicKey: publicKeyB64Url,
    deviceId: resolvedDeviceId,
    machineHash: device.machineHash,
    deviceName: device.deviceName,
    deviceModel: device.deviceModel,
    registered: true,
    createdAt: device.createdAt || registeredAt,
    registeredAt,
  }
  if (resolvedStoreFile && uid) {
    try {
      writePluginDeviceEntry(resolvedStoreFile, uid, persisted)
    } catch {
      // 落盘失败不影响本次请求签名。
    }
  }
  const result = {
    ...device,
    pkcs8: persisted.pkcs8,
    publicKeyB64Url,
    deviceId: resolvedDeviceId,
    machineHash: persisted.machineHash,
    deviceName: persisted.deviceName,
    deviceModel: persisted.deviceModel,
    createdAt: persisted.createdAt,
    registeredAt,
    registered: true,
    source: "plugin-device",
  }
  if (uid) {
    pluginDeviceMemo.set(`${resolvedStoreFile || ""}\n${String(uid).trim()}`, result)
  }
  return result
}

/** 单飞确保账号拥有一把已注册的插件设备私钥（同账号并发只注册一次）。 */
export async function ensureRegisteredPluginDevice(uid, accessToken, {
  fetchImpl = fetch,
  env = process.env,
  storeFile,
  forceNew = false,
  timeoutMs = 20_000,
} = {}) {
  const cleanUid = String(uid ?? "").trim()
  if (!cleanUid) throw fail("缺少 Croli 账号标识（uid），无法注册插件设备", 400, CODES.invalidRequest)
  const resolvedStoreFile = storeFile === undefined ? defaultPluginDeviceStoreFile(env) : storeFile
  const flightKey = `${resolvedStoreFile || ""}\n${cleanUid}`

  if (!forceNew) {
    const existing = loadRegisteredPluginDevice(cleanUid, { storeFile: resolvedStoreFile, env })
    if (existing) return existing
  }

  const inflight = inFlightRegistrations.get(flightKey)
  if (inflight) return inflight

  const run = (async () => {
    const device = loadOrCreatePluginDevice(cleanUid, { storeFile: resolvedStoreFile, env, forceNew })
    return registerPluginDevice(accessToken, device, {
      fetchImpl,
      timeoutMs,
      storeFile: resolvedStoreFile,
      uid: cleanUid,
      env,
    })
  })()

  inFlightRegistrations.set(flightKey, run)
  try {
    return await run
  } finally {
    if (inFlightRegistrations.get(flightKey) === run) {
      inFlightRegistrations.delete(flightKey)
    }
  }
}

function extractJwtSub(token) {
  try {
    const part = String(token ?? "").split(".")[1]
    if (!part) return ""
    const parsed = JSON.parse(Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
    return typeof parsed?.sub === "string" ? parsed.sub.trim() : ""
  } catch {
    return ""
  }
}

/**
 * 是否优先使用「按账号隔离的插件设备」。
 *
 * 默认 true：官方客户端那台设备的 machineHash 是全机共享的，
 * 一台机器上换过几个 Croli 账号就会撞 `device_account_limit`（“本机账号过多”）。
 * 每个账号一把独立插件设备 = 每个账号一台「机器」，互不牵连。
 * 设 `CROLI_PREFER_PLUGIN_DEVICE=0` 回到「先复用本机官方设备」的旧行为。
 */
export function pluginDevicePreferred(env = process.env) {
  return String(env?.[PREFER_PLUGIN_DEVICE_ENV] ?? "1").trim() !== "0"
}

/**
 * 解析当前请求可用的设备身份：
 * 1. 调用方显式注入的 identity（含 null）原样返回
 * 2. 显式环境变量（CROLI_DEVICE_KEY / CROLI_DEVICE_KEY_FILE）
 * 3. 当前账号已注册的插件设备私钥（croli-plugin-devices.json）
 * 4. 本机桌面客户端设备私钥（缓存或系统钥匙串，preferPluginDevice=true 时跳过）
 * 5. 无头/无桌面环境自动调用 challenge + register 为该账号注册插件设备（需具备 croliAccessToken）
 */
export async function resolveDeviceIdentity(auth, {
  identity,
  fetchImpl = fetch,
  env = process.env,
  platform = process.platform,
  cacheFile,
  storeFile,
  exec,
  preferPluginDevice = pluginDevicePreferred(env),
  forceRegister = String(env?.[FORCE_NEW_DEVICE_ENV] ?? "") === "1",
  timeoutMs = 20_000,
} = {}) {
  if (identity !== undefined) return identity
  if (env?.CROLI_DEVICE_KEY_DISABLE === "1") return null

  const accessToken = String(auth?.metadata?.croliAccessToken ?? "").trim()
  const uid = String(auth?.metadata?.userId || auth?.uid || extractJwtSub(accessToken) || "").trim()

  if (!forceRegister) {
    const fromEnv = readCredentialFromEnv(env)
    if (fromEnv) return { ...fromEnv, source: "env" }

    if (uid) {
      const pluginDevice = loadRegisteredPluginDevice(uid, { storeFile, env })
      if (pluginDevice) return pluginDevice
    }

    if (!preferPluginDevice || !(uid && accessToken)) {
      // 纯 API Key（没有账号 JWT）时无法注册插件设备，只能复用本机官方设备。
      const local = loadDeviceIdentity({ cacheFile, exec, env, platform })
      if (local) return { ...local, source: "local" }
    }
  }

  if (uid && accessToken) {
    try {
      return await ensureRegisteredPluginDevice(uid, accessToken, {
        fetchImpl,
        env,
        storeFile,
        forceNew: forceRegister,
        timeoutMs,
      })
    } catch (error) {
      // 注册失败（账号 JWT 过期 / 网络故障 / 服务端拒签）不能把整次请求打死。
      // 本机还有官方设备时先用它签名，让上游给出真实结论（401 由宿主去续期，
      // 403 由 status.mjs 分成「账号封禁 / 设备门槛」）；没有才把原错误抛上去。
      const local = loadDeviceIdentity({ cacheFile, exec, env, platform })
      if (local) return { ...local, source: "local" }
      throw error
    }
  }

  return null
}

/** 测试用：清掉进程内缓存。 */
export function resetDeviceIdentityCache() {
  memo = null
  memoCacheFile = null
  pluginDeviceMemo.clear()
  inFlightRegistrations.clear()
}

function missingCredentialMessage(platform) {
  if (platform === "win32") {
    return "未找到 Croli 设备凭据：请先安装并登录 Croli 官方客户端（Windows 凭据管理器 secret:free-device-key.croli）；或改用「网页授权登录」自动注册设备，也可通过 CROLI_DEVICE_KEY / CROLI_DEVICE_KEY_FILE 提供私钥"
  }
  if (platform === "darwin") {
    return "未找到 Croli 设备凭据：请先安装并登录 Croli 官方客户端，并允许访问 macOS 登录钥匙串（service=croli / account=secret:free-device-key）；或改用「网页授权登录」自动注册设备，也可通过 CROLI_DEVICE_KEY / CROLI_DEVICE_KEY_FILE 提供私钥"
  }
  return "未找到 Croli 设备凭据：请先安装并登录 Croli 官方客户端，并安装 libsecret-tools（secret-tool）且确保系统钥匙串（gnome-keyring / KWallet）已解锁；无桌面/容器环境可改用「网页授权登录」自动注册插件设备，或通过 CROLI_DEVICE_KEY / CROLI_DEVICE_KEY_FILE / ~/.cache/magpie/croli-device-key.json 提供设备私钥"
}

/**
 * 生成一次请求的四个设备头。
 *
 * @param {{ sk: string, method: string, url: string, body?: string | Uint8Array | null, identity?: object, now?: () => number, nonce?: () => string, platform?: string }} input
 * @returns {Record<string, string>}
 */
export function deviceSignHeaders({ sk, method, url, body, identity, now = Date.now, nonce = () => randomBytes(16).toString("hex"), platform = process.platform }) {
  // identity 显式传 null 表示「没有凭据」，不要回退到本机凭据（测试与无凭据场景用）。
  const device = identity === undefined ? loadDeviceIdentity({ platform }) : identity
  if (!device) {
    const error = new Error(missingCredentialMessage(platform))
    error.code = "croli_device_credential_missing"
    throw error
  }
  if (!sk) {
    const error = new Error("缺少 Croli 网关 Key")
    error.code = "croli_gateway_key_missing"
    throw error
  }
  const pathname = new URL(url).pathname
  const timestamp = String(Math.floor(now() / 1000))
  const nonceHex = nonce()
  const bodyBytes = body == null ? Buffer.alloc(0) : typeof body === "string" ? Buffer.from(body, "utf8") : Buffer.from(body)
  const canonical = [
    String(method || "POST").toUpperCase(),
    pathname,
    timestamp,
    nonceHex,
    sha256hex(bodyBytes),
    sha256hex(Buffer.from(sk, "utf8")),
  ].join("\n")
  const signature = sign("sha256", Buffer.from(canonical, "utf8"), {
    key: device.key,
    dsaEncoding: "der",
  }).toString("base64url")
  return {
    "x-croli-device-id": device.deviceId,
    "x-croli-timestamp": timestamp,
    "x-croli-nonce": nonceHex,
    "x-croli-signature": signature,
  }
}
