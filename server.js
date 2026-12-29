'use strict'

const express = require('express')
const cors = require('cors')
const crypto = require('crypto')
const {Cam} = require('onvif')
const {fetch} = require('undici')
const net = require('net')
const sharp = require('sharp')
const {mountReplacementApi} = require('./replacement-api')
const {rebootViaDhip} = require('./dahua-dhip')

// Un errore sfuggito in una chiamata verso una camera non deve fermare il servizio per tutti:
// si registra e si prosegue.
process.on('uncaughtException', error => {
  console.error('[FATAL-EVITATO] uncaughtException', error?.stack || error)
})
process.on('unhandledRejection', reason => {
  console.error('[FATAL-EVITATO] unhandledRejection', reason?.stack || reason)
})

const app = express()
app.set('trust proxy', 1)
app.use(express.json({limit: '2mb'}))

app.use((req, res, next) => {
  const start = Date.now()
  const loggedPath = req.path.toLowerCase().startsWith('/v1/replacements') ? req.path : req.originalUrl
  console.log(
    `[REQ] ${req.method} ${loggedPath} origin=${req.headers.origin || '-'} ct=${req.headers['content-type'] || '-'}`
  )

  res.on('finish', () => {
    console.log(
      `[RES] ${req.method} ${loggedPath} -> ${res.statusCode} ${Date.now() - start}ms`
    )
  })

  next()
})

/* ──────────────────────────────────────────────
 * CORS (semplice)
 * ────────────────────────────────────────────── */
const allowOrigins = process.env.CONTROL_API_ALLOW_ORIGINS || '*'
app.use(
  cors({
    origin: allowOrigins === '*' ? true : allowOrigins.split(',').map(s => s.trim()),
    credentials: true,
  })
)

app.use((req, res, next) => {
  res.setHeader('X-WebcamGo-Control-Api', '1')
  next()
})

/* ──────────────────────────────────────────────
 * API KEY middleware
 * - consuma header: x-api-key
 * - lascia libero /v1/health
 * ────────────────────────────────────────────── */
function requireApiKey(req, res, next) {
  // lascia passare i preflight CORS
  if (req.method === 'OPTIONS') return next()

  // health libero
  if (req.path === '/v1/health') return next()

  const required = (process.env.CONTROL_API_KEY || '').trim()
  if (!required) return next()

  const provided = (req.header('x-api-key') || '').trim()
  if (!provided || provided !== required) {
    return res.status(401).json({ok: false, error: 'unauthorized'})
  }
  next()
}

mountReplacementApi(app, {
  connect: options => connectOnvif({...options, preserveAddress: true}),
  tcpPing,
  fetchCamera: fetchWithBasicOrDigest,
  renderMaskedSnapshot,
})
app.use(requireApiKey)

/* ──────────────────────────────────────────────
 * Utils
 * ────────────────────────────────────────────── */
const sleep = ms => new Promise(r => setTimeout(r, ms))

function withTimeout(ms, fn) {
  const controller = new AbortController()
  const t = setTimeout(() => controller.abort(new Error('timeout')), ms)
  return fn(controller.signal).finally(() => clearTimeout(t))
}

function normalizeBaseUrl(baseUrl, port) {
  // baseUrl può arrivare come:
  // - "172.29.0.10"
  // - "http://172.29.0.10"
  // - "http://172.29.0.10:80"
  const hasProto = /^https?:\/\//i.test(baseUrl)
  const url = new URL(hasProto ? baseUrl : `http://${baseUrl}`)
  if (port) url.port = String(port)
  return url.toString().replace(/\/+$/, '')
}

function toBasicAuthHeader(user, pass) {
  return 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64')
}

function looksLikeDigestChallenge(wwwAuth) {
  return typeof wwwAuth === 'string' && /^digest/i.test(wwwAuth.trim())
}

function parseDigestChallenge(header) {
  // Esempio: Digest realm="...", nonce="...", qop="auth", opaque="..."
  const params = Object.fromEntries(
    [...header.matchAll(/(\w+)=("([^"]+)"|([^,]+))/g)].map(([_, k, __, qval, val]) => [
      k.toLowerCase(),
      qval || val,
    ])
  )
  return params
}

function md5(s) {
  return crypto.createHash('md5').update(s).digest('hex')
}

function buildDigestAuthHeader({method, url, user, pass, challenge, nc = '00000001'}) {
  const u = new URL(url)
  const uri = u.pathname + (u.search || '')
  const realm = challenge.realm || ''
  const nonce = challenge.nonce || ''
  const qopRaw = challenge.qop || ''
  const qop = /\bauth\b/i.test(qopRaw) ? 'auth' : qopRaw.split(',')[0] || null
  const algorithm = (challenge.algorithm || 'MD5').toUpperCase()
  const opaque = challenge.opaque

  if (algorithm !== 'MD5') {
    // per ora supportiamo MD5 (quasi tutte le cam fanno così)
    // se capiterà MD5-sess, si estende.
  }

  const ha1 = md5(`${user}:${realm}:${pass}`)
  const ha2 = md5(`${method.toUpperCase()}:${uri}`)

  let response
  let extra = ''
  const cnonce = crypto.randomBytes(8).toString('hex')

  if (qop) {
    response = md5(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    extra = `, qop=${qop}, nc=${nc}, cnonce="${cnonce}"`
  } else {
    response = md5(`${ha1}:${nonce}:${ha2}`)
  }

  const opaquePart = opaque ? `, opaque="${opaque}"` : ''
  return (
    `Digest username="${user}", realm="${realm}", nonce="${nonce}", uri="${uri}", ` +
    `response="${response}", algorithm=${algorithm}` +
    extra +
    opaquePart
  )
}

async function fetchWithBasicOrDigest(
  url,
  {method = 'GET', user, pass, headers = {}, body, timeoutMs = 8000, redirect, requestSignal} = {}
) {
  // 1) prova preemptive Basic (molte cam accettano)
  // 2) se 401 con Digest challenge -> retry Digest
  // 3) se 401 con Basic challenge -> retry Basic (non-preemptive ma uguale)
  return withTimeout(timeoutMs, async signal => {
    if (requestSignal) signal = AbortSignal.any([signal, requestSignal])
    const commonHeaders = {
      'User-Agent': 'webcamgo-control-api',
      ...headers,
    }

    // Tentativo 1: Basic preemptive
    let r = await fetch(url, {
      method,
      signal,
      redirect,
      headers: {
        ...commonHeaders,
        ...(user && pass ? {Authorization: toBasicAuthHeader(user, pass)} : {}),
      },
      body,
    })

    if (r.status !== 401) return r

    const wwwAuth = r.headers.get('www-authenticate') || ''
    if (looksLikeDigestChallenge(wwwAuth) && user && pass) {
      await r.body?.cancel()
      const challenge = parseDigestChallenge(wwwAuth)
      const auth = buildDigestAuthHeader({method, url, user, pass, challenge})
      r = await fetch(url, {
        method,
        signal,
        redirect,
        headers: {...commonHeaders, Authorization: auth},
        body,
      })
      return r
    }

    // fallback: se basic richiesto
    if (/^basic/i.test(wwwAuth) && user && pass) {
      await r.body?.cancel()
      r = await fetch(url, {
        method,
        signal,
        redirect,
        headers: {...commonHeaders, Authorization: toBasicAuthHeader(user, pass)},
        body,
      })
      return r
    }

    return r
  })
}

async function connectOnvif({ip, port = 80, user, pass, timeoutMs = 9000, preserveAddress = false}) {
  return withTimeout(timeoutMs, async () => {
    return new Promise((resolve, reject) => {
      new Cam(
        {
          hostname: ip,
          port: parseInt(port, 10),
          username: user,
          password: pass,
          preserveAddress,
        },
        function (err) {
          if (err) return reject(err)
          resolve(this)
        }
      )
    })
  })
}

async function getFirstProfileToken(cam) {
  const profiles = await new Promise((resolve, reject) =>
    cam.getProfiles((err, result) => (err ? reject(err) : resolve(result)))
  )
  const token = profiles?.[0]?.$?.token || profiles?.[0]?.token
  if (!token) throw new Error('ProfileToken assente')
  return token
}

function normalizeOnvifPresets(raw) {
  if (!raw) return []

  // Caso 1: array di preset “classici”
  if (Array.isArray(raw)) {
    return raw
      .map((p, i) => {
        const token = p?.$?.token || p?.token || p?.PresetToken || p?.presetToken || String(i + 1)
        const name = p?.Name || p?.name || p?.$?.Name || p?.$?.name || null
        return {token: String(token), name: name ? String(name) : null}
      })
      .filter(p => p.token)
  }

  // Caso 2: oggetto { token: "Nome" } oppure { token: {name:"Nome"} }
  if (raw && typeof raw === 'object') {
    return Object.entries(raw)
      .map(([token, val]) => ({
        token: String(token),
        name: typeof val === 'string' ? val : (val?.name ?? val?.Name ?? `Preset ${token}`),
      }))
      .filter(p => p.token)
  }

  return []
}

function extractDahuaPowerUpPresetId(text) {
  const s = String(text || '')
  const m = s.match(/table\.PowerUp\[0\]\.PresetId\s*=\s*([0-9]+)/i)
  return m && m[1] ? m[1] : null
}

async function getDahuaPowerUpPresetId(base, {user, pass}) {
  const url = `${base}/cgi-bin/configManager.cgi?action=getConfig&name=PowerUp`
  const r = await fetchWithBasicOrDigest(url, {user, pass, timeoutMs: 8000})
  const text = await r.text().catch(() => '')

  if (!r.ok) return {ok: false, status: r.status, text: text.slice(0, 500)}

  const presetId = extractDahuaPowerUpPresetId(text)
  if (!presetId) return {ok: false, status: 200, text: text.slice(0, 500)}

  return {ok: true, presetId}
}

// ✅ parse risposta Dahua: righe "table.Encode[0].MainFormat[0].Video.X=Y"
function parseKeyValueBody(bodyText = '') {
  const out = {}
  String(bodyText)
    .split('\n')
    .map(l => l.trim())
    .filter(Boolean)
    .forEach(line => {
      const idx = line.indexOf('=')
      if (idx <= 0) return
      const k = line.slice(0, idx).trim()
      const v = line.slice(idx + 1).trim()
      out[k] = v
    })
  return out
}

// ✅ estrae i campi che ti interessano dal Main stream
function pickDahuaMainVideo(cfg) {
  // MainFormat[0] = Main Stream in tantissime Dahua (è quello che ti serve per la tua schermata)
  const base = 'table.Encode[0].MainFormat[0].Video.'

  const compression = cfg[base + 'Compression'] || null // H.264 / H.265
  const resolution = cfg[base + 'resolution'] || null // es "1920x1080"
  const fps = cfg[base + 'FPS'] ? Number(cfg[base + 'FPS']) : null
  const bitrateCtrl = cfg[base + 'BitRateControl'] || null // CBR / VBR
  const bitrate = cfg[base + 'BitRate'] ? Number(cfg[base + 'BitRate']) : null
  const gop = cfg[base + 'GOP'] ? Number(cfg[base + 'GOP']) : null // spesso equivale a I-Frame interval

  // width/height (se presenti)
  const width = cfg[base + 'Width'] ? Number(cfg[base + 'Width']) : null
  const height = cfg[base + 'Height'] ? Number(cfg[base + 'Height']) : null

  return {
    encoding: compression,
    bitrate_type: bitrateCtrl,
    bitrate_kbps: bitrate,
    fps,
    gop,
    resolution:
      width && height
        ? {width, height}
        : resolution
          ? (() => {
              const [w, h] = resolution.split('x').map(n => Number(n))
              return w && h ? {width: w, height: h} : {width: null, height: null}
            })()
          : {width: null, height: null},
    raw: cfg,
  }
}

async function digestGetText(url, user, pass, {timeoutMs = 8000, headers = {}} = {}) {
  const r = await fetchWithBasicOrDigest(url, {
    method: 'GET',
    user,
    pass,
    timeoutMs,
    headers: {Accept: 'text/plain,*/*', ...headers},
  })

  const text = await r.text().catch(() => '')
  if (!r.ok) {
    const err = new Error(text?.slice(0, 200) || `HTTP ${r.status}`)
    err.status = r.status
    err.body = text
    throw err
  }
  return text
}

function tcpPing(host, port = 80, timeoutMs = 3000) {
  return new Promise(resolve => {
    const socket = new net.Socket()
    let ok = false

    socket.setTimeout(timeoutMs)

    socket.once('connect', () => {
      ok = true
      socket.destroy()
    })
    socket.once('timeout', () => socket.destroy())
    socket.once('error', () => {}) // ok resta false
    socket.once('close', () => resolve(ok))

    socket.connect(port, host)
  })
}

async function readDahuaConfig(base, {user, pass, name, timeoutMs = 8000}) {
  const url = `${base}/cgi-bin/configManager.cgi?action=getConfig&name=${encodeURIComponent(name)}`
  const r = await fetchWithBasicOrDigest(url, {
    method: 'GET',
    user,
    pass,
    timeoutMs,
    headers: {Accept: 'text/plain,*/*'},
  })

  const text = await r.text().catch(() => '')

  if (!r.ok) {
    return {
      ok: false,
      name,
      status: r.status,
      raw: text?.slice(0, 1000) || '',
      parsed: null,
    }
  }

  const parsed = parseKeyValueBody(text)

  return {
    ok: true,
    name,
    status: r.status,
    raw: text,
    parsed,
  }
}

async function readFirstAvailableDahuaConfig(base, {user, pass, names = [], timeoutMs = 8000}) {
  const attempts = []

  for (const name of names.filter(Boolean)) {
    const result = await readDahuaConfig(base, {user, pass, name, timeoutMs})

    attempts.push({
      name: result.name,
      ok: result.ok,
      status: result.status,
      hasKeys: !!Object.keys(result.parsed || {}).length,
    })

    if (result.ok && Object.keys(result.parsed || {}).length > 0) {
      return {
        ok: true,
        selected: result,
        attempts,
      }
    }
  }

  return {
    ok: false,
    selected: null,
    attempts,
  }
}

// ─────────────────────────────────────────────

app.get('/v1/health', (req, res) => {
  res.json({ok: true, service: 'webcamgo-control-api'})
})

app.get('/onvif', async (req, res) => {
  const {ip, user, pass, port: port = 80} = req.query
  if (!ip || !user || !pass) {
    return res.status(400).json({
      success: false,
      error: 'Parametri richiesti: ip, user, pass',
      error_type: 'bad_request',
    })
  }

  try {
    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 10000,
    })

    const out = {
      success: true,
      ip_address: String(ip),
      uri: `http://${ip}:${port}/onvif/device_service`,
      errors: {},
    }

    // Device information
    try {
      const info = await new Promise((ok, ko) =>
        cam.getDeviceInformation((e, i) => (e ? ko(e) : ok(i)))
      )
      Object.assign(out, {
        model_number: info?.Model ?? info?.model ?? null,
        firmware_version: info?.FirmwareVersion ?? info?.firmwareVersion ?? null,
        serial_number: info?.SerialNumber ?? info?.serialNumber ?? null,
        manufacturer: info?.Manufacturer ?? info?.manufacturer ?? null,
        hardware: info?.HardwareId ?? info?.hardwareId ?? null,
      })
    } catch (e) {
      out.errors.device_info = e?.message || String(e)
    }

    // Capabilities / ONVIF version / PTZ supported
    try {
      const caps = await new Promise((ok, ko) => cam.getCapabilities((e, d) => (e ? ko(e) : ok(d))))

      out.ptz_supported = Boolean(caps?.PTZ?.XAddr)
      out.services = Object.keys(cam.services || {})

      const supported = caps?.device?.system?.supportedVersions
      const versionFromSupported =
        Array.isArray(supported) && supported.length > 0
          ? `${supported.at(-1).major}.${supported.at(-1).minor}`
          : null

      const versionFromNamespace = caps?.media?.Namespace?.match(/ver=(\d+\.\d+)/)?.[1]
      out.onvif_version = versionFromSupported || versionFromNamespace || null
    } catch (e) {
      out.errors.onvif_version = 'getCapabilities: ' + (e?.message || String(e))
    }

    // PTZ controls + zoom
    try {
      const profiles = await new Promise((resolve, reject) =>
        cam.getProfiles((err, result) => (err ? reject(err) : resolve(result)))
      )

      const ptzConfigs = (profiles || []).map(p => ({
        zoomPresent: !!p?.PTZConfiguration?.ZoomLimits,
        panTiltPresent: !!p?.PTZConfiguration?.PanTiltLimits,
      }))

      out.ptz_zoom = ptzConfigs.some(p => p.zoomPresent)
      out.ptz_controls = ptzConfigs.some(p => p.panTiltPresent)
    } catch (e) {
      out.errors.ptz_profile = 'getProfiles: ' + (e?.message || String(e))
      out.ptz_controls = false
      out.ptz_zoom = false
    }

    // services list (best effort)
    try {
      out.services = cam.services ? Object.keys(cam.services) : []
    } catch (e) {
      out.errors.services = e?.message || String(e)
    }

    // RTSP URI (best effort)
    try {
      const r = await new Promise((ok, ko) =>
        cam.getStreamUri({protocol: 'RTSP', profileToken: '000'}, (e, r) => (e ? ko(e) : ok(r)))
      )
      out.rtsp_uri = r?.uri || null
    } catch (e) {
      out.errors.rtsp_uri = e?.message || String(e)
    }

    // System time (best effort)
    try {
      const xml = await new Promise((ok, ko) =>
        cam.getSystemDateAndTime((e, _d, raw) => (e ? ko(e) : ok(raw)))
      )
      out.system_time = xml || null
    } catch (e) {
      out.errors.system_time = e?.message || String(e)
    }

    return res.json(out)
  } catch (err) {
    let error_type = 'unknown'
    if (err?.name === 'AbortError') error_type = 'timeout'
    else if (String(err?.message || '').includes('ENOTFOUND')) error_type = 'dns'
    else if (String(err?.message || '').includes('401')) error_type = 'unauthorized'
    else if (String(err?.message || '').includes('ECONNREFUSED')) error_type = 'unreachable'
    else if (String(err?.message || '').includes('ETIMEDOUT')) error_type = 'timeout'

    return res.json({
      success: false,
      error: err?.message || String(err),
      error_type,
    })
  }
})

app.post('/v1/webcams/:id/reboot', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, brand = '', mode = ''} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    const b = String(brand).toLowerCase()
    const m = String(mode).toLowerCase()

    // Hikvision ISAPI reboot (spesso Basic o Digest; qui proviamo Basic preemptive e poi Digest se serve)
    if (m === 'hikvision_isapi' || b.includes('hikvision')) {
      const base = normalizeBaseUrl(String(ip), port)
      const url = `${base}/ISAPI/System/reboot`
      const body = '<SystemReboot><reboot>true</reboot></SystemReboot>'

      const r = await fetchWithBasicOrDigest(url, {
        method: 'PUT',
        user: String(user),
        pass: String(pass),
        timeoutMs: 9000,
        headers: {'Content-Type': 'application/xml', 'Accept': 'application/xml'},
        body,
      })

      if (!r.ok) {
        const text = await r.text().catch(() => '')
        return res
          .status(502)
          .json({ok: false, error: 'reboot_failed', status: r.status, detail: text?.slice(0, 300)})
      }

      return res.json({ok: true, via: 'hikvision_isapi'})
    }

    // Dahua CGI reboot (se serve)
    if (m === 'dahua_cgi') {
      const base = normalizeBaseUrl(String(ip), port)
      const url = `${base}/cgi-bin/magicBox.cgi?action=reboot`

      const r = await fetchWithBasicOrDigest(url, {
        method: 'GET',
        user: String(user),
        pass: String(pass),
        timeoutMs: 9000,
        headers: {Accept: 'text/plain'},
      })

      if (!r.ok) {
        const text = await r.text().catch(() => '')
        return res
          .status(502)
          .json({ok: false, error: 'reboot_failed', status: r.status, detail: text?.slice(0, 300)})
      }

      return res.json({ok: true, via: 'dahua_cgi'})
    }

    // Riserva Dahua: porta di servizio TCP (37777 di fabbrica), la stessa dei client Dahua.
    // Non passa dal server web della camera, quindi vale quando HTTP/ONVIF non rispondono.
    if (m === 'dahua_dhip') {
      const sdkPort = Number(req.body?.sdk_port ?? 37777)
      if (!Number.isInteger(sdkPort) || sdkPort <= 0 || sdkPort > 65535) {
        return res.status(400).json({ok: false, error: 'bad_request', message: 'sdk_port non valida'})
      }
      const host = String(ip).replace(/^https?:\/\//i, '').replace(/[:/].*$/, '')
      try {
        const result = await rebootViaDhip({
          host,
          port: sdkPort,
          user: String(user),
          pass: String(pass),
          timeoutMs: 8000,
        })
        return res.json({
          ok: true,
          via: 'dahua_dhip',
          confirmed: result.confirmed,
          protocol: result.protocol,
          message: result.confirmed
            ? `Riavvio accettato dalla camera sulla porta ${sdkPort}`
            : `Riavvio inviato sulla porta ${sdkPort}, la camera ha chiuso la connessione`,
        })
      } catch (e) {
        const status = e?.code === 'port_unreachable' || e?.code === 'timeout' ? 504 : 502
        return res.status(status).json({
          ok: false,
          error: 'reboot_failed',
          error_type: e?.code || 'dhip_error',
          message: e?.message || String(e),
        })
      }
    }

    // Default: ONVIF systemReboot
    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    await withTimeout(9000, async () => {
      return new Promise((resolve, reject) =>
        cam.systemReboot(err => (err ? reject(err) : resolve()))
      )
    })

    return res.json({ok: true, via: 'onvif'})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'reboot_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/ptz', async (req, res) => {
  try {
    const {
      ip,
      port = 80,
      user,
      pass,
      brand = '',
      mode = '',
      command,
      speed = 0.5,
      durationMs = 200,
      presetToken,
      channel = 1,
    } = req.body || {}

    if (!ip || !user || !pass || !command) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'ip,user,pass,command obbligatori',
      })
    }

    const b = String(brand).toLowerCase().trim()
    const m = String(mode).toLowerCase().trim()
    const cmd = String(command).toLowerCase().trim()

    // durationMs: 0 => NON auto-stop (stop esplicito dal client)
    const durRaw = req.body?.durationMs
    const durNum = durRaw === 0 ? 0 : Number(durRaw ?? 200)
    const shouldAutoStop = durNum !== 0
    const holdMs = shouldAutoStop
      ? Math.max(50, Math.min(2000, Number.isFinite(durNum) ? durNum : 200))
      : 0

    const ch = Math.max(1, parseInt(channel, 10) || 1)

    // ─────────────────────────────────────────────
    // DAHUA CGI (robusto: usa Continuously)
    // ─────────────────────────────────────────────
    if (m === 'dahua_cgi' || b.includes('dahua')) {
      const base = normalizeBaseUrl(String(ip), port)

      // Mapping per "continuo":
      // arg1 = pan  (neg=left, pos=right)   tipicamente oltre una soglia (doc: >4 / < -4)
      // arg2 = tilt (pos=up,   neg=down)
      // arg3 = zoom (range -100..100) :contentReference[oaicite:3]{index=3}
      function buildContinuouslyArgs(cmd, speed01) {
        // trasformo 0..1 in "step" compatibile (doc usa esempi tipo 5; soglie +/-4)
        const s = Math.max(0.05, Math.min(1, Number(speed01) || 0.5))
        const step = Math.max(5, Math.min(20, Math.round(s * 10))) // 5..20 (pratico)

        let arg1 = 0,
          arg2 = 0,
          arg3 = 0
        if (cmd === 'left') arg1 = -step
        else if (cmd === 'right') arg1 = step
        else if (cmd === 'up') arg2 = step
        else if (cmd === 'down') arg2 = -step
        else if (cmd === 'zoom_in') arg3 = step
        else if (cmd === 'zoom_out') arg3 = -step
        return {arg1, arg2, arg3}
      }

      // STOP: stop dedicato per Continuously (molto più affidabile) :contentReference[oaicite:4]{index=4}
      if (cmd === 'stop') {
        const stopUrl =
          `${base}/cgi-bin/ptz.cgi?action=stop` +
          `&code=Continuously&channel=${ch}&arg1=0&arg2=0&arg3=0&arg4=0`

        const r = await fetchWithBasicOrDigest(stopUrl, {user, pass, timeoutMs: 8000})
        const text = await r.text().catch(() => '')
        if (!r.ok) {
          return res.status(502).json({
            ok: false,
            error: 'ptz_failed',
            status: r.status,
            detail: text.slice(0, 300),
          })
        }
        return res.json({ok: true, via: 'dahua_cgi', command: 'stop'})
      }

      // Preset: mantengo il tuo GotoPreset (qui NON uso Continuously)
      if (cmd === 'goto_preset') {
        if (presetToken == null) {
          return res
            .status(400)
            .json({ok: false, error: 'bad_request', message: 'presetToken obbligatorio'})
        }

        // In doc/implementazioni reali si usa spesso arg2=preset (con arg1=0,arg3=0) :contentReference[oaicite:5]{index=5}
        const urlA =
          `${base}/cgi-bin/ptz.cgi?action=start&channel=${ch}` +
          `&code=GotoPreset&arg1=0&arg2=${encodeURIComponent(String(presetToken))}&arg3=0`

        const rA = await fetchWithBasicOrDigest(urlA, {user, pass, timeoutMs: 8000})
        const tA = await rA.text().catch(() => '')
        if (!rA.ok) {
          return res.status(502).json({
            ok: false,
            error: 'ptz_failed',
            status: rA.status,
            detail: tA.slice(0, 300),
          })
        }

        return res.json({
          ok: true,
          via: 'dahua_cgi',
          command: 'goto_preset',
          presetToken: String(presetToken),
        })
      }

      if (cmd === 'goto_home') {
        const cfg = await getDahuaPowerUpPresetId(base, {user, pass})
        if (!cfg.ok) {
          return res.status(502).json({
            ok: false,
            error: 'ptz_failed',
            message: 'impossibile leggere PresetId da PtzPowerUp',
            detail: {status: cfg.status, text: cfg.text},
          })
        }

        const presetId = String(cfg.presetId)
        const url =
          `${base}/cgi-bin/ptz.cgi?action=start&channel=${ch}` +
          `&code=GotoPreset&arg1=0&arg2=${encodeURIComponent(presetId)}&arg3=0`

        const r = await fetchWithBasicOrDigest(url, {user, pass, timeoutMs: 8000})
        const text = await r.text().catch(() => '')
        if (!r.ok) {
          return res.status(502).json({
            ok: false,
            error: 'ptz_failed',
            status: r.status,
            detail: text.slice(0, 300),
          })
        }

        return res.json({ok: true, via: 'dahua_cgi', command: 'goto_home', presetId})
      }

      // Direzioni / zoom: START Continuously :contentReference[oaicite:6]{index=6}
      const supported = new Set(['left', 'right', 'up', 'down', 'zoom_in', 'zoom_out'])
      if (!supported.has(cmd)) {
        return res
          .status(400)
          .json({ok: false, error: 'bad_request', message: 'command non supportato (dahua_cgi)'})
      }

      const {arg1, arg2, arg3} = buildContinuouslyArgs(cmd, speed)
      const overtimeSeconds = shouldAutoStop
        ? Math.max(1, Math.min(3, Math.ceil(holdMs / 1000)))
        : 60

      const startUrl =
        `${base}/cgi-bin/ptz.cgi?action=start` +
        `&code=Continuously&channel=${ch}` +
        `&arg1=${encodeURIComponent(String(arg1))}` +
        `&arg2=${encodeURIComponent(String(arg2))}` +
        `&arg3=${encodeURIComponent(String(arg3))}` +
        `&arg4=${encodeURIComponent(String(overtimeSeconds))}`

      const r1 = await fetchWithBasicOrDigest(startUrl, {user, pass, timeoutMs: 8000})
      const t1 = await r1.text().catch(() => '')
      if (!r1.ok) {
        return res.status(502).json({
          ok: false,
          error: 'ptz_failed',
          status: r1.status,
          detail: t1.slice(0, 300),
          debug: {startUrl},
        })
      }

      if (!shouldAutoStop) {
        return res.json({ok: true, via: 'dahua_cgi', command: cmd, autoStop: false})
      }

      // auto-stop (se richiesto)
      setTimeout(() => {
        const stopUrl =
          `${base}/cgi-bin/ptz.cgi?action=stop` +
          `&code=Continuously&channel=${ch}&arg1=0&arg2=0&arg3=0&arg4=0`
        fetchWithBasicOrDigest(stopUrl, {user, pass, timeoutMs: 8000}).catch(() => {})
      }, holdMs)

      return res.json({
        ok: true,
        via: 'dahua_cgi',
        command: cmd,
        autoStop: true,
        durationMs: holdMs,
      })
    }

    // ─────────────────────────────────────────────
    // ONVIF
    // ─────────────────────────────────────────────
    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    const profileToken = await getFirstProfileToken(cam)

    if (cmd === 'stop') {
      await new Promise((resolve, reject) =>
        cam.stop({profileToken, panTilt: true, zoom: true}, err => (err ? reject(err) : resolve()))
      )
      return res.json({ok: true, via: 'onvif', command: 'stop'})
    }

    if (cmd === 'goto_preset') {
      if (presetToken == null) {
        return res.status(400).json({
          ok: false,
          error: 'bad_request',
          message: 'presetToken obbligatorio per goto_preset',
        })
      }
      await new Promise((resolve, reject) =>
        cam.gotoPreset({profileToken, presetToken: String(presetToken)}, err =>
          err ? reject(err) : resolve()
        )
      )
      return res.json({
        ok: true,
        via: 'onvif',
        command: 'goto_preset',
        presetToken: String(presetToken),
      })
    }

    const s = Math.max(0.05, Math.min(1, Number(speed) || 0.5))
    const translation = {x: 0, y: 0, zoom: 0}

    if (cmd === 'left') translation.x = -s
    else if (cmd === 'right') translation.x = s
    else if (cmd === 'up') translation.y = s
    else if (cmd === 'down') translation.y = -s
    else if (cmd === 'zoom_in') translation.zoom = s
    else if (cmd === 'zoom_out') translation.zoom = -s
    else {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'command non supportato'})
    }

    await new Promise((resolve, reject) =>
      cam.relativeMove({profileToken, translation}, err => (err ? reject(err) : resolve()))
    )

    if (!shouldAutoStop) {
      return res.json({ok: true, via: 'onvif', command: cmd, autoStop: false})
    }

    await sleep(holdMs)
    await new Promise((resolve, reject) =>
      cam.stop({profileToken, panTilt: true, zoom: true}, err => (err ? reject(err) : resolve()))
    )

    return res.json({ok: true, via: 'onvif', command: cmd, autoStop: true, durationMs: holdMs})
  } catch (e) {
    return res.status(500).json({ok: false, error: 'ptz_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/cgi', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, path} = req.body || {}
    if (!ip || !user || !pass || !path) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass,path obbligatori'})
    }

    const p = String(path)
    // allowlist minima: solo /cgi-bin/
    if (!p.startsWith('/cgi-bin/')) {
      return res.status(400).json({ok: false, error: 'bad_request', message: 'path non consentito'})
    }

    const base = normalizeBaseUrl(String(ip), port)
    const url = `${base}${p}`

    const r = await fetchWithBasicOrDigest(url, {
      method: 'GET',
      user: String(user),
      pass: String(pass),
      timeoutMs: 8000,
    })
    const text = await r.text().catch(() => '')

    if (!r.ok) {
      return res
        .status(502)
        .json({ok: false, error: 'cgi_failed', status: r.status, detail: text?.slice(0, 300)})
    }

    return res.json({ok: true, raw: text})
  } catch (e) {
    return res.status(500).json({ok: false, error: 'cgi_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/ptz/status', async (req, res) => {
  try {
    const {ip, port = 80, user, pass} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    const profileToken = await getFirstProfileToken(cam)

    const status = await new Promise((resolve, reject) =>
      cam.getStatus({profileToken}, (err, result) => (err ? reject(err) : resolve(result)))
    )

    const zoom =
      status?.position?.zoom?.x ?? status?.position?.Zoom?.x ?? status?.zoom ?? status?.Zoom ?? null

    return res.json({
      ok: true,
      zoom: typeof zoom === 'number' ? zoom : null,
      raw: status || null,
    })
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'ptz_status_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/ptz/relative', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, pan = 0, tilt = 0, zoom = 0} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    const profileToken = await getFirstProfileToken(cam)

    const translation = {
      x: Number(pan) || 0,
      y: Number(tilt) || 0,
      zoom: Number(zoom) || 0,
    }

    await new Promise((resolve, reject) =>
      cam.relativeMove({profileToken, translation}, err => (err ? reject(err) : resolve()))
    )

    return res.json({ok: true})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'ptz_relative_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/ptz/stop', async (req, res) => {
  try {
    const {ip, port = 80, user, pass} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    const profileToken = await getFirstProfileToken(cam)

    await new Promise((resolve, reject) =>
      cam.stop({profileToken, panTilt: true, zoom: true}, err => (err ? reject(err) : resolve()))
    )

    return res.json({ok: true})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'ptz_stop_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/ptz/absolute', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, zoom} = req.body || {}
    if (!ip || !user || !pass || zoom == null) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass,zoom obbligatori'})
    }

    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    const profileToken = await getFirstProfileToken(cam)

    const z = Math.max(0, Math.min(1, Number(zoom)))

    await new Promise((resolve, reject) =>
      cam.absoluteMove(
        {
          profileToken,
          position: {x: 0, y: 0, zoom: z},
          speed: {x: 0, y: 0, zoom: 1},
        },
        err => (err ? reject(err) : resolve())
      )
    )

    return res.json({ok: true})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'ptz_absolute_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/ptz/dahua', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, action, code, channel = 0, speed = 1} = req.body || {}
    if (!ip || !user || !pass || !action || !code) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'ip,user,pass,action,code obbligatori',
      })
    }

    const base = normalizeBaseUrl(String(ip), port)

    const isZoom = String(code) === 'ZoomTele' || String(code) === 'ZoomWide'
    const arg1 = 0
    const arg2 = isZoom ? Number(speed) || 1 : 0
    const arg3 = isZoom ? 0 : Number(speed) || 1

    const url =
      `${base}/cgi-bin/ptz.cgi?action=${encodeURIComponent(String(action))}` +
      `&channel=${encodeURIComponent(String(channel))}` +
      `&code=${encodeURIComponent(String(code))}` +
      `&arg1=${encodeURIComponent(String(arg1))}` +
      `&arg2=${encodeURIComponent(String(arg2))}` +
      `&arg3=${encodeURIComponent(String(arg3))}`

    const r = await fetchWithBasicOrDigest(url, {
      method: 'GET',
      user: String(user),
      pass: String(pass),
      timeoutMs: 8000,
    })

    const text = await r.text().catch(() => '')
    if (!r.ok) {
      return res
        .status(502)
        .json({ok: false, error: 'dahua_ptz_failed', status: r.status, detail: text?.slice(0, 300)})
    }

    return res.json({ok: true, raw: text})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'dahua_ptz_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/onvif/presets', async (req, res) => {
  try {
    const {ip, port = 80, user, pass} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })
    const profileToken = await getFirstProfileToken(cam)

    const rawPresets = await new Promise((resolve, reject) =>
      cam.getPresets({profileToken}, (err, result) => (err ? reject(err) : resolve(result)))
    )

    const data = normalizeOnvifPresets(rawPresets)

    return res.json({ok: true, data})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'presets_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/onvif/presets/goto', async (req, res) => {
  try {
    const {
      ip,
      port = 80,
      user,
      pass,
      token,
      brand = '',
      mode = '',
      channel = 1,
      durationMs = 200,
    } = req.body || {}

    if (!ip || !user || !pass || token == null) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass,token obbligatori'})
    }

    const presetToken = String(token)
    const b = String(brand).toLowerCase()
    const m = String(mode).toLowerCase()
    const isDahua = m === 'dahua_cgi' || b.includes('dahua')

    async function gotoPresetDahuaCgi() {
      const base = normalizeBaseUrl(String(ip), port)

      const startUrl =
        `${base}/cgi-bin/ptz.cgi?action=start` +
        `&channel=${encodeURIComponent(String(channel))}` +
        `&code=GotoPreset&arg1=0&arg2=0&arg3=${encodeURIComponent(presetToken)}`

      const stopUrl = startUrl.replace('action=start', 'action=stop')

      const r1 = await fetchWithBasicOrDigest(startUrl, {
        method: 'GET',
        user: String(user),
        pass: String(pass),
        timeoutMs: 8000,
      })

      if (!r1.ok) {
        const text = await r1.text().catch(() => '')
        throw new Error(text?.slice(0, 200) || `HTTP ${r1.status}`)
      }

      setTimeout(
        () => {
          fetchWithBasicOrDigest(stopUrl, {
            method: 'GET',
            user: String(user),
            pass: String(pass),
            timeoutMs: 8000,
          }).catch(() => {})
        },
        Math.max(50, Math.min(2000, Number(durationMs) || 200))
      )
    }

    // Se esplicitamente Dahua CGI: non provare ONVIF
    if (isDahua) {
      await gotoPresetDahuaCgi()
      return res.json({
        ok: true,
        message: 'Preset richiamato',
        via: 'dahua_cgi',
        token: presetToken,
      })
    }

    // Prova ONVIF
    try {
      const cam = await connectOnvif({
        ip: String(ip),
        port: +port,
        user: String(user),
        pass: String(pass),
        timeoutMs: 9000,
      })
      const profileToken = await getFirstProfileToken(cam)

      await new Promise((resolve, reject) =>
        cam.gotoPreset({profileToken, presetToken}, err => (err ? reject(err) : resolve()))
      )

      return res.json({ok: true, message: 'Preset richiamato', via: 'onvif', token: presetToken})
    } catch (e) {
      // Fallback automatico Dahua SOLO se brand/mode lo suggerisce
      if (b.includes('dahua')) {
        await gotoPresetDahuaCgi()
        return res.json({
          ok: true,
          message: 'Preset richiamato',
          via: 'dahua_cgi',
          token: presetToken,
        })
      }
      throw e
    }
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'presets_goto_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/onvif/device-info', async (req, res) => {
  try {
    const {ip, port = 80, user, pass} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    const cam = await connectOnvif({
      ip: String(ip),
      port: +port,
      user: String(user),
      pass: String(pass),
      timeoutMs: 9000,
    })

    // Device Information
    const info = await new Promise((resolve, reject) =>
      cam.getDeviceInformation((err, result) => (err ? reject(err) : resolve(result)))
    )

    // ONVIF version (best-effort): GetServices(true) se disponibile
    let onvifVersion = null
    try {
      const services = await new Promise((resolve, reject) =>
        cam.getServices({includeCapability: true}, (err, result) =>
          err ? reject(err) : resolve(result)
        )
      )

      // alcuni device ritornano "Version" con Major/Minor
      const devMgmt = (services || []).find(s => {
        const ns = (s?.Namespace || s?.namespace || '').toString().toLowerCase()
        return ns.includes('device/wsdl') || ns.includes('devicemgmt')
      })
      const v = devMgmt?.Version || devMgmt?.version
      if (v && (v?.Major != null || v?.Minor != null)) {
        onvifVersion = `${v.Major ?? v.major}.${v.Minor ?? v.minor}`
      }
    } catch (_) {
      // ok: non tutte le cam supportano bene getServices
    }

    return res.json({
      ok: true,
      model_number: info?.Model ?? info?.model ?? null,
      firmware_version: info?.FirmwareVersion ?? info?.firmwareVersion ?? null,
      serial_number: info?.SerialNumber ?? info?.serialNumber ?? null,
      onvif_version: onvifVersion,
      raw: info || null,
    })
  } catch (e) {
    return res.status(500).json({
      ok: false,
      error: 'onvif_device_info_error',
      message: e?.message || String(e),
    })
  }
})

/* ──────────────────────────────────────────────
 * SNAPSHOT (realtime)
 * ────────────────────────────────────────────── */
app.get('/v1/webcams/:id/snapshot', async (req, res) => {
  const attempts = []

  try {
    const {url, ip, port = 80, user, pass} = req.query

    if (!url && (!ip || !user || !pass)) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'Richiesti: url oppure (ip,user,pass).',
      })
    }

    const urlsToTry = []

    if (url) {
      urlsToTry.push({via: 'explicit_url', url: String(url)})
    } else {
      try {
        const cam = await connectOnvif({
          ip: String(ip),
          port: +port,
          user: String(user),
          pass: String(pass),
          timeoutMs: 7000,
        })

        const uri = await new Promise((resolve, reject) =>
          cam.getSnapshotUri((err, data) =>
            err ? reject(err) : resolve(data?.uri || data?.Uri || null)
          )
        )

        if (uri) {
          urlsToTry.push({via: 'onvif_snapshot_uri', url: String(uri)})
        } else {
          attempts.push({via: 'onvif_snapshot_uri', ok: false, error: 'URI snapshot non ricevuta'})
        }
      } catch (e) {
        attempts.push({
          via: 'onvif_snapshot_uri',
          ok: false,
          error: e?.message || String(e),
        })
      }

      const base = normalizeBaseUrl(String(ip), port)
      urlsToTry.push({
        via: 'dahua_cgi_snapshot',
        url: `${base}/cgi-bin/snapshot.cgi?channel=1`,
      })
    }

    for (const candidate of urlsToTry) {
      try {
        const u = new URL(
          /^https?:\/\//i.test(candidate.url) ? candidate.url : `http://${candidate.url}`
        )
        u.searchParams.set('_ts', Date.now().toString())

        const r = await fetchWithBasicOrDigest(u.toString(), {
          method: 'GET',
          user: user ? String(user) : undefined,
          pass: pass ? String(pass) : undefined,
          timeoutMs: 10000,
          headers: {
            'Accept': 'image/jpeg,image/png,image/*,*/*',
            'Cache-Control': 'no-cache, no-store, must-revalidate',
            'Pragma': 'no-cache',
          },
        })

        const ct = r.headers.get('content-type') || ''

        if (!r.ok) {
          const text = await r.text().catch(() => '')
          attempts.push({
            via: candidate.via,
            ok: false,
            status: r.status,
            detail: text?.slice(0, 300) || r.statusText,
          })
          continue
        }

        const buf = Buffer.from(await r.arrayBuffer())

        if (!buf.length) {
          attempts.push({via: candidate.via, ok: false, error: 'Risposta immagine vuota'})
          continue
        }

        res.setHeader('Content-Type', /image\//i.test(ct) ? ct : 'image/jpeg')
        res.setHeader('Cache-Control', 'no-store')
        res.setHeader('X-WebcamGo-Snapshot-Via', candidate.via)
        return res.status(200).send(buf)
      } catch (e) {
        attempts.push({
          via: candidate.via,
          ok: false,
          error: e?.message || String(e),
        })
      }
    }

    return res.status(502).json({
      ok: false,
      error: 'snapshot_failed',
      message: 'Nessun metodo snapshot disponibile',
      attempts,
    })
  } catch (e) {
    return res.status(500).json({
      ok: false,
      error: 'snapshot_error',
      message: e?.message || String(e),
      attempts,
    })
  }
})

app.post('/v1/webcams/:id/snapshot/force', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, slug} = req.body || {}
    if (!ip || !user || !pass || !slug) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass,slug obbligatori'})
    }

    const u = new URL(
      `${req.protocol}://${req.get('host')}/v1/webcams/${encodeURIComponent(req.params.id)}/snapshot`
    )
    u.searchParams.set('ip', String(ip))
    u.searchParams.set('port', String(port))
    u.searchParams.set('user', String(user))
    u.searchParams.set('pass', String(pass))
    u.searchParams.set('_ts', Date.now().toString())

    return res.json({ok: true, url: u.toString(), slug: String(slug)})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'snapshot_force_error', message: e?.message || String(e)})
  }
})

app.get('/v1/leash/:slug', async (req, res) => {
  try {
    const slug = String(req.params.slug || '').trim()
    const datetime = String(req.query.datetime || '').trim()
    const width = String(req.query.width || '').trim()
    const height = String(req.query.height || '').trim()

    if (!slug || !datetime || !width || !height) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'slug, datetime, width, height obbligatori',
      })
    }

    const token = process.env.LEASH_TOKEN
    if (!token) {
      return res.status(500).json({
        ok: false,
        error: 'misconfig',
        message: 'LEASH_TOKEN mancante',
      })
    }

    const url =
      `https://leash.cloud.webcamgo.com/${encodeURIComponent(slug)}` +
      `?datetime=${encodeURIComponent(datetime)}` +
      `&width=${encodeURIComponent(width)}` +
      `&height=${encodeURIComponent(height)}`

    const r = await fetch(url, {
      headers: {Authorization: `Bearer ${token}`},
    })

    if (!r.ok) {
      const text = await r.text().catch(() => '')
      return res.status(502).json({
        ok: false,
        error: 'upstream_error',
        message: `Leash error HTTP ${r.status}`,
        detail: text.slice(0, 300),
      })
    }

    // leash risponde con image/png
    res.setHeader('Content-Type', r.headers.get('content-type') || 'image/png')
    const buf = Buffer.from(await r.arrayBuffer())
    return res.status(200).send(buf)
  } catch (e) {
    return res.status(500).json({ok: false, error: 'proxy_error', message: e?.message || String(e)})
  }
})

function requestMaskedSnapshot(slug, image, width, height, token, signal) {
  return fetch('https://leash.cloud.webcamgo.com/render', {
    method: 'POST',
    headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
    signal,
    body: JSON.stringify({
      slug, datetime: new Date().toISOString(), width, height, imageBase64: image.toString('base64'),
    }),
  })
}

async function renderMaskedSnapshot(slug, image) {
  const token = process.env.LEASH_TOKEN
  const {width, height} = await sharp(image).metadata()
  if (!token || !width || !height) throw new Error('Masked snapshot service is unavailable')
  const response = await requestMaskedSnapshot(slug, image, width, height, token, AbortSignal.timeout(10000))
  if (!response.ok) {
    await response.body?.cancel()
    throw new Error('Masked snapshot service failed')
  }
  return Buffer.from(await response.arrayBuffer())
}

app.post('/v1/webcams/:id/snapshot/force-masked', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, slug} = req.body || {}
    if (!ip || !user || !pass || !slug) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'ip,user,pass,slug obbligatori',
      })
    }

    // 1) scarica jpeg RAW (stessa logica del tuo /v1/webcams/:id/snapshot)
    const u = new URL(
      `${req.protocol}://${req.get('host')}/v1/webcams/${encodeURIComponent(req.params.id)}/snapshot`
    )
    u.searchParams.set('ip', String(ip))
    u.searchParams.set('port', String(port))
    u.searchParams.set('user', String(user))
    u.searchParams.set('pass', String(pass))
    u.searchParams.set('_ts', Date.now().toString())

    const rawRes = await fetch(u.toString(), {
      headers: {
        // IMPORTANTISSIMO: questo endpoint è interno al control-api, non serve api-key
        'Accept': 'image/jpeg,image/*',
        'Cache-Control': 'no-cache',
        'Pragma': 'no-cache',
        'x-api-key': process.env.CONTROL_API_KEY,
      },
    })

    if (!rawRes.ok) {
      const text = await rawRes.text().catch(() => '')
      return res.status(502).json({
        ok: false,
        error: 'snapshot_failed',
        message: `snapshot http ${rawRes.status}`,
        detail: text.slice(0, 300),
      })
    }

    const rawBuf = Buffer.from(await rawRes.arrayBuffer())

    const metadata = await sharp(rawBuf).metadata()
    const width = metadata.width
    const height = metadata.height

    if (!width || !height) {
      return res.status(500).json({
        ok: false,
        error: 'image_metadata_error',
        message: 'Impossibile leggere le dimensioni dello snapshot',
      })
    }

    // 2) chiama leash /render
    const leashToken = process.env.LEASH_TOKEN
    if (!leashToken) {
      return res.status(500).json({ok: false, error: 'misconfig', message: 'LEASH_TOKEN mancante'})
    }

    const leashRes = await requestMaskedSnapshot(slug, rawBuf, width, height, leashToken)

    if (!leashRes.ok) {
      const text = await leashRes.text().catch(() => '')
      return res.status(502).json({
        ok: false,
        error: 'leash_failed',
        message: `Leash error HTTP ${leashRes.status}`,
        detail: text.slice(0, 300),
      })
    }

    res.setHeader('Content-Type', leashRes.headers.get('content-type') || 'image/png')
    const out = Buffer.from(await leashRes.arrayBuffer())
    return res.status(200).send(out)
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'force_masked_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/onvif/media/encoder', async (req, res) => {
  try {
    const {ip, port = 80, user, pass, profileToken} = req.body || {}
    if (!ip || !user || !pass) {
      return res
        .status(400)
        .json({ok: false, error: 'bad_request', message: 'ip,user,pass obbligatori'})
    }

    // helper: Number(null) = 0 (sbagliato) → qui deve diventare null
    const toNumOrNull = v => {
      if (v === undefined || v === null || v === '') return null
      const n = Number(v)
      return Number.isFinite(n) ? n : null
    }

    const normalizeEncoderConfigsList = raw => {
      if (!raw) return []
      if (Array.isArray(raw)) return raw
      if (Array.isArray(raw.VideoEncoderConfigurations)) return raw.VideoEncoderConfigurations
      if (Array.isArray(raw.videoEncoderConfigurations)) return raw.videoEncoderConfigurations
      if (Array.isArray(raw?.GetVideoEncoderConfigurationsResponse?.Configurations))
        return raw.GetVideoEncoderConfigurationsResponse.Configurations
      return []
    }

    function scoreCfg(c, profileName = '', cfgName = '') {
      const w = toNumOrNull(c?.Resolution?.Width ?? c?.resolution?.width)
      const h = toNumOrNull(c?.Resolution?.Height ?? c?.resolution?.height)
      const fps = toNumOrNull(c?.RateControl?.FrameRateLimit ?? c?.rateControl?.frameRateLimit)
      const br = toNumOrNull(c?.RateControl?.BitrateLimit ?? c?.rateControl?.bitrateLimit)

      const pName = String(profileName || '').toLowerCase()
      const cName = String(cfgName || c?.Name || c?.name || '').toLowerCase()

      // Base score “per tipo stream”
      // (molto forte: deve impedire che un Sub venga scelto quando chiediamo Main)
      let s = 0

      const profileIsMain = pName.includes('mainstream')
      const profileIsSub = pName.includes('substream')

      const cfgIsMain = cName.includes('mainstream')
      const cfgIsSub = cName.includes('substream')

      if (profileIsMain) {
        if (cfgIsMain) s += 100
        if (cfgIsSub) s -= 200
      } else if (profileIsSub) {
        if (cfgIsSub) s += 100
        if (cfgIsMain) s -= 200
      } else {
        // profilo “neutro”: comunque preferisci Main rispetto a Sub
        if (cfgIsMain) s += 30
        if (cfgIsSub) s -= 30
      }

      // Poi aggiungi qualità tecnica (se disponibile)
      if (w && h) s += (w * h) / 1_000_000
      if (fps) s += 5
      if (br) s += 5

      return s
    }

    function pickBestConfig(list, profileName) {
      const arr = Array.isArray(list) ? list : []
      if (!arr.length) return null

      return arr
        .map(c => {
          const cfgName = c?.Name || c?.name || ''
          return {c, s: scoreCfg(c, profileName, cfgName)}
        })
        .sort((a, b) => b.s - a.s)[0].c
    }

    const cam = await new Promise((resolve, reject) => {
      new Cam(
        {hostname: String(ip), username: String(user), password: String(pass), port: +port},
        function (err) {
          if (err) return reject(err)
          resolve(this)
        }
      )
    })

    const profiles = await new Promise((resolve, reject) =>
      cam.getProfiles((err, result) => (err ? reject(err) : resolve(result)))
    )

    if (!profiles?.length) {
      return res
        .status(500)
        .json({ok: false, error: 'no_profiles', message: 'Nessun profilo ONVIF trovato'})
    }

    const getToken = p => p?.$?.token || p?.token || null

    let p =
      (profileToken && profiles.find(x => String(getToken(x)) === String(profileToken))) ||
      profiles.find(x => x?.VideoEncoderConfiguration) ||
      profiles[0]

    const token = getToken(p)
    const vProfile = p?.VideoEncoderConfiguration || null

    let v = vProfile
    let encoderSource = vProfile ? 'profile.VideoEncoderConfiguration' : null
    let allEncoderConfigsRaw = null
    let allEncoderConfigsList = []

    // 1) fallback: GetVideoEncoderConfigurations (se manca la VideoEncoderConfiguration nel profilo)
    try {
      if (!v && typeof cam.getVideoEncoderConfigurations === 'function') {
        allEncoderConfigsRaw = await new Promise((resolve, reject) =>
          cam.getVideoEncoderConfigurations((err, result) => (err ? reject(err) : resolve(result)))
        )

        allEncoderConfigsList = normalizeEncoderConfigsList(allEncoderConfigsRaw)

        if (allEncoderConfigsList.length) {
          v = pickBestConfig(allEncoderConfigsList, p?.Name || p?.name || '')
          encoderSource = 'getVideoEncoderConfigurations'
        }
      }
    } catch (_) {}

    // Normalizza ONVIF (con null corretti)
    const encoderNormalized = v
      ? {
          encoding: v?.Encoding || v?.encoding || null,
          resolution: {
            width: toNumOrNull(v?.Resolution?.Width ?? v?.resolution?.width),
            height: toNumOrNull(v?.Resolution?.Height ?? v?.resolution?.height),
          },
          fps: toNumOrNull(v?.RateControl?.FrameRateLimit ?? v?.rateControl?.frameRateLimit),
          bitrate_kbps: toNumOrNull(v?.RateControl?.BitrateLimit ?? v?.rateControl?.bitrateLimit),
          gop: toNumOrNull(v?.GovLength ?? v?.govLength ?? v?.$?.GovLength ?? v?.$?.govLength),
          raw: v,
        }
      : null

    const encoderLooksEmpty =
      !encoderNormalized ||
      !(
        encoderNormalized.encoding ||
        encoderNormalized.resolution?.width ||
        encoderNormalized.resolution?.height ||
        encoderNormalized.fps ||
        encoderNormalized.bitrate_kbps ||
        encoderNormalized.gop
      )

    // 2) fallback Dahua (solo se ONVIF non porta nulla di utile)
    let dahua = null
    if (encoderLooksEmpty) {
      try {
        const url = `http://${ip}:${+port}/cgi-bin/configManager.cgi?action=getConfig&name=Encode`
        const text = await digestGetText(url, String(user), String(pass), {timeoutMs: 8000})
        const cfg = parseKeyValueBody(text)
        dahua = pickDahuaMainVideo(cfg)
      } catch (_) {}
    }

    const encoderFinal = !encoderLooksEmpty
      ? encoderNormalized
      : dahua
        ? {
            encoding: dahua.encoding,
            resolution: dahua.resolution,
            fps: dahua.fps,
            bitrate_kbps: dahua.bitrate_kbps,
            gop: dahua.gop,
            raw: dahua.raw,
          }
        : null

    const out = {
      ok: true,

      profile: {token, name: p?.Name || p?.name || null},

      encoder_source: !encoderLooksEmpty
        ? encoderSource
        : dahua
          ? 'dahua.configManager.Encode'
          : encoderSource,

      encoder: encoderFinal,

      profiles: profiles.map(x => ({
        token: getToken(x),
        name: x?.Name || x?.name || null,
        hasVideoEncoderConfiguration: !!x?.VideoEncoderConfiguration,
      })),

      // encoder_configs: SOLO se abbiamo davvero una lista encoder letta via getVideoEncoderConfigurations
      encoder_configs: allEncoderConfigsList.length
        ? allEncoderConfigsList.map(c => ({
            token: c?.$?.token || c?.token || null,
            encoding: c?.Encoding || c?.encoding || null,
            width: toNumOrNull(c?.Resolution?.Width ?? c?.resolution?.width),
            height: toNumOrNull(c?.Resolution?.Height ?? c?.resolution?.height),
            fps: toNumOrNull(c?.RateControl?.FrameRateLimit ?? c?.rateControl?.frameRateLimit),
            bitrate_kbps: toNumOrNull(c?.RateControl?.BitrateLimit ?? c?.rateControl?.bitrateLimit),
          }))
        : null,

      dahua_encode: dahua || null,

      options: null,
    }

    // options (solo ONVIF, e solo se NON siamo in Dahua fallback)
    try {
      if (
        !encoderLooksEmpty &&
        typeof cam.getVideoEncoderConfigurationOptions === 'function' &&
        v?.$?.token
      ) {
        const opts = await new Promise((resolve, reject) =>
          cam.getVideoEncoderConfigurationOptions(
            {configurationToken: v.$.token, profileToken: token},
            (err, result) => (err ? reject(err) : resolve(result))
          )
        )
        out.options = opts || null
      }
    } catch (_) {}

    return res.json(out)
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'onvif_encoder_error', message: e?.message || String(e)})
  }
})

app.post('/v1/connectivity/check', async (req, res) => {
  try {
    const target = String(req.body?.target || '').trim()
    const port = Number(req.body?.port ?? 80)
    const timeoutMs = Number(req.body?.timeoutMs ?? 3000)

    if (!target) {
      return res.status(400).json({ok: false, error: 'bad_request', message: 'target obbligatorio'})
    }
    if (!Number.isFinite(port) || port <= 0) {
      return res.status(400).json({ok: false, error: 'bad_request', message: 'port non valido'})
    }

    const reachable = await tcpPing(target, port, timeoutMs)
    return res.json({ok: true, reachable})
  } catch (e) {
    return res
      .status(500)
      .json({ok: false, error: 'connectivity_error', message: e?.message || String(e)})
  }
})

app.post('/v1/webcams/:id/maintenance/reboot/read', async (req, res) => {
  try {
    const {
      ip,
      port = 80,
      user,
      pass,
      brand = '',
      mode = '',
      cfgName,
      cfgNames = [],
      timeoutMs = 8000,
    } = req.body || {}

    if (!ip || !user || !pass) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'ip,user,pass obbligatori',
      })
    }

    const b = String(brand).toLowerCase().trim()
    const m = String(mode).toLowerCase().trim()

    if (m === 'dahua_cgi' || b.includes('dahua')) {
      const base = normalizeBaseUrl(String(ip), port)

      const names = [cfgName, ...(Array.isArray(cfgNames) ? cfgNames : [])]
        .filter(Boolean)
        .map(x => String(x).trim())
        .filter(Boolean)

      if (!names.length) {
        return res.status(400).json({
          ok: false,
          error: 'bad_request',
          message: 'cfgName o cfgNames obbligatori per questa prima versione',
        })
      }

      const result = await readFirstAvailableDahuaConfig(base, {
        user: String(user),
        pass: String(pass),
        names,
        timeoutMs: Number(timeoutMs) || 8000,
      })

      if (!result.ok || !result.selected) {
        return res.status(404).json({
          ok: false,
          error: 'config_not_found',
          message: 'Nessuna configurazione valida trovata',
          attempts: result.attempts,
        })
      }

      return res.json({
        ok: true,
        via: 'dahua_cgi',
        config_name: result.selected.name,
        raw: result.selected.raw,
        parsed: result.selected.parsed,
        attempts: result.attempts,
      })
    }

    return res.status(400).json({
      ok: false,
      error: 'unsupported',
      message: 'Prima versione disponibile solo per webcam Dahua via CGI',
    })
  } catch (e) {
    return res.status(500).json({
      ok: false,
      error: 'maintenance_reboot_read_error',
      message: e?.message || String(e),
    })
  }
})

async function fetchHasura(query, variables = {}) {
  const endpoint = process.env.WEBCAMGO_API_ENDPOINT
  const secret = process.env.WEBCAMGO_API_SECRET || process.env.HASURA_ADMIN_SECRET

  if (!endpoint || !secret) {
    throw new Error('WEBCAMGO_API_ENDPOINT / WEBCAMGO_API_SECRET mancanti')
  }

  const r = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-hasura-admin-secret': secret,
    },
    body: JSON.stringify({query, variables}),
  })

  const json = await r.json().catch(() => null)

  if (!r.ok || json?.errors) {
    throw new Error(JSON.stringify(json?.errors || json || {status: r.status}))
  }

  return json
}

function parseMaybeJson(value) {
  if (value == null || value === '') return null

  if (typeof value === 'string') {
    try {
      return JSON.parse(value)
    } catch (_) {
      return value
    }
  }

  return value
}

function normalizeMikrotikInterfaceConfigs({
  interfaces,
  interfaceNames,
  interfaceName,
  fallbackInterfaceName,
}) {
  const rawInterfaces = parseMaybeJson(interfaces)
  const rawInterfaceNames = parseMaybeJson(interfaceNames)

  const hasConfiguredInterfaces = Array.isArray(rawInterfaces) && rawInterfaces.length > 0
  const hasConfiguredInterfaceNames =
    Array.isArray(rawInterfaceNames) && rawInterfaceNames.length > 0

  let rows = []

  if (hasConfiguredInterfaces) {
    rows = rawInterfaces
  } else if (hasConfiguredInterfaceNames) {
    rows = rawInterfaceNames
  } else if (interfaceName) {
    rows = [interfaceName]
  } else if (fallbackInterfaceName) {
    rows = [fallbackInterfaceName]
  }

  const normalized = rows
    .map(item => {
      if (typeof item === 'string') {
        const name = item.trim()
        if (!name) return null

        return {
          name,
          label: name,
          enabled: true,
          count_in_quota: true,
        }
      }

      if (!item || typeof item !== 'object') return null

      const name = String(item.name || item.interface_name || item.value || '').trim()
      if (!name) return null

      return {
        name,
        label: String(item.label || item.name || name).trim(),
        enabled: item.enabled !== false && item.enabled !== 'false',
        count_in_quota: item.count_in_quota !== false && item.count_in_quota !== 'false',
      }
    })
    .filter(item => item?.name && item.enabled)

  const unique = []
  const seen = new Set()

  for (const item of normalized) {
    if (seen.has(item.name)) continue
    seen.add(item.name)
    unique.push(item)
  }

  // Se l'utente ha configurato interfacce ma sono tutte disattivate/non valide,
  // non forziamo ether1: lasciamo lista vuota.
  if (!unique.length && (hasConfiguredInterfaces || hasConfiguredInterfaceNames)) {
    return []
  }

  if (!unique.length) {
    const fallback = String(
      fallbackInterfaceName || process.env.MIKROTIK_DEFAULT_INTERFACE || 'ether1'
    ).trim()

    if (fallback) {
      unique.push({
        name: fallback,
        label: fallback,
        enabled: true,
        count_in_quota: true,
      })
    }
  }

  return unique
}

function getLimitInterfaceConfigs(limit) {
  return normalizeMikrotikInterfaceConfigs({
    interfaces: limit?.interfaces,
    interfaceName: limit?.interface_name,
    fallbackInterfaceName: process.env.MIKROTIK_DEFAULT_INTERFACE || 'ether1',
  })
}

async function fetchMikrotikInterfaces({ip, port = 80, user, pass, protocol = 'http'}) {
  const scheme = String(protocol).toLowerCase() === 'https' ? 'https' : 'http'
  const base = normalizeBaseUrl(`${scheme}://${String(ip)}`, port)
  const url = `${base}/rest/interface`

  const r = await fetchWithBasicOrDigest(url, {
    method: 'GET',
    user: String(user),
    pass: String(pass),
    timeoutMs: 8000,
    headers: {Accept: 'application/json'},
  })

  const text = await r.text().catch(() => '')

  if (!r.ok) {
    throw new Error(`MikroTik REST HTTP ${r.status}: ${text.slice(0, 300)}`)
  }

  const rows = JSON.parse(text)

  if (!Array.isArray(rows)) {
    throw new Error('Risposta MikroTik REST non valida')
  }

  return rows
}

function parseMikrotikTrafficInterface({iface, config}) {
  const rxBytes = Number(iface['rx-byte'] ?? iface.rx_byte ?? 0)
  const txBytes = Number(iface['tx-byte'] ?? iface.tx_byte ?? 0)

  if (!Number.isFinite(rxBytes) || !Number.isFinite(txBytes)) {
    throw new Error(`Contatori rx-byte/tx-byte non disponibili per "${config.name}"`)
  }

  return {
    interface_name: config.name,
    interface_label: config.label || config.name,
    count_in_quota: config.count_in_quota !== false,
    rx_bytes: rxBytes,
    tx_bytes: txBytes,
    total_bytes: rxBytes + txBytes,
    raw: iface,
  }
}

async function readMikrotikTrafficInterfaces({
  ip,
  port = 80,
  user,
  pass,
  protocol = 'http',
  interfaces,
  interfaceNames,
  interfaceName,
}) {
  const configs = normalizeMikrotikInterfaceConfigs({
    interfaces,
    interfaceNames,
    interfaceName,
    fallbackInterfaceName: interfaceName || process.env.MIKROTIK_DEFAULT_INTERFACE || 'ether1',
  })

  const rows = await fetchMikrotikInterfaces({ip, port, user, pass, protocol})
  const traffic = []
  const errors = []

  for (const config of configs) {
    const iface = rows.find(item => String(item.name || '') === String(config.name))

    if (!iface) {
      errors.push({
        interface_name: config.name,
        error: `Interfaccia "${config.name}" non trovata`,
      })
      continue
    }

    try {
      traffic.push(parseMikrotikTrafficInterface({iface, config}))
    } catch (e) {
      errors.push({
        interface_name: config.name,
        error: e?.message || String(e),
      })
    }
  }

  if (!traffic.length) {
    throw new Error(errors.map(item => item.error).join('; ') || 'Nessuna interfaccia leggibile')
  }

  return {traffic, errors}
}

async function readMikrotikTraffic({ip, port = 80, user, pass, interfaceName, protocol = 'http'}) {
  const result = await readMikrotikTrafficInterfaces({
    ip,
    port,
    user,
    pass,
    protocol,
    interfaceName,
  })

  return result.traffic[0]
}

async function loadMikrotikAccesses() {
  const result = await fetchHasura(/* GraphQL */ `
    query MikrotikAccesses {
      webcam_access(
        where: {
          mikrotik_vpn_ip: {_is_null: false}
          mikrotik_user: {_is_null: false}
          mikrotik_password: {_is_null: false}
        }
      ) {
        id
        mikrotik_vpn_ip
        mikrotik_user
        mikrotik_password
      }
    }
  `)

  return result?.data?.webcam_access || []
}

async function loadTrafficLimitsByAccessIds(webcamAccessIds) {
  if (!webcamAccessIds.length) return {}

  const result = await fetchHasura(
    /* GraphQL */ `
      query TrafficLimits($webcamAccessIds: [uuid!]!) {
        mikrotik_traffic_limits(
          where: {webcam_access_id: {_in: $webcamAccessIds}}
          order_by: {created_at: desc}
        ) {
          id
          webcam_access_id
          enabled
          interface_name
          interfaces
          monthly_limit_gb
          reset_day
          timezone
          warning_threshold_1
          warning_threshold_2
          warning_threshold_3
        }
      }
    `,
    {webcamAccessIds}
  )

  const rows = result?.data?.mikrotik_traffic_limits || []

  return rows.reduce((acc, limit) => {
    if (!acc[limit.webcam_access_id]) {
      acc[limit.webcam_access_id] = limit
    }

    return acc
  }, {})
}

async function insertTrafficLog({access, limit, traffic}) {
  const result = await fetchHasura(
    /* GraphQL */ `
      mutation InsertTrafficLog($object: mikrotik_traffic_logs_insert_input!) {
        insert_mikrotik_traffic_logs_one(object: $object) {
          id
          logged_at
        }
      }
    `,
    {
      object: {
        webcam_access_id: access.id,
        interface_name: traffic.interface_name,
        rx_bytes: String(traffic.rx_bytes),
        tx_bytes: String(traffic.tx_bytes),
        logged_at: new Date().toISOString(),
      },
    }
  )

  return result?.data?.insert_mikrotik_traffic_logs_one || null
}

async function collectMikrotikTraffic() {
  const accesses = await loadMikrotikAccesses()
  const accessIds = accesses.map(access => access.id)
  const limitsByAccessId = await loadTrafficLimitsByAccessIds(accessIds)

  const results = []

  for (const access of accesses) {
    const limit = limitsByAccessId[access.id] || null

    try {
      if (limit && limit.enabled === false) {
        results.push({
          ok: true,
          skipped: true,
          webcam_access_id: access.id,
          limit_id: limit.id || null,
          has_limit_config: true,
          reason: 'monitoraggio_disattivato',
        })
        continue
      }

      if (!access?.mikrotik_vpn_ip || !access?.mikrotik_user || !access?.mikrotik_password) {
        throw new Error('Dati MikroTik mancanti su webcam_access')
      }

      const interfaceConfigs = getLimitInterfaceConfigs(limit)

      if (!interfaceConfigs.length) {
        results.push({
          ok: true,
          skipped: true,
          webcam_access_id: access.id,
          limit_id: limit?.id || null,
          has_limit_config: !!limit,
          reason: 'nessuna_interfaccia_attiva',
        })
        continue
      }

      const {traffic, errors} = await readMikrotikTrafficInterfaces({
        ip: access.mikrotik_vpn_ip,
        port: Number(process.env.MIKROTIK_REST_PORT || 80),
        user: access.mikrotik_user,
        pass: access.mikrotik_password,
        interfaces: interfaceConfigs,
        protocol: process.env.MIKROTIK_REST_PROTOCOL || 'http',
      })

      for (const item of traffic) {
        const log = await insertTrafficLog({access, limit, traffic: item})

        results.push({
          ok: true,
          webcam_access_id: access.id,
          limit_id: limit?.id || null,
          has_limit_config: !!limit,
          interface_name: item.interface_name,
          interface_label: item.interface_label,
          count_in_quota: item.count_in_quota,
          rx_bytes: item.rx_bytes,
          tx_bytes: item.tx_bytes,
          total_bytes: item.total_bytes,
          log_id: log?.id || null,
        })
      }

      for (const error of errors) {
        results.push({
          ok: false,
          webcam_access_id: access.id,
          limit_id: limit?.id || null,
          has_limit_config: !!limit,
          interface_name: error.interface_name,
          error: error.error,
        })
      }
    } catch (e) {
      results.push({
        ok: false,
        webcam_access_id: access.id,
        limit_id: limit?.id || null,
        has_limit_config: !!limit,
        error: e?.message || String(e),
      })
    }
  }

  return results
}

app.all('/v1/mikrotik/traffic/read', async (req, res) => {
  try {
    const body = req.body || {}
    const hasSingleInterface = !!body.interfaceName
    const hasMultipleInterfaces =
      Array.isArray(body.interfaces) ||
      Array.isArray(body.interfaceNames) ||
      (typeof body.interfaces === 'string' && body.interfaces.trim()) ||
      (typeof body.interfaceNames === 'string' && body.interfaceNames.trim())

    if (body.ip && body.user && body.pass && (hasSingleInterface || hasMultipleInterfaces)) {
      const {traffic, errors} = await readMikrotikTrafficInterfaces(body)
      const logs = []

      if (body.webcamAccessId) {
        const access = {id: String(body.webcamAccessId)}
        const limit = body.limitId ? {id: String(body.limitId)} : null

        for (const item of traffic) {
          const log = await insertTrafficLog({access, limit, traffic: item})
          logs.push({
            interface_name: item.interface_name,
            log_id: log?.id || null,
          })
        }
      }

      if (hasSingleInterface && !hasMultipleInterfaces) {
        return res.json({
          ok: true,
          mode: body.webcamAccessId ? 'single_read_and_log' : 'single_read',
          ...traffic[0],
          log_id: logs[0]?.log_id || null,
          errors,
        })
      }

      return res.json({
        ok: true,
        mode: body.webcamAccessId ? 'multi_read_and_log' : 'multi_read',
        total: traffic.length + errors.length,
        success: traffic.length,
        failed: errors.length,
        interfaces: traffic,
        logs,
        errors,
      })
    }

    const results = await collectMikrotikTraffic()

    return res.json({
      ok: true,
      mode: 'collect_and_log',
      total: results.length,
      success: results.filter(r => r.ok && !r.skipped).length,
      skipped: results.filter(r => r.skipped).length,
      failed: results.filter(r => !r.ok).length,
      results,
    })
  } catch (e) {
    return res.status(500).json({
      ok: false,
      error: 'mikrotik_traffic_error',
      message: e?.message || String(e),
    })
  }
})

app.post('/v1/mikrotik/reboot', async (req, res) => {
  try {
    const {ip, user, pass} = req.body || {}

    if (!ip || !user || !pass) {
      return res.status(400).json({
        ok: false,
        error: 'bad_request',
        message: 'ip,user,pass obbligatori',
      })
    }

    const protocol = process.env.MIKROTIK_REST_PROTOCOL || 'http'
    const port = Number(process.env.MIKROTIK_REST_PORT || 80)
    const base = normalizeBaseUrl(`${protocol}://${ip}`, port)

    /*
     * Prima verifichiamo che il MikroTik sia realmente raggiungibile
     * e che le credenziali REST siano valide.
     *
     * Questo ci permette poi di considerare normale la perdita della
     * connessione durante il comando di reboot.
     */
    const check = await fetchWithBasicOrDigest(`${base}/rest/system/resource`, {
      method: 'GET',
      user: String(user),
      pass: String(pass),
      timeoutMs: 4000,
      headers: {
        Accept: 'application/json',
      },
    })

    if (!check.ok) {
      const text = await check.text().catch(() => '')

      return res.status(502).json({
        ok: false,
        error: 'mikrotik_unreachable',
        status: check.status,
        detail: text.slice(0, 300),
      })
    }

    /*
     * Il reboot può interrompere la connessione prima che RouterOS
     * restituisca la risposta HTTP.
     */
    try {
      const reboot = await fetchWithBasicOrDigest(`${base}/rest/system/reboot`, {
        method: 'POST',
        user: String(user),
        pass: String(pass),
        timeoutMs: 3000,
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json',
        },
        body: '{}',
      })

      if (!reboot.ok) {
        const text = await reboot.text().catch(() => '')

        return res.status(502).json({
          ok: false,
          error: 'mikrotik_reboot_failed',
          status: reboot.status,
          detail: text.slice(0, 300),
        })
      }

      return res.json({
        ok: true,
        message: 'Comando di riavvio MikroTik inviato',
        confirmed: true,
      })
    } catch (e) {
      /*
       * Il router era raggiungibile immediatamente prima.
       * Durante il reboot è normale che chiuda la connessione REST
       * senza inviare una risposta HTTP completa.
       */
      const msg = String(e?.message || e).toLowerCase()

      if (
        msg.includes('timeout') ||
        msg.includes('abort') ||
        msg.includes('socket') ||
        msg.includes('econnreset')
      ) {
        return res.status(202).json({
          ok: true,
          message: 'Comando di riavvio MikroTik inviato',
          confirmed: false,
          connection_closed: true,
        })
      }

      throw e
    }
  } catch (e) {
    return res.status(500).json({
      ok: false,
      error: 'mikrotik_reboot_error',
      message: e?.message || String(e),
    })
  }
})

/* ────────────────────────────────────────────── */
process.on('SIGTERM', () => {
  console.log('[PROC] SIGTERM received - shutting down')
})

process.on('SIGINT', () => {
  console.log('[PROC] SIGINT received - shutting down')
})

process.on('uncaughtException', err => {
  console.log('[PROC] uncaughtException', err)
})

process.on('unhandledRejection', err => {
  console.log('[PROC] unhandledRejection', err)
})

const port = process.env.PORT || 3000
app.listen(port, () => {
  console.log('webcamgo-control-api listening on', port)
})
