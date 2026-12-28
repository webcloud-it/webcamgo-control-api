'use strict'

const {execFile, spawn} = require('node:child_process')
const {BlockList, isIP} = require('node:net')
const sharp = require('sharp')

function probeError(message, status = 400) {
  return Object.assign(new Error(message), {status})
}

function allowedAddresses(value) {
  const list = new BlockList()
  for (const entry of (value || '').split(',').map(s => s.trim()).filter(Boolean)) {
    const [address, prefix, extra] = entry.split('/')
    if (isIP(address) !== 4 || extra !== undefined || !/^\d{1,2}$/.test(prefix) || +prefix < 8 || +prefix > 32) {
      throw new Error('Invalid replacement probe IPv4 CIDR')
    }
    list.addSubnet(address, +prefix, 'ipv4')
  }
  return address => isIP(address) === 4 && list.check(address, 'ipv4')
}

function onvifCall(camera, method, ...args) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('ONVIF timeout')), 8000)
    camera[method](...args, (error, data) => {
      clearTimeout(timeout)
      if (error) reject(error)
      else resolve(data)
    })
  })
}

function addressPath(value, protocols) {
  const url = new URL(value)
  if (!protocols.includes(url.protocol)) throw new Error('Unexpected camera protocol')
  return url.pathname + url.search
}

function cameraUrl(protocol, host, port, path, user, pass) {
  if (typeof path !== 'string' || (path && !path.startsWith('/')) || /[\s\\]/.test(path)) {
    throw probeError('Percorso della webcam non valido')
  }
  const url = new URL(`${protocol}://${host}:${port}${path || '/'}`)
  if (user) {
    url.username = user
    url.password = pass
  }
  return url
}

async function readImage(response, publication = false) {
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    if (publication) throw probeError(`Fotogramma Eastwind rifiutato (HTTP ${response.status}). Controlla il comando getSnapshot del modello.`, 422)
    throw new Error('Snapshot not available')
  }
  const reader = response.body.getReader()
  const chunks = []
  let length = 0
  try {
    for (;;) {
      const {done, value} = await reader.read()
      if (done) break
      length += value.length
      if (length > (publication ? 16 : 5) * 1024 * 1024) throw new Error('Snapshot exceeds maximum size')
      chunks.push(value)
    }
  } finally {
    await reader.cancel().catch(() => {})
  }
  const data = Buffer.concat(chunks)
  const image = sharp(data, {limitInputPixels: 16_000_000})
  if (publication) {
    if (length < 10000 || (await image.metadata()).format !== 'jpeg') throw new Error('Invalid Eastwind JPEG')
    await image.stats()
    return data
  }
  return image
    .resize({width: 1280, withoutEnlargement: true}).jpeg().toBuffer()
}

function readRtspClip(executable, url, signal) {
  return new Promise((resolve, reject) => {
    const process = spawn(executable, [
      '-nostdin', '-hide_banner', '-loglevel', 'error', '-protocol_whitelist', 'tcp,rtsp',
      '-rtsp_transport', 'tcp', '-i', url.toString(), '-map', '0:v:0', '-an', '-t', '4',
      '-vf', 'scale=w=min(854\\,iw):h=-2', '-pix_fmt', 'yuv420p',
      '-c:v', 'libx264', '-preset', 'ultrafast',
      '-movflags', 'frag_keyframe+empty_moov+default_base_moof', '-f', 'mp4', 'pipe:1',
    ], {windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], signal})
    const chunks = []
    let length = 0
    const timer = setTimeout(() => process.kill(), 15000)
    process.stdout.on('data', chunk => {
      length += chunk.length
      if (length > 8 * 1024 * 1024) process.kill()
      else chunks.push(chunk)
    })
    process.on('error', () => {
      clearTimeout(timer)
      reject(new Error('RTSP preview unavailable'))
    })
    process.on('close', code => {
      clearTimeout(timer)
      const result = Buffer.concat(chunks)
      if (code === 0 && result.includes(Buffer.from('mdat'))) resolve(result)
      else reject(new Error('No decodable RTSP video'))
    })
  })
}

function pingVpn(address, signal) {
  const args = process.platform === 'win32'
    ? ['-n', '1', '-w', '3000', address]
    : ['-n', '-c', '1', '-W', '3', address]
  return new Promise(resolve => {
    execFile('ping', args, {timeout: 4000, signal, windowsHide: true}, error => resolve(!error))
  })
}

function makeProbes({
  connect, tcpPing, fetchCamera, ffmpeg = 'ffmpeg', authorized, vpnAddresses, routerPort = 80,
  vpnPing = pingVpn,
}) {
  function validate(connection) {
    if (!connection || !authorized(connection.host)
      || !Number.isInteger(connection.http_port) || connection.http_port < 1 || connection.http_port > 65535
      || !Number.isInteger(connection.rtsp_port) || connection.rtsp_port < 1 || connection.rtsp_port > 65535
      || typeof connection.user !== 'string' || !connection.user.trim()
      || typeof connection.vpn !== 'boolean'
      || (connection.vpn && (!authorized(connection.mikrotik_vpn_ip) || !vpnAddresses(connection.mikrotik_vpn_ip)))
    ) throw probeError('Verificare indirizzi, porte e reti autorizzate per il collaudo')
    return connection
  }

  async function inspect(connection, password) {
    validate(connection)
    const camera = await connect({
      ip: connection.host, port: connection.http_port, user: connection.user, pass: password,
    })
    const info = await onvifCall(camera, 'getDeviceInformation')
    if (!info?.serialNumber?.trim() || !info?.model?.trim()) throw new Error('Incomplete ONVIF identity')
    const profiles = await onvifCall(camera, 'getProfiles')
    const best = (profiles || []).filter(p => p.$?.token).sort((a, b) =>
      (Number(b.videoEncoderConfiguration?.resolution?.width) || 0) -
      (Number(a.videoEncoderConfiguration?.resolution?.width) || 0)
    )[0]
    if (!best) throw new Error('Camera profile not available')
    const profileToken = best.$.token
    const [stream, snapshot, services] = await Promise.allSettled([
      onvifCall(camera, 'getStreamUri', {profileToken, protocol: 'RTSP'}),
      onvifCall(camera, 'getSnapshotUri', {profileToken}),
      onvifCall(camera, 'getServices', false),
    ])
    const device = services.status === 'fulfilled' && services.value?.find?.(
      service => String(service.namespace || '').includes('/device/')
    )
    const encoder = best.videoEncoderConfiguration
    const number = value => Number(value) > 0 && Number.isFinite(Number(value)) ? Number(value) : null
    return {
      serial_number: info.serialNumber.trim(),
      model_number: info.model.trim(),
      manufacturer: info.manufacturer?.trim() || null,
      firmware_version: info.firmwareVersion?.trim() || null,
      onvif_version: device?.version?.major != null ? `${device.version.major}.${device.version.minor}` : null,
      video_profile: encoder ? {
        codec: typeof encoder.encoding === 'string' ? encoder.encoding.slice(0, 20) : null,
        width: number(encoder.resolution?.width), height: number(encoder.resolution?.height),
        fps: number(encoder.rateControl?.frameRateLimit), bitrate: number(encoder.rateControl?.bitrateLimit),
      } : null,
      rtsp_path: stream.status === 'fulfilled' && stream.value?.uri
        ? addressPath(stream.value.uri, ['rtsp:']) : null,
      snapshot_path: snapshot.status === 'fulfilled' && (snapshot.value?.uri || snapshot.value?.Uri)
        ? addressPath(snapshot.value.uri || snapshot.value.Uri, ['http:', 'https:']) : null,
    }
  }

  async function snapshot(connection, password, path, signal) {
    if (!path) throw new Error('Missing ONVIF snapshot path')
    return readImage(await fetchCamera(cameraUrl('http', connection.host, connection.http_port, path), {
      user: connection.user, pass: password, redirect: 'error',
      requestSignal: signal ? AbortSignal.any([signal, AbortSignal.timeout(8000)]) : AbortSignal.timeout(8000),
    }))
  }

  async function publicationSnapshot(connection, password, rule, signal) {
    validate(connection)
    // Only the path comes from the catalogue. Never send credentials to a
    // different origin, follow a redirect or fall back to ONVIF on failure.
    const prefix = 'http://{{host}}:{{httpPort}}'
    const path = rule?.url_template?.startsWith(prefix) && rule.url_template.slice(prefix.length)
    if (!path || !/^\/(?!\/)[^{}#\\\s]*$/.test(path) || !['digest','basic'].includes(rule.auth)) {
      throw probeError('Comando getSnapshot assente o non supportato per il modello e il firmware selezionati.', 422)
    }
    const url = cameraUrl('http', connection.host, connection.http_port, path)
    try {
      const requestSignal = AbortSignal.any([signal, AbortSignal.timeout(10000)])
      const response = rule.auth === 'digest'
        ? await fetchCamera(url, {user: connection.user, pass: password, digestOnly: true, requestSignal, redirect: 'error'})
        : await fetch(url, {headers: {Authorization: 'Basic ' + Buffer.from(connection.user + ':' + password).toString('base64')},
          signal: requestSignal, redirect: 'error'})
      return await readImage(response, true)
    } catch (error) {
      if (error.status === 422) throw error
      throw probeError('Eastwind non ha ottenuto un JPEG valido. Controlla il comando getSnapshot e la connessione.', 422)
    }
  }

  function video(connection, password, signal) {
    return readRtspClip(ffmpeg, cameraUrl(
      'rtsp', connection.host, connection.rtsp_port, connection.url_rtsp, connection.user, password
    ), signal)
  }

  async function testRouterRest(connection, routerPassword, signal) {
    if (!routerPassword) return false
    const address = connection.mikrotik_vpn_ip
    try {
      const response = await fetchCamera(cameraUrl('http', address, routerPort, '/rest/system/identity'), {
        user: connection.mikrotik_user, pass: routerPassword, redirect: 'error', timeoutMs: 5000,
        requestSignal: signal,
      })
      if (!response.ok) {
        await response.body?.cancel()
        return false
      }
      const identity = await response.json()
      return typeof identity?.name === 'string' && !!identity.name.trim()
    } catch {
      return false
    }
  }

  async function testRouter(connection, routerPassword, signal) {
    if (!connection.vpn) return {}
    const [vpn, mikrotik] = await Promise.all([
      vpnPing(connection.mikrotik_vpn_ip, signal).catch(() => false),
      testRouterRest(connection, routerPassword, signal),
    ])
    return {vpn, mikrotik}
  }

  async function network(connection, routerPassword, signal) {
    validate(connection)
    const [connectivity, router] = await Promise.all([
      tcpPing(connection.host, connection.http_port, 4000).catch(() => false),
      testRouter(connection, routerPassword, signal),
    ])
    return {connectivity, ...router}
  }

  async function verify(connection, password, routerPassword, signal) {
    validate(connection)
    const [connectivity, identity, router] = await Promise.all([
      tcpPing(connection.host, connection.http_port, 4000).catch(() => false),
      inspect(connection, password).catch(() => null),
      testRouter(connection, routerPassword, signal),
    ])
    if (!identity) return {serial: 'UNVERIFIED', checks: {connectivity, onvif: false, rtsp: false, snapshot: false, ...router}}
    const results = await Promise.allSettled([
      video(connection, password, signal), snapshot(connection, password, identity.snapshot_path, signal),
    ])
    return {serial: identity.serial_number, checks: {
      connectivity, onvif: true, rtsp: results[0].status === 'fulfilled',
      snapshot: results[1].status === 'fulfilled', ...router,
    }}
  }

  async function preview(connection, password, serial, kind, signal) {
    const identity = await inspect(connection, password)
    if (identity.serial_number.toUpperCase() !== serial) throw probeError('Seriale diverso dall’istanza di collaudo', 409)
    if (kind === 'snapshot') return snapshot(connection, password, identity.snapshot_path, signal)
    return video(connection, password, signal)
  }

  return {validate, inspect, verify, preview, snapshot, publicationSnapshot, network}
}

module.exports = {allowedAddresses, makeProbes, probeError, readRtspClip}
