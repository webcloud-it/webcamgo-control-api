'use strict'

const {spawn} = require('node:child_process')
const sharp = require('sharp')

const webcamgoLiveOrigin = 'https://live.webcamgo.com'
const webcamgoMediaOrigin = 'https://s1.cloud.webcamgo.com'

function serviceBase(value) {
  const url = new URL(value)
  const local = url.hostname === '127.0.0.1' || url.hostname === 'localhost'
  if ((!local && url.protocol !== 'https:') || (local && !/^https?:$/.test(url.protocol))
    || url.username || url.password || url.search || url.hash) {
    throw new Error('Invalid replacement media service origin')
  }
  if (!url.pathname.endsWith('/')) url.pathname += '/'
  return url
}

function resourceUrl(value, base) {
  const url = new URL(value, base)
  if (url.username || url.password || url.hash) throw new Error('Unexpected media origin')
  return url
}

function variantUrl(value, master, slug) {
  const url = resourceUrl(value, master)
  if (url.origin === master.origin) return url
  const name = slug && encodeURIComponent(slug)
  if (name && master.origin === webcamgoLiveOrigin && master.pathname === `/${name}/playlist.m3u8`
    && url.origin === webcamgoMediaOrigin && url.pathname === `/webcam/${name}/video.m3u8`) return url
  throw new Error('Unexpected media origin')
}

function trackUrl(value, playlist, slug, initialization = false) {
  const url = resourceUrl(value, playlist)
  if (url.origin !== playlist.origin) throw new Error('Unexpected media origin')
  if (playlist.origin === webcamgoMediaOrigin) {
    const directory = slug && `/webcam/${encodeURIComponent(slug)}/`
    const name = directory && url.pathname.startsWith(directory) && url.pathname.slice(directory.length)
    if (!name || (initialization ? name !== 'video.fmp4' : !/^v_\d+_\d+_\d+\.fmp4$/.test(name))) {
      throw new Error('Unexpected WebcamGo media path')
    }
  }
  return url
}

async function mediaBytes(response, maximum) {
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    throw new Error('Media resource unavailable')
  }
  const reader = response.body.getReader()
  const chunks = []
  let length = 0
  try {
    for (;;) {
      const {value, done} = await reader.read()
      if (done) return Buffer.concat(chunks)
      length += value.length
      if (length > maximum) throw new Error('Media resource exceeds maximum size')
      chunks.push(value)
    }
  } finally { await reader.cancel().catch(() => {}) }
}

function parsePlaylist(body, url, onlyVariant = false, slug) {
  const lines = body.trim().split(/\r?\n/).map(line => line.trim())
  if (lines[0] !== '#EXTM3U') throw new Error('Invalid HLS playlist')
  const variants = lines.flatMap((line, index) => line.startsWith('#EXT-X-STREAM-INF:')
    ? [lines[index + 1]].filter(uri => uri && !uri.startsWith('#')) : [])
  if (variants.length) {
    if (onlyVariant) throw new Error('Nested HLS variants are unavailable')
    return {variant: variantUrl(variants[0], url, slug)}
  }
  const header = lines.find(line => line.startsWith('#EXT-X-MEDIA-SEQUENCE:'))
  const firstSequence = header ? Number(header.split(':')[1]) : 0
  if (!Number.isSafeInteger(firstSequence) || firstSequence < 0 || lines.includes('#EXT-X-ENDLIST')) {
    throw new Error('Playlist is not live')
  }
  let currentMap
  let pendingDuration = false
  const segments = []
  for (const line of lines) {
    if (line.startsWith('#EXT-X-MAP:')) {
      const uri = /\bURI="([^"]+)"/.exec(line)?.[1]
      currentMap = uri ? trackUrl(uri, url, slug, true) : undefined
    } else if (line.startsWith('#EXTINF:')) {
      pendingDuration = true
    } else if (pendingDuration && line && !line.startsWith('#')) {
      const segment = trackUrl(line, url, slug)
      segments.push({sequence: firstSequence + segments.length, url: segment, map: currentMap})
      pendingDuration = false
    }
  }
  if (!segments.length) throw new Error('No live HLS segments')
  const last = segments[segments.length - 1]
  return {last, cursor: {sequence: last.sequence, path: last.url.pathname + last.url.search}}
}

function decodeFrame(executable, source) {
  return new Promise((resolve, reject) => {
    const process = spawn(executable, [
      '-nostdin', '-hide_banner', '-loglevel', 'error', '-protocol_whitelist', 'pipe',
      '-i', 'pipe:0', '-map', '0:v:0', '-frames:v', '1',
      '-vf', 'scale=320:-2', '-c:v', 'mjpeg', '-f', 'image2pipe', 'pipe:1',
    ], {windowsHide: true, stdio: ['pipe', 'pipe', 'ignore']})
    const chunks = []
    let length = 0
    const timer = setTimeout(() => process.kill(), 8000)
    process.stdin.on('error', () => {})
    process.stdin.end(source)
    process.stdout.on('data', chunk => {
      length += chunk.length
      if (length > 1024 * 1024) process.kill()
      else chunks.push(chunk)
    })
    process.on('error', () => {
      clearTimeout(timer)
      reject(new Error('HLS decoder unavailable'))
    })
    process.on('close', code => {
      clearTimeout(timer)
      const data = Buffer.concat(chunks)
      if (code === 0 && data[0] === 255 && data[1] === 216) resolve()
      else reject(new Error('No decodable video in the live HLS segment'))
    })
  })
}

function makeLiveMedia({streamBase, snapshotBase, ffmpeg = 'ffmpeg', fetchImpl = fetch, renderPrivateSnapshot}) {
  const streams = serviceBase(streamBase)
  const snapshots = serviceBase(snapshotBase)

  function get(url, bypassCache = false) {
    const request = new URL(url.toString())
    if (bypassCache) request.searchParams.set('_cutover', String(Date.now()))
    return fetchImpl(request, {redirect: 'error', signal: AbortSignal.timeout(7000),
      headers: {'Cache-Control': 'no-cache', Pragma: 'no-cache'}})
  }

  async function playlist(slug) {
    const url = new URL(`${encodeURIComponent(slug)}/playlist.m3u8`, streams)
    const first = parsePlaylist((await mediaBytes(await get(url, true), 128 * 1024)).toString(), url, false, slug)
    if (!first.variant) return first
    return parsePlaylist(
      (await mediaBytes(await get(first.variant, true), 128 * 1024)).toString(), first.variant, true, slug
    )
  }

  async function stream(slug, baseline) {
    const {cursor, last} = await playlist(slug)
    if (!baseline || cursor.sequence <= baseline.sequence || cursor.path === baseline.path) {
      return {ready: false, cursor: !baseline || cursor.sequence < baseline.sequence ? cursor : baseline}
    }
    const segment = await mediaBytes(await get(last.url), 12 * 1024 * 1024)
    const source = last.map
      ? Buffer.concat([await mediaBytes(await get(last.map), 2 * 1024 * 1024), segment])
      : segment
    await decodeFrame(ffmpeg, source)
    return {ready: true, cursor}
  }

  async function snapshot({slug, enabled, since, access, serial}) {
    if (!enabled) {
      await sharp(await renderPrivateSnapshot({slug, access, serial}), {limitInputPixels: 16_000_000})
        .stats()
      return 'private_disabled'
    }
    const url = new URL(`${encodeURIComponent(slug)}.jpg`, snapshots)
    const failure = code => Object.assign(new Error(code), {snapshotCode: code})
    const response = await get(url, true).catch(() => { throw failure('snapshot_unavailable') })
    if (!response.ok) {
      await response.body?.cancel()
      throw failure('snapshot_unavailable')
    }
    const modified = Date.parse(response.headers.get('last-modified') || '')
    if (!Number.isFinite(modified) || modified <= new Date(since).getTime()) {
      await response.body?.cancel()
      throw failure(Number.isFinite(modified) ? 'snapshot_not_fresh' : 'snapshot_no_timestamp')
    }
    try {
      const data = await mediaBytes(response, 8 * 1024 * 1024)
      await sharp(data, {limitInputPixels: 16_000_000}).stats()
    } catch { throw failure('snapshot_invalid') }
    return 'public'
  }

  return {stream, snapshot}
}

module.exports = {makeLiveMedia, parsePlaylist}
