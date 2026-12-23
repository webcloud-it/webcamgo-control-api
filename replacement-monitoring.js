'use strict'

const {createHash} = require('node:crypto')
const {probeError} = require('./replacement-probes')

const sources = `SELECT t.id, t.slug, t.revision,
    CASE p.phase WHEN 'site' THEN t.target ELSE t.lab END AS lab, p.phase,
    t.hardware->>'serial_number' AS serial,
    a.password, a.router_password, a.version, e.height, e.fps, e.bitrate,
    webcam_replacement.encoder_hosts(o.webcam_id) AS encoders
  FROM webcam_replacement.test_instances t
  JOIN webcam_replacement.operations o ON o.id = t.id
  JOIN LATERAL (
    SELECT phase, serial, checks FROM webcam_replacement.probes
    WHERE instance_id = t.id AND revision = t.revision AND (
      phase = 'lab' OR (phase = 'site' AND checked_at > now() - interval '30 minutes'))
      AND checks @> '{"connectivity":true,"onvif":true,"rtsp":true,"snapshot":true}'::jsonb
      AND (NOT coalesce((CASE phase WHEN 'site' THEN t.target ELSE t.lab END->>'vpn')::boolean, false)
        OR checks @> '{"vpn":true,"mikrotik":true}'::jsonb)
    ORDER BY (phase = 'site') DESC LIMIT 1
  ) p ON true
  JOIN LATERAL webcam_replacement.staged_access(t.id) a ON nullif(a.password, '') IS NOT NULL
  LEFT JOIN public.encoding_params e ON e.id = coalesce(
    (t.profiles->>'encoding_params_id')::uuid, (o.original->>'encoding_params_id')::uuid)
  WHERE o.state = 'preparing' AND t.lab IS NOT NULL AND p.serial = t.hardware->>'serial_number'
  ORDER BY (p.phase = 'site') DESC, o.created_at, t.id LIMIT 2`

const assets = /^(index\.m3u8|init\.mp4|segment-\d{10}\.m4s|snapshot\.jpg)$/

function createReplacementMonitoring({db, encoders, probes, checkRoute = () => {}, readTraffic, routerPort, shared = false, now = Date.now}) {
  const live = new Map()
  let running = false

  async function stop(id) {
    const state = live.get(id)
    if (!state) return
    live.delete(id)
    const response = await encoders.privateRequest(state.host, id, {method: 'DELETE'}).catch(() => undefined)
    await response?.body?.cancel()
  }

  async function sample(row, state, time) {
    const {lab, password, router_password: routerPassword} = row
    const signal = AbortSignal.timeout(14000)
    const identity = await probes.inspect(lab, password).catch(() => null)
    if (identity?.serial_number.toUpperCase() !== row.serial.trim().toUpperCase()) {
      if (state.host) await stop(row.id)
      return {snapshot: false, onvif: false, ...await probes.network(lab, routerPassword, signal)}
    }
    state.onvif = {firmware: identity.firmware_version, version: identity.onvif_version, video: identity.video_profile}
    const [image, network, traffic] = await Promise.all([
      probes.snapshot(lab, password, identity.snapshot_path, signal).catch(() => null),
      probes.network(lab, routerPassword, signal),
      (lab.vpn && routerPassword && readTraffic ? readTraffic({
        ip: lab.mikrotik_vpn_ip, port: routerPort, user: lab.mikrotik_user, pass: routerPassword,
      }).then(result => result.traffic.map(item => ({
        interface: item.interface_name, rx_bytes: String(item.rx_bytes), tx_bytes: String(item.tx_bytes),
      }))).catch(() => []) : []),
    ])
    state.traffic = traffic
    if (image) { state.image = image; state.imageAt = time }
    return {...network, onvif: true, snapshot: Boolean(image)}
  }

  async function reconcile() {
    if (running) return
    running = true
    try {
      const {rows} = await db.query(sources)
      const ids = new Set(rows.map(row => row.id))
      await Promise.all([...live.keys()].filter(id => !ids.has(id)).map(stop))
      await Promise.all(rows.map(async row => {
        const {id, lab, revision} = row
        const phase = row.phase || 'lab'
        const host = encoders.privateHost(row.encoders || [])
        if (!host) return
        try { checkRoute(lab, phase); probes.validate(lab) }
        catch { await stop(id); return }
        const time = now()
        const encoding = {height: row.height ?? 720, fps: row.fps ?? 15, bitrate: row.bitrate ?? 1600}
        const generation = createHash('sha256').update(JSON.stringify([id, revision, row.version, host, encoding, phase])).digest('hex')
        const previous = live.get(id)
        if (previous && previous.generation !== generation) await stop(id)
        const state = live.get(id) || {host, generation, encoding, ready: false, revision, phase, sampledAt: 0, traffic: []}
        const due = !state.sampledAt || time - state.sampledAt >= 60000
        const checks = due ? await sample(row, state, time) : null
        if (checks?.onvif === false) {
          await record(id, revision, time, {...checks, stream: false}, [])
          return
        }
        const {host: cameraHost, user, rtsp_port, url_rtsp} = lab
        try {
          const response = await encoders.privateRequest(host, id, {method: 'PUT', body: {
            generation, access: {host: cameraHost, user, password: row.password, rtsp_port, url_rtsp}, encoding,
          }})
          if (response.ok) state.ready = (await response.json()).ready === true
          else { await response.body?.cancel(); state.ready = false }
        } catch { state.ready = false }
        live.set(id, state)
        if (checks) {
          state.latest = {sampled_at: new Date(time), checks: {...checks, stream: state.ready}, traffic: state.traffic}
          await record(id, revision, time, {...checks, stream: state.ready}, state.traffic)
          state.sampledAt = time
        }
      }))
    } finally { running = false }
  }

  async function candidates() {
    const {rows} = await db.query(sources)
    return rows.map(({id, slug, revision, lab}) => ({id, slug, revision, lab}))
  }

  async function trafficAccesses() {
    const {rows} = await db.query(sources)
    return rows.filter(({lab, router_password}) => lab.vpn && lab.mikrotik_vpn_ip && lab.mikrotik_user && router_password)
      .filter(({lab, phase}) => {
        try { checkRoute(lab, phase || 'lab'); probes.validate(lab); return true }
        catch { return false }
      })
      .map(({id, lab, router_password}) => ({
        id, mikrotik_vpn_ip: lab.mikrotik_vpn_ip, mikrotik_user: lab.mikrotik_user,
        mikrotik_password: router_password, mikrotik_rest_port: routerPort,
      }))
  }

  function record(id, revision, time, checks, traffic) {
    if (shared) return
    return db.query('SELECT webcam_replacement.record_monitor_sample($1::uuid,$2::integer,$3::timestamptz,$4::jsonb,$5::jsonb)',
      [id, revision, new Date(time), checks, JSON.stringify(traffic)])
  }

  async function status(row) {
    const state = live.get(row.id)
    const {rows} = await db.query(`SELECT sampled_at, checks, traffic FROM webcam_replacement.monitor_samples
      WHERE instance_id = $1::uuid AND revision = $2::integer
        AND sampled_at >= now() - interval '24 hours' ORDER BY sampled_at DESC LIMIT 1500`, [row.id, row.revision])
    const latest = state?.latest || rows[0] || null
    let interruptions = 0
    for (let index = 1; index < rows.length; index++) {
      if (rows[index].checks.stream && !rows[index - 1].checks.stream) interruptions++
    }
    return {
      ready: row.state === 'preparing' && Boolean(state?.ready), snapshot_at: state?.imageAt ? new Date(state.imageAt) : null,
      encoding: state?.encoding || null, onvif: state?.onvif || null, latest, samples: rows.length, interruptions,
      stream_uptime: rows.length ? rows.filter(sample => sample.checks.stream).length / rows.length : null,
      snapshot_uptime: rows.length ? rows.filter(sample => sample.checks.snapshot).length / rows.length : null,
    }
  }

  function siteReady(row) {
    const state = live.get(row.id)
    return row.state === 'preparing' && state?.revision === row.revision && state.phase === 'site' && state.ready
  }

  async function media(row, file, site = false) {
    const state = live.get(row.id)
    if (!assets.test(file) || !state || state.revision !== row.revision || row.state !== 'preparing') {
      throw probeError('Media privato non disponibile', 404)
    }
    if (site && !siteReady(row)) throw probeError('Live sul posto non ancora disponibile', 404)
    if (file === 'snapshot.jpg') {
      if (!state.image) throw probeError('Fotogramma di collaudo non ancora disponibile', 404)
      return {type: 'image/jpeg', data: state.image, modified: new Date(state.imageAt)}
    }
    if (!state.ready) throw probeError('Encoder privato in attesa di un segmento', 404)
    const response = await encoders.privateRequest(state.host, row.id, {file})
    if (!response.ok || !(Number(response.headers.get('content-length')) > 0)
      || Number(response.headers.get('content-length')) > 12 * 1024 * 1024) {
      await response.body?.cancel()
      throw probeError('Segmento privato non disponibile', 404)
    }
    const data = Buffer.from(await response.arrayBuffer())
    if (file === 'index.m3u8') {
      const lines = data.toString('utf8').trim().split(/\r?\n/)
      const segment = /^segment-\d{10}\.m4s$/
      if (lines[0] !== '#EXTM3U' || !lines.some(line => segment.test(line))
        || lines.some(line => line && !segment.test(line) && !/^#EXT(?:M3U|INF:|\-X-(?:VERSION:|TARGETDURATION:|MEDIA-SEQUENCE:|DISCONTINUITY$|INDEPENDENT-SEGMENTS$|MAP:URI="init\.mp4"$))/.test(line))) {
        throw probeError('Playlist privata non valida', 502)
      }
    }
    return {type: file === 'index.m3u8' ? 'application/vnd.apple.mpegurl' : 'video/mp4', data}
  }

  return {reconcile, candidates, trafficAccesses, status, siteReady, media, stop}
}

module.exports = {createReplacementMonitoring}
