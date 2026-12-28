'use strict'

const {createHash, randomUUID} = require('node:crypto')
const {probeError} = require('./replacement-probes')

const activePhases = ['encoder', 'media', 'restore_encoder', 'restore_media']

function sourceRevision(access) {
  const {host, rtsp_port, user, password, url_rtsp} = access
  return createHash('sha256')
    .update(JSON.stringify([host, rtsp_port, user, password, url_rtsp].map(value => String(value ?? ''))))
    .digest('hex')
}

function encoderClients(addresses, token, fetchImpl = fetch) {
  if (typeof token !== 'string' || token.length < 32) throw new Error('Invalid internal Westlake token')
  const urls = new Map(Object.entries(addresses).map(([hostname, address]) => {
    const url = new URL(address)
    if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.search || url.hash
      || (url.pathname !== '/' && url.pathname !== '')) {
      throw new Error('Invalid internal Westlake endpoint')
    }
    return [hostname, url.origin]
  }))
  async function request(hostname, webcamId, action, body) {
    const base = urls.get(hostname)
    if (!base) throw new Error('Westlake encoder is not configured')
    const response = await fetchImpl(`${base}/v1/streams/${webcamId}/${action}`, {
      method: body ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(8500),
      headers: {Authorization: `Bearer ${token}`, ...(body ? {'Content-Type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
    })
    if (!response.ok) {
      await response.body?.cancel()
      throw new Error('Westlake encoder is unavailable')
    }
    const result = await response.json()
    if (typeof result.ready !== 'boolean' || typeof result.scheduled !== 'boolean') {
      throw new Error('Invalid Westlake response')
    }
    return result
  }
  async function privateRequest(hostname, id, {method = 'GET', file, body} = {}) {
    const base = urls.get(hostname)
    if (!base || !/^[a-f0-9-]{36}$/.test(id) || (file && !/^(index\.m3u8|init\.mp4|segment-\d{10}\.m4s)$/.test(file))) {
      throw new Error('Invalid private encoder request')
    }
    return fetchImpl(`${base}/v1/test-streams/${id}${file ? '/' + file : ''}`, {
      method, redirect: 'error', signal: AbortSignal.timeout(8500),
      headers: {Authorization: `Bearer ${token}`, ...(body ? {'Content-Type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
    })
  }
  return {
    status: (host, webcam) => request(host, webcam, 'status'),
    reload: (host, webcam, body) => request(host, webcam, 'reload', body),
    privateRequest,
    privateHost: assigned => assigned.find(host => urls.has(host)) || (urls.size === 1 ? urls.keys().next().value : null),
  }
}

function createCutovers({db, encoders, media, timeoutMs = 180000, snapshotTimeoutMs = 420000, now = Date.now}) {
  async function withLock(id, work, busy = null) {
    const token = randomUUID()
    const {rows: [lease]} = await db.query(
      'SELECT * FROM webcam_replacement.claim_cutover($1::uuid, $2::uuid)', [id, token]
    )
    if (!lease) throw probeError('Sostituzione non trovata', 404)
    if (!lease.locked) {
      if (busy === 'throw') throw probeError('È già in corso una verifica per questa webcam', 409)
      return null
    }
    try {
      return await work(token, lease.webcam_id)
    } finally {
      try {
        await db.query('DELETE FROM webcam_replacement.cutover_leases WHERE webcam_id = $1::uuid AND token = $2::uuid',
          [lease.webcam_id, token])
      } catch {
        console.warn('Replacement cutover lease will expire', id)
      }
    }
  }

  async function binding(webcamId) {
    const {rows: [row]} = await db.query(`
      SELECT w.slug, d.enable_snapshot, d.in_use, h.serial_number,
        webcam_replacement.configuration(w.id)->'access' AS access,
        webcam_replacement.encoder_hosts(w.id) AS hosts
      FROM public.webcams2 w
      JOIN public.webcam_details d ON d.id = w.webcam_details_id
      LEFT JOIN public.webcam_hardware h ON h.id = d.webcam_hardware_id
      WHERE w.id = $1::uuid`, [webcamId])
    if (!row?.access || !/^[a-z0-9][a-z0-9_-]*$/i.test(row.slug) || !row.hosts.length
      || row.hosts.some(host => !host)) {
      throw probeError('Cammino pubblico o assegnazione a Westlake incompleta', 409)
    }
    return row
  }

  async function job(id) {
    const {rows: [row]} = await db.query(
      'SELECT * FROM webcam_replacement.cutovers WHERE operation_id = $1::uuid', [id]
    )
    return row
  }

  async function start({id, revision, actor, accessId, accessVersion}) {
    return withLock(id, async (token, webcamId) => {
      if (await job(id)) return
      const original = await binding(webcamId)
      if (!original.in_use) throw probeError('La webcam deve essere in servizio per verificare il flusso pubblico', 409)
      let states
      try { states = await Promise.all(original.hosts.map(host => encoders.status(host, webcamId))) }
      catch { throw probeError('Westlake non è raggiungibile per la webcam selezionata', 409) }
      if (states.some(state => state.scheduled)) {
        throw probeError('Attiva la sostituzione in una fascia in cui lo streaming è previsto', 409)
      }
      const startedAt = new Date(now())
      await db.query(`SELECT webcam_replacement.start_cutover(
        $1::uuid,$2::uuid,$3::integer,$4,$5::uuid,$6,$7,$8::timestamptz,$9::timestamptz)`,
      [id, token, revision, actor, accessId, accessVersion, original.hosts, startedAt, new Date(+startedAt + timeoutMs)])
    }, 'throw')
  }

  async function restoreConfig(token, current, actor, reason) {
    try {
      const restoredAt = new Date(now())
      await db.query('SELECT webcam_replacement.restore_cutover($1::uuid,$2::uuid,$3,$4,$5::timestamptz,$6::timestamptz)',
        [current.operation_id, token, actor, reason, restoredAt, new Date(+restoredAt + timeoutMs)])
    } catch (error) {
      if (!['P0001', 'P0002', '55P03', '40001', '40P01'].includes(error.code)) throw error
      await update(token, current.operation_id, 'restore_blocked', 'configuration_conflict', reason)
    }
  }

  async function reopen(id, revision, startedAt, actor) {
    return withLock(id, token => db.query(
      'SELECT webcam_replacement.reopen_test($1::uuid,$2::uuid,$3::integer,$4::timestamptz,$5)',
      [id, token, revision, startedAt, actor]
    ), 'throw')
  }

  async function rollback(id, actor, startedAt) {
    return withLock(id, async token => {
      const current = await job(id)
      if (!current) throw probeError('La sostituzione non è stata attivata', 409)
      if (!startedAt || new Date(current.started_at).getTime() !== Date.parse(startedAt)) {
        throw probeError('Il tentativo è cambiato. Ricarica la pratica.', 409)
      }
      if (current.phase === 'restored' || current.phase.startsWith('restore_') && current.phase !== 'restore_blocked') return
      await restoreConfig(token, current, actor, 'operator_requested')
    }, 'throw')
  }

  async function update(token, id, phase, detail = null, failure = null) {
    await db.query(`UPDATE webcam_replacement.cutovers SET phase = $2, detail = $3,
      failure = coalesce(failure,$4), updated_at = clock_timestamp(),
      stream_cursor = CASE WHEN $2 IN ('encoder','restore_encoder') THEN NULL ELSE stream_cursor END,
      snapshot_mode = CASE WHEN $2 IN ('encoder','restore_encoder') THEN NULL ELSE snapshot_mode END
      WHERE operation_id = $1::uuid AND webcam_replacement.owns_cutover($1::uuid, $5::uuid)`,
    [id, phase, detail, failure, token])
  }

  async function advance(id) {
    return withLock(id, async (token, webcamId) => {
      const current = await job(id)
      if (!current || !activePhases.includes(current.phase)) return
      const restoring = current.phase.startsWith('restore_')
      if (now() >= new Date(current.deadline).getTime()) {
        if (restoring) return update(token, id, 'restore_blocked', 'reconnect_previous_device')
        return restoreConfig(token, current, current.actor, current.detail || 'live_verification_timeout')
      }
      let live
      try {
        live = await binding(webcamId)
        const expected = restoring ? current.previous_source : current.wanted_source
        if (sourceRevision(live.access) !== expected
          || JSON.stringify(live.hosts) !== JSON.stringify(current.encoder_hosts)) {
          throw new Error('Assigned source changed')
        }
      } catch {
        if (restoring) return update(token, id, 'restore_blocked', 'configuration_conflict')
        return restoreConfig(token, current, current.actor, 'configuration_conflict')
      }

      const expected = restoring ? current.previous_source : current.wanted_source
      let encoderStates
      try {
        encoderStates = await Promise.all(live.hosts.map(host => encoders.reload(host, webcamId, {
          revision: expected, generation: `${id}:${restoring ? 'restore' : 'apply'}`,
        })))
      } catch {
        return update(token, id, restoring ? 'restore_encoder' : 'encoder', 'encoder_unavailable')
      }
      if (encoderStates.some(state => state.scheduled || !state.ready)) {
        const detail = encoderStates.some(state => state.scheduled) ? 'stream_scheduled_off' : 'encoder_waiting_frames'
        return update(token, id, restoring ? 'restore_encoder' : 'encoder', detail)
      }

      const [stream, snapshot] = await Promise.allSettled([
        media.stream(live.slug, current.stream_cursor),
        current.snapshot_mode || media.snapshot({
          slug: live.slug, enabled: live.enable_snapshot, since: restoring ? current.restored_at : current.started_at,
          access: live.access, serial: live.serial_number,
        }),
      ])
      const cursor = stream.status === 'fulfilled' ? stream.value.cursor : current.stream_cursor
      const snapshotMode = snapshot.status === 'fulfilled' ? snapshot.value : null
      const advancing = stream.status === 'fulfilled' && stream.value.ready
      const waiting = snapshotMode ? 'stream_not_advancing'
        : snapshot.reason?.snapshotCode || 'snapshot_unavailable'
      // The public JPEG is periodic. Only a verified HLS stream earns the extra
      // time. Use the original start, never a sliding deadline on each poll.
      const since = restoring ? current.restored_at : current.started_at
      const deadline = advancing && live.enable_snapshot && !snapshotMode
        ? new Date(Math.max(Date.parse(current.deadline), Date.parse(since) + snapshotTimeoutMs))
        : current.deadline
      if (stream.status !== 'fulfilled' || !stream.value.ready || !snapshotMode) {
        await db.query(`UPDATE webcam_replacement.cutovers SET phase = $2, detail = $3, stream_cursor = $4::jsonb,
          snapshot_mode = $5, deadline = $7::timestamptz, updated_at = clock_timestamp()
          WHERE operation_id = $1::uuid AND webcam_replacement.owns_cutover($1::uuid, $6::uuid)`,
        [id, restoring ? 'restore_media' : 'media', waiting, cursor, snapshotMode, token, deadline])
        return
      }

      await db.query('SELECT webcam_replacement.finish_cutover($1::uuid,$2::uuid,$3,$4,$5,$6::jsonb)',
        [id, token, current.actor, restoring, snapshotMode, cursor])
    })
  }

  let running = false
  async function processPending() {
    if (running) return
    running = true
    try {
      const {rows} = await db.query(
        'SELECT operation_id FROM webcam_replacement.cutovers WHERE phase = ANY($1) ORDER BY updated_at LIMIT 4',
        [activePhases]
      )
      await Promise.allSettled(rows.map(async row => {
        try { await advance(row.operation_id) }
        catch { console.warn('Replacement cutover will retry', row.operation_id) }
      }))
    } catch {
      console.warn('Replacement cutovers are temporarily unavailable')
    } finally { running = false }
  }

  return {start, rollback, reopen, advance, processPending}
}

module.exports = {createCutovers, encoderClients, sourceRevision}
