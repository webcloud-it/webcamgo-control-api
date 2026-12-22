'use strict'

const {createCipheriv, createDecipheriv, createHash, randomBytes} = require('node:crypto')
const {probeError} = require('./replacement-probes')

const activePhases = ['encoder', 'media', 'restore_encoder', 'restore_media']

function rollbackCredentials(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('Invalid replacement rollback key')
  // The key stays with the Control API. Neither the database nor Facile receives it.
  return {
    seal(id, {password, mikrotik_password}) {
      const nonce = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, nonce)
      cipher.setAAD(Buffer.from(id))
      const ciphertext = Buffer.concat([cipher.update(JSON.stringify([password, mikrotik_password])), cipher.final()])
      return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]).toString('base64url')
    },
    open(id, envelope) {
      const bytes = Buffer.from(envelope, 'base64url')
      const decipher = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12))
      decipher.setAAD(Buffer.from(id))
      decipher.setAuthTag(bytes.subarray(12, 28))
      return JSON.parse(Buffer.concat([decipher.update(bytes.subarray(28)), decipher.final()]))
    },
  }
}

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
  return {
    status: (host, webcam) => request(host, webcam, 'status'),
    reload: (host, webcam, body) => request(host, webcam, 'reload', body),
  }
}

async function transaction(client, work) {
  await client.query('BEGIN')
  try {
    const result = await work()
    await client.query('COMMIT')
    return result
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  }
}

function createCutovers({db, encoders, media, rollbackKey, timeoutMs = 180000, now = Date.now}) {
  const credentials = rollbackCredentials(rollbackKey)
  async function withLock(id, work, busy = null) {
    const client = await db.connect()
    let webcamId
    let locked
    let unlockError
    try {
      const {rows: [row]} = await client.query(
        'SELECT webcam_id FROM webcam_replacement.operations WHERE id = $1', [id]
      )
      if (!row) throw probeError('Sostituzione non trovata', 404)
      webcamId = row.webcam_id
      const {rows: [lock]} = await client.query(
        'SELECT pg_try_advisory_lock(hashtextextended($1, 174931)) AS locked', [webcamId]
      )
      if (!lock.locked) {
        if (busy === 'throw') throw probeError('È già in corso una verifica per questa webcam', 409)
        return null
      }
      locked = true
      return await work(client, webcamId)
    } finally {
      if (locked) {
        try { await client.query('SELECT pg_advisory_unlock(hashtextextended($1, 174931))', [webcamId]) }
        catch (error) { unlockError = error }
      }
      client.release(unlockError)
    }
  }

  async function binding(client, webcamId) {
    const {rows: [row]} = await client.query(`
      SELECT w.slug, d.enable_snapshot, d.in_use, h.serial_number,
        configuration.value->'access' AS access,
        sha256(convert_to(configuration.value::text, 'UTF8')) AS backup_revision,
        ARRAY(
          SELECT DISTINCT coalesce(e.hostname, '') FROM public.encoders_webcams link
          LEFT JOIN public.encoders e ON e.id = link.encoders_id
          WHERE link.webcams_id = w.id ORDER BY 1
        ) AS hosts
      FROM public.webcams2 w
      JOIN public.webcam_details d ON d.id = w.webcam_details_id
      LEFT JOIN public.webcam_hardware h ON h.id = d.webcam_hardware_id
      CROSS JOIN LATERAL (SELECT webcam_replacement.configuration(w.id) AS value) configuration
      WHERE w.id = $1`, [webcamId])
    if (!row?.access || !/^[a-z0-9][a-z0-9_-]*$/i.test(row.slug) || !row.hosts.length
      || row.hosts.some(host => !host)) {
      throw probeError('Cammino pubblico o assegnazione a Westlake incompleta', 409)
    }
    return row
  }

  async function job(client, id) {
    const {rows: [row]} = await client.query(
      'SELECT * FROM webcam_replacement.cutovers WHERE operation_id = $1', [id]
    )
    return row
  }

  async function start({id, revision, actor, password, routerPassword}) {
    return withLock(id, async (client, webcamId) => {
      if (await job(client, id)) return
      const original = await binding(client, webcamId)
      if (!original.in_use) throw probeError('La webcam deve essere in servizio per verificare il flusso pubblico', 409)
      let states
      try { states = await Promise.all(original.hosts.map(host => encoders.status(host, webcamId))) }
      catch { throw probeError('Westlake non è raggiungibile per la webcam selezionata', 409) }
      if (states.some(state => state.scheduled)) {
        throw probeError('Attiva la sostituzione in una fascia in cui lo streaming è previsto', 409)
      }
      await transaction(client, async () => {
        await client.query('SELECT webcam_replacement.activate($1,$2,$3,$4,$5,$6)',
          [id, revision, actor, password, routerPassword, original.backup_revision])
        const applied = await binding(client, webcamId)
        if (JSON.stringify(applied.hosts) !== JSON.stringify(original.hosts)) {
          throw probeError('Le assegnazioni Westlake sono cambiate', 409)
        }
        const startedAt = new Date(now())
        await client.query(`
          INSERT INTO webcam_replacement.cutovers
            (operation_id,actor,phase,started_at,deadline,wanted_source,previous_source,encoder_hosts,rollback_credentials)
          VALUES ($1,$2,'encoder',$3,$4,$5,$6,$7,$8)`,
          [id, actor, startedAt, new Date(+startedAt + timeoutMs), sourceRevision(applied.access),
            sourceRevision(original.access), applied.hosts, credentials.seal(id, original.access)])
      })
    }, 'throw')
  }

  async function restoreConfig(client, current, actor, reason) {
    let passwords
    try { passwords = credentials.open(current.operation_id, current.rollback_credentials) }
    catch {
      return update(client, current.operation_id, 'restore_blocked', 'rollback_credentials_unavailable', reason)
    }
    try {
      await transaction(client, async () => {
        await client.query('SELECT webcam_replacement.rollback($1,$2,$3,$4)',
          [current.operation_id, actor, ...passwords])
        const restoredAt = new Date(now())
        await client.query(`UPDATE webcam_replacement.cutovers SET phase = 'restore_encoder',
          failure = coalesce(failure, $2), detail = NULL, stream_cursor = NULL, snapshot_mode = NULL,
          restored_at = $3, deadline = $4, updated_at = clock_timestamp() WHERE operation_id = $1`,
        [current.operation_id, reason, restoredAt, new Date(+restoredAt + timeoutMs)])
      })
    } catch (error) {
      if (!['P0001', '55P03', '40001', '40P01'].includes(error.code)) throw error
      await update(client, current.operation_id, 'restore_blocked', 'configuration_conflict', reason)
    }
  }

  async function rollback(id, actor) {
    return withLock(id, async (client, webcamId) => {
      const current = await job(client, id)
      if (!current) throw probeError('La sostituzione non è stata attivata', 409)
      if (current.phase === 'restored' || current.phase.startsWith('restore_') && current.phase !== 'restore_blocked') return
      const {rows: [newer]} = await client.query(`SELECT 1 FROM webcam_replacement.operations
        WHERE webcam_id = $1 AND id <> $2 AND state IN ('preparing','awaiting_live_checks') LIMIT 1`, [webcamId, id])
      if (newer) throw probeError('Esiste già un’altra sostituzione per questa webcam', 409)
      await restoreConfig(client, current, actor, 'operator_requested')
    }, 'throw')
  }

  async function update(client, id, phase, detail = null, failure = null) {
    await client.query(`UPDATE webcam_replacement.cutovers SET phase = $2, detail = $3,
      failure = coalesce(failure,$4), updated_at = clock_timestamp(),
      stream_cursor = CASE WHEN $2 IN ('encoder','restore_encoder') THEN NULL ELSE stream_cursor END,
      snapshot_mode = CASE WHEN $2 IN ('encoder','restore_encoder') THEN NULL ELSE snapshot_mode END
      WHERE operation_id = $1`,
    [id, phase, detail, failure])
  }

  async function advance(id) {
    return withLock(id, async (client, webcamId) => {
      const current = await job(client, id)
      if (!current || !activePhases.includes(current.phase)) return
      const restoring = current.phase.startsWith('restore_')
      if (now() >= new Date(current.deadline).getTime()) {
        if (restoring) return update(client, id, 'restore_blocked', 'reconnect_previous_device')
        return restoreConfig(client, current, current.actor, current.detail || 'live_verification_timeout')
      }
      let live
      try {
        live = await binding(client, webcamId)
        const expected = restoring ? current.previous_source : current.wanted_source
        if (sourceRevision(live.access) !== expected
          || JSON.stringify(live.hosts) !== JSON.stringify(current.encoder_hosts)) {
          throw new Error('Assigned source changed')
        }
      } catch {
        if (restoring) return update(client, id, 'restore_blocked', 'configuration_conflict')
        return restoreConfig(client, current, current.actor, 'configuration_conflict')
      }

      const expected = restoring ? current.previous_source : current.wanted_source
      let encoderStates
      try {
        encoderStates = await Promise.all(live.hosts.map(host => encoders.reload(host, webcamId, {
          revision: expected, generation: `${id}:${restoring ? 'restore' : 'apply'}`,
        })))
      } catch {
        return update(client, id, restoring ? 'restore_encoder' : 'encoder', 'encoder_unavailable')
      }
      if (encoderStates.some(state => state.scheduled || !state.ready)) {
        const detail = encoderStates.some(state => state.scheduled) ? 'stream_scheduled_off' : 'encoder_waiting_frames'
        return update(client, id, restoring ? 'restore_encoder' : 'encoder', detail)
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
      const waiting = !snapshotMode ? 'snapshot_not_fresh' : 'stream_not_advancing'
      if (stream.status !== 'fulfilled' || !stream.value.ready || !snapshotMode) {
        await client.query(`UPDATE webcam_replacement.cutovers SET phase = $2, detail = $3, stream_cursor = $4,
          snapshot_mode = $5, updated_at = clock_timestamp() WHERE operation_id = $1`,
        [id, restoring ? 'restore_media' : 'media', waiting, cursor, snapshotMode])
        return
      }

      if (restoring) {
        await transaction(client, async () => {
          await client.query('LOCK TABLE public.webcams2, public.webcam_details, public.webcam_access IN SHARE MODE')
          const {rows: [match]} = await client.query(`
            SELECT original_revision =
              sha256(convert_to(webcam_replacement.configuration(webcam_id)::text,'UTF8')) AS restored
            FROM webcam_replacement.operations WHERE id = $1 AND state = 'rolled_back'`, [id])
          if (!match?.restored) return update(client, id, 'restore_blocked', 'configuration_conflict')
          await client.query(`UPDATE webcam_replacement.cutovers SET phase = 'restored', detail = NULL,
            snapshot_mode = $2, stream_cursor = $3, updated_at = clock_timestamp() WHERE operation_id = $1`,
          [id, snapshotMode, cursor])
        })
        return
      }
      await transaction(client, async () => {
        await client.query(`SELECT webcam_replacement.record_probe(t.id,t.revision,'live',t.hardware->>'serial_number',
          '{"stream":true,"snapshot":true}'::jsonb) FROM webcam_replacement.test_instances t WHERE t.id = $1`, [id])
        await client.query('SELECT webcam_replacement.complete($1,$2)', [id, current.actor])
        await client.query(`UPDATE webcam_replacement.cutovers SET phase = 'completed', detail = NULL,
          snapshot_mode = $2, updated_at = clock_timestamp() WHERE operation_id = $1`, [id, snapshotMode])
      })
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

  return {start, rollback, advance, processPending}
}

module.exports = {createCutovers, encoderClients, sourceRevision}
