'use strict'

const express = require('express')
const {timingSafeEqual} = require('node:crypto')
const {probeError} = require('./replacement-probes')

const types = ['stream', 'snapshot', 'connectivity', 'mikrotik']
const states = ['online', 'offline', 'stuck', 'na']
const idPattern = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const notificationDefaults = {
  status_stream_notification_threshold: 3600,
  status_stream_online_notify_stability: 300,
  status_snapshot_notification_threshold: 1200,
  status_snapshot_online_notify_stability: 1200,
  status_connectivity_notification_threshold: 60,
  status_connectivity_online_notify_stability: 60,
  status_mikrotik_notification_threshold: 1800,
  status_mikrotik_online_notify_stability: 60,
}
const stateQuery = `SELECT s.settings, s.armed_at,
    coalesce((SELECT jsonb_object_agg(type, to_jsonb(e)) FROM (
      SELECT DISTINCT ON (type) id,type,status,changed_on,notified,meta
      FROM webcam_replacement.status_events
      WHERE operation_id = $1::uuid AND revision = $2::integer ORDER BY type, changed_on DESC
    ) e), '{}') AS latest,
    coalesce((SELECT jsonb_object_agg(type, status) FROM (
      SELECT DISTINCT ON (type) type, status FROM webcam_replacement.status_events
      WHERE operation_id = $1::uuid AND revision = $2::integer AND notified IS NOT NULL ORDER BY type, changed_on DESC
    ) n), '{}') AS last_notified
  FROM (SELECT $1::uuid AS id) p LEFT JOIN webcam_replacement.monitor_settings s ON s.operation_id = p.id`

function createSharedMonitoring({db, monitoring, token, routerPort}) {
  const router = express.Router()
  const secret = Buffer.from(token)
  const handle = work => (req, res, next) => Promise.resolve(work(req, res)).catch(next)

  router.use((req, res, next) => {
    res.set('Cache-Control', 'private, no-store')
    const authorization = req.get('Authorization') || ''
    const bearer = Buffer.from(authorization.startsWith('Bearer ') ? authorization.slice(7) : '')
    if (bearer.length !== secret.length || !timingSafeEqual(bearer, secret)) return res.sendStatus(401)
    next()
  })

  async function status(id, revision) {
    const {rows: [row]} = await db.query(stateQuery, [id, revision])
    return {...row, settings: {...notificationDefaults, ...row.settings}}
  }

  async function active(id) {
    if (!idPattern.test(id)) throw probeError('Istanza privata non valida', 404)
    const {rows: [row]} = await db.query(`SELECT t.id, t.revision, o.state FROM webcam_replacement.test_instances t
      JOIN webcam_replacement.operations o ON o.id = t.id
      WHERE t.id = $1::uuid AND o.state = 'preparing'`, [id])
    if (!row) throw probeError('Istanza privata non disponibile', 404)
    return row
  }

  router.get('/', handle(async (_, res) => {
    const entries = await monitoring.candidates()
    res.json(await Promise.all(entries.map(async ({id, slug, revision, lab}) => ({
      id, slug, revision,
      network: {
        vpn: lab.vpn === true,
        host: lab.host,
        http_port: lab.http_port,
        mikrotik_vpn_ip: lab.mikrotik_vpn_ip,
        mikrotik_management_port: lab.vpn ? routerPort : undefined,
      },
      ...await status(id, revision),
    }))))
  }))

  // Only return a management port for the precise configuration that passed
  // site checks. Older cameras, new assignments and rollbacks keep Winbox.
  router.get('/router-ports', handle(async (_, res) => {
    const {rows} = await db.query(`SELECT DISTINCT o.webcam_id, a.mikrotik_vpn_ip AS target
      FROM webcam_replacement.operations o
      JOIN public.webcams2 w ON w.id = o.webcam_id
      JOIN public.webcam_details d ON d.id = w.webcam_details_id
      JOIN public.webcam_access a ON a.id = d.webcam_access_id
      WHERE o.state IN ('awaiting_live_checks','completed') AND d.in_use IS TRUE
        AND a.vpn IS TRUE AND a.mikrotik_vpn_ip IS NOT NULL
        AND o.applied_revision = sha256(convert_to(webcam_replacement.configuration(w.id)::text,'UTF8'))`)
    res.json(rows.map(row => ({...row, port: routerPort})))
  }))

  router.get('/:id/media/:file', handle(async (req, res) => {
    const row = await active(req.params.id)
    const result = await monitoring.media(row, req.params.file)
    if (result.modified) res.set('Last-Modified', result.modified.toUTCString())
    res.type(result.type).send(result.data)
  }))

  router.post('/:id/check', handle(async (req, res) => {
    const {id, revision} = await active(req.params.id)
    const {type, status: state, changed_on, meta = null} = req.body || {}
    const time = Date.parse(changed_on)
    if (req.body?.revision !== revision || !types.includes(type) || !states.includes(state)
      || !Number.isFinite(time) || Math.abs(Date.now() - time) > 5 * 60 * 1000) {
      throw probeError('Esito monitoraggio non valido', 409)
    }
    await db.query('SELECT webcam_replacement.record_operational_check($1::uuid,$2::integer,$3,$4,$5::timestamptz,$6::jsonb)',
      [id, revision, type, state, new Date(time), meta])
    res.sendStatus(204)
  }))

  router.post('/:id/notified', handle(async (req, res) => {
    const {id, revision} = await active(req.params.id)
    const logId = req.body?.logId
    if (!idPattern.test(logId || '')) throw probeError('Identificativo evento non valido')
    const result = await db.query(`UPDATE webcam_replacement.status_events
      SET notified = coalesce(notified, clock_timestamp())
      WHERE operation_id = $1::uuid AND revision = $2::integer AND id = $3::uuid AND claimed_at IS NOT NULL`, [id, revision, logId])
    if (!result.rowCount) throw probeError('Evento non disponibile', 404)
    res.sendStatus(204)
  }))

  router.post('/:id/notification-claim', handle(async (req, res) => {
    const {id, revision} = await active(req.params.id)
    const logId = req.body?.logId
    if (!idPattern.test(logId || '')) throw probeError('Identificativo evento non valido')
    const {rows: [row]} = await db.query(
      'SELECT webcam_replacement.claim_monitor_notification($1::uuid,$2::integer,$3::uuid) AS claimed',
      [id, revision, logId])
    res.json({claimed: row?.claimed === true})
  }))

  router.use((err, req, res, next) => {
    if (res.headersSent) return next(err)
    res.status(err.status || 500).json({message: err.status ? err.message : 'Monitoraggio privato non disponibile'})
  })

  async function history(id, revision) {
    const {rows} = await db.query(`SELECT id, type, status, changed_on, notified, meta
      FROM webcam_replacement.status_events WHERE operation_id = $1::uuid AND revision = $2::integer
      ORDER BY changed_on DESC LIMIT 2000`, [id, revision])
    return rows
  }

  async function trafficHistory(id) {
    const {rows} = await db.query(`SELECT id, interface_name,
      rx_bytes::text AS rx_bytes, tx_bytes::text AS tx_bytes, logged_at
      FROM (
        SELECT l.id, l.interface_name, l.rx_bytes, l.tx_bytes, l.logged_at
        FROM public.mikrotik_traffic_logs l JOIN public.webcam_access a ON a.id = l.webcam_access_id
        WHERE a.id = $1::uuid AND a.host = 'replacement-' || a.id::text || '.invalid'
        UNION ALL
        SELECT id, interface_name, rx_bytes, tx_bytes, logged_at
        FROM webcam_replacement.traffic_archive WHERE operation_id = $1::uuid
      ) AS traffic
      WHERE logged_at >= now() - interval '366 days'
      ORDER BY logged_at DESC, interface_name, id LIMIT 20000`, [id])
    return rows
  }

  async function save(id, revision, body) {
    const row = await active(id)
    if (row.revision !== revision) throw probeError('Revisione del collaudo cambiata', 409)
    const settings = {}
    for (const type of types) {
      for (const [suffix, expected] of [['check','boolean'], ['notification_threshold','number'], ['online_notify_stability','number']]) {
        const key = `status_${type}_${suffix}`
        const value = body[key]
        if (value === undefined) continue
        if (typeof value !== expected || (expected === 'number' && (!Number.isInteger(value) || value < 0 || value > 604800))) {
          throw probeError('Soglia di monitoraggio non valida')
        }
        settings[key] = value
      }
    }
    const enabled = body.notifications_enabled
    if (enabled !== undefined && typeof enabled !== 'boolean') throw probeError('Impostazione notifiche non valida')
    await db.query(`SELECT webcam_replacement.save_monitor_settings($1::uuid,$2::integer,$3::jsonb,$4)`,
      [id, revision, settings, enabled])
    return status(id, revision)
  }

  return {router, status, history, save, trafficHistory}
}

module.exports = {createSharedMonitoring}
