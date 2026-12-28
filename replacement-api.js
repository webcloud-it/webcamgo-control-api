'use strict'

const express = require('express')
const {randomUUID} = require('node:crypto')
const {auth} = require('express-oauth2-jwt-bearer')
const {createReplacementDatabase} = require('./replacement-hasura')
const {allowedAddresses, makeProbes, probeError} = require('./replacement-probes')
const {createCutovers, encoderClients} = require('./replacement-cutover')
const {makeLiveMedia} = require('./replacement-live-media')
const {createReplacementMonitoring} = require('./replacement-monitoring')
const {createSharedMonitoring} = require('./replacement-shared-monitoring')

const idPattern = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const selectStatus = `SELECT s.*, original.slug AS original_slug, r.device_name AS reserved_router, r.certificate AS reserved_certificate,
    m.model_number, b.name AS manufacturer,
    (SELECT enable_snapshot FROM public.webcam_details WHERE id = original.webcam_details_id) AS publishes_snapshot,
    (SELECT jsonb_build_object('phase', h.phase, 'detail', h.detail, 'failure', h.failure, 'at', h.reopened_at)
      FROM webcam_replacement.attempt_history h WHERE h.operation_id=s.id AND h.revision=s.revision
      ORDER BY h.reopened_at DESC LIMIT 1) AS previous_attempt,
    EXISTS (SELECT 1 FROM public.webcam_details d WHERE d.id = original.webcam_details_id AND d.mask_params_id IS NOT NULL) AS has_mask,
    EXISTS (SELECT 1 FROM webcam_replacement.staged_access(s.id) a WHERE nullif(a.password, '') IS NOT NULL) AS access_saved,
    CASE WHEN i.operation_id IS NOT NULL THEN (CASE WHEN i.synced_at IS NULL THEN 'pending' ELSE 'synced' END) END
      AS inventory_state,
    CASE WHEN c.operation_id IS NOT NULL THEN jsonb_build_object(
      'phase', CASE WHEN c.detail='snapshot_decision' THEN 'snapshot_decision' ELSE c.phase END,
      'detail', CASE WHEN c.detail='snapshot_decision' THEN c.stream_cursor->>'snapshotError' ELSE c.detail END,
      'failure', c.failure,
      'snapshot_mode', c.snapshot_mode, 'updated_at', c.updated_at, 'deadline', c.deadline, 'started_at', c.started_at
    ) END AS cutover
  FROM webcam_replacement.status s
  JOIN public.webcams2 original ON original.id = s.webcam_id
  LEFT JOIN webcam_replacement.vpn_reservations r ON r.instance_id = s.id
  LEFT JOIN public.webcam_models m ON m.id = (s.hardware->>'webcam_models_id')::uuid
  LEFT JOIN public.webcam_brands b ON b.id = m.webcam_brands_id
  LEFT JOIN webcam_replacement.cutovers c ON c.operation_id = s.id
  LEFT JOIN webcam_replacement.inventory_updates i ON i.operation_id = s.id`
const resumableOperation = `SELECT o.id FROM webcam_replacement.operations o
  LEFT JOIN webcam_replacement.cutovers c ON c.operation_id = o.id
  WHERE o.webcam_id = w.id AND (
    o.state IN ('preparing', 'awaiting_live_checks')
    OR c.phase IN ('restore_encoder', 'restore_media', 'restore_blocked')
  )
  ORDER BY (o.state IN ('preparing', 'awaiting_live_checks')) DESC, o.created_at DESC LIMIT 1`
const allowedFields = [
  'host','http_port','rtsp_port','url_rtsp','user','private_ip','gateway_ip','public_static_ip','vpn',
  'mikrotik_vpn_ip','mikrotik_winbox_port','mikrotik_user','mikrotik_vpn_cert',
]
const modes = new Set(['direct', 'existing', 'new'])
const testCatalog = `SELECT t.id, t.slug, w.name || ' (test)' AS name, w.slug AS original_slug,
    t.revision, o.state,
    (t.lab IS NOT NULL AND t.hardware IS NOT NULL) AS configured,
    EXISTS (SELECT 1 FROM webcam_replacement.staged_access(t.id) a WHERE nullif(a.password, '') IS NOT NULL) AS access_saved,
    p.checked_at, coalesce(p.checks, '{}') AS checks,
    b.name AS manufacturer, m.model_number,
    EXISTS (SELECT 1 FROM public.webcam_details d WHERE d.id = w.webcam_details_id AND d.mask_params_id IS NOT NULL) AS has_mask,
    t.lab->>'host' AS host, coalesce((t.lab->>'vpn')::boolean, false) AS vpn
  FROM webcam_replacement.test_instances t
  JOIN webcam_replacement.operations o ON o.id = t.id
  JOIN public.webcams2 w ON w.id = o.webcam_id
  LEFT JOIN webcam_replacement.probes p ON p.instance_id = t.id AND p.phase = 'lab' AND p.revision = t.revision
  LEFT JOIN public.webcam_models m ON m.id = (t.hardware->>'webcam_models_id')::uuid
  LEFT JOIN public.webcam_brands b ON b.id = m.webcam_brands_id
  WHERE o.state IN ('preparing', 'awaiting_live_checks')`

function uuid(value) {
  if (typeof value !== 'string' || !idPattern.test(value)) throw probeError('Identificativo non valido')
  return value
}

function credential(value, required = true) {
  if (value == null || value === '') {
    if (!required) return undefined
    throw probeError('Inserisci la password della webcam')
  }
  if (typeof value !== 'string' || value.length > 512 || /[\u0000-\u001f]/.test(value)) {
    throw probeError('Credenziale non valida')
  }
  return value
}

function rtspPath(value) {
  let url
  try { url = new URL(value, 'rtsp://camera.invalid/') }
  catch { throw probeError('Percorso RTSP non valido') }
  if (url.protocol !== 'rtsp:' || url.username || url.password
    || [...url.searchParams.keys()].some(key => /^(user(name)?|pass(word|wd)?|token|auth|api[_-]?key)$/i.test(key))) {
    throw probeError('Inserisci le credenziali RTSP nei campi dedicati')
  }
  return url.pathname + url.search
}

function readConnection(value) {
  if (!value || Array.isArray(value) || typeof value !== 'object'
    || Object.keys(value).some(key => !allowedFields.includes(key))) throw probeError('Connessione non valida')
  const connection = Object.fromEntries(Object.entries(value).map(([key, field]) =>
    [key, typeof field === 'string' ? field.trim() : field]
  ))
  if (connection.url_rtsp) connection.url_rtsp = rtspPath(connection.url_rtsp)
  return connection
}

function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res)).catch(next)
}

function limitWork(maximum) {
  let running = 0
  return async function run(work) {
    if (running >= maximum) throw probeError('Sonde occupate. Riprova tra poco.', 429)
    running++
    try { return await work() } finally { running-- }
  }
}

function probeRoutes(office, destination) {
  const isOffice = allowedAddresses(office)
  const isSite = allowedAddresses(destination)
  return (connection, phase) => {
    const host = connection?.host
    const allowed = phase === 'lab' ? isOffice(host) && !isSite(host) : isSite(host) && !isOffice(host)
    if (!allowed) throw probeError('L’indirizzo camera deve appartenere solo alla rete prevista per questa fase', 409)
  }
}

function replacementRouter({
  db, authorize, probes, cutovers, monitoring, sharedMonitoring, collectTraffic, renderMaskedSnapshot, siteReviewRequired = false,
  activationEnabled = false, checkRoute = () => {},
}) {
  const router = express.Router()
  const runProbe = limitWork(4)
  const maskReviews = new Map()

  router.use((req, res, next) => {
    res.set({'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff'})
    next()
  })
  router.use(authorize)

  async function getStatus(id, database = db) {
    const {rows: [row]} = await database.query(`${selectStatus} WHERE s.id = $1::uuid`, [uuid(id)])
    if (!row) throw probeError('Sostituzione non trovata', 404)
    return {...row, activation_enabled: Boolean(activationEnabled && cutovers),
      site_live_ready: Boolean(monitoring?.siteReady?.(row))}
  }

  // Resolve the future Eastwind getSnapshot rule before the public binding
  // exists. PostgreSQL sorts NULLs last, so model and firmware overrides win.
  async function captureForPublication(row, connection, password, signal) {
    const {rows: [rule]} = await db.query(`SELECT a.url_template, a.auth
      FROM public.webcam_models m
      LEFT JOIN public.webcam_software s ON s.webcam_models_id=m.id AND s.firmware_version=$2
      JOIN public.webcam_http_api a ON a.webcam_brands_id=m.webcam_brands_id
        AND (a.webcam_models_id IS NULL OR a.webcam_models_id=m.id)
        AND (a.webcam_software_id IS NULL OR a.webcam_software_id=s.id)
      JOIN public.webcam_http_api_commands k ON k.id=a.webcam_http_api_commands_id
      WHERE m.id=$1::uuid AND k.name='getSnapshot'
      ORDER BY a.webcam_models_id, a.webcam_software_id LIMIT 1`,
    [row.hardware.webcam_models_id, row.hardware.firmware_version])
    return probes.publicationSnapshot(connection, password, rule, signal)
  }

  async function verifyAndRecord(row, phase, connection, camera, routerSecret) {
    const signal = AbortSignal.timeout(35000)
    const result = await probes.verify(connection, camera, routerSecret, signal)
    let issue
    if (row.publishes_snapshot && result.checks.snapshot && result.serial?.toUpperCase() === row.hardware.serial_number) {
      try { await captureForPublication(row, connection, camera, signal) }
      catch (error) {
        result.checks.snapshot = false
        issue = error.status === 422 ? error.message : 'Verifica del comando Eastwind non riuscita. Riprova.'
      }
    }
    await db.query('SELECT webcam_replacement.record_probe($1::uuid,$2::integer,$3,$4,$5::jsonb)',
      [row.id, row.revision, phase, result.serial, result.checks])
    return issue
  }

  async function preview(row, connection, camera, kind, signal) {
    if (kind === 'snapshot' && row.publishes_snapshot) {
      const identity = await probes.inspect(connection, camera)
      if (identity.serial_number.toUpperCase() !== row.hardware.serial_number) throw probeError('Seriale diverso dalla webcam di collaudo', 409)
      return captureForPublication(row, connection, camera, signal)
    }
    return probes.preview(connection, camera, row.hardware.serial_number, kind, signal)
  }

  function verifiedSite(row) {
    const proof = row.probes?.site
    const required = ['connectivity', 'onvif', 'rtsp', 'snapshot']
    if (row.target?.vpn) required.push('vpn', 'mikrotik')
    const checkedAt = Date.parse(proof?.checked_at)
    if (!row.target || !row.hardware?.serial_number || proof?.serial !== row.hardware.serial_number
      || !Number.isFinite(checkedAt) || Date.now() - checkedAt > 30 * 60 * 1000
      || !required.every(key => proof.checks?.[key] === true)) {
      throw probeError('Esegui le verifiche sul posto prima di proseguire', 409)
    }
    return proof.checked_at
  }

  function editable(row, revision) {
    if (row.state !== 'preparing' || row.revision !== revision) {
      throw probeError('La preparazione è cambiata. Ricarica lo stato.', 409)
    }
  }

  function phaseConnection(row, phase) {
    if (phase !== 'lab' && phase !== 'site') throw probeError('Fase di verifica non valida')
    return phase === 'lab' ? row.lab : row.target
  }

  async function routerPassword(row, connection, supplied) {
    const password = credential(supplied, false)
    if (password || !connection?.vpn) return password
    const original = row.original.access
    if (connection.mikrotik_vpn_cert !== original.mikrotik_vpn_cert
      || connection.mikrotik_vpn_ip !== original.mikrotik_vpn_ip
      || connection.mikrotik_user !== original.mikrotik_user) return undefined
    const {rows: [result]} = await db.query(
      `SELECT webcam_replacement.configuration($1::uuid)->'access'->>'mikrotik_password' AS password`,
      [row.webcam_id]
    )
    return result?.password
  }

  async function probePasswords(row, connection, supplied, suppliedRouter) {
    const camera = credential(supplied, false)
    const router = credential(suppliedRouter, false)
    const {rows: [staged]} = !camera || (connection?.vpn && !router)
      ? await db.query('SELECT password, router_password FROM webcam_replacement.staged_access($1::uuid)', [row.id])
      : {rows: []}
    const resolvedCamera = camera || staged?.password
    if (!resolvedCamera) throw probeError('Salva le credenziali della nuova webcam nella preparazione', 409)
    return {camera: resolvedCamera, router: await routerPassword(row, connection, router || staged?.router_password)}
  }

  router.get('/webcams', asyncRoute(async (req, res) => {
    const result = await db.query(`SELECT w.id, w.slug, w.name, o.id AS operation_id,
        previous.id AS last_operation_id
      FROM public.webcams2 w JOIN public.webcam_details d ON d.id = w.webcam_details_id
      LEFT JOIN LATERAL (${resumableOperation}) o ON true
      LEFT JOIN LATERAL (
        SELECT recent.id FROM webcam_replacement.operations recent
        JOIN webcam_replacement.cutovers c ON c.operation_id = recent.id
        WHERE recent.webcam_id = w.id AND c.phase IN ('completed','restored')
        ORDER BY c.updated_at DESC LIMIT 1
      ) previous ON true
      WHERE d.webcam_access_id IS NOT NULL AND ($1::uuid IS NULL OR w.id = $1::uuid)
      ORDER BY w.name, w.id`, [req.query.webcamId ? uuid(req.query.webcamId) : null])
    res.json(result.rows)
  }))

  router.get('/test-instances', asyncRoute(async (req, res) => {
    const {rows} = await db.query(`${testCatalog} ORDER BY name, t.id`)
    res.json(rows)
  }))

  router.get('/test-instances/:slug', asyncRoute(async (req, res) => {
    const {slug} = req.params
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) || slug.length > 200) {
      throw probeError('Istanza di collaudo non trovata', 404)
    }
    const {rows: [instance]} = await db.query(`${testCatalog} AND t.slug = $1`, [slug])
    if (!instance) throw probeError('Istanza di collaudo non trovata', 404)
    res.json({...instance, monitor: monitoring ? await monitoring.status(instance) : null,
      masked_snapshot_available: Boolean(instance.has_mask && renderMaskedSnapshot),
      traffic_history_enabled: Boolean(sharedMonitoring && instance.vpn),
      operational_monitor: sharedMonitoring ? await sharedMonitoring.status(instance.id, instance.revision) : null})
  }))

  router.get('/:id/status-history', asyncRoute(async (req, res) => {
    if (!sharedMonitoring) throw probeError('Storico operativo non disponibile', 404)
    const row = await getStatus(req.params.id)
    if (!row.revision) throw probeError('Istanza di collaudo non disponibile', 404)
    res.json(await sharedMonitoring.history(row.id, row.revision))
  }))

  router.get('/:id/traffic-history', asyncRoute(async (req, res) => {
    if (!sharedMonitoring) throw probeError('Storico traffico non disponibile', 404)
    const row = await getStatus(req.params.id)
    res.json(await sharedMonitoring.trafficHistory(row.id))
  }))

  router.post('/:id/traffic-refresh', asyncRoute(async (req, res) => {
    if (!sharedMonitoring || !collectTraffic) throw probeError('Rilevazione traffico non disponibile', 404)
    const row = await getStatus(req.params.id)
    editable(row, req.body?.revision)
    const access = (await monitoring.trafficAccesses()).find(access => access.id === row.id)
    if (!access) throw probeError('Verifica il tunnel VPN e l’accesso REST del MikroTik di collaudo', 409)
    const results = await runProbe(() => collectTraffic([access]))
    const success = results.filter(result => result.ok && result.log_id).length
    if (!success) throw probeError('Nessun contatore salvato. Controlla l’accesso REST del MikroTik.', 422)
    res.json({success, failed: results.length - success})
  }))

  router.put('/:id/monitor-settings', asyncRoute(async (req, res) => {
    if (!sharedMonitoring) throw probeError('Monitoraggio operativo non disponibile', 404)
    const row = await getStatus(req.params.id)
    editable(row, req.body?.revision)
    res.json(await sharedMonitoring.save(row.id, row.revision, req.body))
  }))

  router.get('/:id/private-media/:file', asyncRoute(async (req, res) => {
    if (!monitoring) throw probeError('Monitoraggio privato non disponibile', 404)
    const row = await getStatus(req.params.id)
    const result = await monitoring.media(row, req.params.file)
    res.type(result.type).send(result.data)
  }))

  router.get('/:id/site-media/:file', asyncRoute(async (req, res) => {
    if (!monitoring) throw probeError('Live sul posto non disponibile', 404)
    const row = await getStatus(req.params.id)
    verifiedSite(row)
    const result = await monitoring.media(row, req.params.file, true)
    res.type(result.type).send(result.data)
  }))

  router.post('/', asyncRoute(async (req, res) => {
    const webcam = uuid(req.body?.webcamId)
    const {rows: [operation]} = await db.query(
      'SELECT webcam_replacement.begin_or_resume($1::uuid, $2::uuid, $3) AS id',
      [webcam, randomUUID(), req.auth.payload.sub]
    )
    res.json(await getStatus(operation.id))
  }))

  router.get('/:id', asyncRoute(async (req, res) => res.json(await getStatus(req.params.id))))

  router.post('/:id/reserve-vpn', asyncRoute(async (req, res) => {
    const id = uuid(req.params.id)
    const deviceName = req.body?.deviceName?.trim().toLowerCase()
    const certificate = req.body?.vpnProfile?.trim().toLowerCase()
    if (!/^wgo-m\d+$/.test(deviceName || '') || certificate !== `${deviceName}.vpn-certs.webcamgo.com`) {
      throw probeError('Identità o profilo MikroTik non valido')
    }
    await db.query('SELECT webcam_replacement.reserve_vpn($1::uuid, $2, $3)', [id, deviceName, certificate])
    res.json(await getStatus(id))
  }))

  router.put('/:id', asyncRoute(async (req, res) => {
    const row = await getStatus(req.params.id)
    const {revision, mode, wgoId} = req.body || {}
    editable(row, revision)
    if (!modes.has(mode) || (wgoId != null && (!Number.isInteger(wgoId) || wgoId <= 0))) {
      throw probeError('Topologia o numero WGO non valido')
    }
    const lab = readConnection(req.body.lab)
    const target = readConnection(req.body.target)
    probes.validate(lab)
    probes.validate(target)
    checkRoute(lab, 'lab')
    checkRoute(target, 'site')
    const original = row.original.access
    if (mode === 'new' && (!target.vpn || target.mikrotik_vpn_cert !== row.reserved_certificate)) {
      throw probeError('Riserva il profilo VPN del nuovo MikroTik prima di salvare')
    }
    if (row.reserved_certificate && mode !== 'new') {
      throw probeError('Questa pratica riserva già un profilo per il nuovo MikroTik', 409)
    }
    if (mode === 'existing' && (!target.vpn || !original.vpn
      || ['mikrotik_vpn_cert', 'mikrotik_vpn_ip', 'mikrotik_user', 'mikrotik_winbox_port']
        .some(field => target[field] !== original[field]))) {
      throw probeError('Il MikroTik deve coincidere con quello già installato')
    }
    if (mode === 'direct' && target.vpn) throw probeError('La connessione diretta non prevede una VPN')
    await db.query('SELECT webcam_replacement.assert_endpoint($1::jsonb, NULL)', [lab])
    if (lab.vpn && (mode !== 'new' || lab.mikrotik_vpn_cert !== row.reserved_certificate)) {
      throw probeError('Il collaudo in ufficio richiede un profilo VPN riservato e distinto da quello in servizio')
    }
    const password = credential(req.body.password, false) || (await probePasswords(row, lab)).camera
    const info = await runProbe(async () => {
      try { return await probes.inspect(lab, password) }
      catch { throw probeError('Rilevamento ONVIF non riuscito sulla webcam di collaudo', 422) }
    })
    if ((!lab.url_rtsp && !info.rtsp_path) || !info.firmware_version) {
      throw probeError('ONVIF non ha restituito firmware e profilo video utilizzabili', 422)
    }
    const {rows: models} = await db.query(`SELECT m.id, lower(btrim(b.name)) = lower($2) AS brand_match
      FROM public.webcam_models m
      LEFT JOIN public.webcam_brands b ON b.id = m.webcam_brands_id
      WHERE lower(btrim(m.model_number)) = lower($1)
      ORDER BY (lower(btrim(b.name)) = lower($2)) DESC NULLS LAST, m.id LIMIT 2`,
      [info.model_number, info.manufacturer]
    )
    if (!models.length || (models.length > 1 && (!models[0].brand_match || models[1].brand_match))) {
      throw probeError('Censisci o disambigua il modello ONVIF nel catalogo WebcamGo', 422)
    }
    lab.url_rtsp ||= rtspPath(info.rtsp_path)
    target.url_rtsp ||= lab.url_rtsp
    const hardware = {serial_number: info.serial_number, firmware_version: info.firmware_version,
      onvif_version: info.onvif_version,
      webcam_models_id: models[0].id, wgo_id: wgoId}
    await db.query('SELECT webcam_replacement.configure_test($1::uuid,$2::integer,$3::jsonb,$4::jsonb,$5::jsonb,$6,$7)',
      [row.id, revision, lab, target, hardware, `operator:${row.id}:camera`, target.vpn ? `operator:${row.id}:router` : null])
    res.json({...await getStatus(row.id), detected: {model: info.model_number, brand: info.manufacturer}})
  }))

  router.post('/:id/verify', asyncRoute(async (req, res) => {
    const row = await getStatus(req.params.id)
    const {revision, phase, password, routerPassword: supplied, installed} = req.body || {}
    editable(row, revision)
    if (phase === 'site' && installed !== true) throw probeError('Conferma l’installazione nella posizione definitiva')
    const connection = phaseConnection(row, phase)
    checkRoute(connection, phase)
    const secrets = await probePasswords(row, connection, password, supplied)
    const issue = await runProbe(() => verifyAndRecord(row, phase, connection, secrets.camera, secrets.router))
    res.json({...await getStatus(row.id), snapshot_issue: issue})
  }))

  router.post('/:id/preview/:kind', asyncRoute(async (req, res) => {
    const kind = req.params.kind
    const masked = kind === 'snapshot-masked'
    if (!masked && kind !== 'video' && kind !== 'snapshot') throw probeError('Anteprima non trovata', 404)
    const row = await getStatus(req.params.id)
    if (masked && (!renderMaskedSnapshot || !row.has_mask)) throw probeError('Maschera non disponibile', 404)
    const {revision, phase, password, installed} = req.body || {}
    editable(row, revision)
    if (phase === 'site' && installed !== true) throw probeError('Conferma l’installazione nella posizione definitiva')
    const connection = phaseConnection(row, phase)
    if (!connection) throw probeError('Salva la configurazione prima di aprire l’anteprima', 409)
    checkRoute(connection, phase)
    const cameraPassword = credential(password, false) || (await probePasswords(row, connection)).camera
    const disconnect = new AbortController()
    res.on('close', () => disconnect.abort())
    const media = await runProbe(async () => {
      try {
        const raw = await preview(row, connection, cameraPassword,
          masked ? 'snapshot' : kind, disconnect.signal)
        return masked ? await renderMaskedSnapshot(row.original_slug, raw) : raw
      }
      catch (error) { throw error.status ? error : probeError('Anteprima non disponibile', 422) }
    })
    const updated = await getStatus(row.id)
    editable(updated, revision)
    res.type(kind === 'video' ? 'video/mp4' : masked ? 'image/png' : 'image/jpeg').send(media)
  }))

  router.post('/:id/site-frames', asyncRoute(async (req, res) => {
    const row = await getStatus(req.params.id)
    if (req.body?.installed !== true) throw probeError('Conferma l’installazione nella posizione definitiva')
    editable(row, req.body.revision)
    const checkedAt = verifiedSite(row)
    if (!renderMaskedSnapshot) throw probeError('Anteprima della maschera non disponibile', 409)
    checkRoute(row.target, 'site')
    const key = `${row.id}:${req.auth.payload.sub}`
    maskReviews.delete(key)
    const {camera} = await probePasswords(row, row.target)
    const result = await runProbe(async () => {
      try {
        const image = await preview(row, row.target, camera, 'snapshot', AbortSignal.timeout(14000))
        const masked = await renderMaskedSnapshot(row.original_slug, image)
        return {image: image.toString('base64'), masked: masked.toString('base64')}
      } catch (error) { throw error.status === 422 ? error : probeError('Confronto della maschera non riuscito. Riprova dopo aver verificato il fotogramma sul posto.', 422) }
    })
    const current = await getStatus(row.id)
    editable(current, row.revision)
    if (verifiedSite(current) !== checkedAt) throw probeError('La verifica sul posto è cambiata. Riapri il confronto.', 409)
    for (const [entry, review] of maskReviews) if (Date.now() - review.time > 30 * 60 * 1000) maskReviews.delete(entry)
    maskReviews.set(key, {checkedAt, time: Date.now()})
    res.json(result)
  }))

  router.post('/:id/activate', asyncRoute(async (req, res) => {
    if (!activationEnabled || !cutovers) throw probeError('Attivazione non abilitata in questo ambiente', 409)
    const row = await getStatus(req.params.id)
    if (row.state === 'awaiting_live_checks' || row.state === 'completed') return res.json(row)
    if (req.body?.installed !== true) throw probeError('Conferma l’installazione nella posizione definitiva')
    editable(row, req.body.revision)
    if (siteReviewRequired) {
      const checkedAt = verifiedSite(row)
      const review = maskReviews.get(`${row.id}:${req.auth.payload.sub}`)
      if (req.body?.framingConfirmed !== true || req.body?.maskConfirmed !== true || review?.checkedAt !== checkedAt
        || !monitoring?.siteReady?.(row)) throw probeError('Apri il live sul posto e conferma inquadratura e maschera', 409)
    }
    if (row.reserved_certificate && row.target?.mikrotik_vpn_cert !== row.reserved_certificate) {
      throw probeError('La configurazione finale deve includere il profilo VPN riservato', 409)
    }
    checkRoute(row.target, 'site')
    if (uuid(req.body?.accessId) !== row.id) throw probeError('Record Directus estraneo alla sostituzione', 409)
    const {rows: [access]} = await db.query('SELECT * FROM webcam_replacement.staged_access($1::uuid)', [row.id])
    if (!access) throw probeError('Credenziali temporanee non disponibili in Directus', 409)
    const password = credential(access.password)
    const routerProbeSecret = await routerPassword(row, row.target, access.router_password)
    const issue = await runProbe(() => verifyAndRecord(row, 'site', row.target, password, routerProbeSecret))
    if (issue) throw probeError(issue, 422)
    await cutovers.start({id: row.id, revision: req.body.revision, actor: req.auth.payload.sub,
      accessId: row.id, accessVersion: access.version})
    res.json(await getStatus(row.id))
  }))

  router.post('/:id/reopen', asyncRoute(async (req, res) => {
    const id = uuid(req.params.id)
    const {revision, startedAt} = req.body || {}
    if (!cutovers?.reopen || !Number.isInteger(revision) || typeof startedAt !== 'string'
      || !Number.isFinite(Date.parse(startedAt))) throw probeError('Tentativo non valido', 409)
    await cutovers.reopen(id, revision, startedAt, req.auth.payload.sub)
    for (const key of maskReviews.keys()) if (key.startsWith(id + ':')) maskReviews.delete(key)
    res.json(await getStatus(id))
  }))

  router.post('/:id/retry-snapshot', asyncRoute(async (req, res) => {
    if (!cutovers?.retrySnapshot) throw probeError('Verifica non disponibile', 409)
    const id = uuid(req.params.id)
    await cutovers.retrySnapshot(id, req.body?.startedAt, req.body?.decisionAt)
    res.json(await getStatus(id))
  }))

  router.post('/:id/rollback', asyncRoute(async (req, res) => {
    if (!cutovers) throw probeError('Ripristino non configurato in questo ambiente', 409)
    const id = uuid(req.params.id)
    await cutovers.rollback(id, req.auth.payload.sub, req.body?.startedAt, req.body?.decisionAt)
    res.json(await getStatus(id))
  }))

  router.post('/:id/inventory', asyncRoute(async (req, res) => {
    const id = uuid(req.params.id)
    if (req.body?.lease) {
      const {rowCount} = await db.query(`UPDATE webcam_replacement.inventory_updates
        SET lease = NULL, next_attempt_at = clock_timestamp(),
          synced_at = CASE WHEN $3 THEN clock_timestamp() ELSE NULL END
        WHERE operation_id = $1::uuid AND lease = $2::uuid AND synced_at IS NULL`,
      [id, uuid(req.body.lease), req.body.synced === true])
      if (!rowCount) throw probeError('Il tentativo di aggiornamento inventario è scaduto.', 409)
      return res.json(await getStatus(id))
    }

    const {rows: [update]} = await db.query(
      'SELECT * FROM webcam_replacement.claim_inventory_update($1::uuid,$2::uuid)', [id, randomUUID()])
    if (!update) throw probeError('Ricarica l’esito. L’inventario è già aggiornato, in uso o la sostituzione è stata ripristinata.', 409)
    res.json(update)
  }))

  router.use((error, req, res, next) => {
    if (res.headersSent) return next(error)
    const status = error.status || (error.code === '23505' || error.code === 'P0001' ? 409 : 500)
    const message = error.status && status >= 400 && status < 500 && !error.headers
      ? error.message
      : status === 401 ? 'Autenticazione richiesta'
        : status === 403 ? 'Operatore non autorizzato'
          : status === 409 ? 'Conflitto nella sostituzione. Controlla configurazione, assegnazioni e verifiche.'
            : 'Operazione WebcamGo non riuscita'
    res.status(status).json({message})
  })
  return router
}

function operatorAuthorization(options) {
  function headerOnly(req, res, next) {
    if (!/^Bearer \S+$/i.test(req.get('Authorization') || '')
      || req.query.access_token !== undefined || req.body?.access_token !== undefined) {
      return next(probeError('Autenticazione richiesta', 401))
    }
    next()
  }
  function nominative(req, res, next) {
    if (typeof req.auth?.payload?.sub !== 'string' || !req.auth.payload.sub
      || req.auth.payload.gty === 'client-credentials' || req.auth.payload.sub.endsWith('@clients')) {
      return next(probeError('Operatore nominativo richiesto', 403))
    }
    next()
  }
  function admin(req, res, next) {
    const {aud, azp} = req.auth.payload
    const roles = req.auth.payload['https://webcloud.it/jwt/claims']?.roles
    if (aud !== options.audience || (azp && azp !== options.audience)
      || !Array.isArray(roles) || !roles.includes('admin')) return next(probeError('Operatore non autorizzato', 403))
    next()
  }
  return [headerOnly, auth({...options, tokenSigningAlg: 'RS256'}), nominative, admin]
}

function mountReplacementApi(app, dependencies, env = process.env) {
  const issuerBaseURL = env.WEBCAM_REPLACEMENT_ISSUER
  const audience = env.WEBCAM_REPLACEMENT_FACILE_CLIENT_ID
  const endpoint = env.WEBCAMGO_API_ENDPOINT
  const secret = env.WEBCAMGO_API_SECRET || env.HASURA_ADMIN_SECRET
  if (!issuerBaseURL || !audience || !endpoint || !secret || !env.WEBCAM_REPLACEMENT_PROBE_CIDRS) return
  const probes = makeProbes({
    ...dependencies, ffmpeg: env.WEBCAM_REPLACEMENT_FFMPEG,
    authorized: allowedAddresses(env.WEBCAM_REPLACEMENT_PROBE_CIDRS),
    vpnAddresses: allowedAddresses(env.WEBCAM_REPLACEMENT_VPN_CIDRS),
    routerPort: Number(env.WEBCAM_REPLACEMENT_ROUTER_PORT || 80),
  })
  const db = createReplacementDatabase({endpoint, secret})
  const checkerToken = env.WEBCAM_REPLACEMENT_MONITOR_TOKEN
  const useSharedMonitoring = env.WEBCAM_REPLACEMENT_SHARED_MONITORING === 'true' && checkerToken?.length >= 32
  const checkRoute = env.WEBCAM_REPLACEMENT_LAB_CIDRS && env.WEBCAM_REPLACEMENT_SITE_CIDRS
    ? probeRoutes(env.WEBCAM_REPLACEMENT_LAB_CIDRS, env.WEBCAM_REPLACEMENT_SITE_CIDRS)
    : undefined
  let cutovers, monitoring
  if (env.WEBCAM_REPLACEMENT_ENCODERS && env.WEBCAM_REPLACEMENT_ENCODER_TOKEN) {
    try {
      const timeout = Number(env.WEBCAM_REPLACEMENT_LIVE_TIMEOUT_SECONDS || 180)
      const snapshotTimeout = Number(env.WEBCAM_REPLACEMENT_SNAPSHOT_TIMEOUT_SECONDS || 420)
      if (!Number.isInteger(snapshotTimeout) || snapshotTimeout < 45 || snapshotTimeout > 1800) {
        throw new Error('Invalid replacement snapshot timeout')
      }
      if (!Number.isInteger(timeout) || timeout < 45 || timeout > 900) {
        throw new Error('Invalid replacement live timeout')
      }
      const encoders = encoderClients(JSON.parse(env.WEBCAM_REPLACEMENT_ENCODERS), env.WEBCAM_REPLACEMENT_ENCODER_TOKEN)
      cutovers = createCutovers({
        db, timeoutMs: timeout * 1000, snapshotTimeoutMs: snapshotTimeout * 1000,
        encoders,
        media: makeLiveMedia({
          streamBase: env.WEBCAM_REPLACEMENT_STREAM_BASE || 'https://live.webcamgo.com/',
          snapshotBase: env.WEBCAM_REPLACEMENT_SNAPSHOT_BASE || 'https://snapshot.webcamgo.com/',
          ffmpeg: env.WEBCAM_REPLACEMENT_FFMPEG,
          async renderPrivateSnapshot({slug, access, serial}) {
            if (!serial) throw new Error('Camera identity missing')
            const image = await probes.preview(access, access.password, serial.trim().toUpperCase(),
              'snapshot', AbortSignal.timeout(10000))
            return dependencies.renderMaskedSnapshot(slug, image)
          },
        }),
      })
      setInterval(cutovers.processPending, 5000).unref()
      if (env.WEBCAM_REPLACEMENT_PRIVATE_MONITORING === 'true') {
        monitoring = createReplacementMonitoring({db, encoders, probes, checkRoute,
          readTraffic: useSharedMonitoring ? null : dependencies.readTraffic,
          shared: useSharedMonitoring, routerPort: Number(env.WEBCAM_REPLACEMENT_ROUTER_PORT || 80)})
        setInterval(() => void monitoring.reconcile().catch(() => console.warn('Private replacement monitoring unavailable')), 20000).unref()
      }
    } catch {
      console.error('Replacement cutover configuration invalid. Activation is unavailable.')
    }
  }
  const sharedMonitoring = monitoring && useSharedMonitoring
    ? createSharedMonitoring({db, monitoring, token: checkerToken, routerPort: Number(env.WEBCAM_REPLACEMENT_ROUTER_PORT || 80)}) : null
  if (sharedMonitoring) app.use('/v1/internal/test-monitoring', sharedMonitoring.router)
  app.use('/v1/replacements', replacementRouter({
    db,
    authorize: operatorAuthorization({issuerBaseURL, audience}),
    activationEnabled: env.WEBCAM_REPLACEMENT_ACTIVATION_ENABLED === 'true',
    probes, cutovers, monitoring, sharedMonitoring, collectTraffic: dependencies.collectTraffic, checkRoute, siteReviewRequired: true,
    renderMaskedSnapshot: env.LEASH_TOKEN ? dependencies.renderMaskedSnapshot : null,
  }))
  return sharedMonitoring ? {trafficAccesses: monitoring.trafficAccesses} : undefined
}

module.exports = {replacementRouter, mountReplacementApi, operatorAuthorization, probeRoutes}
