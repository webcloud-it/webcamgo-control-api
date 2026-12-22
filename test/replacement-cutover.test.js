'use strict'

const assert = require('node:assert/strict')
const {spawnSync} = require('node:child_process')
const {randomBytes} = require('node:crypto')
const {once} = require('node:events')
const {test} = require('node:test')
const express = require('express')
const {Pool} = require('pg')
const sharp = require('sharp')
const {replacementRouter, probeRoutes} = require('../replacement-api')
const {makeLiveMedia, parsePlaylist} = require('../replacement-live-media')
const {createCutovers, encoderClients, sourceRevision} = require('../replacement-cutover')

test('live HLS segments stay on the configured service and only advancing segments qualify', () => {
  const service = new URL('http://127.0.0.1:8080/fixture/playlist.m3u8')
  const playlist = '#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:41\n#EXTINF:4,\n41.ts\n#EXTINF:4,\n42.ts\n'
  assert.deepEqual(parsePlaylist(playlist, service).cursor, {sequence: 42, path: '/fixture/42.ts'})
  assert.throws(() => parsePlaylist(playlist.replace('42.ts', 'https://other.invalid/private.ts'), service),
    /Unexpected media origin/)
  assert.throws(() => parsePlaylist(playlist + '#EXT-X-ENDLIST', service), /not live/)
})

async function serve(app, t) {
  const server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => {
    server.close(resolve)
    server.closeAllConnections()
  }))
  return `http://127.0.0.1:${server.address().port}`
}

test('confirmed cutover verifies effective media, cleans private resources, and restores on failure', {
  skip: !process.env.WEBCAM_TEST_DATABASE_URL || !process.env.WEBCAM_TEST_FFMPEG,
}, async t => {
  const dbUrl = new URL(process.env.WEBCAM_TEST_DATABASE_URL)
  assert.equal(dbUrl.hostname, '127.0.0.1')
  assert.match(dbUrl.pathname, /^\/webcam_replacement_/)
  const db = new Pool({connectionString: dbUrl.toString()})
  t.after(() => db.end())
  const ffmpeg = process.env.WEBCAM_TEST_FFMPEG
  const segment = spawnSync(ffmpeg, ['-loglevel','error','-f','lavfi','-i','color=blue:size=160x96:rate=5',
    '-t','1','-c:v','libx264','-f','mpegts','pipe:1'], {windowsHide: true}).stdout
  assert.ok(segment?.length > 500)
  const jpeg = await sharp({create: {width: 32, height: 24, channels: 3, background: 'blue'}}).jpeg().toBuffer()
  let time = Date.now()
  let sequence = 40
  let snapshotFresh = false
  let reportedSerial = 'SITE-FIXTURE'
  const requests = []
  const encoderRequests = []
  const publicService = express()
  publicService.use((req, res, next) => { requests.push(req.path); next() })
  publicService.get('/hls/:slug/playlist.m3u8', (req, res) => {
    if (!['second', 'restoration-case'].includes(req.params.slug)) return res.sendStatus(404)
    res.type('application/vnd.apple.mpegurl').send(
      `#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:${sequence}\n#EXTINF:4,\n${sequence}.ts\n`
    )
  })
  publicService.get('/hls/:slug/:sequence.ts', (req, res) => {
    if (!['second', 'restoration-case'].includes(req.params.slug)) return res.sendStatus(404)
    res.type('video/mp2t').send(segment)
  })
  publicService.get('/snapshots/:slug.jpg', (req, res) => {
    if (!['second', 'restoration-case'].includes(req.params.slug)) return res.sendStatus(404)
    res.set('Last-Modified', new Date(snapshotFresh ? time + 5000 : 0).toUTCString()).type('image/jpeg').send(jpeg)
  })
  const mediaOrigin = await serve(publicService, t)
  const encoderServer = express()
  const secret = 'fixture-westlake-private-control-token'
  encoderServer.use(express.json(), (req, res, next) => {
    if (req.get('Authorization') !== `Bearer ${secret}`) return res.sendStatus(401)
    encoderRequests.push({path: req.path, body: req.body})
    next()
  })
  encoderServer.get('/v1/streams/:id/status', (req, res) => res.json({ready: false, scheduled: false}))
  encoderServer.post('/v1/streams/:id/reload', async (req, res) => {
    const {rows: [row]} = await db.query(
      "SELECT webcam_replacement.configuration($1)->'access' AS access", [req.params.id]
    )
    if (sourceRevision(row.access) !== req.body.revision) return res.sendStatus(409)
    res.json({ready: true, scheduled: false})
  })
  const encoderOrigin = await serve(encoderServer, t)
  const media = makeLiveMedia({streamBase: `${mediaOrigin}/hls/`, snapshotBase: `${mediaOrigin}/snapshots/`, ffmpeg,
    renderPrivateSnapshot: async () => jpeg})
  const cutovers = createCutovers({
    db, media, encoders: encoderClients({'fixture-encoder': encoderOrigin}, secret),
    rollbackKey: randomBytes(32),
    timeoutMs: 60000, now: () => time,
  })
  const app = express()
  app.use(express.json())
  app.use('/v1/replacements', replacementRouter({
    db, cutovers, activationEnabled: true,
    authorize(req, res, next) { req.auth = {payload: {sub: 'fixture-operator'}}; next() },
    authorizeActivation(req, res, next) { next() },
    checkRoute: probeRoutes('192.0.2.0/24', '198.51.100.0/24'),
    probes: {
      validate() {},
      inspect: async () => ({serial_number: reportedSerial, model_number: 'Mockup Model',
        firmware_version: 'Mockup_15_14_13', rtsp_path: '/fixture'}),
      verify: async connection => ({serial: reportedSerial, checks: {
        connectivity: true, onvif: true, rtsp: true, snapshot: true,
        ...(connection.vpn ? {vpn: true, mikrotik: true} : {}),
      }}),
    },
  }))
  const api = await serve(app, t)
  async function request(method, path, body) {
    const response = await fetch(`${api}/v1/replacements${path}`, {method, headers: {'Content-Type': 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body)})
    return {status: response.status, data: await response.json()}
  }
  async function activeConfig(id) {
    return (await db.query('SELECT webcam_replacement.configuration($1) AS cfg', [id])).rows[0].cfg
  }
  async function prepare(original, serial, host, newVpn = false) {
    reportedSerial = serial
    const start = await request('POST', '', {webcamId: original.id})
    assert.equal(start.status, 200)
    const path = `/${start.data.id}`
    const endpoint = {host, http_port: 80, rtsp_port: 554, user: 'fixture', url_rtsp: '', vpn: false}
    const destination = {...endpoint, host: host.replace('192.0.2.', '198.51.100.')}
    const wrongTarget = await request('PUT', path, {
      revision: 0, mode: 'direct', lab: endpoint, target: endpoint, password: 'synthetic-only',
    })
    assert.equal(wrongTarget.status, 409)
    if (newVpn) {
      const profile = 'wgo-m321.vpn-certs.webcamgo.com'
      assert.equal((await request('POST', `${path}/reserve-vpn`, {
        deviceName: 'wgo-m321', vpnProfile: profile,
      })).status, 200)
      const abandonedProfile = await request('PUT', path, {
        revision: 0, mode: 'direct', lab: endpoint, target: destination, password: 'synthetic-only',
      })
      assert.equal(abandonedProfile.status, 409)
      Object.assign(destination, {vpn: true, mikrotik_vpn_ip: '198.51.100.120',
        mikrotik_vpn_cert: profile, mikrotik_user: 'router-fixture', mikrotik_winbox_port: 8291})
    }
    const saved = await request('PUT', path, {
      revision: 0, mode: newVpn ? 'new' : 'direct', lab: endpoint, target: destination,
      password: 'synthetic-only',
    })
    assert.equal(saved.status, 200, JSON.stringify(saved.data))
    const revision = saved.data.revision
    assert.equal((await request('POST', `${path}/verify`, {
      phase: 'lab', revision, password: 'synthetic-only',
    })).status, 200)
    return {id: start.data.id, slug: start.data.test_slug, path, revision, password: 'synthetic-only'}
  }

  const {rows: [original]} = await db.query("SELECT id FROM public.webcams2 WHERE slug = 'second'")
  const before = await activeConfig(original.id)
  const prepared = await prepare(original, 'SITE-FIXTURE', '192.0.2.87', true)
  const {id, path, revision, password} = prepared
  const routerPassword = 'synthetic-router-password'
  assert.deepEqual(await activeConfig(original.id), before)
  assert.equal((await request('POST', `${path}/activate`, {revision, password, installed: false})).status, 400)
  assert.equal(encoderRequests.length, 0)
  assert.equal(requests.length, 0)
  // Neither the public media paths nor the encoder catalog accept the office instance.
  assert.equal((await fetch(`${mediaOrigin}/hls/${prepared.slug}/playlist.m3u8`)).status, 404)
  assert.equal((await fetch(`${mediaOrigin}/snapshots/${prepared.slug}.jpg`)).status, 404)
  assert.equal((await db.query('SELECT id FROM public.webcams2 WHERE id = $1 OR slug = $2', [id, prepared.slug])).rowCount, 0)
  reportedSerial = 'WRONG-DEVICE'
  assert.equal((await request('POST', `${path}/activate`, {revision, password, installed: true})).status, 409)
  assert.deepEqual(await activeConfig(original.id), before)
  assert.equal(encoderRequests.filter(entry => entry.path.endsWith('/reload')).length, 0)
  reportedSerial = 'SITE-FIXTURE'
  const activated = await request('POST', `${path}/activate`, {revision, password, routerPassword, installed: true})
  assert.equal(activated.status, 200, JSON.stringify(activated.data))
  assert.equal(activated.data.cutover.phase, 'encoder')
  assert.equal((await activeConfig(original.id)).access.host, '198.51.100.87')
  assert.equal((await activeConfig(original.id)).access.mikrotik_vpn_cert, 'wgo-m321.vpn-certs.webcamgo.com')
  const {rows: [archive]} = await db.query(`SELECT o.original, c.rollback_credentials
    FROM webcam_replacement.operations o JOIN webcam_replacement.cutovers c ON c.operation_id = o.id
    WHERE o.id = $1`, [id])
  assert.equal(Object.hasOwn(archive.original.access, 'password'), false)
  assert.equal(Object.hasOwn(archive.original.access, 'mikrotik_password'), false)
  assert.match(archive.rollback_credentials, /^[A-Za-z0-9_-]+$/)
  assert.equal(Object.hasOwn(activated.data.cutover, 'rollback_credentials'), false)
  await cutovers.advance(id)
  assert.equal((await request('GET', path)).data.cutover.detail, 'snapshot_not_fresh')
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.test_instances WHERE id = $1', [id])).rowCount, 1)
  // A new JPEG alone does not satisfy the streaming check.
  snapshotFresh = true
  await cutovers.advance(id)
  assert.equal((await request('GET', path)).data.cutover.detail, 'stream_not_advancing')
  sequence++
  await cutovers.advance(id)
  const end = (await request('GET', path)).data
  assert.equal(end.state, 'completed')
  assert.equal(end.cutover.snapshot_mode, 'public')
  const catalog = await request('GET', `/webcams?webcamId=${original.id}`)
  assert.equal(catalog.data[0].operation_id, null)
  assert.equal(catalog.data[0].last_operation_id, id)
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.test_instances WHERE id = $1', [id])).rowCount, 0)
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.vpn_reservations WHERE instance_id = $1', [id])).rowCount, 0)
  assert.ok(encoderRequests.every(entry => entry.path.startsWith(`/v1/streams/${original.id}/`)))
  assert.ok(requests.filter(path => path.includes(prepared.slug)).length === 2)

  const {rows: [other]} = await db.query(`WITH access AS (
    INSERT INTO public.webcam_access (id,host,http_port,rtsp_port,url_rtsp,"user",password,vpn)
    VALUES (gen_random_uuid(),'192.0.2.91',80,554,'/old','fixture','old-synthetic',false) RETURNING id
  ), details AS (
    INSERT INTO public.webcam_details (id, webcam_access_id, in_use, enable_snapshot)
    SELECT gen_random_uuid(), id, true, true FROM access RETURNING id
  ), camera AS (
    INSERT INTO public.webcams2 (id, slug, name, webcam_details_id)
    SELECT gen_random_uuid(), 'restoration-case', 'Fixture restore', id FROM details RETURNING id
  ), link AS (
    INSERT INTO public.encoders_webcams (webcams_id, encoder, encoders_id)
    SELECT camera.id, e.hostname, e.id FROM camera, public.encoders e RETURNING webcams_id
  ) SELECT webcams_id AS id FROM link`)
  const previous = await activeConfig(other.id)
  const failed = await prepare(other, 'RESTORE-FIXTURE', '192.0.2.92')
  snapshotFresh = false
  const result = await request('POST', `${failed.path}/activate`, {
    revision: failed.revision, password: failed.password, installed: true,
  })
  assert.equal(result.status, 200, JSON.stringify(result.data))
  await cutovers.advance(failed.id)
  const applied = await activeConfig(other.id)
  // An envelope from a different operation must not authorize any restoration.
  const {rows: [savedEnvelope]} = await db.query(
    'SELECT rollback_credentials FROM webcam_replacement.cutovers WHERE operation_id = $1', [failed.id]
  )
  await db.query('UPDATE webcam_replacement.cutovers SET rollback_credentials = $2 WHERE operation_id = $1',
    [failed.id, archive.rollback_credentials])
  await request('POST', `${failed.path}/rollback`, {})
  const blocked = await request('GET', failed.path)
  assert.equal(blocked.data.cutover.detail, 'rollback_credentials_unavailable')
  assert.deepEqual(await activeConfig(other.id), applied)
  await db.query(`UPDATE webcam_replacement.cutovers SET rollback_credentials = $2,
    phase = 'media', failure = NULL WHERE operation_id = $1`, [failed.id, savedEnvelope.rollback_credentials])
  time += 61000
  await cutovers.advance(failed.id)
  const rolledBack = (await request('GET', failed.path)).data
  assert.equal(rolledBack.state, 'rolled_back')
  assert.equal(rolledBack.cutover.phase, 'restore_encoder')
  assert.deepEqual(await activeConfig(other.id), previous)
  snapshotFresh = true
  await cutovers.advance(failed.id)
  sequence++
  await cutovers.advance(failed.id)
  assert.equal((await request('GET', failed.path)).data.cutover.phase, 'restored')
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.test_instances WHERE id = $1', [failed.id])).rowCount, 1)
  assert.ok(encoderRequests.some(entry => entry.body?.generation === `${failed.id}:restore`))
})
