'use strict'

const assert = require('node:assert/strict')
const {spawnSync} = require('node:child_process')
const {once} = require('node:events')
const {test} = require('node:test')
const express = require('express')
const {Pool} = require('pg')
const sharp = require('sharp')
const {replacementRouter, probeRoutes} = require('../replacement-api')
const {makeLiveMedia, parsePlaylist} = require('../replacement-live-media')
const {createCutovers, encoderClients, sourceRevision} = require('../replacement-cutover')
const {createReplacementDatabase} = require('../replacement-hasura')
const {createReplacementMonitoring} = require('../replacement-monitoring')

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
  await db.query(`
    CREATE TABLE public.webcam_http_api_commands (id integer PRIMARY KEY, name text);
    CREATE TABLE public.webcam_http_api (webcam_brands_id uuid, webcam_models_id uuid,
      webcam_software_id uuid, webcam_http_api_commands_id integer, url_template text, auth text);
    INSERT INTO public.webcam_http_api_commands VALUES (1,'getSnapshot');
    WITH brand AS (INSERT INTO public.webcam_brands VALUES (gen_random_uuid(),'Test') RETURNING id)
    UPDATE public.webcam_models SET webcam_brands_id=brand.id FROM brand WHERE model_number='Mockup Model';
    INSERT INTO public.webcam_http_api SELECT webcam_brands_id,NULL,NULL,1,'generic','digest'
      FROM public.webcam_models WHERE model_number='Mockup Model';
    INSERT INTO public.webcam_http_api SELECT webcam_brands_id,id,NULL,1,'model','digest'
      FROM public.webcam_models WHERE model_number='Mockup Model';
    INSERT INTO public.webcam_software (webcam_models_id, firmware_version)
      SELECT id,'Mockup_15_14_13' FROM public.webcam_models WHERE model_number='Mockup Model'
      ON CONFLICT DO NOTHING;
    INSERT INTO public.webcam_http_api SELECT m.webcam_brands_id,m.id,s.id,1,'firmware','digest'
      FROM public.webcam_models m JOIN public.webcam_software s ON s.webcam_models_id=m.id
      WHERE s.firmware_version='Mockup_15_14_13';
  `)
  let rejectPublication = false
  const statements = []
  const hasura = createReplacementDatabase({
    endpoint: 'https://webcamgo.example.test/v1/graphql', secret: 'fixture-hasura',
    async fetchImpl(url, request) {
      assert.equal(url.pathname, '/v1/query')
      assert.equal(request.headers['x-hasura-admin-secret'], 'fixture-hasura')
      const {type, args} = JSON.parse(request.body)
      assert.equal(type, 'run_sql')
      statements.push(args.sql)
      try {
        const {rows} = await db.query(args.sql)
        return Response.json({result_type: 'TuplesOk', result: [['json_agg'], [JSON.stringify(rows[0].coalesce)]]})
      } catch (error) {
        return Response.json({internal: {error: {status_code: error.code}}}, {status: 400})
      }
    },
  })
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
    db: hasura, media, encoders: encoderClients({'fixture-encoder': encoderOrigin}, secret),
    timeoutMs: 180000, now: () => time,
  })
  const app = express()
  app.use(express.json())
  let monitoredHost
  const monitoring = createReplacementMonitoring({
    db: hasura,
    encoders: {
      privateHost: names => names[0],
      async privateRequest(_, __, {method, file, body}) {
        if (method === 'DELETE') return Response.json({})
        if (method === 'PUT') {
          monitoredHost = body.access.host
          return Response.json({ready: true})
        }
        assert.equal(file, 'index.m3u8')
        const content = '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:4,\nsegment-0000000001.m4s\n'
        return new Response(content, {headers: {'content-length': Buffer.byteLength(content)}})
      },
    },
    probes: {
      validate() {},
      inspect: async () => ({serial_number: reportedSerial, snapshot_path: '/snapshot'}),
      snapshot: async () => jpeg,
      network: async () => ({connectivity: true}),
    },
  })
  app.use('/v1/replacements', replacementRouter({
    db: hasura, cutovers, activationEnabled: true, monitoring, siteReviewRequired: true,
    authorize(req, res, next) {
      req.auth = {payload: {sub: req.get('Fixture-operator') || 'fixture-field-operator'}}
      next()
    },
    async renderMaskedSnapshot(slug, captured) {
      assert.ok(['second', 'restoration-case'].includes(slug))
      assert.deepEqual(captured, jpeg)
      return sharp(captured).negate().png().toBuffer()
    },
    checkRoute: probeRoutes('192.0.2.0/24', '198.51.100.0/24'),
    probes: {
      validate() {},
      inspect: async () => ({serial_number: reportedSerial, model_number: 'Mockup Model',
        firmware_version: 'Mockup_15_14_13', rtsp_path: '/fixture'}),
      publicationSnapshot: async (connection, password, rule) => {
        assert.equal(rule.url_template, 'firmware')
        assert.equal(rule.auth, 'digest')
        assert.equal(password, 'synthetic-only')
        assert.match(connection.host, /^(198\.51\.100|192\.0\.2)\./)
        if (rejectPublication) throw Object.assign(new Error('HTTP 405'), {status:422})
        return jpeg
      },
      preview: async (connection, password, serial, kind) => {
        assert.match(connection.host, /^(198\.51\.100|192\.0\.2)\./)
        assert.equal(password, 'synthetic-only')
        assert.equal(serial, reportedSerial)
        assert.equal(kind, 'snapshot')
        return jpeg
      },
      verify: async connection => ({serial: reportedSerial, checks: {
        connectivity: true, onvif: true, rtsp: true, snapshot: true,
        ...(connection.vpn ? {vpn: true, mikrotik: true} : {}),
      }}),
    },
  }))
  const api = await serve(app, t)
  async function request(method, path, body, operator = 'fixture-field-operator') {
    const response = await fetch(`${api}/v1/replacements${path}`, {method,
      headers: {'Content-Type': 'application/json', 'Fixture-operator': operator},
      body: body === undefined ? undefined : JSON.stringify(body)})
    return {status: response.status, data: await response.json()}
  }
  async function activeConfig(id) {
    return (await db.query('SELECT webcam_replacement.configuration($1) AS cfg', [id])).rows[0].cfg
  }
  async function stage(id, password, routerPassword = null) {
    // The existing Directus item API creates this row. The Hasura transport sees only its ID.
    await db.query(`INSERT INTO public.webcam_access (id, host, http_port, rtsp_port, "user", password, mikrotik_password)
      VALUES ($1, $2, 80, 554, 'replacement', $3, $4)`,
    [id, `replacement-${id}.invalid`, password, routerPassword])
  }
  async function prepare(original, serial, host, newVpn = false) {
    reportedSerial = serial
    const start = await request('POST', '', {webcamId: original.id})
    assert.equal(start.status, 200)
    const path = `/${start.data.id}`
    const endpoint = {host, http_port: 80, rtsp_port: 554, user: 'fixture', url_rtsp: '', vpn: false}
    const destination = {...endpoint, host: host.replace('192.0.2.', '198.51.100.')}
    const inlineCredentials = await request('PUT', path, {
      revision: 0, mode: 'direct', lab: {...endpoint, url_rtsp: 'rtsp://camera:inline-secret@192.0.2.87/stream'},
      target: destination, password: 'synthetic-only',
    })
    assert.equal(inlineCredentials.status, 400)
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
  await db.query(`UPDATE public.webcam_details SET mask_params_id = gen_random_uuid()
    WHERE id = (SELECT webcam_details_id FROM public.webcams2 WHERE id = $1)`, [original.id])
  const before = await activeConfig(original.id)
  const prepared = await prepare(original, 'SITE-FIXTURE', '192.0.2.87', true)
  const {id, path, revision, password} = prepared
  const routerPassword = 'synthetic-router-password'
  assert.deepEqual(await activeConfig(original.id), before)
  await stage(id, password, routerPassword)
  const capture = await fetch(`${api}/v1/replacements${path}/preview/snapshot-masked`, {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({phase: 'lab', revision}),
  })
  assert.equal(capture.status, 200)
  assert.match(capture.headers.get('content-type'), /image\/png/)
  assert.equal(capture.headers.get('cache-control'), 'private, no-store')
  assert.equal((await sharp(Buffer.from(await capture.arrayBuffer())).metadata()).format, 'png')
  assert.deepEqual(await activeConfig(original.id), before)
  const activation = {revision, accessId: id, installed: true, framingConfirmed: true, maskConfirmed: true}
  assert.equal((await request('POST', `${path}/activate`, {...activation, installed: false})).status, 400)
  assert.equal((await request('POST', `${path}/activate`, {...activation, accessId: before.access_id})).status, 409)
  assert.equal(encoderRequests.length, 0)
  assert.equal(requests.length, 0)
  // Neither the public media paths nor the encoder catalog accept the office instance.
  assert.equal((await fetch(`${mediaOrigin}/hls/${prepared.slug}/playlist.m3u8`)).status, 404)
  assert.equal((await fetch(`${mediaOrigin}/snapshots/${prepared.slug}.jpg`)).status, 404)
  assert.equal((await db.query('SELECT id FROM public.webcams2 WHERE id = $1 OR slug = $2', [id, prepared.slug])).rowCount, 0)
  await monitoring.reconcile()
  assert.equal(monitoredHost, '192.0.2.87')
  assert.equal((await request('POST', `${path}/site-frames`, {installed: true, revision})).status, 409)
  assert.equal((await request('POST', `${path}/verify`, {phase: 'site', revision, installed: false})).status, 400)
  assert.equal((await request('POST', `${path}/verify`, {phase: 'site', revision, installed: true})).status, 200)
  await monitoring.reconcile()
  assert.equal(monitoredHost, '198.51.100.87')
  assert.equal((await request('GET', path)).data.site_live_ready, true)
  const live = await fetch(`${api}/v1/replacements${path}/site-media/index.m3u8`)
  assert.equal(live.status, 200)
  assert.equal(live.headers.get('cache-control'), 'private, no-store')
  assert.match(await live.text(), /segment-0000000001/)
  const frames = await request('POST', `${path}/site-frames`, {installed: true, revision})
  assert.equal(frames.status, 200)
  assert.deepEqual(Buffer.from(frames.data.image, 'base64'), jpeg)
  assert.equal((await sharp(Buffer.from(frames.data.masked, 'base64')).metadata()).format, 'png')
  assert.equal((await request('POST', `${path}/activate`, activation, 'fixture-another-operator')).status, 409)
  assert.equal((await request('POST', `${path}/activate`, {...activation, maskConfirmed: false})).status, 409)
  reportedSerial = 'WRONG-DEVICE'
  assert.equal((await request('POST', `${path}/activate`, activation)).status, 409)
  assert.deepEqual(await activeConfig(original.id), before)
  assert.equal(encoderRequests.filter(entry => entry.path.endsWith('/reload')).length, 0)
  reportedSerial = 'SITE-FIXTURE'
  assert.equal((await request('POST', `${path}/verify`, {phase: 'site', revision, installed: true})).status, 200)
  assert.equal((await request('POST', `${path}/site-frames`, {installed: true, revision})).status, 200)
  rejectPublication = true
  const refused = await request('POST', path+'/activate', activation)
  assert.equal(refused.status,422)
  assert.match(refused.data.message,/405/)
  assert.deepEqual(await activeConfig(original.id),before)
  assert.equal((await request('GET',path)).data.probes.site.checks.snapshot,false)
  rejectPublication = false
  assert.equal((await request('POST', path+'/verify',{phase:'site',revision,installed:true})).status,200)
  assert.equal((await request('POST', path+'/site-frames',{revision,installed:true})).status,200)
  const activated = await request('POST', `${path}/activate`, activation)
  assert.equal(activated.status, 200, JSON.stringify(activated.data))
  assert.equal(activated.data.cutover.phase, 'encoder')
  assert.equal((await activeConfig(original.id)).access.host, '198.51.100.87')
  assert.equal((await activeConfig(original.id)).access_id, before.access_id)
  assert.equal((await activeConfig(original.id)).details, before.details)
  assert.equal((await activeConfig(original.id)).access.mikrotik_vpn_cert, 'wgo-m321.vpn-certs.webcamgo.com')
  const {rows: [archive]} = await db.query(
    'SELECT original, previous_access_id FROM webcam_replacement.operations WHERE id = $1', [id]
  )
  assert.equal(Object.hasOwn(archive.original.access, 'password'), false)
  assert.equal(Object.hasOwn(archive.original.access, 'mikrotik_password'), false)
  assert.equal(Object.hasOwn(activated.data, 'previous_access_id'), false)
  assert.notEqual(archive.previous_access_id, before.access_id)
  assert.equal((await db.query('SELECT 1 FROM public.webcam_access WHERE id = $1', [id])).rowCount, 1)
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.inventory_updates WHERE operation_id = $1', [id])).rowCount, 0)
  await cutovers.advance(id)
  assert.equal((await request('GET', path)).data.cutover.detail, 'snapshot_not_fresh')
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.test_instances WHERE id = $1', [id])).rowCount, 1)
  // The next public JPEG can arrive after the ordinary stream deadline.
  sequence++
  await cutovers.advance(id)
  const extended = (await request('GET', path)).data.cutover
  assert.equal(Date.parse(extended.deadline) - Date.parse(extended.started_at), 420000)
  time += 301000
  sequence++
  await cutovers.advance(id)
  assert.equal((await request('GET', path)).data.cutover.deadline, extended.deadline)
  // A new JPEG alone does not satisfy the streaming check.
  snapshotFresh = true
  await cutovers.advance(id)
  assert.equal((await request('GET', path)).data.cutover.detail, 'stream_not_advancing')
  sequence++
  await cutovers.advance(id)
  const end = (await request('GET', path)).data
  assert.equal(end.state, 'completed')
  assert.equal(end.cutover.snapshot_mode, 'public')
  assert.equal(end.inventory_state, 'pending')
  const {status: claimed, data: update} = await request('POST', `${path}/inventory`, {})
  assert.equal(claimed, 200)
  assert.equal(update.serial, 'SITE-FIXTURE')
  assert.equal(update.address, '198.51.100.87')
  assert.equal(update.router, 'wgo-m321')
  assert.equal((await request('POST', `${path}/inventory`, {})).status, 409)
  await request('POST', `${path}/inventory`, {lease: update.lease, synced: false})
  const resumedOutcome = await request('GET', path, undefined, 'fixture-office-operator')
  assert.equal(resumedOutcome.data.inventory_state, 'pending')
  const retried = await request('POST', `${path}/inventory`, {}, 'fixture-office-operator')
  assert.equal(retried.status, 200)
  assert.notEqual(retried.data.lease, update.lease)
  assert.equal((await request('POST', `${path}/inventory`, {lease: update.lease, synced: true})).status, 409)
  assert.equal((await request('POST', `${path}/inventory`, {
    lease: retried.data.lease, synced: true,
  }, 'fixture-office-operator')).data.inventory_state, 'synced')
  const catalog = await request('GET', `/webcams?webcamId=${original.id}`)
  assert.equal(catalog.data[0].operation_id, null)
  assert.equal(catalog.data[0].last_operation_id, id)
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.test_instances WHERE id = $1', [id])).rowCount, 0)
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.vpn_reservations WHERE instance_id = $1', [id])).rowCount, 0)
  assert.equal((await db.query('SELECT 1 FROM public.webcam_access WHERE id = $1', [id])).rowCount, 0)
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
  await stage(failed.id, failed.password)
  assert.equal((await request('POST', `${failed.path}/verify`, {
    phase: 'site', revision: failed.revision, installed: true,
  })).status, 200)
  await monitoring.reconcile()
  assert.equal((await request('POST', `${failed.path}/site-frames`, {installed: true, revision: failed.revision})).status, 200)
  snapshotFresh = false
  const result = await request('POST', `${failed.path}/activate`, {
    ...activation, revision: failed.revision, accessId: failed.id,
  })
  assert.equal(result.status, 200, JSON.stringify(result.data))
  await cutovers.advance(failed.id)
  time += 181000
  await cutovers.advance(failed.id)
  const rolledBack = (await request('GET', failed.path)).data
  assert.equal(rolledBack.state, 'rolled_back')
  assert.equal(rolledBack.cutover.phase, 'restore_encoder')
  assert.deepEqual(await activeConfig(other.id), previous)
  snapshotFresh = true
  await cutovers.advance(failed.id)
  sequence++
  await cutovers.advance(failed.id)
  const outcome = rolledBack
  const reopen = {revision: failed.revision, startedAt: outcome.cutover.started_at}
  const reopened = await request('GET', failed.path)
  assert.equal(reopened.data.previous_attempt.phase,'restored')
  assert.ok(encoderRequests.some(entry => entry.body?.generation === `${failed.id}:restore`))
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.inventory_updates WHERE operation_id = $1', [failed.id])).rowCount, 0)
  assert.equal(reopened.data.state, 'preparing')
  assert.equal(reopened.data.id, failed.id)
  assert.equal(reopened.data.access_saved, true)
  assert.deepEqual(reopened.data.target, outcome.target)
  assert.deepEqual(reopened.data.hardware, outcome.hardware)
  assert.deepEqual(reopened.data.probes.lab, outcome.probes.lab)
  assert.equal(reopened.data.probes.site, undefined)
  assert.equal(reopened.data.cutover, null)
  assert.deepEqual(await activeConfig(other.id), previous)
  assert.equal((await request('GET', '/test-instances/' + outcome.test_slug)).status, 200)
  assert.equal((await request('POST', failed.path + '/reopen', reopen)).status, 409)
  assert.equal((await request('POST', failed.path + '/activate', {...activation, revision: failed.revision, accessId: failed.id})).status, 409)
  assert.equal((await db.query('SELECT 1 FROM webcam_replacement.attempt_history WHERE operation_id=$1', [failed.id])).rowCount, 1)
  // The same staged credentials and UUID must support a second, fully reviewed attempt.
  const siteAgain = {phase:'site', revision: failed.revision, installed:true}
  assert.equal((await request('POST', failed.path + '/verify', siteAgain)).status,200)
  await monitoring.reconcile()
  assert.equal((await request('POST', failed.path + '/site-frames', siteAgain)).status,200)
  const again = await request('POST', failed.path + '/activate', {...activation, revision: failed.revision, accessId:failed.id})
  assert.equal(again.status,200,JSON.stringify(again.data))
  assert.equal((await request('POST', failed.path + '/rollback', {startedAt:reopen.startedAt})).status,409)
  snapshotFresh = false
  await cutovers.advance(failed.id)
  sequence++
  await cutovers.advance(failed.id)
  time += 421000
  sequence++
  await cutovers.advance(failed.id)
  const timedOut = (await request('GET', failed.path)).data
  assert.equal(timedOut.cutover.detail,'snapshot_not_fresh')
  assert.equal(timedOut.cutover.phase,'snapshot_decision')
  const decision = {startedAt:timedOut.cutover.started_at,decisionAt:timedOut.cutover.updated_at}
  time += 900000
  await cutovers.processPending()
  await cutovers.advance(failed.id)
  assert.deepEqual((await request('GET',failed.path)).data.cutover,timedOut.cutover)
  assert.notDeepEqual(await activeConfig(other.id), previous)
  assert.equal((await request('POST',failed.path+'/retry-snapshot',reopen)).status,409)
  assert.equal((await request('POST',failed.path+'/retry-snapshot',decision)).data.cutover.phase,'media')
  assert.equal((await request('POST',failed.path+'/rollback',decision)).status,409)
  sequence++
  await cutovers.advance(failed.id)
  time += 421000
  sequence++
  await cutovers.advance(failed.id)
  const pending = (await request('GET',failed.path)).data.cutover
  assert.equal(pending.phase,'snapshot_decision')
  assert.equal((await request('POST',failed.path+'/retry-snapshot',decision)).status,409)
  assert.equal((await request('POST',failed.path+'/rollback',{...decision, decisionAt:pending.updated_at})).status,200)
  assert.deepEqual(await activeConfig(other.id), previous)
  await cutovers.advance(failed.id)
  time += 181000
  await cutovers.processPending()
  const back = (await request('GET',failed.path)).data
  assert.equal(back.state,'preparing')
  assert.equal(back.previous_attempt.phase,'restore_blocked')
  assert.equal(back.previous_attempt.detail,'reconnect_previous_device')
  assert.equal(back.previous_attempt.failure,'operator_requested')
  assert.equal(back.access_saved,true)
  assert.equal(back.probes.site,undefined)
  assert.deepEqual(back.target,outcome.target)
  assert.deepEqual(back.probes.lab,outcome.probes.lab)
  assert.equal((await request('GET','/test-instances/'+outcome.test_slug)).status,200)
  assert.deepEqual(await activeConfig(other.id), previous)
  for (const password of [prepared.password, routerPassword, previous.access.password]) {
    assert.ok(statements.every(sql => !sql.includes(password) && !sql.includes(Buffer.from(password).toString('base64'))))
  }
})
