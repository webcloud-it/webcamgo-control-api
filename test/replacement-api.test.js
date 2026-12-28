'use strict'

const assert = require('node:assert/strict')
const {generateKeyPairSync, sign} = require('node:crypto')
const {once} = require('node:events')
const {readFileSync} = require('node:fs')
const {createConnection} = require('node:net')
const {dirname, join} = require('node:path')
const {test} = require('node:test')
const express = require('express')
const {Cam} = require('onvif')
const {replacementOnvifConnector} = require('../replacement-onvif')
const {buildDigestAuthHeader} = require('../camera-digest')
const {Pool} = require('pg')
const sharp = require('sharp')
const {replacementRouter, operatorAuthorization} = require('../replacement-api')
const {makeProbes, allowedAddresses} = require('../replacement-probes')

const id = 'c65a862b-c3a7-4a2c-beab-96c8c871fac1'
const slug = 'fixture-camera-test'
const audience = 'https://webcam-replacement.example.test'
const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048})

async function serve(app, t) {
  const server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => {
    server.close(resolve)
    server.closeAllConnections()
  }))
  return `http://127.0.0.1:${server.address().port}`
}

function token(issuer, claims = {}) {
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const iat = Math.floor(Date.now() / 1000)
  const header = encode({alg: 'RS256', kid: 'local-fixture', typ: 'JWT'})
  const payload = encode({
    aud: audience, iss: issuer, sub: 'auth0|fixture-operator', iat, exp: iat + 120,
    'https://webcloud.it/jwt/claims': {roles: ['admin']}, ...claims,
  })
  return `${header}.${payload}.${sign('sha256', Buffer.from(`${header}.${payload}`), privateKey).toString('base64url')}`
}

function post(base, path, body, bearer, headers = {}) {
  return fetch(`${base}${path}`, {method: 'POST', headers: {
    'Content-Type': 'application/json', ...(bearer ? {Authorization: `Bearer ${bearer}`} : {}), ...headers,
  }, body: JSON.stringify(body)})
}

test('only an authorized nominative operator can fetch media by private UUID', async t => {
  const issuerApp = express()
  issuerApp.get('/keys', (req, res) => res.json({
    keys: [{...publicKey.export({format: 'jwk'}), kid: 'local-fixture', use: 'sig', alg: 'RS256'}],
  }))
  const issuer = await serve(issuerApp, t)
  const app = express()
  app.use(express.json())
  let previewCalls = 0
  const calls = []
  const status = {id, test_slug: slug, state: 'preparing', revision: 3,
    lab: {host: '192.0.2.10'}, hardware: {serial_number: 'FIXTURE'},
    original: {access: {}}, webcam_id: '4780c5d3-ad20-48fb-b660-e1206b346156'}
  app.use('/v1/replacements', replacementRouter({
    db: {query: async (sql, args) => {
      calls.push({sql, args})
      if (sql.includes('ORDER BY name, t.id') || args?.[0] === slug) {
        return {rows: [{id, slug, name: 'Fixture camera (test)', access_saved: true}]}
      }
      if (sql.startsWith('SELECT password, router_password') && args?.[0] === id) {
        return {rows: [{password: 'fixture-camera-password'}]}
      }
      return {rows: args?.[0] === id ? [status] : []}
    }},
    authorize: operatorAuthorization({issuer, jwksUri: `${issuer}/keys`, audience}),
    probes: {preview: async (connection, password, expectedSerial, kind) => {
      previewCalls++
      assert.equal(connection.host, '192.0.2.10')
      assert.equal(password, 'fixture-camera-password')
      assert.equal(expectedSerial, 'FIXTURE')
      return Buffer.from(kind === 'video' ? 'fixture mp4 bytes' : 'fixture jpeg bytes')
    }},
  }))
  const root = await serve(app, t)
  const payload = {phase: 'lab', revision: 3, password: 'fixture-camera-password'}
  const privatePath = `/v1/replacements/${id}/preview/`
  const operator = token(issuer)

  for (const kind of ['video', 'snapshot']) {
    assert.equal((await post(root, privatePath + kind, payload)).status, 401)
    assert.equal((await post(root, privatePath + kind, payload, undefined, {'x-api-key': 'legacy-key'})).status, 401)
    assert.equal((await post(root, privatePath + kind, payload, token(issuer, {'https://webcloud.it/jwt/claims': {roles: ['user']}}))).status, 403)
    assert.equal((await post(root, privatePath + kind, payload, token(issuer, {aud: 'another-api'}))).status, 401)
    assert.equal((await post(root, privatePath + kind, payload, token(issuer, {sub: 'machine@clients'}))).status, 403)
    assert.equal((await post(root, `${privatePath}${kind}?access_token=${operator}`, payload)).status, 401)
    assert.equal((await post(root, `/v1/replacements/${slug}/preview/${kind}`, payload, operator)).status, 400)
    assert.equal((await fetch(`${root}/${slug}/${kind}`)).status, 404)
  }
  assert.equal(previewCalls, 0)
  assert.equal(calls.length, 0)
  for (const suffix of ['', `/${slug}`]) {
    const url = `${root}/v1/replacements/test-instances${suffix}`
    assert.equal((await fetch(url)).status, 401)
    assert.equal((await fetch(url, {headers: {Authorization: `Bearer ${token(issuer, {'https://webcloud.it/jwt/claims': {roles: ['user']}})}`}})).status, 403)
    const response = await fetch(url, {headers: {Authorization: `Bearer ${operator}`}})
    const body = await response.json()
    assert.equal((suffix ? body : body[0]).id, id)
    assert.equal(response.headers.get('cache-control'), 'private, no-store')
    assert.doesNotMatch(JSON.stringify(body), /fixture-camera-password/)
  }
  for (const [kind, type] of [['video', 'video/mp4'], ['snapshot', 'image/jpeg']]) {
    const response = await post(root, privatePath + kind, {phase: 'lab', revision: 3}, operator)
    assert.equal(response.status, 200)
    assert.match(response.headers.get('content-type'), new RegExp(type))
    assert.equal(response.headers.get('cache-control'), 'private, no-store')
    assert.match(await response.text(), /^fixture/)
  }
  const activationPath = `/v1/replacements/${id}/activate`
  assert.equal((await post(root, activationPath, {installed: true}, operator)).status, 409)
  assert.equal((await post(root, `/v1/replacements/${id}/site-frames`, {installed: true, revision: 3})).status, 401)
  for (const file of ['index.m3u8', 'init.mp4', 'segment-0000000001.m4s', 'snapshot.jpg']) {
    assert.equal((await fetch(`${root}/v1/replacements/${id}/site-media/${file}`)).status, 401)
  }
})

test('connectivity and snapshot go to the configured endpoint and never use an advertised host', async t => {
  const app = express()
  const jpeg = await sharp({create: {
    width: 32, height: 24, channels: 3, background: '#334433',
  }}).jpeg().toBuffer()
  app.get('/image', (req, res) => res.type('image/jpeg').send(jpeg))
  const fixtureDirectory = join(dirname(require.resolve('onvif/package.json')), 'test', 'serverMockup')
  const operations = ['GetSystemDateAndTime','GetCapabilities','GetServices','GetDeviceInformation',
    'GetProfiles','GetVideoSources','GetStreamUri','GetSnapshotUri']
  const seen = new Set()
  app.post(/^\/onvif\//, express.text({type: '*/*'}), (req, res) => {
    const operation = operations.find(name => new RegExp(`<(?:[a-z]+:)?${name}(?:[ >/])`, 'i').test(req.body))
    if (!operation) return res.sendStatus(400)
    seen.add(operation)
    const fixture = operation === 'GetVideoSources' ? 'GetVideoSourcesEncoder' : operation
    let xml = readFileSync(join(fixtureDirectory, `${fixture}.xml`), 'utf8')
      .replaceAll('http://192.168.68.111/', 'http://advertised.invalid/')
    if (operation === 'GetVideoSources') xml = xml.replace('token="VideoSource0"', 'token="vidsrc0"')
    if (operation === 'GetSnapshotUri') {
      xml = xml.replace(/<tt:Uri>[^<]+<\/tt:Uri>/, '<tt:Uri>http://advertised.invalid/image</tt:Uri>')
    }
    if (operation === 'GetStreamUri') {
      xml = xml.replace(/<tt:Uri>[^<]+<\/tt:Uri>/, '<tt:Uri>rtsp://advertised.invalid/fixture</tt:Uri>')
    }
    res.type('application/soap+xml').send(xml)
  })
  const camera = new URL(await serve(app, t))
  const port = Number(camera.port)
  const allow = allowedAddresses('127.0.0.1/32')
  const fixtureRtspPort = Number(process.env.WEBCAM_TEST_RTSP_PORT || 554)
  const probes = makeProbes({
    authorized: allow, vpnAddresses: () => false,
    connect: async ({ip, port: target, user, pass}) => {
      assert.equal(ip, '127.0.0.1')
      assert.equal(target, port)
      return new Promise((resolve, reject) => {
        new Cam({hostname: ip, port: target, username: user, password: pass, preserveAddress: true},
          function (error) { if (error) reject(error); else resolve(this) })
      })
    },
    fetchCamera: (url, options) => fetch(url, {redirect: options.redirect, signal: options.requestSignal}),
    tcpPing: (host, targetPort) => new Promise(resolve => {
      const socket = createConnection({host, port: targetPort})
      socket.setTimeout(1500)
      const finish = result => { socket.destroy(); resolve(result) }
      socket.once('connect', () => finish(true))
      socket.once('error', () => finish(false))
      socket.once('timeout', () => finish(false))
    }),
    ffmpeg: process.env.WEBCAM_TEST_FFMPEG,
  })
  const connection = {host: '127.0.0.1', http_port: port, rtsp_port: fixtureRtspPort,
    url_rtsp: '/fixture', user: 'test', vpn: false}
  assert.throws(() => probes.validate({...connection, host: 'advertised.invalid'}), /reti autorizzate/)
  await assert.rejects(() => probes.preview(connection, 'fixture', 'OTHER', 'snapshot'), /Seriale diverso/)
  const image = await probes.preview(connection, 'fixture', '00000000', 'snapshot')
  assert.equal((await sharp(image).metadata()).width, 32)
  assert.ok(seen.has('GetDeviceInformation') && seen.has('GetProfiles') && seen.has('GetSnapshotUri'))
  if (process.env.WEBCAM_TEST_RTSP_PORT) {
    const video = await probes.preview(connection, 'fixture', '00000000', 'video')
    assert.match(video.toString('latin1', 0, 40), /ftyp/)
    assert.ok(video.includes(Buffer.from('mdat')))
    const result = await probes.verify(connection, 'fixture')
    assert.deepEqual(result, {serial: '00000000', checks: {
      connectivity: true, onvif: true, rtsp: true, snapshot: true,
    }})
  }
})

test('ordinary and replacement ONVIF use HTTP Digest after WS-UsernameToken rejection', async t => {
  const app = express()
  const fixtures = join(dirname(require.resolve('onvif/package.json')), 'test', 'serverMockup')
  const methods = ['GetSystemDateAndTime', 'GetServices', 'GetProfiles',
    'GetVideoSources', 'GetDeviceInformation', 'GetCapabilities', 'GetStreamUri']
  const seen = new Set()
  let rejectedWsUsername = false
  app.post(/^\/onvif\//, express.text({type: '*/*'}), (req, res) => {
    const method = methods.find(name => req.get('Content-Type').includes(`/${name}"`))
    if (!method) return res.sendStatus(400)
    const wsUsername = req.body.includes('UsernameToken')
    if (wsUsername && method !== 'GetServices') {
      rejectedWsUsername = true
      return res.status(400).type('application/soap+xml').send(
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en">Access denied</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>'
      )
    }
    if (!wsUsername && method !== 'GetSystemDateAndTime' && !req.get('Authorization')) {
      return res.set('WWW-Authenticate', 'Digest realm="fixture", nonce="test", qop="auth"').sendStatus(401)
    }
    if (!wsUsername && method !== 'GetSystemDateAndTime') assert.match(req.get('Authorization'), /^Digest\b/)
    seen.add(method)
    const file = method === 'GetVideoSources' ? 'GetVideoSourcesEncoder' : method
    const xml = readFileSync(join(fixtures, `${file}.xml`), 'utf8')
      .replaceAll('http://192.168.68.111/', 'http://advertised.invalid/')
      .replace('token="VideoSource0"', 'token="vidsrc0"')
    res.type('application/soap+xml').send(xml)
  })

  const root = new URL(await serve(app, t))
  const connect = replacementOnvifConnector(async (url, options) => {
    assert.equal(url.origin, root.origin)
    assert.equal(options.digestOnly, true)
    assert.equal(options.redirect, 'error')
    const request = {method: options.method, body: options.body, headers: options.headers,
      redirect: options.redirect, signal: options.requestSignal}
    const initial = await fetch(url, request)
    if (initial.status !== 401) return initial
    assert.match(initial.headers.get('www-authenticate'), /^Digest\b/)
    await initial.body.cancel()
    return fetch(url, {...request, headers: {...request.headers, Authorization: 'Digest fixture'}})
  })
  const camera = await connect({ip: root.hostname, port: Number(root.port), user: 'test', pass: 'fixture'})
  const info = await new Promise((resolve, reject) =>
    camera.getDeviceInformation((error, value) => error ? reject(error) : resolve(value)))
  assert.equal(info.serialNumber, '00000000')
  assert.equal(rejectedWsUsername, true)
  assert.ok(seen.has('GetDeviceInformation'))
  seen.clear()

  const priorKey = process.env.CONTROL_API_KEY
  process.env.CONTROL_API_KEY = 'test-control-key'
  t.after(() => {
    if (priorKey === undefined) delete process.env.CONTROL_API_KEY
    else process.env.CONTROL_API_KEY = priorKey
  })
  const service = await serve(require('../server'), t)
  const payload = {ip: root.hostname, port: Number(root.port), user: 'test', pass: 'fixture'}
  assert.equal((await post(service, '/onvif', payload)).status, 401)
  assert.equal(seen.size, 0)
  const response = await post(service, '/onvif', payload, undefined, {'x-api-key': 'test-control-key'})
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'private, no-store')
  const discovered = await response.json()
  assert.equal(discovered.success, true)
  assert.equal(discovered.serial_number, '00000000')
  assert.ok(seen.has('GetDeviceInformation'))
})

test('ONVIF HTTP Digest preserves an implicit MD5 challenge on the wire', () => {
  const options = {
    method: 'POST', url: 'http://127.0.0.1/onvif/Media',
    user: 'fixture', pass: 'local-only', challenge: {realm: 'fixture', nonce: 'test', qop: 'auth'},
  }
  const onvif = buildDigestAuthHeader({...options, includeDefaultAlgorithm: false})
  assert.match(onvif, /^Digest .*uri="\/onvif\/Media"/)
  assert.match(onvif, /response="[\da-f]{32}", qop=auth, nc=00000001/)
  assert.doesNotMatch(onvif, /algorithm=/)
  const explicit = {...options, challenge: {...options.challenge, algorithm: 'MD5'}}
  assert.match(buildDigestAuthHeader({...explicit, includeDefaultAlgorithm: false}), /algorithm=MD5/)
  assert.match(buildDigestAuthHeader(options), /algorithm=MD5/)
})

test('VPN ICMP reachability and MikroTik REST authentication are independent', async () => {
  const connection = {host: '172.29.0.47', http_port: 80, rtsp_port: 554, user: 'fixture',
    vpn: true, mikrotik_vpn_ip: '10.29.29.146', mikrotik_user: 'fixture'}
  for (const [vpnReachable, restStatus] of [[true, 401], [false, 200]]) {
    const probes = makeProbes({
      authorized: allowedAddresses('172.29.0.0/16,10.29.29.0/24'),
      vpnAddresses: allowedAddresses('10.29.29.0/24'),
      tcpPing: async host => {
        assert.equal(host, connection.host)
        return true
      },
      vpnPing: async address => {
        assert.equal(address, connection.mikrotik_vpn_ip)
        return vpnReachable
      },
      connect: async () => { throw new Error('camera outside the fixture') },
      fetchCamera: async (url, options) => {
        assert.equal(url.href, 'http://10.29.29.146/rest/system/identity')
        assert.equal(options.redirect, 'error')
        return Response.json({name: 'wgo-fixture'}, {status: restStatus})
      },
    })
    const {checks} = await probes.verify(connection, 'fixture-camera', 'fixture-router')
    assert.equal(checks.vpn, vpnReachable)
    assert.equal(checks.mikrotik, restStatus === 200)
  }
})

test('creates and resumes a private instance against the disposable PostgreSQL schema', {
  skip: !process.env.WEBCAM_TEST_DATABASE_URL,
}, async t => {
  const connectionString = process.env.WEBCAM_TEST_DATABASE_URL
  const localDatabase = new URL(connectionString)
  assert.equal(localDatabase.hostname, '127.0.0.1')
  assert.match(localDatabase.pathname, /^\/webcam_replacement_/)
  const db = new Pool({connectionString})
  t.after(() => db.end())
  const app = express()
  app.use(express.json())
  const issuerApp = express()
  issuerApp.get('/keys', (req, res) => res.json({
    keys: [{...publicKey.export({format: 'jwk'}), kid: 'local-fixture', use: 'sig', alg: 'RS256'}],
  }))
  const issuer = await serve(issuerApp, t)
  const operator = token(issuer)
  app.use('/v1/replacements', replacementRouter({
    db, authorize: operatorAuthorization({issuer, jwksUri: `${issuer}/keys`, audience}),
    probes: {
      validate() {},
      inspect: async () => ({serial_number: 'HTTP-FIXTURE', model_number: 'Mockup Model',
        firmware_version: 'Mockup_15_14_13', rtsp_path: '/fixture'}),
      verify: async () => ({serial: 'HTTP-FIXTURE', checks: {
        connectivity: true, onvif: true, rtsp: true, snapshot: true,
      }}),
    },
  }))
  const root = await serve(app, t)
  const {rows: [original]} = await db.query("SELECT * FROM public.webcams2 WHERE slug = 'fixture'")
  const initial = await db.query('SELECT webcam_replacement.configuration($1) AS cfg', [original.id])
  const start = () => post(root, '/v1/replacements', {webcamId: original.id}, operator)
  const first = await start()
  assert.equal(first.status, 200)
  const row = await first.json()
  assert.equal((await (await start()).json()).id, row.id)
  assert.equal(row.test_slug, 'fixture-test')
  assert.notEqual(row.id, original.id)
  assert.equal((await db.query('SELECT id FROM public.webcams2 WHERE slug = $1', [row.test_slug])).rowCount, 0)
  const address = {host: '192.0.2.86', http_port: 80, rtsp_port: 554, user: 'operator', url_rtsp: '', vpn: false}
  const path = `/v1/replacements/${row.id}`
  const response = await fetch(root + path, {method: 'PUT', headers: {
    'Content-Type': 'application/json', Authorization: `Bearer ${operator}`,
  }, body: JSON.stringify({revision: 0, mode: 'direct', lab: address, target: address, password: 'synthetic-only'})})
  assert.equal(response.status, 200, await response.clone().text())
  const prepared = await response.json()
  assert.equal(prepared.revision, 1)
  assert.equal(prepared.lab.url_rtsp, '/fixture')
  assert.equal((await post(root, `${path}/verify`, {
    phase: 'site', revision: prepared.revision, password: 'synthetic-only',
  }, operator)).status, 400)
  const verified = await post(root, `${path}/verify`, {
    phase: 'lab', revision: prepared.revision, password: 'synthetic-only',
  }, operator)
  assert.equal(verified.status, 200)
  assert.equal((await verified.json()).probes.lab.serial, 'HTTP-FIXTURE')
  assert.deepEqual((await db.query('SELECT webcam_replacement.configuration($1) AS cfg', [original.id])).rows, initial.rows)
})

test('Eastwind preflight uses the catalogued command and rejects 405, redirects and invalid images', async () => {
  const connection = {host:'192.0.2.8',http_port:80,rtsp_port:554,user:'fixture',vpn:false}
  const jpeg = await require('sharp')({create:{width:1600,height:1200,channels:3,background:'blue'}})
    .jpeg().toBuffer()
  const rule = {auth:'digest',url_template:'http://{{host}}:{{httpPort}}/ISAPI/Streaming/channels/101/picture'}
  let calls = 0
  let response = () => new Response(jpeg)
  const probes = require('../replacement-probes').makeProbes({
    authorized: ip => ip === connection.host,
    fetchCamera: async (url, opts) => {
      calls++
      assert.equal(url.href,'http://192.0.2.8/ISAPI/Streaming/channels/101/picture')
      assert.equal(opts.digestOnly,true)
      assert.equal(opts.redirect,'error')
      return response()
    },
  })
  const capture = template => probes.publicationSnapshot(connection,'synthetic',template,AbortSignal.timeout(5000))
  assert.deepEqual(await capture(rule),jpeg)
  response = () => new Response(null,{status:405})
  await assert.rejects(capture(rule),/405/)
  response = () => new Response(Buffer.alloc(12000))
  await assert.rejects(capture(rule),/JPEG/)
  await assert.rejects(capture(undefined),/getSnapshot/)
  await assert.rejects(capture({...rule,url_template:'http://elsewhere.invalid/camera'}),/getSnapshot/)
  assert.equal(calls,3)
})
