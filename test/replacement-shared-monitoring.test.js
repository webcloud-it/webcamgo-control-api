'use strict'

const assert = require('node:assert/strict')
const {randomUUID} = require('node:crypto')
const {once} = require('node:events')
const {test} = require('node:test')
const express = require('express')
const {Pool} = require('pg')
const {createSharedMonitoring} = require('../replacement-shared-monitoring')
const {createReplacementDatabase} = require('../replacement-hasura')

test('ordinary checker transitions are private, opt-in and survive test instance cleanup', {
  skip: !process.env.WEBCAM_TEST_DATABASE_URL,
}, async t => {
  const url = new URL(process.env.WEBCAM_TEST_DATABASE_URL)
  assert.equal(url.hostname, '127.0.0.1')
  assert.match(url.pathname, /^\/webcam_replacement_/)
  const pg = new Pool({connectionString: url.toString()})
  t.after(() => pg.end())
  const db = createReplacementDatabase({
    endpoint: 'https://test.invalid/v1/graphql', secret: 'fixture',
    async fetchImpl(_, {body}) {
      try {
        const {args} = JSON.parse(body)
        const {rows: [row]} = await pg.query(args.sql)
        return Response.json({result_type: 'TuplesOk', result: [['json_agg'], [JSON.stringify(row.coalesce)]]})
      } catch (error) {
        return Response.json({internal: {error: {status_code: error.code}}, detail: error.message}, {status: 400})
      }
    },
  })

  const original = (await pg.query("SELECT id FROM public.webcams2 WHERE slug = 'fixture'")).rows[0].id
  const id = randomUUID()
  await pg.query("SELECT webcam_replacement.begin_or_resume($1,$2,'test-operator')", [original, id])
  const {rows: [current]} = await pg.query('SELECT revision FROM webcam_replacement.test_instances WHERE id = $1', [id])
  const revision = current.revision
  const token = 'isolated-test-checker-service-token'
  const shared = createSharedMonitoring({
    db, token, routerPort: 80,
    monitoring: {
      async candidates() {
        return [{id, slug: 'fixture-test', revision, lab: {host: '192.0.2.2', password: 'withheld'}}]
      },
      async media() {
        return {type: 'image/jpeg', data: Buffer.from('snapshot'), modified: new Date('2026-01-03T11:00:00Z')}
      },
    },
  })
  const app = express()
  app.use(express.json(), shared.router)
  const server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const endpoint = `http://127.0.0.1:${server.address().port}`
  const auth = {Authorization: `Bearer ${token}`}
  const post = (path, body) => fetch(endpoint + path, {method: 'POST',
    headers: {...auth, 'Content-Type': 'application/json'}, body: JSON.stringify(body)})
  const routes = endpoint + '/router-ports'
  assert.equal((await fetch(routes)).status, 401)
  const ports = async () => (await fetch(routes,{headers:auth})).json()
  assert.deepEqual(await ports(), [])
  await pg.query(`UPDATE webcam_replacement.operations SET state='awaiting_live_checks',
    applied_revision=sha256(convert_to(webcam_replacement.configuration(webcam_id)::text,'UTF8')) WHERE id=$1`, [id])
  assert.deepEqual(await ports(), [{webcam_id:original,target:'198.51.100.11',port:80}])
  await pg.query("UPDATE webcam_replacement.operations SET state='completed' WHERE id=$1",[id])
  assert.equal((await ports()).length,1)
  await pg.query("UPDATE webcam_replacement.operations SET state='preparing',applied_revision=NULL WHERE id=$1",[id])
  assert.deepEqual(await ports(), [])
  const privateSnapshot = `/${id}/media/snapshot.jpg`
  assert.equal((await fetch(endpoint + privateSnapshot)).status, 401)
  assert.equal((await fetch(endpoint + privateSnapshot, {method: 'HEAD', headers: auth})).headers.get('last-modified'),
    'Sat, 03 Jan 2026 11:00:00 GMT')
  const candidates = await (await fetch(endpoint, {headers: auth})).json()
  assert.equal(candidates[0].id, id)
  assert.equal(candidates[0].armed_at, null)
  assert.equal(candidates[0].settings.status_stream_notification_threshold, 3600)
  assert.equal(candidates[0].settings.status_stream_online_notify_stability, 300)
  assert.equal(candidates[0].settings.status_snapshot_notification_threshold, 1200)
  assert.doesNotMatch(JSON.stringify(candidates), /withheld/)

  const offline = {revision, type: 'stream', status: 'offline', changed_on: new Date(Date.now() - 1000).toISOString()}
  assert.equal((await post(`/${id}/check`, offline)).status, 204)
  assert.equal((await post(`/${id}/check`, offline)).status, 204)
  let events = await shared.history(id, revision)
  assert.equal(events.length, 1)
  assert.deepEqual(await (await post(`/${id}/notification-claim`, {logId: events[0].id})).json(), {claimed: false})
  await shared.save(id, revision, {notifications_enabled: true, status_stream_notification_threshold: 150})
  const online = {...offline, status: 'online', changed_on: new Date(Date.now() + 1000).toISOString()}
  assert.equal((await post(`/${id}/check`, online)).status, 204)
  events = await shared.history(id, revision)
  assert.deepEqual(events.map(entry => entry.status), ['online', 'offline'])
  const currentLog = {logId: events[0].id}
  assert.deepEqual(await (await post(`/${id}/notification-claim`, currentLog)).json(), {claimed: true})
  assert.deepEqual(await (await post(`/${id}/notification-claim`, currentLog)).json(), {claimed: false})
  assert.equal((await post(`/${id}/notified`, currentLog)).status, 204)
  assert.equal((await shared.status(id, revision)).last_notified.stream, 'online')
  await pg.query(`INSERT INTO public.webcam_access (id, host, "user", password)
    VALUES ($1::uuid,'replacement-' || $1::uuid::text || '.invalid','replacement','fixture')`, [id])
  await pg.query(`INSERT INTO public.mikrotik_traffic_logs (webcam_access_id, interface_name, rx_bytes, tx_bytes, logged_at)
    VALUES ($1,'ether1',500,100,now())`, [id])
  const traffic = await shared.trafficHistory(id)
  assert.equal(traffic[0].rx_bytes, '500')
  assert.deepEqual(await shared.trafficHistory(original), [])
  await pg.query('DELETE FROM public.webcam_access WHERE id = $1', [id])
  assert.equal((await pg.query('SELECT id FROM public.mikrotik_traffic_logs WHERE webcam_access_id = $1', [id])).rowCount, 0)
  assert.deepEqual(await shared.trafficHistory(id), traffic)
  await pg.query('DELETE FROM webcam_replacement.test_instances WHERE id = $1', [id])
  assert.equal((await shared.history(id, revision)).length, 2)
  assert.equal((await pg.query('SELECT id FROM public.webcams2 WHERE id = $1', [id])).rowCount, 0)
})
