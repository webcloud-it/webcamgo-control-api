'use strict'

const assert = require('node:assert/strict')
const {test} = require('node:test')
const {createReplacementMonitoring} = require('../replacement-monitoring')

test('samples private media and disables serving it at cutover', async () => {
  const id = 'c65a862b-c3a7-4a2c-beab-96c8c871fac1'
  const row = {id, revision: 1, serial: 'fixture', lab: {host: '192.0.2.10', user: 'operator', rtsp_port: 554, url_rtsp: '/stream'},
    password: 'fixture', version: '2', encoders: ['encoder']}
  let candidates = [row]
  let now = Date.now()
  let playlist = '#EXTM3U\n#EXT-X-MAP:URI="init.mp4"\n#EXTINF:4.000,\nsegment-0000000001.m4s\n'
  const samples = []
  const requests = []
  const db = {query: async (sql, args) => {
    if (sql.includes('FROM webcam_replacement.test_instances t')) return {rows: candidates}
    if (sql.includes('record_monitor_sample')) {
      assert.equal(args[0], id)
      assert.equal(args[1], 1)
      samples.unshift({sampled_at: args[2], checks: args[3], traffic: JSON.parse(args[4])})
      return {rows: []}
    }
    return {rows: samples}
  }}
  const monitoring = createReplacementMonitoring({db, now: () => now,
    encoders: {privateHost: names => names[0], privateRequest: async (host, instance, {method, file, body}) => {
      assert.equal(host, 'encoder')
      assert.equal(instance, id)
      requests.push(method || file)
      if (method === 'PUT') {
        assert.deepEqual(body.encoding, {height: 720, fps: 15, bitrate: 1600})
        assert.equal(body.access.host, '192.0.2.10')
        return Response.json({ready: true})
      }
      if (method === 'DELETE') return Response.json({})
      assert.equal(file, 'index.m3u8')
      return new Response(playlist, {headers: {'content-length': Buffer.byteLength(playlist)}})
    }},
    probes: {validate() {}, inspect: async () => ({serial_number: 'FIxture', snapshot_path: '/snapshot'}),
      snapshot: async () => Buffer.from('snapshot'), network: async () => ({connectivity: true})},
  })
  await monitoring.reconcile()
  now += 60000
  await monitoring.reconcile()
  assert.equal((await monitoring.status(row)).samples, 2)
  assert.equal((await monitoring.status(row)).stream_uptime, 1)
  assert.deepEqual((await monitoring.media({...row, state: 'preparing'}, 'index.m3u8')).data, Buffer.from(playlist))
  playlist += 'https://outside.example/other.m4s\n'
  await assert.rejects(monitoring.media({...row, state: 'preparing'}, 'index.m3u8'), /non valida/)
  assert.equal((await monitoring.media({...row, state: 'preparing'}, 'snapshot.jpg')).data.toString(), 'snapshot')
  await assert.rejects(monitoring.media({...row, state: 'awaiting_live_checks'}, 'index.m3u8'), /non disponibile/)
  candidates = []
  await monitoring.reconcile()
  assert.equal(requests.at(-1), 'DELETE')
  await assert.rejects(monitoring.media({...row, state: 'preparing'}, 'snapshot.jpg'), /non disponibile/)
})
