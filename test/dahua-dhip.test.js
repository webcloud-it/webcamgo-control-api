const assert = require('node:assert/strict')
const net = require('node:net')
const test = require('node:test')

const {
  decodePacket,
  dvripLoginHash,
  encodePacket,
  gen1Hash,
  loginHash,
  rebootViaDhip,
} = require('../dahua-dhip')

const REALM = 'Login to 3D00837PAA00157'
const RANDOM = '1234567890'

function fakeCamera({password = 'segreto', onReboot = 'answer', garbage = false} = {}) {
  const calls = []
  const server = net.createServer(socket => {
    let buffer = Buffer.alloc(0)
    socket.on('error', () => {})
    socket.on('data', chunk => {
      if (garbage) return socket.write('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n0123456789')
      buffer = Buffer.concat([buffer, chunk])
      let decoded = decodePacket(buffer)
      while (decoded) {
        buffer = decoded.rest
        const {payload} = decoded.packet
        calls.push(payload)
        const reply = body =>
          socket.write(encodePacket({session: 77, id: payload.id, payload: {id: payload.id, session: 77, ...body}}))
        if (payload.method === 'global.login' && !payload.params.password) {
          reply({
            result: false,
            error: {code: 268632079, message: 'Component error: login challenge!'},
            params: {realm: REALM, random: RANDOM, encryption: 'Default'},
          })
        } else if (payload.method === 'global.login') {
          const expected = loginHash({user: 'admin', pass: password, realm: REALM, random: RANDOM})
          if (payload.params.password === expected) reply({result: true, params: {keepAliveInterval: 60}})
          else reply({result: false, error: {code: 268632085, message: 'User or password not valid!'}})
        } else if (payload.method === 'magicBox.reboot') {
          if (onReboot === 'answer') reply({result: true})
          else socket.destroy()
        }
        decoded = decodePacket(buffer)
      }
    })
  })
  return new Promise(resolve =>
    server.listen(0, '127.0.0.1', () => resolve({server, calls, port: server.address().port}))
  )
}

test('il pacchetto ha intestazione DHIP di 32 byte e si rilegge', () => {
  const packet = encodePacket({session: 5, id: 9, payload: {method: 'x'}})
  assert.equal(packet.subarray(0, 8).toString('hex'), '2000000044484950')
  assert.equal(packet.readUInt32LE(16), packet.length - 32)
  assert.equal(decodePacket(packet.subarray(0, 40)), null)
  assert.deepEqual(decodePacket(packet).packet, {session: 5, id: 9, payload: {method: 'x'}})
})

test('accesso con sfida e riavvio confermato', async t => {
  const camera = await fakeCamera()
  t.after(() => camera.server.close())
  const result = await rebootViaDhip({host: '127.0.0.1', port: camera.port, user: 'admin', pass: 'segreto'})
  assert.deepEqual(result, {confirmed: true, protocol: 'dhip'})
  assert.deepEqual(
    camera.calls.map(call => call.method),
    ['global.login', 'global.login', 'magicBox.reboot']
  )
  assert.equal(camera.calls[2].session, 77)
})

test('la camera che chiude la connessione al riavvio vale come riavvio inviato', async t => {
  const camera = await fakeCamera({onReboot: 'drop'})
  t.after(() => camera.server.close())
  const result = await rebootViaDhip({host: '127.0.0.1', port: camera.port, user: 'admin', pass: 'segreto'})
  assert.deepEqual(result, {confirmed: false, protocol: 'dhip'})
})

test('password sbagliata: errore di accesso, nessun riavvio', async t => {
  const camera = await fakeCamera()
  t.after(() => camera.server.close())
  await assert.rejects(
    rebootViaDhip({host: '127.0.0.1', port: camera.port, user: 'admin', pass: 'altra'}),
    {code: 'login_failed'}
  )
  assert.equal(camera.calls.some(call => call.method === 'magicBox.reboot'), false)
})

test('porta che non parla DHIP e porta chiusa danno errori distinti', async t => {
  const camera = await fakeCamera({garbage: true})
  t.after(() => camera.server.close())
  await assert.rejects(
    rebootViaDhip({host: '127.0.0.1', port: camera.port, user: 'admin', pass: 'x'}),
    {code: 'not_dahua'}
  )
  const closed = await fakeCamera()
  const closedPort = closed.port
  await new Promise(resolve => closed.server.close(resolve))
  await assert.rejects(
    rebootViaDhip({host: '127.0.0.1', port: closedPort, user: 'admin', pass: 'x', timeoutMs: 1500}),
    {code: 'port_unreachable'}
  )
})

// Camera con firmware vecchio: muta sul dialogo DHIP, risponde solo a quello binario DVRIP.
function fakeLegacyCamera({password = 'segreto', ignoreReboot = false} = {}) {
  const seen = []
  let rebooting = false
  const server = net.createServer(socket => {
    socket.on('error', () => {})
    socket.on('data', chunk => {
      if (chunk[0] === 0x20) return seen.push('dhip')
      if (chunk[0] === 0x60) {
        seen.push(`reboot:${chunk.subarray(0, 32).toString('hex')}`)
        rebooting = !ignoreReboot
        return
      }
      if (chunk[0] === 0xa1) {
        seen.push('keepalive')
        if (!rebooting) socket.write(Buffer.concat([Buffer.from([0xb1, 0, 0, 0x68]), Buffer.alloc(28)]))
        return
      }
      const reply = (bytes, body = Buffer.alloc(0)) => {
        const header = Buffer.alloc(32)
        Buffer.from(bytes).copy(header, 0)
        header.writeUInt32LE(body.length, 4)
        return header
      }
      if (chunk[0] === 0xa0 && chunk[1] === 0x01) {
        seen.push('realm')
        const body = Buffer.from(`Realm:${REALM}\r\nRandom:${RANDOM}\r\n\r\n`, 'latin1')
        socket.write(Buffer.concat([reply([0xb0, 0x00, 0x00, 0x58], body), body]))
      } else if (chunk[0] === 0xa0 && chunk[1] === 0x05) {
        seen.push('login')
        const sent = chunk.subarray(32, 32 + chunk.readUInt32LE(4)).toString('latin1')
        const good = sent === dvripLoginHash({user: 'admin', pass: password, realm: REALM, random: RANDOM})
        const header = reply([0xb0, 0x00, 0x00, 0x58])
        header.writeUInt8(good ? 0x00 : 0x01, 8)
        header.writeUInt8(good ? 0x08 : 0x00, 9)
        header.writeUInt32LE(4242, 16)
        Buffer.from([0x06, 0x00, 0xf9, 0x00]).copy(header, 24)
        socket.write(header)
      } else if (chunk[0] === 0xf6) {
        const payload = JSON.parse(chunk.subarray(32, 32 + chunk.readUInt32LE(4)).toString('utf8'))
        seen.push(`${payload.method}@${chunk.readUInt32LE(24)}`)
        const body = Buffer.from(JSON.stringify({id: payload.id, result: true, session: 4242}))
        const header = reply([0xf6, 0x00, 0x00, 0x00], body)
        header.writeUInt32LE(body.length, 16)
        socket.write(Buffer.concat([header, body]))
      }
    })
  })
  return new Promise(resolve =>
    server.listen(0, '127.0.0.1', () => resolve({server, seen, port: server.address().port}))
  )
}

test('hash gen1 Dahua noto', () => {
  assert.equal(gen1Hash('admin'), '6QNMIQGe')
})

test('camera muta sul DHIP: accesso e riavvio con il dialogo binario', async t => {
  const camera = await fakeLegacyCamera()
  t.after(() => camera.server.close())
  const result = await rebootViaDhip({
    host: '127.0.0.1',
    port: camera.port,
    user: 'admin',
    pass: 'segreto',
    timeoutMs: 1000,
    rebootSettleMs: 50,
    keepaliveWaitMs: 300,
  })
  assert.deepEqual(result, {confirmed: true, protocol: 'dvrip'})
  assert.deepEqual(camera.seen, [
    'dhip',
    'realm',
    'login',
    'magicBox.getUpTime@4242',
    `reboot:60000000000000000100${'00'.repeat(22)}`,
    'keepalive',
  ])
})

test('dialogo binario: se la camera risponde ancora dopo il riavvio, è un errore', async t => {
  const camera = await fakeLegacyCamera({ignoreReboot: true})
  t.after(() => camera.server.close())
  await assert.rejects(
    rebootViaDhip({
      host: '127.0.0.1',
      port: camera.port,
      user: 'admin',
      pass: 'segreto',
      timeoutMs: 1000,
      rebootSettleMs: 50,
      keepaliveWaitMs: 300,
    }),
    {code: 'reboot_refused'}
  )
})

test('dialogo binario con password sbagliata: errore di accesso', async t => {
  const camera = await fakeLegacyCamera()
  t.after(() => camera.server.close())
  await assert.rejects(
    rebootViaDhip({host: '127.0.0.1', port: camera.port, user: 'admin', pass: 'altra', timeoutMs: 1000}),
    {code: 'login_failed'}
  )
  assert.equal(camera.seen.some(step => step.startsWith('magicBox')), false)
})
