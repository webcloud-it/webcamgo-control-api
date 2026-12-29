// Riavvio di riserva delle camere Dahua sulla porta di servizio TCP (37777 di fabbrica).
//
// È la porta usata dai client Dahua (Smart PSS, ConfigTool): non passa dal server web
// della camera, quindi risponde anche quando l'interfaccia HTTP/ONVIF è bloccata.
// Protocollo DHIP: intestazione di 32 byte + JSON, stesse chiamate di /RPC2
// (global.login in due passaggi con sfida MD5, poi magicBox.reboot).

const crypto = require('crypto')
const net = require('net')

const HEADER_SIZE = 32
const MAGIC = Buffer.from([0x20, 0x00, 0x00, 0x00, 0x44, 0x48, 0x49, 0x50]) // 0x20000000 "DHIP"
const LOGIN_CHALLENGE_CODES = new Set([268632079, 401])
const MAX_BODY = 1024 * 1024

function md5Upper(text) {
  return crypto.createHash('md5').update(text, 'utf8').digest('hex').toUpperCase()
}

function loginHash({user, pass, realm, random}) {
  return md5Upper(`${user}:${random}:${md5Upper(`${user}:${realm}:${pass}`)}`)
}

function encodePacket({session = 0, id = 0, payload}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8')
  const header = Buffer.alloc(HEADER_SIZE)
  MAGIC.copy(header, 0)
  header.writeUInt32LE(session >>> 0, 8)
  header.writeUInt32LE(id >>> 0, 12)
  header.writeUInt32LE(body.length, 16)
  header.writeUInt32LE(body.length, 24)
  return Buffer.concat([header, body])
}

// Restituisce {packet, rest} se nel buffer c'è un pacchetto completo, altrimenti null.
function decodePacket(buffer) {
  if (buffer.length < HEADER_SIZE) return null
  if (!buffer.subarray(0, 8).equals(MAGIC)) {
    throw Object.assign(new Error('La porta risponde ma non parla il protocollo Dahua DHIP'), {
      code: 'not_dhip',
    })
  }
  const length = buffer.readUInt32LE(16)
  if (length > MAX_BODY) {
    throw Object.assign(new Error('Risposta Dahua troppo grande'), {code: 'not_dhip'})
  }
  if (buffer.length < HEADER_SIZE + length) return null
  const text = buffer
    .subarray(HEADER_SIZE, HEADER_SIZE + length)
    .toString('utf8')
    .replace(/\0+$/, '')
    .trim()
  let payload = {}
  if (text) {
    try {
      payload = JSON.parse(text)
    } catch {
      throw Object.assign(new Error('Risposta Dahua non leggibile'), {code: 'not_dhip'})
    }
  }
  return {
    packet: {session: buffer.readUInt32LE(8), id: buffer.readUInt32LE(12), payload},
    rest: buffer.subarray(HEADER_SIZE + length),
  }
}

function fail(code, message) {
  return Object.assign(new Error(message), {code})
}

function openSocket({host, port, timeoutMs}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({host, port})
    const timer = setTimeout(() => {
      socket.destroy()
      reject(fail('port_unreachable', `La porta ${port} non risponde`))
    }, timeoutMs)
    socket.once('connect', () => {
      clearTimeout(timer)
      resolve(socket)
    })
    socket.once('error', error => {
      clearTimeout(timer)
      reject(fail('port_unreachable', `Porta ${port} non raggiungibile: ${error.code || error.message}`))
    })
  })
}

function createClient(socket, timeoutMs) {
  let buffer = Buffer.alloc(0)
  let waiting = null
  let closed = null

  const settle = (error, packet) => {
    if (!waiting) return
    const current = waiting
    waiting = null
    clearTimeout(current.timer)
    if (error) current.reject(error)
    else current.resolve(packet)
  }

  const drain = () => {
    if (!waiting) return
    try {
      let decoded = decodePacket(buffer)
      while (decoded) {
        buffer = decoded.rest
        // Le camere possono mandare eventi non richiesti: si tiene solo la risposta attesa.
        if (decoded.packet.payload?.id === waiting.id || decoded.packet.id === waiting.id) {
          return settle(null, decoded.packet)
        }
        decoded = decodePacket(buffer)
      }
    } catch (error) {
      settle(error)
    }
  }

  socket.on('data', chunk => {
    buffer = Buffer.concat([buffer, chunk])
    drain()
  })
  socket.on('error', error => {
    closed = fail('connection_lost', `Connessione interrotta: ${error.code || error.message}`)
    settle(closed)
  })
  socket.on('close', () => {
    closed = closed || fail('connection_lost', 'Connessione chiusa dalla camera')
    settle(closed)
  })

  let nextId = 1
  let session = 0

  return {
    setSession(value) {
      session = Number(value) || 0
    },
    call(method, params) {
      if (closed) return Promise.reject(closed)
      const id = nextId++
      return new Promise((resolve, reject) => {
        const timer = setTimeout(
          () => settle(fail('timeout', `La camera non ha risposto a ${method}`)),
          timeoutMs
        )
        waiting = {id, resolve, reject, timer}
        socket.write(encodePacket({session, id, payload: {method, params, id, session}}))
        drain()
      })
    },
  }
}

async function rebootViaDhip({host, port = 37777, user, pass, timeoutMs = 8000}) {
  const socket = await openSocket({host, port, timeoutMs})
  try {
    const client = createClient(socket, timeoutMs)
    const base = {userName: user, clientType: 'Dahua3.0-Web3.0', loginType: 'Direct'}

    const first = (await client.call('global.login', {...base, password: ''})).payload
    if (first.result !== true) {
      const params = first.params || {}
      if (!LOGIN_CHALLENGE_CODES.has(first.error?.code) || !params.realm || !params.random) {
        throw fail('login_failed', `Accesso rifiutato: ${first.error?.message || 'risposta inattesa'}`)
      }
      if (params.encryption && params.encryption !== 'Default') {
        throw fail('login_unsupported', `Cifratura di accesso non gestita: ${params.encryption}`)
      }
      client.setSession(first.session)
      const second = (
        await client.call('global.login', {
          ...base,
          password: loginHash({user, pass, realm: params.realm, random: params.random}),
          authorityType: 'Default',
          passwordType: 'Default',
        })
      ).payload
      if (second.result !== true) {
        throw fail('login_failed', `Accesso rifiutato: ${second.error?.message || 'credenziali non valide'}`)
      }
      client.setSession(second.session || first.session)
    } else {
      client.setSession(first.session)
    }

    try {
      const reboot = (await client.call('magicBox.reboot', {delay: 0})).payload
      if (reboot.result !== true) {
        throw fail('reboot_refused', `Riavvio rifiutato: ${reboot.error?.message || 'risposta negativa'}`)
      }
      return {confirmed: true}
    } catch (error) {
      // Dopo l'accesso riuscito la camera può riavviarsi senza rispondere.
      if (error.code === 'connection_lost') return {confirmed: false}
      throw error
    }
  } finally {
    socket.destroy()
  }
}

module.exports = {HEADER_SIZE, decodePacket, encodePacket, loginHash, rebootViaDhip}
