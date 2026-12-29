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

async function rebootWithDhip({host, port, user, pass, timeoutMs}) {
  const socket = await openSocket({host, port, timeoutMs})
  try {
    const client = createClient(socket, timeoutMs)
    const base = {userName: user, clientType: 'Dahua3.0-Web3.0', loginType: 'Direct'}

    let first
    try {
      first = (await client.call('global.login', {...base, password: ''})).payload
    } catch (error) {
      error.beforeLogin = true
      throw error
    }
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

// ── DVRIP: il dialogo binario dei firmware più vecchi (quello dei client Dahua storici) ──
// Stessa porta. Accesso con due pacchetti binari (richiesta di realm e casuale, poi hash),
// quindi le chiamate JSON viaggiano in pacchetti 0xf6.

const DVRIP_REALM_REQUEST = Buffer.concat([
  Buffer.from([0xa0, 0x01, 0x00, 0x00]),
  Buffer.alloc(20),
  Buffer.from([0x05, 0x02, 0x01, 0x01, 0x00, 0x00, 0xa1, 0xaa]),
])
const DVRIP_REBOOT = Buffer.alloc(HEADER_SIZE)
DVRIP_REBOOT[0] = 0x60
DVRIP_REBOOT[8] = 0x01
const DVRIP_KEEPALIVE = Buffer.alloc(HEADER_SIZE)
DVRIP_KEEPALIVE[0] = 0xa1
const DVRIP_LOGIN_TAIL = Buffer.from([0x05, 0x02, 0x00, 0x08, 0x00, 0x00, 0xa1, 0xaa])
const DVRIP_LOGIN_ERRORS = {
  '0100': 'credenziali non valide',
  '0101': 'utente non valido',
  '0104': 'account bloccato',
  '0111': 'camera non inizializzata',
  '0113': 'accesso non previsto dalla camera',
  '0303': 'utente già collegato',
}

// Hash "gen1" delle password Dahua: MD5 compresso in 8 caratteri alfanumerici.
function gen1Hash(pass) {
  const digest = crypto.createHash('md5').update(pass, 'latin1').digest()
  let out = ''
  for (let i = 0; i < digest.length; i += 2) {
    let code = (digest[i] + digest[i + 1]) % 62
    if (code < 10) code += 48
    else if (code < 36) code += 55
    else code += 61
    out += String.fromCharCode(code)
  }
  return out
}

function dvripLoginHash({user, pass, realm, random}) {
  return (
    `${user}&&` +
    loginHash({user, pass, realm, random}) +
    md5Upper(`${user}:${random}:${gen1Hash(pass)}`)
  )
}

function encodeDvripLogin(hash) {
  const body = Buffer.from(hash, 'latin1')
  const header = Buffer.alloc(HEADER_SIZE)
  header.writeUInt32BE(0xa0050000, 0)
  header.writeUInt32LE(body.length, 4)
  DVRIP_LOGIN_TAIL.copy(header, 24)
  return Buffer.concat([header, body])
}

function encodeDvripJson({session, id, payload}) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8')
  const header = Buffer.alloc(HEADER_SIZE)
  header.writeUInt32BE(0xf6000000, 0)
  header.writeUInt32LE(body.length, 4)
  header.writeUInt32LE(id >>> 0, 8)
  header.writeUInt32LE(body.length, 16)
  header.writeUInt32LE(session >>> 0, 24)
  return Buffer.concat([header, body])
}

// Restituisce {header, body, rest} se c'è un pacchetto DVRIP completo, altrimenti null.
function decodeDvrip(buffer) {
  if (buffer.length < HEADER_SIZE) return null
  const kind = buffer[0]
  if (kind !== 0xb0 && kind !== 0xb1 && kind !== 0xf6) {
    throw fail('not_dahua', 'La porta risponde ma non parla il protocollo Dahua')
  }
  const length = buffer.readUInt32LE(4)
  if (length > MAX_BODY) throw fail('not_dahua', 'Risposta Dahua troppo grande')
  if (buffer.length < HEADER_SIZE + length) return null
  return {
    header: buffer.subarray(0, HEADER_SIZE),
    body: buffer.subarray(HEADER_SIZE, HEADER_SIZE + length),
    rest: buffer.subarray(HEADER_SIZE + length),
  }
}

function createDvripReader(socket, timeoutMs) {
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
      let decoded = decodeDvrip(buffer)
      while (decoded) {
        buffer = decoded.rest
        if (waiting.accept(decoded)) return settle(null, decoded)
        decoded = decodeDvrip(buffer)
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

  return {
    exchange(packet, step, accept, wait = timeoutMs) {
      if (closed) return Promise.reject(closed)
      return new Promise((resolve, reject) => {
        const timer = setTimeout(
          () => settle(fail('timeout', `La camera non ha risposto a ${step}`)),
          wait
        )
        waiting = {resolve, reject, timer, accept}
        socket.write(packet)
        drain()
      })
    },
  }
}

async function rebootWithDvrip({
  host,
  port,
  user,
  pass,
  timeoutMs,
  rebootSettleMs = 4000,
  keepaliveWaitMs = 6000,
}) {
  const socket = await openSocket({host, port, timeoutMs})
  try {
    const reader = createDvripReader(socket, timeoutMs)
    const isLoginReply = packet => packet.header[0] === 0xb0

    const challenge = await reader.exchange(DVRIP_REALM_REQUEST, 'la richiesta di accesso', isLoginReply)
    const text = challenge.body.toString('latin1')
    const realm = (text.match(/Login to[^\r\n]*/) || [])[0]
    const random = (text.match(/Random:\s*([^\r\n]+)/i) || [])[1]
    if (!realm || !random) {
      throw fail('login_unsupported', 'La camera non ha fornito la sfida di accesso')
    }

    const login = await reader.exchange(
      encodeDvripLogin(dvripLoginHash({user, pass, realm, random: random.trim()})),
      "l'accesso",
      isLoginReply
    )
    const code = login.header.subarray(8, 10).toString('hex')
    if (code !== '0008') {
      throw fail('login_failed', `Accesso rifiutato: ${DVRIP_LOGIN_ERRORS[code] || `codice ${code}`}`)
    }
    const session = login.header.readUInt32LE(16)

    const callJson = async (id, method, params, wait) => {
      const reply = await reader.exchange(
        encodeDvripJson({session, id, payload: {method, params, id, session}}),
        method,
        packet => packet.header[0] === 0xf6,
        wait
      )
      const bodyText = reply.body.toString('utf8').replace(/\0+$/, '').trim()
      try {
        return bodyText ? JSON.parse(bodyText) : {}
      } catch {
        return {unreadable: bodyText.slice(0, 80)}
      }
    }

    // Una lettura innocua dice se la camera parla JSON su questo dialogo.
    let probe = 'muta'
    try {
      const info = await callJson(1, 'magicBox.getUpTime', null, 3000)
      probe =
        info.result === true
          ? `ok, accesa da ${JSON.stringify(info.params ?? {}).slice(0, 80)}`
          : `errore ${info.error?.code ?? info.unreadable ?? '?'}`
    } catch (error) {
      if (error.code === 'connection_lost') throw error
    }

    // Riavvio binario, lo stesso pacchetto che manda Smart PSS (registrato il 29/12/2026 su una
    // IPC-HFW4431R-Z con firmware 2016, che ignora magicBox.reboot): comando 0x60, byte 8 = 1,
    // senza corpo e senza sessione, sulla connessione già autenticata.
    socket.write(DVRIP_REBOOT)

    // La camera non conferma. Se dopo qualche secondo non risponde più al keepalive, si sta riavviando.
    await new Promise(resolve => setTimeout(resolve, rebootSettleMs))
    try {
      await reader.exchange(DVRIP_KEEPALIVE, 'keepalive', packet => packet.header[0] === 0xb1, keepaliveWaitMs)
    } catch (error) {
      if (error.code === 'timeout' || error.code === 'connection_lost') return {confirmed: true}
      throw error
    }
    throw fail(
      'reboot_refused',
      `La camera ha ricevuto il riavvio binario ma risponde ancora (lettura di prova: ${probe})`
    )
  } finally {
    socket.destroy()
  }
}

// Prova il dialogo DHIP; se la camera non lo parla (firmware vecchi: resta muta o chiude),
// ripete con il dialogo binario DVRIP sulla stessa porta.
async function rebootViaDhip({host, port = 37777, user, pass, timeoutMs = 8000, ...timing}) {
  try {
    const result = await rebootWithDhip({host, port, user, pass, timeoutMs: Math.min(timeoutMs, 4000)})
    return {...result, protocol: 'dhip'}
  } catch (error) {
    // Solo se il dialogo DHIP non parte proprio si passa a quello binario.
    if (!error.beforeLogin || !['timeout', 'not_dhip', 'connection_lost'].includes(error.code)) {
      if (!error.beforeLogin) error.message += ' (dialogo DHIP)'
      throw error
    }
  }
  const result = await rebootWithDvrip({host, port, user, pass, timeoutMs, ...timing})
  return {...result, protocol: 'dvrip'}
}

module.exports = {
  HEADER_SIZE,
  decodeDvrip,
  decodePacket,
  dvripLoginHash,
  encodeDvripJson,
  encodePacket,
  gen1Hash,
  loginHash,
  rebootViaDhip,
}
