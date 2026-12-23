'use strict'

const {Cam} = require('onvif')
const {parseSOAPString} = require('onvif/lib/utils')

const maxSoapBytes = 2 * 1024 * 1024
const notAuthorized = /<(?:[\w.-]+:)?Value>\s*(?:[\w.-]+:)?NotAuthorized\s*</i

function connectWithWsUsername({ip, port, user, pass}) {
  const camera = new Cam({
    hostname: ip, port, username: user, password: pass,
    preserveAddress: true, autoconnect: false, timeout: 8000,
  })
  let authorizationRejected = false
  const inspectFault = (xml, status) => {
    authorizationRejected ||= status === 401
      || ((status === 400 || status === 500) && notAuthorized.test(xml))
  }
  camera.on('rawResponse', inspectFault)
  return new Promise((resolve, reject) => {
    camera.connect(error => {
      camera.removeListener('rawResponse', inspectFault)
      if (!error) return resolve(camera)
      if (!authorizationRejected) return reject(error)
      reject(Object.assign(new Error('ONVIF authorization rejected'), {code: 'ONVIF_NOT_AUTHORIZED'}))
    })
  })
}

async function readSoap(response) {
  if (!response.ok || !response.body) {
    await response.body?.cancel()
    throw new Error('ONVIF HTTP Digest request failed')
  }
  const chunks = []
  let length = 0
  for await (const chunk of response.body) {
    length += chunk.length
    if (length > maxSoapBytes) throw new Error('ONVIF SOAP response exceeds maximum size')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function connectWithDigest({ip, port, user, pass}, fetchCamera) {
  const origin = new URL(`http://${ip}:${port}`)
  const camera = new Cam({hostname: ip, port, preserveAddress: true, autoconnect: false})

  // Keep the installed ONVIF client's service discovery and SOAP parser.
  // This transport is only used for the HTTP Digest connection.
  camera._requestPart2 = (options, callback) => {
    const request = async () => {
      const path = options.url?.path || (options.service
        ? camera.uri[options.service]?.path || options.service
        : camera.path)
      if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')
        || /[\s\\]/.test(path)) {
        throw new Error('Invalid ONVIF service path')
      }
      const url = new URL(path, origin)
      if (url.origin !== origin.origin || url.hash) throw new Error('Invalid ONVIF service URL')

      const response = await fetchCamera(url, {
        method: 'POST',
        user,
        pass,
        digestOnly: true,
        redirect: 'error',
        requestSignal: AbortSignal.timeout(8000),
        headers: {'Content-Type': `application/soap+xml;charset=utf-8;action="${options.action}"`},
        body: options.body,
      })
      const xml = await readSoap(response)
      parseSOAPString(xml, callback, response.status)
    }
    request().catch(callback)
  }

  return new Promise((resolve, reject) => {
    camera.connect(error => error ? reject(error) : resolve(camera))
  })
}

function replacementOnvifConnector(fetchCamera) {
  return async options => {
    try {
      return await connectWithWsUsername(options)
    } catch (error) {
      if (error?.code !== 'ONVIF_NOT_AUTHORIZED') throw error
      return connectWithDigest(options, fetchCamera)
    }
  }
}

module.exports = {replacementOnvifConnector}
