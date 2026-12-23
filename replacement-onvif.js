'use strict'

const {Cam} = require('onvif')
const {parseSOAPString} = require('onvif/lib/utils')

const maxSoapBytes = 2 * 1024 * 1024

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

function replacementOnvifConnector(connect, fetchCamera) {
  return async options => {
    try {
      return await connect({...options, preserveAddress: true})
    } catch (error) {
      if (!/\b(?:not[\s-]*authorized|unauthorized)\b/i.test(error?.message || '')) throw error
      return connectWithDigest(options, fetchCamera)
    }
  }
}

module.exports = {replacementOnvifConnector}
