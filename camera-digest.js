'use strict'

const crypto = require('crypto')

function md5(value) {
  return crypto.createHash('md5').update(value).digest('hex')
}

function buildDigestAuthHeader({
  method, url, user, pass, challenge, nc = '00000001', includeDefaultAlgorithm = true,
}) {
  const u = new URL(url)
  const uri = u.pathname + (u.search || '')
  const realm = challenge.realm || ''
  const nonce = challenge.nonce || ''
  const qopRaw = challenge.qop || ''
  const qop = /\bauth\b/i.test(qopRaw) ? 'auth' : qopRaw.split(',')[0] || null
  const algorithm = (challenge.algorithm || 'MD5').toUpperCase()
  const opaque = challenge.opaque
  const ha1 = md5(`${user}:${realm}:${pass}`)
  const ha2 = md5(`${method.toUpperCase()}:${uri}`)

  let response
  let extra = ''
  const cnonce = crypto.randomBytes(8).toString('hex')

  if (qop) {
    response = md5(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    extra = `, qop=${qop}, nc=${nc}, cnonce="${cnonce}"`
  } else {
    response = md5(`${ha1}:${nonce}:${ha2}`)
  }

  const algorithmPart = includeDefaultAlgorithm || challenge.algorithm ? `, algorithm=${algorithm}` : ''
  const opaquePart = opaque ? `, opaque="${opaque}"` : ''
  return (
    `Digest username="${user}", realm="${realm}", nonce="${nonce}", uri="${uri}", ` +
    `response="${response}"` + algorithmPart + extra + opaquePart
  )
}

module.exports = {buildDigestAuthHeader}
