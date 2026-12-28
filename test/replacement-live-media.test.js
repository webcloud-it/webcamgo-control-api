'use strict'

const assert = require('node:assert/strict')
const {test} = require('node:test')
const {makeLiveMedia, parsePlaylist} = require('../replacement-live-media')

const slug = 'fixture'
const master = new URL(`https://live.webcamgo.com/${slug}/playlist.m3u8`)
const edge = new URL(`https://s1.cloud.webcamgo.com/webcam/${slug}/video.m3u8`)
const segment = 'v_1664_523901380_129193.fmp4'
const track = `#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:129193\n#EXT-X-MAP:URI="video.fmp4"\n#EXTINF:4,\n${segment}\n`

function masterPlaylist(child) {
  return `#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=2000000\n${child}\n`
}

test('accepts the attested WebcamGo edge for the same webcam and its fMP4 files', () => {
  const variant = parsePlaylist(masterPlaylist(edge), master, false, slug).variant
  assert.equal(variant.href, edge.href)
  const {last, cursor} = parsePlaylist(track, variant, true, slug)
  assert.equal(last.url.href, new URL(segment, edge).href)
  assert.equal(last.map.href, new URL('video.fmp4', edge).href)
  assert.deepEqual(cursor, {sequence: 129193, path: `/webcam/${slug}/${segment}`})
})

test('rejects unverified origins, other webcam paths, and an additional master layer', () => {
  for (const child of [
    'https://s2.cloud.webcamgo.com/webcam/fixture/video.m3u8',
    'https://w3.k3.webcloud.cloud/webcam/fixture/video.m3u8',
    'https://s1.cloud.webcamgo.com.invalid/webcam/fixture/video.m3u8',
    'http://s1.cloud.webcamgo.com/webcam/fixture/video.m3u8',
    'https://s1.cloud.webcamgo.com:444/webcam/fixture/video.m3u8',
    'https://user@s1.cloud.webcamgo.com/webcam/fixture/video.m3u8',
    'https://s1.cloud.webcamgo.com/webcam/other/video.m3u8',
  ]) {
    assert.throws(() => parsePlaylist(masterPlaylist(child), master, false, slug), /Unexpected media origin/)
  }
  assert.throws(() => parsePlaylist(masterPlaylist(edge), new URL('https://other.invalid/fixture/playlist.m3u8'),
    false, slug), /Unexpected media origin/)
  assert.throws(() => parsePlaylist(masterPlaylist('other.m3u8'), edge, true, slug), /Nested HLS variants/)
  assert.throws(() => parsePlaylist(track.replace(segment, `../other/${segment}`), edge, true, slug),
    /Unexpected WebcamGo media path/)
  assert.throws(() => parsePlaylist(track.replace('video.fmp4', '../other/video.fmp4'), edge, true, slug),
    /Unexpected WebcamGo media path/)
  assert.throws(() => parsePlaylist(track.replace(segment, `https://other.invalid/${segment}`), edge, true, slug),
    /Unexpected media origin/)
  assert.throws(() => parsePlaylist(track.replace('video.fmp4', 'https://other.invalid/video.fmp4'), edge, true, slug),
    /Unexpected media origin/)
})

test('a redirect is never followed for master, variant, segment or initialization', async () => {
  const segmentPath = new URL(segment, edge).pathname
  const initPath = new URL('video.fmp4', edge).pathname
  const expectedRequests = new Map([
    [master.pathname, [master.pathname]],
    [edge.pathname, [master.pathname, edge.pathname]],
    [segmentPath, [master.pathname, edge.pathname, segmentPath]],
    [initPath, [master.pathname, edge.pathname, segmentPath, initPath]],
  ])
  for (const [redirectPath, expected] of expectedRequests) {
    const requests = []
    const media = makeLiveMedia({
      streamBase: master.origin, snapshotBase: 'https://snapshot.webcamgo.com',
      fetchImpl: async (url, options) => {
        requests.push(url.pathname)
        assert.equal(options.redirect, 'error')
        assert.equal(url.origin, url.pathname === master.pathname ? master.origin : edge.origin)
        if (url.pathname === redirectPath) {
          return new Response(null, {status: 302, headers: {Location: 'https://other.invalid/media'}})
        }
        if (url.pathname === master.pathname) return new Response(masterPlaylist(edge))
        if (url.pathname === edge.pathname) return new Response(track)
        if (url.pathname === segmentPath) return new Response('fixture segment')
        assert.fail('Unexpected outbound request')
      },
    })
    await assert.rejects(media.stream(slug, {sequence: 129192, path: '/previous'}), /Media resource unavailable/)
    assert.deepEqual(requests, expected)
  }
})

test('snapshot diagnostics separate stale dates, unavailable images and corrupt data', async () => {
  const since = new Date('2026-12-28T15:11:39.394Z')
  for (const [status,date,snapshotCode] of [
    [200, since, 'snapshot_not_fresh'],
    [200, null, 'snapshot_no_timestamp'],
    [503, null, 'snapshot_unavailable'],
    [200, new Date(+since + 5000), 'snapshot_invalid'],
  ]) {
    const media = makeLiveMedia({
      streamBase: master.origin, snapshotBase: 'https://snapshot.example.test',
      fetchImpl: async () => new Response('invalid', {status, headers: date ? {'Last-Modified':date.toUTCString()} : {}}),
    })
    await assert.rejects(media.snapshot({enabled:true,slug,since}), {snapshotCode})
  }
})
