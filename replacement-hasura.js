'use strict'

// Only repository-owned statements are passed to this adapter. Values are
// encoded independently of SQL syntax and any credential write goes to Directus.
function literal(value) {
  if (value == null) return 'NULL'
  if (typeof value === 'boolean') return value ? 'TRUE' : 'FALSE'
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  if (Array.isArray(value)) return `ARRAY[${value.map(literal).join(',')}]::text[]`
  const text = value instanceof Date ? value.toISOString()
    : typeof value === 'string' ? value : JSON.stringify(value)
  return `convert_from(decode('${Buffer.from(text).toString('base64')}', 'base64'), 'UTF8')`
}

function createReplacementDatabase({endpoint, secret, fetchImpl = fetch}) {
  const url = new URL(endpoint)
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash
    || url.pathname !== '/v1/graphql' || !secret) throw new Error('Invalid WebcamGo Hasura configuration')
  url.pathname = '/v1/query'

  return {
    async query(statement, values = []) {
      const bound = statement.replace(/\$(\d+)(?:::(uuid|text|jsonb|timestamptz|integer))?/g,
        (_, index, type) => `(${literal(values[Number(index) - 1])})${type ? `::${type}` : ''}`)
      const sql = /^\s*DELETE\b|^\s*UPDATE\b/i.test(bound)
        ? `WITH result AS (${bound} RETURNING 1) SELECT coalesce(json_agg(result), '[]') FROM result`
        : `SELECT coalesce(json_agg(result), '[]') FROM (${bound}) AS result`
      const response = await fetchImpl(url, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(12000),
        headers: {'Content-Type': 'application/json', 'x-hasura-admin-secret': secret},
        body: JSON.stringify({type: 'run_sql', args: {sql, check_metadata_consistency: false}}),
      })
      const payload = await response.json().catch(() => null)
      if (!response.ok || payload?.result_type !== 'TuplesOk') {
        const code = payload?.internal?.error?.status_code
        throw Object.assign(new Error('WebcamGo database operation failed'), {code})
      }
      const rows = JSON.parse(payload.result[1][0])
      return {rows, rowCount: rows.length}
    },
  }
}

module.exports = {createReplacementDatabase}
