import { expect, it } from 'vitest'

process.env.FRACTA_WEB_DB = ':memory:'
const scan = await import('@/app/api/v1/scan/route')
const reports = await import('@/app/api/v1/reports/[id]/route')
const missing = await import('@/app/api/v1/[[...path]]/route')
const { openapi } = await import('@/lib/openapi')

const codes = openapi.components.schemas.Error.properties.error.properties.code.enum

it.each([
  ['scan', [scan.GET, scan.PUT, scan.PATCH, scan.DELETE], 'POST, OPTIONS'],
  ['reports', [reports.POST, reports.PUT, reports.PATCH, reports.DELETE], 'GET, HEAD, OPTIONS'],
] as const)('método errado em %s é 405 em JSON, com Allow e CORS', async (_n, handlers, allow) => {
  for (const h of handlers) {
    const res = h()
    expect([res.status, res.headers.get('allow'), res.headers.get('access-control-allow-origin')]).toEqual([405, allow, '*'])
    const { code } = (await res.json()).error
    expect(code).toBe('method_not_allowed')
    expect(codes).toContain(code)
  }
})

it('rota inexistente é 404 em JSON', async () => {
  for (const h of [missing.GET, missing.POST, missing.PUT, missing.PATCH, missing.DELETE]) {
    const res = h()
    expect([res.status, res.headers.get('access-control-allow-origin'), (await res.json()).error.code]).toEqual([404, '*', 'not_found'])
  }
  expect(codes).toContain('dns_unavailable')
})
