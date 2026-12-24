import { describe, expect, it } from 'vitest'
import { isBlockedIp } from '../../../web-scan/src/ssrf-guard.js'
import { openGuardedPage } from '../guarded-page.js'
import { isPrivateIp } from '../ssrf.js'
import type { BrowserLike, RouteLike } from '../verifier.js'

/** Roda o interceptor num request a um IP público literal, cuja conexão terminou em `connectedTo`. */
async function deliver(connectedTo: string): Promise<'entregue' | 'abortado'> {
  let handler: ((r: RouteLike) => unknown) | undefined
  const page = { route: async (_p: string, h: (r: RouteLike) => unknown) => { handler = h } }
  const browser = { newContext: async () => ({ newPage: async () => page }) } as unknown as BrowserLike
  await openGuardedPage(browser, {})
  let result: 'entregue' | 'abortado' | undefined
  await handler!({
    request: () => ({ url: () => 'http://93.184.216.34/' }),
    abort: async () => { result = 'abortado' },
    continue: async () => { result = 'entregue' },
    fulfill: async () => { result = 'entregue' },
    fetch: async () => ({ status: () => 200, headers: () => ({}), serverAddr: async () => ({ ipAddress: connectedTo }) }),
  })
  return result!
}

describe('DNS rebinding', () => {
  it('resposta que veio de IP interno não chega à página', async () => {
    expect(await deliver('169.254.169.254')).toBe('abortado')
    expect(await deliver('::ffff:7f00:1')).toBe('abortado')
    expect(await deliver('93.184.216.34')).toBe('entregue')
  })
})

it('a regra do verify nunca é mais fraca que a do web-scan', () => {
  const amostra = [
    '0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.0.0.1', '192.168.1.1',
    '198.18.0.1', '224.0.0.1', '240.0.0.1', '255.255.255.255', '8.8.8.8', '::', '::1', '::7f00:1', '::ffff:7f00:1',
    '::ffff:a9fe:a9fe', '64:ff9b::7f00:1', '2002:7f00:1::', 'fe80::1', 'fd00::1', 'ff02::1', '2606:4700::1111',
  ]
  expect(amostra.filter(ip => isBlockedIp(ip) && !isPrivateIp(ip))).toEqual([])
})
