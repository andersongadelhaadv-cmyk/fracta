import { describe, expect, it } from 'vitest'
import { assertPublicHost, isPrivateIp } from '../ssrf.js'
import { SsrfError } from '../errors.js'

describe('isPrivateIp com parser real de IPv6', () => {
  it.each([
    '::', '::1', '0:0:0:0:0:0:0:1', '::7f00:1', '::ffff:7f00:1', '::ffff:a9fe:a9fe', '0:0:0:0:0:ffff:127.0.0.1',
    '::ffff:0:127.0.0.1', '64:ff9b::7f00:1', '64:ff9b::10.0.0.1', '64:ff9b:1::1', '2002:7f00:1::',
    'fec0::1', 'fe80::1%eth0', 'fd00:ec2::254', 'ff02::1', '2001::1', '2001:0:4136:e378:8000:63bf:3fff:fdd2',
    '198.18.0.1', '198.19.255.255', '192.88.99.1', '192.0.0.1', '224.0.0.1', '255.255.255.255',
  ])('recusa %s', (ip) => { expect(isPrivateIp(ip)).toBe(true) })

  it.each([
    '8.8.8.8', '93.184.216.34', '198.20.0.1', '172.32.0.1', '2606:4700::1111', '2001:4860:4860::8888',
    '::ffff:8.8.8.8', '::ffff:808:808', '64:ff9b::808:808', '2002:808:808::',
  ])('aceita %s', (ip) => { expect(isPrivateIp(ip)).toBe(false) })

  it.each(['1::2::3', ':::', '12345::', '::ffff:999.0.0.1', '1:2:3'])('IPv6 ilegível (%s) é recusado', (ip) => {
    expect(isPrivateIp(ip)).toBe(true)
  })
})

describe('assertPublicHost', () => {
  it('resolve o IPv6 literal da URL sem os colchetes', async () => {
    const vistos: string[] = []
    const resolver = async (h: string) => { vistos.push(h); return [h] }
    await assertPublicHost('[2606:4700::1111]', { resolver })
    expect(vistos).toEqual(['2606:4700::1111'])
    await expect(assertPublicHost('[::ffff:7f00:1]', { resolver })).rejects.toBeInstanceOf(SsrfError)
  })

  it('host sem endereço é recusado', async () => {
    await expect(assertPublicHost('vazio.test', { resolver: async () => [] })).rejects.toBeInstanceOf(SsrfError)
  })
})
