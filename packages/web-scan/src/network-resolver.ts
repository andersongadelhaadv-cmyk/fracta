import { Resolver } from 'node:dns/promises'
import { isIP } from 'node:net'
import type { AddressResolver } from './ssrf-guard.js'

/**
 * Resolvedor para servidor público. O `dns.lookup` padrão roda nas poucas threads do Node e
 * não tem prazo: uns nomes que nunca respondem, enviados por um visitante, deixam todos os
 * outros esperando. Este fala com o servidor DNS pela rede (não ocupa thread) e desiste.
 *
 * Não lê `/etc/hosts` nem DNS dividido de VPN; por isso a CLI e o MCP seguem no padrão.
 * IPv4 disfarçado (decimal, hex) chega aqui já normalizado pelo `new URL()`.
 */
export function createNetworkResolver(opts: { servers?: string[]; timeoutMs?: number } = {}): AddressResolver {
  return async (host) => {
    if (isIP(host)) return [host]
    const dns = new Resolver({ timeout: 2_000, tries: 2 })
    if (opts.servers) dns.setServers(opts.servers)
    let timer = setTimeout(() => dns.cancel(), opts.timeoutMs ?? 5_000)
    try {
      let failure = undefined as NodeJS.ErrnoException | undefined
      let failureV6 = failure
      const pendingV6 = dns.resolve6(host).catch((e: NodeJS.ErrnoException): string[] => { failureV6 = e; return [] })
      const v4 = await dns.resolve4(host).catch((e: NodeJS.ErrnoException): string[] => { failure = e; return [] })
      if (v4.length > 0) {
        // Com IPv4 em mãos, um AAAA mudo não pode segurar a análise.
        clearTimeout(timer)
        timer = setTimeout(() => dns.cancel(), 500)
      }
      const found = [...v4, ...(await pendingV6)]
      // Sem A, quem decide é o AAAA: se ele não respondeu, o host pode existir só em IPv6.
      if (found.length === 0) throw (failure?.code === 'ENODATA' && failureV6) || failure || new Error(`sem endereço para ${host}`)
      return found
    } finally {
      clearTimeout(timer)
    }
  }
}
