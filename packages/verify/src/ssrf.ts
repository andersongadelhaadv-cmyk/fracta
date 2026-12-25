import { lookup } from 'node:dns/promises'
import { SsrfError } from './errors.js'

/** Faixas IPv4 que nunca são um site público: [base, prefixo]. */
const V4_BLOCKED: Array<[string, number]> = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
]

function parseV4(ip: string): number | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!m) return null
  const o = m.slice(1).map(Number)
  return o.some(n => n > 255) ? null : ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0
}

function isPrivateV4(ip: number): boolean {
  return V4_BLOCKED.some(([base, bits]) => (ip ^ parseV4(base)!) >>> (32 - bits) === 0)
}

/** IPv6 (com `::`, IPv4 no fim e zone-id) → 8 grupos de 16 bits; null se for inválido. */
function parseV6(input: string): number[] | null {
  let str = input.split('%')[0]
  const v4 = str.match(/\d+\.\d+\.\d+\.\d+$/)
  if (v4) {
    const n = parseV4(v4[0])
    if (n === null) return null
    str = str.slice(0, v4.index) + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16)
  }
  const halves = str.split('::')
  if (halves.length > 2) return null
  const [head, tail] = halves.map(h => (h ? h.split(':') : []))
  const zeros = 8 - head.length - (tail?.length ?? 0)
  if (tail ? zeros < 1 : zeros !== 0) return null
  const groups = [...head, ...Array<string>(zeros).fill('0'), ...(tail ?? [])]
  return groups.every(g => /^[0-9a-f]{1,4}$/.test(g)) ? groups.map(g => parseInt(g, 16)) : null
}

function isPrivateV6(g: number[]): boolean {
  const zero = (from: number, to: number) => g.slice(from, to).every(x => x === 0)
  const v4At = (i: number) => ((g[i] << 16) | g[i + 1]) >>> 0

  if (zero(0, 6)) return true                                   // ::, ::1 e IPv4-compatível (obsoleto)
  if ((g[0] & 0xfe00) === 0xfc00) return true                   // unique-local fc00::/7
  if ((g[0] & 0xff80) === 0xfe80) return true                   // link-local fe80::/10 e site-local fec0::/10
  if ((g[0] & 0xff00) === 0xff00) return true                   // multicast
  if (g[0] === 0x2001 && g[1] === 0) return true                // Teredo 2001::/32
  if (g[0] === 0x64 && g[1] === 0xff9b && g[2] === 1) return true // NAT64 de uso local 64:ff9b:1::/48
  // Formas que carregam um IPv4: vale a regra do IPv4 embutido.
  if (zero(0, 5) && g[5] === 0xffff) return isPrivateV4(v4At(6))                    // mapeado ::ffff:a.b.c.d
  if (zero(0, 4) && g[4] === 0xffff && g[5] === 0) return isPrivateV4(v4At(6))      // SIIT ::ffff:0:a.b.c.d
  if (g[0] === 0x64 && g[1] === 0xff9b && zero(2, 6)) return isPrivateV4(v4At(6))   // NAT64 64:ff9b::/96
  if (g[0] === 0x2002) return isPrivateV4(v4At(1))                                  // 6to4 2002::/16
  return false
}

/** true = IP que o browser nunca deve alcançar (interno, reservado ou que embute um interno). */
export function isPrivateIp(ipRaw: string): boolean {
  const ip = ipRaw.toLowerCase().trim()
  if (ip.includes(':')) {
    const groups = parseV6(ip)
    return groups === null || isPrivateV6(groups) // IPv6 ilegível → recusa
  }
  const v4 = parseV4(ip)
  return v4 !== null && isPrivateV4(v4)
}

type Resolver = (host: string) => Promise<string[]>

const defaultResolver: Resolver = async (host) => {
  const records = await lookup(host, { all: true })
  return records.map((r) => r.address)
}

/**
 * Bloqueia navegação para hosts internos ANTES do goto. Honestidade: o browser
 * não valida IP por-conexão como o dispatcher do passive; este guard é a primeira
 * linha, e `verify` é para alvos que você controla/autoriza.
 */
export async function assertPublicHost(
  hostname: string,
  opts: { allowPrivate?: boolean; resolver?: Resolver } = {},
): Promise<void> {
  if (opts.allowPrivate) return
  const resolver = opts.resolver ?? defaultResolver
  let ips: string[]
  try {
    ips = await resolver(hostname.replace(/^\[|\]$/g, '')) // na URL, IPv6 literal vem entre colchetes
  } catch {
    throw new SsrfError(`Não consegui resolver o host: ${hostname}`)
  }
  if (ips.length === 0) throw new SsrfError(`Host sem endereço: ${hostname}`)
  if (ips.some(isPrivateIp)) {
    throw new SsrfError(`Host resolve para IP privado/interno — recusado: ${hostname}`)
  }
}

/**
 * Decisão por-requisição para o interceptor do browser: o host da URL é público?
 * Fecha SSRF por redirect/subrecurso (o guard inicial só cobre o host inicial).
 * Fail-closed: URL inválida ou host privado → false.
 */
export async function isRequestHostAllowed(
  url: string,
  opts: { allowPrivate?: boolean; resolver?: Resolver } = {},
): Promise<boolean> {
  if (opts.allowPrivate) return true
  let host: string
  try {
    host = new URL(url).hostname
  } catch {
    return false
  }
  try {
    await assertPublicHost(host, { resolver: opts.resolver })
    return true
  } catch {
    return false
  }
}
