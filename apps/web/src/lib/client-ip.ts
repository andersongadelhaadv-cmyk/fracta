import type { NextRequest } from 'next/server'

/**
 * IP real do visitante. Confia primeiro no `X-Real-IP` (o nginx o seta como
 * `$remote_addr`, o peer verdadeiro — não falsificável pelo cliente). O
 * `X-Forwarded-For` só é fallback: como o nginx usa `$proxy_add_x_forwarded_for`
 * (APPENDA ao XFF enviado pelo cliente), seu PRIMEIRO elemento é spoofável e não
 * deve ser a fonte da chave de rate-limit.
 */
export function getClientIp(req: NextRequest): string {
  const real = req.headers.get('x-real-ip')?.trim()
  if (real) return real
  const xff = req.headers.get('x-forwarded-for')
  if (xff) {
    // sem X-Real-IP confiável, o ÚLTIMO hop é o mais próximo do proxy de confiança
    const parts = xff.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length) return parts[parts.length - 1]
  }
  return 'unknown'
}

/**
 * Chave de limite de uso. Um cliente IPv6 recebe um /64 inteiro (2^64 endereços): limitar o
 * endereço exato seria não limitar. IPv4 (inclusive mapeado em IPv6) fica como está.
 */
export function rateKey(ip: string): string {
  if (!ip.includes(':')) return ip
  const mapped = /^(?:0*:){2,5}(?:0*:)*ffff:(?:(\d+\.\d+\.\d+\.\d+)|([\da-f]{1,4}):([\da-f]{1,4}))$/i.exec(ip)
  if (mapped) {
    if (mapped[1]) return mapped[1]
    const [a, b] = [parseInt(mapped[2], 16), parseInt(mapped[3], 16)]
    return [a >> 8, a & 255, b >> 8, b & 255].join('.')
  }
  const [head, tail] = ip.toLowerCase().split('%')[0].split('::')
  const left = head ? head.split(':') : []
  const right = tail ? tail.split(':') : []
  const zeros = tail === undefined ? [] : Array<string>(Math.max(0, 8 - left.length - right.length)).fill('0')
  return [...left, ...zeros, ...right].slice(0, 4).map((h) => h.replace(/^0+(?=.)/, '')).join(':') + '::/64'
}
