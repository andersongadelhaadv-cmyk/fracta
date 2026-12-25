import { lookup as dnsLookup } from 'node:dns'
import { Agent, buildConnector, fetch as undiciFetch } from 'undici'
import { FractaHttpClient, type HttpClientOptions, type HttpResponse, type RequestOptions } from '@fracta/core'
import { isBlockedIp, isBlockedPort } from './ssrf-guard.js'

type LookupCb = (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void

/**
 * Lookup que valida o IP REAL no momento da conexão. Delega ao `dns.lookup`
 * (preservando o contrato esperado pelo undici) e converte em erro qualquer
 * endereço bloqueado: o IP validado é exatamente o IP usado para conectar, o que
 * fecha DNS rebinding/TOCTOU (C2) e redirect para um NOME que resolve p/ IP interno.
 *
 * ATENÇÃO: o Node só chama `lookup` quando o host é um nome. Com IP literal
 * (`Location: http://127.0.0.1/`) ele conecta direto, sem passar por aqui — esse
 * caso é barrado no conector de `createSafeDispatcher`.
 */
export function makeValidatingLookup(allowPrivate: boolean) {
  return (hostname: string, options: unknown, callback: LookupCb): void => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    dnsLookup(hostname, options as any, (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => {
      if (err) return callback(err, address, family)
      const list = Array.isArray(address)
        ? (address as Array<{ address: string }>).map((a) => a.address)
        : [address as string]
      if (!allowPrivate && list.some(isBlockedIp)) {
        return callback(
          Object.assign(new Error(`SSRF: conexão recusada para ${hostname} → ${list.join(', ')}`), { code: 'ESSRFBLOCKED' }),
          undefined,
        )
      }
      callback(null, address, family)
    })
  }
}

/**
 * undici Agent que valida TODA conexão, inclusive cada hop de redirect que o `fetch`
 * seguir (C1): host literal e porta aqui no conector; nome de host no lookup acima.
 */
export function createSafeDispatcher(allowPrivate = false): Agent {
  const connector = buildConnector({ lookup: makeValidatingLookup(allowPrivate) as never, timeout: 8_000 })
  return new Agent({
    connect: (options, callback) => {
      const host = options.hostname.replace(/^\[|\]$/g, '') // IPv6 literal vem entre colchetes
      if (!allowPrivate && (isBlockedIp(host) || isBlockedPort(options.port))) {
        callback(
          Object.assign(new Error(`SSRF: conexão recusada para ${options.hostname}:${options.port}`), { code: 'ESSRFBLOCKED' }),
          null,
        )
        return
      }
      connector(options, callback)
    },
    headersTimeout: 10_000,
    bodyTimeout: 10_000,
  })
}

/**
 * Teto do corpo lido do alvo, já DESCOMPRIMIDO. O alvo é hostil por hipótese: sem teto,
 * um gzip de ~200 KB vira centenas de MB na memória do processo.
 */
export const MAX_BODY_BYTES = 2 * 1024 * 1024

/** O `fetch` do mesmo undici do Agent: o global é de outra versão e o Node 26 recusa a mistura. */
const safeOptions = (dispatcher: Agent): HttpClientOptions => ({
  dispatcher, fetch: undiciFetch as unknown as typeof fetch, redirect: 'follow', maxBodyBytes: MAX_BODY_BYTES,
})

/**
 * Fábrica de clientes HTTP endurecidos: todo fetch passa pelo dispatcher
 * validador. `allowPrivate` só deve ser true em teste (fixtures em 127.0.0.1).
 */
export function createSafeClient(allowPrivate = false): (url: string) => FractaHttpClient {
  const dispatcher = createSafeDispatcher(allowPrivate)
  return (url: string) => new FractaHttpClient(url, {}, safeOptions(dispatcher))
}

/**
 * Cliente de UMA página. O `FractaHttpClient` concatena caminho à URL-base (certo para
 * API, errado para página: `/app` viraria `/app/` e `/?a=1` viraria `/?a=1/`). Aqui `/` é a
 * própria página e o resto resolve como um link nela. Todo request respeita o prazo do scan.
 */
export class PageClient extends FractaHttpClient {
  constructor(private readonly page: URL, private readonly deadline: number, dispatcher: Agent) {
    super(page.origin, {}, safeOptions(dispatcher))
  }

  override async request(path: string, options: RequestOptions = {}): Promise<HttpResponse> {
    const left = this.deadline - Date.now()
    if (left <= 0) throw new Error('prazo total do scan esgotado')
    const target = path === '/' ? this.page : new URL(path, this.page)
    return super.request(target.pathname + target.search, {
      ...options,
      timeoutMs: Math.min(options.timeoutMs ?? 10_000, left),
    })
  }
}
