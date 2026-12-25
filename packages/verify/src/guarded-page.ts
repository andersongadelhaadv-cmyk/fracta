import { isPrivateIp, isRequestHostAllowed } from './ssrf.js'
import type { BrowserLike, ContextLike, FetchResponseLike, PageLike, RouteLike } from './verifier.js'

export interface GuardOptions {
  allowPrivate?: boolean
  /** Seam de DNS para teste. Quando injetado, é ele quem classifica o host, não o IP conectado. */
  resolver?: (host: string) => Promise<string[]>
}

/**
 * Abre a página com TODA saída de rede validada contra host interno: cada request (inclusive
 * IP literal), cada hop de redirect, popups, WebSocket e service worker. Usado pelos dois
 * verificadores, para que a regra seja uma só.
 */
export async function openGuardedPage(
  browser: BrowserLike,
  guard: GuardOptions,
): Promise<{ context: ContextLike; page: PageLike; hostAllowed: (url: string) => Promise<boolean> }> {
  const hostAllowed = (u: string) => isRequestHostAllowed(u, guard)

  const onRoute = async (route: RouteLike): Promise<void> => {
    const reqUrl = route.request().url()
    if (!(await hostAllowed(reqUrl))) return route.abort()

    // Validação POR-HOP: o `page.route` NÃO é reinvocado para o request que um 3xx gera
    // internamente (verificado empiricamente), então um host público que faz
    // `302 → 169.254.169.254` alcançaria o alvo interno. Buscamos SEM seguir o redirect,
    // validamos o host do `Location`, e só então entregamos o 3xx ao browser — que o
    // reemite como um request NOVO, batendo aqui de novo.
    let resp: FetchResponseLike
    try {
      resp = await route.fetch({ maxRedirects: 0 })
      // DNS rebinding: entre a checagem acima e a conexão, o nome pode passar a resolver para
      // um IP interno. O IP que de fato respondeu decide se a página recebe a resposta.
      if (!guard.allowPrivate && !guard.resolver) {
        const addr = await resp.serverAddr?.()
        if (addr && isPrivateIp(addr.ipAddress)) return route.abort()
      }
    } catch {
      return route.abort()
    }
    const status = resp.status()
    const location = resp.headers()['location']
    if (status >= 300 && status < 400 && location) {
      let nextUrl: string
      try {
        nextUrl = new URL(location, reqUrl).toString()
      } catch {
        return route.abort() // Location inparseável → fail-closed
      }
      if (!(await hostAllowed(nextUrl))) return route.abort()
    }
    await route.fulfill({ response: resp })
  }

  // Service worker faz requests que o `route` não vê.
  const context = await browser.newContext({ serviceWorkers: 'block' })
  // No contexto, para cobrir também popups (`window.open`). WebSocket não passa pelo `route`:
  // sem handler que conecte, ele nunca sai do browser. (Opcionais só nos dublês de teste.)
  await context.route?.('**/*', onRoute)
  await context.routeWebSocket?.(/.*/, ws => ws.close())
  const page = await context.newPage()
  await page.route('**/*', onRoute)
  return { context, page, hostAllowed }
}
