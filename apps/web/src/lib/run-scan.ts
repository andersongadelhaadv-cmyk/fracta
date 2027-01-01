import 'server-only'
import type { NextRequest } from 'next/server'
import {
  PassiveScanner, validateScanUrl, SsrfError, withoutSecrets, type PassiveScanResult, type RateLimitResult, type ScanProgress,
} from '@fracta/web-scan'
import { getStore, whenFree } from './scan-store'
import { rateLimiter, targetLimiter } from './rate-limit'
import { getClientIp, rateKey } from './client-ip'
import { CACHE_TTL_MS } from './config'
import { readJsonObject } from './read-json'
import { looksLikeSite, NOT_A_SITE } from './url-hint'
import { DNS_UNAVAILABLE_MESSAGE, isDnsUnavailable, resolveHost } from './resolver'

/** Códigos de erro da API pública: contrato, não renomear. */
export type ScanErrorCode =
  | 'invalid_body' | 'missing_url' | 'url_too_long' | 'invalid_url' | 'url_refused'
  | 'rate_limited' | 'target_rate_limited' | 'busy' | 'scan_failed' | 'internal_error' | 'dns_unavailable'

export type ScanOutcome =
  | { ok: true; result: PassiveScanResult; shareId: string | null; cached: boolean; quota: RateLimitResult }
  | { ok: false; status: number; code: ScanErrorCode; message: string; retryAfterS?: number; quota?: RateLimitResult }

/** Teto do processo: impede usar o Fracta como refletor de tráfego e protege a memória. */
const MAX_CONCURRENT_SCANS = 10
/** Fatia de um visitante: sem ela, um só ocupa as 10 vagas com sites lentos. */
const MAX_CONCURRENT_PER_IP = 3
// globalThis: cada rota tem o próprio bundle, e o teto vale para a soma delas.
const g = globalThis as unknown as { __fractaInFlight?: number; __fractaInFlightByIp?: Map<string, number> }
const byIp = (g.__fractaInFlightByIp ??= new Map())

/**
 * Fluxo único da home e da API pública: limite por IP → SSRF guard → cache por URL →
 * limite por site → PassiveScanner (transporte SSRF-safe) → store.
 * Honestidade: alvo inacessível volta `inconclusive` com nota null (nunca verde).
 *
 * `onProgress` só é chamado quando uma análise nova começa: recusa e cache não passam por ele.
 */
export async function runScan(req: NextRequest, onProgress?: (event: ScanProgress) => void): Promise<ScanOutcome> {
  try {
    return await scanFlow(req, onProgress)
  } catch (e) {
    // Banco travado, corpo interrompido…: quem chama recebe JSON, não a página de erro do Next.
    console.error('[fracta-web] análise interrompida:', (e as Error).message)
    return { ok: false, status: 500, code: 'internal_error', message: 'Erro interno. Tente novamente.' }
  }
}

async function scanFlow(req: NextRequest, onProgress?: (event: ScanProgress) => void): Promise<ScanOutcome> {
  const body = await readJsonObject(req)
  if (!body) return { ok: false, status: 400, code: 'invalid_body', message: 'Corpo inválido (esperado JSON com { url }).' }

  const input = typeof body.url === 'string' ? body.url.trim() : ''
  if (!input) return { ok: false, status: 400, code: 'missing_url', message: 'Informe uma URL para analisar.' }
  if (input.length > 2048) return { ok: false, status: 400, code: 'url_too_long', message: 'URL longa demais.' }

  const client = rateKey(getClientIp(req))
  const quota = rateLimiter.check(client)
  if (!quota.allowed) {
    const retryAfterS = Math.ceil(quota.retryAfterMs / 1000)
    return { ok: false, status: 429, code: 'rate_limited', message: `Muitas análises deste IP. Tente novamente em ~${retryAfterS}s.`, retryAfterS, quota }
  }

  if (!looksLikeSite(input)) return { ok: false, status: 400, code: 'url_refused', message: NOT_A_SITE, quota }

  // SSRF guard (mensagem clara aqui; o scanner ainda revalida o IP no connect)
  let validated: URL
  try {
    validated = await validateScanUrl(input, { resolve: resolveHost })
  } catch (e) {
    if (isDnsUnavailable(e)) return { ok: false, status: 503, code: 'dns_unavailable', message: DNS_UNAVAILABLE_MESSAGE, retryAfterS: 30, quota }
    return e instanceof SsrfError
      ? { ok: false, status: 400, code: 'url_refused', message: `Recusado: ${e.message}.`, quota }
      : { ok: false, status: 400, code: 'invalid_url', message: 'URL inválida.', quota }
  }
  const normalized = withoutSecrets(validated)
  const store = getStore()

  // Cache por URL — reusa o resultado E o shareId existente (sem mintar nova linha).
  // Inconclusivo não é reusado: o alvo pode ter voltado ao ar.
  const cached = store?.getCachedEntry(normalized, CACHE_TTL_MS) ?? null
  if (cached?.result.grade) {
    // Medição agregada: um scan foi servido (mesmo via cache) — evento, não pessoa.
    store?.bump('scan')
    store?.bump(`grade_${cached.result.grade}`)
    return { ok: true, result: cached.result, shareId: cached.shareId, cached: true, quota }
  }

  if ((g.__fractaInFlight ?? 0) >= MAX_CONCURRENT_SCANS) {
    return { ok: false, status: 503, code: 'busy', message: 'Muitas análises ao mesmo tempo. Tente de novo em instantes.', retryAfterS: 10, quota }
  }
  if ((byIp.get(client) ?? 0) >= MAX_CONCURRENT_PER_IP) {
    return { ok: false, status: 503, code: 'busy', message: `Você já tem ${MAX_CONCURRENT_PER_IP} análises em andamento. Espere uma terminar.`, retryAfterS: 10, quota }
  }
  const target = targetLimiter.check(validated.hostname.replace(/\.$/, ''))
  if (!target.allowed) {
    const retryAfterS = Math.ceil(target.retryAfterMs / 1000)
    return { ok: false, status: 429, code: 'target_rate_limited', message: `Este site já foi analisado muitas vezes agora. Tente novamente em ~${retryAfterS}s.`, retryAfterS, quota }
  }

  let result: PassiveScanResult
  g.__fractaInFlight = (g.__fractaInFlight ?? 0) + 1
  byIp.set(client, (byIp.get(client) ?? 0) + 1)
  try {
    result = await new PassiveScanner({ resolve: resolveHost }).scan(normalized, onProgress)
  } catch {
    // Pós-validação o scanner não deveria lançar (alvo inacessível vira inconclusive);
    // qualquer erro inesperado é honesto e genérico — nunca afirmamos "seguro" nem vazamos stack.
    return { ok: false, status: 502, code: 'scan_failed', message: 'Não foi possível concluir a análise. Tente novamente.', quota }
  } finally {
    g.__fractaInFlight--
    const left = byIp.get(client)! - 1
    if (left > 0) byIp.set(client, left)
    else byIp.delete(client)
  }

  // Persiste (gera shareId). Store indisponível → resultado sem link.
  let shareId: string | null = null
  try {
    shareId = store ? await whenFree(() => store.save(result), 2_000) : null
  } catch (e) {
    console.warn('[fracta-web] scan não persistido:', (e as Error).message)
  }
  if (shareId) {
    store?.bump('scan')
    store?.bump(`grade_${result.grade ?? 'NA'}`)
  }
  return { ok: true, result, shareId, cached: false, quota }
}
