import type { HttpResponse, RequestOptions } from './types.js'

/**
 * Proteção de dado pessoal e de segredo (LGPD) + leitura segura de respostas HTTP
 * pelos agentes DAST: o corpo do alvo nunca vai para a evidência, só a sua forma.
 */

// A ordem importa: do mais específico para o mais genérico.
const PATTERNS: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, '[CHAVE]'],
  [/\beyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?/g, '[JWT]'],
  [/\b(?:sk|rk|pk)[-_](?:live|test|ant|proj|or)[-_][\w-]{6,}|\bsk-[\w-]{16,}|\bwhsec_\w{8,}|\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{16,}|\bxox[a-z]-[\w-]{8,}|\bA(?:KIA|SIA)[0-9A-Z]{16}\b|\bAIza[\w-]{20,}/g, '[CHAVE]'],
  [/\b(Bearer|Basic)\s+[\w.~+/=-]{8,}/gi, '$1 [CHAVE]'],
  // Credencial embutida em URL: postgres://usuario:senha@host
  [/(:\/\/[^\s:/@]{1,64}:)[^\s/@]{1,128}(?=@)/g, '$1[SENHA]'],
  // chave=valor e "chave":"valor" (inclusive com aspas escapadas, \"senha\":\"x\")
  [/((?:senha|password|passwd|pwd|passphrase|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)\w{0,32}(?:\\*["'])?\s*[:=]\s*)(?:\\*"[^"\\]*\\*"|\\*'[^'\\]*\\*'|(?!\[(?:CHAVE|SENHA|JWT)\])[^\s,;&}"']+)/gi, '$1[SENHA]'],
  [/[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,4}\.[a-z]{2,24}\b/gi, '[EMAIL]'],
  // CNPJ numérico (com ou sem pontuação) e o alfanumérico pontuado.
  [/(?<!\w)(?:\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}|[A-Z0-9]{2}\.[A-Z0-9]{3}\.[A-Z0-9]{3}\/[A-Z0-9]{4}-\d{2})(?!\w)/gi, '[CNPJ]'],
  [/(?<!\w)\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?!\w)/g, '[CPF]'],
  [/(?<!\w)(?:\+?55[\s.-]?)?(?:\(\d{2}\)|\d{2})[\s.-]?9?\d{4}[\s.-]?\d{4}(?!\w)/g, '[TELEFONE]'],
]

/** Mascara CPF, CNPJ, e-mail, telefone, JWT, chaves e senhas num texto livre. */
export function redactSensitive(text: string): string {
  return PATTERNS.reduce((s, [re, mask]) => s.replace(re, mask), text)
}

const MAX_KEYS = 20

/**
 * Descreve um corpo de resposta sem copiar nenhum valor: tamanho e, se for JSON,
 * os nomes das chaves do primeiro nível. Nome de chave que não parece identificador
 * (ex.: mapa indexado por CPF ou e-mail) também é omitido.
 */
export function describeBody(raw: string): string {
  const size = `${raw.length} bytes`
  let data: unknown
  try { data = JSON.parse(raw) } catch { return `${size}, corpo não-JSON omitido` }

  const isArray = Array.isArray(data)
  const item: unknown = isArray ? (data as unknown[])[0] : data
  const shape = isArray ? `lista JSON com ${(data as unknown[]).length} item(ns)` : 'JSON'
  if (!item || typeof item !== 'object' || Array.isArray(item)) return `${size}, ${shape}`

  const all = Object.keys(item)
  const keys = all.slice(0, MAX_KEYS)
    .map(k => (/^[a-z_$][\w$-]{0,39}$/i.test(k) && redactSensitive(k) === k ? k : '[chave omitida]'))
  const more = all.length > MAX_KEYS ? ` e mais ${all.length - MAX_KEYS}` : ''
  return `${size}, ${shape}, chaves: ${[...new Set(keys)].join(', ') || 'nenhuma'}${more}`
}

/** Motivo de falha de login sem o corpo da resposta, que o cliente HTTP anexa à mensagem. */
export function loginFailureReason(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err)
  return redactSensitive(msg.replace(/\s*Body:[\s\S]*$/, ''))
}

type Body = Pick<HttpResponse, 'status' | 'headers' | 'raw'>

/**
 * É uma PÁGINA? Decide pelo corpo: `text/html` é o padrão do PHP, e uma API que faz
 * `echo json_encode(...)` sem declarar o tipo devolve dado real com esse content-type.
 */
export function isHtmlResponse(res: Pick<HttpResponse, 'headers' | 'raw'>): boolean {
  const start = res.raw.slice(0, 200)
  return /^\s*<(?:!doctype html|html)\b/i.test(start)
    || (/text\/html|application\/xhtml/i.test(res.headers['content-type'] ?? '') && /^\s*</.test(start))
}

/** Decide se a resposta de `path` é só o "coringa" do servidor, e não um recurso real. */
export type FallbackDetector = (path: string, res: Body) => boolean

const isApiPath = (path: string): boolean => /^\/api(\/|$)/.test(path)

/**
 * Pede rotas aleatórias que não existem e guarda a resposta como linha de base. Uma SPA
 * devolve o index.html com 200 para QUALQUER rota: sem esta comparação, cada rota
 * testada viraria um "endpoint exposto". HTML em rota de API também nunca é dado de API.
 */
export async function createFallbackDetector(
  client: { request(path: string, options?: RequestOptions): Promise<HttpResponse> },
  ignore: string[] = [],
): Promise<FallbackDetector> {
  const probe = async (prefix: string): Promise<{ path: string; res: HttpResponse } | null> => {
    const path = `${prefix}/fracta-inexistente-${Math.random().toString(36).slice(2, 12)}`
    if (ignore.some(i => path.startsWith(i))) return null
    try {
      return { path, res: await client.request(path, { timeoutMs: 5_000 }) }
    } catch {
      return null
    }
  }
  const root = await probe('')
  const api = await probe('/api')

  return (path, res) => {
    if (res.status !== 200) return false
    if (isApiPath(path) && isHtmlResponse(res)) return true
    const base = isApiPath(path) ? api : root
    if (!base || base.res.status !== 200) return false
    // Tira o eco da própria rota antes de comparar.
    const expected = base.res.raw.split(base.path).join('')
    const got = res.raw.split(path).join('')
    // HTML tolera variação de nonce/horário; JSON precisa ser idêntico para não esconder dado.
    return isHtmlResponse(res) && isHtmlResponse(base.res)
      ? Math.abs(expected.length - got.length) <= 64
      : expected === got
  }
}
