import { stripHtml } from './html-text.js'

export interface ChallengeResult {
  challenged: boolean
  vendor: string | null
}

/** Só a página de desafio do Cloudflare tem isto. */
const CF_CHALLENGE = /<title>\s*(?:just a moment|um momento)(?:\.{3}|…)?\s*<|cf_chl_opt|_cf_chl/i
/**
 * Aparece no desafio, mas também em página normal: o Cloudflare injeta um script de
 * `challenge-platform` em páginas comuns. Só vale junto com status de bloqueio.
 */
const CF_HINT =
  /just a moment\.\.\.|challenge-platform|cf-browser-verification|enable javascript and cookies to continue|checking (if the site connection is secure|your browser before)/i
const BLOCK_STATUS = [403, 429, 503]

/**
 * Detecta DETERMINISTICAMENTE se a resposta é um desafio de bot-management (não o
 * conteúdo real do site). Zero rede, zero IA — só status + headers + corpo. Serve
 * pra ser HONESTO: quando o site desafia o scan, não inferimos "sem política/seguro";
 * dizemos que não conseguimos ler (e que isso é um sinal de segurança do alvo).
 */
export function detectBotChallenge(
  status: number,
  headers: Record<string, string | string[] | undefined>,
  body: string,
): ChallengeResult {
  const get = (k: string): string => {
    const v = headers[k] ?? headers[k.toLowerCase()]
    return (Array.isArray(v) ? v.join(' ') : v ?? '').toString().toLowerCase()
  }
  const server = get('server')
  const b = body || ''

  // Cloudflare — header explícito de mitigação, ou marcadores de challenge no corpo.
  if (get('cf-mitigated')) return { challenged: true, vendor: 'Cloudflare' }
  const blocked = BLOCK_STATUS.includes(status)
  if ((CF_CHALLENGE.test(b) || (blocked && CF_HINT.test(b))) && (server.includes('cloudflare') || /cf-chl|cloudflare/i.test(b))) {
    return { challenged: true, vendor: 'Cloudflare' }
  }

  // Uma página de verdade pode CITAR esses fornecedores (blog, script de terceiro). O desafio
  // é uma casca: resposta de bloqueio ou página sem conteúdo.
  if (!blocked && stripHtml(b).length > 500) return { challenged: false, vendor: null }

  // Outros bot-managers comuns (best-effort, marcadores conhecidos).
  if (/incapsula|_incap_|visid_incap|imperva/i.test(b) || server.includes('incapsula')) {
    return { challenged: true, vendor: 'Imperva Incapsula' }
  }
  if (/perimeterx|px-captcha|_pxhd|human challenge/i.test(b)) return { challenged: true, vendor: 'PerimeterX' }
  if (get('x-datadome') || /datadome/i.test(b)) return { challenged: true, vendor: 'DataDome' }

  return { challenged: false, vendor: null }
}
