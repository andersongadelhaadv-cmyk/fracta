import type { Finding } from '@fracta/core'
import { stableFindingId } from '@fracta/core'

/** Falhas de certificado que o cliente TLS do Node reporta em `error.cause.code`. */
const CERT_ERROR = /^(CERT_|ERR_TLS_CERT_|DEPTH_ZERO_SELF_SIGNED|SELF_SIGNED_CERT|UNABLE_TO_(GET|VERIFY)_)/

/** Código da falha de TLS, ou `null` se o erro é de outra natureza (rede, DNS, prazo). */
export function tlsErrorCode(error: unknown): string | null {
  const code = (error as { cause?: { code?: unknown } } | null)?.cause?.code
  return typeof code === 'string' && CERT_ERROR.test(code) ? code : null
}

export type HttpsProblem =
  | { kind: 'no-https' }
  | { kind: 'no-redirect' }
  | { kind: 'bad-certificate'; code: string }

const TEXT = {
  'no-https': {
    severity: 'critical',
    title: 'Site servido sem HTTPS',
    description: 'A página foi entregue por HTTP, sem criptografia: senhas, cookies e formulários podem ser lidos e alterados no caminho.',
    recommendation: 'Instale um certificado (Let\'s Encrypt é gratuito) e redirecione todo o HTTP para HTTPS.',
  },
  'no-redirect': {
    severity: 'medium',
    title: 'HTTP não redireciona para HTTPS',
    description: 'O endereço http:// do site responde sem levar o visitante para https://. Quem chega por um link antigo navega sem criptografia.',
    recommendation: 'Responda 301 para https:// em toda requisição na porta 80.',
  },
  'bad-certificate': {
    severity: 'critical',
    title: 'Certificado TLS inválido',
    description: 'O navegador não consegue confirmar a identidade do site: o certificado está vencido, é de outro domínio ou tem a cadeia incompleta.',
    recommendation: 'Renove ou reinstale o certificado com a cadeia completa e automatize a renovação.',
  },
} as const

/** Reconhece o achado também em relatório já salvo. */
export const isHttpsProblem = (f: Finding, kind: HttpsProblem['kind']): boolean =>
  f.agent === 'HTTPS Check' && f.title === TEXT[kind].title

export function httpsFinding(problem: HttpsProblem, host: string, runId: string): Finding {
  const { severity, title, description, recommendation } = TEXT[problem.kind]
  return {
    id: stableFindingId({ saas: host, camada: 'security', rule: `https:${problem.kind}`, location: host }),
    runId,
    agent: 'HTTPS Check',
    category: 'security',
    camada: 'security',
    severity,
    title,
    description,
    evidence: problem.kind === 'bad-certificate' ? `Falha na conexão TLS: ${problem.code}` : `http://${host}/`,
    recommendation,
    proposedFix: { description: recommendation, riskOfApplying: 'PROPOSTA — não aplicada. Teste antes de ativar HSTS.' },
    references: ['https://www.rfc-editor.org/rfc/rfc6797', 'https://www.rfc-editor.org/rfc/rfc9325'],
    createdAt: new Date(),
  }
}
