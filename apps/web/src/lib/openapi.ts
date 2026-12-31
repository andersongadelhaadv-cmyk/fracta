import type { ScanErrorCode } from './run-scan'
import { RATE_LIMIT, REPO_URL, SITE_URL } from './config'

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` })
const json = (schema: object) => ({ 'application/json': { schema } })
const error = (description: string) => ({ description, content: json(ref('Error')) })
const header = (description: string) => ({ description, schema: { type: 'integer' } })
const quota = {
  'X-RateLimit-Limit': header('Análises por janela'),
  'X-RateLimit-Remaining': header('Análises que restam. Ausente em pedido recusado antes de contar no limite'),
  'X-RateLimit-Reset': header('Segundos até liberar uma vaga'),
}
const wait = { 'Retry-After': header('Segundos até tentar de novo') }
/** Todos os códigos de erro. O tipo garante que nenhum de ScanErrorCode fique de fora. */
const CODES: Record<ScanErrorCode | 'not_found' | 'method_not_allowed', true> = {
  invalid_body: true, missing_url: true, url_too_long: true, invalid_url: true, url_refused: true, not_found: true,
  rate_limited: true, target_rate_limited: true, internal_error: true, scan_failed: true, busy: true,
  dns_unavailable: true, method_not_allowed: true,
}
const nullable = (type: string) => ({ type: [type, 'null'] })

/** Contrato da API pública, servido em /openapi.json. O teste api-v1 confere as chaves contra a resposta real. */
export const openapi = {
  openapi: '3.1.0',
  info: {
    title: 'Fracta API',
    version: '1.0.0',
    description: `Análise passiva de segurança e LGPD de sites públicos. Sem chave. Limite: ${RATE_LIMIT.limit} análises a cada ${RATE_LIMIT.windowMs / 60_000} minutos por IP.`,
    license: { name: 'MIT', url: `${REPO_URL}/blob/master/LICENSE` },
  },
  servers: [{ url: SITE_URL }],
  paths: {
    '/api/v1/scan': {
      post: {
        operationId: 'scanUrl',
        summary: 'Analisa um site público',
        requestBody: { required: true, content: json({ type: 'object', required: ['url'], properties: { url: { type: 'string', maxLength: 2048, examples: ['https://example.com'] } } }) },
        responses: {
          200: { description: 'Relatório. `grade` e `score` vêm nulos quando `verdict` é `inconclusive`.', headers: quota, content: json({ allOf: [ref('Report'), { type: 'object', required: ['cached'], properties: { cached: { type: 'boolean' } } }] }) },
          400: { ...error('Pedido inválido ou endereço recusado'), headers: quota },
          429: { ...error('Limite de uso atingido'), headers: { ...quota, ...wait } },
          500: error('Erro interno'),
          502: { ...error('A análise falhou'), headers: quota },
          405: error('Método não permitido'),
          503: { ...error('Servidor ocupado (`busy`) ou DNS sem resposta (`dns_unavailable`)'), headers: { ...quota, ...wait } },
        },
      },
    },
    '/api/v1/reports/{id}': {
      get: {
        operationId: 'getReport',
        summary: 'Lê um relatório já feito',
        parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        responses: { 200: { description: 'Relatório', content: json(ref('Report')) }, 404: error('Não existe ou expirou'), 405: error('Método não permitido'), 500: error('Erro interno') },
      },
    },
  },
  components: {
    schemas: {
      Report: {
        type: 'object',
        required: ['id', 'url', 'finalUrl', 'verdict', 'grade', 'score', 'checks', 'findings', 'scannedAt', 'engine', 'reportUrl'],
        properties: {
          id: nullable('string'),
          url: { type: 'string', description: 'Endereço analisado, sem query string, fragmento nem credenciais.' },
          finalUrl: nullable('string'),
          verdict: { type: 'string', enum: ['ok', 'inconclusive'] },
          grade: { type: ['string', 'null'], enum: ['A', 'B', 'C', 'D', 'E', 'F', null] },
          score: { type: ['integer', 'null'], minimum: 0, maximum: 100 },
          checks: { type: 'array', items: { type: 'object', required: ['name', 'status'], properties: { name: { type: 'string' }, status: { type: 'string', enum: ['ok', 'skipped'] } } } },
          findings: { type: 'array', items: ref('Finding') },
          scannedAt: { type: 'string', format: 'date-time' },
          engine: { ...nullable('string'), description: 'Versão das regras. Notas de versões diferentes não são comparáveis.' },
          reportUrl: nullable('string'),
        },
      },
      Finding: {
        type: 'object',
        required: ['id', 'severity', 'title', 'description', 'recommendation', 'evidence', 'references'],
        properties: {
          id: { type: 'string', description: 'Estável entre análises do mesmo site.' },
          severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
          title: { type: 'string' },
          description: { type: 'string' },
          recommendation: { type: 'string' },
          evidence: nullable('string'),
          references: { type: 'array', items: { type: 'string' } },
        },
      },
      Error: {
        type: 'object',
        required: ['error'],
        properties: { error: { type: 'object', required: ['code', 'message'], properties: { code: { type: 'string', enum: Object.keys(CODES) }, message: { type: 'string' } } } },
      },
    },
  },
}
