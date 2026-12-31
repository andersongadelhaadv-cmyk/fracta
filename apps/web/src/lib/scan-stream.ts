import type { PassiveScanResult, ScanProgress, ScanStage } from '@fracta/web-scan'
import type { ReportSummary } from './report-summary'

/** Contrato interno entre `/api/scan` e o formulário. A API pública (`/api/v1`) não usa nada daqui. */
export const NDJSON = 'application/x-ndjson'

/** Resposta em JSON puro, ou o conteúdo da última linha do fluxo. */
export interface ScanReply {
  shareId?: string
  /** Só quando não há link para abrir. `summary` acompanha apenas no fluxo. */
  result?: PassiveScanResult
  summary?: ReportSummary
  error?: string
}

export type ScanLine =
  | ({ type: 'stage' } & ScanProgress)
  | ({ type: 'done' } & ScanReply)
  | { type: 'error'; error: string }

export type StageState = ScanProgress['status']
export type StageMap = Partial<Record<ScanStage, StageState>>

/** Na ordem em que costumam terminar. `short` cabe em duas colunas; `said` é o que o leitor de tela ouve quando a etapa termina. */
export const STAGES: ReadonlyArray<{ id: ScanStage; label: string; short?: string; said: string }> = [
  { id: 'address', label: 'Endereço do site', said: 'Endereço conferido.' },
  { id: 'page', label: 'Leitura da página', said: 'Página lida.' },
  { id: 'cookies-lgpd', label: 'Cookies e LGPD', said: 'Cookies e LGPD verificados.' },
  { id: 'headers', label: 'Proteções do navegador', short: 'Proteções', said: 'Proteções do navegador verificadas.' },
  { id: 'https', label: 'Conexão segura', short: 'HTTPS', said: 'Conexão segura verificada.' },
  { id: 'email-dns', label: 'E-mail do domínio', short: 'E-mail', said: 'E-mail do domínio verificado.' },
]

export function stageSpeech({ stage, status }: ScanProgress): string | null {
  const s = STAGES.find((x) => x.id === stage)
  if (!s || status === 'running') return null
  if (status === 'done') return s.said
  return `${s.label}: ${status === 'partial' ? 'verificação parcial' : 'não foi possível verificar'}.`
}

/**
 * Lê o fluxo linha a linha e devolve a resposta final. Tudo pode chegar de uma vez (proxy que
 * segura o corpo) ou picado no meio de um caractere: os dois casos dão no mesmo resultado.
 * Fluxo que acaba sem a linha final é queda de conexão, e vira erro.
 */
export async function readScanStream(body: ReadableStream<Uint8Array>, onStage: (event: ScanProgress) => void): Promise<ScanReply> {
  const reader = body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  for (;;) {
    const { done, value } = await reader.read()
    buffer += done ? decoder.decode() + '\n' : decoder.decode(value, { stream: true })
    const lines = buffer.split('\n')
    buffer = lines.pop() ?? ''
    for (const raw of lines) {
      if (!raw.trim()) continue
      const line = JSON.parse(raw) as ScanLine
      if (line.type === 'stage') onStage({ stage: line.stage, status: line.status })
      else if (line.type === 'done' || line.type === 'error') return line
    }
    if (done) throw new Error('fluxo interrompido')
  }
}
