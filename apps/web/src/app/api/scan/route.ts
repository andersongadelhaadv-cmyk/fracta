import { NextResponse, type NextRequest } from 'next/server'
import { withFixPlan } from '@/lib/fix-plan'
import { runScan, type ScanOutcome } from '@/lib/run-scan'
import { NDJSON, type ScanLine } from '@/lib/scan-stream'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

/**
 * POST /api/scan — uso interno do site (formulário). Quem integra usa `/api/v1/scan`, que tem
 * contrato estável. Com `Accept: application/x-ndjson`, uma análise nova transmite as etapas
 * enquanto acontecem; recusa, cache e qualquer outro cliente recebem JSON puro.
 */
export async function POST(req: NextRequest) {
  return req.headers.get('accept')?.includes(NDJSON) ? streamed(req) : plain(await runScan(req))
}

function plain(out: ScanOutcome) {
  if (!out.ok) {
    return NextResponse.json(
      { error: out.message },
      { status: out.status, headers: out.retryAfterS ? { 'Retry-After': String(out.retryAfterS) } : undefined },
    )
  }
  return NextResponse.json(reply(out))
}

const reply = (out: Extract<ScanOutcome, { ok: true }>) =>
  // Sem store, o relatório vai inline: não há link para abrir.
  out.shareId ? { shareId: out.shareId, grade: out.result.grade, verdict: out.result.verdict } : { result: out.result }

async function streamed(req: NextRequest): Promise<Response> {
  const encoder = new TextEncoder()
  let controller!: ReadableStreamDefaultController<Uint8Array>
  let open = true
  const stream = new ReadableStream<Uint8Array>({
    start(c) { controller = c },
    // O visitante saiu: a análise termina sozinha, libera a vaga e fica no cache.
    cancel() { open = false },
  })
  const send = (line: ScanLine) => {
    if (open) controller.enqueue(encoder.encode(`${JSON.stringify(line)}\n`))
  }

  let begin = () => {}
  const began = new Promise<null>((resolve) => { begin = () => resolve(null) })
  const scan = runScan(req, ({ stage, status }) => {
    send({ type: 'stage', stage, status })
    begin()
  })

  // Terminou antes de a primeira etapa começar: recusa ou cache, com o status HTTP de sempre.
  const early = await Promise.race([scan, began])
  if (early) return plain(early)

  void scan.then((out) => {
    if (!out.ok) send({ type: 'error', error: out.message })
    else if (out.shareId) send({ type: 'done', shareId: out.shareId })
    else send({ type: 'done', result: out.result, summary: withFixPlan(out.result) })
  }).catch((e) => {
    console.error('[fracta-web] fluxo da análise interrompido:', (e as Error).message)
    send({ type: 'error', error: 'Erro interno. Tente novamente.' })
  }).finally(() => {
    if (open) controller.close()
  })

  return new Response(stream, {
    headers: {
      'Content-Type': `${NDJSON}; charset=utf-8`,
      // `no-transform` impede a compressão, que seguraria as linhas; o outro é para o nginx.
      'Cache-Control': 'no-store, no-transform',
      'X-Accel-Buffering': 'no',
    },
  })
}
