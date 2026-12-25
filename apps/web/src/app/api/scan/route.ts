import { NextResponse, type NextRequest } from 'next/server'
import { runScan } from '@/lib/run-scan'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

/** POST /api/scan — uso interno do site (formulário). Quem integra usa `/api/v1/scan`, que tem contrato estável. */
export async function POST(req: NextRequest) {
  const out = await runScan(req)
  if (!out.ok) {
    return NextResponse.json(
      { error: out.message },
      { status: out.status, headers: out.retryAfterS ? { 'Retry-After': String(out.retryAfterS) } : undefined },
    )
  }
  // Sem store, o relatório vai inline: não há link para abrir.
  if (!out.shareId) return NextResponse.json({ result: out.result })
  return NextResponse.json({ shareId: out.shareId, grade: out.result.grade, verdict: out.result.verdict })
}
