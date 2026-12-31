#!/usr/bin/env node
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { scanFleet, diffAgainstBaseline, baselineNotices, ratchetBaseline, type Baseline } from './monitor.js'
import { buildReport } from './report.js'
import { newSince } from './seen.js'

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(name)
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback
}

function loadBaseline(path: string): Baseline {
  if (!existsSync(path)) return {}
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as Baseline
  } catch {
    return {}
  }
}

function loadSeen(path: string): string[] {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'))
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return [] // sem o arquivo, toda piora conta como nova: avisa a mais, nunca a menos
  }
}

async function main(): Promise<void> {
  // Log de Actions em repositório público é público: com --private saem só contagens, e nenhum
  // relatório é gravado. Para ver os sites, rode sem a opção na sua máquina.
  const isPrivate = process.argv.includes('--private')
  const seenPath = arg('--seen', '')
  const baselinePath = arg('--baseline', 'fleet-baseline.json')
  const outDir = arg('--out', '.')

  const baseline = loadBaseline(baselinePath)
  console.log(`[monitor] scaneando a frota (baseline: ${Object.keys(baseline).length} alvos conhecidos)…`)

  const results = await scanFleet()
  const regressions = diffAgainstBaseline(results, baseline)
  const notices = baselineNotices(results, baseline)
  const when = new Date().toISOString()

  // Baseline com CATRACA: o alvo que regrediu MANTÉM o último estado bom, então a
  // regressão segue sendo detectada a cada run até alguém consertar. Antes o baseline
  // era sobrescrito com o estado atual — a queda virava o novo "normal" no dia seguinte
  // e o alarme morria (a frota ficou 7/16 degradada em silêncio). Ver ratchetBaseline().
  writeFileSync(baselinePath, JSON.stringify(ratchetBaseline(results, baseline), null, 2) + '\n')
  const { fresh, seen } = newSince(regressions, seenPath ? loadSeen(seenPath) : [])
  if (seenPath) writeFileSync(seenPath, JSON.stringify(seen, null, 2) + '\n')

  if (isPrivate) {
    writeFileSync(join(outDir, 'fleet-status.json'), JSON.stringify({ scanned: results.length, regressions: regressions.length, fresh: fresh.length }) + '\n')
    console.log(`[monitor] ${results.length} sites verificados; ${regressions.length} com piora, ${fresh.length} nova(s).`)
    return
  }
  writeFileSync(join(outDir, 'fleet-report.md'), buildReport(results, regressions, when, notices))
  writeFileSync(join(outDir, 'regressions.json'), JSON.stringify(regressions, null, 2) + '\n')

  for (const r of results) {
    const g = r.verdict === 'inconclusive' ? 'inconclusivo' : (r.grade ?? '—')
    console.log(`  ${r.label.padEnd(20)} ${r.domain.padEnd(26)} ${g}`)
  }
  if (regressions.length) {
    console.log(`\n[monitor] ⚠️ ${regressions.length} regressão(ões):`)
    for (const g of regressions) console.log(`  - ${g.label} (${g.domain}): ${g.kind} ${g.before} → ${g.after}`)
  } else {
    console.log('\n[monitor] ✅ sem regressões')
  }
  for (const n of notices) console.log(`[monitor] aviso: ${n}`)
  // Sempre exit 0: quem decide falhar é o workflow, depois de guardar o baseline.
}

main().catch((e) => {
  console.error('[monitor] erro fatal:', e)
  process.exit(1)
})
