import { createHash } from 'node:crypto'
import { realpathSync } from 'node:fs'
import { basename } from 'node:path'
import type { Target } from '@fracta/core'

/**
 * `true` se a string é uma URL http(s) — o gatilho para o modo "URL direta" dos
 * checks READ-ONLY (check_headers). Distingue de um nome de target configurado
 * (ex.: `doutor-inss`) e recusa esquemas não-web (`file://`, `ftp://`).
 */
export function looksLikeUrl(s: string | undefined): boolean {
  return typeof s === 'string' && /^https?:\/\//i.test(s.trim())
}

/**
 * Constrói um Target ad-hoc a partir de uma URL — sem targets.yaml. Usado pelos
 * checks read-only (GET de headers), que são seguros em produção e não deveriam
 * exigir arquivo de config. Nomeado pelo host para legibilidade do relatório;
 * cai para a URL crua se o host for impronunciável (nunca crasha).
 */
export function targetFromUrl(url: string): Target {
  const clean = url.trim()
  let name = clean
  try {
    const h = new URL(clean).hostname
    if (h) name = h
  } catch {
    /* host impronunciável — mantém a URL crua como nome */
  }
  return { name, url: clean, stack: [] }
}

/**
 * Nome estável do alvo de `scan_repo`, derivado do caminho. Com um nome fixo, dois
 * repositórios dividiriam o mesmo estado e um geraria regressão falsa no outro.
 */
export function repoScanName(path: string): string {
  const real = realpathSync(path)
  return `repo-scan-${basename(real) || 'raiz'}-${createHash('sha256').update(real).digest('hex').slice(0, 8)}`
}
