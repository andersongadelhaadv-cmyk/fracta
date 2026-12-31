import { createRequire } from 'node:module'
import { randomUUID } from 'node:crypto'
import type { DatabaseSync as DatabaseSyncType } from 'node:sqlite'
import type { PassiveScanResult } from './types.js'

const DAY_MS = 24 * 60 * 60 * 1000
/** Validade do link de confirmação da assinatura. */
const CONFIRM_TTL_MS = 2 * DAY_MS
/** Pedidos de assinatura por destinatário em 24h: ninguém enche a caixa de terceiro. */
const MAX_REQUESTS_PER_EMAIL = 3
const EMAIL_RETENTION_MS = 365 * DAY_MS
/**
 * O SQLite daqui é síncrono: esperar o lock de outro processo (backup, deploy) para o site
 * INTEIRO. Quem não pode perder a escrita tenta de novo sem bloquear (`whenFree`, no apps/web).
 */
const BUSY_TIMEOUT_MS = 50
/** Com o banco travado, as métricas param de tentar por este tempo. */
const METRICS_PAUSE_MS = 1_000

// node:sqlite é builtin recente (Node >= 22.5); carregado via require em runtime
// para escapar da análise estática do bundler (vite/vitest), igual ao @fracta/store.
const nodeRequire = createRequire(import.meta.url)
function loadSqlite(): typeof import('node:sqlite') {
  try {
    return nodeRequire('node:sqlite') as typeof import('node:sqlite')
  } catch (err) {
    throw new Error(
      `node:sqlite indisponível (requer Node >= 22.5; rodando ${process.version}): ${(err as Error).message}`,
    )
  }
}

/**
 * Persistência do scanner web: resultados por share-id, cache por URL e emails capturados.
 * Falha de persistência nunca deve derrubar o scan (degradação graciosa, regra do core).
 * Use `:memory:` para testes.
 */
export class SqliteScanStore {
  private readonly db: DatabaseSyncType
  private readonly retentionMs: number
  private lastPurge = 0
  private metricsPausedUntil = 0
  constructor(path = './fracta-web.db', opts: { retentionDays?: number } = {}) {
    const { DatabaseSync } = loadSqlite()
    this.db = new DatabaseSync(path)
    if (path !== ':memory:') {
      try { this.db.exec('PRAGMA journal_mode = WAL') } catch { /* fs read-only: segue sem WAL */ }
    }
    this.db.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}`)
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scan (
        share_id TEXT PRIMARY KEY, url TEXT NOT NULL, scanned_at_ms INTEGER NOT NULL, result_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_scan_url_ts ON scan (url, scanned_at_ms);
      CREATE TABLE IF NOT EXISTS email (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, context TEXT, at_ms INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS metric (name TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (name, day));
      CREATE TABLE IF NOT EXISTS subscription (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        url TEXT NOT NULL,
        consent_at_ms INTEGER NOT NULL,
        unsub_token TEXT NOT NULL UNIQUE,
        active INTEGER NOT NULL DEFAULT 1,
        last_notified_scan_id TEXT,
        created_at_ms INTEGER NOT NULL,
        UNIQUE(email, url)
      );
      -- Pedido de assinatura e prova do consentimento (LGPD art. 8º, §2º): só vira
      -- assinatura quando o DONO do e-mail confirma pelo link.
      CREATE TABLE IF NOT EXISTS consent (
        token TEXT PRIMARY KEY, email TEXT NOT NULL, url TEXT NOT NULL, version TEXT NOT NULL,
        requested_at_ms INTEGER NOT NULL, confirmed_at_ms INTEGER
      );
      CREATE INDEX IF NOT EXISTS idx_consent_email ON consent (email, requested_at_ms);
    `)
    this.retentionMs = (opts.retentionDays ?? 90) * DAY_MS
    this.purgeIfDue(Date.now())
  }

  /**
   * Expurgo prometido na Política de Privacidade, no máximo 1x/dia. Roda no boot e a cada
   * scan salvo: só no boot, um processo que fica meses no ar nunca apagaria nada.
   */
  private purgeIfDue(now: number): void {
    if (this.retentionMs <= 0 || now - this.lastPurge < DAY_MS) return
    this.lastPurge = now
    try {
      this.pruneOlderThan(this.retentionMs, now)
      this.pruneEmailsOlderThan(EMAIL_RETENTION_MS, now)
      this.db.prepare('DELETE FROM subscription WHERE active = 0').run()
      this.db.prepare('DELETE FROM consent WHERE confirmed_at_ms IS NULL AND requested_at_ms < ?').run(now - CONFIRM_TTL_MS)
    } catch (e) {
      console.warn('[scan-store] expurgo falhou:', (e as Error).message)
    }
  }

  /** Tudo ou nada: lock ou SIGTERM no meio não deixa o estado pela metade. */
  private transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const out = fn()
      this.db.exec('COMMIT')
      return out
    } catch (e) {
      try { this.db.exec('ROLLBACK') } catch { /* o SQLite já desfez */ }
      throw e
    }
  }

  save(r: PassiveScanResult, opts: { genId?: () => string; now?: () => number } = {}): string {
    const id = (opts.genId ?? randomUUID)()
    const at = (opts.now ?? Date.now)()
    this.db.prepare('INSERT INTO scan (share_id, url, scanned_at_ms, result_json) VALUES (?, ?, ?, ?)')
      .run(id, r.url, at, JSON.stringify(r))
    this.purgeIfDue(at)
    return id
  }
  getByShareId(id: string): PassiveScanResult | null {
    const row = this.db.prepare('SELECT result_json FROM scan WHERE share_id = ?').get(id) as { result_json: string } | undefined
    return row ? (JSON.parse(row.result_json) as PassiveScanResult) : null
  }
  getCached(url: string, ttlMs: number, now = Date.now()): PassiveScanResult | null {
    return this.getCachedEntry(url, ttlMs, now)?.result ?? null
  }

  /**
   * Como getCached, mas retorna também o share_id existente — para reusar o link
   * compartilhável no cache-hit em vez de mintar uma nova linha a cada acesso
   * (evita crescimento ilimitado + geração gratuita de shareIds).
   */
  getCachedEntry(url: string, ttlMs: number, now = Date.now()): { shareId: string; result: PassiveScanResult } | null {
    const row = this.db.prepare('SELECT share_id, result_json, scanned_at_ms FROM scan WHERE url = ? ORDER BY scanned_at_ms DESC LIMIT 1')
      .get(url) as { share_id: string; result_json: string; scanned_at_ms: number } | undefined
    if (!row || now - row.scanned_at_ms > ttlMs) return null
    return { shareId: row.share_id, result: JSON.parse(row.result_json) as PassiveScanResult }
  }

  /** Scan conclusivo mais recente da URL — o único que serve de referência ou de nota pública. */
  getLatestConclusive(url: string): { shareId: string; result: PassiveScanResult } | null {
    return this.toEntry(this.db.prepare(
      "SELECT share_id, result_json FROM scan WHERE url = ? AND json_extract(result_json, '$.grade') IS NOT NULL ORDER BY scanned_at_ms DESC LIMIT 1",
    ).get(url))
  }

  /** Referência da assinatura: o scan que ela já conhece; sem ele, o último conclusivo da URL. */
  getReference(sub: { url: string; lastNotifiedScanId: string | null }): { shareId: string; result: PassiveScanResult } | null {
    const known = sub.lastNotifiedScanId
      ? this.toEntry(this.db.prepare('SELECT share_id, result_json FROM scan WHERE share_id = ?').get(sub.lastNotifiedScanId))
      : null
    return known ?? this.getLatestConclusive(sub.url)
  }

  private toEntry(row: unknown): { shareId: string; result: PassiveScanResult } | null {
    const r = row as { share_id: string; result_json: string } | undefined
    return r ? { shareId: r.share_id, result: JSON.parse(r.result_json) as PassiveScanResult } : null
  }

  /** Remove scans mais antigos que `maxAgeMs`. Retorna quantas linhas saíram. */
  pruneOlderThan(maxAgeMs: number, now = Date.now()): number {
    const res = this.db.prepare('DELETE FROM scan WHERE scanned_at_ms < ?').run(now - maxAgeMs)
    return Number(res.changes ?? 0)
  }
  saveEmail(email: string, context = '', opts: { now?: () => number } = {}): void {
    const at = (opts.now ?? Date.now)()
    this.db.prepare('INSERT INTO email (email, context, at_ms) VALUES (?, ?, ?)').run(email, context, at)
  }
  /** Remove e-mails mais antigos que `maxAgeMs`. Retorna quantas linhas saíram (G007 LGPD). */
  pruneEmailsOlderThan(maxAgeMs: number, now = Date.now()): number {
    const res = this.db.prepare('DELETE FROM email WHERE at_ms < ?').run(now - maxAgeMs)
    return Number(res.changes ?? 0)
  }
  countEmails(): number {
    return (this.db.prepare('SELECT COUNT(*) AS c FROM email').get() as { c: number }).c
  }

  /**
   * Medição first-party: incrementa um contador AGREGADO de evento de produto por dia
   * (UTC). Só conta EVENTOS (scan, view de relatório, badge servido, e-mail) — nunca
   * identidade: zero IP, cookie ou fingerprint. Honra a promessa "sem perfilamento".
   */
  bump(name: string, opts: { now?: () => number } = {}): void {
    if (Date.now() < this.metricsPausedUntil) return
    const at = (opts.now ?? Date.now)()
    const day = new Date(at).toISOString().slice(0, 10) // YYYY-MM-DD (UTC)
    try {
      this.db.prepare(
        'INSERT INTO metric (name, day, count) VALUES (?, ?, 1) ON CONFLICT(name, day) DO UPDATE SET count = count + 1',
      ).run(name, day)
    } catch (e) {
      this.metricsPausedUntil = Date.now() + METRICS_PAUSE_MS
      console.warn('[scan-store] métrica perdida:', (e as Error).message) // contador nunca derruba página
    }
  }

  /**
   * Funil agregado: totais por evento (somados sobre todos os dias), a janela dos
   * últimos `windowDays` dias, e os totais de escala derivados das tabelas de dados
   * (scans persistidos, e-mails). Nenhum dado pessoal — só números.
   */
  metricsSummary(opts: { now?: () => number; windowDays?: number } = {}): {
    events: Record<string, number>
    recent: Record<string, number>
    emails: number
    scansPersisted: number
    windowDays: number
  } {
    const now = (opts.now ?? Date.now)()
    const windowDays = opts.windowDays ?? 7
    const sumRows = this.db.prepare('SELECT name, SUM(count) AS c FROM metric GROUP BY name')
      .all() as Array<{ name: string; c: number }>
    const events: Record<string, number> = {}
    for (const r of sumRows) events[r.name] = Number(r.c)

    const since = new Date(now - windowDays * 24 * 60 * 60 * 1000).toISOString().slice(0, 10)
    const recentRows = this.db.prepare('SELECT name, SUM(count) AS c FROM metric WHERE day >= ? GROUP BY name')
      .all(since) as Array<{ name: string; c: number }>
    const recent: Record<string, number> = {}
    for (const r of recentRows) recent[r.name] = Number(r.c)

    const scansPersisted = (this.db.prepare('SELECT COUNT(*) AS c FROM scan').get() as { c: number }).c
    return { events, recent, emails: this.countEmails(), scansPersisted, windowDays }
  }

  /**
   * Assinaturas de monitoramento (#4): e-mails capturados no relatório
   * (`context = 'result:<shareId>'`) juntados à URL do scan — só quem tem um alvo
   * concreto p/ re-escanear. Deduplicado por (email, shareId). Contextos sem alvo
   * ('home', 'waitlist') ficam de fora. É o INPUT do resumo semanal por e-mail;
   * o envio em si é gated (infra + consentimento LGPD + opt-out).
   */
  listSubscriptions(): Array<{ email: string; shareId: string; url: string }> {
    return this.db.prepare(
      `SELECT DISTINCT e.email AS email, s.share_id AS shareId, s.url AS url
       FROM email e JOIN scan s ON e.context = 'result:' || s.share_id
       ORDER BY e.email, s.share_id`,
    ).all() as Array<{ email: string; shareId: string; url: string }>
  }

  // ── Monitoramento contínuo (opt-in explícito + opt-out 1-clique, LGPD) ──────────
  /**
   * Registra o PEDIDO de assinatura e devolve o token de confirmação; nada é monitorado até
   * o clique no e-mail. `null` = não enviar: já assina, ou o destinatário atingiu o limite.
   */
  requestSubscription(email: string, url: string, version: string, opts: { now?: () => number; genToken?: () => string } = {}): string | null {
    // Transação: com o banco travado, quem já assina recebe o mesmo erro que os outros.
    return this.transaction(() => this.request(email, url, version, opts))
  }

  private request(email: string, url: string, version: string, opts: { now?: () => number; genToken?: () => string }): string | null {
    const at = (opts.now ?? Date.now)()
    const active = this.db.prepare('SELECT 1 FROM subscription WHERE email = ? AND url = ? AND active = 1').get(email, url)
    const recent = this.db.prepare('SELECT COUNT(*) AS c FROM consent WHERE email = ? AND requested_at_ms > ?')
      .get(email, at - DAY_MS) as { c: number }
    if (active || recent.c >= MAX_REQUESTS_PER_EMAIL) return null
    const token = (opts.genToken ?? randomUUID)()
    this.db.prepare('INSERT INTO consent (token, email, url, version, requested_at_ms) VALUES (?, ?, ?, ?, ?)')
      .run(token, email, url, version, at)
    return token
  }

  /** Desfaz um pedido cujo e-mail não saiu, para não gastar a cota do destinatário. */
  cancelRequest(token: string): void {
    this.db.prepare('DELETE FROM consent WHERE token = ? AND confirmed_at_ms IS NULL').run(token)
  }

  /** Confirma o pedido (1 uso, 48h) e ativa a assinatura. `null` = link inválido, usado ou vencido. */
  confirmSubscription(token: string, opts: { now?: () => number } = {}): { email: string; url: string; unsubToken: string } | null {
    return this.transaction(() => this.confirm(token, opts))
  }

  private confirm(token: string, opts: { now?: () => number }): { email: string; url: string; unsubToken: string } | null {
    const at = (opts.now ?? Date.now)()
    const row = this.db.prepare(
      'UPDATE consent SET confirmed_at_ms = ? WHERE token = ? AND confirmed_at_ms IS NULL AND requested_at_ms > ? RETURNING email, url',
    ).get(at, token, at - CONFIRM_TTL_MS) as { email: string; url: string } | undefined
    if (!row) return null
    // Já ativa: mantém o token, senão os links de cancelar já enviados param de funcionar.
    const active = this.db.prepare('SELECT unsub_token AS t FROM subscription WHERE email = ? AND url = ? AND active = 1')
      .get(row.email, row.url) as { t: string } | undefined
    if (active) return { email: row.email, url: row.url, unsubToken: active.t }
    const { id, token: unsubToken } = this.subscribe(row.email, row.url, opts)
    const reference = this.getLatestConclusive(row.url)
    if (reference) this.markNotified(id, reference.shareId)
    return { email: row.email, url: row.url, unsubToken }
  }

  /**
   * Assina o monitoramento de uma URL. Consentimento é responsabilidade do chamador
   * (em produção, só `confirmSubscription` chama isto). UPSERT por (email, url): re-assinar
   * reativa e renova o consentimento + token (o link de opt-out antigo deixa de valer).
   */
  subscribe(email: string, url: string, opts: { now?: () => number; genToken?: () => string } = {}): { id: number; token: string } {
    const at = (opts.now ?? Date.now)()
    const token = (opts.genToken ?? randomUUID)()
    this.db.prepare(
      `INSERT INTO subscription (email, url, consent_at_ms, unsub_token, active, created_at_ms)
       VALUES (?, ?, ?, ?, 1, ?)
       ON CONFLICT(email, url) DO UPDATE SET active = 1, consent_at_ms = excluded.consent_at_ms, unsub_token = excluded.unsub_token`,
    ).run(email, url, at, token, at)
    const row = this.db.prepare('SELECT id, unsub_token FROM subscription WHERE email = ? AND url = ?')
      .get(email, url) as { id: number; unsub_token: string }
    return { id: Number(row.id), token: row.unsub_token }
  }

  /** Opt-out: APAGA a assinatura e o consentimento (não guarda e-mail de quem saiu). */
  unsubscribe(token: string): boolean {
    return this.transaction(() => {
      const row = this.db.prepare('DELETE FROM subscription WHERE unsub_token = ? RETURNING email, url')
        .get(token) as { email: string; url: string } | undefined
      if (!row) return false
      this.db.prepare('DELETE FROM consent WHERE email = ? AND url = ?').run(row.email, row.url)
      return true
    })
  }

  /** Assinaturas ATIVAS — o input do job de monitoramento. */
  listActiveSubscriptions(): Array<{ id: number; email: string; url: string; unsubToken: string; lastNotifiedScanId: string | null }> {
    const rows = this.db.prepare(
      'SELECT id, email, url, unsub_token AS unsubToken, last_notified_scan_id AS lastNotifiedScanId FROM subscription WHERE active = 1 ORDER BY id',
    ).all() as Array<{ id: number; email: string; url: string; unsubToken: string; lastNotifiedScanId: string | null }>
    return rows.map((r) => ({ ...r, id: Number(r.id) }))
  }

  /** Avança a referência da assinatura (evita re-alertar a mesma regressão). */
  markNotified(id: number, shareId: string): void {
    this.db.prepare('UPDATE subscription SET last_notified_scan_id = ? WHERE id = ?').run(shareId, id)
  }

  close(): void { this.db.close() }
}
