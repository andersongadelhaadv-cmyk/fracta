import { describe, it, expect } from 'vitest'
import { checkLgpdLite, findPrivacyHref } from '../lgpd-lite.js'

const find = (fs: ReturnType<typeof checkLgpdLite>, rulePart: string) =>
  fs.find((f) => f.title.toLowerCase().includes(rulePart))

describe('checkLgpdLite (v2)', () => {
  // 1) política de privacidade
  it('flags missing privacy-policy link (low)', () => {
    const f = checkLgpdLite('<html><body>oi</body></html>', [], 'demo', 'run1')
    const pp = find(f, 'política de privacidade')
    expect(pp).toBeDefined()
    expect(pp?.severity).toBe('low')
  })
  it('does not flag privacy link when present', () => {
    const html = '<a href="/politica-de-privacidade">Privacidade</a>'
    expect(find(checkLgpdLite(html, [], 'demo', 'run1'), 'política de privacidade')).toBeUndefined()
  })

  // 2) rastreadores de terceiros → info (não penaliza)
  it('detects third-party trackers as INFO (0 pts), listing them', () => {
    const html = '<script src="https://www.googletagmanager.com/gtag/js"></script> privacidade'
    const f = checkLgpdLite(html, [], 'demo', 'run1')
    const tr = find(f, 'rastreadores de terceiros')
    expect(tr).toBeDefined()
    expect(tr?.severity).toBe('info')
    expect(tr?.description).toContain('Google Analytics')
  })
  it('notes absence of consent banner when trackers present without consent signal', () => {
    const html = '<script src="https://connect.facebook.net/x/fbevents.js"></script> privacidade'
    const tr = find(checkLgpdLite(html, [], 'demo', 'run1'), 'rastreadores de terceiros')
    expect(tr?.description).toMatch(/NÃO detectei/)
  })
  it('acknowledges a consent banner only on a STRONG CMP signal', () => {
    const html = '<script src="https://www.google-analytics.com/ga.js"></script> aceitar cookies privacidade'
    const tr = find(checkLgpdLite(html, [], 'demo', 'run1'), 'rastreadores de terceiros')
    expect(tr?.description).toMatch(/banner de consentimento/i)
    expect(tr?.description).not.toMatch(/NÃO detectei/)
  })
  // Regressão: o falso positivo do zap-api.tech — a palavra "LGPD"/"consentimento" solta
  // num rodapé/link de política NÃO é um banner de consentimento. Não pode virar "vi sinais".
  it('does NOT infer a consent banner from a bare "LGPD"/"consentimento"/policy mention (regression: zap-api)', () => {
    const html =
      '<script src="https://www.googletagmanager.com/gtag/js"></script>' +
      '<footer>LGPD · GDPR · Política de Privacidade · consentimento do titular</footer>'
    const tr = find(checkLgpdLite(html, [], 'demo', 'run1'), 'rastreadores de terceiros')
    expect(tr?.description).toMatch(/NÃO detectei/)
  })
  it('does not flag trackers when none present', () => {
    expect(find(checkLgpdLite('<html>privacidade</html>', [], 'demo', 'run1'), 'rastreadores')).toBeUndefined()
  })

  // 3) cookie de rastreamento no primeiro acesso → low
  it('flags a tracking cookie set on first load (low)', () => {
    const f = checkLgpdLite('<html>privacidade</html>', ['_ga=GA1.1.123; Path=/'], 'demo', 'run1')
    const ck = find(f, 'cookie de rastreamento')
    expect(ck).toBeDefined()
    expect(ck?.severity).toBe('low')
    expect(ck?.evidence).toContain('_ga')
  })
  it('does not flag a non-tracking (session) cookie', () => {
    const f = checkLgpdLite('<html>privacidade</html>', ['sid=abc; HttpOnly'], 'demo', 'run1')
    expect(find(f, 'cookie de rastreamento')).toBeUndefined()
  })

  it('a clean page (privacy link, no trackers, no tracking cookies) yields no findings', () => {
    expect(checkLgpdLite('<a href="/privacidade">Privacidade</a>', ['sid=x; Secure'], 'demo', 'run1')).toEqual([])
  })

  // 4) leitura determinística da política de privacidade
  const PADDING = ' lorem ipsum '.repeat(30)
  it('reads the policy and reports it covers all key disclosures', () => {
    const text =
      'Política de Privacidade. O encarregado (DPO) atende em dpo@x.com. A base legal é o consentimento e a ' +
      'execução de contrato. Você tem os direitos do titular do Art. 18 (portabilidade, eliminação). Retenção: ' +
      'guardamos os dados pelo prazo necessário. Há transferência internacional com cláusulas-padrão.' + PADDING
    const f = checkLgpdLite('<a href="/privacidade">x</a>', [], 'demo', 'run1', { text, url: 'https://x/privacidade' })
    const a = find(f, 'política de privacidade analisada')
    expect(a).toBeDefined()
    expect(a?.severity).toBe('info')
    expect(a?.description).toMatch(/menciona todos os itens-chave/i)
  })
  it('reads the policy and lists missing disclosures', () => {
    const text = 'Política de Privacidade. Coletamos seu nome e e-mail para melhorar a experiência do site.' + PADDING
    const a = find(checkLgpdLite('<a href="/p">x</a>', [], 'demo', 'run1', { text, url: 'https://x/p' }), 'política de privacidade analisada')
    expect(a).toBeDefined()
    expect(a?.description).toMatch(/NÃO encontrei menção clara a/i)
    expect(a?.description).toMatch(/transferência internacional/i)
  })
  it('does not run policy analysis when no policy was read', () => {
    const f = checkLgpdLite('<a href="/privacidade">x</a>', [], 'demo', 'run1')
    expect(find(f, 'política de privacidade analisada')).toBeUndefined()
  })

  // 5) desafio de bot-management → nota honesta, sem inferir nada da página de desafio
  it('when content is bot-challenged, emits ONE honest finding and no false inferences', () => {
    // mesmo com html "sem privacidade" e um tracker, NÃO infere — só a nota honesta
    const html = '<script src="https://www.googletagmanager.com/gtag/js"></script>'
    const f = checkLgpdLite(html, ['_ga=x'], 'demo', 'run1', undefined, { vendor: 'Cloudflare' })
    expect(f).toHaveLength(1)
    expect(f[0].title).toMatch(/bot-management \(Cloudflare\)/i)
    expect(f[0].severity).toBe('info')
    expect(f[0].description).toMatch(/SINAL DE SEGURANÇA/i)
    // não emitiu "sem link", "rastreadores" nem "cookie de rastreamento"
    expect(find(f, 'rastreadores')).toBeUndefined()
    expect(find(f, 'cookie de rastreamento')).toBeUndefined()
  })

  describe('findPrivacyHref', () => {
    it('finds the privacy policy href by url', () => {
      expect(findPrivacyHref('<a href="/politica-de-privacidade">Termos</a>')).toBe('/politica-de-privacidade')
    })
    it('finds it by anchor text', () => {
      expect(findPrivacyHref('<a href="/legal/x">Política de Privacidade</a>')).toBe('/legal/x')
    })
    it('returns null when absent', () => {
      expect(findPrivacyHref('<a href="/sobre">Sobre</a>')).toBeNull()
    })
  })
})

describe('LGPD-lite: só afirma o que verificou', () => {
  const SPA = '<head><script type="module" src="/a.js"></script></head><body><div id="root"></div></body>'
  it('SPA com HTML vazio: não verificado (info), com o mesmo id do "sem link"', () => {
    const [f] = checkLgpdLite(SPA, [], 'demo', 'r')
    expect(f).toMatchObject({ severity: 'info', title: expect.stringContaining('não verificada') })
    expect(f.id).toBe(checkLgpdLite('<p>oi</p>', [], 'demo', 'r')[0].id)
    expect(checkLgpdLite(SPA + 'texto '.repeat(60), [], 'demo', 'r')[0].severity).toBe('low')
  })
  it('página estática curta com script (example.com): não afirma que é montada por JavaScript', () => {
    const page = '<body><div><h1>Example Domain</h1><p>This domain is for use in examples.</p></div><script src="/x.js"></script></body>'
    const [f] = checkLgpdLite(page, [], 'demo', 'r')
    expect(f.title).toContain('pouco texto')
    expect(f.description).toContain('pode ser montado por JavaScript')
    expect(f.description).not.toContain('contêiner vazio')
    const [spa] = checkLgpdLite(SPA, [], 'demo', 'r')
    expect(spa.description).toContain('contêiner vazio')
    expect(spa.id).toBe(f.id)
    expect(checkLgpdLite('<div data-id="root"></div><script src="/x.js"></script>', [], 'demo', 'r')[0].description).not.toContain('contêiner vazio')
  })
  it('não atribui regra de cookies ao art. 8º e cita legítimo interesse', () => {
    const f = checkLgpdLite('<script src="https://www.googletagmanager.com/gtag/js"></script> privacidade', ['_ga=1'], 'demo', 'r')
    expect(f).toHaveLength(2)
    for (const { description } of f) {
      expect(description).toMatch(/legítimo interesse/)
      expect(description).not.toMatch(/8º|exige(m)? consentimento/)
    }
  })
})
