import type { Metadata } from 'next'
import Link from 'next/link'
import { CopyBlock } from '@/components/CopyBlock'
import { Footer } from '@/components/Footer'
import { Header } from '@/components/Header'
import { ACTIONS, CURL, JS, RESPONSE } from '@/lib/api-examples'
import { CACHE_TTL_MS, RATE_LIMIT, TARGET_RATE_LIMIT } from '@/lib/config'
import { social } from '@/lib/seo'

const URL_DOCS = 'https://fracta.pro/docs/api'
const min = (ms: number) => ms / 60_000

const DESCRIPTION = 'Analise qualquer site público com um POST: nota A–F, achados e correções em JSON. Sem chave e sem cadastro. Exemplos em curl, JavaScript e GitHub Actions.'

export const metadata: Metadata = {
  title: 'API gratuita de segurança e LGPD para sites',
  description: DESCRIPTION,
  alternates: { canonical: URL_DOCS },
  ...social({ title: 'API do Fracta: nota de segurança de um site em JSON', description: DESCRIPTION, url: URL_DOCS }),
}

const ERRORS = [
  ['400', 'invalid_body', 'o corpo não é um objeto JSON de até 8 KB'],
  ['400', 'missing_url', 'faltou o campo url'],
  ['400', 'url_too_long', 'a URL passa de 2048 caracteres'],
  ['400', 'invalid_url', 'não foi possível validar a URL'],
  ['400', 'url_refused', 'URL malformada, endereço interno, porta bloqueada ou domínio que não existe'],
  ['404', 'not_found', 'o relatório não existe ou expirou'],
  ['405', 'method_not_allowed', 'o endereço existe, mas não aceita esse método; veja o cabeçalho Allow'],
  ['429', 'rate_limited', 'seu IP atingiu o limite'],
  ['429', 'target_rate_limited', 'o site foi analisado vezes demais, por qualquer pessoa'],
  ['500', 'internal_error', 'erro interno do Fracta'],
  ['502', 'scan_failed', 'a análise falhou do nosso lado'],
  ['503', 'busy', 'muitas análises ao mesmo tempo, no site todo ou suas (máximo de 3 por IP)'],
  ['503', 'dns_unavailable', 'o DNS do endereço não respondeu; tente de novo em instantes'],
] as const

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-14">
      <h2 className="text-xl font-semibold text-text">{title}</h2>
      <div className="mt-4 space-y-4 leading-relaxed text-muted">{children}</div>
    </section>
  )
}

const Code = ({ children }: { children: React.ReactNode }) => <code className="break-words font-mono text-[0.875em] text-text">{children}</code>

export default function ApiDocs() {
  return (
    <>
      <Header />
      <main id="conteudo" tabIndex={-1} className="min-h-[60vh]">
      <article className="mx-auto max-w-3xl px-5 py-10">
        <p className="font-mono text-[13px] uppercase tracking-wide text-accent">api v1 · grátis · sem chave</p>
        <h1 className="mt-4 text-3xl font-semibold leading-tight tracking-tight text-text sm:text-4xl">
          A nota de segurança de um site, em JSON.
        </h1>
        <p className="mt-5 text-lg leading-relaxed text-muted">
          Envie uma URL pública e receba nota, pontuação e cada achado com a correção. É o mesmo motor do site, e só
          lê páginas públicas.
        </p>
        <div className="mt-8"><CopyBlock text={CURL} name="exemplo em curl" /></div>

        <Section title="Resposta">
          <CopyBlock text={RESPONSE} name="exemplo de resposta" />
          <ul className="list-disc space-y-2 pl-5">
            <li><Code>verdict: &quot;inconclusive&quot;</Code> significa que não deu para avaliar o site. Nesse caso, <Code>grade</Code> e <Code>score</Code> vêm nulos. Não trate como aprovado.</li>
            <li><Code>checks</Code> mostra o que rodou. Um check <Code>skipped</Code> não foi verificado.</li>
            <li><Code>url</Code> é o endereço analisado. Descartamos o que vem depois do <Code>?</Code> e do <Code>#</Code>, para não guardar tokens.</li>
            <li><Code>engine</Code> é a versão das regras. Só compare notas da mesma versão.</li>
            <li>Os textos dos achados estão em português.</li>
          </ul>
        </Section>

        <Section title="Ler um relatório já feito">
          <p><Code>GET /api/v1/reports/{'{id}'}</Code> devolve o mesmo JSON, sem o campo <Code>cached</Code>, e não gasta análise. Os relatórios ficam no ar por cerca de 90 dias.</p>
        </Section>

        <Section title="JavaScript">
          <p>Funciona no Node 18+ e também no navegador, de qualquer origem.</p>
          <CopyBlock text={JS} name="exemplo em JavaScript" />
        </Section>

        <Section title="GitHub Actions">
          <p>Falha se a nota ficar abaixo de 75 ou se a análise for inconclusiva. Troque a URL pela sua.</p>
          <CopyBlock text={ACTIONS} name="exemplo do GitHub Actions" />
          <p>As máquinas do GitHub dividem endereços IP, então o limite pode ser atingido por outra pessoa. Para rodar a cada deploy, prefira a <Link href="/mcp" className="text-accent underline hover:no-underline">CLI</Link>.</p>
        </Section>

        <Section title="Limites">
          <ul className="list-disc space-y-2 pl-5">
            <li>{RATE_LIMIT.limit} análises a cada {min(RATE_LIMIT.windowMs)} minutos por IP, somadas às feitas pelo site. Em IPv6, o limite vale para o bloco /64.</li>
            <li>{TARGET_RATE_LIMIT.limit} análises novas a cada {min(TARGET_RATE_LIMIT.windowMs)} minutos por site analisado, somando todo mundo.</li>
            <li>O resultado fica em cache por {min(CACHE_TTL_MS)} minutos; nesse caso, <Code>cached</Code> vem <Code>true</Code>.</li>
            <li>Uma análise pode levar até 30 segundos.</li>
          </ul>
          <p>A resposta traz <Code>X-RateLimit-Limit</Code>, <Code>X-RateLimit-Remaining</Code> e <Code>X-RateLimit-Reset</Code> (segundos até liberar uma vaga). Pedidos recusados antes de contar no limite (<Code>invalid_body</Code>, <Code>missing_url</Code>, <Code>url_too_long</Code>) não trazem esses cabeçalhos. Erros 429 e 503 trazem <Code>Retry-After</Code>.</p>
        </Section>

        <Section title="Erros">
          <p>Todo erro da API vem como <Code>{'{ "error": { "code", "message" } }'}</Code>. Programe contra o <Code>code</Code>; a mensagem pode mudar. Um erro 5xx sem JSON veio da rede entre você e o Fracta.</p>
          <ul className="divide-y divide-border border-y border-border text-[15px]">
            {ERRORS.map(([status, code, desc]) => (
              <li key={code} className="grid gap-x-4 gap-y-1 py-3 sm:grid-cols-[3rem_12rem_1fr]">
                <span className="font-mono text-faint">{status}</span>
                <span className="font-mono text-text">{code}</span>
                <span>{desc}</span>
              </li>
            ))}
          </ul>
        </Section>

        <Section title="Regras de uso">
          <ul className="list-disc space-y-2 pl-5">
            <li>Endereço de rede interna é recusado (proteção contra SSRF): o IP é conferido em cada conexão, inclusive depois de redirecionamento.</li>
            <li>Só lemos páginas públicas, com poucas requisições, mas analise sites seus ou que você tenha motivo legítimo para avaliar.</li>
            <li>Todo relatório pode ser lido por quem tiver o link. Não mande URLs com dados pessoais.</li>
            <li>Nota A não garante que o site é seguro nem que cumpre a LGPD. Isto não é pentest nem parecer jurídico.</li>
            <li>O serviço é gratuito e sem garantia de disponibilidade. Campos novos podem aparecer na v1; mudança que quebre quem já usa vira v2.</li>
          </ul>
          <p>
            Contrato completo: <a href="/openapi.json" className="text-accent underline hover:no-underline">openapi.json</a>. Como tratamos dados:{' '}
            <Link href="/privacidade" className="text-accent underline hover:no-underline">Política de Privacidade</Link>.
          </p>
        </Section>
      </article>
      </main>
      <Footer />
    </>
  )
}
