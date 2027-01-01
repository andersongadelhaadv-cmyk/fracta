import type { Metadata } from 'next'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'
import { CopyBlock } from '@/components/CopyBlock'
import { TerminalDemo } from '@/components/TerminalDemo'
import { MCP_INSTALL_CMD, MCP_INSTALL_CMD_WIN, MCP_JSON_CONFIG, MCP_JSON_CONFIG_WIN, MCP_TOOLS, REPO_URL, type McpTool } from '@/lib/config'
import { social } from '@/lib/seo'

const ext = { target: '_blank', rel: 'noopener noreferrer' } as const

const DESCRIPTION = `Instale o Fracta no Claude Code e no terminal e analise seu repositório e seus sites. A análise roda na sua máquina, sem conta no Fracta. ${MCP_TOOLS.length} ferramentas MCP.`

export const metadata: Metadata = {
  title: 'Use no seu editor e terminal — MCP & CLI',
  description: DESCRIPTION,
  alternates: { canonical: '/mcp' },
  ...social({ title: 'Fracta no seu editor (MCP) e terminal (CLI)', description: DESCRIPTION, url: 'https://fracta.pro/mcp' }),
}

const zeroTools = MCP_TOOLS.filter((t) => t.group === 'zero')
const targetTools = MCP_TOOLS.filter((t) => t.group === 'targets')

const H2 = 'text-balance text-2xl font-semibold tracking-tight text-text sm:text-3xl'
const BODY = 'text-[15px] leading-relaxed text-muted'
const CODE = 'break-words font-mono text-[0.9em] text-text'

/** O que sai da máquina de quem roda. Confira contra o código antes de mudar. */
const DATA_OUT = [
  ['O Fracta não recebe seu código.', 'A leitura dos arquivos acontece na sua máquina.'],
  ['No editor, o resultado vai para a conversa.', 'Achados e trechos de evidência ficam visíveis para o modelo de IA que o seu editor usa.'],
  ['As dependências são consultadas fora.', 'O npm audit (ou pnpm audit) envia nomes e versões dos pacotes ao registro do npm.'],
  ['As regras de código podem ser baixadas.', 'Quando o Semgrep está instalado, ele busca o pacote de regras na internet, com o envio de métricas desligado.'],
]

function SafetyBadge({ intrusive }: { intrusive: boolean }) {
  return (
    <span className={`shrink-0 whitespace-nowrap rounded border px-2 py-0.5 text-[13px] ${intrusive
      ? 'border-[var(--warn-line)] text-[var(--sev-high)]'
      : 'border-[var(--good-line)] text-[var(--grade-a)]'}`}
    >
      {intrusive ? 'só em sites seus' : 'só leitura'}
    </span>
  )
}

function ToolCard({ name, desc, intrusive }: McpTool) {
  return (
    <div className="rounded-md border border-border bg-surface p-5">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
        <code className="font-mono text-[15px] text-accent">{name}</code>
        <SafetyBadge intrusive={intrusive} />
      </div>
      <p className={`mt-3 ${BODY}`}>{desc}</p>
    </div>
  )
}

function Step({ n, children }: { n: number; children: React.ReactNode }) {
  return (
    <li className="grid grid-cols-[minmax(0,1fr)] gap-3 md:grid-cols-[2rem_minmax(0,1fr)] md:gap-6">
      <span className="font-mono text-2xl leading-none text-accent" aria-hidden>{n}</span>
      <div className="min-w-0 max-w-2xl">{children}</div>
    </li>
  )
}

function More({ summary, children }: { summary: string; children: React.ReactNode }) {
  return (
    <details className="border-b border-border">
      <summary className="cursor-pointer py-3 text-[15px] text-muted hover:text-text">{summary}</summary>
      <div className="space-y-3 pb-5">{children}</div>
    </details>
  )
}

export default function McpPage() {
  return (
    <>
      <Header />
      <main id="conteudo" tabIndex={-1}>
        {/* hero */}
        <section className="relative overflow-hidden border-b border-border">
          <div className="grid-backdrop pointer-events-none absolute inset-0" aria-hidden />
          <div className="relative mx-auto max-w-content px-5 pb-14 pt-8 sm:py-16">
            <p className="font-mono text-[13px] uppercase tracking-wide text-accent">editor e terminal</p>
            <h1 className="mt-4 max-w-3xl text-balance text-3xl font-semibold leading-[1.12] tracking-tight text-text sm:text-5xl">
              Leve o Fracta para o seu editor.
            </h1>
            <p className="mt-5 max-w-2xl leading-relaxed text-muted sm:text-lg sm:leading-relaxed">
              O mesmo motor do site, dentro do <span className="text-text">Claude Code</span> (via MCP) e no seu
              <span className="text-text"> terminal</span> (via CLI). Instala com um comando e analisa na sua máquina, sem conta no Fracta.
            </p>
            <div className="mt-8"><TerminalDemo /></div>
          </div>
        </section>

        {/* quickstart 3 passos */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>Comece em 3 passos</h2>
            <ol className="mt-10 space-y-12">
              <Step n={1}>
                <h3 className="font-medium text-text">Instale no Claude Code</h3>
                <div className="mt-3"><CopyBlock text={MCP_INSTALL_CMD} /></div>
                <div className="mt-3">
                  <More summary="No Windows">
                    <CopyBlock text={MCP_INSTALL_CMD_WIN} />
                    <p className={BODY}>
                      O cliente MCP abre o comando sem shell, e no Windows o <code className={CODE}>npx</code> é
                      um <code className={CODE}>npx.cmd</code>, que não abre direto. O <code className={CODE}>cmd /c</code> resolve.
                    </p>
                  </More>
                  <More summary="Claude Desktop, Cursor e outros clientes">
                    <p className={BODY}>macOS e Linux:</p>
                    <CopyBlock text={MCP_JSON_CONFIG} name="configuração do editor" />
                    <p className={BODY}>Windows:</p>
                    <CopyBlock text={MCP_JSON_CONFIG_WIN} name="configuração do editor no Windows" />
                  </More>
                  <More summary="Instalação global, sem download a cada início">
                    <CopyBlock text="npm i -g fractascan-mcp" />
                    <CopyBlock text={`{
  "mcpServers": {
    "fracta": { "command": "node", "args": ["<caminho>/fractascan-mcp/dist/index.js"] }
  }
}`} />
                    <p className={BODY}>
                      O <code className={CODE}>{'<caminho>'}</code> é o que o comando <code className={CODE}>npm root -g</code> mostra.
                    </p>
                  </More>
                </div>
              </Step>
              <Step n={2}>
                <h3 className="font-medium text-text">Peça em português</h3>
                <ul className="mt-3 space-y-2 text-[15px] text-text">
                  {[
                    '“escaneie o repositório deste projeto”',
                    '“analise os headers de https://meusite.com.br”',
                    '“verifique se o site dispara rastreadores antes do consentimento”',
                  ].map((t) => <li key={t} className="break-words rounded border border-border bg-surface px-4 py-3">{t}</li>)}
                </ul>
                <p className={`mt-3 ${BODY}`}>O Claude escolhe a ferramenta e traz os achados.</p>
              </Step>
              <Step n={3}>
                <h3 className="font-medium text-text">Declare os seus sistemas <span className="font-normal text-muted">(opcional)</span></h3>
                <p className={`mt-2 ${BODY}`}>
                  Os testes intrusivos só rodam contra o que você declarar num arquivo <code className={CODE}>targets.yaml</code>.
                  Sem ele, as {zeroTools.length} ferramentas de leitura já funcionam.
                </p>
              </Step>
            </ol>
          </div>
        </section>

        {/* o que sai da máquina */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>O que sai da sua máquina</h2>
            <dl className="mt-8 grid gap-x-10 gap-y-7 md:grid-cols-2">
              {DATA_OUT.map(([title, text]) => (
                <div key={title} className="border-t border-border-strong pt-4">
                  <dt className="font-medium text-text">{title}</dt>
                  <dd className={`mt-1 ${BODY}`}>{text}</dd>
                </div>
              ))}
            </dl>
            <p className={`mt-8 max-w-3xl ${BODY}`}>
              Os pacotes no npm são publicados com <span className="text-text">provenance</span>, o registro que liga cada versão
              ao código de origem, e não têm script de instalação próprio.
            </p>
          </div>
        </section>

        {/* ferramentas */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>As {MCP_TOOLS.length} ferramentas</h2>

            <h3 className="mt-8 text-lg font-medium text-text">Funcionam sem configurar nada</h3>
            <p className={`mt-1 max-w-3xl ${BODY}`}>
              Leem um site público ou o repositório aberto. Não testam senha e não alteram nada.
            </p>
            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {zeroTools.map((t) => <ToolCard key={t.name} {...t} />)}
            </div>

            <h3 className="mt-12 text-lg font-medium text-text">Precisam do <code className="font-mono text-[0.95em]">targets.yaml</code></h3>
            <p className={`mt-1 max-w-3xl ${BODY}`}>
              Parte delas se comporta como um atacante, para testar login e acesso cruzado. Usar isso no site de outra pessoa é
              invasão: rode só no que é seu.
            </p>
            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {targetTools.map((t) => <ToolCard key={t.name} {...t} />)}
            </div>
          </div>
        </section>

        {/* CLI */}
        <section>
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>Prefere o terminal?</h2>
            <p className={`mt-3 max-w-2xl ${BODY}`}>
              O mesmo motor, sem instalação global. Na esteira de publicação (CI), o comando falha quando acha algo crítico ou alto.
            </p>
            <ul className="mt-8 max-w-2xl space-y-6">
              {([
                ['npx fractascan url https://meusite.com.br', <>Dá a nota de A a F, sem configuração.</>],
                ['npx fractascan docs --docs-path ./', <>Confere a documentação do repositório. Precisa do <code className={CODE}>targets.yaml</code>: crie um com <code className={CODE}>npx fractascan init</code>.</>],
                ['npx fractascan scan --target meu-saas --fail-on critical,high', <>Análise completa do alvo descrito no <code className={CODE}>targets.yaml</code>.</>],
                ['npx fractascan verify https://meusite.com.br', <>Mostra rastreadores antes do consentimento. Usa um navegador: instale antes com <code className={CODE}>npm i -g fractascan playwright-core</code> e tenha o Chrome no sistema.</>],
              ] as Array<[string, React.ReactNode]>).map(([cmd, text]) => (
                <li key={cmd}>
                  <CopyBlock text={cmd} />
                  <p className={`mt-2 ${BODY}`}>{text}</p>
                </li>
              ))}
            </ul>
            <a {...ext} href={`${REPO_URL}#readme`} className="mt-6 inline-block py-1 text-[15px] text-accent hover:underline">Documentação completa no GitHub ↗</a>
          </div>
        </section>
      </main>
      <Footer />
    </>
  )
}
