import Link from 'next/link'
import { CopyBlock } from './CopyBlock'
import { MCP_INSTALL_CMD } from '@/lib/config'

/**
 * Ponte web→ferramenta: logo depois dos achados, convida a corrigi-los rodando
 * o Fracta no editor (MCP) sobre o próprio repositório.
 */
export function EditorCta({ hasFindings }: { hasFindings: boolean }) {
  return (
    <div className="rounded-md border border-border bg-surface p-5 sm:p-7">
      <h2 className="text-xl font-semibold tracking-tight text-text">
        {hasFindings ? 'Corrija com a ajuda do seu editor' : 'Analise também o código'}
      </h2>
      <p className="mt-2 max-w-3xl text-[15px] leading-relaxed text-muted">
        Para quem programa: instale o Fracta no Claude Code e peça{' '}
        <span className="text-text">
          {hasFindings ? '“escaneie o repositório e me ajude a corrigir os headers”' : '“escaneie o repositório deste projeto”'}
        </span>
        . A análise roda na sua máquina e só lê os arquivos. O resultado entra na conversa com o modelo de IA do editor.
      </p>
      <div className="mt-4 max-w-2xl">
        <CopyBlock text={MCP_INSTALL_CMD} />
      </div>
      <Link href="/mcp" className="mt-3 inline-block py-1 text-[15px] text-accent hover:underline">
        Ver como funciona →
      </Link>
    </div>
  )
}
