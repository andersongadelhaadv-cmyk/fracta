/**
 * E-mail de CONFIRMAÇÃO do pedido de monitoramento. Vai para um endereço que ainda não
 * provou ser de quem pediu: curto, sem marketing, e ignorá-lo basta para nada acontecer.
 */
export function formatConfirmEmail(opts: { url: string; confirmUrl: string }): { subject: string; text: string; html: string } {
  const host = new URL(opts.url).host
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
  const ignore = 'Não foi você? Ignore este e-mail: nada será monitorado e o pedido é apagado em 48 horas.'
  return {
    subject: `Confirme o monitoramento de ${host} — Fracta`,
    text: [
      `Recebemos um pedido para monitorar ${host} e avisar neste e-mail se a segurança do site piorar.`,
      ``,
      `Para confirmar: ${opts.confirmUrl}`,
      ``,
      ignore,
      ``,
      `— Fracta`,
    ].join('\n'),
    html: [
      `<div style="font-family:ui-sans-serif,system-ui,sans-serif;max-width:560px;color:#111;line-height:1.6">`,
      `<p>Recebemos um pedido para monitorar <strong>${esc(host)}</strong> e avisar neste e-mail se a segurança do site piorar.</p>`,
      `<p><a href="${esc(opts.confirmUrl)}" style="display:inline-block;background:#0a0b0d;color:#3ad6cf;text-decoration:none;padding:11px 18px;border-radius:8px">Confirmar monitoramento</a></p>`,
      `<p style="font-size:13px;color:#666">${ignore}</p>`,
      `</div>`,
    ].join(''),
  }
}
