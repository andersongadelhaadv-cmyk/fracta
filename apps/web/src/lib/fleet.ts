import type { SqliteScanStore } from '@fracta/web-scan'

const FLEET = [
  { name: 'ADVOCUS', domain: 'advocus.com.br' },
  { name: 'Veredicto', domain: 'veredicto.tech' },
  { name: 'DoutorINSS', domain: 'doutorinss.com' },
  { name: 'VeriJus', domain: 'verijus.com.br' },
  { name: 'Pleita', domain: 'pleita.pro' },
  { name: 'PreviusIA', domain: 'previusia.com.br' },
]

/**
 * SaaS da PreviusIA com nota vigente, na ordem da lista. Site sem análise no store fica de
 * fora. A contagem da home sai daqui também: o número nunca difere dos cartões mostrados.
 */
export function gradedFleet(store: Pick<SqliteScanStore, 'getLatestConclusive'> | null) {
  return FLEET.flatMap((s) => {
    const latest = store?.getLatestConclusive(`https://${s.domain}/`)
    return latest?.result.grade ? [{ ...s, grade: latest.result.grade, href: `/r/${latest.shareId}` }] : []
  })
}

export type FleetEntry = ReturnType<typeof gradedFleet>[number]
