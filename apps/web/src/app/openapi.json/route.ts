import { openapi } from '@/lib/openapi'

export const dynamic = 'force-static'

export const GET = () => Response.json(openapi, { headers: { 'Access-Control-Allow-Origin': '*' } })
