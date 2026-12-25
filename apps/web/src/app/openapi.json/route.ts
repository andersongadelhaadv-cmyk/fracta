import { PUBLIC_CORS } from '@/lib/api-v1'
import { openapi } from '@/lib/openapi'

export const dynamic = 'force-static'

export const GET = () => Response.json(openapi, { headers: PUBLIC_CORS })
