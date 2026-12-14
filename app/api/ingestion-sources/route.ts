import { createHash, randomBytes } from 'node:crypto'
import { NextResponse } from 'next/server'
import { createAdminClient } from '@/lib/supabase/admin'
import { createClient } from '@/lib/supabase/server'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

const regionPattern = /^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/

async function authenticatedUser() {
  const supabase = await createClient()
  const { data: { user }, error } = await supabase.auth.getUser()
  if (error || !user) return null
  return user
}

export async function GET() {
  const user = await authenticatedUser()
  if (!user) return NextResponse.json({ error: 'Sign in to manage an AWS source.' }, { status: 401 })

  const supabase = await createClient()
  const { data, error } = await supabase
    .from('cloudtrail_ingestion_sources')
    .select('id, aws_account_id, aws_region, enabled, last_received_at, created_at')
    .eq('user_id', user.id)
    .order('created_at', { ascending: false })
    .limit(5)

  if (error) return NextResponse.json({ error: 'Could not load AWS sources.' }, { status: 500 })
  return NextResponse.json({ sources: data ?? [] }, { headers: { 'Cache-Control': 'no-store' } })
}

export async function POST(request: Request) {
  const user = await authenticatedUser()
  if (!user) return NextResponse.json({ error: 'Sign in to connect an AWS source.' }, { status: 401 })

  const length = Number(request.headers.get('content-length') || 0)
  if (length > 4096) return NextResponse.json({ error: 'Request is too large.' }, { status: 413 })

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Request must contain valid JSON.' }, { status: 400 })
  }

  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return NextResponse.json({ error: 'Provide an AWS account ID and region.' }, { status: 400 })
  }

  const { awsAccountId, awsRegion } = body as { awsAccountId?: unknown; awsRegion?: unknown }
  const accountId = typeof awsAccountId === 'string' ? awsAccountId.trim() : ''
  const region = typeof awsRegion === 'string' ? awsRegion.trim().toLowerCase() : ''
  if (!/^\d{12}$/.test(accountId) || !regionPattern.test(region)) {
    return NextResponse.json({ error: 'Enter a 12-digit AWS account ID and a valid AWS region.' }, { status: 422 })
  }

  const admin = createAdminClient()
  const { count, error: countError } = await admin
    .from('cloudtrail_ingestion_sources')
    .select('id', { count: 'exact', head: true })
    .eq('user_id', user.id)
    .eq('enabled', true)

  if (countError) return NextResponse.json({ error: 'Could not prepare an AWS source.' }, { status: 500 })
  if ((count ?? 0) >= 5) return NextResponse.json({ error: 'A workspace can have up to five active AWS sources.' }, { status: 409 })

  const token = randomBytes(32).toString('base64url')
  const tokenHash = createHash('sha256').update(token).digest('hex')
  const { data, error } = await admin
    .from('cloudtrail_ingestion_sources')
    .insert({ user_id: user.id, aws_account_id: accountId, aws_region: region, token_hash: tokenHash })
    .select('id, aws_account_id, aws_region, enabled, last_received_at, created_at')
    .single()

  if (error || !data) return NextResponse.json({ error: 'Could not create an AWS source.' }, { status: 500 })
  return NextResponse.json({ source: data, token }, {
    status: 201,
    headers: { 'Cache-Control': 'no-store' },
  })
}

export async function DELETE(request: Request) {
  const user = await authenticatedUser()
  if (!user) return NextResponse.json({ error: 'Sign in to manage an AWS source.' }, { status: 401 })

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return NextResponse.json({ error: 'Request must contain valid JSON.' }, { status: 400 })
  }

  const sourceId = body && typeof body === 'object' && 'sourceId' in body && typeof body.sourceId === 'string'
    ? body.sourceId
    : ''
  if (!/^[0-9a-f-]{36}$/i.test(sourceId)) {
    return NextResponse.json({ error: 'Select a valid AWS source.' }, { status: 422 })
  }

  const { error } = await createAdminClient()
    .from('cloudtrail_ingestion_sources')
    .update({ enabled: false })
    .eq('id', sourceId)
    .eq('user_id', user.id)
    .eq('enabled', true)

  if (error) return NextResponse.json({ error: 'Could not disconnect this AWS source.' }, { status: 500 })
  return NextResponse.json({ revoked: true }, { headers: { 'Cache-Control': 'no-store' } })
}
