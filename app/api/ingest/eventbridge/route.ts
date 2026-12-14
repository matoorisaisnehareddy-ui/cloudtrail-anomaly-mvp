import { createHash } from 'node:crypto'
import { NextResponse } from 'next/server'
import { analyzeCloudTrail } from '@/lib/cloudtrail-analysis'
import { createAdminClient } from '@/lib/supabase/admin'

export const runtime = 'nodejs'
export const maxDuration = 30
const MAX_BODY_BYTES = 256 * 1024

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export async function POST(request: Request) {
  const suppliedToken = request.headers.get('x-api-key') ?? ''
  if (!/^[A-Za-z0-9_-]{40,64}$/.test(suppliedToken)) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 })
  }

  const declaredLength = Number(request.headers.get('content-length') || 0)
  if (declaredLength > MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'Event payload exceeds 256 KB.' }, { status: 413 })
  }

  const bodyText = await request.text()
  if (new TextEncoder().encode(bodyText).byteLength > MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'Event payload exceeds 256 KB.' }, { status: 413 })
  }

  let envelope: unknown
  try {
    envelope = JSON.parse(bodyText)
  } catch {
    return NextResponse.json({ error: 'Event payload must be valid JSON.' }, { status: 400 })
  }

  if (!isObject(envelope) || envelope.source !== 'aws.cloudtrail'
    || envelope['detail-type'] !== 'AWS API Call via CloudTrail'
    || !isObject(envelope.detail)) {
    return NextResponse.json({ error: 'Expected an AWS CloudTrail API event from EventBridge.' }, { status: 422 })
  }

  const detail = envelope.detail
  const eventId = typeof detail.eventID === 'string' && detail.eventID.length <= 256
    ? detail.eventID
    : typeof envelope.id === 'string' && envelope.id.length <= 256 ? envelope.id : ''
  const accountId = typeof envelope.account === 'string' ? envelope.account : ''
  if (!eventId || !/^\d{12}$/.test(accountId) || typeof detail.eventName !== 'string') {
    return NextResponse.json({ error: 'CloudTrail event is missing required identifiers.' }, { status: 422 })
  }

  const tokenHash = createHash('sha256').update(suppliedToken).digest('hex')
  const admin = createAdminClient()
  const { data: source, error: sourceError } = await admin
    .from('cloudtrail_ingestion_sources')
    .select('id, user_id, aws_account_id')
    .eq('token_hash', tokenHash)
    .eq('enabled', true)
    .maybeSingle()

  if (sourceError || !source || source.aws_account_id !== accountId) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 })
  }

  try {
    const analysis = analyzeCloudTrail([detail])
    const event = analysis.events[0]
    const { data: accepted, error } = await admin.rpc('ingest_cloudtrail_event', {
      p_source_id: source.id,
      p_event_id: eventId,
      p_model: analysis.model,
      p_event: {
        ...event,
        time: event.time === 'Unknown time' ? '' : event.time,
      },
    })

    if (error) return NextResponse.json({ error: 'Could not persist this CloudTrail event.' }, { status: 500 })
    return NextResponse.json({ accepted: accepted === true, duplicate: accepted === false }, {
      headers: { 'Cache-Control': 'no-store' },
    })
  } catch {
    return NextResponse.json({ error: 'Could not analyze this CloudTrail event.' }, { status: 422 })
  }
}
