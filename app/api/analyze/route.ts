import { NextResponse } from 'next/server'
import { analyzeCloudTrail } from '@/lib/cloudtrail-analysis'

export const runtime = 'nodejs'
export const maxDuration = 30
const MAX_BODY_BYTES = 5 * 1024 * 1024

export async function POST(request: Request) {
  const declaredLength = Number(request.headers.get('content-length') || 0)
  if (declaredLength > MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'File is larger than 5 MB. Split the log and upload smaller files.' }, { status: 413 })
  }

  let bodyText: string
  try {
    bodyText = await request.text()
  } catch {
    return NextResponse.json({ error: 'Could not read the uploaded analysis.' }, { status: 400 })
  }
  if (new TextEncoder().encode(bodyText).byteLength > MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'File is larger than 5 MB. Split the log and upload smaller files.' }, { status: 413 })
  }

  let payload: unknown
  try {
    payload = JSON.parse(bodyText)
  } catch {
    return NextResponse.json({ error: 'The analysis request must contain valid JSON.' }, { status: 400 })
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !('records' in payload)) {
    return NextResponse.json({ error: 'Expected a records array in the request.' }, { status: 400 })
  }
  const records = (payload as { records?: unknown }).records
  if (!Array.isArray(records) || records.length === 0) {
    return NextResponse.json({ error: 'No CloudTrail records were found in this file.' }, { status: 422 })
  }
  if (records.length > 10_000) {
    return NextResponse.json({ error: 'This MVP accepts up to 10,000 events per analysis.' }, { status: 413 })
  }

  try {
    return NextResponse.json(analyzeCloudTrail(records), {
      headers: { 'Cache-Control': 'no-store' },
    })
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Could not analyze these CloudTrail events.'
    return NextResponse.json({ error: message }, { status: 422 })
  }
}
