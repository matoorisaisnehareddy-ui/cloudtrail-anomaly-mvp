import { NextResponse } from 'next/server'
import { analyzeCloudTrail } from '@/lib/cloudtrail-analysis'
import { createClient } from '@/lib/supabase/server'

export const runtime = 'nodejs'
export const maxDuration = 30
const MAX_BODY_BYTES = 5 * 1024 * 1024
const EVENT_BATCH_SIZE = 200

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
  const requestPayload = payload as { records?: unknown; datasetName?: unknown }
  const records = requestPayload.records
  const requestedName = typeof requestPayload.datasetName === 'string' ? requestPayload.datasetName.trim() : ''
  const datasetName = requestedName.slice(0, 255) || 'CloudTrail upload'
  if (!Array.isArray(records) || records.length === 0) {
    return NextResponse.json({ error: 'No CloudTrail records were found in this file.' }, { status: 422 })
  }
  if (records.length > 10_000) {
    return NextResponse.json({ error: 'This MVP accepts up to 10,000 events per analysis.' }, { status: 413 })
  }

  try {
    const analysis = analyzeCloudTrail(records)
    let persistence: { saved: boolean; message: string } = {
      saved: false,
      message: 'Sign in to save this analysis to your private workspace.',
    }

    try {
      const supabase = await createClient()
      const { data: { user } } = await supabase.auth.getUser()
      if (user) {
        const { data: savedAnalysis, error: analysisError } = await supabase
          .from('cloudtrail_analyses')
          .insert({
            user_id: user.id,
            dataset_name: datasetName,
            model: analysis.model,
            record_count: analysis.events.length,
          })
          .select('id')
          .single()

        if (analysisError || !savedAnalysis) throw new Error('Could not save analysis metadata.')

        const rows = analysis.events.map((event) => ({
          analysis_id: savedAnalysis.id,
          user_id: user.id,
          dedupe_key: event.id,
          event_time: event.time === 'Unknown time' ? null : event.time,
          actor: event.actor,
          event_name: event.event,
          service: event.service,
          source_ip: event.sourceIp,
          region: event.region,
          score: event.score,
          anomaly_score: event.anomalyScore,
          reconstruction_error: event.reconstructionError,
          risk: event.risk,
          reasons: event.reasons,
          raw: event.raw,
        }))

        for (let start = 0; start < rows.length; start += EVENT_BATCH_SIZE) {
          const { error } = await supabase.from('cloudtrail_events').insert(rows.slice(start, start + EVENT_BATCH_SIZE))
          if (error) {
            await supabase.from('cloudtrail_analyses').delete().eq('id', savedAnalysis.id).eq('user_id', user.id)
            throw new Error('Could not save CloudTrail events.')
          }
        }
        persistence = { saved: true, message: 'Analysis saved to your private Supabase workspace.' }
      }
    } catch {
      persistence = {
        saved: false,
        message: 'Analysis completed, but could not be saved. Try uploading again.',
      }
    }

    return NextResponse.json({ ...analysis, persistence }, {
      headers: { 'Cache-Control': 'no-store' },
    })
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Could not analyze these CloudTrail events.'
    return NextResponse.json({ error: message }, { status: 422 })
  }
}
