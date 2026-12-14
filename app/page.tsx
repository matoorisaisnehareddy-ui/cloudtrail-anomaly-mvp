import { CloudtrailDashboard } from '@/components/cloudtrail-dashboard'
import { analyzeCloudTrail, type AnalysisEvent, type AnalysisSummary } from '@/lib/cloudtrail-analysis'
import { demoRecords } from '@/lib/demo-data'
import { createClient } from '@/lib/supabase/server'

export default async function Page() {
  const demoAnalysis = analyzeCloudTrail(demoRecords)

  try {
    const supabase = await createClient()
    const { data: { user } } = await supabase.auth.getUser()
    if (!user) return <CloudtrailDashboard initialAnalysis={demoAnalysis} />

    const { data: savedAnalysis } = await supabase
      .from('cloudtrail_analyses')
      .select('id, dataset_name, model, record_count')
      .eq('user_id', user.id)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle()

    if (!savedAnalysis) return <CloudtrailDashboard initialAnalysis={demoAnalysis} signedIn userEmail={user.email ?? ''} />

    const pageSize = 1000
    const savedRows: Array<Record<string, unknown>> = []
    for (let start = 0; start < savedAnalysis.record_count; start += pageSize) {
      const { data, error } = await supabase
        .from('cloudtrail_events')
        .select('dedupe_key, event_time, actor, event_name, service, source_ip, region, score, anomaly_score, reconstruction_error, risk, reasons, raw')
        .eq('analysis_id', savedAnalysis.id)
        .eq('user_id', user.id)
        .order('score', { ascending: false })
        .range(start, start + pageSize - 1)
      if (error || !data) throw error ?? new Error('Could not load saved events.')
      savedRows.push(...data)
      if (data.length < pageSize) break
    }

    const model = savedAnalysis.model as AnalysisSummary
    const events: AnalysisEvent[] = savedRows.map((row) => ({
      id: String(row.dedupe_key),
      time: typeof row.event_time === 'string' ? row.event_time : 'Unknown time',
      actor: String(row.actor),
      event: String(row.event_name),
      service: String(row.service),
      sourceIp: String(row.source_ip),
      region: String(row.region),
      score: Number(row.score),
      anomalyScore: Number(row.anomaly_score),
      reconstructionError: Number(row.reconstruction_error),
      risk: row.risk as AnalysisEvent['risk'],
      reasons: Array.isArray(row.reasons) ? row.reasons.map(String) : [],
      raw: row.raw as Record<string, unknown>,
    }))

    return (
      <CloudtrailDashboard
        initialAnalysis={{ events, model }}
        initialDatasetName={String(savedAnalysis.dataset_name)}
        initialIsDemo={false}
        signedIn
        userEmail={user.email ?? ''}
      />
    )
  } catch {
    return <CloudtrailDashboard initialAnalysis={demoAnalysis} />
  }
}
