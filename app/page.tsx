import { CloudtrailDashboard } from '@/components/cloudtrail-dashboard'
import type { AnalysisEvent, AnalysisResult, AnalysisSummary } from '@/lib/cloudtrail-analysis'
import { createClient } from '@/lib/supabase/server'

const emptyAnalysis: AnalysisResult = {
  events: [],
  model: {
    algorithm: 'Variational autoencoder (Gaussian latent, linear decoder)',
    trainingRows: 0,
    baselineRows: 0,
    baselineSource: 'full uploaded window',
    epochs: 0,
    finalLoss: 0,
    confidence: 'Limited',
    notes: [],
  },
}

export default async function Page() {

  try {
    const supabase = await createClient()
    const { data: { user } } = await supabase.auth.getUser()
    if (!user) return <CloudtrailDashboard initialAnalysis={emptyAnalysis} />

    const { data: ingestionSources } = await supabase
      .from('cloudtrail_ingestion_sources')
      .select('id, aws_account_id, aws_region, enabled, last_received_at, created_at')
      .eq('user_id', user.id)
      .eq('enabled', true)
      .order('created_at', { ascending: false })
      .limit(5)

    const { data: savedAnalysis } = await supabase
      .from('cloudtrail_analyses')
      .select('id, dataset_name, model, record_count')
      .eq('user_id', user.id)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle()

    if (!savedAnalysis) return <CloudtrailDashboard initialAnalysis={emptyAnalysis} signedIn userEmail={user.email ?? ''} initialSources={ingestionSources ?? []} />

    const pageSize = 1000
    const savedRows: Array<Record<string, unknown>> = []
    const isLiveAnalysis = savedAnalysis.dataset_name === 'AWS EventBridge live events'

    if (isLiveAnalysis) {
      const { data: liveAnalyses, error: liveAnalysisError } = await supabase
        .from('cloudtrail_analyses')
        .select('id')
        .eq('user_id', user.id)
        .eq('dataset_name', 'AWS EventBridge live events')
        .order('created_at', { ascending: false })
        .limit(250)
      if (liveAnalysisError || !liveAnalyses?.length) throw liveAnalysisError ?? new Error('Could not load live analyses.')

      const { data, error } = await supabase
        .from('cloudtrail_events')
        .select('dedupe_key, event_time, actor, event_name, service, source_ip, region, score, anomaly_score, reconstruction_error, risk, reasons, raw')
        .in('analysis_id', liveAnalyses.map((analysis) => analysis.id))
        .eq('user_id', user.id)
        .order('event_time', { ascending: false })
        .limit(pageSize)
      if (error || !data) throw error ?? new Error('Could not load live events.')
      savedRows.push(...data)
    } else {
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
        signedIn
        userEmail={user.email ?? ''}
        initialSources={ingestionSources ?? []}
      />
    )
  } catch {
    return <CloudtrailDashboard initialAnalysis={emptyAnalysis} />
  }
}
