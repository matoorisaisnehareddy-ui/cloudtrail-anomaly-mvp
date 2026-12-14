'use client'

import { useState, type FormEvent } from 'react'
import { ArrowRight, Check, Circle, Cloud, Copy, KeyRound, Radio, Trash2 } from 'lucide-react'

type IngestionSource = {
  id: string
  aws_account_id: string
  aws_region: string
  enabled: boolean
  last_received_at: string | null
  created_at: string
}

const setupStages = [
  { title: 'AWS EventBridge', detail: 'Match CloudTrail API calls from your AWS account.' },
  { title: 'Protected endpoint', detail: 'Deliver over HTTPS with a one-time API key.' },
  { title: 'Private history', detail: 'Score each event and save it to your workspace.' },
]

export function LiveIngestionPanel({
  signedIn,
  initialSources = [],
}: {
  signedIn: boolean
  initialSources?: IngestionSource[]
}) {
  const [sources, setSources] = useState(initialSources)
  const [accountId, setAccountId] = useState('')
  const [region, setRegion] = useState('us-east-1')
  const [isSaving, setIsSaving] = useState(false)
  const [notice, setNotice] = useState('')
  const [newCredential, setNewCredential] = useState<{ source: IngestionSource; token: string } | null>(null)
  const [copied, setCopied] = useState('')

  const endpoint = typeof window === 'undefined' ? '' : `${window.location.origin}/api/ingest/eventbridge`

  async function createSource(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setIsSaving(true)
    setNotice('')
    try {
      const response = await fetch('/api/ingestion-sources', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ awsAccountId: accountId, awsRegion: region }),
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.error || 'Could not create the AWS source.')
      setSources((current) => [result.source, ...current.filter((source) => source.id !== result.source.id)])
      setNewCredential({ source: result.source, token: result.token })
      setAccountId('')
      setNotice('Endpoint key created. Copy it now; the secret is shown only once.')
    } catch (error) {
      setNotice(error instanceof Error ? error.message : 'Could not create the AWS source.')
    } finally {
      setIsSaving(false)
    }
  }

  async function disconnectSource(sourceId: string) {
    setNotice('')
    try {
      const response = await fetch('/api/ingestion-sources', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sourceId }),
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.error || 'Could not disconnect this source.')
      setSources((current) => current.filter((source) => source.id !== sourceId))
      if (newCredential?.source.id === sourceId) setNewCredential(null)
      setNotice('AWS source disconnected. Future requests with its key are rejected.')
    } catch (error) {
      setNotice(error instanceof Error ? error.message : 'Could not disconnect this source.')
    }
  }

  async function copyValue(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(label)
      window.setTimeout(() => setCopied(''), 1800)
    } catch {
      setNotice('Clipboard access is unavailable. Select and copy the value instead.')
    }
  }

  const activeSource = newCredential?.source
  const apiDestination = endpoint || '/api/ingest/eventbridge'
  const eventPattern = JSON.stringify({ source: ['aws.cloudtrail'], 'detail-type': ['AWS API Call via CloudTrail'] }, null, 2)

  return (
    <section className="ingestion-panel" id="live-ingestion" aria-labelledby="ingestion-title">
      <div className="ingestion-main">
        <div className="ingestion-header">
          <div className="ingestion-mark" aria-hidden="true"><Radio size={18} /></div>
          <div className="ingestion-title-wrap">
            <div className="ingestion-overline">AWS EVENTBRIDGE · SUPABASE STORAGE</div>
            <h2 id="ingestion-title">Live CloudTrail ingestion</h2>
            <p>Stream CloudTrail management events into your private anomaly monitor.</p>
          </div>
          <span className={`ingestion-status ${sources.length ? 'ingestion-status-live' : ''}`}><Circle size={7} /> {sources.length ? 'Endpoint ready' : 'Not connected'}</span>
        </div>

        <div className="ingestion-stages" aria-label="Live CloudTrail event flow">
          {setupStages.map(({ title, detail }, index) => (
            <div className="ingestion-stage" key={title}>
              <div className="stage-marker" aria-hidden="true">{index + 1}</div>
              <div className="stage-copy"><strong>{title}</strong><span>{detail}</span></div>
              {index < setupStages.length - 1 && <ArrowRight className="stage-arrow" size={14} aria-hidden="true" />}
            </div>
          ))}
        </div>

        {!signedIn ? (
          <div className="ingestion-note"><span className="ingestion-note-dot" /><span><strong>Sign in required.</strong> Sign in to create a private endpoint for your AWS account.</span><a href="/login">Sign in</a></div>
        ) : (
          <>
            <form className="ingestion-form" onSubmit={createSource}>
              <label>AWS account ID<input inputMode="numeric" autoComplete="off" pattern="[0-9]{12}" maxLength={12} required value={accountId} onChange={(event) => setAccountId(event.target.value)} placeholder="12-digit account ID" /></label>
              <label>EventBridge region<input autoComplete="off" required value={region} onChange={(event) => setRegion(event.target.value)} placeholder="us-east-1" /></label>
              <button className="button button-primary" type="submit" disabled={isSaving || sources.length >= 5}>{isSaving ? 'Creating…' : sources.length ? 'Add AWS source' : 'Create endpoint key'}</button>
            </form>

            {notice && <div className="ingestion-note" role="status"><span className="ingestion-note-dot" /><span>{notice}</span></div>}

            {activeSource && newCredential && (
              <div className="ingestion-credentials" aria-label="New EventBridge endpoint credentials">
                <div className="ingestion-credentials-heading"><KeyRound size={15} /><strong>Copy this key into an EventBridge API connection</strong></div>
                <label>API destination URL<div className="ingestion-copy-row"><code>{apiDestination}</code><button type="button" onClick={() => copyValue(apiDestination, 'endpoint')} aria-label="Copy API destination URL">{copied === 'endpoint' ? <Check size={14} /> : <Copy size={14} />}</button></div></label>
                <label>API key · X-API-Key<div className="ingestion-copy-row"><code>{newCredential.token}</code><button type="button" onClick={() => copyValue(newCredential.token, 'key')} aria-label="Copy API key">{copied === 'key' ? <Check size={14} /> : <Copy size={14} />}</button></div></label>
                <p>Store the key in AWS now. It cannot be retrieved after leaving this screen; disconnect and create a replacement if it is lost.</p>
              </div>
            )}

            {sources.length > 0 && (
              <div className="ingestion-source-list" aria-label="Connected AWS accounts">
                {sources.map((source) => (
                  <div className="ingestion-source-row" key={source.id}>
                    <div className="ingestion-source-indicator" aria-hidden="true"><Cloud size={15} /></div>
                    <div className="ingestion-source-copy"><strong>{source.aws_account_id} · {source.aws_region}</strong><span>{source.last_received_at ? `Last event ${new Date(source.last_received_at).toLocaleString()}` : 'Waiting for first EventBridge delivery'}</span></div>
                    <button type="button" className="ingestion-revoke" onClick={() => window.location.reload()} aria-label="Refresh CloudTrail events">Refresh feed</button>
                    <button type="button" className="ingestion-revoke" onClick={() => disconnectSource(source.id)} aria-label={`Disconnect AWS account ${source.aws_account_id}`}><Trash2 size={14} /> Disconnect</button>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
      <aside className="ingestion-side" aria-label="EventBridge configuration instructions">
        <span className="ingestion-side-label">CONNECT IN AWS</span>
        <ul>
          <li>Create an EventBridge rule for the CloudTrail API-call pattern below.</li>
          <li>Create an API connection using API key auth with header name <code>X-API-Key</code>.</li>
          <li>Add an API destination using the endpoint URL above, then add it as the rule target.</li>
        </ul>
        <div className="ingestion-pattern"><code>{eventPattern}</code><button type="button" onClick={() => copyValue(eventPattern, 'pattern')} aria-label="Copy CloudTrail event pattern">{copied === 'pattern' ? <Check size={13} /> : <Copy size={13} />} Copy pattern</button></div>
        <span className="ingestion-scope">API-key auth is checked per request; duplicate event IDs are ignored. Scores from single events are limited-confidence triage signals. Use your deployed HTTPS URL and enable only the CloudTrail event categories you need.</span>
      </aside>
    </section>
  )
}
