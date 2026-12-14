'use client'

import { useMemo, useRef, useState } from 'react'
import type { AnalysisEvent, AnalysisResult, CloudTrailRecord } from '@/lib/cloudtrail-analysis'
import { LiveIngestionPanel } from '@/components/live-ingestion-panel'
import { createClient } from '@/lib/supabase/client'
import {
  Activity,
  AlertOctagon,
  ArrowDownToLine,
  ArrowUpRight,
  Bell,
  ChevronDown,
  ChevronRight,
  CircleHelp,
  Cloud,
  Database,
  FileJson2,
  Filter,
  Gauge,
  Layers3,
  LockKeyhole,
  MoreHorizontal,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  X,
} from 'lucide-react'

type EventRecord = AnalysisEvent

const numberFormat = new Intl.NumberFormat('en-US')

function parseCsvRecords(text: string): CloudTrailRecord[] {
  const rows: string[][] = []
  let row: string[] = []
  let field = ''
  let insideQuotes = false

  for (let index = 0; index < text.length; index += 1) {
    const character = text[index]
    if (insideQuotes) {
      if (character === '"' && text[index + 1] === '"') {
        field += '"'
        index += 1
      } else if (character === '"') {
        insideQuotes = false
      } else {
        field += character
      }
    } else if (character === '"' && field.length === 0) {
      insideQuotes = true
    } else if (character === ',') {
      row.push(field)
      field = ''
    } else if (character === '\n' || character === '\r') {
      if (character === '\r' && text[index + 1] === '\n') index += 1
      row.push(field)
      if (row.some((value) => value.trim())) rows.push(row)
      row = []
      field = ''
    } else {
      field += character
    }
  }

  if (insideQuotes) throw new Error('This CSV has an unclosed quoted field.')
  row.push(field)
  if (row.some((value) => value.trim())) rows.push(row)
  if (rows.length < 2) throw new Error('No CloudTrail records found in this CSV.')

  const headers = rows[0].map((header, index) => (index === 0 ? header.replace(/^\uFEFF/, '') : header).trim())
  const aliases: Record<string, string> = {
    eventtime: 'eventTime', event_time: 'eventTime', timestamp: 'eventTime',
    eventname: 'eventName', event_name: 'eventName', event: 'eventName',
    eventsource: 'eventSource', event_source: 'eventSource', service: 'eventSource',
    awsregion: 'awsRegion', aws_region: 'awsRegion', region: 'awsRegion',
    sourceipaddress: 'sourceIPAddress', source_ip_address: 'sourceIPAddress', sourceip: 'sourceIPAddress', source_ip: 'sourceIPAddress',
    useridentity_username: 'userIdentity_userName', user: 'userIdentity_userName', username: 'userIdentity_userName',
    errorcode: 'errorCode', error_code: 'errorCode',
  }

  return rows.slice(1).map((values, rowIndex) => {
    const columns = Object.fromEntries(headers.map((header, index) => [header, values[index] ?? '']))
    const record: Record<string, unknown> = {}
    for (const [header, value] of Object.entries(columns)) {
      const key = aliases[header.toLowerCase()] ?? header
      if (key !== 'userIdentity_userName') record[key] = value || undefined
    }
    const userName = columns.userIdentity_userName ?? columns.user ?? columns.username
    if (userName) record.userIdentity = { userName }
    if (!String(record.eventName ?? '').trim()) {
      throw new Error(`CSV row ${rowIndex + 2} is missing an event name. Check that the first row contains column headers.`)
    }
    return record as CloudTrailRecord
  })
}

function RiskPill({ risk }: { risk: EventRecord['risk'] }) {
  return <span className={`risk-pill risk-${risk.toLowerCase()}`}><span />{risk}</span>
}

export function CloudtrailDashboard({
  initialAnalysis,
  initialDatasetName = 'No dataset loaded',
  signedIn = false,
  userEmail = '',
  initialSources = [],
}: {
  initialAnalysis: AnalysisResult
  initialDatasetName?: string
  signedIn?: boolean
  userEmail?: string
  initialSources?: Array<{ id: string; aws_account_id: string; aws_region: string; enabled: boolean; last_received_at: string | null; created_at: string }>
}) {
  const [events, setEvents] = useState<AnalysisEvent[]>(initialAnalysis.events)
  const [model, setModel] = useState(initialAnalysis.model)
  const [datasetName, setDatasetName] = useState(initialDatasetName)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [reviewedAlerts, setReviewedAlerts] = useState<string[]>([])
  const [query, setQuery] = useState('')
  const [riskFilter, setRiskFilter] = useState('All risk levels')
  const [selected, setSelected] = useState<EventRecord | null>(null)
  const [notice, setNotice] = useState('')
  const [isDragging, setIsDragging] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)

  const counts = useMemo(() => ({
    high: events.filter((event) => event.risk === 'High').length,
    medium: events.filter((event) => event.risk === 'Medium').length,
    low: events.filter((event) => event.risk === 'Low').length,
  }), [events])
  const highRiskEvents = useMemo(() => events.filter((event) => event.risk === 'High'), [events])
  const openAlerts = highRiskEvents.filter((event) => !reviewedAlerts.includes(event.id))
  const filteredEvents = useMemo(() => events.filter((event) => {
    const matchesSearch = `${event.actor} ${event.event} ${event.sourceIp} ${event.service}`.toLowerCase().includes(query.toLowerCase())
    return matchesSearch && (riskFilter === 'All risk levels' || event.risk === riskFilter)
  }), [events, query, riskFilter])
  const hasDataset = events.length > 0

  async function importFile(file?: File) {
    if (!file) return
    if (file.size > 5 * 1024 * 1024) {
      setNotice('File is larger than 5 MB. Split the log and upload smaller files.')
      return
    }
    setIsAnalyzing(true)
    setNotice('')
    try {
      const text = await file.text()
      let records: CloudTrailRecord[]
      const fileName = file.name.toLowerCase()
      if (fileName.endsWith('.csv')) {
        records = parseCsvRecords(text)
      } else if (fileName.endsWith('.jsonl') || fileName.endsWith('.ndjson')) {
        records = text.split(/\r?\n/).filter((line) => line.trim().length > 0).map((line) => JSON.parse(line))
      } else {
        const parsed = JSON.parse(text)
        records = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.Records) ? parsed.Records : Array.isArray(parsed?.records) ? parsed.records : []
      }
      if (!records.length) throw new Error('No CloudTrail Records found')
      if (records.length > 10000) throw new Error('This MVP accepts up to 10,000 events per file')
      const response = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ records, datasetName: file.name }),
      })
      const result = await response.json()
      if (!response.ok) throw new Error(result.error || 'Could not analyze this file')
      const analysis = result as AnalysisResult & { persistence?: { saved: boolean; message: string } }
      setEvents(analysis.events)
      setModel(analysis.model)
      setDatasetName(file.name)
      setReviewedAlerts([])
      setSelected(null)
      const savedMessage = analysis.persistence?.message ?? 'Analysis completed.'
      setNotice(`Trained the VAE on ${numberFormat.format(analysis.model.trainingRows)} baseline events and analyzed ${numberFormat.format(analysis.events.length)} records from ${file.name}. ${savedMessage}`)
      window.setTimeout(() => setNotice(''), 7000)
    } catch (error) {
      setNotice(error instanceof Error ? error.message : 'Could not parse this file')
    } finally {
      setIsAnalyzing(false)
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  function exportElkAlerts() {
    const alertRows = highRiskEvents.map((event) => ({
      '@timestamp': event.time,
      event: { action: event.event, provider: event.service },
      user: { name: event.actor },
      source: { ip: event.sourceIp },
      cloud: { region: event.region, provider: 'aws' },
      cloudtrail: event.raw,
      anomaly: { risk: event.risk.toLowerCase(), score: event.score, vaeScore: event.anomalyScore, reconstructionError: event.reconstructionError, reasons: event.reasons },
      dataset: datasetName,
    }))
    const content = alertRows.map((row) => JSON.stringify(row)).join('\n')
    const url = URL.createObjectURL(new Blob([content], { type: 'application/x-ndjson;charset=utf-8' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'cloudtrail-high-risk-alerts.ndjson'
    link.click()
    URL.revokeObjectURL(url)
    setNotice(`${alertRows.length} high-risk alert${alertRows.length === 1 ? '' : 's'} exported as Elasticsearch-compatible NDJSON.`)
  }

  function markAlertReviewed(id: string) {
    setReviewedAlerts((current) => current.includes(id) ? current : [...current, id])
  }

  function exportCsv() {
    const header = ['eventTime', 'user', 'eventName', 'service', 'risk', 'score', 'sourceIP', 'region', 'reasons']
    const rows = filteredEvents.map((event) => [event.time, event.actor, event.event, event.service, event.risk, event.score, event.sourceIp, event.region, event.reasons.join('; ')])
    const csv = [header, ...rows].map((row) => row.map((value) => `"${String(value).replaceAll('"', '""')}"`).join(',')).join('\n')
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'cloudtrail-anomaly-results.csv'
    link.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="app-shell" onDragOver={(event) => { if (event.dataTransfer.types.includes('Files')) event.preventDefault() }} onDragEnter={(event) => { if (event.dataTransfer.types.includes('Files')) { event.preventDefault(); setIsDragging(true) } }}>
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-mark"><Shield size={19} strokeWidth={2.2} /></div>
          <div><strong>cloudtrail</strong><span>THREAT MONITOR</span></div>
        </div>
        <div className="workspace-label">WORKSPACE</div>
        <button className="workspace-switch"><span className="workspace-avatar">A</span><span className="workspace-copy"><strong>Acme cloud</strong><small>Security workspace</small></span><ChevronDown size={15} /></button>
        <div className="nav-label">MONITOR</div>
        <nav className="side-nav" aria-label="Main navigation">
          <a className="nav-item nav-active" href="#overview"><Gauge size={17} /><span>Overview</span><span className="nav-indicator" /></a>
          <a className="nav-item" href="#events"><Activity size={17} /><span>Event explorer</span><span className="nav-count">{events.length}</span></a>
          <a className="nav-item" href="#alerts"><Bell size={17} /><span>Alerts</span>{counts.high > 0 && <span className="nav-count nav-alert-count">{counts.high}</span>}</a>
          <a className="nav-item" href="#model"><Layers3 size={17} /><span>Detection model</span></a>
          <a className="nav-item" href="#live-ingestion"><Cloud size={17} /><span>Data pipeline</span><span className="nav-count">Setup</span></a>
        </nav>
        <div className="sidebar-bottom">
          <div className="data-source"><div className="source-icon"><Cloud size={16} /></div><div><strong>CloudTrail</strong><span>{!hasDataset ? 'No dataset loaded' : signedIn ? 'Saved analysis' : 'File analyzed'}</span></div><span className="source-status source-offline" /></div>
          <div className="sidebar-foot"><span><span className={`online-dot ${counts.high ? 'status-alert' : ''}`} /> {!hasDataset ? 'No data loaded' : counts.high ? 'Triage required' : 'All systems normal'}</span><CircleHelp size={15} /></div>
          <div className="profile"><div className="profile-avatar">SA</div><div><strong>Security analyst</strong><span>Analyst workspace</span></div><MoreHorizontal size={17} /></div>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div className="breadcrumbs"><span>Security</span><ChevronRight size={14} /><strong>Overview</strong></div>
          <div className="top-actions"><div className="live-state"><span className="online-dot" /> {isAnalyzing ? 'Training VAE' : hasDataset ? 'VAE baseline ready' : 'Awaiting dataset'}</div><a className="icon-button" href="#alerts" aria-label="Open alert queue"><Bell size={17} />{counts.high > 0 && <i />}</a>{signedIn ? <button className="account-action" onClick={async () => { await createClient().auth.signOut(); window.location.reload() }} title={userEmail}>Sign out</button> : <a className="account-action" href="/login">Sign in to save</a>}<div className="top-avatar">{signedIn ? userEmail.slice(0, 1).toUpperCase() || 'A' : 'SA'}</div></div>
        </header>

        <div className="page-wrap">
          <section className="page-heading">
            <div><div className="eyebrow"><span className="eyebrow-dot" /> CLOUD SECURITY / DETECTION</div><h1>Threat overview</h1><p>Find unusual behavior across your AWS CloudTrail activity.</p></div>
            <div className="heading-actions"><button className="button button-secondary" onClick={exportCsv} disabled={!hasDataset}><ArrowDownToLine size={16} /> Export report</button><button className="button button-primary" onClick={() => fileRef.current?.click()} disabled={isAnalyzing} aria-busy={isAnalyzing}><Upload size={16} /> {isAnalyzing ? 'Training VAE…' : 'Analyze logs'}</button><input ref={fileRef} type="file" accept=".json,.jsonl,.ndjson,.csv,application/json,text/csv" hidden disabled={isAnalyzing} onChange={(event) => importFile(event.target.files?.[0])} /></div>
          </section>

          {notice && <div className="notice" role="status"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss notification"><X size={15} /></button></div>}

          <section className="alert-banner" id="alerts" aria-live="polite">
            <div className="banner-icon"><ShieldAlert size={19} /></div>
            <div className="banner-copy"><strong>{!hasDataset ? 'No dataset loaded' : counts.high ? `${counts.high} high-risk ${counts.high === 1 ? 'event' : 'events'} need${counts.high === 1 ? 's' : ''} review` : 'No high-risk activity detected'}</strong><span>{!hasDataset ? 'Upload your CloudTrail data to see analysis results here.' : counts.high ? 'Prioritize investigation of privileged actions and unusual access.' : 'No high-severity indicators were found in this analysis window.'}</span></div>
            <div className="banner-actions">
              {!hasDataset ? <button className="button button-secondary button-small" onClick={() => fileRef.current?.click()}><Upload size={14} /> Upload data</button> : counts.high > 0 && <button className="button button-secondary button-small" onClick={exportElkAlerts}><ArrowDownToLine size={14} /> Export alerts</button>}
              {hasDataset && <a className="banner-link" href="#events">Review events <ArrowUpRight size={15} /></a>}
            </div>
          </section>

          {highRiskEvents.length > 0 && <section className="alert-feed" aria-label="High-risk alert queue">
            <div className="alert-feed-heading"><div><div className="events-title"><h2>High-risk alert queue</h2><span className="table-count">{openAlerts.length} open</span></div><p>Generated from this analysis · review before treating as confirmed incidents.</p></div><span className="alert-feed-source">In-app alerts</span></div>
            <ul className="alert-feed-list">
              {highRiskEvents.slice(0, 4).map((event) => {
                const reviewed = reviewedAlerts.includes(event.id)
                return <li className="alert-feed-row" key={event.id}>
                  <span className="alert-feed-icon"><ShieldAlert size={16} /></span>
                  <div className="alert-feed-event"><strong>{event.event}</strong><span>{event.actor} · {formatTime(event.time)} UTC</span></div>
                  <RiskPill risk={event.risk} />
                  <button className="alert-investigate" onClick={() => setSelected(event)}>Investigate</button>
                  <button className="alert-review" disabled={reviewed} onClick={() => markAlertReviewed(event.id)}>{reviewed ? 'Reviewed' : 'Mark reviewed'}</button>
                </li>
              })}
            </ul>
          </section>}

          <LiveIngestionPanel signedIn={signedIn} initialSources={initialSources} />

          <section className="metrics-grid" aria-label="Analysis summary">
            <article className="metric-card"><div className="metric-top"><span>Events analyzed</span><span className="metric-icon metric-icon-neutral"><Activity size={16} /></span></div><div className="metric-value">{numberFormat.format(events.length)}</div><div className="metric-foot"><span className="metric-dot dot-teal" />{hasDataset ? 'From current dataset' : 'Upload your own data'}<span className="metric-tail">events</span></div></article>
            <article className="metric-card"><div className="metric-top"><span>Flagged activity</span><span className="metric-icon metric-icon-amber"><AlertOctagon size={16} /></span></div><div className="metric-value">{numberFormat.format(counts.high + counts.medium)}</div><div className="metric-foot"><span className="metric-inline risk-text-medium">{counts.medium} medium</span><span className="metric-inline risk-text-high">{counts.high} high</span></div></article>
            <article className="metric-card"><div className="metric-top"><span>High risk</span><span className="metric-icon metric-icon-red"><ShieldAlert size={16} /></span></div><div className="metric-value">{numberFormat.format(counts.high)}</div><div className="metric-foot"><span className="metric-dot dot-red" />Requires analyst review</div></article>
            <article className="metric-card"><div className="metric-top"><span>Principals observed</span><span className="metric-icon metric-icon-blue"><LockKeyhole size={16} /></span></div><div className="metric-value">{new Set(events.map((event) => event.actor)).size}</div><div className="metric-foot"><span className="metric-dot dot-blue" />Unique identities in window</div></article>
          </section>

          <section className="analysis-grid">
            <article className="panel activity-panel">
              <div className="panel-heading"><div><h2>Activity signal</h2><p>Risk distribution across the current analysis window</p></div><button className="select-button" onClick={() => setNotice('Showing the current uploaded analysis window')}><span className="online-dot" /> Current window <ChevronDown size={14} /></button></div>
              <div className="signal-body">
                <div className="signal-summary"><div className="signal-number">{events.length ? Math.round((counts.high + counts.medium) / events.length * 100) : 0}<span>%</span></div><div className="signal-caption">events require<br />additional review</div></div>
                <div className="distribution" aria-label={`${counts.low} low, ${counts.medium} medium, ${counts.high} high-risk events`}>
                  <div className="distribution-row"><div className="distribution-label"><span className="legend-dot low-dot" />Low risk<span>{counts.low}</span></div><div className="distribution-track"><div className="distribution-fill fill-low" style={{ width: `${events.length ? Math.max(counts.low / events.length * 100, counts.low ? 4 : 0) : 0}%` }} /></div></div>
                  <div className="distribution-row"><div className="distribution-label"><span className="legend-dot medium-dot" />Medium risk<span>{counts.medium}</span></div><div className="distribution-track"><div className="distribution-fill fill-medium" style={{ width: `${events.length ? Math.max(counts.medium / events.length * 100, counts.medium ? 4 : 0) : 0}%` }} /></div></div>
                  <div className="distribution-row"><div className="distribution-label"><span className="legend-dot high-dot" />High risk<span>{counts.high}</span></div><div className="distribution-track"><div className="distribution-fill fill-high" style={{ width: `${events.length ? Math.max(counts.high / events.length * 100, counts.high ? 4 : 0) : 0}%` }} /></div></div>
                </div>
              </div>
              <div className="panel-footnote"><span className="info-mark">i</span>Scores are triage signals, not proof of malicious activity.</div>
            </article>

            <article className="panel model-panel" id="model">
              <div className="panel-heading"><div><h2>Detection model</h2><p>Unsupervised behavioral baseline · VAE + risk signals</p></div><span className={`model-status ${!hasDataset || model.confidence === 'Limited' ? 'model-status-limited' : ''}`}><span className="online-dot" /> {hasDataset ? `${model.confidence} baseline` : 'Waiting for data'}</span></div>
              <div className="model-detail"><div className="model-glyph"><Layers3 size={18} /></div><div><strong>Variational autoencoder</strong><span>{hasDataset ? `${model.baselineRows} baseline events · ${model.baselineSource}` : 'No baseline trained yet'}</span></div></div>
              <div className="model-bar"><span>Training objective · {model.epochs} epochs</span><strong>{model.finalLoss.toFixed(4)}</strong></div>
              <div className="model-bar"><span>Events scored</span><strong>{numberFormat.format(events.length)}</strong></div>
              {model.notes[0] && <p className="model-note">{model.notes[0]}</p>}
              <button className="text-action" onClick={() => setNotice(model.notes.join(' ') || 'Upload a CloudTrail dataset before reviewing model scoring details.')}>How scoring works <ArrowUpRight size={14} /></button>
            </article>
          </section>

          <section className="panel events-panel" id="events">
            <div className="events-heading"><div><div className="events-title"><h2>Suspicious activity</h2><span className="table-count">{filteredEvents.length}</span></div><p>Review and triage events flagged by the behavioral baseline.</p></div><button className="button button-secondary button-small" onClick={exportCsv} disabled={!hasDataset}><ArrowDownToLine size={15} /> Export</button></div>
            <div className="table-toolbar"><div className="search-box"><Search size={16} /><input aria-label="Search events" placeholder="Search users, events, IPs..." value={query} onChange={(event) => setQuery(event.target.value)} /></div><label className="filter-select"><Filter size={15} /><select aria-label="Filter by risk" value={riskFilter} onChange={(event) => setRiskFilter(event.target.value)}><option>All risk levels</option><option>High</option><option>Medium</option><option>Low</option></select><ChevronDown size={14} /></label><button className="filter-button" onClick={() => { setQuery(''); setRiskFilter('All risk levels') }} aria-label="Reset filters"><SlidersHorizontal size={16} /></button></div>
            <div className="table-scroll"><table><thead><tr><th>EVENT / PRINCIPAL</th><th>TIME (UTC)</th><th>SOURCE IP</th><th>RISK SCORE</th><th>RISK</th><th aria-label="Details" /></tr></thead><tbody>
              {filteredEvents.map((event) => <tr key={event.id} className={event.risk === 'High' ? 'row-high' : ''} onClick={() => setSelected(event)} tabIndex={0} onKeyDown={(keyEvent) => { if (keyEvent.key === 'Enter' || keyEvent.key === ' ') { keyEvent.preventDefault(); setSelected(event) } }}>
                <td><div className="event-cell"><span className={`event-symbol ${event.risk === 'High' ? 'event-symbol-high' : event.risk === 'Medium' ? 'event-symbol-medium' : ''}`}>{event.risk === 'High' ? <ShieldAlert size={16} /> : <Database size={16} />}</span><span><strong>{event.event}</strong><small>{event.actor} <span>·</span> {event.service}</small></span></div></td>
                <td className="time-cell">{formatTime(event.time)}</td><td className="ip-cell">{event.sourceIp}</td><td><div className="score-cell"><div className="score-track"><span className={`score-fill score-${event.risk.toLowerCase()}`} style={{ width: `${event.score}%` }} /></div><span>{event.score}</span></div></td><td><RiskPill risk={event.risk} /></td><td><ChevronRight size={16} className="row-chevron" /></td>
              </tr>)}
              {filteredEvents.length === 0 && <tr><td colSpan={6}><div className="empty-state">{hasDataset ? <Search size={20} /> : <Upload size={20} />}<strong>{hasDataset ? 'No matching events' : 'No dataset loaded'}</strong><span>{hasDataset ? 'Try a different search or risk filter.' : 'Upload a CloudTrail CSV or JSON file to see analyzed events.'}</span></div></td></tr>}
            </tbody></table></div>
            <div className="table-footer"><span>Showing {filteredEvents.length} of {events.length} analyzed events</span><span className="dataset-label"><FileJson2 size={14} /> {hasDataset ? datasetName : 'No dataset loaded'}</span></div>
          </section>

          <div className="page-foot"><span><ShieldCheck size={15} /> CloudTrail Anomaly Monitor <span className="foot-version">MVP 0.1</span></span><span>{hasDataset ? signedIn ? 'Analysis is saved to your private workspace' : 'Analysis is shown in this session · sign in to save it' : 'Sample data removed · upload your own CloudTrail dataset to begin'}</span></div>
        </div>
      </main>

      {isDragging && <div className="drop-overlay" onDragOver={(event) => event.preventDefault()} onDragLeave={() => setIsDragging(false)} onDrop={(event) => { event.preventDefault(); setIsDragging(false); void importFile(event.dataTransfer.files[0]) }}><div><Upload size={24} /><strong>Drop a CloudTrail log file</strong><span>CSV, JSON, or JSONL · up to 5 MB</span></div></div>}

      {selected && <div className="detail-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setSelected(null) }}><aside className="detail-drawer" role="dialog" aria-modal="true" aria-labelledby="detail-title"><div className="drawer-header"><div><span className="eyebrow">EVENT INVESTIGATION</span><h2 id="detail-title">{selected.event}</h2></div><button className="icon-button" onClick={() => setSelected(null)} aria-label="Close event details"><X size={17} /></button></div><RiskPill risk={selected.risk} /><div className="drawer-score"><span>Combined risk score</span><strong>{selected.score}<small>/100</small></strong><div className="score-track"><span className={`score-fill score-${selected.risk.toLowerCase()}`} style={{ width: `${selected.score}%` }} /></div><span className="drawer-score-detail">VAE anomaly contribution</span><strong className="drawer-score-secondary">{selected.anomalyScore}<small>/70</small></strong><span className="drawer-score-detail">Reconstruction error</span><strong className="drawer-score-secondary">{selected.reconstructionError.toFixed(4)}</strong></div><div className="drawer-section"><h3>Why this was flagged</h3><ul>{selected.reasons.map((reason) => <li key={reason}><span className="reason-bullet" />{reason}</li>)}</ul></div><div className="drawer-section"><h3>Event context</h3><dl><div><dt>Principal</dt><dd>{selected.actor}</dd></div><div><dt>Time (UTC)</dt><dd>{formatTime(selected.time)}</dd></div><div><dt>Source IP</dt><dd>{selected.sourceIp}</dd></div><div><dt>Region</dt><dd>{selected.region}</dd></div><div><dt>Service</dt><dd>{selected.service}</dd></div></dl></div><div className="drawer-section raw-section"><h3>CloudTrail record</h3><pre>{JSON.stringify(selected.raw, null, 2)}</pre></div></aside></div>}
    </div>
  )
}

function formatTime(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('en-US', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'UTC' }).format(date)
}
