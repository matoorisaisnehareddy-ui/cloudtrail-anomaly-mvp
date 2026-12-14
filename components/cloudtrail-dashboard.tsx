'use client'

import { useMemo, useRef, useState } from 'react'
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

type EventRecord = {
  id: string
  time: string
  actor: string
  event: string
  service: string
  sourceIp: string
  region: string
  score: number
  risk: 'Low' | 'Medium' | 'High'
  reasons: string[]
  raw: Record<string, unknown>
}

type CloudTrailRecord = {
  eventTime?: string
  eventName?: string
  eventSource?: string
  awsRegion?: string
  sourceIPAddress?: string
  userIdentity?: { userName?: string; principalId?: string; arn?: string; type?: string }
  errorCode?: string
  errorMessage?: string
  requestParameters?: Record<string, unknown>
  [key: string]: unknown
}

const demoRecords: CloudTrailRecord[] = [
  { eventTime: '2025-02-14T09:42:16Z', eventName: 'ConsoleLogin', eventSource: 'signin.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '203.0.113.42', userIdentity: { userName: 'j.chen', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/j.chen' } },
  { eventTime: '2025-02-14T09:18:03Z', eventName: 'GetObject', eventSource: 's3.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '198.51.100.27', userIdentity: { userName: 'm.patel', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/m.patel' }, requestParameters: { bucketName: 'finance-archive' } },
  { eventTime: '2025-02-14T03:12:48Z', eventName: 'PutBucketPolicy', eventSource: 's3.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '198.51.100.27', userIdentity: { userName: 'm.patel', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/m.patel' }, requestParameters: { bucketName: 'finance-archive', policy: 'public-read' } },
  { eventTime: '2025-02-14T08:57:11Z', eventName: 'AssumeRole', eventSource: 'sts.amazonaws.com', awsRegion: 'us-west-2', sourceIPAddress: '192.0.2.86', userIdentity: { userName: 'svc-deploy', type: 'AssumedRole', arn: 'arn:aws:sts::123456789012:assumed-role/deploy/svc-deploy' } },
  { eventTime: '2025-02-14T08:44:29Z', eventName: 'DescribeInstances', eventSource: 'ec2.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '203.0.113.42', userIdentity: { userName: 'j.chen', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/j.chen' } },
  { eventTime: '2025-02-14T08:19:02Z', eventName: 'ConsoleLogin', eventSource: 'signin.amazonaws.com', awsRegion: 'eu-west-1', sourceIPAddress: '192.0.2.204', userIdentity: { userName: 'a.robinson', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/a.robinson' }, errorCode: 'Failed authentication' },
  { eventTime: '2025-02-14T07:56:33Z', eventName: 'CreateAccessKey', eventSource: 'iam.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '198.51.100.27', userIdentity: { userName: 'm.patel', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/m.patel' } },
  { eventTime: '2025-02-14T07:35:18Z', eventName: 'ListBuckets', eventSource: 's3.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '203.0.113.42', userIdentity: { userName: 'j.chen', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/j.chen' } },
  { eventTime: '2025-02-14T06:58:44Z', eventName: 'DeleteTrail', eventSource: 'cloudtrail.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '198.51.100.27', userIdentity: { userName: 'm.patel', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/m.patel' } },
  { eventTime: '2025-02-14T06:22:10Z', eventName: 'GetCallerIdentity', eventSource: 'sts.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '203.0.113.42', userIdentity: { userName: 'j.chen', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/j.chen' } },
  { eventTime: '2025-02-14T05:49:37Z', eventName: 'PutRolePolicy', eventSource: 'iam.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '198.51.100.27', userIdentity: { userName: 'm.patel', type: 'IAMUser', arn: 'arn:aws:iam::123456789012:user/m.patel' }, requestParameters: { policyName: 'temporary-admin' } },
  { eventTime: '2025-02-14T05:15:06Z', eventName: 'GetSecretValue', eventSource: 'secretsmanager.amazonaws.com', awsRegion: 'us-east-1', sourceIPAddress: '192.0.2.86', userIdentity: { userName: 'svc-deploy', type: 'AssumedRole', arn: 'arn:aws:sts::123456789012:assumed-role/deploy/svc-deploy' } },
]

const sensitiveEvents = /DeleteTrail|StopLogging|PutBucketPolicy|PutRolePolicy|CreateAccessKey|CreateLoginProfile|Attach.*Policy|Put.*Policy|GetSecretValue|Decrypt|Delete.*|UpdateAssumeRolePolicy/i
const usualEvents = new Set(['ConsoleLogin', 'GetObject', 'ListBuckets', 'DescribeInstances', 'GetCallerIdentity', 'AssumeRole', 'ListRoles', 'ListUsers', 'GetSessionToken'])

function normalize(records: CloudTrailRecord[]): EventRecord[] {
  const valid = records.filter((record) => record && typeof record === 'object' && typeof record.eventName === 'string')
  const actorEventCounts = new Map<string, Map<string, number>>()
  for (const record of valid) {
    const actor = record.userIdentity?.userName || record.userIdentity?.principalId || record.userIdentity?.arn || 'Unknown principal'
    const counts = actorEventCounts.get(actor) ?? new Map<string, number>()
    counts.set(record.eventName!, (counts.get(record.eventName!) ?? 0) + 1)
    actorEventCounts.set(actor, counts)
  }

  return valid.map((record, index) => {
    const actor = record.userIdentity?.userName || record.userIdentity?.principalId || record.userIdentity?.arn || 'Unknown principal'
    const timestamp = record.eventTime ? new Date(record.eventTime) : new Date()
    const hour = Number.isNaN(timestamp.getTime()) ? 12 : timestamp.getUTCHours()
    const isOffHours = hour < 6 || hour >= 22
    const eventCount = actorEventCounts.get(actor)?.get(record.eventName!) ?? 0
    const reasons: string[] = []
    let score = 8
    if (sensitiveEvents.test(record.eventName!)) {
      score += 47
      reasons.push('Sensitive or privileged API action')
    }
    if (record.errorCode) {
      score += 24
      reasons.push('API request returned an error')
    }
    if (isOffHours) {
      score += 22
      reasons.push('Activity occurred outside core hours (UTC)')
    }
    if (!usualEvents.has(record.eventName!)) {
      score += 16
      reasons.push('Uncommon event type in this baseline')
    }
    if (eventCount === 1 && valid.length > 2) {
      score += 9
      reasons.push('Single occurrence for this principal in the uploaded window')
    }
    score = Math.min(score, 100)
    const risk: EventRecord['risk'] = score >= 65 ? 'High' : score >= 35 ? 'Medium' : 'Low'
    return {
      id: `${timestamp.toISOString()}-${index}`,
      time: Number.isNaN(timestamp.getTime()) ? 'Unknown time' : timestamp.toISOString(),
      actor,
      event: record.eventName!,
      service: record.eventSource?.replace('.amazonaws.com', '') || 'aws',
      sourceIp: record.sourceIPAddress || 'Unavailable',
      region: record.awsRegion || 'Unknown region',
      score,
      risk,
      reasons: reasons.length ? reasons : ['No high-signal indicators observed'],
      raw: record as Record<string, unknown>,
    }
  }).sort((a, b) => b.score - a.score || b.time.localeCompare(a.time))
}

const demoEvents = normalize(demoRecords)
const numberFormat = new Intl.NumberFormat('en-US')

function RiskPill({ risk }: { risk: EventRecord['risk'] }) {
  return <span className={`risk-pill risk-${risk.toLowerCase()}`}><span />{risk}</span>
}

export function CloudtrailDashboard() {
  const [events, setEvents] = useState(demoEvents)
  const [datasetName, setDatasetName] = useState('Illustrative CloudTrail dataset')
  const [isDemo, setIsDemo] = useState(true)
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
  const filteredEvents = useMemo(() => events.filter((event) => {
    const matchesSearch = `${event.actor} ${event.event} ${event.sourceIp} ${event.service}`.toLowerCase().includes(query.toLowerCase())
    return matchesSearch && (riskFilter === 'All risk levels' || event.risk === riskFilter)
  }), [events, query, riskFilter])

  async function importFile(file?: File) {
    if (!file) return
    if (file.size > 5 * 1024 * 1024) {
      setNotice('File is larger than 5 MB. Split the log and upload smaller files.')
      return
    }
    try {
      const text = await file.text()
      let records: CloudTrailRecord[]
      if (file.name.toLowerCase().endsWith('.jsonl') || file.name.toLowerCase().endsWith('.ndjson')) {
        records = text.split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line))
      } else {
        const parsed = JSON.parse(text)
        records = Array.isArray(parsed) ? parsed : Array.isArray(parsed.Records) ? parsed.Records : []
      }
      if (!records.length) throw new Error('No CloudTrail Records found')
      if (records.length > 10000) throw new Error('This demo accepts up to 10,000 events per file')
      const analyzed = normalize(records)
      if (!analyzed.length) throw new Error('No valid events with eventName were found')
      setEvents(analyzed)
      setDatasetName(file.name)
      setIsDemo(false)
      setSelected(null)
      setNotice(`Analyzed ${numberFormat.format(analyzed.length)} events from ${file.name}`)
      window.setTimeout(() => setNotice(''), 5000)
    } catch (error) {
      setNotice(error instanceof Error ? error.message : 'Could not parse this file')
    } finally {
      if (fileRef.current) fileRef.current.value = ''
    }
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
        </nav>
        <div className="sidebar-bottom">
          <div className="data-source"><div className="source-icon"><Cloud size={16} /></div><div><strong>CloudTrail</strong><span>{isDemo ? 'Sample data' : 'File analyzed'}</span></div><span className="source-status" /></div>
          <div className="sidebar-foot"><span><span className={`online-dot ${counts.high ? 'status-alert' : ''}`} /> {counts.high ? 'Triage required' : 'All systems normal'}</span><CircleHelp size={15} /></div>
          <div className="profile"><div className="profile-avatar">SA</div><div><strong>Security analyst</strong><span>Analyst workspace</span></div><MoreHorizontal size={17} /></div>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div className="breadcrumbs"><span>Security</span><ChevronRight size={14} /><strong>Overview</strong></div>
          <div className="top-actions"><div className="live-state"><span className="online-dot" /> Analysis ready</div><button className="icon-button" aria-label="Notifications"><Bell size={17} />{counts.high > 0 && <i />}</button><div className="top-avatar">SA</div></div>
        </header>

        <div className="page-wrap">
          <section className="page-heading">
            <div><div className="eyebrow"><span className="eyebrow-dot" /> CLOUD SECURITY / DETECTION</div><h1>Threat overview</h1><p>Find unusual behavior across your AWS CloudTrail activity.</p></div>
            <div className="heading-actions"><button className="button button-secondary" onClick={exportCsv}><ArrowDownToLine size={16} /> Export report</button><button className="button button-primary" onClick={() => fileRef.current?.click()}><Upload size={16} /> Analyze logs</button><input ref={fileRef} type="file" accept=".json,.jsonl,.ndjson,application/json" hidden onChange={(event) => importFile(event.target.files?.[0])} /></div>
          </section>

          {notice && <div className="notice" role="status"><span>{notice}</span><button onClick={() => setNotice('')} aria-label="Dismiss notification"><X size={15} /></button></div>}

          <section className="alert-banner" id="alerts" aria-live="polite">
            <div className="banner-icon"><ShieldAlert size={19} /></div>
            <div className="banner-copy"><strong>{counts.high ? `${counts.high} high-risk ${counts.high === 1 ? 'event' : 'events'} need${counts.high === 1 ? 's' : ''} review` : 'No high-risk activity detected'}</strong><span>{counts.high ? 'Prioritize investigation of privileged actions and unusual access.' : 'No high-severity indicators were found in this analysis window.'}</span></div>
            <a className="banner-link" href="#events">Review events <ArrowUpRight size={15} /></a>
          </section>

          <section className="metrics-grid" aria-label="Analysis summary">
            <article className="metric-card"><div className="metric-top"><span>Events analyzed</span><span className="metric-icon metric-icon-neutral"><Activity size={16} /></span></div><div className="metric-value">{numberFormat.format(events.length)}</div><div className="metric-foot"><span className="metric-dot dot-teal" />{isDemo ? 'Illustrative sample data' : 'From current upload'}<span className="metric-tail">events</span></div></article>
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
              <div className="panel-heading"><div><h2>Detection model</h2><p>Behavioral baseline · heuristic v0.1</p></div><span className="model-status"><span className="online-dot" /> Ready</span></div>
              <div className="model-detail"><div className="model-glyph"><Layers3 size={18} /></div><div><strong>Event risk scorer</strong><span>Current session · {isDemo ? 'sample dataset' : 'uploaded file'}</span></div></div>
              <div className="model-bar"><span>Events processed</span><strong>{numberFormat.format(events.length)}</strong></div>
              <button className="text-action" onClick={() => setNotice('The MVP scores sensitive actions, off-hours activity, API errors, and event rarity in the uploaded window.')}>How scoring works <ArrowUpRight size={14} /></button>
            </article>
          </section>

          <section className="panel events-panel" id="events">
            <div className="events-heading"><div><div className="events-title"><h2>Suspicious activity</h2><span className="table-count">{filteredEvents.length}</span></div><p>Review and triage events flagged by the behavioral baseline.</p></div><button className="button button-secondary button-small" onClick={exportCsv}><ArrowDownToLine size={15} /> Export</button></div>
            <div className="table-toolbar"><div className="search-box"><Search size={16} /><input aria-label="Search events" placeholder="Search users, events, IPs..." value={query} onChange={(event) => setQuery(event.target.value)} /></div><label className="filter-select"><Filter size={15} /><select aria-label="Filter by risk" value={riskFilter} onChange={(event) => setRiskFilter(event.target.value)}><option>All risk levels</option><option>High</option><option>Medium</option><option>Low</option></select><ChevronDown size={14} /></label><button className="filter-button" onClick={() => { setQuery(''); setRiskFilter('All risk levels') }} aria-label="Reset filters"><SlidersHorizontal size={16} /></button></div>
            <div className="table-scroll"><table><thead><tr><th>EVENT / PRINCIPAL</th><th>TIME (UTC)</th><th>SOURCE IP</th><th>RISK SCORE</th><th>RISK</th><th aria-label="Details" /></tr></thead><tbody>
              {filteredEvents.map((event) => <tr key={event.id} className={event.risk === 'High' ? 'row-high' : ''} onClick={() => setSelected(event)} tabIndex={0} onKeyDown={(keyEvent) => { if (keyEvent.key === 'Enter') setSelected(event) }}>
                <td><div className="event-cell"><span className={`event-symbol ${event.risk === 'High' ? 'event-symbol-high' : event.risk === 'Medium' ? 'event-symbol-medium' : ''}`}>{event.risk === 'High' ? <ShieldAlert size={16} /> : <Database size={16} />}</span><span><strong>{event.event}</strong><small>{event.actor} <span>·</span> {event.service}</small></span></div></td>
                <td className="time-cell">{formatTime(event.time)}</td><td className="ip-cell">{event.sourceIp}</td><td><div className="score-cell"><div className="score-track"><span className={`score-fill score-${event.risk.toLowerCase()}`} style={{ width: `${event.score}%` }} /></div><span>{event.score}</span></div></td><td><RiskPill risk={event.risk} /></td><td><ChevronRight size={16} className="row-chevron" /></td>
              </tr>)}
              {filteredEvents.length === 0 && <tr><td colSpan={6}><div className="empty-state"><Search size={20} /><strong>No matching events</strong><span>Try a different search or risk filter.</span></div></td></tr>}
            </tbody></table></div>
            <div className="table-footer"><span>Showing {filteredEvents.length} of {events.length} analyzed events</span><span className="dataset-label"><FileJson2 size={14} /> {datasetName}</span></div>
          </section>

          <div className="page-foot"><span><ShieldCheck size={15} /> CloudTrail Anomaly Monitor <span className="foot-version">MVP 0.1</span></span><span>{isDemo ? 'Demo values are illustrative only' : 'Analysis is temporary and stored only in this browser session'}</span></div>
        </div>
      </main>

      {isDragging && <div className="drop-overlay" onDragOver={(event) => event.preventDefault()} onDragLeave={() => setIsDragging(false)} onDrop={(event) => { event.preventDefault(); setIsDragging(false); void importFile(event.dataTransfer.files[0]) }}><div><Upload size={24} /><strong>Drop a CloudTrail log file</strong><span>JSON or JSONL · up to 5 MB</span></div></div>}

      {selected && <div className="detail-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) setSelected(null) }}><aside className="detail-drawer" role="dialog" aria-modal="true" aria-labelledby="detail-title"><div className="drawer-header"><div><span className="eyebrow">EVENT INVESTIGATION</span><h2 id="detail-title">{selected.event}</h2></div><button className="icon-button" onClick={() => setSelected(null)} aria-label="Close event details"><X size={17} /></button></div><RiskPill risk={selected.risk} /><div className="drawer-score"><span>Risk score</span><strong>{selected.score}<small>/100</small></strong><div className="score-track"><span className={`score-fill score-${selected.risk.toLowerCase()}`} style={{ width: `${selected.score}%` }} /></div></div><div className="drawer-section"><h3>Why this was flagged</h3><ul>{selected.reasons.map((reason) => <li key={reason}><span className="reason-bullet" />{reason}</li>)}</ul></div><div className="drawer-section"><h3>Event context</h3><dl><div><dt>Principal</dt><dd>{selected.actor}</dd></div><div><dt>Time (UTC)</dt><dd>{formatTime(selected.time)}</dd></div><div><dt>Source IP</dt><dd>{selected.sourceIp}</dd></div><div><dt>Region</dt><dd>{selected.region}</dd></div><div><dt>Service</dt><dd>{selected.service}</dd></div></dl></div><div className="drawer-section raw-section"><h3>CloudTrail record</h3><pre>{JSON.stringify(selected.raw, null, 2)}</pre></div></aside></div>}
    </div>
  )
}

function formatTime(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return new Intl.DateTimeFormat('en-US', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'UTC' }).format(date)
}
