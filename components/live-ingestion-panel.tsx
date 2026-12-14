import { ArrowRight, Circle, Cloud, LockKeyhole, Radio, Server } from 'lucide-react'

const setupStages = [
  { icon: Cloud, title: 'CloudTrail delivery', detail: 'Choose the trail and destination bucket for management events.' },
  { icon: LockKeyhole, title: 'Scoped AWS access', detail: 'Authorize read-only access to the selected log objects.' },
  { icon: Server, title: 'Secure ingestion receiver', detail: 'Validate delivered records before analysis and persistence.' },
]

export function LiveIngestionPanel() {
  return (
    <section className="ingestion-panel" id="live-ingestion" aria-labelledby="ingestion-title">
      <div className="ingestion-main">
        <div className="ingestion-header">
          <div className="ingestion-mark" aria-hidden="true"><Radio size={18} /></div>
          <div className="ingestion-title-wrap">
            <div className="ingestion-overline">AWS DATA SOURCE</div>
            <h2 id="ingestion-title">Live CloudTrail ingestion</h2>
            <p>Connect a trail to continuously analyze new AWS audit events.</p>
          </div>
          <span className="ingestion-status"><Circle size={7} /> Not connected</span>
        </div>

        <div className="ingestion-stages" aria-label="Connection setup overview">
          {setupStages.map(({ icon: Icon, title, detail }, index) => (
            <div className="ingestion-stage" key={title}>
              <div className="stage-marker" aria-hidden="true">{index + 1}</div>
              <div className="stage-icon" aria-hidden="true"><Icon size={15} /></div>
              <div className="stage-copy"><strong>{title}</strong><span>{detail}</span></div>
              {index < setupStages.length - 1 && <ArrowRight className="stage-arrow" size={14} aria-hidden="true" />}
            </div>
          ))}
        </div>

        <div className="ingestion-note" role="status">
          <span className="ingestion-note-dot" />
          <span><strong>Setup-ready only.</strong> This workspace has no AWS source configured. Live events are not being received or saved; use <a href="#events">log upload</a> for analysis in this build.</span>
        </div>
      </div>
      <aside className="ingestion-side" aria-label="Live ingestion requirements">
        <span className="ingestion-side-label">CONNECTION REQUIREMENTS</span>
        <ul>
          <li>CloudTrail management events delivered to S3</li>
          <li>Least-privilege read access to the log prefix</li>
          <li>Verified delivery, deduplication, and durable storage</li>
        </ul>
        <span className="ingestion-scope">No credentials, integrations, or setup scripts were added.</span>
      </aside>
    </section>
  )
}
