import { ArrowRight, Circle, Cloud, Database, LockKeyhole, Radio } from 'lucide-react'

const setupStages = [
  { icon: Cloud, title: 'AWS source', detail: 'CloudTrail delivers compressed logs to its required AWS S3 destination.' },
  { icon: Radio, title: 'Analyze events', detail: 'Upload a log file here to validate and score CloudTrail records.' },
  { icon: Database, title: 'Private history', detail: 'Signed-in analyses and event records are saved in Supabase.' },
]

export function LiveIngestionPanel() {
  return (
    <section className="ingestion-panel" id="live-ingestion" aria-labelledby="ingestion-title">
      <div className="ingestion-main">
        <div className="ingestion-header">
          <div className="ingestion-mark" aria-hidden="true"><Radio size={18} /></div>
          <div className="ingestion-title-wrap">
            <div className="ingestion-overline">AWS SOURCE · SUPABASE STORAGE</div>
            <h2 id="ingestion-title">CloudTrail event storage</h2>
            <p>Analyze uploaded trail logs and keep private, per-account event history.</p>
          </div>
          <span className="ingestion-status"><Circle size={7} /> Upload based</span>
        </div>

        <div className="ingestion-stages" aria-label="CloudTrail event storage flow">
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
          <span><strong>Not live-connected.</strong> CloudTrail must still deliver to AWS S3; Supabase is the private event database, not an S3 destination. Use <a href="#events">log upload</a>; signed-in analyses are saved automatically.</span>
        </div>
      </div>
      <aside className="ingestion-side" aria-label="CloudTrail storage requirements">
        <span className="ingestion-side-label">DATA FLOW REQUIREMENTS</span>
        <ul>
          <li>AWS S3 remains the CloudTrail trail destination (typically around five-minute delivery)</li>
          <li>Supabase stores parsed events and model summary</li>
          <li>Row Level Security limits saved data to its signed-in owner</li>
        </ul>
        <span className="ingestion-scope">Direct S3 event delivery and continuous ingestion are not configured in this MVP.</span>
      </aside>
    </section>
  )
}
