import { CloudtrailDashboard } from '@/components/cloudtrail-dashboard'
import { analyzeCloudTrail } from '@/lib/cloudtrail-analysis'
import { demoRecords } from '@/lib/demo-data'

export default function Page() {
  const initialAnalysis = analyzeCloudTrail(demoRecords)
  return <CloudtrailDashboard initialAnalysis={initialAnalysis} />
}
