import type { Metadata } from 'next'
import { AuthForm } from '@/components/auth-form'

export const metadata: Metadata = {
  title: 'Sign in | CloudTrail Anomaly Monitor',
  description: 'Sign in to save and review your private CloudTrail analysis history.',
}

export default function LoginPage() {
  return <AuthForm />
}
