'use client'

import { useState, type FormEvent } from 'react'
import { useRouter } from 'next/navigation'
import { createClient } from '@/lib/supabase/client'

function authMessage(error: { code?: string; message?: string }) {
  const code = error.code?.toLowerCase() ?? ''
  const message = error.message?.toLowerCase() ?? ''

  if (code.includes('invalid_credentials') || message.includes('invalid login credentials')) return 'Invalid email or password.'
  if (code.includes('email_not_confirmed') || message.includes('email not confirmed')) return 'Confirm your email using the link we sent, then sign in.'
  if (code.includes('weak_password') || message.includes('password should be')) return 'Choose a stronger password and try again.'
  if (code.includes('rate_limit') || message.includes('rate limit') || message.includes('too many requests')) return 'Too many attempts. Wait a little and try again.'
  return 'We could not complete that request. Please try again.'
}

export function AuthForm() {
  const router = useRouter()
  const [mode, setMode] = useState<'sign-in' | 'sign-up'>('sign-in')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [notice, setNotice] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setNotice('')
    if (mode === 'sign-up' && password.length < 8) {
      setNotice('Use a password with at least 8 characters.')
      return
    }

    setIsSubmitting(true)
    try {
      const supabase = createClient()
      if (mode === 'sign-in') {
        const { error } = await supabase.auth.signInWithPassword({ email: email.trim(), password })
        if (error) {
          setNotice(authMessage(error))
          return
        }
        router.replace('/')
        router.refresh()
        return
      }

      const redirectTo = process.env.NEXT_PUBLIC_DEV_SUPABASE_REDIRECT_URL
        ?? `${window.location.origin}/auth/callback`
      const { data, error } = await supabase.auth.signUp({
        email: email.trim(),
        password,
        options: { emailRedirectTo: redirectTo },
      })
      if (error) {
        setNotice(authMessage(error))
        return
      }
      if (data.session) {
        router.replace('/')
        router.refresh()
      } else {
        setNotice('Check your inbox for a confirmation link before signing in.')
      }
    } catch {
      setNotice('Authentication is temporarily unavailable. Please try again.')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <main className="auth-page">
      <section className="auth-card" aria-labelledby="auth-title">
        <a className="auth-brand" href="/" aria-label="CloudTrail Monitor home">cloudtrail <span>THREAT MONITOR</span></a>
        <div className="auth-eyebrow">SECURE WORKSPACE</div>
        <h1 id="auth-title">{mode === 'sign-in' ? 'Sign in to your workspace' : 'Create your analyst account'}</h1>
        <p className="auth-intro">Save CloudTrail analyses to your private Supabase workspace.</p>

        {notice && <p className="auth-notice" role="status">{notice}</p>}
        <form className="auth-form" onSubmit={submit}>
          <label htmlFor="auth-email">Email</label>
          <input id="auth-email" type="email" name="email" autoComplete="email" required maxLength={254} value={email} onChange={(event) => setEmail(event.target.value)} />
          <label htmlFor="auth-password">Password</label>
          <input id="auth-password" type="password" name="password" autoComplete={mode === 'sign-in' ? 'current-password' : 'new-password'} required minLength={mode === 'sign-up' ? 8 : undefined} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} />
          <button className="button button-primary auth-submit" type="submit" disabled={isSubmitting}>
            {isSubmitting ? 'Please wait…' : mode === 'sign-in' ? 'Sign in' : 'Create account'}
          </button>
        </form>
        <p className="auth-switch">
          {mode === 'sign-in' ? 'New to this workspace?' : 'Already have an account?'}{' '}
          <button type="button" onClick={() => { setMode(mode === 'sign-in' ? 'sign-up' : 'sign-in'); setNotice('') }}>
            {mode === 'sign-in' ? 'Create an account' : 'Sign in'}
          </button>
        </p>
        <a className="auth-back" href="/">Return to threat overview</a>
      </section>
    </main>
  )
}
