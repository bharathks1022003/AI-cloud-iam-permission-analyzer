import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { KeyRound, Loader2, Lock, Shield } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { api, extractErrorMessage } from '../services/api';
import { AlertBanner } from '../components/ui';
import { SecurityGlobe } from '../three/SecurityGlobe';

const AuthShell: React.FC<{ title: string; subtitle: string; children: React.ReactNode }> = ({
  title,
  subtitle,
  children,
}) => (
  <div className="cyber-grid-bg flex min-h-screen items-center justify-center p-4">
    <div className="grid w-full max-w-5xl overflow-hidden rounded-3xl border border-cyber-cyan/20 bg-navy-900/85 shadow-2xl backdrop-blur-xl lg:grid-cols-2">
      <div className="hidden flex-col justify-between border-r border-slate-800/80 bg-navy-950/70 p-8 lg:flex">
        <Link to="/" className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyber-cyan to-cyber-purple shadow-glowCyan">
            <Shield className="h-5 w-5 text-navy-950" />
          </div>
          <span className="text-base font-extrabold text-white">Cloud IAM Analyzer</span>
        </Link>
        <div className="mx-auto h-64 w-64">
          <SecurityGlobe />
        </div>
        <div className="space-y-1 text-xs text-slate-400">
          <p className="font-semibold text-cyber-cyan">Zero-Trust Identity Protection</p>
          <p>Argon2id hashing &middot; Refresh-token rotation &middot; TOTP MFA &middot; Tamper-evident audit logs.</p>
        </div>
      </div>
      <div className="p-6 sm:p-10">
        <div className="mb-6">
          <h1 className="text-2xl font-bold text-white">{title}</h1>
          <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
        </div>
        {children}
      </div>
    </div>
  </div>
);

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [showMfa, setShowMfa] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const user = await login(email, password, showMfa ? totpCode : undefined);
      if (user.roles.includes('ADMIN')) navigate('/dashboard');
      else if (user.roles.includes('SECURITY_ANALYST') || user.roles.includes('AUDITOR')) navigate('/analyst-dashboard');
      else navigate('/employee-dashboard');
    } catch (err) {
      const msg = extractErrorMessage(err);
      if (msg.toLowerCase().includes('mfa')) setShowMfa(true);
      setError(msg);
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthShell title="Sign in to Console" subtitle="Access your organization's cloud IAM security workspace.">
      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="label-cyber" htmlFor="login-email">Work Email</label>
          <input id="login-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="input-cyber" placeholder="you@company.com" />
        </div>
        <div>
          <label className="label-cyber" htmlFor="login-password">Password</label>
          <input id="login-password" type="password" required value={password} onChange={(e) => setPassword(e.target.value)} className="input-cyber" placeholder="Enter your password" />
        </div>
        {showMfa && (
          <div>
            <label className="label-cyber" htmlFor="login-totp">Authenticator Code (TOTP)</label>
            <input id="login-totp" type="text" maxLength={6} value={totpCode} onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))} className="input-cyber font-mono tracking-widest" placeholder="000000" />
          </div>
        )}
        <div className="flex items-center justify-between text-xs">
          <button type="button" onClick={() => setShowMfa((v) => !v)} className="text-slate-400 hover:text-cyber-cyan">
            {showMfa ? 'Hide MFA input' : 'Have an MFA code?'}
          </button>
          <Link to="/forgot-password" className="text-cyber-cyan hover:underline">Forgot password?</Link>
        </div>
        <button type="submit" disabled={loading} className="neon-btn flex w-full items-center justify-center gap-2 rounded-xl py-2.5 text-sm font-bold text-navy-950 disabled:opacity-60">
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
          Sign In
        </button>
      </form>
      <p className="mt-6 text-center text-sm text-slate-400">
        New organization? <Link to="/register" className="font-semibold text-cyber-cyan hover:underline">Create an account</Link>
      </p>
    </AuthShell>
  );
};

export const RegisterPage: React.FC = () => {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [fullName, setFullName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const user = await register({
        full_name: fullName,
        organization_name: orgName || undefined,
        email,
        password,
      });
      navigate(user.roles.includes('ADMIN') ? '/dashboard' : '/employee-dashboard');
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthShell title="Create Workspace" subtitle="The first user in a new organization is granted ADMIN access.">
      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="label-cyber" htmlFor="reg-name">Full Name</label>
          <input id="reg-name" type="text" required value={fullName} onChange={(e) => setFullName(e.target.value)} className="input-cyber" placeholder="Priya Sharma" />
        </div>
        <div>
          <label className="label-cyber" htmlFor="reg-org">Organization Name (optional)</label>
          <input id="reg-org" type="text" value={orgName} onChange={(e) => setOrgName(e.target.value)} className="input-cyber" placeholder="Acme Cloud Security" />
        </div>
        <div>
          <label className="label-cyber" htmlFor="reg-email">Work Email</label>
          <input id="reg-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="input-cyber" placeholder="security@company.com" />
        </div>
        <div>
          <label className="label-cyber" htmlFor="reg-password">Strong Password</label>
          <input id="reg-password" type="password" required value={password} onChange={(e) => setPassword(e.target.value)} className="input-cyber" placeholder="Min 12 chars, upper/lower/digit/symbol" />
        </div>
        <button type="submit" disabled={loading} className="neon-btn flex w-full items-center justify-center gap-2 rounded-xl py-2.5 text-sm font-bold text-navy-950 disabled:opacity-60">
          {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
          Create Account
        </button>
      </form>
      <p className="mt-6 text-center text-sm text-slate-400">
        Already registered? <Link to="/login" className="font-semibold text-cyber-cyan hover:underline">Sign in</Link>
      </p>
    </AuthShell>
  );
};

export const ForgotPasswordPage: React.FC = () => {
  const [email, setEmail] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setMessage('');
    setLoading(true);
    try {
      const res = await api.post('/auth/forgot-password', { email });
      setMessage(res.data.message);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthShell title="Reset Password" subtitle="Request a time-limited password reset link.">
      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}
      {message && <AlertBanner type="success" message={message} />}
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="label-cyber" htmlFor="fp-email">Account Email</label>
          <input id="fp-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className="input-cyber" placeholder="you@company.com" />
        </div>
        <button type="submit" disabled={loading} className="neon-btn flex w-full items-center justify-center gap-2 rounded-xl py-2.5 text-sm font-bold text-navy-950 disabled:opacity-60">
          {loading && <Loader2 className="h-4 w-4 animate-spin" />}
          Request Reset Instructions
        </button>
      </form>
      <p className="mt-6 text-center text-sm text-slate-400">
        Remembered your password? <Link to="/login" className="font-semibold text-cyber-cyan hover:underline">Back to Sign In</Link>
      </p>
    </AuthShell>
  );
};
