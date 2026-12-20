import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckSquare,
  Cloud,
  FileJson,
  KeyRound,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useAuth } from '../contexts/AuthContext';
import { api, extractErrorMessage } from '../services/api';
import { DashboardSummary } from '../types';
import { AlertBanner, KpiCard, LoadingSpinner, PageHeader, StatusBadge } from '../components/ui';
import { SecurityGlobe } from '../three/SecurityGlobe';

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#f43f5e',
  HIGH: '#f97316',
  MEDIUM: '#f59e0b',
  LOW: '#38bdf8',
  INFORMATIONAL: '#64748b',
};

function useDashboardData() {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .get<DashboardSummary>('/dashboard/summary')
      .then((res) => setData(res.data))
      .catch((err) => setError(extractErrorMessage(err)))
      .finally(() => setLoading(false));
  }, []);

  return { data, error, loading };
}

export const AdminDashboard: React.FC = () => {
  const { data, error, loading } = useDashboardData();
  if (loading) return <LoadingSpinner />;
  if (error || !data) return <AlertBanner type="error" message={error || 'Unable to load dashboard.'} />;

  const k = data.kpis;
  return (
    <div className="space-y-6">
      <PageHeader
        title="Admin Security Command Center"
        description="Real-time multi-account AWS IAM posture, findings telemetry, and access governance."
        actions={
          <>
            <Link to="/aws-accounts" className="rounded-lg border border-slate-700 bg-navy-850 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-cyber-cyan/40">
              Manage AWS Accounts
            </Link>
            <Link to="/analyzer" className="neon-btn inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
              <FileJson className="h-3.5 w-3.5" /> Analyze Policy
            </Link>
          </>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard title="Connected Accounts" value={`${k.connected_accounts} / ${k.total_accounts}`} subtitle="Cross-account STS roles" icon={<Cloud className="h-5 w-5" />} accent="cyan" />
        <KpiCard title="Critical / High Findings" value={`${k.critical_findings} / ${k.high_findings}`} subtitle={`${k.open_findings} open total`} icon={<AlertTriangle className="h-5 w-5" />} accent="rose" />
        <KpiCard title="IAM Principals" value={k.iam_users + k.iam_roles} subtitle={`${k.iam_users} users · ${k.iam_roles} roles`} icon={<KeyRound className="h-5 w-5" />} accent="purple" />
        <KpiCard title="Pending Approvals" value={k.pending_access_requests} subtitle={`${k.app_users} app users · ${k.employees} employees`} icon={<CheckSquare className="h-5 w-5" />} accent="amber" />
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="glass-card rounded-xl p-5 lg:col-span-2">
          <h3 className="mb-4 text-sm font-bold text-white">Findings Distribution by Severity</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.severity_distribution}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0b1430', borderColor: '#1e3a5f', borderRadius: 10 }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {data.severity_distribution.map((entry) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name] || '#00f0ff'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-card flex flex-col items-center justify-between rounded-xl p-5">
          <div className="w-full">
            <h3 className="text-sm font-bold text-white">Global Cloud Posture</h3>
            <p className="text-xs text-slate-400">Average Risk Score: <span className="font-bold text-cyber-cyan">{k.average_risk_score} / 100</span></p>
          </div>
          <div className="h-52 w-52">
            <SecurityGlobe />
          </div>
          <Link to="/findings" className="inline-flex items-center gap-1 text-xs font-semibold text-cyber-cyan hover:underline">
            Inspect all findings <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <div className="glass-card rounded-xl p-5">
          <h3 className="mb-3 text-sm font-bold text-white">Connected AWS Accounts</h3>
          {data.accounts_overview.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">No AWS accounts registered yet. Connect one to begin scanning.</p>
          ) : (
            <div className="space-y-2.5">
              {data.accounts_overview.map((a) => (
                <div key={a.id} className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-navy-900/60 px-3.5 py-2.5 text-xs">
                  <div>
                    <p className="font-semibold text-white">{a.account_name}</p>
                    <p className="font-mono text-slate-400">{a.aws_account_id} · {a.region}</p>
                  </div>
                  <StatusBadge status={a.connection_status} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="glass-card rounded-xl p-5">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-bold text-white">Recent Audit Activity</h3>
            <Link to="/audit-logs" className="text-xs text-cyber-cyan hover:underline">View all</Link>
          </div>
          {data.recent_audit.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">No audit events recorded yet.</p>
          ) : (
            <div className="space-y-2">
              {data.recent_audit.map((evt) => (
                <div key={evt.id} className="flex items-center justify-between rounded-lg border border-slate-800/70 bg-navy-900/60 px-3 py-2 text-xs">
                  <div>
                    <p className="font-semibold text-slate-200">{evt.action}</p>
                    <p className="text-slate-500">{evt.actor_email || 'system'} · {evt.resource_type}</p>
                  </div>
                  <span className={evt.outcome === 'SUCCESS' ? 'text-emerald-400' : 'text-rose-400'}>{evt.outcome}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export const SecurityAnalystDashboard: React.FC = () => {
  const { data, error, loading } = useDashboardData();
  if (loading) return <LoadingSpinner />;
  if (error || !data) return <AlertBanner type="error" message={error || 'Unable to load analyst dashboard.'} />;
  const k = data.kpis;
  const COLORS = ['#00f0ff', '#8b5cf6', '#f43f5e', '#f59e0b', '#10b981', '#38bdf8'];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Analyst Workbench"
        description="Deep visibility into IAM policy risk categories, escalations, and least-privilege reviews."
        actions={
          <Link to="/analyzer" className="neon-btn inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
            <FileJson className="h-3.5 w-3.5" /> Open Analyzer
          </Link>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard title="Policies Analyzed" value={k.policies_analyzed} icon={<Activity className="h-5 w-5" />} accent="cyan" />
        <KpiCard title="Open Findings" value={k.open_findings} subtitle={`${k.critical_findings} critical`} icon={<AlertTriangle className="h-5 w-5" />} accent="rose" />
        <KpiCard title="Average Risk Score" value={k.average_risk_score} subtitle="Deterministic 0-100 scale" icon={<ShieldCheck className="h-5 w-5" />} accent="purple" />
        <KpiCard title="Pending Drafts" value={k.pending_recommendations} subtitle="Least-privilege reviews" icon={<Sparkles className="h-5 w-5" />} accent="emerald" />
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <div className="glass-card rounded-xl p-5">
          <h3 className="mb-4 text-sm font-bold text-white">Risk Categories Breakdown</h3>
          {data.category_distribution.length === 0 ? (
            <p className="py-12 text-center text-xs text-slate-500">Analyze an IAM policy or run an AWS scan to populate categories.</p>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={data.category_distribution} dataKey="count" nameKey="category" innerRadius={52} outerRadius={86} paddingAngle={3}>
                    {data.category_distribution.map((entry, idx) => (
                      <Cell key={entry.category} fill={COLORS[idx % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0b1430', borderColor: '#1e3a5f', borderRadius: 10 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="glass-card rounded-xl p-5">
          <h3 className="mb-3 text-sm font-bold text-white">Recent Scan Executions</h3>
          {data.recent_scans.length === 0 ? (
            <p className="py-12 text-center text-xs text-slate-500">No AWS IAM scans executed yet.</p>
          ) : (
            <div className="space-y-2.5">
              {data.recent_scans.map((s) => (
                <div key={s.id} className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-navy-900/60 px-3.5 py-2.5 text-xs">
                  <div>
                    <p className="font-semibold text-white">{s.policies_scanned} policies · {s.findings_created} findings</p>
                    <p className="text-slate-400">Risk score: {s.overall_risk_score} · {new Date(s.created_at).toLocaleString()}</p>
                  </div>
                  <StatusBadge status={s.status} />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export const EmployeeDashboard: React.FC = () => {
  const { user } = useAuth();
  const { data, error, loading } = useDashboardData();
  if (loading) return <LoadingSpinner />;
  if (error || !data) return <AlertBanner type="error" message={error || 'Unable to load dashboard.'} />;

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Welcome, ${user?.full_name || 'Employee'}`}
        description="View your assigned application roles, security status, and access request history."
        actions={
          <Link to="/access-requests" className="neon-btn inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
            <CheckSquare className="h-3.5 w-3.5" /> Request Access
          </Link>
        }
      />

      <div className="grid gap-4 sm:grid-cols-3">
        <KpiCard title="Assigned App Roles" value={user?.roles.length || 0} subtitle={user?.roles.join(', ') || 'None'} icon={<Users className="h-5 w-5" />} accent="cyan" />
        <KpiCard title="My Access Requests" value={data.kpis.my_access_requests} subtitle="Submitted via governance workflow" icon={<CheckSquare className="h-5 w-5" />} accent="purple" />
        <KpiCard title="MFA Protection" value={user?.mfa_enabled ? 'ENABLED' : 'OFF'} subtitle={user?.mfa_enabled ? 'TOTP active' : 'Recommended: enable in Profile'} icon={<ShieldCheck className="h-5 w-5" />} accent={user?.mfa_enabled ? 'emerald' : 'amber'} />
      </div>

      <div className="glass-card rounded-xl p-6">
        <h3 className="text-sm font-bold text-white">Application RBAC vs AWS IAM Roles</h3>
        <p className="mt-2 text-sm text-slate-400">
          Your assigned roles above govern permissions inside this Cloud IAM Permission Analyzer platform only. They do not grant direct AWS console or API access. Cloud access requires an approved AWS IAM Identity Center permission set provisioned through the separate approval workflow.
        </p>
        <div className="mt-4 flex flex-wrap gap-3">
          <Link to="/access-requests" className="rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/10 px-4 py-2 text-xs font-semibold text-cyber-cyan hover:bg-cyber-cyan/20">
            Submit New Access Request
          </Link>
          <Link to="/profile" className="rounded-lg border border-slate-700 bg-navy-850 px-4 py-2 text-xs font-semibold text-slate-200 hover:border-slate-500">
            Manage MFA &amp; Sessions
          </Link>
        </div>
      </div>
    </div>
  );
};
