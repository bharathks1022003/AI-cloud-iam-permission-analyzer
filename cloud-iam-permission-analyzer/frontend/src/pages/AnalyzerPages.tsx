import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, FileJson, Loader2, ShieldAlert, Sparkles } from 'lucide-react';
import { api, extractErrorMessage } from '../services/api';
import { useAuth } from '../contexts/AuthContext';
import { PolicyFinding, RecommendationItem } from '../types';
import { AlertBanner, EmptyState, LoadingSpinner, Modal, PageHeader, SeverityBadge, StatusBadge } from '../components/ui';

const SAMPLE_POLICY = JSON.stringify(
  {
    Version: '2012-10-17',
    Statement: [
      { Sid: 'OverlyBroadS3AndIAM', Effect: 'Allow', Action: ['s3:*', 'iam:PassRole'], Resource: '*' },
      { Sid: 'ComputeLaunch', Effect: 'Allow', Action: 'lambda:CreateFunction', Resource: '*' },
    ],
  },
  null,
  2,
);

export const PolicyAnalyzerPage: React.FC = () => {
  const [policyName, setPolicyName] = useState('AppDeployerPolicy');
  const [principal, setPrincipal] = useState('arn:aws:iam::123456789012:role/AppDeployer');
  const [policyText, setPolicyText] = useState(SAMPLE_POLICY);
  const [persist, setPersist] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<any>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.post('/analyzer/analyze', {
        policy_name: policyName,
        iam_principal: principal,
        policy_document: policyText,
        persist,
        generate_recommendation: true,
      });
      setResult(res.data);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="IAM Policy Analyzer Engine"
        description="Paste an AWS IAM identity or trust policy JSON for deterministic risk scoring, escalation detection, and OWASP ASI01 screening."
      />
      {error && <AlertBanner type="error" message={error} onClose={() => setError('')} />}

      <div className="grid gap-6 lg:grid-cols-2">
        <form onSubmit={handleAnalyze} className="glass-card space-y-4 rounded-xl p-5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="label-cyber">Policy Name</label>
              <input required className="input-cyber" value={policyName} onChange={(e) => setPolicyName(e.target.value)} />
            </div>
            <div>
              <label className="label-cyber">IAM Principal ARN / Label</label>
              <input required className="input-cyber font-mono text-xs" value={principal} onChange={(e) => setPrincipal(e.target.value)} />
            </div>
          </div>
          <div>
            <label className="label-cyber">IAM Policy Document (JSON)</label>
            <textarea
              rows={13}
              required
              className="input-cyber font-mono text-xs leading-relaxed"
              value={policyText}
              onChange={(e) => setPolicyText(e.target.value)}
            />
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={persist} onChange={(e) => setPersist(e.target.checked)} className="rounded border-slate-600 bg-navy-900" />
            Save findings &amp; least-privilege recommendation to database
          </label>
          <button type="submit" disabled={loading} className="neon-btn flex w-full items-center justify-center gap-2 rounded-xl py-2.5 text-sm font-bold text-navy-950 disabled:opacity-60">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileJson className="h-4 w-4" />}
            Analyze IAM Policy
          </button>
        </form>

        <div className="space-y-4">
          {!result ? (
            <div className="glass-card flex h-full min-h-[340px] flex-col items-center justify-center rounded-xl p-8 text-center">
              <ShieldAlert className="mb-3 h-10 w-10 text-cyber-cyan/70" />
              <h3 className="text-base font-bold text-white">Ready for Static Analysis</h3>
              <p className="mt-1 max-w-sm text-xs text-slate-400">
                Inspects wildcards, dangerous permissions, direct IAM escalation actions, PassRole combinations, trust policy conditions, ForAllValues Null guards, NotAction/NotResource, and prompt-injection payloads.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="glass-card rounded-xl p-5">
                <div className="flex items-center justify-between">
                  <div>
                    <p className="text-xs uppercase tracking-wider text-slate-400">Overall Risk Score</p>
                    <p className="mt-1 text-4xl font-extrabold text-white">{result.overall_risk_score} <span className="text-sm font-normal text-slate-400">/ 100</span></p>
                  </div>
                  <SeverityBadge severity={result.highest_severity} />
                </div>
                <p className="mt-3 text-[11px] leading-relaxed text-slate-400">{result.evaluation_disclaimer}</p>
                {result.ai_input_security?.threat_detected && (
                  <div className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-200">
                    OWASP ASI01 Warning: Untrusted prompt-injection indicators detected and ignored during deterministic scoring.
                  </div>
                )}
              </div>

              <div className="glass-card max-h-96 space-y-2.5 overflow-y-auto rounded-xl p-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">Detected Findings ({result.findings.length})</h3>
                {result.findings.map((f: PolicyFinding) => (
                  <div key={f.rule_code + f.explanation} className="rounded-lg border border-slate-800 bg-navy-950/70 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-white">{f.rule_code}</span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <p className="mt-1 text-slate-300">{f.explanation}</p>
                    <p className="mt-1 text-[11px] text-emerald-300">Remediation: {f.recommended_remediation}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export const PolicyFindingsPage: React.FC = () => {
  const { hasRole } = useAuth();
  const canReview = hasRole('ADMIN', 'SECURITY_ANALYST');
  const [findings, setFindings] = useState<PolicyFinding[]>([]);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<PolicyFinding | null>(null);
  const [reviewStatus, setReviewStatus] = useState('IN_REVIEW');
  const [reviewNotes, setReviewNotes] = useState('');
  const [msg, setMsg] = useState('');

  const load = () => {
    setLoading(true);
    api
      .get('/findings', { params: { severity: severity || undefined, status: status || undefined, search: search || undefined, page_size: 50 } })
      .then((res) => setFindings(res.data.items || []))
      .finally(() => setLoading(false));
  };

  useEffect(load, [severity, status, search]);

  const submitReview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    await api.put(`/findings/${selected.id}/review`, { status: reviewStatus, review_notes: reviewNotes });
    setMsg(`Updated finding status to ${reviewStatus}`);
    setSelected(null);
    load();
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Policy Findings" description="Filter, investigate, and triage deterministic IAM security findings." />
      {msg && <AlertBanner type="success" message={msg} onClose={() => setMsg('')} />}
      <div className="flex flex-wrap gap-3">
        <input className="input-cyber max-w-xs" placeholder="Search policy, principal, rule..." value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="input-cyber w-44" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
          <option value="INFORMATIONAL">INFORMATIONAL</option>
        </select>
        <select className="input-cyber w-44" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All Statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="IN_REVIEW">IN_REVIEW</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
        </select>
      </div>

      {loading ? <LoadingSpinner /> : findings.length === 0 ? (
        <EmptyState icon={<AlertTriangle className="h-6 w-6" />} title="No matching findings" description="Analyze an IAM policy or run an AWS account scan to generate risk findings." />
      ) : (
        <div className="glass-card overflow-x-auto rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Rule / Policy</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {findings.map((f) => (
                <tr key={f.id} className="hover:bg-navy-800/40">
                  <td className="px-4 py-3"><SeverityBadge severity={f.severity} /></td>
                  <td className="px-4 py-3 font-mono font-bold text-white">{f.risk_score}</td>
                  <td className="px-4 py-3">
                    <p className="font-mono font-semibold text-white">{f.rule_code}</p>
                    <p className="text-[11px] text-slate-400">{f.policy_name} · {f.iam_principal}</p>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{f.risk_category.replace(/_/g, ' ')}</td>
                  <td className="px-4 py-3"><StatusBadge status={f.status} /></td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => {
                        setSelected(f);
                        setReviewStatus(f.status);
                        setReviewNotes(f.review_notes || '');
                      }}
                      className="rounded border border-cyber-cyan/30 bg-cyber-cyan/10 px-2.5 py-1 font-semibold text-cyber-cyan hover:bg-cyber-cyan/20"
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.rule_code || 'Finding Detail'} maxWidth="max-w-2xl">
        {selected && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} />
              <StatusBadge status={selected.status} />
              <span className="font-mono text-slate-300">Score: {selected.risk_score}/100</span>
            </div>
            <div>
              <p className="label-cyber">Explanation</p>
              <p className="text-slate-200">{selected.explanation}</p>
            </div>
            <div>
              <p className="label-cyber">Potential Impact</p>
              <p className="text-slate-300">{selected.potential_impact}</p>
            </div>
            <div>
              <p className="label-cyber">Recommended Remediation</p>
              <p className="text-emerald-300">{selected.recommended_remediation}</p>
            </div>
            {canReview && (
              <form onSubmit={submitReview} className="space-y-3 border-t border-slate-800 pt-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label className="label-cyber">Update Status</label>
                    <select className="input-cyber" value={reviewStatus} onChange={(e) => setReviewStatus(e.target.value)}>
                      <option value="OPEN">OPEN</option>
                      <option value="IN_REVIEW">IN_REVIEW</option>
                      <option value="RESOLVED">RESOLVED</option>
                      <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                      <option value="SUPPRESSED">SUPPRESSED</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label className="label-cyber">Review Notes</label>
                  <textarea rows={2} className="input-cyber" value={reviewNotes} onChange={(e) => setReviewNotes(e.target.value)} placeholder="Document justification or remediation ticket..." />
                </div>
                <button type="submit" className="neon-btn rounded-lg px-4 py-2 font-bold text-navy-950">Save Review</button>
              </form>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
};

export const RecommendationsPage: React.FC = () => {
  const { hasRole } = useAuth();
  const canReview = hasRole('ADMIN', 'SECURITY_ANALYST');
  const [items, setItems] = useState<RecommendationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState('');

  const load = () => {
    setLoading(true);
    api.get<RecommendationItem[]>('/recommendations').then((r) => setItems(r.data)).finally(() => setLoading(false));
  };
  useEffect(load, []);

  const review = async (id: string, status: 'APPROVED' | 'REJECTED') => {
    await api.put(`/recommendations/${id}/review`, { review_status: status, review_comment: `Human decision: ${status}` });
    setMsg(`Recommendation marked ${status}. Production IAM policies are never auto-replaced.`);
    load();
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Least-Privilege Recommendations"
        description="Compare original vs proposed narrowed IAM policies. Human approval is required before manual deployment."
      />
      {msg && <AlertBanner type="success" message={msg} onClose={() => setMsg('')} />}
      {loading ? <LoadingSpinner /> : items.length === 0 ? (
        <EmptyState icon={<Sparkles className="h-6 w-6" />} title="No recommendations yet" description="Run the IAM Policy Analyzer to generate least-privilege policy drafts." />
      ) : (
        <div className="space-y-5">
          {items.map((r) => (
            <div key={r.id} className="glass-card rounded-xl p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-base font-bold text-white">{r.policy_name}</h3>
                  <p className="text-xs text-emerald-300">Estimated risk reduction: -{r.risk_reduction_estimate} pts</p>
                </div>
                <StatusBadge status={r.review_status} />
              </div>
              <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-slate-300">
                {r.changes_explanation.map((c, idx) => <li key={idx}>{c}</li>)}
              </ul>
              <div className="mt-4 grid gap-4 lg:grid-cols-2">
                <div>
                  <p className="label-cyber">Original Policy</p>
                  <pre className="max-h-60 overflow-auto rounded-lg border border-rose-500/20 bg-navy-950 p-3 font-mono text-[11px] text-rose-200">
                    {JSON.stringify(r.original_policy, null, 2)}
                  </pre>
                </div>
                <div>
                  <p className="label-cyber">Recommended Policy (Draft)</p>
                  <pre className="max-h-60 overflow-auto rounded-lg border border-emerald-500/20 bg-navy-950 p-3 font-mono text-[11px] text-emerald-200">
                    {JSON.stringify(r.recommended_policy, null, 2)}
                  </pre>
                </div>
              </div>
              <p className="mt-3 rounded border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                {String(r.validation_results?.notice || 'Manual AWS IAM Access Analyzer validate-policy review required before attachment.')}
              </p>
              {canReview && r.review_status === 'PENDING_REVIEW' && (
                <div className="mt-4 flex gap-2.5">
                  <button onClick={() => review(r.id, 'APPROVED')} className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/25">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Approve Draft
                  </button>
                  <button onClick={() => review(r.id, 'REJECTED')} className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-500/25">
                    Reject Draft
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
