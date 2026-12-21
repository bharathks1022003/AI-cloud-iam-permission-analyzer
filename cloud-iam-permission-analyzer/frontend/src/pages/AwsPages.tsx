import React, { useCallback, useEffect, useState } from 'react';
import { Cloud, KeyRound, Play, Plus, RefreshCw, ShieldCheck, Trash2, Users } from 'lucide-react';
import { api, extractErrorMessage } from '../services/api';
import { useAuth } from '../contexts/AuthContext';
import { AWSAccount } from '../types';
import { AlertBanner, EmptyState, LoadingSpinner, Modal, PageHeader, StatusBadge } from '../components/ui';

export const AwsAccountsPage: React.FC = () => {
  const { hasRole } = useAuth();
  const isAdmin = hasRole('ADMIN');
  const canScan = hasRole('ADMIN', 'SECURITY_ANALYST');
  const [accounts, setAccounts] = useState<AWSAccount[]>([]);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<{ type: 'success' | 'error' | 'info'; message: string } | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [connOpen, setConnOpen] = useState<AWSAccount | null>(null);
  const [tplOpen, setTplOpen] = useState(false);
  const [templates, setTemplates] = useState<{ scanner_policy_json: object; trust_policy_json: object; notes: string[] } | null>(null);
  const [form, setForm] = useState({ account_name: '', aws_account_id: '', region: 'us-east-1', environment: 'PRODUCTION', description: '', role_arn: '' });
  const [connForm, setConnForm] = useState({ role_arn: '', external_id: '', session_duration_seconds: 900 });

  const load = () => {
    setLoading(true);
    api
      .get<AWSAccount[]>('/aws/accounts')
      .then((res) => setAccounts(res.data))
      .catch((err) => setNotice({ type: 'error', message: extractErrorMessage(err) }))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const createAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    const roleArn = form.role_arn.trim();
    if (roleArn && !/^arn:(aws|aws-cn|aws-us-gov):iam::\d{12}:role\/[A-Za-z0-9+=,.@_/\\-]+$/.test(roleArn)) {
      setNotice({ type: 'error', message: 'Enter a valid IAM role ARN. User ARNs ending in :user/<name> cannot be used for this connection.' });
      return;
    }
    try {
      const { role_arn: _roleArn, ...accountForm } = form;
      const res = await api.post('/aws/accounts', accountForm);
      const createdAccount: AWSAccount = {
        ...res.data,
        role_arn: roleArn || `arn:aws:iam::${res.data.aws_account_id}:role/CloudIAMAnalyzerReadOnlyRole`,
        last_successful_scan_at: null,
        last_verified_at: null,
        last_error: null,
      };
      setAddOpen(false);
      setForm({ account_name: '', aws_account_id: '', region: 'us-east-1', environment: 'PRODUCTION', description: '', role_arn: '' });
      setConnForm({ role_arn: createdAccount.role_arn || '', external_id: '', session_duration_seconds: 900 });
      setConnOpen(createdAccount);
      setNotice({ type: 'success', message: 'AWS account registered. Confirm the role ARN and enter the External ID.' });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const configureConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!connOpen) return;
    try {
      await api.post('/aws/connections', {
        account_id: connOpen.id,
        role_arn: connForm.role_arn,
        external_id: connForm.external_id,
        session_duration_seconds: Number(connForm.session_duration_seconds),
      });
      setConnOpen(null);
      setNotice({ type: 'success', message: 'Cross-account IAM role configured securely.' });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const verify = async (accountId: string) => {
    try {
      const res = await api.post(`/aws/connections/${accountId}/verify`);
      if (res.data.verified) {
        setNotice({ type: 'success', message: `Verified STS AssumeRole for ${res.data.arn}` });
      } else {
        setNotice({ type: 'error', message: res.data.error || 'Connection verification failed.' });
      }
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const runScan = async (accountId: string, options: { silent?: boolean; refresh?: boolean } = {}) => {
    const { silent = false, refresh = true } = options;
    if (!silent) setNotice({ type: 'info', message: 'Running read-only AWS IAM scan via STS AssumeRole...' });
    try {
      const res = await api.post('/aws/scans', { account_id: accountId });
      if (!silent && res.data.status === 'COMPLETED') {
        const removedUsers = res.data.stale_iam_users_removed || 0;
        setNotice({
          type: 'success',
          message: `Scan completed: ${res.data.policies_scanned} policies analyzed, ${res.data.findings_created} new findings${removedUsers ? `, ${removedUsers} deleted IAM user${removedUsers === 1 ? '' : 's'} removed from inventory` : ''}.`,
        });
      } else if (!silent) {
        setNotice({ type: 'error', message: res.data.error_message || 'Scan failed.' });
      }
      if (refresh) load();
      return res.data;
    } catch (err) {
      if (!silent) setNotice({ type: 'error', message: extractErrorMessage(err) });
      return null;
    }
  };

  useEffect(() => {
    const handleScanComplete = () => load();
    window.addEventListener('ciam:aws-scan-complete', handleScanComplete);
    return () => window.removeEventListener('ciam:aws-scan-complete', handleScanComplete);
  }, []);

  const remove = async (accountId: string) => {
    try {
      await api.delete(`/aws/accounts/${accountId}`);
      setNotice({ type: 'success', message: 'AWS account disconnected and removed.' });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const openTemplates = async () => {
    try {
      const res = await api.get('/aws/connections/templates');
      setTemplates(res.data);
      setTplOpen(true);
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="AWS Account Management"
        description="Connect authorized AWS accounts via read-only cross-account IAM roles and STS External ID. Opening the dashboard automatically scans connected accounts."
        actions={
          <>
            <button onClick={openTemplates} className="rounded-lg border border-slate-700 bg-navy-850 px-3.5 py-2 text-xs font-semibold text-slate-200 hover:border-cyber-cyan/40">
              View Scanner Policy
            </button>
            {isAdmin && (
              <button onClick={() => setAddOpen(true)} className="neon-btn inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
                <Plus className="h-4 w-4" /> Connect Account
              </button>
            )}
          </>
        }
      />

      {notice && <AlertBanner type={notice.type} message={notice.message} onClose={() => setNotice(null)} />}

      {loading ? (
        <LoadingSpinner />
      ) : accounts.length === 0 ? (
        <EmptyState
          icon={<Cloud className="h-6 w-6" />}
          title="No AWS accounts connected"
          description="Register an authorized AWS account ID and configure a read-only cross-account IAM Role ARN with External ID."
          action={
            isAdmin && (
              <button onClick={() => setAddOpen(true)} className="neon-btn rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
                Register First Account
              </button>
            )
          }
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {accounts.map((a) => (
            <div key={a.id} className="glass-card glass-card-hover rounded-xl p-5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-base font-bold text-white">{a.account_name}</h3>
                  <p className="font-mono text-xs text-slate-400">{a.aws_account_id} · {a.region} · {a.environment}</p>
                </div>
                <StatusBadge status={a.connection_status} />
              </div>
              {a.role_arn && <p className="mt-3 truncate font-mono text-[11px] text-cyber-cyan/90">{a.role_arn}</p>}
              {a.last_error && <p className="mt-2 rounded bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">{a.last_error}</p>}
              <p className="mt-2 text-[11px] text-slate-500">
                Last scan: {a.last_successful_scan_at ? new Date(a.last_successful_scan_at).toLocaleString() : 'Never'}
              </p>
              <div className="mt-4 flex flex-wrap gap-2">
                {isAdmin && (
                  <button
                    onClick={() => {
                      setConnOpen(a);
                      setConnForm({ role_arn: a.role_arn || `arn:aws:iam::${a.aws_account_id}:role/CloudIAMAnalyzerReadOnlyRole`, external_id: '', session_duration_seconds: 900 });
                    }}
                    className="rounded-lg border border-slate-700 bg-navy-850 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-cyber-cyan/40"
                  >
                    Configure Role
                  </button>
                )}
                {canScan && a.role_arn && (
                  <>
                    <button onClick={() => verify(a.id)} className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20">
                      <RefreshCw className="h-3 w-3" /> Verify STS
                    </button>
                    <button onClick={() => runScan(a.id)} className="inline-flex items-center gap-1 rounded-lg border border-cyber-cyan/30 bg-cyber-cyan/10 px-3 py-1.5 text-xs font-semibold text-cyber-cyan hover:bg-cyber-cyan/20">
                      <Play className="h-3 w-3" /> Scan IAM
                    </button>
                  </>
                )}
                {isAdmin && (
                  <button onClick={() => remove(a.id)} className="ml-auto rounded-lg p-1.5 text-rose-400 hover:bg-rose-500/10" aria-label="Delete account">
                    <Trash2 className="h-4 w-4" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal open={addOpen} onClose={() => setAddOpen(false)} title="Register AWS Account">
        <form onSubmit={createAccount} className="space-y-3.5">
          <div>
            <label className="label-cyber">Account Name</label>
            <input required className="input-cyber" value={form.account_name} onChange={(e) => setForm({ ...form, account_name: e.target.value })} placeholder="Production Workloads" />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label-cyber">AWS Account ID (12 digits)</label>
              <input required pattern="\d{12}" maxLength={12} className="input-cyber font-mono" value={form.aws_account_id} onChange={(e) => setForm({ ...form, aws_account_id: e.target.value.replace(/\D/g, '') })} placeholder="123456789012" />
            </div>
            <div>
              <label className="label-cyber">Primary Region</label>
              <input required className="input-cyber font-mono" value={form.region} onChange={(e) => setForm({ ...form, region: e.target.value })} />
            </div>
          </div>
          <div>
            <label className="label-cyber">Environment</label>
            <select className="input-cyber" value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })}>
              <option value="PRODUCTION">PRODUCTION</option>
              <option value="STAGING">STAGING</option>
              <option value="DEVELOPMENT">DEVELOPMENT</option>
              <option value="SANDBOX">SANDBOX</option>
              <option value="SECURITY">SECURITY</option>
            </select>
          </div>
          <div>
            <label className="label-cyber">Read-Only Role ARN (optional)</label>
            <input
              className="input-cyber font-mono text-xs"
              value={form.role_arn}
              onChange={(e) => setForm({ ...form, role_arn: e.target.value })}
              placeholder="arn:aws:iam::123456789012:role/CloudIAMAnalyzerReadOnlyRole"
            />
            <p className="mt-1 text-[11px] text-slate-500">Enter an IAM role ARN, not a user ARN. You will enter the External ID in the next step.</p>
          </div>
          <button type="submit" className="neon-btn w-full rounded-xl py-2.5 text-sm font-bold text-navy-950">Register Account</button>
        </form>
      </Modal>

      <Modal open={!!connOpen} onClose={() => setConnOpen(null)} title={`Configure Cross-Account Role (${connOpen?.aws_account_id || ''})`}>
        <form onSubmit={configureConnection} className="space-y-3.5">
          <div>
            <label className="label-cyber">Read-Only Role ARN</label>
            <input required className="input-cyber font-mono text-xs" value={connForm.role_arn} onChange={(e) => setConnForm({ ...connForm, role_arn: e.target.value })} />
          </div>
          <div>
            <label className="label-cyber">External ID (min 16 chars, encrypted at rest)</label>
            <input required minLength={16} className="input-cyber font-mono text-xs" value={connForm.external_id} onChange={(e) => setConnForm({ ...connForm, external_id: e.target.value })} placeholder="Generate unique CSPRNG string" />
          </div>
          <div>
            <label className="label-cyber">STS Session Duration (seconds)</label>
            <input type="number" min={900} max={3600} className="input-cyber" value={connForm.session_duration_seconds} onChange={(e) => setConnForm({ ...connForm, session_duration_seconds: Number(e.target.value) })} />
          </div>
          <button type="submit" className="neon-btn w-full rounded-xl py-2.5 text-sm font-bold text-navy-950">Save Encrypted Connection</button>
        </form>
      </Modal>

      <Modal open={tplOpen} onClose={() => setTplOpen(false)} title="Least-Privilege Scanner IAM Policy & Trust Policy" maxWidth="max-w-3xl">
        {templates && (
          <div className="space-y-4 text-xs">
            <ul className="list-disc space-y-1 pl-4 text-slate-300">
              {templates.notes.map((n) => <li key={n}>{n}</li>)}
            </ul>
            <div>
              <p className="label-cyber">Scanner Permissions Policy (Read-Only)</p>
              <pre className="max-h-60 overflow-auto rounded-lg border border-slate-800 bg-navy-950 p-3 font-mono text-[11px] text-cyan-200">
                {JSON.stringify(templates.scanner_policy_json, null, 2)}
              </pre>
            </div>
            <div>
              <p className="label-cyber">Cross-Account Trust Policy (With External ID)</p>
              <pre className="max-h-52 overflow-auto rounded-lg border border-slate-800 bg-navy-950 p-3 font-mono text-[11px] text-purple-200">
                {JSON.stringify(templates.trust_policy_json, null, 2)}
              </pre>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};

export const IamUsersPage: React.FC = () => {
  const [users, setUsers] = useState<Array<{ id: string; user_name: string; arn: string; mfa_enabled: boolean; access_key_count: number; has_console_access: boolean; groups: string[]; attached_policies: Array<{ policy_name: string }> }>>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');

  const loadUsers = useCallback(() => {
    setLoading(true);
    api.get('/iam/users', { params: search ? { search } : undefined }).then((r) => setUsers(r.data)).finally(() => setLoading(false));
  }, [search]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  useEffect(() => {
    const handleScanComplete = () => void loadUsers();
    window.addEventListener('ciam:aws-scan-complete', handleScanComplete);
    return () => window.removeEventListener('ciam:aws-scan-complete', handleScanComplete);
  }, [loadUsers]);

  return (
    <div className="space-y-5">
      <PageHeader title="AWS IAM Users Inventory" description="Discovered IAM users, MFA coverage, active access keys, and attached policies." />
      <input className="input-cyber max-w-xs" placeholder="Filter by username..." value={search} onChange={(e) => setSearch(e.target.value)} />
      {loading ? <LoadingSpinner /> : users.length === 0 ? (
        <EmptyState icon={<Users className="h-6 w-6" />} title="No IAM users discovered" description="Run a read-only AWS account scan to inventory IAM users, MFA devices, and access keys." />
      ) : (
        <div className="glass-card overflow-x-auto rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">User Name</th>
                <th className="px-4 py-3">MFA</th>
                <th className="px-4 py-3">Console</th>
                <th className="px-4 py-3">Access Keys</th>
                <th className="px-4 py-3">Groups</th>
                <th className="px-4 py-3">Attached Policies</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-navy-800/40">
                  <td className="px-4 py-3">
                    <p className="font-semibold text-white">{u.user_name}</p>
                    <p className="font-mono text-[10px] text-slate-500">{u.arn}</p>
                  </td>
                  <td className="px-4 py-3"><StatusBadge status={u.mfa_enabled ? 'ACTIVE' : 'ERROR'} /></td>
                  <td className="px-4 py-3 text-slate-300">{u.has_console_access ? 'Yes' : 'No'}</td>
                  <td className="px-4 py-3 font-mono text-slate-200">{u.access_key_count}</td>
                  <td className="px-4 py-3 text-slate-300">{u.groups.join(', ') || '-'}</td>
                  <td className="px-4 py-3 text-slate-300">{u.attached_policies.map((p) => p.policy_name).join(', ') || 'None'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export const IamRolesPage: React.FC = () => {
  const [roles, setRoles] = useState<Array<{ id: string; role_name: string; arn: string; max_session_duration: number; is_service_linked: boolean; trust_policy: object; attached_policies: Array<{ policy_name: string }> }>>([]);
  const [selectedTrust, setSelectedTrust] = useState<{ name: string; doc: object } | null>(null);
  const [loading, setLoading] = useState(true);

  const loadRoles = useCallback(() => {
    setLoading(true);
    api.get('/iam/roles').then((r) => setRoles(r.data)).finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    void loadRoles();
  }, [loadRoles]);

  useEffect(() => {
    const handleScanComplete = () => void loadRoles();
    window.addEventListener('ciam:aws-scan-complete', handleScanComplete);
    return () => window.removeEventListener('ciam:aws-scan-complete', handleScanComplete);
  }, [loadRoles]);

  return (
    <div className="space-y-5">
      <PageHeader title="AWS IAM Roles Inventory" description="Inspect discovered IAM roles, session limits, attached policies, and trust policy documents." />
      {loading ? <LoadingSpinner /> : roles.length === 0 ? (
        <EmptyState icon={<KeyRound className="h-6 w-6" />} title="No IAM roles discovered" description="Execute an AWS IAM scan to populate role inventory and trust policy relationships." />
      ) : (
        <div className="glass-card overflow-x-auto rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Role Name</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Max Session</th>
                <th className="px-4 py-3">Attached Policies</th>
                <th className="px-4 py-3">Trust Policy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {roles.map((r) => (
                <tr key={r.id} className="hover:bg-navy-800/40">
                  <td className="px-4 py-3">
                    <p className="font-semibold text-white">{r.role_name}</p>
                    <p className="font-mono text-[10px] text-slate-500">{r.arn}</p>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{r.is_service_linked ? 'Service-Linked' : 'Custom'}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{r.max_session_duration}s</td>
                  <td className="px-4 py-3 text-slate-300">{r.attached_policies.map((p) => p.policy_name).join(', ') || 'None'}</td>
                  <td className="px-4 py-3">
                    <button onClick={() => setSelectedTrust({ name: r.role_name, doc: r.trust_policy })} className="inline-flex items-center gap-1 rounded border border-cyber-cyan/30 bg-cyber-cyan/10 px-2.5 py-1 text-[11px] font-semibold text-cyber-cyan hover:bg-cyber-cyan/20">
                      <ShieldCheck className="h-3 w-3" /> View JSON
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Modal open={!!selectedTrust} onClose={() => setSelectedTrust(null)} title={`Trust Policy: ${selectedTrust?.name}`} maxWidth="max-w-2xl">
        <pre className="max-h-96 overflow-auto rounded-lg border border-slate-800 bg-navy-950 p-4 font-mono text-xs text-cyan-200">
          {JSON.stringify(selectedTrust?.doc, null, 2)}
        </pre>
      </Modal>
    </div>
  );
};
