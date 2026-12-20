import React, { useEffect, useState } from 'react';
import { CheckSquare, Plus, ShieldCheck, UserCog, UserMinus } from 'lucide-react';
import { api, extractErrorMessage } from '../services/api';
import { useAuth } from '../contexts/AuthContext';
import { AccessRequestItem, EmployeeItem } from '../types';
import { AlertBanner, EmptyState, LoadingSpinner, Modal, PageHeader, StatusBadge } from '../components/ui';

export const EmployeesPage: React.FC = () => {
  const { hasRole } = useAuth();
  const isAdmin = hasRole('ADMIN');
  const [employees, setEmployees] = useState<EmployeeItem[]>([]);
  const [departments, setDepartments] = useState<Array<{ id: string; name: string }>>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [deptFilter, setDeptFilter] = useState('');
  const [addOpen, setAddOpen] = useState(false);
  const [notice, setNotice] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [form, setForm] = useState({ employee_code: '', first_name: '', last_name: '', email: '', job_title: '', department_id: '', status: 'ONBOARDING' });

  const load = () => {
    setLoading(true);
    Promise.all([
      api.get<EmployeeItem[]>('/employees', { params: { search: search || undefined, department_id: deptFilter || undefined } }),
      api.get('/departments'),
    ])
      .then(([e, d]) => {
        setEmployees(e.data);
        setDepartments(d.data);
      })
      .finally(() => setLoading(false));
  };

  useEffect(load, [search, deptFilter]);

  const createEmployee = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/employees', { ...form, department_id: form.department_id || null });
      setAddOpen(false);
      setForm({ employee_code: '', first_name: '', last_name: '', email: '', job_title: '', department_id: '', status: 'ONBOARDING' });
      setNotice({ type: 'success', message: 'Employee onboarded successfully.' });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const offboard = async (id: string) => {
    try {
      const res = await api.post(`/employees/${id}/offboard`);
      setNotice({ type: 'success', message: res.data.message });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Employee Management"
        description="Onboard employees, organize departments, and securely offboard linked AWS identities."
        actions={
          isAdmin && (
            <button onClick={() => setAddOpen(true)} className="neon-btn inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
              <Plus className="h-4 w-4" /> Onboard Employee
            </button>
          )
        }
      />
      {notice && <AlertBanner type={notice.type} message={notice.message} onClose={() => setNotice(null)} />}
      <div className="flex flex-wrap gap-3">
        <input className="input-cyber max-w-xs" placeholder="Search name, email, code..." value={search} onChange={(e) => setSearch(e.target.value)} />
        <select className="input-cyber w-52" value={deptFilter} onChange={(e) => setDeptFilter(e.target.value)}>
          <option value="">All Departments</option>
          {departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
        </select>
      </div>
      {loading ? <LoadingSpinner /> : employees.length === 0 ? (
        <EmptyState icon={<UserCog className="h-6 w-6" />} title="No employees found" description="Create employees to map them to AWS IAM Identity Center permission sets." />
      ) : (
        <div className="glass-card overflow-x-auto rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Code</th>
                <th className="px-4 py-3">Employee</th>
                <th className="px-4 py-3">Department</th>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">AWS Maps</th>
                <th className="px-4 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {employees.map((emp) => (
                <tr key={emp.id} className="hover:bg-navy-800/40">
                  <td className="px-4 py-3 font-mono text-cyber-cyan">{emp.employee_code}</td>
                  <td className="px-4 py-3">
                    <p className="font-semibold text-white">{emp.first_name} {emp.last_name}</p>
                    <p className="text-[11px] text-slate-400">{emp.email}</p>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{emp.department_name}</td>
                  <td className="px-4 py-3 text-slate-300">{emp.job_title}</td>
                  <td className="px-4 py-3"><StatusBadge status={emp.status} /></td>
                  <td className="px-4 py-3 font-mono text-slate-200">{emp.identity_mappings_count}</td>
                  <td className="px-4 py-3">
                    {isAdmin && emp.status !== 'OFFBOARDED' && (
                      <button onClick={() => offboard(emp.id)} className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-semibold text-rose-300 hover:bg-rose-500/20">
                        <UserMinus className="h-3 w-3" /> Offboard
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Modal open={addOpen} onClose={() => setAddOpen(false)} title="Onboard New Employee">
        <form onSubmit={createEmployee} className="space-y-3.5">
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label-cyber">Employee Code</label><input required className="input-cyber" value={form.employee_code} onChange={(e) => setForm({ ...form, employee_code: e.target.value })} placeholder="EMP-1001" /></div>
            <div><label className="label-cyber">Status</label><select className="input-cyber" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}><option value="ONBOARDING">ONBOARDING</option><option value="ACTIVE">ACTIVE</option></select></div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label-cyber">First Name</label><input required className="input-cyber" value={form.first_name} onChange={(e) => setForm({ ...form, first_name: e.target.value })} /></div>
            <div><label className="label-cyber">Last Name</label><input required className="input-cyber" value={form.last_name} onChange={(e) => setForm({ ...form, last_name: e.target.value })} /></div>
          </div>
          <div><label className="label-cyber">Work Email</label><input required type="email" className="input-cyber" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></div>
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label-cyber">Job Title</label><input required className="input-cyber" value={form.job_title} onChange={(e) => setForm({ ...form, job_title: e.target.value })} placeholder="Cloud Security Engineer" /></div>
            <div>
              <label className="label-cyber">Department</label>
              <select className="input-cyber" value={form.department_id} onChange={(e) => setForm({ ...form, department_id: e.target.value })}>
                <option value="">Unassigned</option>
                {departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
              </select>
            </div>
          </div>
          <button type="submit" className="neon-btn w-full rounded-xl py-2.5 text-sm font-bold text-navy-950">Create Employee</button>
        </form>
      </Modal>
    </div>
  );
};

export const RoleAssignmentPage: React.FC = () => {
  const { hasRole } = useAuth();
  const isAdmin = hasRole('ADMIN');
  const [users, setUsers] = useState<Array<{ id: string; email: string; full_name: string; is_active: boolean; roles: string[] }>>([]);
  const [roles, setRoles] = useState<Array<{ name: string; display_name: string; description: string; assigned_users: number }>>([]);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState('');

  const load = () => {
    setLoading(true);
    Promise.all([api.get('/users'), api.get('/roles')])
      .then(([u, r]) => {
        setUsers(u.data.items || []);
        setRoles(r.data || []);
      })
      .finally(() => setLoading(false));
  };
  useEffect(load, []);

  const toggleRole = async (userId: string, roleName: string, assigned: boolean) => {
    try {
      if (assigned) await api.delete(`/users/${userId}/roles/${roleName}`);
      else await api.post(`/users/${userId}/roles`, { role_name: roleName });
      setMsg(`Updated ${roleName} assignment.`);
      load();
    } catch (err) {
      setMsg(extractErrorMessage(err));
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Application Role Assignment (RBAC)" description="Manage application-level roles strictly separated from AWS IAM roles." />
      {msg && <AlertBanner type="info" message={msg} onClose={() => setMsg('')} />}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        {roles.map((r) => (
          <div key={r.name} className="glass-card rounded-xl p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-cyber-cyan">{r.name}</span>
              <span className="rounded bg-navy-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">{r.assigned_users} users</span>
            </div>
            <p className="mt-1.5 text-xs text-slate-400">{r.description}</p>
          </div>
        ))}
      </div>
      {loading ? <LoadingSpinner /> : (
        <div className="glass-card overflow-x-auto rounded-xl">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-navy-900/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Assigned Application Roles</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-navy-800/40">
                  <td className="px-4 py-3">
                    <p className="font-semibold text-white">{u.full_name}</p>
                    <p className="text-[11px] text-slate-400">{u.email}</p>
                  </td>
                  <td className="px-4 py-3"><StatusBadge status={u.is_active ? 'ACTIVE' : 'OFFBOARDED'} /></td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-2">
                      {['ADMIN', 'SECURITY_ANALYST', 'AUDITOR', 'EMPLOYEE'].map((rname) => {
                        const has = u.roles.includes(rname);
                        return (
                          <button
                            key={rname}
                            disabled={!isAdmin}
                            onClick={() => toggleRole(u.id, rname, has)}
                            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold transition ${
                              has
                                ? 'border-cyber-cyan/50 bg-cyber-cyan/15 text-cyber-cyan'
                                : 'border-slate-700 bg-navy-900 text-slate-500 hover:border-slate-500'
                            } disabled:cursor-default`}
                          >
                            <ShieldCheck className="h-3 w-3" /> {rname}
                          </button>
                        );
                      })}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export const AccessApprovalsPage: React.FC = () => {
  const { hasRole, user } = useAuth();
  const isAdmin = hasRole('ADMIN');
  const isAnalyst = hasRole('SECURITY_ANALYST');
  const [requests, setRequests] = useState<AccessRequestItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState(false);
  const [notice, setNotice] = useState<{ type: 'success' | 'error' | 'info'; message: string } | null>(null);
  const [form, setForm] = useState({ request_type: 'APPLICATION_ROLE', target_resource: 'AUDITOR', justification: '', duration_hours: 48 });

  const load = () => {
    setLoading(true);
    api.get<AccessRequestItem[]>('/access-requests').then((r) => setRequests(r.data)).finally(() => setLoading(false));
  };
  useEffect(load, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/access-requests', form);
      setOpen(false);
      setForm({ request_type: 'APPLICATION_ROLE', target_resource: 'AUDITOR', justification: '', duration_hours: 48 });
      setNotice({ type: 'success', message: 'Access request submitted for security review.' });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const decide = async (id: string, decision: 'REVIEWED' | 'APPROVED' | 'REJECTED') => {
    try {
      await api.post(`/approvals/${id}/decide`, { decision, comment: `Decision: ${decision}` });
      setNotice({ type: 'success', message: `Request marked ${decision}.` });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  const provision = async (id: string, mode: 'DRY_RUN' | 'EXECUTE') => {
    try {
      const res = await api.post('/provisioning', {
        access_request_id: id,
        mode,
        confirm_execution: mode === 'EXECUTE',
      });
      setNotice({
        type: res.data.status === 'FAILED' ? 'error' : 'info',
        message: `${mode}: ${res.data.status}. ${res.data.error_message || 'Recorded with rollback plan in audit trail.'}`,
      });
      load();
    } catch (err) {
      setNotice({ type: 'error', message: extractErrorMessage(err) });
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Access Approval Workflow"
        description="Separation-of-duties approval pipeline defaulting to DRY_RUN provisioning preview."
        actions={
          <button onClick={() => setOpen(true)} className="neon-btn inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-xs font-bold text-navy-950">
            <Plus className="h-4 w-4" /> New Access Request
          </button>
        }
      />
      {notice && <AlertBanner type={notice.type} message={notice.message} onClose={() => setNotice(null)} />}
      {loading ? <LoadingSpinner /> : requests.length === 0 ? (
        <EmptyState icon={<CheckSquare className="h-6 w-6" />} title="No access requests" description="Submit a request to initiate analyst review and approval." />
      ) : (
        <div className="space-y-3">
          {requests.map((r) => (
            <div key={r.id} className="glass-card rounded-xl p-5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-bold text-white">{r.target_resource} <span className="font-normal text-slate-400">({r.request_type})</span></h3>
                  <p className="text-xs text-slate-400">Requested by {r.requester_email} · Duration: {r.duration_hours}h</p>
                  <p className="mt-1.5 text-xs text-slate-300">{r.justification}</p>
                </div>
                <StatusBadge status={r.status} />
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                {(isAnalyst || isAdmin) && r.requester_user_id !== user?.id && r.status === 'PENDING' && (
                  <button onClick={() => decide(r.id, 'REVIEWED')} className="rounded-lg border border-purple-500/40 bg-purple-500/15 px-3 py-1.5 text-xs font-semibold text-purple-200">
                    Mark Analyst Reviewed
                  </button>
                )}
                {isAdmin && r.requester_user_id !== user?.id && ['PENDING', 'ANALYST_REVIEWED'].includes(r.status) && (
                  <>
                    <button onClick={() => decide(r.id, 'APPROVED')} className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-300">
                      Approve
                    </button>
                    <button onClick={() => decide(r.id, 'REJECTED')} className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-300">
                      Reject
                    </button>
                  </>
                )}
                {isAdmin && r.status === 'APPROVED' && (
                  <>
                    <button onClick={() => provision(r.id, 'DRY_RUN')} className="rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-semibold text-sky-300">
                      Dry-Run Preview
                    </button>
                    <button onClick={() => provision(r.id, 'EXECUTE')} className="rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/15 px-3 py-1.5 text-xs font-semibold text-cyber-cyan">
                      Execute Approved
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal open={open} onClose={() => setOpen(false)} title="Submit Access Request">
        <form onSubmit={submit} className="space-y-3.5">
          <div>
            <label className="label-cyber">Request Type</label>
            <select className="input-cyber" value={form.request_type} onChange={(e) => setForm({ ...form, request_type: e.target.value })}>
              <option value="APPLICATION_ROLE">APPLICATION_ROLE</option>
              <option value="PERMISSION_SET">PERMISSION_SET (AWS Identity Center)</option>
              <option value="TEMPORARY_ELEVATION">TEMPORARY_ELEVATION</option>
            </select>
          </div>
          <div>
            <label className="label-cyber">Target Role / Permission Set</label>
            <input required className="input-cyber" value={form.target_resource} onChange={(e) => setForm({ ...form, target_resource: e.target.value })} placeholder="AUDITOR or ReadOnlyAccess" />
          </div>
          <div>
            <label className="label-cyber">Duration (hours)</label>
            <input type="number" min={1} max={720} className="input-cyber" value={form.duration_hours} onChange={(e) => setForm({ ...form, duration_hours: Number(e.target.value) })} />
          </div>
          <div>
            <label className="label-cyber">Business Justification</label>
            <textarea required minLength={10} rows={3} className="input-cyber" value={form.justification} onChange={(e) => setForm({ ...form, justification: e.target.value })} placeholder="Explain why least-privilege access is required..." />
          </div>
          <button type="submit" className="neon-btn w-full rounded-xl py-2.5 text-sm font-bold text-navy-950">Submit Request</button>
        </form>
      </Modal>
    </div>
  );
};
