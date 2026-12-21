import React, { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Bell,
  Bot,
  CheckSquare,
  Cloud,
  FileJson,
  FileText,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  ScrollText,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  UserCircle,
  UserCog,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { api } from '../services/api';

interface NavGroup {
  label: string;
  items: Array<{ to: string; label: string; icon: React.ReactNode; roles?: string[] }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Dashboards',
    items: [
      { to: '/dashboard', label: 'Admin Dashboard', icon: <LayoutDashboard className="h-4 w-4" />, roles: ['ADMIN'] },
      { to: '/analyst-dashboard', label: 'Analyst Dashboard', icon: <Activity className="h-4 w-4" />, roles: ['ADMIN', 'SECURITY_ANALYST', 'AUDITOR'] },
      { to: '/employee-dashboard', label: 'Employee Dashboard', icon: <UserCircle className="h-4 w-4" /> },
    ],
  },
  {
    label: 'Cloud & IAM',
    items: [
      { to: '/aws-accounts', label: 'AWS Accounts', icon: <Cloud className="h-4 w-4" /> },
      { to: '/iam-users', label: 'IAM Users', icon: <Users className="h-4 w-4" /> },
      { to: '/iam-roles', label: 'IAM Roles', icon: <KeyRound className="h-4 w-4" /> },
      { to: '/analyzer', label: 'Policy Analyzer', icon: <FileJson className="h-4 w-4" />, roles: ['ADMIN', 'SECURITY_ANALYST'] },
      { to: '/findings', label: 'Policy Findings', icon: <AlertTriangle className="h-4 w-4" /> },
      { to: '/recommendations', label: 'Least Privilege', icon: <Sparkles className="h-4 w-4" /> },
    ],
  },
  {
    label: 'Governance',
    items: [
      { to: '/employees', label: 'Employees', icon: <UserCog className="h-4 w-4" />, roles: ['ADMIN', 'SECURITY_ANALYST', 'AUDITOR'] },
      { to: '/role-assignments', label: 'App Role RBAC', icon: <ShieldCheck className="h-4 w-4" />, roles: ['ADMIN', 'AUDITOR'] },
      { to: '/access-requests', label: 'Access Approvals', icon: <CheckSquare className="h-4 w-4" /> },
      { to: '/reports', label: 'Security Reports', icon: <FileText className="h-4 w-4" />, roles: ['ADMIN', 'SECURITY_ANALYST', 'AUDITOR'] },
      { to: '/audit-logs', label: 'Audit Logs', icon: <ScrollText className="h-4 w-4" />, roles: ['ADMIN', 'AUDITOR'] },
      { to: '/ai-security', label: 'OWASP AI Security', icon: <Bot className="h-4 w-4" /> },
    ],
  },
  {
    label: 'Account',
    items: [
      { to: '/settings', label: 'Settings', icon: <Settings className="h-4 w-4" /> },
      { to: '/profile', label: 'Profile & MFA', icon: <UserCircle className="h-4 w-4" /> },
    ],
  },
];

export const AppLayout: React.FC = () => {
  const { user, logout, hasRole } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifications, setNotifications] = useState<Array<{ id: string; title: string; message: string; is_read: boolean }>>([]);
  const autoScanStarted = useRef(false);

  useEffect(() => {
    api
      .get('/notifications')
      .then((res) => setNotifications(res.data || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!user || autoScanStarted.current || !hasRole('ADMIN', 'SECURITY_ANALYST')) return;

    autoScanStarted.current = true;
    api
      .get('/aws/accounts')
      .then(async (res) => {
        const connectedAccounts = (res.data || []).filter(
          (account: { connection_status?: string; role_arn?: string }) => account.connection_status === 'CONNECTED' && account.role_arn,
        );
        if (connectedAccounts.length === 0) return;

        await Promise.allSettled(
          connectedAccounts.map((account: { id: string }) => api.post('/aws/scans', { account_id: account.id })),
        );
        window.dispatchEvent(new Event('ciam:aws-scan-complete'));
      })
      .catch(() => {});
  }, [user, hasRole]);

  const unreadCount = notifications.filter((n) => !n.is_read).length;

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const renderNav = () => (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center gap-2.5 border-b border-slate-800/80 px-5">
        <Link to="/" className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyber-cyan to-cyber-purple shadow-glowCyan">
            <Shield className="h-5 w-5 text-navy-950" />
          </div>
          <div>
            <p className="text-sm font-extrabold tracking-wide text-white">CLOUD IAM</p>
            <p className="text-[10px] font-semibold tracking-widest text-cyber-cyan">ANALYZER</p>
          </div>
        </Link>
      </div>
      <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
        {NAV_GROUPS.map((group) => {
          const visible = group.items.filter((i) => !i.roles || hasRole(...i.roles));
          if (visible.length === 0) return null;
          return (
            <div key={group.label}>
              <p className="mb-1.5 px-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">{group.label}</p>
              <div className="space-y-0.5">
                {visible.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setSidebarOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition ${
                        isActive
                          ? 'border border-cyber-cyan/30 bg-cyber-cyan/10 text-cyber-cyan shadow-glowCyan'
                          : 'border border-transparent text-slate-300 hover:bg-navy-800/70 hover:text-white'
                      }`
                    }
                  >
                    {item.icon}
                    <span>{item.label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          );
        })}
      </nav>
      <div className="border-t border-slate-800/80 p-3">
        <button
          onClick={handleLogout}
          className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium text-rose-300 transition hover:bg-rose-500/10"
        >
          <LogOut className="h-4 w-4" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <div className="cyber-grid-bg flex min-h-screen">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-slate-800/80 bg-navy-900/90 backdrop-blur-xl lg:block">
        {renderNav()}
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setSidebarOpen(false)} />
          <aside className="relative z-10 w-64 border-r border-slate-800 bg-navy-900">
            <button
              onClick={() => setSidebarOpen(false)}
              className="absolute right-3 top-4 rounded-lg p-1 text-slate-400 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
            {renderNav()}
          </aside>
        </div>
      )}

      {/* Main content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-800/80 bg-navy-900/80 px-4 backdrop-blur-xl sm:px-6">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-slate-700 p-2 text-slate-300 lg:hidden"
              aria-label="Open menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden items-center gap-2 rounded-full border border-cyber-cyan/25 bg-cyber-cyan/5 px-3 py-1 text-xs font-medium text-cyber-cyan sm:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              Enterprise Cloud Security Platform
            </div>
          </div>

          <div className="relative flex items-center gap-3">
            <button
              onClick={() => setNotifOpen((v) => !v)}
              className="relative rounded-lg border border-slate-700/80 bg-navy-850 p-2 text-slate-300 transition hover:border-cyber-cyan/40 hover:text-white"
              aria-label="Notifications"
            >
              <Bell className="h-4 w-4" />
              {unreadCount > 0 && (
                <span className="absolute -right-1 -top-1 flex h-4 w-4 items-center justify-center rounded-full bg-rose-500 text-[10px] font-bold text-white">
                  {unreadCount}
                </span>
              )}
            </button>

            {notifOpen && (
              <div className="glass-card absolute right-0 top-12 z-40 w-80 rounded-xl p-3">
                <p className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-400">Notifications</p>
                {notifications.length === 0 ? (
                  <p className="py-4 text-center text-xs text-slate-500">No notifications yet.</p>
                ) : (
                  <div className="max-h-64 space-y-2 overflow-y-auto">
                    {notifications.slice(0, 6).map((n) => (
                      <div key={n.id} className="rounded-lg border border-slate-800 bg-navy-900/70 p-2.5 text-xs">
                        <p className="font-semibold text-white">{n.title}</p>
                        <p className="mt-0.5 text-slate-400">{n.message}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <Link
              to="/profile"
              className="flex items-center gap-2.5 rounded-xl border border-slate-800 bg-navy-850/90 px-3 py-1.5 transition hover:border-cyber-cyan/40"
            >
              <div className="flex h-7 w-7 items-center justify-center rounded-full bg-gradient-to-br from-cyber-cyan/30 to-cyber-purple/40 text-xs font-bold text-white">
                {(user?.full_name || user?.email || 'U').slice(0, 2).toUpperCase()}
              </div>
              <div className="hidden text-left sm:block">
                <p className="text-xs font-semibold leading-tight text-white">{user?.full_name}</p>
                <p className="text-[10px] font-semibold uppercase tracking-wide text-cyber-cyan">
                  {user?.roles.join(', ') || 'USER'}
                </p>
              </div>
            </Link>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
