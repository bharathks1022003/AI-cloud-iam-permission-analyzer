import React from 'react';
import { Loader2, X } from 'lucide-react';

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const s = (severity || 'INFORMATIONAL').toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    INFORMATIONAL: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  };
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${styles[s] || styles.INFORMATIONAL}`}>
      {s}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const s = (status || 'UNKNOWN').toUpperCase();
  const styles: Record<string, string> = {
    CONNECTED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    COMPLETED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    IMPLEMENTED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    APPROVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    SUCCEEDED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    PROVISIONED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    ACTIVE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    RESOLVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    PENDING: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    PENDING_REVIEW: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    PENDING_VERIFICATION: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    PARTIAL: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    PREVIEWED: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
    ANALYST_REVIEWED: 'bg-purple-500/15 text-purple-300 border-purple-500/40',
    OPEN: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    ERROR: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    FAILED: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    REJECTED: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    OFFBOARDED: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
    DISCONNECTED: 'bg-slate-500/15 text-slate-300 border-slate-500/40',
  };
  return (
    <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${styles[s] || 'bg-slate-600/20 text-slate-300 border-slate-500/40'}`}>
      {s.replace(/_/g, ' ')}
    </span>
  );
};

export const KpiCard: React.FC<{
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ReactNode;
  accent?: 'cyan' | 'purple' | 'rose' | 'emerald' | 'amber';
}> = ({ title, value, subtitle, icon, accent = 'cyan' }) => {
  const accentMap = {
    cyan: 'text-cyber-cyan border-cyber-cyan/25 bg-cyber-cyan/10',
    purple: 'text-purple-300 border-purple-500/25 bg-purple-500/10',
    rose: 'text-rose-300 border-rose-500/25 bg-rose-500/10',
    emerald: 'text-emerald-300 border-emerald-500/25 bg-emerald-500/10',
    amber: 'text-amber-300 border-amber-500/25 bg-amber-500/10',
  };
  return (
    <div className="glass-card glass-card-hover rounded-xl p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-2 text-3xl font-bold tracking-tight text-white">{value}</p>
          {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
        </div>
        <div className={`rounded-lg border p-2.5 ${accentMap[accent]}`}>{icon}</div>
      </div>
    </div>
  );
};

export const PageHeader: React.FC<{
  title: string;
  description: string;
  actions?: React.ReactNode;
}> = ({ title, description, actions }) => (
  <div className="mb-6 flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
    <div>
      <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
      <p className="mt-1 text-sm text-slate-400">{description}</p>
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2.5">{actions}</div>}
  </div>
);

export const LoadingSpinner: React.FC<{ label?: string }> = ({ label = 'Loading data...' }) => (
  <div className="flex items-center justify-center gap-3 py-16 text-sm text-slate-400">
    <Loader2 className="h-5 w-5 animate-spin text-cyber-cyan" />
    <span>{label}</span>
  </div>
);

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="glass-card flex flex-col items-center justify-center rounded-xl border-dashed border-slate-700/80 px-6 py-14 text-center">
    <div className="mb-3 rounded-xl border border-slate-700 bg-navy-900 p-3 text-cyber-cyan">{icon}</div>
    <h3 className="text-base font-semibold text-white">{title}</h3>
    <p className="mt-1 max-w-md text-sm text-slate-400">{description}</p>
    {action && <div className="mt-5">{action}</div>}
  </div>
);

export const Modal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
  maxWidth?: string;
}> = ({ open, onClose, title, children, maxWidth = 'max-w-xl' }) => {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className={`glass-card w-full ${maxWidth} max-h-[90vh] overflow-y-auto rounded-2xl border border-cyber-cyan/25 p-6`}>
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-lg font-bold text-white">{title}</h3>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
            aria-label="Close modal"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
};

export const AlertBanner: React.FC<{ type: 'error' | 'success' | 'info'; message: string; onClose?: () => void }> = ({
  type,
  message,
  onClose,
}) => {
  const styles = {
    error: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    success: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    info: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
  };
  return (
    <div className={`mb-4 flex items-center justify-between rounded-lg border px-4 py-2.5 text-sm ${styles[type]}`}>
      <span>{message}</span>
      {onClose && (
        <button onClick={onClose} className="ml-3 opacity-80 hover:opacity-100">
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
};
