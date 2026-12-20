import React from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  Cloud,
  FileSearch,
  KeyRound,
  Lock,
  ScrollText,
  Shield,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { SecurityGlobe } from '../three/SecurityGlobe';
import { CloudTopology } from '../three/CloudTopology';

const FEATURES = [
  {
    icon: <FileSearch className="h-5 w-5 text-cyber-cyan" />,
    title: 'Deterministic IAM Analyzer',
    desc: 'Detects wildcard (*:*) actions, dangerous APIs, PassRole + compute privilege-escalation indicators, NotAction/NotResource, and condition pitfalls.',
  },
  {
    icon: <Cloud className="h-5 w-5 text-purple-300" />,
    title: 'Multi-Account STS Integration',
    desc: 'Connect multiple AWS accounts using read-only cross-account IAM roles with External ID confused-deputy protection and short-lived STS credentials.',
  },
  {
    icon: <Sparkles className="h-5 w-5 text-emerald-300" />,
    title: 'Least-Privilege Engine',
    desc: 'Generates narrowed policy JSON with side-by-side diffs, permission boundary guidance, and mandatory human approval before any change.',
  },
  {
    icon: <KeyRound className="h-5 w-5 text-amber-300" />,
    title: 'Access Governance & SoD',
    desc: 'Employee onboarding/offboarding, IAM Identity Center mapping, approval separation of duties, and dry-run-first provisioning workflows.',
  },
  {
    icon: <Bot className="h-5 w-5 text-cyber-cyan" />,
    title: 'OWASP Agentic Top 10 (2026)',
    desc: 'Built-in ASI01-ASI10 controls: prompt-injection inspection, tool allowlists, execution budgets, kill switch, and honest evidence tracking.',
  },
  {
    icon: <ScrollText className="h-5 w-5 text-rose-300" />,
    title: 'Tamper-Evident Audit & Reports',
    desc: 'SHA-256 hash-chained audit logs with secret redaction, plus downloadable PDF, formula-safe CSV, and JSON compliance reports.',
  },
];

export const LandingPage: React.FC = () => (
  <div className="cyber-grid-bg min-h-screen text-slate-100">
    {/* Navbar */}
    <header className="sticky top-0 z-40 border-b border-slate-800/70 bg-navy-950/75 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyber-cyan to-cyber-purple shadow-glowCyan">
            <Shield className="h-5 w-5 text-navy-950" />
          </div>
          <span className="text-base font-extrabold tracking-wide text-white">
            Cloud IAM <span className="text-cyber-cyan">Permission Analyzer</span>
          </span>
        </div>
        <div className="flex items-center gap-3">
          <Link to="/login" className="rounded-lg px-4 py-2 text-sm font-medium text-slate-300 transition hover:text-white">
            Sign In
          </Link>
          <Link to="/register" className="neon-btn rounded-lg px-4 py-2 text-sm font-semibold text-navy-950">
            Get Started
          </Link>
        </div>
      </div>
    </header>

    {/* Hero */}
    <section className="mx-auto grid max-w-7xl items-center gap-10 px-4 py-16 sm:px-6 lg:grid-cols-2 lg:py-24">
      <motion.div initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.55 }}>
        <span className="inline-flex items-center gap-2 rounded-full border border-cyber-cyan/30 bg-cyber-cyan/10 px-3.5 py-1 text-xs font-semibold text-cyber-cyan">
          <ShieldAlert className="h-3.5 w-3.5" />
          Enterprise Cloud Identity Security &amp; OWASP ASI01-ASI10
        </span>
        <h1 className="mt-5 text-4xl font-extrabold leading-tight tracking-tight text-white sm:text-5xl lg:text-6xl">
          Eliminate Excessive <span className="bg-gradient-to-r from-cyber-cyan to-purple-400 bg-clip-text text-transparent">AWS IAM Risk</span> Before Breach
        </h1>
        <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-300">
          Analyze multi-account IAM users, roles, groups, trust policies, and JSON documents with a deterministic risk engine. Generate least-privilege recommendations with approval-gated workflows and tamper-evident audit logging.
        </p>
        <div className="mt-8 flex flex-wrap gap-3.5">
          <Link to="/register" className="neon-btn inline-flex items-center gap-2 rounded-xl px-6 py-3 text-sm font-bold text-navy-950">
            Launch Security Console
            <ArrowRight className="h-4 w-4" />
          </Link>
          <Link
            to="/login"
            className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-navy-900/80 px-6 py-3 text-sm font-semibold text-slate-200 transition hover:border-cyber-cyan/40 hover:text-white"
          >
            <Lock className="h-4 w-4 text-cyber-cyan" />
            Sign In to Workspace
          </Link>
        </div>
        <div className="mt-8 grid max-w-md grid-cols-3 gap-4 border-t border-slate-800/80 pt-6 text-xs">
          <div>
            <p className="text-lg font-bold text-white">15+</p>
            <p className="text-slate-400">Deterministic Rules</p>
          </div>
          <div>
            <p className="text-lg font-bold text-cyber-cyan">ASI01-10</p>
            <p className="text-slate-400">OWASP Agentic</p>
          </div>
          <div>
            <p className="text-lg font-bold text-purple-300">SHA-256</p>
            <p className="text-slate-400">Chained Audit Log</p>
          </div>
        </div>
      </motion.div>

      <motion.div
        initial={{ opacity: 0, scale: 0.94 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.7 }}
        className="relative mx-auto flex h-[360px] w-full max-w-[460px] items-center justify-center sm:h-[440px]"
      >
        <div className="absolute inset-0 rounded-full bg-gradient-to-tr from-cyber-cyan/15 via-transparent to-cyber-purple/20 blur-3xl" />
        <SecurityGlobe />
      </motion.div>
    </section>

    {/* Features */}
    <section className="mx-auto max-w-7xl px-4 py-12 sm:px-6">
      <div className="mb-10 text-center">
        <p className="text-xs font-bold uppercase tracking-widest text-cyber-cyan">Platform Capabilities</p>
        <h2 className="mt-2 text-3xl font-bold text-white">Built for Security Engineering Teams</h2>
      </div>
      <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
        {FEATURES.map((feat) => (
          <div key={feat.title} className="glass-card glass-card-hover rounded-2xl p-6">
            <div className="mb-4 inline-flex rounded-xl border border-slate-700/70 bg-navy-900/90 p-3">{feat.icon}</div>
            <h3 className="text-lg font-bold text-white">{feat.title}</h3>
            <p className="mt-2 text-sm leading-relaxed text-slate-400">{feat.desc}</p>
          </div>
        ))}
      </div>
    </section>

    {/* Architecture Preview */}
    <section className="mx-auto max-w-7xl px-4 py-14 sm:px-6">
      <div className="glass-card grid items-center gap-8 rounded-3xl p-8 lg:grid-cols-2">
        <div>
          <p className="text-xs font-bold uppercase tracking-widest text-purple-300">Zero-Trust Architecture</p>
          <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">Deploy Anywhere on AWS EC2, Docker &amp; Kubernetes</h2>
          <p className="mt-3 text-sm leading-relaxed text-slate-300">
            Packaged with non-root Dockerfiles, Kubernetes manifests, Helm charts, a 14-stage Jenkins DevSecOps pipeline, Ansible playbooks, Terraform templates, and Nginx HTTPS configuration.
          </p>
          <ul className="mt-5 space-y-2.5 text-sm text-slate-300">
            {[
              'Read-only cross-account STS AssumeRole + External ID',
              'Argon2id password hashing + JWT refresh rotation + TOTP MFA',
              'PostgreSQL schema with Alembic migrations & tenant isolation',
              'Never auto-modifies production IAM policies (dry-run default)',
            ].map((point) => (
              <li key={point} className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                <span>{point}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="h-64 rounded-2xl border border-slate-800/80 bg-navy-950/70 p-2">
          <CloudTopology />
        </div>
      </div>
    </section>

    <footer className="border-t border-slate-800/80 py-8 text-center text-xs text-slate-500">
      Cloud IAM Permission Analyzer &middot; Enterprise Cloud Security Platform &middot; Built with FastAPI, PostgreSQL, React, TypeScript &amp; Three.js
    </footer>
  </div>
);
