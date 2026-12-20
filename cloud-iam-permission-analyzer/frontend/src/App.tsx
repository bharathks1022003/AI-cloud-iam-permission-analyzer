import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { AppLayout } from './layouts/AppLayout';
import { LandingPage } from './pages/LandingPage';
import { ForgotPasswordPage, LoginPage, RegisterPage } from './pages/AuthPages';
import { AdminDashboard, EmployeeDashboard, SecurityAnalystDashboard } from './pages/Dashboards';
import { AwsAccountsPage, IamRolesPage, IamUsersPage } from './pages/AwsPages';
import { PolicyAnalyzerPage, PolicyFindingsPage, RecommendationsPage } from './pages/AnalyzerPages';
import { AccessApprovalsPage, EmployeesPage, RoleAssignmentPage } from './pages/OrgGovernancePages';
import { AuditLogsPage, OwaspAiSecurityPage, ProfilePage, ReportsPage, SettingsPage } from './pages/SecurityPages';
import { LoadingSpinner } from './components/ui';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) return <LoadingSpinner label="Verifying session..." />;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export const App: React.FC = () => (
  <AuthProvider>
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />

        <Route
          element={
            <ProtectedRoute>
              <AppLayout />
            </ProtectedRoute>
          }
        >
          <Route path="/dashboard" element={<AdminDashboard />} />
          <Route path="/analyst-dashboard" element={<SecurityAnalystDashboard />} />
          <Route path="/employee-dashboard" element={<EmployeeDashboard />} />
          <Route path="/aws-accounts" element={<AwsAccountsPage />} />
          <Route path="/iam-users" element={<IamUsersPage />} />
          <Route path="/iam-roles" element={<IamRolesPage />} />
          <Route path="/analyzer" element={<PolicyAnalyzerPage />} />
          <Route path="/findings" element={<PolicyFindingsPage />} />
          <Route path="/recommendations" element={<RecommendationsPage />} />
          <Route path="/employees" element={<EmployeesPage />} />
          <Route path="/role-assignments" element={<RoleAssignmentPage />} />
          <Route path="/access-requests" element={<AccessApprovalsPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/audit-logs" element={<AuditLogsPage />} />
          <Route path="/ai-security" element={<OwaspAiSecurityPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/profile" element={<ProfilePage />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </AuthProvider>
);

export default App;
