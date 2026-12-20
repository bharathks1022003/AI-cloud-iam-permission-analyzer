export type AppRoleName = 'ADMIN' | 'SECURITY_ANALYST' | 'AUDITOR' | 'EMPLOYEE';

export interface UserProfile {
  id: string;
  tenant_id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  is_verified: boolean;
  mfa_enabled: boolean;
  last_login_at: string | null;
  roles: string[];
  created_at: string;
}

export interface DashboardSummary {
  kpis: {
    connected_accounts: number;
    total_accounts: number;
    iam_users: number;
    iam_roles: number;
    policies_analyzed: number;
    total_findings: number;
    open_findings: number;
    critical_findings: number;
    high_findings: number;
    average_risk_score: number;
    pending_recommendations: number;
    pending_access_requests: number;
    my_access_requests: number;
    employees: number;
    app_users: number;
  };
  severity_distribution: Array<{ name: string; count: number }>;
  category_distribution: Array<{ category: string; count: number }>;
  accounts_overview: AWSAccount[];
  recent_scans: Array<{
    id: string;
    status: string;
    policies_scanned: number;
    findings_created: number;
    overall_risk_score: number;
    created_at: string;
  }>;
  recent_audit: Array<{
    id: string;
    action: string;
    actor_email: string | null;
    outcome: string;
    resource_type: string;
    created_at: string;
  }>;
  user_roles: string[];
}

export interface AWSAccount {
  id: string;
  account_name: string;
  aws_account_id: string;
  region: string;
  environment: string;
  connection_status: string;
  description?: string | null;
  last_successful_scan_at: string | null;
  role_arn?: string | null;
  auth_method?: string | null;
  last_verified_at?: string | null;
  last_error?: string | null;
  created_at?: string;
}

export interface PolicyFinding {
  id: string;
  aws_account_id: string | null;
  iam_principal: string;
  policy_name: string;
  policy_id?: string | null;
  rule_code: string;
  risk_category: string;
  finding_type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  risk_score: number;
  status: string;
  affected_actions: string[];
  affected_resources: string[];
  explanation: string;
  potential_impact: string;
  recommended_remediation: string;
  evidence: Record<string, unknown>;
  occurrence_count?: number;
  review_notes?: string | null;
  detected_at: string;
}

export interface RecommendationItem {
  id: string;
  policy_id?: string | null;
  policy_name: string;
  original_policy: Record<string, unknown>;
  risky_statements: Record<string, unknown>[];
  recommended_policy: Record<string, unknown>;
  permission_boundary_suggestion: string | null;
  changes_explanation: string[];
  validation_results: Record<string, unknown>;
  risk_reduction_estimate: number;
  review_status: string;
  review_comment?: string | null;
  reviewed_at?: string | null;
  created_at: string;
}

export interface EmployeeItem {
  id: string;
  employee_code: string;
  first_name: string;
  last_name: string;
  email: string;
  job_title: string;
  department_id: string | null;
  department_name: string;
  user_id: string | null;
  status: string;
  manager_email: string | null;
  identity_mappings_count: number;
  created_at: string;
}

export interface AccessRequestItem {
  id: string;
  requester_user_id: string;
  requester_email: string;
  account_id: string | null;
  request_type: string;
  target_resource: string;
  requested_permission_set_arn: string | null;
  justification: string;
  duration_hours: number;
  status: string;
  analyst_review_notes: string | null;
  expires_at: string | null;
  created_at: string;
}

export interface OWASPControl {
  category_code: string;
  title: string;
  status: string;
  risk_level: string;
  implemented_controls: string[];
  outstanding_risks: string[];
  evidence: Record<string, unknown>;
  remediation_recommendations: string[];
}
