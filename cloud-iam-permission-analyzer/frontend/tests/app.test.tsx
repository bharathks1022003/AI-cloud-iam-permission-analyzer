import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { AuthProvider } from '../src/contexts/AuthContext';
import { LandingPage } from '../src/pages/LandingPage';
import { ForgotPasswordPage, LoginPage, RegisterPage } from '../src/pages/AuthPages';
import { SeverityBadge, StatusBadge } from '../src/components/ui';

describe('Cloud IAM Permission Analyzer Frontend', () => {
  it('renders LandingPage with core enterprise security messaging', () => {
    render(
      <MemoryRouter>
        <LandingPage />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Eliminate Excessive/i)).toBeInTheDocument();
    expect(screen.getByText(/OWASP Agentic Top 10/i)).toBeInTheDocument();
    expect(screen.getByText(/Launch Security Console/i)).toBeInTheDocument();
  });

  it('renders LoginPage form fields', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </AuthProvider>,
    );
    expect(screen.getByLabelText(/Work Email/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Password/i)).toBeInTheDocument();
  });

  it('renders RegisterPage form fields', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <RegisterPage />
        </MemoryRouter>
      </AuthProvider>,
    );
    expect(screen.getByLabelText(/Full Name/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Strong Password/i)).toBeInTheDocument();
  });

  it('renders ForgotPasswordPage form', () => {
    render(
      <MemoryRouter>
        <ForgotPasswordPage />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Request Reset Instructions/i)).toBeInTheDocument();
  });

  it('renders SeverityBadge and StatusBadge labels', () => {
    render(
      <>
        <SeverityBadge severity="CRITICAL" />
        <StatusBadge status="CONNECTED" />
      </>,
    );
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
    expect(screen.getByText('CONNECTED')).toBeInTheDocument();
  });
});
