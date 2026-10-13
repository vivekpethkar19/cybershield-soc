"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  Eye,
  EyeOff,
  LockKeyhole,
  Mail,
  Shield,
  ShieldCheck,
  Activity,
} from "lucide-react";

import { supabase } from "@/lib/supabase";

export default function LoginPage() {
  const router = useRouter();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const [showPassword, setShowPassword] =
    useState(false);

  const [loading, setLoading] =
    useState(false);

  const [error, setError] =
    useState("");

  const [checkingSession, setCheckingSession] =
    useState(true);

  /*
   * If the analyst is already authenticated,
   * don't show the login page again.
   */
  useEffect(() => {
    async function checkSession() {
      const {
        data: { session },
      } = await supabase.auth.getSession();

      if (session) {
        router.replace("/");
        return;
      }

      setCheckingSession(false);
    }

    checkSession();
  }, [router]);

  async function handleLogin(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();

    setError("");

    if (!email.trim()) {
      setError("Please enter your email address.");
      return;
    }

    if (!password) {
      setError("Please enter your password.");
      return;
    }

    try {
      setLoading(true);

      const {
        data,
        error: loginError,
      } = await supabase.auth.signInWithPassword({
        email: email.trim(),
        password,
      });

      if (loginError) {
        throw loginError;
      }

      if (!data.session) {
        throw new Error(
          "Authentication succeeded but no session was created."
        );
      }

      /*
       * The Supabase session is now stored by the
       * Supabase client. Our apiFetch() helper can
       * automatically retrieve this access token.
       */
      router.replace("/");
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to sign in."
      );
    } finally {
      setLoading(false);
    }
  }

  if (checkingSession) {
    return (
      <main className="login-shell">
        <div className="login-loading">
          <div className="login-loading-icon">
            <Shield size={25} />
          </div>

          <strong>
            CYBERSHIELD SOC
          </strong>

          <span>
            Verifying secure session...
          </span>
        </div>
      </main>
    );
  }

  return (
    <main className="login-shell">

      {/* Background effects */}

      <div className="login-grid" />
      <div className="login-glow login-glow-one" />
      <div className="login-glow login-glow-two" />

      {/* =====================================================
          LEFT BRAND / SECURITY INFORMATION
      ====================================================== */}

      <section className="login-visual">

        <div className="login-brand">
          <div className="login-brand-icon">
            <Shield size={24} />
          </div>

          <div>
            <strong>
              CYBERSHIELD
            </strong>

            <span>
              SECURITY OPERATIONS CENTER
            </span>
          </div>
        </div>

        <div className="login-visual-content">

          <div className="login-eyebrow">
            <Activity size={12} />
            SECURITY OPERATIONS PLATFORM
          </div>

          <h1>
            Defend.
            <br />
            Detect.
            <br />
            <span>Respond.</span>
          </h1>

          <p>
            An intelligent cyber security operations,
            threat detection and incident response
            platform.
          </p>

          <div className="login-capabilities">

            <div>
              <ShieldCheck size={17} />

              <span>
                Threat Detection
              </span>
            </div>

            <div>
              <ShieldCheck size={17} />

              <span>
                Incident Response
              </span>
            </div>

            <div>
              <ShieldCheck size={17} />

              <span>
                AI Security Copilot
              </span>
            </div>

            <div>
              <ShieldCheck size={17} />

              <span>
                MITRE ATT&CK
              </span>
            </div>

          </div>
        </div>

        <div className="login-footer">
          CYBERSHIELD SOC · SECURITY PLATFORM
          <span>
            Protected access
          </span>
        </div>
      </section>

      {/* =====================================================
          LOGIN FORM
      ====================================================== */}

      <section className="login-form-area">

        <div className="login-card">

          <div className="login-card-header">

            <div className="login-card-icon">
              <LockKeyhole size={20} />
            </div>

            <div>
              <small>
                SECURE ACCESS
              </small>

              <h2>
                Security Analyst Login
              </h2>
            </div>

          </div>

          <p className="login-description">
            Sign in to access the CyberShield SOC
            command center.
          </p>

          {/* Error */}

          {error && (
            <div className="login-error">
              <AlertTriangle size={16} />

              <div>
                <strong>
                  Authentication failed
                </strong>

                <span>
                  {error}
                </span>
              </div>
            </div>
          )}

          <form
            onSubmit={handleLogin}
            className="login-form"
          >

            {/* EMAIL */}

            <div className="login-field">

              <label htmlFor="email">
                EMAIL ADDRESS
              </label>

              <div className="login-input-wrap">
                <Mail size={16} />

                <input
                  id="email"
                  type="email"
                  autoComplete="email"
                  placeholder="analyst@example.com"
                  value={email}
                  onChange={(event) =>
                    setEmail(event.target.value)
                  }
                  disabled={loading}
                />
              </div>

            </div>

            {/* PASSWORD */}

            <div className="login-field">

              <label htmlFor="password">
                PASSWORD
              </label>

              <div className="login-input-wrap">
                <LockKeyhole size={16} />

                <input
                  id="password"
                  type={
                    showPassword
                      ? "text"
                      : "password"
                  }
                  autoComplete="current-password"
                  placeholder="Enter your password"
                  value={password}
                  onChange={(event) =>
                    setPassword(
                      event.target.value
                    )
                  }
                  disabled={loading}
                />

                <button
                  type="button"
                  className="password-toggle"
                  onClick={() =>
                    setShowPassword(
                      !showPassword
                    )
                  }
                  aria-label={
                    showPassword
                      ? "Hide password"
                      : "Show password"
                  }
                >
                  {showPassword ? (
                    <EyeOff size={16} />
                  ) : (
                    <Eye size={16} />
                  )}
                </button>
              </div>

            </div>

            {/* SUBMIT */}

            <button
              type="submit"
              className="login-submit"
              disabled={loading}
            >
              {loading ? (
                <>
                  <span className="login-spinner" />
                  Authenticating...
                </>
              ) : (
                <>
                  <ShieldCheck size={17} />
                  Sign in to SOC
                </>
              )}
            </button>

          </form>

          {/* Security notice */}

          <div className="login-security">

            <ShieldCheck size={14} />

            <div>
              <strong>
                Secure authentication
              </strong>

              <span>
                Protected by Supabase Auth and
                CyberShield RBAC.
              </span>
            </div>

          </div>

          <div className="login-role">
            <span>ACCESS LEVEL</span>
            <b>AUTHORIZED USERS ONLY</b>
          </div>

        </div>

      </section>

    </main>
  );
}