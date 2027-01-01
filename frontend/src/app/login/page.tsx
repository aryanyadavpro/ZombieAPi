"use client";

import { ArrowRight, Shield } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { ApiError, apiFetch } from "@/lib/api-client";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      router.push("/");
      router.refresh();
    } catch (err) {
      if (err instanceof ApiError && err.status === 423) {
        setError("Account temporarily locked after repeated failed attempts.");
      } else if (err instanceof ApiError && err.status === 429) {
        setError("Too many sign-in attempts. Please wait a minute and try again.");
      } else {
        setError("Invalid email or password.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4 py-10">
      <div className="w-full max-w-md glass-panel-strong rounded-[28px] p-8 sm:p-10 space-y-7">
        <div className="flex flex-col items-center text-center space-y-3">
          <div className="h-12 w-12 rounded-2xl bg-[#111318] text-white flex items-center justify-center shadow-[0_12px_28px_-10px_rgba(17,19,24,0.6)]">
            <Shield className="h-5.5 w-5.5" />
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-[#111318]">
              Welcome back
            </h1>
            <p className="mt-1 text-sm text-[#6B7182]">
              Sign in to monitor and protect your websites’ APIs.
            </p>
          </div>
        </div>

        <form onSubmit={onSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor="email" className="text-xs font-medium text-[#4A5060] pl-1">
              Email address
            </label>
            <input
              id="email"
              type="email"
              required
              autoComplete="email"
              placeholder="you@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-2xl glass-input px-4 py-3 text-sm"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="password" className="text-xs font-medium text-[#4A5060] pl-1">
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-2xl glass-input px-4 py-3 text-sm"
            />
          </div>

          {error && (
            <div className="rounded-2xl border border-[#F5C6CF] bg-[#FDECEF] px-4 py-2.5 text-xs text-[#A92139] font-medium">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-full btn-dark py-3 text-sm font-semibold flex items-center justify-center gap-2"
          >
            <span>{submitting ? "Signing in..." : "Continue to workspace"}</span>
            <ArrowRight className="h-4 w-4" />
          </button>
        </form>

        <p className="text-[11px] text-[#8B91A1] text-center">
          Protected with HttpOnly, SameSite=Strict session cookies.
        </p>
      </div>
    </div>
  );
}
