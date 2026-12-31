"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  FileCode2,
  Globe,
  ListChecks,
  LogOut,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { apiFetch } from "@/lib/api-client";
import type { UserPublic } from "@/types/api";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/services", label: "Websites", icon: Globe },
  { href: "/endpoints", label: "API Inventory", icon: ListChecks },
  { href: "/anomalies", label: "Anomalies", icon: ShieldAlert },
  { href: "/policies", label: "Policies", icon: ShieldCheck },
  { href: "/specs", label: "OpenAPI Specs", icon: FileCode2 },
  { href: "/audit", label: "Audit Log", icon: ScrollText },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const [sseConnected, setSseConnected] = useState(false);

  const { data: user } = useQuery({
    queryKey: ["me"],
    queryFn: () => apiFetch<UserPublic>("/api/auth/me"),
  });

  useEffect(() => {
    let source: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let delayMs = 1500;
    let closed = false;

    const connect = () => {
      if (closed) return;
      source = new EventSource("/api/events/stream");
      source.onopen = () => {
        setSseConnected(true);
        delayMs = 1500;
      };
      source.onmessage = () => {
        void queryClient.invalidateQueries({ queryKey: ["overview"] });
        void queryClient.invalidateQueries({ queryKey: ["endpoints"] });
        void queryClient.invalidateQueries({ queryKey: ["anomalies"] });
      };
      source.onerror = () => {
        setSseConnected(false);
        source?.close();
        if (!closed) {
          retryTimer = setTimeout(connect, delayMs);
          delayMs = Math.min(delayMs * 2, 30_000);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      source?.close();
    };
  }, [queryClient]);

  async function handleLogout() {
    await apiFetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    router.push("/login");
    router.refresh();
  }

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      <aside className="w-60 shrink-0 border-r border-slate-800 bg-slate-900/60 flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800 flex items-center gap-2.5">
          <div className="h-8 w-8 rounded-lg bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center">
            <Shield className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="min-w-0">
            <div className="font-bold text-sm tracking-tight truncate">ZombieAPI</div>
            <div className="text-xs text-slate-400 truncate">Discovery &amp; Defence</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                className={`flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition ${
                  active
                    ? "bg-indigo-600/20 text-indigo-200 border border-indigo-500/30"
                    : "text-slate-300 hover:bg-slate-800/70 border border-transparent"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {label}
              </Link>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800 space-y-3">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span
              className={`h-2 w-2 rounded-full ${
                sseConnected ? "bg-emerald-400" : "bg-amber-400"
              }`}
            />
            {sseConnected ? "Live telemetry stream" : "Reconnecting stream..."}
          </div>
          {user && (
            <div className="text-xs space-y-0.5">
              <div className="font-semibold text-slate-200 truncate">{user.full_name}</div>
              <div className="text-slate-400 truncate">{user.role}</div>
            </div>
          )}
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-700 transition"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      <main className="flex-1 min-w-0 p-6 lg:p-8 overflow-x-auto">{children}</main>
    </div>
  );
}
