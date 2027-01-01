"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  FileCode2,
  Globe,
  ListChecks,
  LogOut,
  ScrollText,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { apiFetch } from "@/lib/api-client";
import type { UserPublic } from "@/types/api";

const NAV_GROUPS = [
  {
    title: "Monitor",
    items: [
      { href: "/", label: "Overview", icon: Activity },
      { href: "/services", label: "Websites", icon: Globe },
      { href: "/endpoints", label: "API Routes", icon: ListChecks },
      { href: "/anomalies", label: "Alerts", icon: ShieldAlert },
    ],
  },
  {
    title: "Protect",
    items: [
      { href: "/policies", label: "Safety Rules", icon: ShieldCheck },
      { href: "/specs", label: "API Catalog", icon: FileCode2 },
      { href: "/audit", label: "Activity Log", icon: ScrollText },
      { href: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const [sseConnected, setSseConnected] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");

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

  function handleSearchSubmit(e: FormEvent) {
    e.preventDefault();
    const q = searchQuery.trim();
    if (!q) {
      router.push("/endpoints");
      return;
    }
    router.push(`/endpoints?q=${encodeURIComponent(q)}`);
  }

  const firstName = user?.full_name?.trim().split(/\s+/)[0] || "there";
  const initial = firstName.charAt(0).toUpperCase() || "A";

  return (
    <div className="min-h-screen flex text-[#111318]">
      <aside
        className={`glass-sidebar shrink-0 flex flex-col justify-between transition-all duration-200 sticky top-0 h-screen ${
          collapsed ? "w-[78px]" : "w-[252px]"
        }`}
      >
        <div className="flex flex-col min-h-0">
          {/* Brand + circular collapse control */}
          <div className="px-5 pt-5 pb-4 flex items-center justify-between gap-2">
            <Link href="/" className="flex items-center gap-2.5 min-w-0">
              <div className="h-9 w-9 rounded-xl bg-[#111318] text-white flex items-center justify-center shrink-0 shadow-[0_8px_18px_-8px_rgba(17,19,24,0.65)]">
                <Shield className="h-4.5 w-4.5" />
              </div>
              {!collapsed && (
                <span className="font-bold text-lg tracking-tight text-[#111318] truncate">
                  ZombieAPI
                </span>
              )}
            </Link>
            <button
              type="button"
              onClick={() => setCollapsed((v) => !v)}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="h-7 w-7 rounded-full bg-[#111318] text-white flex items-center justify-center shrink-0 hover:bg-[#232736] transition shadow-sm"
            >
              {collapsed ? (
                <ChevronRight className="h-3.5 w-3.5" />
              ) : (
                <ChevronLeft className="h-3.5 w-3.5" />
              )}
            </button>
          </div>

          {/* Warm greeting block */}
          {!collapsed && (
            <div className="px-5 pt-1 pb-5">
              <div className="text-[22px] leading-[1.15] font-bold tracking-tight text-[#111318]">
                Welcome Back,
                <br />
                {firstName}
              </div>
              <div className="mt-2 flex items-center gap-2 text-xs text-[#6B7182]">
                <span
                  className={`h-2 w-2 rounded-full ${
                    sseConnected ? "bg-[#199962]" : "bg-[#D99B26]"
                  }`}
                />
                {sseConnected ? "Live watch active" : "Connecting live watch..."}
              </div>
            </div>
          )}

          {/* Grouped navigation */}
          <nav className="px-3.5 space-y-5 overflow-y-auto">
            {NAV_GROUPS.map((group) => (
              <div key={group.title} className="space-y-1">
                {!collapsed && (
                  <div className="px-3 pb-1 text-[11px] font-medium text-[#8B91A1]">
                    {group.title}
                  </div>
                )}
                {group.items.map(({ href, label, icon: Icon }) => {
                  const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
                  return (
                    <Link
                      key={href}
                      href={href}
                      title={collapsed ? label : undefined}
                      className={`flex items-center gap-3 px-2.5 py-2.5 rounded-2xl text-[13px] font-medium transition-all ${
                        active
                          ? "glass-nav-active"
                          : "text-[#4A5060] hover:bg-white/65 hover:text-[#111318]"
                      } ${collapsed ? "justify-center" : ""}`}
                    >
                      <span
                        className={`h-7 w-7 rounded-lg flex items-center justify-center shrink-0 ${
                          active ? "bg-white text-[#111318]" : "text-[#5C6273]"
                        }`}
                      >
                        <Icon className="h-4 w-4" />
                      </span>
                      {!collapsed && <span className="truncate">{label}</span>}
                    </Link>
                  );
                })}
              </div>
            ))}
          </nav>
        </div>

        {/* Bottom circular sign-out control */}
        <div className="p-4 flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={handleLogout}
            title="Sign out"
            className={`flex items-center gap-2.5 h-10 rounded-full btn-glass text-xs font-medium ${
              collapsed ? "w-10 justify-center px-0" : "px-4"
            }`}
          >
            <LogOut className="h-4 w-4 shrink-0" />
            {!collapsed && <span>Sign out</span>}
          </button>
        </div>
      </aside>

      {/* Main glass workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top floating header */}
        <header className="sticky top-0 z-20 px-6 lg:px-10 pt-4 pb-3 flex flex-wrap items-center justify-between gap-3">
          <form onSubmit={handleSearchSubmit} className="relative flex-1 min-w-[200px] max-w-xs">
            <Search className="h-4 w-4 text-[#5F6575] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search routes here..."
              className="w-full rounded-full glass-input pl-10 pr-9 py-2 text-xs shadow-[0_6px_18px_-12px_rgba(25,35,65,0.2)]"
            />
            <Sparkles className="h-3.5 w-3.5 text-[#5F6575] absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          </form>

          <div className="flex items-center gap-2.5">
            <div className="flex items-center rounded-full glass-panel p-1 gap-0.5">
              <Link
                href="/anomalies"
                title="Alerts"
                className="h-8 w-8 rounded-full flex items-center justify-center text-[#3D4250] hover:bg-white/80 transition"
              >
                <Bell className="h-4 w-4" />
              </Link>
              <Link
                href="/settings"
                title="Settings"
                className="h-8 w-8 rounded-full flex items-center justify-center text-[#3D4250] hover:bg-white/80 transition"
              >
                <Settings className="h-4 w-4" />
              </Link>
            </div>

            {user && (
              <Link
                href="/settings"
                className="flex items-center gap-2.5 rounded-full glass-panel pl-1.5 pr-3.5 py-1 hover:bg-white/85 transition"
              >
                <div className="h-8 w-8 rounded-full bg-gradient-to-br from-[#8B7BFF] to-[#5B8DEF] text-white text-xs font-bold flex items-center justify-center shrink-0">
                  {initial}
                </div>
                <div className="hidden sm:block leading-tight min-w-0">
                  <div className="text-xs font-semibold text-[#111318] truncate max-w-[140px]">
                    {user.full_name}
                  </div>
                  <div className="text-[10px] text-[#7B8192] truncate max-w-[140px]">
                    {user.email}
                  </div>
                </div>
              </Link>
            )}
          </div>
        </header>

        <main className="flex-1 min-w-0 px-6 lg:px-10 pb-10 pt-2 overflow-x-auto">{children}</main>
      </div>
    </div>
  );
}
