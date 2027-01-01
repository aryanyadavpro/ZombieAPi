"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { ApiError, apiFetch } from "@/lib/api-client";
import type { ServiceItem, SpecItem } from "@/types/api";

interface SpecOperationItem {
  id: string;
  method: string;
  path_template: string;
  is_deprecated: boolean;
  sunset_at: string | null;
  requires_auth: boolean;
  allowed_query_params: string[];
}

interface SpecDetailData {
  spec: SpecItem;
  operations: SpecOperationItem[];
}

interface WebhookClientItem {
  id: string;
  name: string;
  service_id: string;
  secret_prefix: string;
  is_active: boolean;
  last_used_at: string | null;
}

interface WebhookCreated {
  id: string;
  name: string;
  secret_prefix: string;
  webhook_secret: string;
}

export default function SpecsPage() {
  const queryClient = useQueryClient();
  const [serviceId, setServiceId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [url, setUrl] = useState("");
  const [webhookName, setWebhookName] = useState("");
  const [oneTimeSecret, setOneTimeSecret] = useState<WebhookCreated | null>(null);
  const [inspectSpecId, setInspectSpecId] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const { data: services } = useQuery({
    queryKey: ["services"],
    queryFn: () => apiFetch<ServiceItem[]>("/api/proxy/services"),
  });
  const { data: specs } = useQuery({
    queryKey: ["specs"],
    queryFn: () => apiFetch<SpecItem[]>("/api/proxy/specs"),
  });
  const { data: webhooks } = useQuery({
    queryKey: ["webhooks"],
    queryFn: () => apiFetch<WebhookClientItem[]>("/api/proxy/webhooks/clients"),
    retry: false,
  });
  const { data: specDetail } = useQuery({
    queryKey: ["spec-detail", inspectSpecId],
    queryFn: () => apiFetch<SpecDetailData>(`/api/proxy/specs/${inspectSpecId}`),
    enabled: Boolean(inspectSpecId),
  });

  const selectedService = serviceId || services?.[0]?.id || "";

  const upload = useMutation({
    mutationFn: () => {
      if (!file || !selectedService) throw new Error("Select a website and file.");
      const form = new FormData();
      form.append("service_id", selectedService);
      form.append("file", file);
      return apiFetch("/api/proxy/specs/upload", { method: "POST", body: form });
    },
    onSuccess: () => {
      setMsg("API spec uploaded. Matching routes will turn Verified within ~15 seconds.");
      setFile(null);
      void queryClient.invalidateQueries({ queryKey: ["specs"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Upload failed."),
  });

  const importUrl = useMutation({
    mutationFn: () =>
      apiFetch("/api/proxy/specs/import-url", {
        method: "POST",
        body: JSON.stringify({ service_id: selectedService, url }),
      }),
    onSuccess: () => {
      setMsg("API spec imported safely from URL.");
      setUrl("");
      void queryClient.invalidateQueries({ queryKey: ["specs"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "URL import failed or blocked."),
  });

  const deleteSpec = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/proxy/specs/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setMsg("API spec removed.");
      setInspectSpecId(null);
      void queryClient.invalidateQueries({ queryKey: ["specs"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Delete failed."),
  });

  const createWebhook = useMutation({
    mutationFn: () =>
      apiFetch<WebhookCreated>("/api/proxy/webhooks/clients", {
        method: "POST",
        body: JSON.stringify({ name: webhookName, service_id: selectedService }),
      }),
    onSuccess: (created) => {
      setOneTimeSecret(created);
      setWebhookName("");
      setMsg("Webhook created — copy the secret now (shown only once).");
      void queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Could not create webhook."),
  });

  const rotateWebhook = useMutation({
    mutationFn: (id: string) =>
      apiFetch<WebhookCreated>(`/api/proxy/webhooks/clients/${id}/rotate`, { method: "POST" }),
    onSuccess: (rotated) => {
      setOneTimeSecret(rotated);
      setMsg("Webhook secret rotated — copy the new secret now (shown only once).");
      void queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Rotation failed."),
  });

  function onUpload(e: FormEvent) {
    e.preventDefault();
    upload.mutate();
  }
  function onImportUrl(e: FormEvent) {
    e.preventDefault();
    importUrl.mutate();
  }
  function onCreateWebhook(e: FormEvent) {
    e.preventDefault();
    createWebhook.mutate();
  }

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-1">
        <h1 className="text-3xl font-bold tracking-tight text-[#111318]">API Catalog</h1>
        <p className="text-sm text-[#6B7182]">
          Upload your official OpenAPI file (.yaml or .json) so ZombieAPI knows which routes belong
          on each website.
        </p>
      </div>

      {msg && (
        <div className="glass-panel rounded-2xl px-4 py-3 text-xs font-medium text-[#1A589E] border border-[#C6DFF9] bg-[#E7F2FE]/80">
          {msg}
        </div>
      )}

      {oneTimeSecret && (
        <div className="rounded-[24px] border border-[#F4DDA3] bg-[#FFF5DE]/90 p-5 space-y-2 text-xs">
          <div className="font-semibold text-[#8F5C06]">
            One-time secret for &ldquo;{oneTimeSecret.name}&rdquo; — save it securely now:
          </div>
          <div className="font-mono bg-white/90 border border-[#F4DDA3] rounded-xl px-4 py-2.5 break-all text-[#146340]">
            {oneTimeSecret.webhook_secret}
          </div>
          <button
            onClick={() => setOneTimeSecret(null)}
            className="text-[#8F5C06] underline text-xs font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form onSubmit={onUpload} className="glass-panel rounded-[26px] p-6 space-y-4">
          <h2 className="text-sm font-semibold text-[#111318]">Upload spec file</h2>
          <select
            value={selectedService}
            onChange={(e) => setServiceId(e.target.value)}
            className="w-full rounded-2xl glass-input px-4 py-2.5 text-xs"
          >
            {services?.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.environment})
              </option>
            ))}
          </select>
          <input
            type="file"
            accept=".yaml,.yml,.json"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="w-full text-xs text-[#4A5060] file:mr-3 file:rounded-full file:border file:border-[#111318]/10 file:bg-white/85 file:px-4 file:py-1.5 file:text-xs file:font-medium file:text-[#111318] hover:file:bg-white"
          />
          <button
            type="submit"
            disabled={!file || !selectedService}
            className="px-5 py-2 rounded-full text-xs font-semibold btn-dark"
          >
            Upload file
          </button>
        </form>

        <form onSubmit={onImportUrl} className="glass-panel rounded-[26px] p-6 space-y-4">
          <h2 className="text-sm font-semibold text-[#111318]">Import from HTTPS link</h2>
          <input
            type="url"
            placeholder="https://api.example.com/openapi.json"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="w-full rounded-2xl glass-input px-4 py-2.5 text-xs"
          />
          <p className="text-[11px] text-[#7B8192]">
            Protected against internal/private network links (max 5 MB).
          </p>
          <button
            type="submit"
            disabled={!url || !selectedService}
            className="px-5 py-2 rounded-full text-xs font-semibold btn-glass"
          >
            Import link
          </button>
        </form>
      </div>

      <div className="glass-panel rounded-[26px] overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="glass-table-head text-[11px] uppercase tracking-wider">
            <tr>
              <th className="px-5 py-3.5 font-semibold">Title</th>
              <th className="px-5 py-3.5 font-semibold">Version</th>
              <th className="px-5 py-3.5 font-semibold">Format</th>
              <th className="px-5 py-3.5 font-semibold">Fingerprint</th>
              <th className="px-5 py-3.5 font-semibold text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="glass-divider text-xs">
            {specs?.length === 0 && (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-[#7B8192] text-center">
                  No API specs uploaded yet. Upload one above to verify your routes.
                </td>
              </tr>
            )}
            {specs?.map((s) => (
              <tr key={s.id} className="hover:bg-white/45 transition">
                <td className="px-5 py-3.5 font-semibold text-[#111318]">{s.title}</td>
                <td className="px-5 py-3.5 text-[#4A5060]">{s.version}</td>
                <td className="px-5 py-3.5 uppercase text-[#7B8192]">{s.spec_format}</td>
                <td className="px-5 py-3.5 font-mono text-[#7B8192]">
                  {s.spec_sha256.slice(0, 14)}…
                </td>
                <td className="px-5 py-3.5 text-right space-x-2">
                  <button
                    onClick={() => setInspectSpecId(s.id)}
                    className="px-3 py-1.5 rounded-full btn-glass text-xs font-medium"
                  >
                    View routes
                  </button>
                  <button
                    onClick={() => deleteSpec.mutate(s.id)}
                    className="px-3 py-1.5 rounded-full btn-danger-soft text-xs font-medium"
                  >
                    Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {specDetail && (
        <div className="glass-panel rounded-[26px] p-6 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#111318]">
              Routes in {specDetail.spec.title} (v{specDetail.spec.version})
            </h2>
            <button
              onClick={() => setInspectSpecId(null)}
              className="text-xs font-medium text-[#6B7182] hover:text-[#111318]"
            >
              Close
            </button>
          </div>
          <div className="space-y-1.5 text-xs">
            {specDetail.operations.map((op) => (
              <div
                key={op.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#111318]/[0.06] bg-white/70 px-4 py-2.5"
              >
                <span className="font-mono text-[#111318]">
                  <strong className="mr-2">{op.method}</strong>
                  {op.path_template}
                </span>
                <div className="flex items-center gap-2">
                  {op.is_deprecated && (
                    <span className="px-2.5 py-0.5 rounded-full bg-[#FDECEF] text-[#A92139] border border-[#F5C6CF] text-[11px] font-semibold">
                      Retiring
                    </span>
                  )}
                  <span className="text-[#6B7182]">
                    {op.requires_auth ? "Login needed" : "Public"}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {webhooks && (
        <div className="glass-panel rounded-[26px] p-6 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[#111318]">Auto-sync Webhooks (CI/CD)</h2>
            <p className="text-xs text-[#7B8192]">
              Let GitHub Actions push your latest spec automatically whenever you deploy.
            </p>
          </div>
          <form onSubmit={onCreateWebhook} className="flex flex-wrap gap-2">
            <input
              value={webhookName}
              onChange={(e) => setWebhookName(e.target.value)}
              placeholder="github-actions-my-app"
              required
              className="rounded-full glass-input px-4 py-2 text-xs flex-1 min-w-52"
            />
            <button
              type="submit"
              disabled={!selectedService || !webhookName.trim()}
              className="px-4 py-2 rounded-full text-xs font-semibold btn-mint-soft disabled:opacity-45"
            >
              Create webhook
            </button>
          </form>
          <div className="space-y-2 text-xs">
            {webhooks.map((w) => (
              <div
                key={w.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#111318]/[0.06] bg-white/70 px-4 py-2.5"
              >
                <div>
                  <span className="font-semibold text-[#111318]">{w.name}</span>
                  <span className="font-mono text-[#7B8192] ml-3">prefix: {w.secret_prefix}…</span>
                </div>
                <button
                  onClick={() => rotateWebhook.mutate(w.id)}
                  className="px-3 py-1 rounded-full btn-amber-soft text-xs font-medium"
                >
                  Rotate secret
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
