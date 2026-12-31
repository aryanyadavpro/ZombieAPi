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
      if (!file || !selectedService) throw new Error("Select a service and file.");
      const form = new FormData();
      form.append("service_id", selectedService);
      form.append("file", file);
      return apiFetch("/api/proxy/specs/upload", { method: "POST", body: form });
    },
    onSuccess: () => {
      setMsg("OpenAPI specification uploaded and indexed.");
      setFile(null);
      void queryClient.invalidateQueries({ queryKey: ["specs"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Upload failed"),
  });

  const importUrl = useMutation({
    mutationFn: () =>
      apiFetch("/api/proxy/specs/import-url", {
        method: "POST",
        body: JSON.stringify({ service_id: selectedService, url }),
      }),
    onSuccess: () => {
      setMsg("Specification imported safely from URL.");
      setUrl("");
      void queryClient.invalidateQueries({ queryKey: ["specs"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "URL import blocked/failed"),
  });

  const deleteSpec = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/proxy/specs/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      setMsg("Specification deleted and audited.");
      setInspectSpecId(null);
      void queryClient.invalidateQueries({ queryKey: ["specs"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Delete failed"),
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
      setMsg("Webhook client created — copy the HMAC secret now (shown once).");
      void queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Webhook creation failed"),
  });

  const rotateWebhook = useMutation({
    mutationFn: (id: string) =>
      apiFetch<WebhookCreated>(`/api/proxy/webhooks/clients/${id}/rotate`, { method: "POST" }),
    onSuccess: (rotated) => {
      setOneTimeSecret(rotated);
      setMsg("Webhook HMAC secret rotated — copy the new secret now (shown once).");
      void queryClient.invalidateQueries({ queryKey: ["webhooks"] });
    },
    onError: (e) => setMsg(e instanceof ApiError ? e.message : "Rotation failed"),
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
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">OpenAPI Spec Registry</h1>
        <p className="text-sm text-slate-400">
          Upload OpenAPI 3.0/3.1 YAML/JSON specs (max 5 MB, safe parser), import via SSRF-guarded
          HTTPS URL, or configure HMAC-signed CI/CD webhooks.
        </p>
      </div>

      {msg && (
        <div className="rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-4 py-2 text-xs text-indigo-200">
          {msg}
        </div>
      )}

      {oneTimeSecret && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 space-y-2 text-xs">
          <div className="font-bold text-amber-200">
            One-Time HMAC Secret for &ldquo;{oneTimeSecret.name}&rdquo; (store securely now):
          </div>
          <div className="font-mono bg-slate-950 border border-slate-700 rounded px-3 py-2 break-all text-emerald-300">
            {oneTimeSecret.webhook_secret}
          </div>
          <button
            onClick={() => setOneTimeSecret(null)}
            className="text-amber-200 underline text-xs"
          >
            Dismiss secret
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <form
          onSubmit={onUpload}
          className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
        >
          <h2 className="text-sm font-semibold">Upload Specification File</h2>
          <select
            value={selectedService}
            onChange={(e) => setServiceId(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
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
            className="w-full text-xs text-slate-300"
          />
          <button
            type="submit"
            disabled={!file || !selectedService}
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50"
          >
            Upload Spec
          </button>
        </form>

        <form
          onSubmit={onImportUrl}
          className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3"
        >
          <h2 className="text-sm font-semibold">Import From HTTPS URL (SSRF-Protected)</h2>
          <input
            type="url"
            placeholder="https://example.com/openapi.yaml"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
          />
          <button
            type="submit"
            disabled={!url || !selectedService}
            className="px-4 py-2 rounded-lg text-xs font-semibold bg-sky-600 hover:bg-sky-500 disabled:opacity-50"
          >
            Import Safely
          </button>
        </form>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-x-auto">
        <table className="w-full text-sm text-left">
          <thead className="border-b border-slate-800 text-xs text-slate-400 uppercase">
            <tr>
              <th className="px-4 py-3">Title</th>
              <th className="px-4 py-3">Version</th>
              <th className="px-4 py-3">Format</th>
              <th className="px-4 py-3">SHA-256</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {specs?.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-3 font-semibold">{s.title}</td>
                <td className="px-4 py-3">{s.version}</td>
                <td className="px-4 py-3 uppercase text-slate-400">{s.spec_format}</td>
                <td className="px-4 py-3 font-mono text-slate-400">{s.spec_sha256.slice(0, 16)}…</td>
                <td className="px-4 py-3 text-right space-x-2">
                  <button
                    onClick={() => setInspectSpecId(s.id)}
                    className="px-2.5 py-1 rounded bg-indigo-600/20 border border-indigo-500/40 text-indigo-200"
                  >
                    Inspect Ops
                  </button>
                  <button
                    onClick={() => deleteSpec.mutate(s.id)}
                    className="px-2.5 py-1 rounded bg-rose-600/15 border border-rose-500/30 text-rose-300"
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
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">
              Operations in {specDetail.spec.title} (v{specDetail.spec.version})
            </h2>
            <button
              onClick={() => setInspectSpecId(null)}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Close
            </button>
          </div>
          <div className="space-y-1.5 text-xs">
            {specDetail.operations.map((op) => (
              <div
                key={op.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
              >
                <span className="font-mono">
                  <strong className="mr-2">{op.method}</strong>
                  {op.path_template}
                </span>
                <div className="flex items-center gap-2">
                  {op.is_deprecated && (
                    <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 font-semibold">
                      DEPRECATED
                    </span>
                  )}
                  <span className="text-slate-400">
                    {op.requires_auth ? "Auth required" : "Public"}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {webhooks && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
          <h2 className="text-sm font-semibold">CI/CD Webhook Clients (HMAC-SHA256)</h2>
          <form onSubmit={onCreateWebhook} className="flex flex-wrap gap-2">
            <input
              value={webhookName}
              onChange={(e) => setWebhookName(e.target.value)}
              placeholder="github-actions-orders"
              required
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs flex-1 min-w-52"
            />
            <button
              type="submit"
              disabled={!selectedService || !webhookName.trim()}
              className="px-3 py-2 rounded-lg text-xs font-semibold bg-emerald-600/20 border border-emerald-500/40 text-emerald-200 disabled:opacity-50"
            >
              Create Webhook Client
            </button>
          </form>
          <div className="space-y-1.5 text-xs">
            {webhooks.map((w) => (
              <div
                key={w.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2"
              >
                <div>
                  <span className="font-semibold">{w.name}</span>
                  <span className="font-mono text-slate-400 ml-3">prefix: {w.secret_prefix}…</span>
                </div>
                <button
                  onClick={() => rotateWebhook.mutate(w.id)}
                  className="px-2.5 py-1 rounded bg-amber-600/20 border border-amber-500/40 text-amber-200"
                >
                  Rotate Secret
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
