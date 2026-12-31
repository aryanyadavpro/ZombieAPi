import type { Metadata } from "next";
import { headers } from "next/headers";
import { Providers } from "@/components/providers";
import "./globals.css";

export const metadata: Metadata = {
  title: "Zombie API Discovery & Defence Platform",
  description: "API Security & Governance — Shadow/Zombie discovery and Kong policy quarantine.",
};

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // Read CSP nonce propagated by middleware for Next.js dynamic rendering.
  await headers();
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
