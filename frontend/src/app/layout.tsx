import "@fontsource/plus-jakarta-sans/400.css";
import "@fontsource/plus-jakarta-sans/500.css";
import "@fontsource/plus-jakarta-sans/600.css";
import "@fontsource/plus-jakarta-sans/700.css";
import type { Metadata } from "next";
import { headers } from "next/headers";
import { Providers } from "@/components/providers";
import "./globals.css";

export const metadata: Metadata = {
  title: "ZombieAPI — Simple API Safety Workspace",
  description: "Discover, understand, and safely protect every API route across your websites.",
};

export default async function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  // Read CSP nonce propagated by middleware for Next.js dynamic rendering.
  await headers();
  return (
    <html lang="en">
      <body className="min-h-screen glass-canvas text-[#111318] antialiased">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}