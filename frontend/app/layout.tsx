import type { Metadata } from "next";
import Script from "next/script";
import "@fontsource-variable/space-grotesk";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "./globals.css";
import { Shell } from "@/components/Shell";
import { SessionProvider } from "@/lib/session";

export const metadata: Metadata = {
  title: "NEXUS control plane",
  description: "Security gateway and control plane for AI agents using MCP tools.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Script src="/config.js" strategy="beforeInteractive" />
        <SessionProvider><Shell>{children}</Shell></SessionProvider>
      </body>
    </html>
  );
}
