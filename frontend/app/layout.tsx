import type { Metadata } from "next";
import { SessionProvider } from "@/components/session";
import { Shell } from "@/components/shell";
import "./globals.css";

export const metadata: Metadata = {
  title: "ASTTA | Security Triage",
  description: "Review security alerts, triage reports, and execution traces.",
};

export default function Layout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en">
    <body><SessionProvider><Shell>{children}</Shell></SessionProvider></body>
  </html>;
}
