"use client";

import { createContext, useContext, useState, type ReactNode } from "react";
import type { Report, Step } from "@/lib/api";

export interface DemoRun {
  report: Report;
  steps: Step[];
}

interface Session {
  secret: string;
  setSecret: (secret: string) => void;
  demos: DemoRun[];
  saveDemo: (run: DemoRun) => void;
}

const SessionContext = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [secret, setSecret] = useState("");
  const [demos, setDemos] = useState<DemoRun[]>([]);

  function saveDemo(run: DemoRun) {
    setDemos((current) => [run, ...current].slice(0, 20));
  }

  return <SessionContext.Provider value={{ secret, setSecret, demos, saveDemo }}>
    {children}
  </SessionContext.Provider>;
}

export function useSession() {
  const session = useContext(SessionContext);
  if (!session) throw new Error("Dashboard session provider is unavailable.");
  return session;
}
