"use client";

import { Activity, ChartNoAxesCombined, History, LockKeyhole, Moon, Radar, Sun, X } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState, type FormEvent, type ReactNode } from "react";
import { operatorAccess } from "@/lib/api";
import { useSession } from "./session";
import { Button, ErrorMessage } from "./ui";

const nav = [
  { title: "Triage", href: "/", icon: Activity },
  { title: "Traces", href: "/traces", icon: History },
  { title: "Metrics", href: "/metrics", icon: ChartNoAxesCombined },
];

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const { secret, setSecret } = useSession();
  const [light, setLight] = useState(false);
  const [accessOpen, setAccessOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function authorize(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await operatorAccess(password);
      setSecret(password);
      setPassword("");
      setAccessOpen(false);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Operator access failed.");
    } finally {
      setBusy(false);
    }
  }

  return <div className="app-shell" data-theme={light ? "light" : "dark"}>
    <a className="skip-link" href="#main-content">Skip to content</a>
    <header className="topbar">
      <div className="topbar-inner">
        <Link className="brand" href="/" aria-label="ASTTA home">
          <span className="brand-mark"><Radar size={23} aria-hidden="true" /></span>
          <span>ASTTA<span className="brand-note">Security operations</span></span>
        </Link>
        <nav aria-label="Main navigation" className="navigation">
          {nav.map(({ title, href, icon: Icon }) => {
            const active = href === "/" ? path === href : path.startsWith(href);
            return <Link key={href} href={href} aria-current={active ? "page" : undefined}>
              <Icon size={17} aria-hidden="true" />{title}
            </Link>;
          })}
        </nav>
        <div className="topbar-actions">
          <Button className="icon-button" variant="quiet" aria-label={light ? "Use dark theme" : "Use light theme"}
            onClick={() => setLight(!light)}>
            {light ? <Moon size={18} aria-hidden="true" /> : <Sun size={18} aria-hidden="true" />}
          </Button>
          <Button variant="quiet" aria-expanded={accessOpen} aria-controls="operator-panel"
            onClick={() => setAccessOpen(!accessOpen)}>
            <LockKeyhole size={15} aria-hidden="true" /><span>Operator</span>
          </Button>
        </div>
      </div>
    </header>
    {accessOpen && <section className="access-panel" id="operator-panel" aria-labelledby="operator-title">
      <div className="section-heading">
        <h2 id="operator-title">Operator access</h2>
        <Button variant="quiet" className="icon-button" aria-label="Close operator access" onClick={() => setAccessOpen(false)}>
          <X size={18} aria-hidden="true" />
        </Button>
      </div>
      {secret ? <Button onClick={() => { setSecret(""); setAccessOpen(false); }}>Sign out</Button> :
        <form onSubmit={authorize} className="access-form">
          <label htmlFor="operator-password">Dashboard password</label>
          <input id="operator-password" type="password" autoComplete="current-password" value={password}
            onChange={(event) => setPassword(event.target.value)} required maxLength={256} />
          {error && <ErrorMessage message={error} />}
          <Button variant="primary" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</Button>
        </form>}
    </section>}
    <main id="main-content" tabIndex={-1} className="workspace">{children}</main>
  </div>;
}
