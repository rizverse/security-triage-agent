import type { ReactNode } from "react";
export { Button } from "./ui/button";

export function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  return <span className={`badge tone-${tone}`}>{children}</span>;
}

export function Empty({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) {
  return <div className="empty">
    <div className="empty-icon" aria-hidden="true">{icon}</div>
    <p className="empty-title">{title}</p>
    <p className="muted">{children}</p>
  </div>;
}

export function ErrorMessage({ message }: { message: string }) {
  return <p className="error-box" role="alert">{message}</p>;
}

export function label(value: string) {
  return value.replaceAll("_", " ").replace(/^./, (initial) => initial.toUpperCase());
}

export function duration(ms: number) {
  return ms >= 1000 ? (ms / 1000).toFixed(2) + " s" : Math.round(ms) + " ms";
}
