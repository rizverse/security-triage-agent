import { TraceView } from "@/components/traces";

export default async function TracePage({ params, searchParams }: {
  params: Promise<{ traceId: string }>;
  searchParams: Promise<{ demo?: string }>;
}) {
  return <TraceView id={(await params).traceId} demo={(await searchParams).demo === "1"} />;
}
