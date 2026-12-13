import assert from "node:assert/strict";
import { test } from "node:test";
import { readSse } from "../lib/sse";

function fragmented(...chunks: string[]) {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
      controller.close();
    },
  });
}

test("SSE handles split CRLF, multiline data, comments, and ordered events", async () => {
  const events = [];
  for await (const frame of readSse(fragmented(
    ": heartbeat\r\n\r\nevent: ste",
    "p\r\ndata: {\r\ndata: \"name\":\"parse\"}\r",
    "\n\r\nevent: report\ndata: {}\n\n",
  ))) events.push(frame);
  assert.deepEqual(events, [
    { event: "step", data: '{\n"name":"parse"}' },
    { event: "report", data: "{}" },
  ]);
});

test("SSE discards an incomplete terminal frame on disconnect", async () => {
  const events = [];
  for await (const frame of readSse(fragmented("event: report\ndata: {}"))) events.push(frame);
  assert.deepEqual(events, []);
});
