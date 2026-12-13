export interface SseFrame {
  event: string;
  data: string;
}

/** Decode complete SSE frames without waiting for the response to close. */
export async function* readSse(stream: ReadableStream<Uint8Array>): AsyncGenerator<SseFrame> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let pending = "";
  let event = "message";
  let data: string[] = [];
  let ended = false;
  try {
    for (;;) {
      const chunk = await reader.read();
      ended = chunk.done;
      pending += decoder.decode(chunk.value, { stream: !ended });
      let lineEnd = pending.search(/[\r\n]/);
      while (lineEnd >= 0) {
        if (!ended && lineEnd === pending.length - 1 && pending[lineEnd] === "\r") break;
        const line = pending.slice(0, lineEnd);
        const width = pending.slice(lineEnd, lineEnd + 2) === "\r\n" ? 2 : 1;
        pending = pending.slice(lineEnd + width);
        if (!line) {
          if (data.length) yield { event, data: data.join("\n") };
          event = "message";
          data = [];
        } else if (line.startsWith("event:")) {
          event = line.slice(6).replace(/^ /, "");
        } else if (line.startsWith("data:")) {
          data.push(line.slice(5).replace(/^ /, ""));
        }
        lineEnd = pending.search(/[\r\n]/);
      }
      if (ended) return;
    }
  } finally {
    if (!ended) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
