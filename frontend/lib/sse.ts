// EventSource cannot send an Authorization header, and putting a credential in
// the URL would leak it into logs. So: fetch, plus this small parser.

export interface SseMessage { id: string | null; data: string }

export function createSseParser(onMessage: (m: SseMessage) => void) {
  let buffer = "";
  return (chunk: string) => {
    buffer += chunk;
    let end: number;
    while ((end = buffer.indexOf("\n\n")) >= 0) {
      const block = buffer.slice(0, end);
      buffer = buffer.slice(end + 2);
      let id: string | null = null;
      const data: string[] = [];
      for (const line of block.split("\n")) {
        if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
        else if (line.startsWith("id:")) id = line.slice(3).trim();
      }
      if (data.length) onMessage({ id, data: data.join("\n") });
    }
  };
}

/** Reads a stream until aborted, reconnecting with backoff and resuming after the last event seen. */
export async function follow(
  open: (lastId: string | null, signal: AbortSignal) => Promise<Response>,
  handlers: { onMessage: (m: SseMessage) => void; onState: (live: boolean) => void },
  signal: AbortSignal,
) {
  let lastId: string | null = null;
  let delay = 1000;
  while (!signal.aborted) {
    try {
      const res = await open(lastId, signal);
      const reader = res.body!.getReader();
      const decoder = new TextDecoder();
      const parse = createSseParser((m) => {
        if (m.id) lastId = m.id;
        handlers.onMessage(m);
      });
      handlers.onState(true);
      delay = 1000;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        parse(decoder.decode(value, { stream: true }));
      }
    } catch (e) {
      const status = (e as { status?: number }).status;
      if (status === 401 || status === 403) break;
    }
    handlers.onState(false);
    if (signal.aborted) return;
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 30000);
  }
  handlers.onState(false);
}
