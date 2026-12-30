import { mkdtempSync } from "node:fs"
import { createServer, type Socket } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { FetchLike } from "../src/client.ts"

export interface Captured {
  url: string
  headers: Record<string, string>
  body: any
}

export function mockFetch(
  responder: (body: any, n: number) => { status?: number; json?: unknown; text?: string; delayMs?: number; throws?: Error },
): { fetch: FetchLike; calls: Captured[] } {
  const calls: Captured[] = []
  const fetch: FetchLike = async (url, init) => {
    const body = JSON.parse(String(init.body))
    calls.push({ url, headers: init.headers as Record<string, string>, body })
    const r = responder(body, calls.length)
    if (r.throws) throw r.throws
    if (r.delayMs) {
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, r.delayMs)
        init.signal?.addEventListener("abort", () => {
          clearTimeout(t)
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }))
        })
      })
    }
    const text = r.text ?? JSON.stringify(r.json ?? { status: "allow", findings: [] })
    return new Response(text, { status: r.status ?? 200, headers: { "content-type": "application/json" } })
  }
  return { fetch, calls }
}

export const ENV = {
  TRUSTGUARD_API_KEY: "tgk_test",
  TRUSTGUARD_DATA_URL: "https://tg.example.test/",
  TRUSTGUARD_OPENCODE_CONFIG: "/nonexistent/user.json",
  TRUSTGUARD_OPENCODE_SYSTEM_CONFIG: "/nonexistent/system.json",
  // The broker stays on ("auto") but there is none: the tests run as on a device without the TrustSensor agent,
  // whether or not this machine has one.
  TRUSTGUARD_BROKER_ENDPOINT: "/nonexistent/broker.sock",
}

export const silent = () => {}

export function blockResponse(signal = "dangerous_command", detector = "code_sanitation", reason?: string) {
  return {
    status: "block",
    trace_id: "tr_1",
    findings: [
      {
        source: { kind: "detector", detector_name: detector },
        signal: { type: signal, confidence: 0.97 },
        outcome: { action: "block" },
        ...(reason === undefined ? {} : { evidence: { public_reason: reason } }),
      },
    ],
  }
}

/** A socket (or pipe) path in a fresh private directory, where nothing listens yet. */
export function brokerPath(): string {
  if (process.platform === "win32") return `\\\\.\\pipe\\trustguard-test-${process.pid}-${Math.random().toString(36).slice(2)}`
  return join(mkdtempSync(join(tmpdir(), "tg-broker-")), "broker.sock")
}

/** A fake TrustSensor broker: records each request line and answers every one with `answer`. */
export async function fakeBroker(answer: string | null, endpoint = brokerPath()): Promise<{ endpoint: string; requests: any[]; close: () => Promise<void> }> {
  const requests: any[] = []
  const conns = new Set<Socket>()
  const server = createServer((conn) => {
    conns.add(conn)
    conn.on("close", () => conns.delete(conn))
    let buf = ""
    conn.on("data", (chunk) => {
      buf += chunk.toString("utf8")
      const nl = buf.indexOf("\n")
      if (nl < 0) return
      requests.push(JSON.parse(buf.slice(0, nl)))
      // null: a broker that never answers.
      if (answer !== null) conn.end(answer + "\n")
    })
    conn.on("error", () => {})
  })
  await new Promise<void>((resolve) => server.listen(endpoint, resolve))
  const close = () =>
    new Promise<void>((resolve) => {
      for (const c of conns) c.destroy()
      server.close(() => resolve())
    })
  return { endpoint, requests, close }
}
