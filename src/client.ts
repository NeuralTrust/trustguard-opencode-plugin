import { NoBrokerError, viaBroker, type BrokerAnswer, type BrokerOptions } from "./broker.ts"
import { brokerEndpoint, type Config } from "./config.ts"

/** Wire body for POST /v1/evaluate (https://docs.neuraltrust.ai/trustguard/api/evaluate). */
export interface EvaluateRequest {
  payload: Record<string, unknown>
  direction: "input" | "output"
  protocol: "llm" | "mcp" | "all"
  session_id?: string
  consumer_id?: string
  attributes?: Record<string, unknown>
}

export interface Finding {
  source?: { kind?: string; plugin?: string; detector_name?: string; gate_name?: string; policy_id?: string }
  signal?: { type?: string; confidence?: number }
  outcome?: { action?: string }
  evidence?: Record<string, unknown>
  /** The control did not run; its evidence.reason is an internal code, not text for people. */
  not_executed?: boolean
}

export interface EvaluateResponse {
  status?: "allow" | "report" | "transform" | "ask" | "block" | "skip" | string
  findings?: Finding[]
  trace_id?: string
  request_id?: string
  transformed_payload?: Record<string, unknown> | null
}

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>

const MAX_RESPONSE_BYTES = 1 << 20

export class TrustGuardError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message)
    this.name = "TrustGuardError"
  }
}

/** No API key and no TrustSensor broker: nothing can evaluate. */
export class NoKeyError extends Error {
  constructor() {
    super("no API key and no TrustSensor broker")
    this.name = "NoKeyError"
  }
}

/**
 * Evaluates one payload: through the TrustSensor broker when it serves this hook on the device, else with the API
 * key at /v1/evaluate (NoKeyError without one). Detections come back as HTTP 200 (including `block`); any non-200,
 * network error, timeout or broker failure is thrown so the caller can apply the configured fail mode.
 */
export async function evaluate(
  cfg: Config,
  req: EvaluateRequest,
  fetchImpl: FetchLike = fetch,
  brokerOpts?: BrokerOptions,
): Promise<EvaluateResponse> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs)
  try {
    const body = JSON.stringify(req)
    const endpoint = brokerEndpoint(cfg)
    if (endpoint) {
      const answer = await viaBroker(endpoint, body, controller.signal, brokerOpts).catch((err: unknown) => {
        if (err instanceof NoBrokerError) return undefined
        if (controller.signal.aborted) throw new TrustGuardError(`call the TrustSensor broker: timed out after ${cfg.timeoutMs}ms`)
        throw new TrustGuardError((err as Error)?.message ?? String(err))
      })
      if (answer) return fromBroker(answer)
    }
    if (!cfg.apiKey) throw new NoKeyError()
    let res: Response
    try {
      res = await fetchImpl(`${cfg.dataURL}/v1/evaluate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${cfg.apiKey}`,
        },
        body,
        signal: controller.signal,
      })
    } catch (err) {
      if (controller.signal.aborted) throw new TrustGuardError(`call trustguard: timed out after ${cfg.timeoutMs}ms`)
      throw new TrustGuardError(`call trustguard: ${(err as Error)?.message ?? String(err)}`)
    }
    const text = (await res.text()).slice(0, MAX_RESPONSE_BYTES)
    if (res.status !== 200) {
      throw new TrustGuardError(`trustguard HTTP ${res.status}: ${truncate(text, 200)}`, res.status)
    }
    try {
      return JSON.parse(text) as EvaluateResponse
    } catch {
      throw new TrustGuardError("decode evaluate response: invalid JSON")
    }
  } finally {
    clearTimeout(timer)
  }
}

// TrustGuard's answer through the broker is handled as its HTTP answer, without the body in errors: the plugin
// never logs what the broker relays.
function fromBroker(answer: BrokerAnswer): EvaluateResponse {
  if (answer.status !== 200) throw new TrustGuardError(`trustguard HTTP ${answer.status}`, answer.status)
  if (!answer.body || typeof answer.body !== "object" || Array.isArray(answer.body)) {
    throw new TrustGuardError("decode evaluate response: invalid JSON")
  }
  return answer.body as EvaluateResponse
}

function truncate(s: string, n: number): string {
  return s.length <= n ? s : s.slice(0, n) + "…"
}
