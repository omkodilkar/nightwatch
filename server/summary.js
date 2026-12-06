/**
 * Analyst summary.
 *
 * The AI writes prose. It does not decide anything. If the key is missing, the
 * provider is slow, or it errors inside four seconds, the deterministic template
 * ships instead and the badge says so. Pull the cable and the report still reads.
 *
 * The template is capped at three sentences on purpose: the console clamps the
 * brief to three lines, and every one of those lines has to be a claim the
 * server can back with an outcome field. The Shift report shows the same text
 * unclamped, so nothing is lost.
 */

const DEFAULT_TIMEOUT_MS = 4_000;
const DEFAULT_MODEL = "gpt-4o-mini";
const DEFAULT_BASE_URL = "https://api.openai.com/v1";
const MAX_CHARS = 1_200;

const SYSTEM = [
  "You are Nightwatch's overnight security analyst.",
  "Write a terse shift brief of at most three sentences from the JSON facts provided.",
  "State what happened, what the engine handled alone, what needed human or timeout assistance, and what still needs a human.",
  "Mention any deferred action and say the destructive action was NOT executed.",
  "Only claim containment that the outcome fields support.",
  "Never claim a paid API is required: an AI provider is optional and a deterministic report exists without one.",
  "No greeting, no bullets, no markdown, no preamble. Plain sentences only.",
].join(" ");

const secs = (ms) =>
  ms == null ? "not yet measured" : ms < 1000 ? `${Math.round(ms)}ms` : `${(ms / 1000).toFixed(1)}s`;

/** Deterministic report. Same facts in, same words out. At most three sentences. */
export function buildTemplate(digest) {
  const m = digest.metrics ?? {};
  const windowSec = Math.round((digest.windowMs ?? 90_000) / 1000);
  const incidents = digest.incidents ?? [];
  const awaiting = incidents.filter((i) => i.status === "awaiting");

  const outcomes = m.outcomes ?? {};
  const assisted = outcomes.assisted ?? m.assisted ?? 0;
  const deferred = outcomes.deferred ?? m.deferred ?? 0;
  const settled =
    m.settled ??
    (outcomes.engine ?? 0) + assisted + (outcomes.human ?? 0) + deferred;
  const autonomy = m.autonomy == null ? "not yet measurable" : `${m.autonomy}%`;

  const sentences = [];

  sentences.push(
    `Since this board started, ${m.alerts ?? 0} alerts were grouped into ${m.incidents ?? 0} incidents (correlation window ${windowSec}s).`
  );

  const needs = awaiting.length
    ? `${awaiting.length} incident${awaiting.length === 1 ? "" : "s"} still need${awaiting.length === 1 ? "s" : ""} a decision`
    : "Nothing is waiting on a decision";
  const help = assisted
    ? `${assisted} settled with human, timeout-policy or mode-switch assistance`
    : "no incident needed assistance";
  const held = deferred
    ? `${deferred} deferred with no destructive action taken`
    : "nothing was deferred";
  sentences.push(`${needs}; ${help}; ${held}.`);

  sentences.push(
    `Engine-only time to contain is ${secs(m.timeToContainMs)}, and autonomy is ${autonomy} across ${settled} settled incident${settled === 1 ? "" : "s"}.`
  );

  return sentences.slice(0, 3).join(" ");
}

/**
 * @param {object} digest facts from store.digest()
 * @returns {Promise<{text:string, source:"ai"|"template", reason:string|null, generatedAt:number, latencyMs:number|null, model:string|null}>}
 */
export async function generateSummary(digest, options = {}) {
  const template = buildTemplate(digest);
  const started = Date.now();

  const fallback = (reason) => ({
    text: template,
    source: "template",
    reason,
    generatedAt: Date.now(),
    latencyMs: Date.now() - started,
    model: null,
  });

  const apiKey = options.apiKey ?? process.env.OPENAI_API_KEY;
  if (!apiKey) return fallback("no api key configured");

  const baseUrl = (options.baseUrl ?? process.env.OPENAI_BASE_URL ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const model = options.model ?? process.env.OPENAI_MODEL ?? DEFAULT_MODEL;
  const timeoutMs = Number(
    options.timeoutMs ?? process.env.NW_SUMMARY_TIMEOUT_MS ?? DEFAULT_TIMEOUT_MS
  );

  try {
    const response = await fetch(`${baseUrl}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        temperature: 0.2,
        max_tokens: 220,
        messages: [
          { role: "system", content: SYSTEM },
          { role: "user", content: JSON.stringify(digest) },
        ],
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) return fallback(`provider returned ${response.status}`);

    const data = await response.json();
    const text = String(data?.choices?.[0]?.message?.content ?? "").trim();
    if (!text) return fallback("provider returned an empty completion");

    return {
      text: text.slice(0, MAX_CHARS),
      source: "ai",
      reason: null,
      generatedAt: Date.now(),
      latencyMs: Date.now() - started,
      model,
    };
  } catch (error) {
    const timedOut =
      error?.name === "TimeoutError" || error?.name === "AbortError" || error?.code === "ABORT_ERR";
    return fallback(
      timedOut ? `ai timed out after ${timeoutMs}ms` : `ai call failed: ${error?.message ?? "unknown error"}`
    );
  }
}
