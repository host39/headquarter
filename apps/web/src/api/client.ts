import { errorResponseSchema, REQUEST_ID_HEADER } from "@headquarter/contracts";
import { getToken, setToken } from "@web/auth/token";
import { reveal } from "@web/lib/reveal";
import { log } from "@web/logging";

type ResponseSchema<T> = {
  parse: (body: unknown) => T;
};

type RequestOptions = {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** Sent as JSON. */
  json?: unknown;
  signal?: AbortSignal;
  cache?: RequestCache;
  anonymous?: boolean;
  /** A fresh session to check before it is stored in this browser. */
  session?: string;
};

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
    readonly requestId?: string,
    readonly retryAfter?: number
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** What to tell the person about a failure. */
export function describe(error: unknown): string {
  if (error instanceof ApiError) {
    return error.status === 429 && error.retryAfter !== undefined
      ? `${error.message} Try again in ${error.retryAfter} seconds.`
      : error.message;
  }
  // `fetch` throws a `TypeError` when no answer comes.
  if (error instanceof TypeError) return "Headquarter cannot be reached.";
  if (error instanceof DOMException && error.name === "NotAllowedError") {
    return "The security key prompt was canceled or timed out. Try again.";
  }
  return error instanceof Error ? error.message : "Something went wrong.";
}

/** What a proxy means when the server behind it is down or still starting. */
const NO_ANSWER = [502, 503, 504];

const withoutAnswer = (status: number) =>
  NO_ANSWER.includes(status)
    ? "The server is not answering. Try again in a moment."
    : `Request failed with status ${status}`;

async function readError(response: Response): Promise<ApiError> {
  const requestId = response.headers.get(REQUEST_ID_HEADER) ?? undefined;
  const parsed = errorResponseSchema.safeParse(await response.json().catch(() => undefined));
  const message = parsed.success ? parsed.data.error : withoutAnswer(response.status);
  const retry = response.headers.get("Retry-After");
  const retryAfter = retry !== null && /^\d+$/.test(retry) ? Number(retry) : undefined;
  return new ApiError(message, response.status, parsed.data?.code, requestId, retryAfter);
}

/** Sends a request and answers the raw response of a success. */
export async function send(path: string, options: RequestOptions = {}): Promise<Response> {
  const headers = new Headers();
  const token = options.anonymous ? null : (options.session ?? getToken());
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (options.json !== undefined) headers.set("Content-Type", "application/json");
  const response = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body: options.json === undefined ? undefined : JSON.stringify(options.json),
    signal: options.signal,
    cache: options.cache,
    credentials: options.anonymous ? "omit" : undefined,
    referrerPolicy: options.anonymous ? "no-referrer" : undefined,
    redirect: options.anonymous ? "error" : undefined,
  });
  if (response.ok) return response;

  const error = await readError(response);
  // The session ended. A wrong password has a code of its own.
  if (token && error.status === 401 && error.code === "UNAUTHORIZED" && token === getToken()) {
    setToken(null);
  }
  log("warn", "web.api.request.failed", {
    // The query stays out: it can carry what people search for.
    path: path.split("?")[0].replace(/^\/api\/v1\/apps\/[^/]+\/pin$/, "/api/v1/apps/{key}/pin"),
    status: error.status,
    code: error.code,
    requestId: error.requestId,
  });
  throw error;
}

export async function apiFetch<T>(
  path: string,
  schema: ResponseSchema<T>,
  options?: RequestOptions
): Promise<T> {
  const response = await send(path, options);
  return schema.parse(JSON.parse(await response.text(), (_key, value) => reveal(value)));
}

/** `path` with the values that are set as its query. */
export function withQuery(
  path: string,
  values: Record<string, string | number | boolean | null | undefined>
): string {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== "") query.set(name, String(value));
  }
  const text = query.toString();
  return text ? `${path}?${text}` : path;
}
