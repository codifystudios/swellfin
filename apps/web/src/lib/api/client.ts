import createClient from "openapi-fetch";

import type { paths } from "./schema";

const requestTimeout = 10_000;

export const api = createClient<paths>({
  baseUrl: window.location.origin,
  fetch: (request) =>
    fetch(request, {
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(requestTimeout)]),
    }),
});

export class ApiError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.code = code;
  }
}

type Result<T> = {
  data?: T;
  error?: { code: string; detail?: string };
  response: Response;
};

export function unwrap<T>({ data, error, response }: Result<T>): T {
  if (data === undefined) {
    throw new ApiError(
      error?.code ?? "internal_error",
      error?.detail ?? `Request failed with status ${response.status}.`,
    );
  }

  return data;
}
