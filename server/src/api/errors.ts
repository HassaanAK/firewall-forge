/**
 * Stable error codes. Clients get { error: { code, message, details? } } — never a stack trace.
 */
import type { ErrorRequestHandler } from "express";
import { ZodError } from "zod";
import { IpParseError } from "../engine/ip.js";

export const ErrorCodes = {
  VALIDATION_FAILED: 400,
  UNAUTHENTICATED: 401,
  FORBIDDEN: 403,
  CSRF_FAILED: 403,
  NOT_FOUND: 404,
  PAYLOAD_TOO_LARGE: 413,
  UNSUPPORTED_MEDIA_TYPE: 415,
  RATE_LIMITED: 429,
  INTERNAL: 500,
} as const;
export type ErrorCode = keyof typeof ErrorCodes;

export class AppError extends Error {
  constructor(
    public code: ErrorCode,
    message: string,
    public details?: unknown,
  ) {
    super(message);
  }
}

export const errorHandler: ErrorRequestHandler = (err, req, res, _next) => {
  let e: AppError;
  if (err instanceof AppError) e = err;
  else if (err instanceof ZodError)
    e = new AppError(
      "VALIDATION_FAILED",
      "Input failed validation",
      err.issues.slice(0, 20).map((i) => ({ path: i.path.join("."), message: i.message })),
    );
  else if (err instanceof IpParseError) e = new AppError("VALIDATION_FAILED", err.message);
  else if (err?.type === "entity.too.large") e = new AppError("PAYLOAD_TOO_LARGE", "Request body is too large");
  else if (err?.type === "entity.parse.failed") e = new AppError("VALIDATION_FAILED", "Body is not valid JSON");
  else {
    // Log internally with a correlation id; expose only the id.
    const ref = Math.random().toString(36).slice(2, 10);
    console.error(`[${ref}] ${req.method} ${req.path}`, err);
    e = new AppError("INTERNAL", `Unexpected error (ref ${ref})`);
  }
  res.status(ErrorCodes[e.code]).json({ error: { code: e.code, message: e.message, details: e.details } });
};
