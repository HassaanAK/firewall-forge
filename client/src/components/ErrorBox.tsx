import type { ApiError } from "../api";
import { describeErrorPath } from "../policy";

/** Shows a stable error code, the safe message, and field-level details from the server. */
export function ErrorBox({ error, policy }: { error: unknown; policy?: { rules?: { id?: unknown }[] } }) {
  if (!error) return null;
  const e = error as ApiError;
  return (
    <div className="error" role="alert">
      <strong>{e.code ?? "Error"}:</strong> {e.message}
      {e.details && e.details.length > 0 && (
        <ul>
          {e.details.map((d, i) => (
            <li key={i}>
              <code>{describeErrorPath(d.path, policy)}</code> — {d.message}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
