/**
 * Strict IPv4 / CIDR helpers using unsigned 32-bit integer ranges.
 * A CIDR is represented as an inclusive [start, end] range.
 */

export interface IpRange {
  start: number; // inclusive, unsigned 32-bit
  end: number; // inclusive, unsigned 32-bit
  prefix: number; // 0..32
  /** Canonical text form, e.g. "10.0.0.0/8". */
  canonical: string;
}

export class IpParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IpParseError";
  }
}

const OCTET = /^(0|[1-9]\d{0,2})$/; // no leading zeros (avoids octal ambiguity)

/** Parse a dotted-quad IPv4 address into an unsigned 32-bit integer. */
export function parseIPv4(text: string): number {
  const parts = text.trim().split(".");
  if (parts.length !== 4) throw new IpParseError(`"${text}" is not a dotted-quad IPv4 address`);
  let value = 0;
  for (const part of parts) {
    if (!OCTET.test(part)) throw new IpParseError(`"${text}" has an invalid octet "${part}"`);
    const n = Number(part);
    if (n > 255) throw new IpParseError(`"${text}" has an octet above 255`);
    value = value * 256 + n; // multiplication keeps us unsigned (no bitwise sign issues)
  }
  return value;
}

export function formatIPv4(value: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(value / 2 ** shift) % 256).join(".");
}

/**
 * Parse "any", a single address ("10.0.0.1" => /32) or a CIDR ("10.0.0.0/8").
 * Host bits must be zero ("10.0.0.1/8" is rejected) so typos are caught early.
 */
export function parseCidr(text: string): IpRange {
  const t = text.trim().toLowerCase();
  if (t === "any") return { start: 0, end: 2 ** 32 - 1, prefix: 0, canonical: "any" };

  const [addrText, prefixText, extra] = t.split("/");
  if (extra !== undefined) throw new IpParseError(`"${text}" has more than one "/"`);

  const addr = parseIPv4(addrText);
  let prefix = 32;
  if (prefixText !== undefined) {
    if (!/^(0|[1-9]\d?)$/.test(prefixText)) throw new IpParseError(`"${text}" has an invalid prefix`);
    prefix = Number(prefixText);
    if (prefix > 32) throw new IpParseError(`"${text}" prefix must be 0-32`);
  }

  const size = 2 ** (32 - prefix);
  const start = Math.floor(addr / size) * size;
  if (start !== addr) {
    throw new IpParseError(
      `"${text}" has host bits set; did you mean ${formatIPv4(start)}/${prefix}?`,
    );
  }
  const canonical = prefix === 0 ? "any" : prefix === 32 ? formatIPv4(start) : `${formatIPv4(start)}/${prefix}`;
  return { start, end: start + size - 1, prefix, canonical };
}

export function rangeContainsIp(range: IpRange, ip: number): boolean {
  return ip >= range.start && ip <= range.end;
}

/** True when `inner` is fully inside `outer`. */
export function rangeIsSubset(inner: IpRange, outer: IpRange): boolean {
  return inner.start >= outer.start && inner.end <= outer.end;
}

export function rangesOverlap(a: IpRange, b: IpRange): boolean {
  return a.start <= b.end && b.start <= a.end;
}
