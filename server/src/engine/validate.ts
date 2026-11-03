/**
 * FR-1 Rule editor: server-side validation and normalization.
 * Only data that passes here reaches the other engine stages.
 */
import { z } from "zod";
import { IpParseError, parseCidr, parseIPv4 } from "./ip.js";
import type { Packet, Policy } from "./types.js";

export const LIMITS = {
  maxRules: 500,
  maxNameLength: 80,
  maxCommentLength: 300,
} as const;

const cidrString = z
  .string()
  .min(1)
  .max(40)
  .superRefine((value, ctx) => {
    try {
      parseCidr(value);
    } catch (err) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: (err as IpParseError).message });
    }
  });

const port = z.number().int().min(1).max(65535);

// Names end up in exports and logs; forbid control characters (newline injection).
const safeName = z
  .string()
  .trim()
  .min(1)
  .max(LIMITS.maxNameLength)
  .regex(/^[^\x00-\x1f\x7f]+$/, "must not contain control characters");

const portRange = z
  .object({ from: port, to: port })
  .strict()
  .refine((r) => r.from <= r.to, { message: "port range 'from' must be <= 'to'" });

const ruleSchema = z
  .object({
    id: z
      .string()
      .min(1)
      .max(40)
      .regex(/^[A-Za-z0-9_-]+$/, "id may only contain letters, digits, '-' and '_'"),
    name: safeName,
    action: z.enum(["allow", "deny"]),
    protocol: z.enum(["tcp", "udp", "icmp", "any"]),
    src: cidrString,
    dst: cidrString,
    dstPorts: portRange.nullable(),
    enabled: z.boolean().default(true),
    comment: z.string().max(LIMITS.maxCommentLength).regex(/^[^\x00-\x1f\x7f]*$/, "must not contain control characters").optional(),
  })
  .strict()
  // Ports only mean something for tcp/udp; forbidding them elsewhere removes ambiguity.
  .refine((r) => r.dstPorts === null || r.protocol === "tcp" || r.protocol === "udp", {
    message: "dstPorts may only be set when protocol is tcp or udp",
    path: ["dstPorts"],
  });

export const policySchema = z
  .object({
    name: safeName,
    defaultAction: z.enum(["allow", "deny"]),
    rules: z.array(ruleSchema).max(LIMITS.maxRules),
  })
  .strict()
  .superRefine((policy, ctx) => {
    const seen = new Set<string>();
    policy.rules.forEach((rule, i) => {
      if (seen.has(rule.id)) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["rules", i, "id"], message: `duplicate rule id "${rule.id}"` });
      }
      seen.add(rule.id);
    });
  });

export const packetSchema = z
  .object({
    protocol: z.enum(["tcp", "udp", "icmp"]),
    src: z.string().max(15).refine(isIPv4, "src must be a single IPv4 address"),
    dst: z.string().max(15).refine(isIPv4, "dst must be a single IPv4 address"),
    dstPort: port.optional(),
  })
  .strict()
  .refine((p) => p.protocol === "icmp" || p.dstPort !== undefined, {
    message: "dstPort is required for tcp/udp",
    path: ["dstPort"],
  });

function isIPv4(value: string): boolean {
  try {
    parseIPv4(value);
    return true;
  } catch {
    return false;
  }
}

/** Validate untrusted input and return a policy with canonical addresses. */
export function normalizePolicy(input: unknown): Policy {
  const policy = policySchema.parse(input);
  return {
    ...policy,
    rules: policy.rules.map((r) => ({
      ...r,
      src: parseCidr(r.src).canonical,
      dst: parseCidr(r.dst).canonical,
      // ICMP has no ports; store null so comparisons stay consistent.
      dstPorts: r.protocol === "icmp" ? null : r.dstPorts,
    })),
  };
}

export function parsePacket(input: unknown): Packet {
  return packetSchema.parse(input);
}
