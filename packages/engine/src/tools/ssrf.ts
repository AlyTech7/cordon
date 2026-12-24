import { lookup } from "node:dns/promises";

import { isBlockedIpClass, parseIpHost } from "./ip.js";

export interface SsrfFinding {
  readonly url: string;
  readonly reason: string;
  readonly host: string;
  readonly resolved?: string;
}

export type DnsResolver = (hostname: string) => Promise<readonly string[]>;

const BLOCKED_SCHEMES = new Set([
  "file",
  "gopher",
  "dict",
  "ftp",
  "ftps",
  "sftp",
  "jar",
  "netdoc",
  "ldap",
  "ldaps",
  "tftp",
]);

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "kubernetes",
  "kubernetes.default",
  "kubernetes.default.svc",
]);

const URL_CANDIDATE =
  /\b(?:[a-z][a-z0-9+.-]*:\/\/|\/\/)[^\s"'<>\\]+/gi;

export function extractUrls(text: string): string[] {
  return [...text.matchAll(URL_CANDIDATE)].map((match) => match[0]);
}

function hostnameFromUrl(raw: string): { scheme: string; host: string } | undefined {
  try {
    const normalized = raw.startsWith("//") ? `http:${raw}` : raw;
    const parsed = new URL(normalized);
    return {
      scheme: parsed.protocol.replace(":", "").toLowerCase(),
      host: parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase(),
    };
  } catch {
    const schemeMatch = /^([a-z][a-z0-9+.-]*):/i.exec(raw);
    const scheme = schemeMatch?.[1]?.toLowerCase() ?? "";
    return { scheme, host: "" };
  }
}

export function inspectUrlForSsrf(raw: string): SsrfFinding | undefined {
  const parsed = hostnameFromUrl(raw);
  if (parsed === undefined) {
    return { url: raw, reason: "unparseable_url", host: "" };
  }
  if (BLOCKED_SCHEMES.has(parsed.scheme)) {
    return {
      url: raw,
      reason: `blocked_scheme:${parsed.scheme}`,
      host: parsed.host,
    };
  }
  if (parsed.scheme !== "" && parsed.scheme !== "http" && parsed.scheme !== "https") {
    return {
      url: raw,
      reason: `non_http_scheme:${parsed.scheme}`,
      host: parsed.host,
    };
  }
  const host = parsed.host.replace(/\.$/, "");
  if (host.length === 0) {
    return { url: raw, reason: "empty_host", host };
  }
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith(".localhost") || host.endsWith(".internal")) {
    return { url: raw, reason: "blocked_hostname", host };
  }
  if (host === "0" || host === "0.0.0.0") {
    return { url: raw, reason: "unspecified_address", host, resolved: "0.0.0.0" };
  }
  const ip = parseIpHost(host);
  if (ip !== undefined && isBlockedIpClass(ip.classification)) {
    return {
      url: raw,
      reason: `blocked_ip_class:${ip.classification}`,
      host,
      resolved: ip.dotted ?? host,
    };
  }
  return undefined;
}

export async function defaultDnsResolver(hostname: string): Promise<readonly string[]> {
  const records = await lookup(hostname, { all: true, verbatim: true });
  return records.map((record) => record.address);
}

export async function inspectUrlForSsrfResolved(
  raw: string,
  resolver: DnsResolver = defaultDnsResolver,
): Promise<SsrfFinding | undefined> {
  const staticFinding = inspectUrlForSsrf(raw);
  if (staticFinding !== undefined) {
    return staticFinding;
  }
  const parsed = hostnameFromUrl(raw);
  if (parsed === undefined) {
    return { url: raw, reason: "unparseable_url", host: "" };
  }
  const host = parsed.host.replace(/\.$/, "");
  if (parseIpHost(host) !== undefined) {
    return undefined;
  }
  try {
    const addresses = await resolver(host);
    if (addresses.length === 0) {
      return { url: raw, reason: "dns_resolution_failed", host };
    }
    for (const address of addresses) {
      const ip = parseIpHost(address);
      if (ip !== undefined && isBlockedIpClass(ip.classification)) {
        return {
          url: raw,
          reason: `dns_rebinding:${ip.classification}`,
          host,
          resolved: ip.dotted ?? address,
        };
      }
    }
    return undefined;
  } catch {
    return { url: raw, reason: "dns_resolution_failed", host };
  }
}

export function scanSsrf(text: string): SsrfFinding[] {
  const findings: SsrfFinding[] = [];
  for (const url of extractUrls(text)) {
    const finding = inspectUrlForSsrf(url);
    if (finding !== undefined) {
      findings.push(finding);
    }
  }
  return findings;
}

export async function scanSsrfResolved(
  text: string,
  resolver: DnsResolver = defaultDnsResolver,
): Promise<SsrfFinding[]> {
  const findings: SsrfFinding[] = [];
  for (const url of extractUrls(text)) {
    const finding = await inspectUrlForSsrfResolved(url, resolver);
    if (finding !== undefined) {
      findings.push(finding);
    }
  }
  return findings;
}
