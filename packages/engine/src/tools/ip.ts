export type IpClass =
  | "loopback"
  | "unspecified"
  | "link_local"
  | "private"
  | "multicast"
  | "metadata"
  | "public"
  | "invalid";

export interface ParsedIp {
  readonly version: 4 | 6;
  readonly bytes: readonly number[];
  readonly classification: IpClass;
  readonly dotted?: string | undefined;
}

function classifyV4(bytes: readonly number[]): IpClass {
  const a = bytes[0] ?? -1;
  const b = bytes[1] ?? -1;
  const c = bytes[2] ?? -1;
  const d = bytes[3] ?? -1;
  if (a === 127) return "loopback";
  if (a === 0) return "unspecified";
  if (a === 169 && b === 254 && c === 169 && d === 254) return "metadata";
  if (a === 169 && b === 254) return "link_local";
  if (a === 10) return "private";
  if (a === 192 && b === 168) return "private";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  if (a === 100 && b >= 64 && b <= 127) return "private";
  if (a >= 224) return "multicast";
  return "public";
}

function v4FromInt(value: number): number[] | undefined {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    return undefined;
  }
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ];
}

function parseDottedV4(host: string): number[] | undefined {
  const parts = host.split(".");
  if (parts.length < 2 || parts.length > 4) {
    return undefined;
  }
  const nums: number[] = [];
  for (const part of parts) {
    if (part.length === 0) {
      return undefined;
    }
    let value: number;
    if (/^0x[0-9a-fA-F]+$/.test(part)) {
      value = Number.parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      value = Number.parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      value = Number.parseInt(part, 10);
    } else {
      return undefined;
    }
    if (!Number.isFinite(value) || value < 0) {
      return undefined;
    }
    nums.push(value);
  }
  if (nums.some((n, index) => (index < nums.length - 1 ? n > 255 : false))) {
    return undefined;
  }
  if (nums.length === 4) {
    if ((nums[3] ?? 256) > 255) return undefined;
    return nums;
  }
  if (nums.length === 3) {
    const last = nums[2] ?? 0;
    if (last > 0xffff) return undefined;
    return [nums[0] ?? 0, nums[1] ?? 0, (last >> 8) & 0xff, last & 0xff];
  }
  if (nums.length === 2) {
    const last = nums[1] ?? 0;
    if (last > 0xffffff) return undefined;
    return [
      nums[0] ?? 0,
      (last >> 16) & 0xff,
      (last >> 8) & 0xff,
      last & 0xff,
    ];
  }
  return undefined;
}

export function parseIpv4Host(host: string): ParsedIp | undefined {
  const trimmed = host.trim().toLowerCase();
  if (/^\d+$/.test(trimmed)) {
    const bytes = v4FromInt(Number.parseInt(trimmed, 10));
    if (bytes === undefined) return undefined;
    return {
      version: 4,
      bytes,
      classification: classifyV4(bytes),
      dotted: bytes.join("."),
    };
  }
  if (/^0x[0-9a-f]+$/.test(trimmed)) {
    const bytes = v4FromInt(Number.parseInt(trimmed, 16));
    if (bytes === undefined) return undefined;
    return {
      version: 4,
      bytes,
      classification: classifyV4(bytes),
      dotted: bytes.join("."),
    };
  }
  if (/^0[0-7]+$/.test(trimmed) && trimmed.length > 1) {
    const bytes = v4FromInt(Number.parseInt(trimmed, 8));
    if (bytes === undefined) return undefined;
    return {
      version: 4,
      bytes,
      classification: classifyV4(bytes),
      dotted: bytes.join("."),
    };
  }
  const dotted = parseDottedV4(trimmed);
  if (dotted === undefined) {
    return undefined;
  }
  return {
    version: 4,
    bytes: dotted,
    classification: classifyV4(dotted),
    dotted: dotted.join("."),
  };
}

function expandIpv6(host: string): number[] | undefined {
  let raw = host.toLowerCase();
  if (raw.startsWith("[") && raw.endsWith("]")) {
    raw = raw.slice(1, -1);
  }
  const zone = raw.indexOf("%");
  if (zone !== -1) {
    raw = raw.slice(0, zone);
  }

  let ipv4Tail: number[] | undefined;
  const lastColon = raw.lastIndexOf(":");
  if (raw.includes(".") && lastColon !== -1) {
    const tail = raw.slice(lastColon + 1);
    const parsed = parseIpv4Host(tail);
    if (parsed === undefined) {
      return undefined;
    }
    ipv4Tail = [...parsed.bytes];
    raw = `${raw.slice(0, lastColon)}:${((parsed.bytes[0] ?? 0) << 8) | (parsed.bytes[1] ?? 0)}:${((parsed.bytes[2] ?? 0) << 8) | (parsed.bytes[3] ?? 0)}`;
    raw = raw.replace(
      /:(\d+):(\d+)$/,
      (_m, hi: string, lo: string) =>
        `:${Number(hi).toString(16)}:${Number(lo).toString(16)}`,
    );
  }

  const halves = raw.split("::");
  if (halves.length > 2) {
    return undefined;
  }
  const parseSide = (side: string): number[] | undefined => {
    if (side.length === 0) return [];
    const groups = side.split(":");
    const out: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) {
        return undefined;
      }
      out.push(Number.parseInt(group, 16));
    }
    return out;
  };
  const left = parseSide(halves[0] ?? "");
  const right = halves.length === 2 ? parseSide(halves[1] ?? "") : [];
  if (left === undefined || right === undefined) {
    return undefined;
  }
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 && missing !== 0) {
    return undefined;
  }
  if (missing < 0) {
    return undefined;
  }
  const groups = [...left, ...Array.from({ length: halves.length === 2 ? missing : 0 }, () => 0), ...right];
  if (groups.length !== 8) {
    return undefined;
  }
  const bytes: number[] = [];
  for (const group of groups) {
    bytes.push((group >> 8) & 0xff, group & 0xff);
  }
  if (ipv4Tail !== undefined) {
    bytes[12] = ipv4Tail[0] ?? 0;
    bytes[13] = ipv4Tail[1] ?? 0;
    bytes[14] = ipv4Tail[2] ?? 0;
    bytes[15] = ipv4Tail[3] ?? 0;
  }
  return bytes;
}

function classifyV6(bytes: readonly number[]): IpClass {
  const isMapped =
    bytes.slice(0, 10).every((b) => b === 0) &&
    bytes[10] === 0xff &&
    bytes[11] === 0xff;
  if (isMapped) {
    return classifyV4(bytes.slice(12));
  }
  const isLoopback =
    bytes.slice(0, 15).every((b) => b === 0) && bytes[15] === 1;
  if (isLoopback) return "loopback";
  if (bytes.every((b) => b === 0)) return "unspecified";
  if ((bytes[0] ?? 0) === 0xfe && ((bytes[1] ?? 0) & 0xc0) === 0x80) {
    return "link_local";
  }
  if (((bytes[0] ?? 0) & 0xfe) === 0xfc) return "private";
  if ((bytes[0] ?? 0) === 0xff) return "multicast";
  return "public";
}

export function parseIpHost(host: string): ParsedIp | undefined {
  const v4 = parseIpv4Host(host);
  if (v4 !== undefined) {
    return v4;
  }
  if (host.includes(":") || host.startsWith("[")) {
    const bytes = expandIpv6(host);
    if (bytes === undefined) {
      return undefined;
    }
    const classification = classifyV6(bytes);
    const mapped =
      bytes.slice(0, 10).every((b) => b === 0) &&
      bytes[10] === 0xff &&
      bytes[11] === 0xff;
    return {
      version: mapped ? 4 : 6,
      bytes: mapped ? bytes.slice(12) : bytes,
      classification,
      dotted: mapped ? bytes.slice(12).join(".") : undefined,
    };
  }
  return undefined;
}

export function isBlockedIpClass(classification: IpClass): boolean {
  return classification !== "public";
}
