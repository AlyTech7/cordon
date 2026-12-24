export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | JsonObject;
export interface JsonObject {
  readonly [key: string]: JsonValue;
}

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isJsonValue(value: unknown): value is JsonValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return true;
  }
  if (Array.isArray(value)) {
    return value.every(isJsonValue);
  }
  if (isJsonObject(value)) {
    return Object.values(value).every(isJsonValue);
  }
  return false;
}

export function collectStrings(value: unknown, into: string[] = []): string[] {
  if (typeof value === "string") {
    into.push(value);
    return into;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, into);
    }
    return into;
  }
  if (isJsonObject(value)) {
    for (const nested of Object.values(value)) {
      collectStrings(nested, into);
    }
  }
  return into;
}

export function mapStrings(
  value: unknown,
  mapper: (input: string) => string,
): unknown {
  if (typeof value === "string") {
    return mapper(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => mapStrings(item, mapper));
  }
  if (isJsonObject(value)) {
    const out: Record<string, unknown> = {};
    for (const [key, nested] of Object.entries(value)) {
      out[key] = mapStrings(nested, mapper);
    }
    return out;
  }
  return value;
}
