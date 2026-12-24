const CONTROL = process.env.CORDON_CONTROL_PLANE_URL ?? "http://127.0.0.1:8082";
const GATEWAY = process.env.CORDON_GATEWAY_URL ?? "http://127.0.0.1:8080";
const MOCK = process.env.CORDON_MOCK_URL ?? "http://127.0.0.1:8081";
const OPERATOR = process.env.CORDON_OPERATOR_TOKEN ?? "cordon-local-operator";
const CLIENT = process.env.CORDON_CLIENT_API_KEY ?? "cordon-local-client";

function joinPath(parts: string[] | undefined): string {
  return (parts ?? []).join("/");
}

async function proxy(
  request: Request,
  base: string,
  path: string,
  headers: Record<string, string>,
): Promise<Response> {
  const url = new URL(request.url);
  const target = `${base}/${path}${url.search}`;
  const incoming = new Headers();
  for (const [key, value] of Object.entries(headers)) {
    incoming.set(key, value);
  }
  const contentType = request.headers.get("content-type");
  if (contentType !== null) {
    incoming.set("content-type", contentType);
  }
  const session = request.headers.get("x-cordon-session-id");
  if (session !== null) {
    incoming.set("x-cordon-session-id", session);
  }
  const init: RequestInit = {
    method: request.method,
    headers: incoming,
    cache: "no-store",
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = await request.arrayBuffer();
  }
  const upstream = await fetch(target, init);
  const outbound = new Headers();
  const upstreamType = upstream.headers.get("content-type");
  if (upstreamType !== null) {
    outbound.set("content-type", upstreamType);
  }
  const sessionToken = upstream.headers.get("x-cordon-session-id");
  if (sessionToken !== null) {
    outbound.set("x-cordon-session-id", sessionToken);
  }
  return new Response(upstream.body, { status: upstream.status, headers: outbound });
}

export async function proxyControl(request: Request, path: string[] | undefined): Promise<Response> {
  return proxy(request, CONTROL, joinPath(path), { "x-cordon-operator-token": OPERATOR });
}

export async function proxyGateway(request: Request, path: string[] | undefined): Promise<Response> {
  const joined = joinPath(path);
  const headers: Record<string, string> = joined.startsWith("api/")
    ? { "x-cordon-operator-token": OPERATOR }
    : { authorization: `Bearer ${CLIENT}` };
  return proxy(request, GATEWAY, joined, headers);
}

export async function proxyMock(request: Request, path: string[] | undefined): Promise<Response> {
  return proxy(request, MOCK, joinPath(path), {});
}
