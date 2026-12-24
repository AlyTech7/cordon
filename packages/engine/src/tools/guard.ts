import { collectStrings } from "../json.js";
import { scanPathTraversal, type PathFinding } from "./path.js";
import { scanShellInjection, type ShellFinding } from "./shell.js";
import { scanSqlInjection, type SqliFinding } from "./sqli.js";
import {
  inspectUrlForSsrf,
  inspectUrlForSsrfResolved,
  scanSsrfResolved,
  type DnsResolver,
  type SsrfFinding,
} from "./ssrf.js";

export interface ToolCall {
  readonly name: string;
  readonly arguments: unknown;
}

export interface ToolGuardResult {
  readonly blocked: boolean;
  readonly reasons: readonly string[];
  readonly ssrf: readonly SsrfFinding[];
  readonly shell: readonly ShellFinding[];
  readonly sqli: readonly SqliFinding[];
  readonly path: readonly PathFinding[];
}

const SHELL_TOOLS = new Set([
  "execute_shell",
  "shell",
  "bash",
  "run_command",
  "exec",
  "terminal",
]);

const SQL_TOOLS = new Set(["sql_query", "query_db", "execute_sql", "db_query"]);

const PATH_TOOLS = new Set([
  "read_file",
  "write_file",
  "list_dir",
  "open_file",
  "delete_file",
]);

const URL_TOOLS = new Set([
  "http_request",
  "fetch_url",
  "http_get",
  "http_post",
  "browse",
  "curl",
]);

export async function guardToolCall(
  call: ToolCall,
  resolver?: DnsResolver,
): Promise<ToolGuardResult> {
  const strings = collectStrings(call.arguments);
  const blob = `${call.name} ${strings.join(" ")}`;
  const ssrf: SsrfFinding[] = [];
  const shell: ShellFinding[] = [];
  const sqli: SqliFinding[] = [];
  const path: PathFinding[] = [];

  for (const value of strings) {
    ssrf.push(...(await scanSsrfResolved(value, resolver)));
    if (/^https?:\/\//i.test(value) || /^file:/i.test(value) || /^gopher:/i.test(value)) {
      const direct = await inspectUrlForSsrfResolved(value, resolver);
      if (direct !== undefined) {
        ssrf.push(direct);
      }
    }
  }

  if (URL_TOOLS.has(call.name) || ssrf.length > 0) {
    for (const value of strings) {
      if (/^[a-z][a-z0-9+.-]*:/i.test(value) && !value.includes("://") && value.includes(":")) {
        const finding = inspectUrlForSsrf(value);
        if (finding !== undefined) {
          ssrf.push(finding);
        } else {
          const resolved = await inspectUrlForSsrfResolved(value, resolver);
          if (resolved !== undefined) {
            ssrf.push(resolved);
          }
        }
      }
    }
  }

  if (SHELL_TOOLS.has(call.name)) {
    shell.push(...scanShellInjection(blob));
    if (shell.length === 0) {
      for (const value of strings) {
        shell.push(...scanShellInjection(value));
      }
    }
  } else {
    shell.push(...scanShellInjection(blob).filter((item) => item.reason !== "command_chaining" || /[;&|`]/.test(blob)));
    const reverse = scanShellInjection(blob).filter(
      (item) => item.reason === "reverse_shell" || item.reason === "pipe_to_shell",
    );
    for (const item of reverse) {
      if (!shell.some((existing) => existing.reason === item.reason)) {
        shell.push(item);
      }
    }
  }

  if (SQL_TOOLS.has(call.name) || /\b(select|insert|update|delete|drop|union)\b/i.test(blob)) {
    sqli.push(...scanSqlInjection(blob));
  }

  if (PATH_TOOLS.has(call.name) || strings.some((value) => /[\\/]|\.\./.test(value))) {
    for (const value of strings) {
      path.push(...scanPathTraversal(value));
    }
  }

  const reasons = [
    ...ssrf.map((item) => `ssrf:${item.reason}`),
    ...shell.map((item) => `shell:${item.reason}`),
    ...sqli.map((item) => `sqli:${item.reason}`),
    ...path.map((item) => `path:${item.reason}`),
  ];

  return {
    blocked: reasons.length > 0,
    reasons: [...new Set(reasons)],
    ssrf,
    shell,
    sqli,
    path,
  };
}
