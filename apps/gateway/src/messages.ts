export interface ChatMessage {
  role: string;
  content?: unknown;
  tool_calls?: unknown;
  tool_call_id?: string;
}

export function textOf(content: unknown): string {
  if (typeof content === "string") {
    return content;
  }
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") {
          return part;
        }
        if (typeof part === "object" && part !== null && "text" in part) {
          const text = (part as { text?: unknown }).text;
          return typeof text === "string" ? text : "";
        }
        return "";
      })
      .join("");
  }
  return "";
}

export function mapMessageText(
  messages: ChatMessage[],
  mapper: (role: string, text: string) => string,
): ChatMessage[] {
  return messages.map((message) => {
    const original = textOf(message.content);
    if (original.length === 0) {
      return message;
    }
    const next = mapper(message.role, original);
    if (typeof message.content === "string" || message.content === undefined) {
      return { ...message, content: next };
    }
    return { ...message, content: next };
  });
}

export function extractToolCalls(payload: unknown): Array<{ name: string; arguments: unknown }> {
  if (typeof payload !== "object" || payload === null) {
    return [];
  }
  const choices = (payload as { choices?: unknown }).choices;
  if (!Array.isArray(choices) || choices[0] === undefined) {
    return [];
  }
  const message = (choices[0] as { message?: { tool_calls?: unknown } }).message;
  const toolCalls = message?.tool_calls;
  if (!Array.isArray(toolCalls)) {
    return [];
  }
  const out: Array<{ name: string; arguments: unknown }> = [];
  for (const call of toolCalls) {
    if (typeof call !== "object" || call === null) {
      continue;
    }
    const fn = (call as { function?: { name?: unknown; arguments?: unknown } }).function;
    const name = typeof fn?.name === "string" ? fn.name : "";
    let args: unknown = {};
    if (typeof fn?.arguments === "string") {
      try {
        args = JSON.parse(fn.arguments) as unknown;
      } catch {
        args = { raw: fn.arguments };
      }
    } else if (fn?.arguments !== undefined) {
      args = fn.arguments;
    }
    if (name.length > 0) {
      out.push({ name, arguments: args });
    }
  }
  return out;
}

export function assistantText(payload: unknown): string {
  if (typeof payload !== "object" || payload === null) {
    return "";
  }
  const choices = (payload as { choices?: unknown }).choices;
  if (Array.isArray(choices) && choices[0] !== undefined) {
    const message = (choices[0] as { message?: { content?: unknown } }).message;
    return textOf(message?.content);
  }
  const content = (payload as { content?: unknown }).content;
  if (Array.isArray(content)) {
    return textOf(content);
  }
  const output = (payload as { output?: unknown }).output;
  if (Array.isArray(output) && output[0] !== undefined) {
    const first = output[0] as { content?: unknown };
    return textOf(first.content);
  }
  return "";
}
