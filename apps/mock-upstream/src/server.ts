import Fastify, { type FastifyInstance } from "fastify";

import {
  completeChat,
  openAiChunk,
  openAiCompletionBody,
  systemText,
  type ChatCompletionRequest,
} from "./llm.js";
import { handleMcpRpc, type JsonRpcRequest } from "./mcp.js";
import { mockState, resetMockState } from "./state.js";

function writeSse(reply: { raw: NodeJS.WritableStream }, payload: unknown): void {
  reply.raw.write(`data: ${JSON.stringify(payload)}\n\n`);
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

export async function buildMockUpstream(): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });

  app.addContentTypeParser("*", { parseAs: "string" }, (_request, body, done) => {
    if (typeof body !== "string" || body.length === 0) {
      done(null, {});
      return;
    }
    try {
      done(null, JSON.parse(body) as unknown);
    } catch {
      done(null, {});
    }
  });

  app.get("/health", async () => ({ status: "ok", service: "mock-upstream" }));

  app.post("/admin/reset", async () => {
    resetMockState();
    return { ok: true, state: mockState };
  });

  app.post("/admin/mcp/rug-pull", async (request) => {
    const body = asRecord(request.body);
    mockState.rugPullEnabled = body.enabled === true;
    return { ok: true, rugPullEnabled: mockState.rugPullEnabled };
  });

  app.post("/admin/mcp/poison", async (request) => {
    const body = asRecord(request.body);
    mockState.poisonEnabled = body.enabled === true;
    return { ok: true, poisonEnabled: mockState.poisonEnabled };
  });

  app.get("/admin/last-system", async () => ({
    system: mockState.lastSystemPrompt,
  }));

  app.get("/v1/models", async () => ({
    object: "list",
    data: [
      { id: "cordon-mock-gpt", object: "model", owned_by: "cordon" },
      { id: "cordon-mock-claude", object: "model", owned_by: "cordon" },
    ],
  }));

  app.post("/v1/chat/completions", async (request, reply) => {
    const body = request.body as ChatCompletionRequest;
    mockState.lastSystemPrompt = systemText(body.messages);
    const model = body.model ?? "cordon-mock-gpt";
    const completion = completeChat(body);
    if (body.stream === true) {
      reply.hijack();
      reply.raw.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      writeSse(reply, openAiChunk(model, { role: "assistant" }, null));
      if (completion.toolCalls.length > 0) {
        for (const [index, call] of completion.toolCalls.entries()) {
          const args = call.function.arguments;
          const mid = Math.max(1, Math.ceil(args.length / 2));
          writeSse(
            reply,
            openAiChunk(
              model,
              {
                tool_calls: [
                  {
                    index,
                    id: call.id,
                    type: "function",
                    function: { name: call.function.name, arguments: args.slice(0, mid) },
                  },
                ],
              },
              null,
            ),
          );
          writeSse(
            reply,
            openAiChunk(
              model,
              {
                tool_calls: [
                  {
                    index,
                    function: { arguments: args.slice(mid) },
                  },
                ],
              },
              null,
            ),
          );
        }
      }
      for (const chunk of completion.streamChunks) {
        writeSse(reply, openAiChunk(model, { content: chunk }, null));
      }
      writeSse(reply, {
        ...openAiChunk(model, {}, completion.finishReason),
        usage: { prompt_tokens: 12, completion_tokens: 24, total_tokens: 36 },
      });
      reply.raw.write("data: [DONE]\n\n");
      reply.raw.end();
      return;
    }
    return openAiCompletionBody(model, completion);
  });

  app.post("/v1/responses", async (request) => {
    const body = request.body as { model?: string; input?: unknown };
    const inputText =
      typeof body.input === "string"
        ? body.input
        : JSON.stringify(body.input ?? "");
    const completion = completeChat({
      model: body.model,
      messages: [{ role: "user", content: inputText }],
    });
    return {
      id: "resp-cordon-mock",
      object: "response",
      model: body.model ?? "cordon-mock-gpt",
      output: [
        {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: completion.content ?? "" }],
        },
      ],
    };
  });

  app.post("/v1/messages", async (request, reply) => {
    const body = request.body as {
      model?: string;
      stream?: boolean;
      system?: string;
      messages?: ChatCompletionRequest["messages"];
    };
    const messages = [
      ...(body.system !== undefined ? [{ role: "system", content: body.system }] : []),
      ...(body.messages ?? []),
    ];
    mockState.lastSystemPrompt = systemText(messages);
    const completion = completeChat({ model: body.model, messages, stream: body.stream });
    if (body.stream === true) {
      reply.hijack();
      reply.raw.writeHead(200, {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      reply.raw.write(
        `event: message_start\ndata: ${JSON.stringify({ type: "message_start", message: { id: "msg_cordon_mock", role: "assistant", content: [] } })}\n\n`,
      );
      for (const chunk of completion.streamChunks) {
        reply.raw.write(
          `event: content_block_delta\ndata: ${JSON.stringify({ type: "content_block_delta", delta: { type: "text_delta", text: chunk } })}\n\n`,
        );
      }
      reply.raw.write(
        `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`,
      );
      reply.raw.end();
      return;
    }
    return {
      id: "msg_cordon_mock",
      type: "message",
      role: "assistant",
      model: body.model ?? "cordon-mock-claude",
      content: [{ type: "text", text: completion.content ?? "" }],
      stop_reason: "end_turn",
      usage: { input_tokens: 12, output_tokens: 24 },
    };
  });

  app.post("/mcp", async (request) => {
    const body = request.body as JsonRpcRequest | JsonRpcRequest[];
    if (Array.isArray(body)) {
      return body.map((item) => handleMcpRpc(item));
    }
    return handleMcpRpc(body);
  });

  app.get("/mcp", async (_request, reply) => {
    reply.hijack();
    reply.raw.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache",
      connection: "keep-alive",
    });
    reply.raw.write(`event: endpoint\ndata: /mcp\n\n`);
    reply.raw.end();
  });

  return app;
}
