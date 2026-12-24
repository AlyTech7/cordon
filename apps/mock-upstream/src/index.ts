import { buildMockUpstream } from "./server.js";

const port = Number.parseInt(process.env.CORDON_MOCK_PORT ?? "8081", 10);
const host = process.env.CORDON_MOCK_HOST ?? "0.0.0.0";

const app = await buildMockUpstream();
await app.listen({ port, host });
