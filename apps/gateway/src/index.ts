import { loadGatewayConfig } from "./config.js";
import { buildGateway } from "./server.js";

const config = loadGatewayConfig();
const app = await buildGateway(config);
await app.listen({ port: config.port, host: config.host });
