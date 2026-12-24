import { loadControlPlaneConfig } from "./config.js";
import { buildControlPlane } from "./server.js";

const config = loadControlPlaneConfig();
const runtime = await buildControlPlane(config);
await runtime.app.listen({ port: config.port, host: config.host });
