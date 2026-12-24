export interface ControlPlaneConfig {
  readonly host: string;
  readonly port: number;
  readonly databaseUrl: string | undefined;
  readonly internalToken: string;
  readonly operatorToken: string;
  readonly corsOrigins: readonly string[];
  readonly webhookUrl: string | undefined;
  readonly webhookSecret: string | undefined;
}

export function loadControlPlaneConfig(
  env: NodeJS.ProcessEnv = process.env,
): ControlPlaneConfig {
  return {
    host: env.CORDON_CONTROL_HOST ?? "0.0.0.0",
    port: Number.parseInt(env.CORDON_CONTROL_PORT ?? "8082", 10),
    databaseUrl: env.CORDON_DATABASE_URL,
    internalToken: env.CORDON_INTERNAL_TOKEN ?? "cordon-local-internal",
    operatorToken: env.CORDON_OPERATOR_TOKEN ?? "cordon-local-operator",
    corsOrigins: (env.CORDON_CORS_ORIGINS ?? "http://127.0.0.1:3000,http://localhost:3000")
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item.length > 0),
    webhookUrl: env.CORDON_WEBHOOK_URL,
    webhookSecret: env.CORDON_WEBHOOK_SECRET,
  };
}
