import { ConfigError, loadConfig, upstreamConfigured, urls } from "./config.js";
import { Store } from "./db.js";
import { createLogger } from "./log.js";
import { createApp } from "./app.js";

function main() {
  let cfg;
  try {
    cfg = loadConfig();
  } catch (e) {
    if (e instanceof ConfigError) {
      process.stderr.write(JSON.stringify({ level: "error", msg: "configuration error", err: e.message }) + "\n");
      process.exit(2);
    }
    throw e;
  }
  const log = createLogger(cfg.logLevel);
  const store = new Store(cfg.databasePath);
  const { app } = createApp({ cfg, store, log });
  const u = urls(cfg);

  const purge = setInterval(() => {
    try {
      store.purgeExpired();
    } catch (e) {
      log.error("purge failed", { err: (e as Error).message });
    }
  }, 10 * 60_000);
  purge.unref();

  const server = app.listen(cfg.port, cfg.host, () => {
    log.info("listening", {
      port: cfg.port,
      mcp_endpoint: u.resource,
      issuer: u.issuer,
      upstream_oauth_configured: upstreamConfigured(cfg),
    });
    if (!upstreamConfigured(cfg)) log.warn("OPENPROJECT_OAUTH_CLIENT_ID/SECRET not set: authorization is disabled until configured");
  });
  server.headersTimeout = 30_000;
  server.requestTimeout = 60_000;

  const shutdown = (sig: string) => {
    log.info("shutting down", { signal: sig });
    server.close(() => {
      store.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

main();
