import { buildApp } from "./app.js";
import { loadConfig } from "./config.js";
import { runAllMonitoredChecks } from "./monitor/monitor.js";
import { cleanupExpiredPortalRooms } from "./portal/vault.js";

async function main() {
  const config = loadConfig();
  const { app, repo, close } = await buildApp(config);

  const monitorTimer = setInterval(async () => {
    try {
      cleanupExpiredPortalRooms(repo, config.vaultDir);
      await runAllMonitoredChecks(repo, config);
    } catch (err) {
      app.log.error(err, "Background monitor cycle failed");
    }
  }, config.monitorIntervalMs);
  monitorTimer.unref();

  const shutdown = async () => {
    clearInterval(monitorTimer);
    await close();
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  await app.listen({ port: config.port, host: config.host });
  app.log.info(`Shield152 running on ${config.publicBaseUrl}`);
}

main().catch((err) => {
  console.error("Failed to start Shield152:", err);
  process.exit(1);
});
