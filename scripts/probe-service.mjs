/**
 * Windows Auto-Start Installer for Crusader Red Probe (Scheduled Task on User Logon).
 * Usage:
 *   npm run probe:install    -> registers silent background startup on Windows logon
 *   npm run probe:uninstall  -> removes auto-start task
 */
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TASK_NAME = "CrusaderRedProbe";
const action = (process.argv[2] || "status").toLowerCase();

if (process.platform !== "win32") {
  console.log("Este instalador automático é para Windows (schtasks). No Linux/macOS, use systemd ou pm2 com: node scripts/red-probe.mjs");
  process.exit(0);
}

if (action === "install") {
  const probeScript = join(ROOT, "scripts", "red-probe.mjs");
  const nodeExe = process.execPath;
  const trCmd = `"${nodeExe}" "${probeScript}"`;
  const res = spawnSync(
    "schtasks",
    ["/Create", "/TN", TASK_NAME, "/TR", trCmd, "/SC", "ONLOGON", "/RL", "LIMITED", "/F"],
    { encoding: "utf8" }
  );
  if (res.status !== 0) {
    console.error("Falha ao registrar tarefa:", res.stderr || res.stdout);
    process.exit(res.status || 1);
  }
  console.log(`✓ Tarefa '${TASK_NAME}' instalada! O Crusader Red Probe iniciará automaticamente no login do Windows.`);
  console.log(`  Para iniciar imediatamente agora: schtasks /Run /TN ${TASK_NAME}`);
  console.log(`  Para remover depois: npm run probe:uninstall`);
} else if (action === "uninstall") {
  const res = spawnSync("schtasks", ["/Delete", "/TN", TASK_NAME, "/F"], { encoding: "utf8" });
  if (res.status !== 0) {
    console.error("Não foi possível remover (talvez não esteja instalada):", res.stderr || res.stdout);
    process.exit(res.status || 1);
  }
  console.log(`✓ Tarefa '${TASK_NAME}' removida do Windows.`);
} else {
  const res = spawnSync("schtasks", ["/Query", "/TN", TASK_NAME], { encoding: "utf8" });
  if (res.status === 0) {
    console.log(`✓ Tarefa '${TASK_NAME}' está instalada:\n${res.stdout}`);
  } else {
    console.log(`Tarefa '${TASK_NAME}' não instalada. Use 'npm run probe:install' para ativar inicialização automática.`);
  }
}
