/**
 * Windows Auto-Start Installer for Crusader Red Probe (User Startup Folder — no Admin required).
 * Usage:
 *   npm run probe:install    -> registers silent background startup on Windows logon
 *   npm run probe:uninstall  -> removes auto-start launcher
 */
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const action = (process.argv[2] || "status").toLowerCase();

if (process.platform !== "win32") {
  console.log("Este instalador automático é para Windows. No Linux/macOS, use systemd ou pm2 com: node scripts/red-probe.mjs");
  process.exit(0);
}

const appData = process.env.APPDATA || "";
if (!appData) {
  console.error("Variável APPDATA não encontrada.");
  process.exit(1);
}

const startupDir = join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
const launcherPath = join(startupDir, "CrusaderRedProbe.vbs");

if (action === "install") {
  const probeScript = join(ROOT, "scripts", "red-probe.mjs");
  const nodeExe = process.execPath;
  mkdirSync(startupDir, { recursive: true });
  const vbs = [
    'Set WshShell = CreateObject("WScript.Shell")',
    `WshShell.CurrentDirectory = "${ROOT.replaceAll('"', '""')}"`,
    `WshShell.Run """${nodeExe.replaceAll('"', '""')}"" ""${probeScript.replaceAll('"', '""')}""", 0, False`,
  ].join("\r\n") + "\r\n";
  writeFileSync(launcherPath, vbs, "utf8");
  console.log(`✓ Auto-start instalado com sucesso (sem precisar de Admin):`);
  console.log(`  ${launcherPath}`);
  console.log("  O Crusader Red Probe iniciará automaticamente em segundo plano toda vez que o Windows ligar.");
  console.log("  Para remover depois: npm run probe:uninstall");
} else if (action === "uninstall") {
  if (existsSync(launcherPath)) {
    rmSync(launcherPath, { force: true });
    console.log("✓ Auto-start do Crusader Red Probe removido do Windows.");
  } else {
    console.log("Auto-start não estava instalado.");
  }
} else {
  if (existsSync(launcherPath)) {
    console.log(`✓ Auto-start ativo: ${launcherPath}`);
  } else {
    console.log("Auto-start não instalado. Use 'npm run probe:install' para ativar.");
  }
}
