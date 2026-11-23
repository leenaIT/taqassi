import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { createServer } from 'vite';

// One development entry point owns both services; a working preview must also
// have a reachable scan API, not just a running Vite proxy.
const api = spawn('python', [
  '-m', 'uvicorn', 'server.main:app',
  '--host', '0.0.0.0', '--port', '8000', '--no-proxy-headers',
], { stdio: 'inherit' });
let vite;
let stopping = false;

async function shutdown(code) {
  if (stopping) return;
  stopping = true;
  try {
    await vite?.close();
    if (api.exitCode === null && api.signalCode === null && api.pid) {
      const exited = once(api, 'exit');
      api.kill('SIGTERM');
      const forceKill = setTimeout(() => api.kill('SIGKILL'), 5000);
      forceKill.unref();
      await exited;
      clearTimeout(forceKill);
    }
  } finally {
    process.exit(code);
  }
}

api.once('error', (error) => {
  console.error('Could not start the scan API:', error.message);
  void shutdown(1);
});
api.once('exit', (code, signal) => {
  if (!stopping) {
    console.error(`Scan API stopped (${signal ?? code}); stopping the preview.`);
    void shutdown(1);
  }
});
process.once('SIGINT', () => { void shutdown(0); });
process.once('SIGTERM', () => { void shutdown(0); });

try {
  let ready = false;
  for (let attempt = 0; attempt < 60 && !stopping; attempt += 1) {
    try {
      const response = await fetch('http://127.0.0.1:8000/api/health', {
        signal: AbortSignal.timeout(1000),
      });
      ready = response.ok && (await response.json()).status === 'ok';
      if (ready) break;
    } catch {
      // Uvicorn has not finished binding the port yet.
    }
    await delay(250);
  }
  if (!ready) throw new Error('Scan API did not become ready.');
  if (!stopping) {
    vite = await createServer();
    await vite.listen();
    vite.printUrls();
  }
} catch (error) {
  console.error('Development startup failed:', error);
  await shutdown(1);
}
