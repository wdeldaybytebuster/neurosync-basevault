import { startDaemon } from './daemon.mjs';

let running;
try {
  running = await startDaemon();
  console.log(`[secrets] daemon listening on ${running.url}`);
} catch (error) {
  if (error.code === 'DAEMON_ALREADY_RUNNING') {
    // The launcher will connect to the daemon that won the race.
    process.exit(0);
  }
  console.error('[secrets] daemon failed to start:', error.message);
  process.exit(1);
}

let stopping = false;
async function shutdown() {
  if (stopping) return;
  stopping = true;
  await running.close().catch(() => {});
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
