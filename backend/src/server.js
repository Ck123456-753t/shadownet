import { config } from './config.js';
import { connectDatabase } from './db.js';
import { server } from './app.js';

await connectDatabase();
server.listen(config.PORT, '0.0.0.0', () => console.log(`SHADOWNET API and admin frontend listening on :${config.PORT}`));

async function shutdown(signal) {
  console.log(`${signal}: shutting down`);
  server.close(async () => {
    const mongoose = await import('mongoose');
    await mongoose.default.disconnect();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));