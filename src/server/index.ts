import { createRoleGateDb } from '../db/database.js';
import { createRoleGateApp } from './app.js';

const PORT = Number(process.env.PORT ?? 4013);

async function main(): Promise<void> {
  const db = await createRoleGateDb();
  const app = createRoleGateApp(db);
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[RoleGate API · Flagship #1] Listening on http://0.0.0.0:${PORT}`);
  });
}

void main();
