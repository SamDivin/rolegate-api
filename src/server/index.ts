import { createRoleGateDb } from '../db/database.js';
import { createRoleGateApp } from './app.js';

const PORT = Number(process.env.PORT ?? 4013);

async function main(): Promise<void> {
  const db = await createRoleGateDb();
