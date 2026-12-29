import { readFileSync } from "node:fs";

const { version, shipments } = JSON.parse(readFileSync(0, "utf8"));
if (version !== 1 || !Array.isArray(shipments) || shipments.some(
  ({ id, units }) => !Number.isSafeInteger(id) || !Number.isSafeInteger(units) || units < 0
)) {
  console.log(JSON.stringify({ error: "invalid shipment" }));
} else {
  const lines = shipments.map(({ id, units }) => ({ id, cents: units * 25 }));
  console.log(JSON.stringify({ lines, total: lines.reduce((sum, line) => sum + line.cents, 0) }));
}
