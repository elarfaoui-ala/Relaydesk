/**
 * Runs fn inside a transaction on a pooled relaydesk_app connection with the
 * transaction-local identity app.current_user set from a verified token.
 *
 * is_local = true ensures the setting is discarded at COMMIT/ROLLBACK and can
 * never leak to the next request that borrows the same pooled connection.
 */
export async function withUserTransaction(pool, userId, fn) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('app.current_user', $1, true)", [userId]);
    const result = await fn(client);
    await client.query("COMMIT");
    client.release();
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
      client.release();
    } catch (rollbackErr) {
      // Broken transaction state: destroy the connection instead of pooling it.
      client.release(rollbackErr);
    }
    throw err;
  }
}
