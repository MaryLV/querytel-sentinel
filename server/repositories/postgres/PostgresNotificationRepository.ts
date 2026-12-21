import type { NotificationItem } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { INotificationRepository } from '../interfaces.ts';

interface NotificationDbRow {
  id: string;
  title: string;
  message: string;
  severity: NotificationItem['severity'];
  event_timestamp: Date | string;
  read: boolean;
  module_id: NotificationItem['moduleId'];
  origin: NotificationItem['origin'];
  is_simulated: boolean;
}

const SELECT_NOTIFICATION_COLUMNS = `
  id,
  title,
  message,
  severity,
  event_timestamp,
  read,
  module_id,
  origin,
  is_simulated
`.trim();

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function mapRowToNotification(row: NotificationDbRow): NotificationItem {
  return {
    id: row.id,
    title: row.title,
    message: row.message,
    severity: row.severity,
    timestamp: toIsoTimestamp(row.event_timestamp),
    read: Boolean(row.read),
    moduleId: row.module_id,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
  };
}

/**
 * PostgreSQL adapter for notifications implementing INotificationRepository.
 * Uses created_seq DESC ordering to preserve newest-first semantics matching
 * SimulatedSentinelRepository. Least-privilege: SELECT, INSERT, UPDATE only.
 */
export class PostgresNotificationRepository implements INotificationRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(): Promise<NotificationItem[]> {
    const result = await this.executor.query<NotificationDbRow>(
      `SELECT ${SELECT_NOTIFICATION_COLUMNS}
       FROM notifications
       ORDER BY created_seq DESC`,
    );
    return result.rows.map(mapRowToNotification);
  }

  public async create(item: NotificationItem): Promise<NotificationItem> {
    const result = await this.executor.query<NotificationDbRow>(
      `INSERT INTO notifications (
        id,
        title,
        message,
        severity,
        event_timestamp,
        read,
        module_id,
        origin,
        is_simulated
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
      RETURNING ${SELECT_NOTIFICATION_COLUMNS}`,
      [
        item.id,
        item.title,
        item.message,
        item.severity,
        item.timestamp,
        item.read,
        item.moduleId,
        item.origin,
        item.isSimulated,
      ],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to persist notification "${item.id}".`);
    }

    return mapRowToNotification(result.rows[0]);
  }

  public async markAsRead(id: string): Promise<NotificationItem | null> {
    const result = await this.executor.query<NotificationDbRow>(
      `UPDATE notifications
       SET read = TRUE
       WHERE id = $1
       RETURNING ${SELECT_NOTIFICATION_COLUMNS}`,
      [id],
    );

    return result.rows[0] ? mapRowToNotification(result.rows[0]) : null;
  }

  public async markAllAsRead(): Promise<NotificationItem[]> {
    await this.executor.query(
      `UPDATE notifications
       SET read = TRUE
       WHERE read = FALSE`,
    );

    return this.findAll();
  }
}
