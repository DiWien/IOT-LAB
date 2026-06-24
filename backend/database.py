import os
import sqlite3
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "iot_monitoring.db")


def get_connection():
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as error:
        print(f"Database connection error: {error}")
        return None


def rows_to_list(rows):
    return [dict(row) for row in rows]


def row_to_dict(row):
    return dict(row) if row else None


def init_db():
    conn = get_connection()
    if conn is None:
        return False

    try:
        cursor = conn.cursor()

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT UNIQUE,
                device_name TEXT,
                status TEXT,
                last_seen TEXT,
                created_at TEXT,
                ip_address TEXT,
                ping_ms INTEGER,
                connection_type TEXT,
                mitigation_status TEXT,
                mitigation_reason TEXT,
                mitigation_action TEXT,
                blocked_until TEXT
            )
            """
        )

        for column_name, column_type in (
            ("ip_address", "TEXT"),
            ("ping_ms", "INTEGER"),
            ("connection_type", "TEXT"),
            ("mitigation_status", "TEXT"),
            ("mitigation_reason", "TEXT"),
            ("mitigation_action", "TEXT"),
            ("blocked_until", "TEXT"),
        ):
            try:
                cursor.execute(f"ALTER TABLE devices ADD COLUMN {column_name} {column_type}")
            except sqlite3.OperationalError:
                pass

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS sensor_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT,
                temperature REAL,
                humidity REAL,
                motion INTEGER,
                timestamp TEXT
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT,
                alert_type TEXT,
                severity TEXT,
                message TEXT,
                timestamp TEXT
            )
            """
        )

        conn.commit()
        return True
    except sqlite3.Error as error:
        print(f"Initialize database error: {error}")
        return False
    finally:
        conn.close()


def insert_or_update_device(device_id, device_name, status, last_seen, ip_address=None, ping_ms=None, connection_type=None):
    conn = get_connection()
    if conn is None:
        return False

    try:
        cursor = conn.cursor()
        created_at = datetime.now().isoformat(timespec="seconds")
        cursor.execute(
            """
            INSERT INTO devices (device_id, device_name, status, last_seen, created_at, ip_address, ping_ms, connection_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                device_name = excluded.device_name,
                status = CASE WHEN devices.mitigation_status = 'ACTIVE' THEN devices.status ELSE excluded.status END,
                last_seen = excluded.last_seen,
                ip_address = COALESCE(excluded.ip_address, devices.ip_address),
                ping_ms = CASE WHEN devices.mitigation_status = 'ACTIVE' THEN devices.ping_ms ELSE COALESCE(excluded.ping_ms, devices.ping_ms) END,
                connection_type = COALESCE(excluded.connection_type, devices.connection_type)
            """,
            (device_id, device_name, status, last_seen, created_at, ip_address, ping_ms, connection_type),
        )
        conn.commit()
        return True
    except sqlite3.Error as error:
        print(f"Insert or update device error: {error}")
        return False
    finally:
        conn.close()


def insert_sensor_data(device_id, temperature, humidity, motion, timestamp):
    conn = get_connection()
    if conn is None:
        return False

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO sensor_data (device_id, temperature, humidity, motion, timestamp)
            VALUES (?, ?, ?, ?, ?)
            """,
            (device_id, temperature, humidity, motion, timestamp),
        )
        conn.commit()
        return True
    except sqlite3.Error as error:
        print(f"Insert sensor data error: {error}")
        return False
    finally:
        conn.close()


def insert_alert(device_id, alert_type, severity, message, timestamp):
    conn = get_connection()
    if conn is None:
        return False

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO alerts (device_id, alert_type, severity, message, timestamp)
            VALUES (?, ?, ?, ?, ?)
            """,
            (device_id, alert_type, severity, message, timestamp),
        )
        conn.commit()
        return True
    except sqlite3.Error as error:
        print(f"Insert alert error: {error}")
        return False
    finally:
        conn.close()


def get_devices():
    conn = get_connection()
    if conn is None:
        return []

    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices ORDER BY device_id")
        return rows_to_list(cursor.fetchall())
    except sqlite3.Error as error:
        print(f"Get devices error: {error}")
        return []
    finally:
        conn.close()


def get_latest_sensor_data(limit=50):
    conn = get_connection()
    if conn is None:
        return []

    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM sensor_data ORDER BY id DESC LIMIT ?", (limit,))
        return rows_to_list(cursor.fetchall())
    except sqlite3.Error as error:
        print(f"Get latest sensor data error: {error}")
        return []
    finally:
        conn.close()


def get_alerts(limit=50):
    conn = get_connection()
    if conn is None:
        return []

    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
        return rows_to_list(cursor.fetchall())
    except sqlite3.Error as error:
        print(f"Get alerts error: {error}")
        return []
    finally:
        conn.close()


def clear_alerts():
    conn = get_connection()
    if conn is None:
        return False

    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM alerts")
        conn.commit()
        return True
    except sqlite3.Error as error:
        print(f"Clear alerts error: {error}")
        return False
    finally:
        conn.close()


def get_device_by_id(device_id):
    conn = get_connection()
    if conn is None:
        return None

    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,))
        return row_to_dict(cursor.fetchone())
    except sqlite3.Error as error:
        print(f"Get device by id error: {error}")
        return None
    finally:
        conn.close()


def update_device_status(device_id, status, mitigation_status=None, mitigation_reason=None, mitigation_action=None, blocked_until=None):
    conn = get_connection()
    if conn is None:
        return None

    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE devices
            SET status = ?, last_seen = ?, mitigation_status = ?, mitigation_reason = ?, mitigation_action = ?, blocked_until = ?
            WHERE device_id = ?
            """,
            (
                status,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                mitigation_status,
                mitigation_reason,
                mitigation_action,
                blocked_until,
                device_id,
            ),
        )
        conn.commit()
        if cursor.rowcount == 0:
            return None
        cursor.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,))
        return row_to_dict(cursor.fetchone())
    except sqlite3.Error as error:
        print(f"Update device status error: {error}")
        return None
    finally:
        conn.close()


def set_device_mitigation(device_id, status, reason, action, blocked_until=None):
    return update_device_status(device_id, status, "ACTIVE", reason, action, blocked_until)


def clear_device_mitigation(device_id):
    return update_device_status(device_id, "online", None, None, None, None)


if __name__ == "__main__":
    if init_db():
        print("Database initialized successfully")
