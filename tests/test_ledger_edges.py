from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from egress_guard.ledger import Ledger, read_activity


class LedgerShutdownTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "events.sqlite3"
        self.ledger = Ledger(self.path, history="aggregate")
        self.addCleanup(self.ledger.close)
        self.assertTrue(self.ledger._ready.wait(2))

    def test_shutdown_retries_rolled_back_batch_once(self):
        write = self.ledger._write_batch

        def fail_once(connection, rows):
            if attempt.call_count == 1:
                self.ledger._stop.wait(2)
                with connection:
                    connection.execute("INSERT INTO daily VALUES (?, '', 'allowed', 'no-match', 1)",
                                       (rows[0][0] // 86400 * 86400,))
                    raise sqlite3.OperationalError("temporary failure")
            write(connection, rows)

        with patch.object(self.ledger, "_write_batch", side_effect=fail_once) as attempt:
            self.assertTrue(self.ledger.record("one.test", "allowed", "no-match", "http"))
            self.ledger.close()
        events = read_activity(self.path)["events"]
        self.assertEqual([(row["host"], row["count"]) for row in events], [("", 1)])
        self.assertEqual(attempt.call_count, 2)
        self.assertEqual(self.ledger.status()["dropped"], 0)

    def test_permanent_failure_counts_unwritten_batch_and_queue_and_stops(self):
        writing = threading.Event()

        def fail(connection, rows):
            writing.set()
            self.ledger._stop.wait(2)
            raise sqlite3.OperationalError("persistent failure")

        with patch.object(self.ledger, "_write_batch", side_effect=fail) as attempt:
            self.assertTrue(self.ledger.record("one.test", "allowed", "no-match", "http"))
            self.assertTrue(writing.wait(2))
            self.assertTrue(self.ledger.record("two.test", "blocked", "tracker-feed", "http"))
            self.ledger.close()
        self.assertFalse(self.ledger._thread.is_alive())
        self.assertFalse(self.ledger.ready())
        self.assertEqual(self.ledger.status()["dropped"], 2)
        self.assertTrue(self.ledger._queue.empty())
        self.assertEqual(attempt.call_count, 2)
        self.assertEqual(read_activity(self.path)["events"], [])

    def test_reader_releases_its_handle_before_returning(self):
        self.ledger.close()
        reader = sqlite3.connect(self.path)
        self.addCleanup(reader.close)
        with patch("egress_guard.ledger.sqlite3.connect", return_value=reader):
            read_activity(self.path)
        with self.assertRaises(sqlite3.ProgrammingError):
            reader.execute("SELECT 1")
