"""Performance log: one line per timed action, format
    <operation>::<action>[::<chunkId>] - <seconds> - <start> - <end>
(the format consumed by the scripts under performance/system)."""
import os
import threading


class Logger:
    def __init__(self, logId, logDir=None):
        logDir = logDir or os.environ.get('CLIENT_LOG_DIR') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
        self.path = os.path.join(logDir, f'{logId}.log')
        os.makedirs(os.path.dirname(self.path), exist_ok=True)   # logId may contain a sub-directory
        self.file = open(self.path, 'w')
        self._lock = threading.Lock()

    def log(self, line):
        with self._lock:
            self.file.write(line + '\n')

    def logPerformance(self, id, start, end):
        self.log(f'{id} - {end - start} - {start} - {end}')

    def close(self):
        self.file.close()
