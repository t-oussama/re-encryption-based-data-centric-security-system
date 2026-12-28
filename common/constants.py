"""Sizes and defaults shared by the TA, worker nodes and clients."""
# Default chunk size (bytes). The TA can override it with `chunkSize` in its config.
CHUNK_SIZE = 1024 * 1024
