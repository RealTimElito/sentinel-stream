"""Redis buffer for streaming network data."""

import logging
from typing import Any, Dict, List, Optional, cast

import redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import ResponseError
from redis.typing import EncodableT, FieldT, KeyT, StreamIdT

from .capture import PacketMetadata

logger = logging.getLogger(__name__)


def _decode_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode()
    return value


def _decode_map(fields: Dict[Any, Any]) -> Dict[str, Any]:
    decoded: Dict[str, Any] = {}
    for key, value in (fields or {}).items():
        decoded[str(_decode_value(key))] = _decode_value(value)
    return decoded


def _entries_from_xreadgroup(messages: Any) -> List[Dict[str, Any]]:
    """Decode an XREADGROUP reply. An empty read is an empty list."""
    if not messages:
        return []
    result: List[Dict[str, Any]] = []
    for stream, msgs in messages:
        for msg_id, fields in msgs:
            result.append(
                {
                    "id": _decode_value(msg_id),
                    "stream": _decode_value(stream),
                    "fields": _decode_map(fields),
                }
            )
    return result


class RedisBuffer:
    """Redis buffer for streaming packet metadata."""

    def __init__(
        self,
        host: str = "localhost",
        port: int = 6379,
        stream_name: str = "network_flows",
        max_length: int = 10000,
    ):
        """
        Initialize Redis buffer.

        Args:
            host: Redis host
            port: Redis port
            stream_name: Name of the Redis stream
            max_length: Maximum length of the stream
        """
        self.host = host
        self.port = port
        self.stream_name = stream_name
        self.max_length = max_length
        self.redis_client: Optional[redis.Redis] = None
        self._connect()

    def _connect(self) -> None:
        """Connect to Redis."""
        try:
            self.redis_client = redis.Redis(
                host=self.host, port=self.port, decode_responses=False, socket_connect_timeout=5
            )
            self.redis_client.ping()
            logger.info(f"Connected to Redis at {self.host}:{self.port}")
        except RedisConnectionError as e:
            logger.error(f"Failed to connect to Redis: {e}")
            raise

    def _client(self) -> redis.Redis:
        """Return the client after connecting. Connection failure still raises."""
        if not self.redis_client:
            self._connect()
        return cast(redis.Redis, self.redis_client)

    def add_packet(self, metadata: PacketMetadata) -> Optional[str]:
        """
        Add packet metadata to Redis stream.

        Args:
            metadata: PacketMetadata object

        Returns:
            Message ID if successful, None otherwise
        """
        client = self._client()

        try:
            message: Dict[FieldT, EncodableT] = {
                b"timestamp": str(metadata.timestamp).encode(),
                b"src_ip": metadata.src_ip.encode(),
                b"dst_ip": metadata.dst_ip.encode(),
                b"src_port": str(metadata.src_port).encode(),
                b"dst_port": str(metadata.dst_port).encode(),
                b"protocol": str(metadata.protocol).encode(),
                b"packet_size": str(metadata.packet_size).encode(),
            }

            if metadata.tcp_flags is not None:
                message[b"tcp_flags"] = str(metadata.tcp_flags).encode()

            msg_id = client.xadd(
                self.stream_name, message, maxlen=self.max_length, approximate=True
            )
            decoded = msg_id.decode() if isinstance(msg_id, bytes) else msg_id
            return cast(Optional[str], decoded)
        except Exception as e:
            logger.error(f"Failed to add packet to Redis: {e}")
            return None

    def read_messages(
        self, consumer_group: str, consumer_name: str, count: int = 10, block: int = 1000
    ) -> List[Dict[str, Any]]:
        """
        Read messages from Redis stream using consumer groups.

        Args:
            consumer_group: Consumer group name
            consumer_name: Consumer name
            count: Number of messages to read
            block: Block time in milliseconds

        Returns:
            List of messages
        """
        client = self._client()

        try:
            # Create consumer group if it doesn't exist
            try:
                client.xgroup_create(self.stream_name, consumer_group, id="0", mkstream=True)
            except redis.ResponseError:
                # Group already exists
                pass

            # Read messages
            streams: Dict[KeyT, StreamIdT] = {self.stream_name: ">"}
            messages = client.xreadgroup(
                consumer_group, consumer_name, streams, count=count, block=block
            )
            return _entries_from_xreadgroup(messages)
        except Exception as e:
            logger.error(f"Failed to read messages from Redis: {e}")
            return []

    def ensure_consumer_group(self, consumer_group: str, start_id: str = "0") -> None:
        """Create the group from the start of the stream when it is missing.

        Raises on broker errors. ``BUSYGROUP`` means the group already exists.
        """
        client = self._client()
        try:
            client.xgroup_create(self.stream_name, consumer_group, id=start_id, mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def read_pending(
        self, consumer_group: str, consumer_name: str, count: int = 10
    ) -> List[Dict[str, Any]]:
        """Read this consumer's pending entries. Does not read id ``>`` and does not ACK."""
        client = self._client()
        pending: Dict[KeyT, StreamIdT] = {self.stream_name: "0"}
        messages = client.xreadgroup(
            consumer_group,
            consumer_name,
            pending,
            count=count,
        )
        return _entries_from_xreadgroup(messages)

    def read_new(
        self,
        consumer_group: str,
        consumer_name: str,
        count: int = 10,
        block: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Read new messages with id ``>``. Raises on broker errors and does not ACK."""
        client = self._client()
        fresh: Dict[KeyT, StreamIdT] = {self.stream_name: ">"}
        messages = client.xreadgroup(
            consumer_group,
            consumer_name,
            fresh,
            count=count,
            block=block,
        )
        return _entries_from_xreadgroup(messages)

    def claim_stale(
        self,
        consumer_group: str,
        consumer_name: str,
        min_idle_ms: int,
        count: int = 10,
    ) -> List[Dict[str, Any]]:
        """Reclaim pending entries idle at least ``min_idle_ms``. Does not ACK.

        ``min_idle_ms`` is an implementation bound supplied by the caller. It is
        not a measured recovery-time objective and it is not a retention duration.
        """
        client = self._client()
        response: Any = client.xautoclaim(
            self.stream_name,
            consumer_group,
            consumer_name,
            min_idle_ms,
            "0-0",
            count=count,
        )
        claimed = response[1] if response and len(response) > 1 else []
        entries: List[Dict[str, Any]] = []
        for item in claimed or []:
            if not item or item[0] is None:
                continue
            msg_id, fields = item
            entries.append(
                {
                    "id": _decode_value(msg_id),
                    "stream": self.stream_name,
                    "fields": _decode_map(fields or {}),
                }
            )
        return entries

    def pending_count(self, consumer_group: str) -> int:
        """Return how many entries are pending in the group."""
        client = self._client()
        info = client.xpending(self.stream_name, consumer_group)
        if isinstance(info, dict):
            return int(info.get("pending") or 0)
        if isinstance(info, (list, tuple)):
            return int(info[0] or 0)
        pending: Any = info or 0
        return int(pending)

    def acknowledge_result(self, consumer_group: str, message_id: str) -> int:
        """ACK one stream id. Raises on broker errors instead of swallowing them."""
        if not self.redis_client:
            raise RedisConnectionError("Redis client is not connected")
        acked: Any = self.redis_client.xack(self.stream_name, consumer_group, message_id)
        return int(acked)

    def acknowledge(self, consumer_group: str, message_id: str):
        """
        Acknowledge message processing.

        Args:
            consumer_group: Consumer group name
            message_id: Message ID to acknowledge
        """
        if not self.redis_client:
            return

        try:
            self.redis_client.xack(self.stream_name, consumer_group, message_id)
        except Exception as e:
            logger.error(f"Failed to acknowledge message: {e}")
