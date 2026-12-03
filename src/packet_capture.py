import queue
import select
import socket
import threading
import time

from src.constants import MAX_QUEUE_SIZE, PACKET_SIZE

ETH_P_ALL = 0x0003
POLL_INTERVAL = 0.5
JOIN_TIMEOUT = 2.0


class PacketCapture:
    """Capture raw Ethernet packets from one or more interfaces.

    Runs a background thread that waits on AF_PACKET sockets with `select`
    and pushes packets into an internal queue. Use `start()` / `stop()`
    to control capture and `next_packet()` to consume packets.

    Attributes:
        _ifaces: Names of interfaces to capture on
        _packet_queue: FIFO of captured packets as `bytes`
        _sockets: Raw capture sockets, `None` if not `_running`
        _running: `True` when capture thread is started, `False` otherwise
        _thread: Capture worker thread, `None` if not `_running`
        _dropped: Number of dropped packets due to full queue
        _captured: Number of successfully captured packets
    """

    def __init__(self, ifaces: list[str]):
        self._ifaces = ifaces
        self._packet_queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self._sockets: list[socket.socket] | None = None
        self._running = False
        self._thread = None
        self._dropped = 0
        self._captured = 0

    def _create_sockets(self) -> list[socket.socket]:
        """Open one raw AF_PACKET socket per interface and return them."""
        sockets: list[socket.socket] = []
        try:
            for iface in self._ifaces:
                sock = socket.socket(
                    socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL)
                )
                sockets.append(sock)
                sock.bind((iface, ETH_P_ALL))
                sock.setblocking(False)
            return sockets
        except PermissionError as e:
            for s in sockets:
                s.close()
            raise PermissionError("Try sudo to use this program") from e
        except OSError:
            for s in sockets:
                s.close()
            raise

    def _capture_packets(self) -> None:
        """Read raw Ethernet packets from the sockets and enqueue them."""
        socks = self._sockets
        if not socks:
            raise ValueError("No sockets")

        while self._running:
            try:
                ready, _, _ = select.select(socks, [], [], POLL_INTERVAL)
            except (OSError, ValueError) as e:
                if self._running:
                    print(f"capture error: {e}")
                break

            for sock in ready:
                try:
                    packet, addr = sock.recvfrom(PACKET_SIZE)
                    iface = addr[0]
                except BlockingIOError:
                    continue
                except OSError as e:
                    if self._running:
                        print(f"capture error: {e}")
                    return

                try:
                    self._packet_queue.put_nowait((packet, iface, time.time()))
                    self._captured += 1
                except queue.Full:
                    self._dropped += 1

    def start(self) -> None:
        """Start packet capture in a background daemon thread."""
        if self._running:
            return
        self._sockets = self._create_sockets()
        self._running = True
        self._thread = threading.Thread(target=self._capture_packets, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Signal the capture thread to stop and release the sockets."""
        if not self._running:
            return
        self._running = False
        if self._thread:
            self._thread.join(timeout=JOIN_TIMEOUT)
            self._thread = None
        if self._sockets:
            for sock in self._sockets:
                sock.close()
            self._sockets = None

    def next_packet(
        self, timeout: float | None = None
    ) -> tuple[bytes | None, str, float] | None:
        """Pop the oldest packet in the queue with iface, `None` if empty after timeout."""
        try:
            return self._packet_queue.get(timeout=timeout)
        except queue.Empty:
            return None
