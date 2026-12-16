"""Several TCP connections at once (TCP_SOCKETS, src/sockets.asm).

These build the ML-only stack with three sockets, laid out as ETHML.BIN is
but in bank 5: socket 0's rings as in a one-socket build (send ring at
$51800, its context at $51600), sockets 1 and 2 at $52000 and $54000.
"""

import unittest

from stack import ACK, FIN, PSH, RST, SYN, Peer, Stack
from test_sessions import close

MULTI = {'ML_ONLY': 1, 'TCP_SOCKETS': 3, 'TX_RING_BANK': 5, 'TX_RING_BASE': '$1800'}
EV_RST = 0x01
SERVER = dict(ip=(192, 168, 1, 77), mac=b'\x02\x00\x00\x00\x00\x77', port=23)


def select(s, n):
    return s.call('ETH_SOCKET_SELECT', n)


def send_bytes(s, data):
    for b in data:
        if s.call('ETH_TCP_SEND_BYTE', b).a != 1:
            raise AssertionError('send ring refused a byte')


def connect(s, sock, local_port, **peer):
    """Socket `sock` connected to a Peer (by default the server on .77:23)."""
    select(s, sock)
    s.call('ETH_SET_LOCAL_PORT', (local_port - 1) >> 8, (local_port - 1) & 0xFF)
    p = Peer(s, **dict(SERVER, **peer))
    p.connect_stack()
    if p.local_port != local_port:
        raise AssertionError('connected from port %d, not %d' % (p.local_port, local_port))
    return p


def data_to(frames, peer):
    return b''.join(f.tcp['payload'] for f in frames
                    if f.tcp and f.tcp['sport'] == peer.local_port and f.tcp['payload'])


class Select(unittest.TestCase):
    def test_range(self):
        s = Stack.ready(MULTI)
        r = select(s, 2)
        self.assertEqual((r.p & 1, r.a, r.x), (0, 0, 3))   # CLOSED
        r = select(s, 3)
        self.assertEqual((r.p & 1, r.a, r.x), (1, 0, 3))
        self.assertEqual(s.peek('CTX_SEL'), 2, 'a bad socket changed the selection')

    def test_each_socket_has_its_own_rings(self):
        s = Stack.ready(MULTI)
        # (receive ring, send ring, send ring's bank, saved segment) pages
        want = [(0x00, 0x18, 5, 0x10), (0x20, 0x30, 5, 0x38), (0x40, 0x50, 5, 0x58)]
        for n, places in enumerate(want):
            select(s, n)
            got = tuple(s.peek(name) for name in ('CTX_RX_HI', 'CTX_TX_HI', 'CTX_TX_BANK', 'CTX_OOO_HI'))
            self.assertEqual(got, places, 'socket %d' % n)

    def test_one_socket_build(self):
        s = Stack.ready()
        r = select(s, 0)
        self.assertEqual((r.p & 1, r.x), (0, 1))
        self.assertEqual(select(s, 1).p & 1, 1)


class TwoConnections(unittest.TestCase):
    """Two connections to the same server, from two local ports."""

    def setUp(self):
        self.s = Stack.ready(MULTI)
        self.a = connect(self.s, 0, 50000)
        self.b = connect(self.s, 1, 50001)
        self.s.sent()

    def test_select_keeps_events(self):
        s, a = self.s, self.a
        select(s, 1)
        a.send(RST)
        s.poll()
        self.assertEqual(select(s, 0).a, 0, 'CLOSED')
        self.assertEqual(select(s, 1).a, 4, 'ESTABLISHED')
        select(s, 0)
        self.assertEqual(s.call('ETH_STATUS_EVENTS').a & EV_RST, EV_RST)
        self.assertEqual(s.call('ETH_STATUS_EVENTS').a, 1, 'read once, then CLOSED')

    def test_both_established(self):
        s = self.s
        for n in (0, 1):
            select(s, n)
            self.assertEqual(s.state, 'ESTABLISHED', 'socket %d' % n)
        select(s, 2)
        self.assertEqual(s.state, 'CLOSED')

    def test_data_reaches_its_socket(self):
        s, a, b = self.s, self.a, self.b
        select(s, 1)
        a.send(PSH | ACK, b'to zero')
        b.send(PSH | ACK, b'to one')
        s.poll()
        acks = [f for f in s.sent() if f.tcp]
        self.assertIn((a.local_port, a.seq), [(f.tcp['sport'], f.tcp['ack']) for f in acks])
        self.assertIn((b.local_port, b.seq), [(f.tcp['sport'], f.tcp['ack']) for f in acks])
        self.assertEqual(s.read_received(), b'to one')
        select(s, 0)
        self.assertEqual(s.read_received(), b'to zero')
        select(s, 1)
        self.assertEqual(s.read_received(), b'')

    def test_sends_from_both(self):
        s, a, b = self.s, self.a, self.b
        select(s, 0)
        send_bytes(s, b'from zero')
        select(s, 1)
        send_bytes(s, b'from one')
        s.poll()                        # socket 1 selected: socket 0's data too
        sent = s.sent()
        self.assertEqual(data_to(sent, a), b'from zero')
        self.assertEqual(data_to(sent, b), b'from one')

    def test_retransmit_of_an_unselected_socket(self):
        s, a = self.s, self.a
        select(s, 0)
        send_bytes(s, b'lost')
        s.poll()
        self.assertEqual(data_to(s.sent(), a), b'lost')
        select(s, 1)
        again = []
        s.run_frames(300, on_frame=lambda sent: again.append(data_to(sent, a)),
                     until=lambda: any(again))
        self.assertIn(b'lost', again)

    def test_reset_stays_with_its_socket(self):
        s, a = self.s, self.a
        select(s, 1)
        a.send(RST)
        self.assertEqual(s.poll() & EV_RST, 0)
        self.assertEqual(s.state, 'ESTABLISHED')
        select(s, 0)
        self.assertEqual(s.call('ETH_STATUS_EVENTS').a & EV_RST, EV_RST)
        self.assertEqual(s.state, 'CLOSED')
        select(s, 1)
        self.assertEqual(s.state, 'ESTABLISHED')

    def test_closing_one_leaves_the_other(self):
        s, a, b = self.s, self.a, self.b
        select(s, 0)
        close(s, a, 'active')
        select(s, 1)
        self.assertEqual(s.state, 'ESTABLISHED')
        b.send(PSH | ACK, b'still here')
        s.poll()
        self.assertEqual(s.read_received(), b'still here')

    def test_poll_says_which_other_sockets_have_events(self):
        s, a = self.s, self.a
        select(s, 1)
        self.assertEqual(s.call('ETH_STATUS_POLL').x & 3, 0)
        a.send(RST)
        self.assertEqual(s.call('ETH_STATUS_POLL').x & 3, 1)
        self.assertEqual(s.peek('SH_EVENTS', offset=0) & EV_RST, EV_RST)

    def test_idle_socket_is_left_alone(self):
        s, a = self.s, self.a
        select(s, 1)
        s.poll()
        self.assertEqual(s.peek('SH_BUSY', offset=0), 0)
        select(s, 0)
        send_bytes(s, b'x')
        select(s, 1)
        self.assertEqual(s.peek('SH_BUSY', offset=0), 1, 'queued data: busy')

    def test_full_ring_of_one_leaves_the_other(self):
        s, a, b = self.s, self.a, self.b
        select(s, 1)
        for _ in range(6):
            a.send(PSH | ACK, b'z' * 1000)
            s.poll()
        last = [f for f in s.sent() if f.tcp and f.tcp['sport'] == a.local_port][-1]
        self.assertEqual(last.tcp['window'], 0)
        b.send(PSH | ACK, b'room')
        s.poll()
        ack = [f for f in s.sent() if f.tcp and f.tcp['sport'] == b.local_port][-1]
        self.assertGreater(ack.tcp['window'], 0)
        self.assertEqual(s.read_received(), b'room')

    def test_window_update_of_an_unselected_socket(self):
        s, a = self.s, self.a
        select(s, 0)
        for _ in range(6):
            a.send(PSH | ACK, b'z' * 1000)
            s.poll()
        self.assertEqual(len(s.read_received()), 4095)
        s.sent()
        select(s, 1)
        s.poll()
        updates = [f for f in s.sent() if f.tcp and f.tcp['sport'] == a.local_port]
        self.assertTrue(updates, 'no window update for socket 0')
        self.assertGreater(updates[-1].tcp['window'], 0)

    def test_segment_for_no_socket_is_reset(self):
        s = self.s
        stray = Peer(s, ip=(192, 168, 1, 99), mac=b'\x02\x00\x00\x00\x00\x99', port=4444)
        stray.local_port = 50000
        stray.send(PSH | ACK, b'who?')
        s.poll()
        rsts = [f for f in s.sent() if f.tcp and f.tcp['flags'] & RST]
        self.assertEqual([f.tcp['dport'] for f in rsts], [4444])
        for n in (0, 1):
            select(s, n)
            self.assertEqual(s.state, 'ESTABLISHED', 'socket %d' % n)
            self.assertEqual(s.read_received(), b'')


class Listener(unittest.TestCase):
    def test_accept_beside_a_connection(self):
        s = Stack.ready(MULTI)
        a = connect(s, 0, 50000)
        select(s, 2)
        s.call('ETH_TCP_LISTEN_START', 0, 80)
        select(s, 0)                    # the SYN finds the listener anyway
        c = Peer(s, ip=(192, 168, 1, 90), mac=b'\x02\x00\x00\x00\x00\x90', port=5000)
        c.open_to_listener(80)
        c.send(ACK)
        c.send(PSH | ACK, b'hello')
        a.send(PSH | ACK, b'meanwhile')
        s.poll()
        self.assertEqual(s.read_received(), b'meanwhile')
        select(s, 2)
        self.assertEqual(s.call('ETH_ACCEPT_POLL').a & 1, 1)
        self.assertEqual(s.state, 'ESTABLISHED')
        self.assertEqual(s.read_received(), b'hello')

    def test_synack_retried_while_unselected(self):
        s = Stack.ready(MULTI)
        select(s, 1)
        s.call('ETH_TCP_LISTEN_START', 0, 80)
        select(s, 0)
        c = Peer(s, ip=(192, 168, 1, 90), mac=b'\x02\x00\x00\x00\x00\x90', port=5000)
        c.open_to_listener(80)
        again = []
        s.run_frames(300, on_frame=lambda sent: again.extend(
            f for f in sent if f.tcp and f.tcp['flags'] & SYN), until=lambda: again)
        self.assertTrue(again, 'no SYN-ACK retry')
        self.assertEqual(again[0].tcp['dport'], 5000)

    def test_syn_to_another_port_is_reset(self):
        s = Stack.ready(MULTI)
        select(s, 1)
        s.call('ETH_TCP_LISTEN_START', 0, 80)
        c = Peer(s, ip=(192, 168, 1, 90), mac=b'\x02\x00\x00\x00\x00\x90', port=5000)
        c.local_port = 81
        s.deliver(c.arp_request_for_stack())
        s.poll()
        s.sent()
        c.send(SYN)
        s.poll()
        self.assertTrue([f for f in s.sent() if f.tcp and f.tcp['flags'] & RST])
        self.assertEqual(s.peek('TCP_LISTEN_ENABLED'), 1)


if __name__ == '__main__':
    unittest.main()
