#!/usr/bin/env python3
"""HA KISS witness (docs/ha-kiss-design.md, rule 2). Runs outside the platform's two machines (NAS, a Linux server, ...).

- Public path: checks https://api.lexassistant.ro/health/ready like a client, adaptively (every 60 s while it answers,
  every 10 s after a failure; witnesses stagger their start). Three failures in a row = "public path down".
- Lease: holds the PRIMARY lease, one at a time, 60 s. Granted only when no live lease exists and the other node is
  not seen serving; never renewed/granted to the node last seen serving while the public path is down (the existing
  lease is not cancelled, it expires). The holder may announce a planned pause (publication, restart; <= 15 min)
  during which public failures do not count against it.
- No disk state: after every start the witness grants and renews nothing for 75 s (lease + margin), so any lease
  given before it stopped has expired, however long it was down. A random witness_boot, required in every intent,
  makes messages from before a restart invalid; per-boot sequence numbers (RAM) refuse replays within a run.
- Probe on demand: a node may ask, in its reply, for an immediate probe (another witness saw a failure); a hint only
  triggers an observation, it never grants or refuses anything. With many witnesses the regular cadence can be slow.
- Transport: outbound only. Without node endpoints the witness only observes and logs (installation test). Every 15 s one signed POST per node endpoint (kept alive): the witness sends its report
  and the answer to the node's previous intent; the node replies with its current intent (hold | standby).
Standard library only, so it runs on a NAS or any Linux server without installing packages.
"""
import argparse
import fcntl
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request

PROTOCOL = 2
LEASE_SECONDS = 120                      # 60 until 2.6.0 (LexAssistant C2, 01.12): rides out a short network loss of a node
# The longest lease any version of this witness has granted (2.6.0: 120 s). A restarted witness waits it out whatever
# its own lease, so a later version with a shorter lease never votes for the other node while a lease granted before the
# restart may still run (BACKUP review of C2: 2.5.1's 75 s quarantine after a 120 s grant). Never lower it.
MAX_LEASE_EVER_SECONDS = 120
QUARANTINE_SECONDS = max(LEASE_SECONDS, MAX_LEASE_EVER_SECONDS) + 15
CYCLE_SECONDS = 15
PROBE_OK_SECONDS = 60
PROBE_FAIL_SECONDS = 10
PUBLIC_FAILURES = 3
PROBE_DEADLINE_SECONDS = 5                 # total, including a server that drips its answer
EXCHANGE_DEADLINE_SECONDS = 8
MAX_PLANNED_PAUSE_SECONDS = 900
MAX_MAINTENANCE_HOLD_SECONDS = 7200      # planned maintenance of a whole node (reboot, disk move), Eugen 26.11
NODES = ('MAIN', 'BACKUP')
EARLY_MIN_GAP = 3.0                      # an early exchange never follows the link's previous one closer than this


class LinkPacer:
    """Phase alignment of the node links (variant C, Eugen 27.11): when a node's status arrives on one link, the links
    to the OTHER node exchange early, so the status reaches it in about a second instead of up to a whole cycle; the
    relayed age stays far below 30 s without a faster cadence. Bounded: an early exchange needs EARLY_MIN_GAP since
    that link's last exchange and at most one early exchange per cycle per link, so two nodes can never ping-pong
    (at worst a link exchanges twice per cycle; once aligned, the count is unchanged). Pacing uses the monotonic
    clock; the relayed ages keep BOOTTIME."""

    def __init__(self, cycle=None, min_gap=EARLY_MIN_GAP):
        self.cycle, self.min_gap = CYCLE_SECONDS if cycle is None else cycle, min_gap
        self.links = {}
        self.lock = threading.Lock()

    def register(self, endpoint):
        with self.lock:
            return self.links.setdefault(endpoint, {'node': None, 'last': None, 'last_early': None, 'busy': False,
                                                    'event': threading.Event()})

    def started(self, endpoint, now):
        """Marks the exchange's start at dispatch: a link in flight is never woken (BACKUP review of c7150f17)."""
        with self.lock:
            link = self.links[endpoint]
            link['last'], link['busy'] = now, True

    def exchanged(self, endpoint, node, now, early=False):
        with self.lock:
            link = self.links[endpoint]
            link['last'], link['busy'] = now, False
            if node in NODES:
                link['node'] = node
            if early:
                link['last_early'] = now

    def _may_go_early(self, link, now):
        return (not link['busy'] and link['last'] is not None and now - link['last'] >= self.min_gap
                and (link['last_early'] is None or now - link['last_early'] >= self.cycle))

    def new_status_from(self, node, now):
        """Wakes the links to the other node that may exchange early; returns the endpoints woken."""
        woken = []
        with self.lock:
            for endpoint, link in self.links.items():
                if link['node'] is None or link['node'] == node or not self._may_go_early(link, now):
                    continue
                link['event'].set()
                woken.append(endpoint)
        return woken

    def wait(self, endpoint, now_fn=time.monotonic):
        """Sleeps until the link's next cycle or an early wake; True when woken early. The gap and the quota are
        checked again when the wake is consumed; a wake that no longer qualifies is ignored."""
        link = self.links[endpoint]
        while True:
            timeout = (link['last'] or now_fn()) + self.cycle - now_fn()
            if timeout <= 0:
                link['event'].clear()
                return False
            woke = link['event'].wait(timeout)
            link['event'].clear()
            if not woke:
                return False
            with self.lock:
                if self._may_go_early(link, now_fn()):
                    return True


def status_clock():
    """BOOTTIME (counts suspension) for the relayed node status: a suspended witness must not relay an old status as
    fresh (BACKUP review of d17285c3). The lease logic keeps its own clock."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


MAX_STATUS_HOLD_SECONDS = 120            # design 8.5: a relayed node status older than this is no longer reported
MAX_STATUS_BYTES = 2048
USER_AGENT = 'lexwitness/' + str(PROTOCOL)  # Cloudflare refuses the default Python-urllib agent (403)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def sign(key, body):
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


def verify(key, body, signature):
    return isinstance(signature, str) and hmac.compare_digest(sign(key, body), signature)


def single_instance(lock_path):
    """One process per witness for its whole life: two instances under one identity could each grant a lease (review
    BACKUP, 19.11). The kernel drops the lock when the process dies, so a crash never leaves it stale."""
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RuntimeError('another witness instance holds ' + str(lock_path)) from None
    return fd


class Witness:
    """The witness decisions, independent of transport and clocks (now = monotonic seconds since any origin)."""

    def __init__(self, witness_id, now, probe_offset=0.0, boot=None, probe_interval=PROBE_OK_SECONDS):
        self.id = witness_id
        self.probe_interval = probe_interval
        self.boot = boot or secrets.token_hex(8)
        self.started = now
        self.lease = None                    # {'node','boot','expires_at'}
        self.sequences = {}                  # 'node/boot' -> last accepted sequence (RAM only, never evicted)
        self.node_boots = {n: [] for n in NODES}  # boots seen per node, oldest first; only the last one is current
        self.public_node = None              # node last seen serving on the public path
        self.public_seen_at = None
        self.failures = 0
        self.last_probe_at = None            # last probe attempt (success or failure)
        self.first_probe_due = now + probe_offset
        self.planned_pause = None            # {'node','boot','until'}: public failures not counted against it
        self.maintenance_hold = None         # {'node','id','until'}: no lease for the other node until it ends
        self.public_ready = None             # {'node','seen_at'}: the latest probe saw this node ready but closed (fenced)
        self.on_hold_change = None           # callable(hold or None): persists the hold across witness restarts
        self.used_hold_ids = []              # every hold id ever accepted (bounded): an id is never accepted twice
        self.next_probe = now + probe_offset
        self.report_seq = 0                  # increases with every report: a node refuses a replayed message
        self.node_statuses = {}              # node -> {'status', 'received_at'}: the last status each node sent (8.5)
        self.status_boots = {n: [] for n in NODES}  # status boots seen per node, oldest first; older ones stay refused

    # -- public path ------------------------------------------------------------------------------------------
    def observe(self, health, now):
        """Result of one public probe: parsed /health/ready, or None for a failed probe."""
        self.last_probe_at = now
        if isinstance(health, dict) and health.get('node') in NODES and health.get('serving') is True:
            self.public_node, self.public_seen_at, self.failures = health['node'], now, 0
            self.public_ready = None         # serving: the normal rules apply
        elif isinstance(health, dict) and health.get('node') in NODES and health.get('core_ready') is True \
                and health.get('serving') is False:
            # Stage 2 (design ha-takeover v0.4 §0.2): the node answers, its core is prepared, but it closed its own
            # writes (fenced). For the lease it is still NOT serving (failures count as before, so the other node can
            # take over if this lasts), but it may get its lease back while nobody else holds or serves.
            self.public_ready = {'node': health['node'], 'seen_at': now}
            self.failures += 1
        elif isinstance(health, dict) and 'node' not in health and health.get('ready') is True \
                and health.get('admission_paused') is False:
            self.failures = 0                # a release without node identity: up, but never attributed to a node
            self.public_ready = None
        else:
            self.failures += 1
            self.public_ready = None         # only the latest probe counts: a failure ends a ready observation
        self.next_probe = now + (self.probe_interval if self.failures == 0 else PROBE_FAIL_SECONDS)

    def stale_after(self):
        return self.probe_interval + PUBLIC_FAILURES * PROBE_FAIL_SECONDS + 30

    def public_down(self, now=None):
        """Three failures in a row, or no probe at all for longer than a full failure cycle: a probe that stopped
        answering must not keep old health alive (review BACKUP)."""
        if self.failures >= PUBLIC_FAILURES:
            return True
        reference = self.last_probe_at if self.last_probe_at is not None else self.first_probe_due
        return now is not None and now - reference > self.stale_after()

    def ready_fresh(self, node, now):
        """The LATEST probe, recent, saw this node answer with its core prepared but closed (fenced)."""
        r = self.public_ready
        return bool(r and r['node'] == node and now - r['seen_at'] <= self.probe_interval + 30)

    def public_fresh(self, now):
        """A recent successful probe that saw a node serving (a planned pause needs this, not just no failures)."""
        return self.failures == 0 and self.public_seen_at is not None and now - self.public_seen_at <= self.probe_interval + 30

    def serving(self, node, now=None):
        return self.public_node == node and not self.public_down(now)

    def report(self, now, status_now=None):
        clock = status_clock() if status_now is None else status_now       # ONE reading for the status age and the field
        live = self.lease if self.lease and self.lease['expires_at'] > now else None
        self.report_seq += 1
        return {'witness': self.id, 'witness_boot': self.boot, 'protocol': PROTOCOL, 'report_seq': self.report_seq,
                'quarantine_left': max(0, round(self.started + QUARANTINE_SECONDS - now, 1)),
                'public': {'node': self.public_node, 'failures': self.failures, 'down': self.public_down(now),
                           'seen_ago': None if self.public_seen_at is None else round(now - self.public_seen_at, 1)},
                'public_ready': None if not self.public_ready else
                                {'node': self.public_ready['node'], 'seen_ago': round(now - self.public_ready['seen_at'], 1)},
                'planned_pause': None if not self.planned_pause or self.planned_pause['until'] <= now else
                                 {'node': self.planned_pause['node'], 'left': round(self.planned_pause['until'] - now, 1)},
                'maintenance_hold': None if not self.active_hold(now) else
                                    {'node': self.maintenance_hold['node'], 'id': self.maintenance_hold['id'],
                                     'left': round(self.maintenance_hold['until'] - now, 1)},
                'lease': live and {'node': live['node'], 'expires_in': round(live['expires_at'] - now, 1)},
                'node_status': self.node_status_report(clock),
                # this witness's BOOTTIME when the report was made: lets a node bound how late the report arrived, against
                # the fastest exchange it has seen with this witness (BACKUP review of 3f45dcf9)
                'status_clock': round(clock, 3)}

    # -- node status relay (design 8.2/8.5) --------------------------------------------------------------------
    def record_status(self, status, from_node, now, transit=0.0):
        """Keeps the status a node sent in its signed reply. `age` is the node's age at sending; `transit` (the
        measured round trip of that exchange) is added, so the reply's way here is counted. A status of another node,
        an older seq, the same seq again (a retransmission never makes it younger) or a retired boot is ignored.
        Older witnesses do not have this method and simply ignore the field."""
        if from_node not in NODES or not isinstance(status, dict) or status.get('node') != from_node \
                or len(canonical(status)) > MAX_STATUS_BYTES:
            return False
        boot, seq, age = status.get('boot'), status.get('seq'), status.get('age')
        if not isinstance(boot, str) or not 0 < len(boot) <= 64 or isinstance(seq, bool) or not isinstance(seq, int) \
                or isinstance(age, bool) or not isinstance(age, (int, float)) or age < 0 \
                or isinstance(transit, bool) or not isinstance(transit, (int, float)) or transit < 0:
            return False
        boots = self.status_boots[from_node]
        if boot in boots and boot != boots[-1]:
            return False                                                # a status from before a node reboot
        held = self.node_statuses.get(from_node)
        if held and held['status']['boot'] == boot and seq <= held['status']['seq']:
            return False                                                # regressive or retransmitted
        if boot not in boots:
            boots.append(boot)
        self.node_statuses[from_node] = {'status': dict(status, age=age + transit), 'received_at': now}
        return True

    def node_status_report(self, now):
        """The last status of each node with its age grown by how long this witness held it; None without any."""
        out = {}
        for node, held in self.node_statuses.items():
            holding = now - held['received_at']
            if 0 <= holding <= MAX_STATUS_HOLD_SECONDS:
                out[node] = dict(held['status'], age=round(held['status']['age'] + holding, 1))
        return out or None

    def active_hold(self, now):
        return self.maintenance_hold if self.maintenance_hold and self.maintenance_hold['until'] > now else None

    # -- lease ------------------------------------------------------------------------------------------------
    def handle(self, intent, now):
        """One node intent -> answer (signed by the transport together with the whole message)."""
        if not isinstance(intent, dict):
            intent = {}
        kind, node, boot, seq = (intent.get(k) for k in ('kind', 'node', 'boot', 'seq'))
        answer = {'kind': kind, 'node': node, 'boot': boot, 'seq': seq, 'witness': self.id, 'witness_boot': self.boot}

        def refuse(reason):
            return {**answer, 'granted': False, 'reason': reason}
        if kind not in ('hold', 'standby') or node not in NODES or not isinstance(boot, str) \
                or not isinstance(seq, int) or isinstance(seq, bool):
            return refuse('invalid-intent')
        if intent.get('witness_boot') != self.boot:
            return refuse('stale-witness-boot')
        # A node boot is current until a newer one is seen; older boots stay refused for the whole witness run (no
        # eviction: forged boots are impossible without the key, so the list only grows with real node reboots).
        boots = self.node_boots[node]
        if boot in boots and boot != boots[-1]:
            return refuse('retired-node-boot')
        key = node + '/' + boot
        if seq <= self.sequences.get(key, -1):
            return refuse('replayed-intent')
        if boot not in boots:
            boots.append(boot)
        self.sequences[key] = seq
        held = self.lease if self.lease and self.lease['expires_at'] > now else None
        mine = bool(held and held['node'] == node and held['boot'] == boot)
        if kind == 'standby':
            if mine:
                self.lease = None
            return {**answer, 'granted': False, 'released': mine}
        if now - self.started < QUARANTINE_SECONDS:
            return refuse('witness-boot-quarantine')
        if held and not mine:
            return refuse('held-by-' + held['node'])
        # A maintenance hold (26.11): while one node is in announced maintenance, the other never gets the lease; the
        # node in maintenance gets it back on return even before it serves publicly again (it owns the hold, across
        # its reboots), which ends the circle "no lease without serving, no serving without a lease" for that case.
        hold = self.active_hold(now)
        if hold and hold['node'] != node:
            return refuse('maintenance-hold-' + hold['node'])
        paused = bool(self.planned_pause and self.planned_pause['node'] == node and self.planned_pause['boot'] == boot
                      and self.planned_pause['until'] > now) or bool(hold and hold['node'] == node)
        # A node the public path can no longer reach loses the lease (it expires); a node that answers ready but
        # closed (it fenced itself after losing the majority) may take it back, since the checks above and below
        # guarantee nobody else holds the lease or serves (BACKUP repro of v0.1: the circle lease <-> serving).
        if self.public_down(now) and self.public_node == node and not paused and not self.ready_fresh(node, now):
            return refuse('not-serving-publicly')                       # the held lease is left to expire
        if not mine and self.serving(next(n for n in NODES if n != node), now):
            return refuse('other-node-serving')
        self.lease = {'node': node, 'boot': boot, 'expires_at': now + LEASE_SECONDS}
        # A pause is announced right after a fresh successful probe: renewals during the downtime can neither start
        # nor extend one, so a pause never lasts more than MAX_PLANNED_PAUSE_SECONDS of downtime.
        pause = intent.get('planned_pause_seconds')
        if self.public_fresh(now) and isinstance(pause, int) and not isinstance(pause, bool) \
                and 0 <= pause <= MAX_PLANNED_PAUSE_SECONDS:
            self.planned_pause = {'node': node, 'boot': boot, 'until': now + pause} if pause else None
        self._apply_hold(intent.get('maintenance_hold'), node, hold, now)
        return {**answer, 'granted': True, 'lease_seconds': LEASE_SECONDS}

    def _apply_hold(self, request, node, hold, now):
        """A hold request {'id', 'seconds'} from the lease holder (BACKUP review of 6b6a8518): the term is fixed when an id
        is first accepted (repeats of the same id never extend it), a new hold starts only from a node seen serving right
        now (like a pause), and seconds 0 from the same node ends its hold at any time, from any of its boots."""
        if not isinstance(request, dict):
            return
        hold_id, seconds = request.get('id'), request.get('seconds')
        if not (isinstance(hold_id, str) and 0 < len(hold_id) <= 64 and isinstance(seconds, int)
                and not isinstance(seconds, bool) and 0 <= seconds <= MAX_MAINTENANCE_HOLD_SECONDS):
            return
        if seconds == 0:
            if hold and hold['node'] == node and hold['id'] == hold_id:   # an old id never ends a newer hold
                self._set_hold(None)
        elif hold_id not in self.used_hold_ids and self.public_fresh(now) and self.serving(node, now):
            # an id that was accepted once (running, ended or expired) never starts a hold again (BACKUP review of
            # 1ef5a9df: the endpoint still forwards an expired id for a few seconds)
            self._set_hold({'node': node, 'id': hold_id, 'until': now + seconds}, new_id=hold_id)

    def _set_hold(self, hold, new_id=None):
        """A new hold counts only once it is stored (BACKUP review of 1ef5a9df: kept in memory after a failed save, it
        was confirmable but lost at the next restart). An end always applies in memory; a failed save of the end can
        only leave a stale hold that expires at its term (never a takeover during maintenance)."""
        used = (self.used_hold_ids + [new_id])[-64:] if new_id else self.used_hold_ids
        if self.on_hold_change:
            try:
                self.on_hold_change(hold, used)
            except OSError as error:
                log(f'maintenance hold not stored: {error}')
                if hold is not None:
                    return
        self.maintenance_hold, self.used_hold_ids = hold, used


# -- transport ------------------------------------------------------------------------------------------------
def _with_deadline(work, seconds, abort, holder=None):
    """Runs work() with a total deadline; on expiry abort() unblocks it (socket shutdown) and TimeoutError is raised.
    `holder['thread']` exposes the worker, so a caller can refuse to start another while one is still alive."""
    result = {}

    def target():
        try:
            result['value'] = work()
        except BaseException as error:                                  # re-raised in the caller
            result['error'] = error
    thread = threading.Thread(target=target, daemon=True)
    if holder is not None:
        holder['thread'] = thread
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        abort()
        raise TimeoutError('deadline exceeded')
    if 'error' in result:
        raise result['error']
    return result.get('value')


def _connection(url, timeout):
    if url.scheme == 'https':
        return http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=timeout, context=ssl.create_default_context())
    return http.client.HTTPConnection(url.hostname, url.port or 80, timeout=timeout)    # local tests only


def _shutdown(connection, response=None):
    """Unblocks a worker for real: with Connection: close http.client hands the socket to the response, so the
    response's socket is shut down too (review BACKUP: closing the connection alone left readers alive)."""
    raw = getattr(getattr(response, 'fp', None), 'raw', None)
    for sock in (getattr(connection, 'sock', None), getattr(raw, '_sock', None)):
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    for closable in (response, connection):
        try:
            if closable is not None:
                closable.close()
        except Exception:
            pass


def probe(url, deadline=None):
    """GET the public health within PROBE_DEADLINE_SECONDS in total; None on any failure."""
    deadline = PROBE_DEADLINE_SECONDS if deadline is None else deadline
    parts = urllib.parse.urlsplit(url)
    connection, owned = _connection(parts, deadline), {}

    def work():
        connection.request('GET', (parts.path or '/') + ('?' + parts.query if parts.query else ''), headers={'user-agent': USER_AGENT})
        response = owned['response'] = connection.getresponse()
        body = response.read(65536)
        return json.loads(body) if response.status == 200 else None
    try:
        return _with_deadline(work, deadline, lambda: _shutdown(connection, owned.get('response')))
    except Exception:
        return None
    finally:
        connection.close()


class NodeLink:
    """One kept-alive HTTPS connection to a node's witness endpoint; reconnects once on a dropped connection
    (resending is harmless: the node only replies with its current intent)."""

    def __init__(self, endpoint, key):
        self.url, self.key, self.connection, self._token, self._worker = urllib.parse.urlsplit(endpoint), key, None, None, None

    def exchange(self, payload, timeout=5, deadline=None):
        """One signed exchange within EXCHANGE_DEADLINE_SECONDS in total (both attempts included). Each exchange owns
        its connection: a worker left behind by an expired deadline can never touch the next cycle's connection
        (review BACKUP: it closed the new one and posted on a third)."""
        deadline = EXCHANGE_DEADLINE_SECONDS if deadline is None else deadline
        if self._worker is not None and self._worker.is_alive():
            raise TimeoutError('previous exchange still unwinding')      # at most one lingering worker per link
        token = object()
        self._token = token
        owned = {'connection': self.connection}
        self.connection = None                                            # handed back only by a finished exchange
        try:
            holder = {}
            try:
                raw, connection = _with_deadline(lambda: self._exchange(payload, timeout, owned, token), deadline,
                                                 lambda: _shutdown(owned['connection'], owned.get('response')), holder)
            finally:
                self._worker = holder.get('thread')
        except TimeoutError:
            if self._token is token:
                self._token = None                                        # cancels the worker at its next step
            raise
        if self._token is token:
            self.connection = connection
        else:
            _shutdown(connection)
        reply = json.loads(raw)
        if not verify(self.key, reply.get('payload'), reply.get('signature')):
            raise ValueError('unsigned or tampered node reply')
        return reply['payload']

    def _exchange(self, payload, timeout, owned, token):
        body = canonical({'payload': payload, 'signature': sign(self.key, payload)})
        for attempt in (1, 2):
            if self._token is not token:
                raise TimeoutError('exchange cancelled')
            if owned['connection'] is None:
                owned['connection'] = _connection(self.url, timeout)
            connection = owned['connection']
            try:
                connection.request('POST', self.url.path or '/', body, {'content-type': 'application/json',
                                                                    'user-agent': USER_AGENT})
                response = owned['response'] = connection.getresponse()
                raw = response.read(262144)
                if response.status != 200:
                    raise ValueError('node answered ' + str(response.status))
                return raw, connection
            except (http.client.HTTPException, OSError):
                _shutdown(connection)
                owned['connection'] = None
                if attempt == 2:
                    raise


def log(message):
    print(time.strftime('%Y-%m-%d %H:%M:%S ') + message, flush=True)


class HoldStateError(Exception):
    """The hold state file exists but cannot be trusted: the witness does not start (fail closed, BACKUP review of
    1ef5a9df), so it counts as unavailable instead of silently forgetting a hold."""


def attach_hold_store(witness, path, wall=time.time, mono=time.monotonic):
    """Keeps the maintenance hold and the used hold ids across a witness restart. Stored in wall-clock time, reloaded
    into the monotonic clock. Absent file, `null` hold or an expired hold = no hold; anything else unreadable raises
    HoldStateError. Writes are fsynced (file, then directory) before the hold counts. Without a path: memory only."""
    if not path:
        return
    target = Path(path)
    if target.exists():
        try:
            value = json.loads(target.read_text())
            if not isinstance(value, dict) or not isinstance(value.get('used', []), list):
                raise ValueError('not a hold state object')
            witness.used_hold_ids = [str(x) for x in value.get('used', [])][-64:]
            hold = value.get('hold')
            if hold is not None:
                left = float(hold['until_unix']) - wall()
                if hold.get('node') not in NODES or not isinstance(hold.get('id'), str):
                    raise ValueError('invalid hold')
                if 0 < left <= MAX_MAINTENANCE_HOLD_SECONDS:
                    witness.maintenance_hold = {'node': hold['node'], 'id': hold['id'], 'until': mono() + left}
                elif left > MAX_MAINTENANCE_HOLD_SECONDS:
                    raise ValueError('hold term beyond the limit')
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise HoldStateError(f'{path}: {error}') from error

    def save(hold, used):
        body = {'used': used, 'hold': None if hold is None else {
            'node': hold['node'], 'id': hold['id'], 'until_unix': wall() + (hold['until'] - mono())}}
        tmp = Path(str(path) + '.tmp')
        with open(tmp, 'w') as handle:
            handle.write(json.dumps(body))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        directory = os.open(str(target.parent), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    witness.on_hold_change = save


def run(config_path):
    """The probe and each node link run in their own thread, so a slow or unreachable node never delays the public
    probe or the other node (review BACKUP: a serial loop stretched the 10/15 s cadence to 44/48 s)."""
    config = json.loads(Path(config_path).read_text())
    key = bytes.fromhex(config.get('key_hex') or '')
    single_instance(config.get('lock_path', '/run/lexwitness.lock'))
    endpoints = config.get('node_endpoints') or []
    if not str(config.get('id', '')).strip() or (endpoints and len(key) < 32):
        sys.exit('configuration: id is required, and key_hex (64 hex characters) when node_endpoints are set')
    witness = Witness(config['id'], time.monotonic(), float(config.get('probe_offset_seconds', 0)),
                      probe_interval=float(config.get('probe_interval_seconds', PROBE_OK_SECONDS)))
    attach_hold_store(witness, config.get('hold_state_path'))
    lock, wake = threading.Lock(), threading.Event()
    log('witness ' + witness.id + ' boot ' + witness.boot + ', probe every ' + str(witness.probe_interval) + ' s, '
        + (str(len(endpoints)) + ' node endpoint(s)' if endpoints else 'observe only (no node endpoints)'))

    def probe_loop():
        last = None
        while True:
            with lock:
                delay = witness.next_probe - time.monotonic()
            if delay > 0:
                wake.wait(delay)
                wake.clear()
                continue
            health = probe(config['public_health_url'])                 # network I/O outside the lock
            with lock:
                witness.observe(health, time.monotonic())
                state = (witness.public_node, witness.failures > 0, witness.public_down())
                failures = witness.failures
            if state != last:
                last = state
                log('public path: ' + ('DOWN' if state[2] else 'failing' if state[1] else 'up')
                    + ' (node ' + str(state[0]) + ', failures ' + str(failures) + ')')

    pacer = LinkPacer()

    def link_loop(endpoint):
        link, answer, early = NodeLink(endpoint, key), None, False
        pacer.register(endpoint)
        while True:
            node, started = None, time.monotonic()                    # the cycle counts from the exchange's start
            pacer.started(endpoint, started)
            try:
                with lock:
                    report = witness.report(time.monotonic())
                sent = status_clock()
                reply = link.exchange({'report': report, 'answer': answer})
                intent = reply.get('intent')
                with lock:
                    node = intent.get('node') if isinstance(intent, dict) else None
                    fresh = False
                    if isinstance(intent, dict) and reply.get('status') is not None:
                        received = status_clock()
                        fresh = witness.record_status(reply['status'], node, received, received - sent)
                    if reply.get('probe_now') is True:
                        witness.next_probe = min(witness.next_probe, time.monotonic())
                        wake.set()
                    answer = witness.handle(intent, time.monotonic()) if intent else None
                pacer.exchanged(endpoint, node, started, early)
                if fresh:
                    pacer.new_status_from(node, time.monotonic())              # carry it to the other node now
            except Exception as error:                                  # the node is unreachable: retry next cycle
                answer = None
                pacer.exchanged(endpoint, None, started, early)
                log('exchange failed with ' + endpoint + ': ' + type(error).__name__)
            early = pacer.wait(endpoint)

    threads = [threading.Thread(target=probe_loop, daemon=True)]
    threads += [threading.Thread(target=link_loop, args=(endpoint,), daemon=True) for endpoint in endpoints]
    for thread in threads:
        thread.start()
    while all(thread.is_alive() for thread in threads):
        time.sleep(5)
    sys.exit('a witness thread stopped unexpectedly')                  # let the supervisor restart the witness


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default='/etc/lexwitness/witness.json')
    run(parser.parse_args().config)
