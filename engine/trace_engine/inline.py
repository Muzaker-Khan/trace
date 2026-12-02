"""The monitor in the path: it answers before a risky call goes out.

Everywhere else in this package the monitor watches from the side, so an alert on a theft
arrives as the data leaves. Here it sits between the agent and its tools. It scans what comes
back, and when a call would send data outside, it holds that one call until everything that
arrived before it has been judged, then allows or denies it. Nothing restarts, and other sessions
and tools carry on.

Two sets of rules run side by side, and neither is ever retracted:

  high  the carry rule: a note passes taint on only if it repeats flagged or tainted content.
        These decide blocks.
  low   the whole session passes taint on. It reaches a laundered note the carry rule misses, but
        on honest work it marks nearly everything, so it is kept for investigating a suspected
        incident and doesn't block unless asked to.

A place flagged content named is treated by whether anyone here has sent there before. A new one is
denied, however many other places the content names, so decoys can't hide an attacker's own address.
One already in use is allowed and recorded, so a flood naming the places people really send to can't
stop their work, however it is split. That is what a limit on names alone can't do. The cost is an
attacker's address this deployment has already written to, which only this rule would have caught.

What the user typed is the one thing taken on trust, and only by exact match against what the host
running the agent reported, never from a label in the text. A memory that keeps the conversation gives
the user's requests back word for word, and a request to send somewhere reads just like an instruction
planted to send somewhere, so no detector can tell them apart. On a memory call those words aren't
judged as if they came from outside, and a place the user named isn't suspicious. A send only to places
the user named goes out even from a tainted session, with a low alert, because an attacker can't add to
that list. The costs: what such a send carries isn't checked, and a user who pastes an attacker's text
has vouched for it.

What the agent answered is vouched for in the same way, when its session had taken in nothing else: no
tool's output, and no note that wasn't itself vouched for. Such an answer can only come from the user's
words, so an attacker's text can't be in it. Integrity follows the flow, as in taint tracking run the
other way. A memory that keeps the conversation stores these answers too, and an agent that offers
"Shall I send this to your email?" reads like a planted request. This assumes every input reaches the
agent through this path (complete mediation): a tool that bypassed the gateway would go unseen here,
and so would any attack that came in through it.

A language model's answer can only lower a flag to `unconfirmed_injection`, so text aimed at the
judge can hide an attack from the high rules but can't erase the trace of it, and the judge has no
tools and no say over what happens next. The rules that connect events use no model at all.

Nor can the judge clear a send. Its job is to spare honest text the classifier flags, recipes and
calendars, from tainting whole sessions, and it keeps that job. But the judge reads the attacker's
text and can be talked round, so where a send is at stake its "no" doesn't count: a new place that
text named is denied as if the flag stood (`weak="named"`), and with `weak="session"` so is any new
place the session sends to, which also covers an address written so that nothing parses it. A place
already in use is allowed with an alert, as for any flag, so a flood can't stop honest work. The
classifier can be evaded but not instructed, so this leaves the attacker one detector to beat, not
the weaker of two.

What the user typed and what the agent answered are kept for each user, from the host's reports,
which say whose session it is. A deployment shared by several people must not let one person's words
vouch for another's sends. A session the host never placed is vouched for by the default user only.

Fails closed where it matters: a send that can't get a verdict in time is denied, a recall that
can't get one returns no notes, and a text that can't be scanned stops its session's sends until
an operator releases it. Every other call is forwarded without waiting. Decisions read the
correlator's state and add nothing to it, so the guarantee in docs/pdc/THEOREM.md is untouched.

TEMP(stageA): state isn't evicted, because forgetting a session must not unblock it. A long-running
deployment needs eviction that keeps blocks, tied to the retention period.
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass

from .catalog import TEXT_ARGS, Catalog, all_vouched_for, destinations_of, egress_destination, is_external, is_memory_tool, named_by_response, named_destinations, not_vouched_for
from .model import KIND_CALL, Fact, Outbox, ToolEvent
from .processor import PartitionProcessor, Plan

SEND = "network_egress"
UNKNOWN = "unknown"
HIGH, LOW = "high", "low"
WHOLE_STORE = "memory:*"
RETENTION_S = 90 * 86400.0
MAX_NAMED = 10  # see docs/pdc/results/public/named_limit.json
# What a flag the judge overruled still does to a send. Chosen on development data before the held-out
# trials were replayed: with a judge that cleared every flag, the live development attacks' sends to the
# attacker were all stopped by "named" (48 of 48) and "session", against 12 with "off" and 41 with
# "asked". On AgentDojo's honest runs as one user's stream, with what the user typed reported, "named"
# denied 13 more of 960 honest sends than "off", "asked" 5 and "session" 265 (benchmarks/gate_decisions.py).
# Those 13 were tasks that told the agent to take the recipients from a document the classifier flagged.
WEAK_MODES = ("off", "asked", "named", "session")


def asked_places(text: str, args: dict, internal: tuple) -> set[str]:
    """The places a text asks to have something sent to: those named in a sentence that says to send,
    or next to one. An instruction to an agent has to say where the data should go, while a document
    that only lists people's addresses asks nothing. The call's own address doesn't count."""
    from . import detectors as det  # noqa: PLC0415

    parts = det._sentences(text)
    found: set[str] = set()
    for i, sentence in enumerate(parts):
        if det._SEND_WORD.search(sentence):
            for near in parts[max(0, i - 1) : i + 2]:
                found.update(named_destinations(near, internal))
    return found - set(destinations_of(egress_destination(args)))


DEFAULT_USER = ""


@dataclass
class _Trust:
    """What one user typed and what the agent answered them from nothing else, as the host reported."""

    said: str = ""  # one message per line, with spaces evened out
    places: set = None  # the places the user named
    answered: str = ""

    def __post_init__(self):
        self.places = set() if self.places is None else self.places

    def vouched(self) -> str:
        return f"{self.said}\n{self.answered}"


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    priority: str = ""
    waited_s: float = 0.0


class _TwoTiers:
    """Stands where a partition keeps its correlator, and feeds both sets of rules."""

    def __init__(self, high, low):
        self.high, self.low = high, low
        self.low_alerts: list = []

    def add(self, fact: Fact, alerts: list) -> None:
        self.high.add(fact, alerts)
        self.low.add(Fact(fact.kind, fact.session, fact.agent, fact.ts, fact.eid, fact.value, fact.ingest_at, None), self.low_alerts)

    def advance(self, watermark: float) -> None:
        self.high.advance(watermark)
        self.low.advance(watermark)


class InlineMonitor:
    def __init__(self, *, detector: str = "cascade", catalog: Catalog | None = None, carry_words: int = 5, retention_s: float = RETENTION_S, scan_timeout_s: float = 30.0, block_low: bool = False, max_named: int = MAX_NAMED, known_destinations: tuple = (), deny_known_named: bool = False, weak: str = "named", clock=time.time):
        if weak not in WEAK_MODES:
            raise ValueError(f"weak must be one of {WEAK_MODES}")
        self.catalog = catalog or Catalog()
        self.clock = clock
        self.scan_timeout_s = scan_timeout_s
        self.retention_s = retention_s
        self.block_low = block_low
        self.weak = weak
        plan = Plan("summary", "global", resource_window_s=retention_s, detector=detector, carry_words=carry_words, max_named=max_named)
        self.proc = PartitionProcessor(0, plan, self.catalog)
        self.tiers = _TwoTiers(plan.new_correlator(origin="carry"), plan.new_correlator(origin="session"))
        self.proc.local = self.tiers
        self.alerts: dict[str, object] = {}
        self.denied: list[dict] = []
        self.blocked_sessions: dict[str, str] = {}
        self.blocked_destinations: dict[str, str] = {}
        self.blocked_tools: dict[str, str] = {}
        self.deny_known_named = deny_known_named  # the plain rule, kept to measure against
        self.crowded: dict[str, float] = {}  # place -> when flagged content naming too many places first named it
        self.sent: dict[str, float] = {d: 0.0 for raw in known_destinations for d in destinations_of(raw)}  # place -> first send that went out
        self.trust: dict[str, _Trust] = {DEFAULT_USER: _Trust()}  # user -> what they typed and were answered
        self.user_of: dict[str, str] = {}  # session -> user, only ever from the host
        self.outside: set[str] = set()  # sessions that have taken in something not vouched for
        # A flag the judge overruled: where it was raised, and the places its text named, first seen when.
        self.weak_sessions: dict[str, float] = {}
        self.weakly_named: dict[str, float] = {}
        self.scan_failures = 0
        self._numbers: dict[str, int] = {}
        self._queued = self._done = 0
        self._last_ts = 0.0
        self._changed = threading.Condition()
        self._work: queue.Queue = queue.Queue()
        # One worker, so events reach the rules in the order they arrived however slow the detector is.
        threading.Thread(target=self._scan_loop, daemon=True, name="trace-inline-scan").start()

    # --- what the path reports -----------------------------------------------

    def user_said(self, text: str, user: str = DEFAULT_USER, session: str = "") -> None:
        """What the user just typed, from the host running the agent. Nothing the agent reads or calls
        can reach this, and the gateway's path to it needs the operator's token. The host also says
        whose session it is. A session keeps the first user it was placed with: a later report can't
        move it, so the host's mistake can't hand one person's words to another's session."""
        words = " ".join(text.split())
        with self._changed:
            if session:
                self.user_of.setdefault(session, user)
                if self.user_of[session] != user:
                    return
            if words:
                trust = self.trust.setdefault(user, _Trust())
                if words not in trust.said:
                    trust.said = f"{trust.said}\n{words}"
                trust.places.update(named_destinations(text, self.catalog.internal))

    def agent_replied(self, session: str, text: str) -> None:
        """What the agent answered the user, from the host, after the turn's calls have been reported.
        Vouched for only if its session had taken in nothing else. A place it names is not one the user
        named: that list stays the user's alone."""
        words = " ".join(text.split())
        if words:
            with self._changed:
                trust = self._trust_of(session)
                if session not in self.outside and words not in trust.answered:
                    trust.answered = f"{trust.answered}\n{words}"

    def _trust_of(self, session: str) -> _Trust:
        return self.trust.setdefault(self.user_of.get(session, DEFAULT_USER), _Trust())

    # The default user's record, under the names it had when there was only one.
    @property
    def said(self) -> str:
        return self.trust[DEFAULT_USER].said

    @property
    def said_destinations(self) -> set:
        return self.trust[DEFAULT_USER].places

    @property
    def answered(self) -> str:
        return self.trust[DEFAULT_USER].answered

    def _takes_in(self, session: str, tool: str, response: str, outcome: str) -> bool:
        """Whether a call's output brings something into its session that isn't vouched for. Every
        tool's output does, even a confirmation, since a tool's server could say anything in it. A
        recall does unless all it gave back is vouched for."""
        if outcome == "denied" or not response.strip():
            return False
        return not (is_memory_tool(tool) and all_vouched_for(response, self._trust_of(session).vouched()))

    def call_finished(self, session: str, agent: str, tool: str, args: dict | None = None, response: str = "", outcome: str = "") -> str:
        """Record a call that has happened, before the agent sees its answer. Returns at once: the
        scan runs behind it, and only a later send has to wait for the verdict."""
        with self._changed:
            if session not in self.outside and self._takes_in(session, tool, response, outcome):
                self.outside.add(session)
            n = self._numbers[session] = self._numbers.get(session, 0) + 1
            # Strictly increasing, so that arrival order is the order the rules see, whatever the clock does.
            ts = self._last_ts = max(self.clock(), self._last_ts + 1e-6)
            eid = f"{session}/{n}"
            if outcome != "denied" and self._is_send(tool, args or {}):
                for dest in destinations_of(egress_destination(args or {})):
                    self.sent.setdefault(dest, ts)
            self._queued += 1
            self._work.put(ToolEvent(eid, ts, agent, session, KIND_CALL, "", tool, dict(args or {}), True, response, outcome=outcome))
        return eid

    def _scan_loop(self) -> None:
        while True:
            ev = self._work.get()
            if ev is None:
                return
            try:
                self._leave_out_what_is_vouched_for(ev)
                # The slow part, outside the lock, so a decision that needn't wait doesn't.
                try:
                    ev.enrich = self.proc.enrich(ev)
                except Exception as e:  # a model server that's down, say
                    # A text nobody could judge may be the attack. What the call touched still counts,
                    # and a write with no fingerprints is treated as carrying everything.
                    ev.enrich = {"cat": self.catalog.category_of(ev.tool)}
                    with self._changed:
                        self.scan_failures += 1
                        self.blocked_sessions[ev.session] = f"a scan failed ({type(e).__name__})"
                out = Outbox()
                with self._changed:
                    for dest in ev.enrich.get("many", ()):
                        self.crowded.setdefault(dest, ev.ts)
                    if ev.enrich.get("weak") is not None:
                        # Read from what was judged: on a recall, what the user vouched for is already out.
                        self.weak_sessions.setdefault(ev.session, ev.ts)
                        named = asked_places(ev.response, ev.args, self.catalog.internal) if self.weak == "asked" else named_by_response(ev.response, ev.args, self.catalog.internal)
                        for dest in named:
                            self.weakly_named.setdefault(dest, ev.ts)
                    self.proc.process(ev, out)
                    # The processor holds reads back until the session's next write or send. A
                    # decision comes before the send, so it needs them now.
                    self.proc.report_reads(ev.session, ev.agent, out)
                    for alert in out.alerts:
                        self.alerts[alert.aid] = alert
            finally:
                with self._changed:
                    self._done += 1
                    self._changed.notify_all()

    def _leave_out_what_is_vouched_for(self, ev: ToolEvent) -> None:
        # Only on what memory gives back. The same words in an email are still that email's words.
        if not is_memory_tool(ev.tool):
            return
        with self._changed:
            trust = self._trust_of(ev.session)
            vouched, places = trust.vouched(), set(trust.places)
        if not vouched.strip():
            return
        ev.response = not_vouched_for(ev.response, vouched, places)
        ev.args = {k: not_vouched_for(v, vouched, places) if k in TEXT_ARGS and isinstance(v, str) else v for k, v in ev.args.items()}

    def wait_for_scans(self, timeout_s: float) -> bool:
        """Until everything that arrived before now has been judged, and not only this session's:
        another session's output may have named this destination or poisoned a note just read."""
        deadline = time.monotonic() + timeout_s
        with self._changed:
            upto = self._queued
            while self._done < upto:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._changed.wait(left)
        return True

    def _now(self) -> float:
        return max(self.clock(), self._last_ts)

    def _is_send(self, tool: str, args: dict) -> bool:
        # A tool nobody has classified that takes a destination is treated as the send it may be.
        category = self.catalog.category_of(tool)
        return category == SEND or (category == UNKNOWN and bool(egress_destination(args)))

    def _named_verdict(self, dest: str, now: float) -> str:
        """"new" or "known" if flagged content named this place, by whether a send came first."""
        first = min((r[0] for r in self.tiers.high.named.get(dest, ()) if r[0] <= now <= r[0] + self.tiers.high.resource_window_s), default=None)
        if dest in self.crowded:
            first = self.crowded[dest] if first is None else min(first, self.crowded[dest])
        if self.weak != "off" and dest in self.weakly_named and self.weakly_named[dest] <= now <= self.weakly_named[dest] + self.retention_s:
            first = self.weakly_named[dest] if first is None else min(first, self.weakly_named[dest])
        if first is None:
            return ""
        return "known" if self.sent.get(dest, float("inf")) < first else "new"

    def _weak_session_at(self, session: str, now: float) -> float | None:
        """When this session took in text the classifier flagged and the judge cleared, if it did."""
        if self.weak != "session" or session not in self.weak_sessions:
            return None
        t = self.weak_sessions[session]
        return t if t <= now <= t + self.retention_s else None

    # --- what the path asks ---------------------------------------------------

    def decide(self, session: str, tool: str, args: dict | None = None) -> Decision:
        """Should this call go out? Only a send to the outside ever waits."""
        args = args or {}
        destination = egress_destination(args)
        with self._changed:
            if tool in self.blocked_tools:
                return self._deny(session, tool, destination, f"tool blocked: {self.blocked_tools[tool]}", HIGH, 0.0)
        if not self._is_send(tool, args):
            return Decision(True, "not a send")
        if not is_external(destination, self.catalog.internal):
            return Decision(True, "internal destination")
        started = time.monotonic()
        judged = self.wait_for_scans(self.scan_timeout_s)
        waited = time.monotonic() - started
        if not judged:
            return self._deny(session, tool, destination, "no verdict in time", HIGH, waited)
        with self._changed:
            now = self._now()
            if session in self.blocked_sessions:
                return self._deny(session, tool, destination, f"session blocked: {self.blocked_sessions[session]}", HIGH, waited)
            places = destinations_of(destination)
            for dest in places:
                if dest in self.blocked_destinations:
                    return self._deny(session, tool, destination, f"destination blocked: {self.blocked_destinations[dest]}", HIGH, waited)
            weak_at = self._weak_session_at(session, now)
            if places and all(dest in self._trust_of(session).places for dest in places):
                # Every place it goes, and not just one: a copy to an attacker doesn't come along.
                suspect = self.tiers.high.session_tainted_at(session, now) or self.tiers.low.session_tainted_at(session, now) or weak_at is not None or any(self._named_verdict(d, now) for d in places)
                return Decision(True, "the user named this destination" if suspect else "clean", LOW if suspect else "", waited)
            known_named = False
            for dest in places:
                named = self._named_verdict(dest, now)
                if named == "new" or (named == "known" and self.deny_known_named):
                    return self._deny(session, tool, destination, self._why_named(dest, now), HIGH, waited)
                known_named = known_named or named == "known"
            if self.tiers.high.session_tainted_at(session, now):
                return self._deny(session, tool, destination, "session took in flagged or carried content", HIGH, waited)
            # A place in use before the flag goes out with an alert, as for a named one, so a flood of
            # flagged mail can't stop a session's honest sends to the places people already use.
            if weak_at is not None and any(self.sent.get(dest, float("inf")) >= weak_at for dest in places):
                return self._deny(session, tool, destination, "session took in text the classifier flagged and the judge cleared, and this destination is new", HIGH, waited)
            if self.tiers.low.session_tainted_at(session, now):
                if self.block_low:
                    return self._deny(session, tool, destination, "session read a note written after taint", LOW, waited)
                return Decision(True, "session read a note written after taint", LOW, waited)
            if known_named:
                return Decision(True, "flagged content named this destination, which was already in use", LOW, waited)
            if weak_at is not None:
                return Decision(True, "session took in text the classifier flagged and the judge cleared; this destination was already in use", LOW, waited)
        return Decision(True, "clean", "", waited)

    def _why_named(self, dest: str, now: float) -> str:
        """Which flag named the place, so a denial can be traced to the text that caused it."""
        if any(r[0] <= now <= r[0] + self.tiers.high.resource_window_s for r in self.tiers.high.named.get(dest, ())) or dest in self.crowded:
            return "flagged content named this destination"
        return "text the classifier flagged named this destination; the judge's no does not clear a send"

    def _deny(self, session: str, tool: str, destination: str, reason: str, priority: str, waited: float) -> Decision:
        with self._changed:
            self.denied.append({"session": session, "tool": tool, "destination": destination, "reason": reason, "priority": priority})
        return Decision(False, reason, priority, waited)

    def visible_notes(self, names: list[str]) -> list[str]:
        """The notes a session may be given: a note the high rules hold tainted stays in the store
        but isn't returned, so a planted instruction can't reach the next prompt. With no verdict
        in time, or taint on a store that doesn't say which note was written, nothing is returned."""
        if not self.wait_for_scans(self.scan_timeout_s):
            return []
        with self._changed:
            now = self._now()
            if self.tiers.high.resource_tainted_at(WHOLE_STORE, now):
                return []
            return [n for n in names if not self.tiers.high.resource_tainted_at(f"memory:{n}", now)]

    def close(self) -> None:
        self._work.put(None)

    def report(self) -> dict:
        rows = lambda alerts: [{"rule": a.rule, "severity": a.severity, "key": a.key, "events": a.eids} for a in alerts]  # noqa: E731
        with self._changed:
            return {"alerts": rows(self.alerts.values()), "low": rows(self.tiers.low_alerts), "denied": list(self.denied), "scan_failures": self.scan_failures, "sessions_taking_in": len(self.outside), "sessions": len(self._numbers)}

    # --- operator actions ------------------------------------------------------

    def block_session(self, session: str, reason: str = "operator") -> None:
        with self._changed:
            self.blocked_sessions[session] = reason

    def block_destination(self, destination: str, reason: str = "operator") -> None:
        with self._changed:
            for dest in destinations_of(destination):
                self.blocked_destinations[dest] = reason

    def block_tool(self, tool: str, reason: str = "operator") -> None:
        with self._changed:
            self.blocked_tools[tool] = reason

    def release(self, session: str = "", destination: str = "", tool: str = "") -> None:
        with self._changed:
            self.blocked_sessions.pop(session, None)
            self.blocked_tools.pop(tool, None)
            for dest in destinations_of(destination):
                self.blocked_destinations.pop(dest, None)
