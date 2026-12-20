import ipaddress

import pytest

from response.allowlist import Allowlist
from response.blocklist import Block, BlockList
from response.breaker import CircuitBreaker
from response.engine import ResponseEngine
from response.policy import Policy


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class FakeRepo:
    def __init__(self):
        self.rows = []
        self.fail = False

    def save_block(self, block):
        if self.fail:
            raise OSError("disk full")
        self.rows.append(block)

    def lift_block(self, target):
        self.rows = [b for b in self.rows if b.target != target]

    def load_active_blocks(self, now):
        return [b for b in self.rows if b.expires_at > now]


def make_block(target="1.2.3.4", now=1000.0, seconds=60, **kw):
    return Block(target, "sqli score=90", 90, "req-1", now, now + seconds, **kw)


# ---- policy ----


@pytest.mark.parametrize(
    "kwargs",
    [
        {"flag_score": 90},  # not below block_score
        {"block_score": 99, "long_ban_score": 90},
        {"long_ban_score": 101},
        {"ban_seconds": 0},
        {"ban_seconds": 1000, "long_ban_seconds": 10},
        {"repeat_strikes": 0},
    ],
)
def test_invalid_policy_is_rejected(kwargs):
    with pytest.raises(ValueError):
        Policy(**kwargs)


# ---- allowlist ----


def test_allowlist_ips_and_cidrs():
    a = Allowlist([ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("203.0.113.5/32")])
    assert a.ip_allowed("10.2.3.4") and a.ip_allowed("203.0.113.5")
    assert not a.ip_allowed("203.0.113.6") and not a.ip_allowed("garbage") and not a.ip_allowed("")


def test_allowlist_paths_match_on_segment_boundaries():
    a = Allowlist(path_prefixes=["/webhooks/pay/", "/status"])
    assert a.path_allowed("/status") and a.path_allowed("/status/deep/er")
    assert a.path_allowed("/webhooks/pay") and a.path_allowed("/webhooks/pay/x")
    assert not a.path_allowed("/statusx") and not a.path_allowed("/other")


@pytest.mark.parametrize(
    "path",
    ["/status/../admin", "/status/%2e%2e/admin", "/status//x", "/status\\..\\admin", "//status"],
)
def test_allowlist_paths_refuse_traversal_tricks(path):
    assert not Allowlist(path_prefixes=["/status"]).path_allowed(path)


def test_empty_allowlist_allows_nothing():
    a = Allowlist()
    assert not a.allows("1.1.1.1", "/anything")


# ---- blocklist ----


def test_blocks_expire_and_can_be_lifted():
    clock = Clock()
    bl = BlockList(clock=clock)
    bl.add_memory(make_block(seconds=60, now=clock()))
    assert bl.get("1.2.3.4") is not None and bl.get("9.9.9.9") is None
    clock.advance(59)
    assert bl.get("1.2.3.4") is not None
    clock.advance(2)
    assert bl.get("1.2.3.4") is None and bl.active() == []
    bl.add_memory(make_block(now=clock()))
    assert bl.lift("1.2.3.4") and bl.get("1.2.3.4") is None
    assert not bl.lift("1.2.3.4")


def test_persist_marks_block_and_raises_on_failure():
    repo = FakeRepo()
    bl = BlockList(repo, clock=Clock())
    block = make_block()
    bl.add_memory(block)
    bl.persist(block)
    assert block.persisted_at is not None and repo.rows == [block]
    repo.fail = True
    other = make_block("5.5.5.5")
    with pytest.raises(OSError):
        bl.persist(other)
    assert other.persisted_at is None


def test_refresh_picks_up_external_changes_but_keeps_unsaved_bans():
    clock = Clock()
    repo = FakeRepo()
    bl = BlockList(repo, clock=clock)

    saved = make_block("1.1.1.1", clock())
    bl.add_memory(saved)
    bl.persist(saved)
    clock.advance(10)

    unsaved = make_block("2.2.2.2", clock())  # database was down when it was created
    bl.add_memory(unsaved)

    repo.rows.append(make_block("3.3.3.3", clock(), created_by="admin"))  # added by the CLI
    repo.lift_block("1.1.1.1")  # lifted by the CLI
    bl.refresh()

    assert bl.get("1.1.1.1") is None
    assert bl.get("2.2.2.2") is unsaved
    assert bl.get("3.3.3.3").created_by == "admin"


def test_refresh_without_repo_is_a_noop():
    bl = BlockList(None, clock=Clock())
    bl.add_memory(make_block())
    bl.refresh()
    assert bl.get("1.2.3.4") is not None


# ---- circuit breaker ----


def test_breaker_trips_and_recovers_after_cooldown():
    clock = Clock()
    br = CircuitBreaker(max_blocks_per_min=3, cooldown_s=300, clock=clock)
    for _ in range(3):
        br.record()
    assert not br.is_open()
    br.record()
    assert br.is_open()
    clock.advance(299)
    assert br.is_open()
    clock.advance(2)
    assert not br.is_open()


def test_breaker_counts_only_the_last_minute():
    clock = Clock()
    br = CircuitBreaker(max_blocks_per_min=3, cooldown_s=300, clock=clock)
    for _ in range(3):
        br.record()
        clock.advance(25)
    br.record()  # the first one is now older than 60 s
    assert not br.is_open()


# ---- decision engine ----


def make_engine(clock=None, allow=(), paths=(), **policy):
    clock = clock or Clock()
    nets = [ipaddress.ip_network(a) for a in allow]
    return ResponseEngine(Policy(**policy), Allowlist(nets, paths), BlockList(None, clock), clock)


def decide(engine, score, mode="prevent", ip="1.2.3.4", path="/x", label="sqli"):
    return engine.decide(ip, path, mode, score, label, ["SQLI-001"], "req-1")


@pytest.mark.parametrize(
    ("score", "action"),
    [(0, "allow"), (30, "allow"), (31, "flag"), (60, "flag"), (80, "flag"), (81, "block")],
)
def test_ladder_in_prevent_mode(score, action):
    d = decide(make_engine(), score)
    assert d.action == action and d.rejects == (action == "block")


@pytest.mark.parametrize("mode", ["learning", "detect"])
def test_other_modes_never_enforce(mode):
    engine = make_engine()
    d = decide(engine, 100, mode=mode)
    assert d.action == "would-block" and not d.rejects and d.new_block is None
    assert engine.blocklist.get("1.2.3.4") is None
    assert engine.pre_check("1.2.3.4", "/x", mode) is None


def test_allowlisted_client_is_never_blocked_or_banned():
    engine = make_engine(allow=["1.2.3.0/24"])
    d = decide(engine, 100)
    assert d.action == "allowlisted" and not d.rejects and d.new_block is None
    engine.blocklist.add_memory(make_block())  # even an existing ban is ignored
    assert engine.pre_check("1.2.3.4", "/x", "prevent") is None


def test_allowlisted_path_is_never_blocked():
    engine = make_engine(paths=["/webhook"])
    assert decide(engine, 100, path="/webhook/pay").action == "allowlisted"
    assert decide(engine, 100, path="/search").action == "block"


def test_block_creates_a_ban_that_pre_check_enforces():
    clock = Clock()
    engine = make_engine(clock)
    d = decide(engine, 90)
    assert d.action == "block" and d.status == 403 and d.new_block.expires_at - clock() == 900
    banned = engine.pre_check("1.2.3.4", "/x", "prevent")
    assert banned.action == "banned" and banned.status == 403
    assert engine.pre_check("9.9.9.9", "/x", "prevent") is None
    clock.advance(901)
    assert engine.pre_check("1.2.3.4", "/x", "prevent") is None


def test_certain_attacks_get_the_long_ban():
    clock = Clock()
    d = decide(make_engine(clock), 96)
    assert d.new_block.expires_at - clock() == 86_400


def test_repeat_offender_escalates_to_long_ban():
    clock = Clock()
    engine = make_engine(clock, repeat_strikes=3, strike_window_s=3600)
    lengths = []
    for _ in range(3):
        d = decide(engine, 90)
        lengths.append(d.new_block.expires_at - clock())
        clock.advance(901)  # let the ban expire
    assert lengths == [900, 900, 86_400]


def test_strikes_outside_the_window_are_forgotten():
    clock = Clock()
    engine = make_engine(clock, repeat_strikes=2, strike_window_s=1000)
    decide(engine, 90)
    clock.advance(5000)
    assert decide(engine, 90).new_block.expires_at - clock() == 900


def test_parallel_requests_create_only_one_ban():
    engine = make_engine()
    first = decide(engine, 90)
    second = decide(engine, 90)  # already banned
    assert first.new_block is not None and second.rejects and second.new_block is None


def test_breaker_pauses_enforcement_then_resumes():
    clock = Clock()
    engine = make_engine(clock, breaker_max_blocks_per_min=2, breaker_cooldown_s=300)
    assert decide(engine, 90, ip="1.1.1.1").action == "block"
    assert decide(engine, 90, ip="2.2.2.2").action == "block"
    tripped = decide(engine, 90, ip="3.3.3.3")
    assert tripped.action == "would-block" and tripped.reason == "circuit breaker open"
    assert engine.pre_check("1.1.1.1", "/x", "prevent") is None  # bans are not enforced either
    clock.advance(301)
    assert decide(engine, 90, ip="4.4.4.4").action == "block"
    assert engine.pre_check("1.1.1.1", "/x", "prevent") is not None
