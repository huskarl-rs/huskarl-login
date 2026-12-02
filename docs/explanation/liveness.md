# Server-side liveness (idle timeout)

For backend requirements and builder wiring, follow
[Add idle-timeout tracking](crate::_docs::how_to::liveness).

Idle timeout is enforced **server-side**, not from a timestamp carried on the
session. A [`StoreBackedSessionStore`](crate::StoreBackedSessionStore) with a
[`LivenessStore`](crate::LivenessStore) attached (via
[`with_liveness`](crate::StoreBackedSessionStore::with_liveness)) keeps a
`last_active` timestamp per session key; on each request the engine reads it,
compares against [`idle_timeout`](crate::LivenessConfig), and tears the session
down on an [`Expired`](crate::LivenessVerdict) verdict.

Login initializes `last_active` when the session record is created, so the idle
clock starts at login rather than at the first request after the callback. Like
later activity writes, this initial touch is best-effort: a failure leaves the
session's absolute lifetime bound as the fail-open cap.

Cookie sessions and store-backed sessions without a
[`LivenessStore`](crate::LivenessStore) report
[`Untracked`](crate::LivenessVerdict). Because there is no `last_active`
timestamp to evaluate, the engine does not enforce an idle timeout. Without a
liveness store, abandoned external-store records (including any stored upstream
refresh tokens) remain in storage until
[`LoginConfig::max_lifetime`](crate::LoginConfig::max_lifetime). If you use a
long `max_lifetime` and want idle sessions to expire earlier, attach a
`LivenessStore`. By default, `LivenessConfig::default()` sets
[`idle_timeout`](crate::LivenessConfig::idle_timeout) to 30 days
([`DEFAULT_IDLE_TIMEOUT`](crate::DEFAULT_IDLE_TIMEOUT)).

## Fail open

A liveness read failure never expires a session: the verdict degrades to
[`Active`](crate::LivenessVerdict) and idle enforcement falls back to the
absolute session-lifetime bound until the store recovers. An outage of the liveness backend must
not log every user out.

## Hot/cold write split

Reading liveness happens on every request. Login contributes one initial write;
subsequent activity writes are:

- **throttled** — coalesced to one write per
  [`touch_min_interval`](crate::LivenessConfig), so steady traffic is a trickle
  of writes rather than one per request, and the throttle is shared across
  replicas because it compares against the persisted `last_active`. Because
  `last_active` advances at most once per interval, the interval must stay
  below `idle_timeout` or continuously-active sessions would idle out; the
  [`LivenessConfig`](crate::LivenessConfig) builder enforces this, and by
  default derives the interval as a quarter of `idle_timeout` (capped at one
  hour);
- **conditional** — skipped when [`ActivityPolicy`](crate::ActivityPolicy)
  classifies the request as non-activity. For example, `NavigationsOnly`
  excludes background polling, while the default `FirstParty` includes
  same-origin polling. Non-activity requests do not advance `last_active`;
- **best-effort and monotonic** — a failed write just delays the next advance;
  it never fails the request.

## Entry TTLs and fail-open

The driver passes the session's effective absolute deadline
(`min(session.expire_at(), created_at + max_lifetime)`) to
[`LivenessStore::touch`](crate::LivenessStore::touch) rather than a sliding
idle TTL. This matches the backing session record's retention TTL. Because a
missing liveness entry reads as active, an entry that expires before its record
resurrects an idle session. Matching the record's absolute deadline keeps the
liveness entry alive for the full lifetime of the record, and lets active
login-only sessions remain valid without rewriting the backing record on every
request.
