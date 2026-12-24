//! Realtime channel, same protocol as the Python runtime: a server-sent
//! events stream (`GET /realtime/stream`) carries everything the server
//! pushes, and each client action is a `POST /api/realtime/command` whose
//! answer arrives on that stream.
//!
//! EventSource cannot send headers, so the stream authenticates with a
//! single-use ticket (`POST /api/ws/ticket`): bound to the client's address
//! and valid for 15 seconds.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use wsbuilder::crypto::random_bytes;
use wsbuilder::{obj, Json};

use crate::store::utc_now;

pub const TICKET_TTL: Duration = Duration::from_secs(15);
pub const HEARTBEAT: Duration = Duration::from_secs(15);
/// Events a client may fall behind by before it is dropped.
pub const QUEUE_LIMIT: usize = 1000;
/// RFC 6455 "try again later": dropped for not keeping up.
pub const SLOW_CONSUMER_CLOSE_CODE: u16 = 1013;
pub const GOING_AWAY_CLOSE_CODE: u16 = 1001;
/// Undelivered events past which a periodic snapshot is skipped: the next
/// one replaces it anyway, so a slow reader is not buried in stale frames.
pub const SNAPSHOT_BACKLOG: usize = 4;
/// How often the pusher looks for due subscriptions.
pub const PUSH_TICK: Duration = Duration::from_millis(500);

/// A periodic feed on one session (Python `hub.subscribe_snapshot`).
#[derive(Clone, Debug)]
pub struct Subscription {
    pub feed: String,
    pub params: Json,
    pub interval: Duration,
    /// `subscribe_protocol_snapshot` on the main channel: delivered as
    /// `protocol_snapshot`, not the `feed_data` envelope.
    pub legacy: bool,
}

struct Scheduled {
    subscription: Subscription,
    due: Instant,
}

/// URL-safe random token (Python `secrets.token_urlsafe(24)`).
pub fn random_token() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut bytes = [0u8; 32];
    random_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b & 63) as usize] as char)
        .collect()
}

enum Event {
    Data(String),
    Close(u16, String),
}

struct Queue {
    events: VecDeque<Event>,
    closed: bool,
    close_code: u16,
}

/// One SSE client.
pub struct Session {
    pub id: String,
    pub client: IpAddr,
    queue: Mutex<Queue>,
    ready: Condvar,
    subscription: Mutex<Option<Scheduled>>,
    /// A `?feed=` stream: it carries its feed only, not the broadcasts.
    feed_only: AtomicBool,
}

impl Session {
    fn new(client: IpAddr) -> Session {
        Session {
            id: random_token(),
            client,
            queue: Mutex::new(Queue {
                events: VecDeque::new(),
                closed: false,
                close_code: 1000,
            }),
            ready: Condvar::new(),
            subscription: Mutex::new(None),
            feed_only: AtomicBool::new(false),
        }
    }

    pub fn set_feed_only(&self) {
        self.feed_only.store(true, Ordering::SeqCst);
    }

    pub fn is_feed_only(&self) -> bool {
        self.feed_only.load(Ordering::SeqCst)
    }

    /// Replaces any previous subscription; the first delivery is due now.
    pub fn subscribe(&self, subscription: Subscription) {
        *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = Some(Scheduled {
            subscription,
            due: Instant::now(),
        });
    }

    pub fn unsubscribe(&self) {
        *self.subscription.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// The subscription if due at `now`, advancing its next due time.
    fn take_due(&self, now: Instant) -> Option<Subscription> {
        let mut slot = self.subscription.lock().unwrap_or_else(|e| e.into_inner());
        let scheduled = slot.as_mut()?;
        if scheduled.due > now {
            return None;
        }
        scheduled.due = now + scheduled.subscription.interval;
        Some(scheduled.subscription.clone())
    }

    /// Events queued and not yet read by the client.
    pub fn pending(&self) -> usize {
        self.lock().events.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Queues one message; `false` once the session is closed. A client
    /// that stops reading is closed as a slow consumer.
    pub fn send_text(&self, text: String) -> bool {
        let mut q = self.lock();
        if q.closed {
            return false;
        }
        if q.events.len() >= QUEUE_LIMIT {
            Self::close_locked(&mut q, SLOW_CONSUMER_CLOSE_CODE, "slow consumer");
            self.ready.notify_all();
            return false;
        }
        q.events.push_back(Event::Data(text));
        self.ready.notify_all();
        true
    }

    pub fn send(&self, message: &Json) -> bool {
        self.send_text(message.dump())
    }

    fn close_locked(q: &mut Queue, code: u16, reason: &str) {
        if q.closed {
            return;
        }
        q.closed = true;
        q.close_code = code;
        q.events.push_back(Event::Close(code, reason.to_string()));
    }

    pub fn close(&self, code: u16, reason: &str) {
        Self::close_locked(&mut self.lock(), code, reason);
        self.ready.notify_all();
    }

    fn next_event(&self, timeout: Duration) -> Option<Event> {
        let mut q = self.lock();
        if q.events.is_empty() {
            q = self
                .ready
                .wait_timeout(q, timeout)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        q.events.pop_front()
    }
}

struct Ticket {
    token: String,
    client: IpAddr,
    expires: Instant,
}

/// Every connected client, and the outstanding tickets.
#[derive(Default)]
pub struct Hub {
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    tickets: Mutex<HashMap<String, Ticket>>,
    closing: AtomicBool,
    pusher: OnceLock<()>,
}

impl Hub {
    pub fn new() -> Hub {
        Hub::default()
    }

    /// A ticket for `token`, redeemable once from `client`.
    pub fn issue_ticket(&self, token: &str, client: IpAddr) -> String {
        let now = Instant::now();
        let ticket = random_token();
        let mut tickets = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        tickets.retain(|_, t| t.expires > now);
        tickets.insert(
            ticket.clone(),
            Ticket {
                token: token.to_string(),
                client,
                expires: now + TICKET_TTL,
            },
        );
        ticket
    }

    /// The token behind `ticket`, consuming it: `None` if unknown, expired,
    /// or redeemed from another address.
    pub fn consume_ticket(&self, ticket: &str, client: IpAddr) -> Option<String> {
        let now = Instant::now();
        let mut tickets = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        tickets.retain(|_, t| t.expires > now);
        let data = tickets.remove(ticket)?;
        (data.client == client).then_some(data.token)
    }

    pub fn register(&self, client: IpAddr) -> Arc<Session> {
        let session = Arc::new(Session::new(client));
        if self.closing.load(Ordering::SeqCst) {
            session.close(GOING_AWAY_CLOSE_CODE, "server shutting down");
        }
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session.id.clone(), Arc::clone(&session));
        session
    }

    pub fn unregister(&self, id: &str) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }

    /// The live session `id`, if it belongs to `client`.
    pub fn session(&self, id: &str, client: IpAddr) -> Option<Arc<Session>> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .get(id)
            .filter(|s| !s.is_closed() && s.client == client)
            .cloned()
    }

    pub fn client_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn all_sessions(&self) -> Vec<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Every subscription whose interval has elapsed, its due time advanced
    /// under the session's lock so a slow push cannot pick it up twice.
    pub fn due_subscriptions(&self, now: Instant) -> Vec<(Arc<Session>, Subscription)> {
        self.all_sessions()
            .into_iter()
            .filter(|s| !s.is_closed())
            .filter_map(|s| s.take_due(now).map(|sub| (s, sub)))
            .collect()
    }

    /// Starts, once, the thread that delivers due subscriptions: one at a
    /// time, so open views cannot multiply the aggregate queries. It ends
    /// when the hub is dropped or shut down.
    pub fn ensure_pusher<F>(self: &Arc<Self>, build: F)
    where
        F: Fn(&Subscription) -> Json + Send + 'static,
    {
        let weak: Weak<Hub> = Arc::downgrade(self);
        self.pusher.get_or_init(move || {
            std::thread::Builder::new()
                .name("feed-pusher".into())
                .spawn(move || loop {
                    std::thread::sleep(PUSH_TICK);
                    let Some(hub) = weak.upgrade() else { return };
                    if hub.closing.load(Ordering::SeqCst) {
                        return;
                    }
                    hub.push_due(Instant::now(), &build);
                })
                .expect("spawn feed pusher");
        });
    }

    /// One pass of the pusher (public for tests).
    pub fn push_due(&self, now: Instant, build: &dyn Fn(&Subscription) -> Json) {
        for (session, subscription) in self.due_subscriptions(now) {
            if self.closing.load(Ordering::SeqCst) {
                return;
            }
            if session.pending() >= SNAPSHOT_BACKLOG {
                continue;
            }
            if !session.send(&build(&subscription)) {
                self.unregister(&session.id);
            }
        }
    }

    /// Sends `message` to every client but the feed streams; the slow ones
    /// are dropped.
    pub fn broadcast(&self, message: &Json) {
        let text = message.dump();
        let sessions = self.all_sessions();
        for session in sessions.into_iter().filter(|s| !s.is_feed_only()) {
            if !session.send_text(text.clone()) {
                self.unregister(&session.id);
            }
        }
    }

    /// Ends every stream, so the server can shut down without waiting.
    pub fn close_all(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let sessions: Vec<Arc<Session>> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for session in sessions {
            session.close(GOING_AWAY_CLOSE_CODE, "server shutting down");
        }
    }
}

fn data_line(text: &str) -> Vec<u8> {
    format!("data: {}\n\n", text.replace('\n', "\ndata: ")).into_bytes()
}

fn close_line(code: u16, reason: &str) -> Vec<u8> {
    format!(
        "event: close\ndata: {}\n\n",
        obj! { "code" => code, "reason" => reason }.dump()
    )
    .into_bytes()
}

/// Body for a stream whose credentials were refused: EventSource cannot
/// read a 401, so the refusal is a message and a close with code 4401.
pub fn auth_refused_body(status: u16) -> Vec<u8> {
    let message = if status == 429 {
        "Too many failed authentication attempts"
    } else {
        "Código de seguridad incorrecto o ausente"
    };
    let mut body = data_line(
        &obj! {
            "type" => "auth_required",
            "status" => status,
            "message" => message,
            "generated_at" => utc_now(),
        }
        .dump(),
    );
    body.extend(close_line(crate::auth::WS_AUTH_CLOSE_CODE, "Unauthorized"));
    body
}

/// The chunks of one SSE response. Dropping it (client gone, server
/// stopping) unregisters the session.
pub struct Stream {
    hub: Arc<Hub>,
    session: Arc<Session>,
    started: bool,
    done: bool,
}

impl Stream {
    pub fn new(hub: Arc<Hub>, session: Arc<Session>) -> Stream {
        Stream {
            hub,
            session,
            started: false,
            done: false,
        }
    }
}

impl Iterator for Stream {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        if self.done {
            return None;
        }
        if !self.started {
            // The session id goes first, so the client can send commands.
            self.started = true;
            return Some(data_line(
                &obj! { "type" => "session", "session" => self.session.id.as_str(), "generated_at" => utc_now() }
                    .dump(),
            ));
        }
        match self.session.next_event(HEARTBEAT) {
            Some(Event::Data(text)) => Some(data_line(&text)),
            Some(Event::Close(code, reason)) => {
                self.done = true;
                Some(close_line(code, &reason))
            }
            None if self.session.is_closed() => {
                self.done = true;
                Some(close_line(self.session.lock().close_code, ""))
            }
            // A comment keeps proxies and the client's idle timer quiet.
            None => Some(b": keep-alive\n\n".to_vec()),
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.session.close(1000, "");
        self.hub.unregister(&self.session.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    #[test]
    fn tickets_are_single_use_and_bound() {
        let hub = Hub::new();
        let t = hub.issue_ticket("CODE", ip());
        assert_eq!(hub.consume_ticket(&t, "10.0.0.1".parse().unwrap()), None);
        let t = hub.issue_ticket("CODE", ip());
        assert_eq!(hub.consume_ticket(&t, ip()).as_deref(), Some("CODE"));
        assert_eq!(hub.consume_ticket(&t, ip()), None);
        assert_eq!(random_token().len(), 32);
    }

    #[test]
    fn stream_delivers_then_closes() {
        let hub = Arc::new(Hub::new());
        let session = hub.register(ip());
        let id = session.id.clone();
        let mut stream = Stream::new(Arc::clone(&hub), Arc::clone(&session));
        let first = String::from_utf8(stream.next().unwrap()).unwrap();
        assert!(first.starts_with("data: {\"type\":\"session\""));
        hub.broadcast(&obj! { "type" => "pong" });
        assert_eq!(
            stream.next().unwrap(),
            b"data: {\"type\":\"pong\"}\n\n".to_vec()
        );
        assert!(hub.session(&id, ip()).is_some());
        assert!(hub.session(&id, "10.9.9.9".parse().unwrap()).is_none());
        hub.close_all();
        let last = String::from_utf8(stream.next().unwrap()).unwrap();
        assert!(last.starts_with("event: close\ndata: {\"code\":1001"));
        assert!(stream.next().is_none());
        drop(stream);
        assert_eq!(hub.client_count(), 0);
    }

    #[test]
    fn subscriptions_are_due_on_their_interval() {
        let hub = Hub::new();
        let feed = hub.register(ip());
        feed.set_feed_only();
        feed.subscribe(Subscription {
            feed: "ports".into(),
            params: obj! {},
            interval: Duration::from_secs(2),
            legacy: false,
        });
        let main = hub.register(ip());
        let now = Instant::now();
        let build = |s: &Subscription| obj! { "type" => "feed_data", "feed" => s.feed.as_str() };
        hub.push_due(now, &build);
        assert_eq!(feed.pending(), 1);
        hub.push_due(now + Duration::from_secs(1), &build);
        assert_eq!(feed.pending(), 1, "not due again before its interval");
        hub.push_due(now + Duration::from_secs(3), &build);
        assert_eq!(feed.pending(), 2);
        // A reader that stopped reading is skipped, not buried.
        for step in 4..20 {
            hub.push_due(now + Duration::from_secs(step * 2), &build);
        }
        assert_eq!(feed.pending(), SNAPSHOT_BACKLOG);
        // Broadcasts reach the main channel only.
        hub.broadcast(&obj! { "type" => "packet" });
        assert_eq!(main.pending(), 1);
        assert_eq!(feed.pending(), SNAPSHOT_BACKLOG);
        feed.unsubscribe();
        assert!(hub
            .due_subscriptions(now + Duration::from_secs(999))
            .is_empty());
    }

    #[test]
    fn slow_consumer_is_dropped() {
        let hub = Hub::new();
        let session = hub.register(ip());
        for _ in 0..QUEUE_LIMIT {
            assert!(session.send_text("x".into()));
        }
        hub.broadcast(&obj! { "type" => "overflow" });
        assert!(session.is_closed());
        assert_eq!(hub.client_count(), 0);
    }
}
