// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The one serve loop of the axum routers: the REST API, MCP over HTTP and
//! the fleet center.
//!
//! `axum::serve` waits for a client without a limit: for a request's headers,
//! and for room to send an answer the client does not read. It also takes
//! every connection it is offered. A client that only opens connections then
//! holds the file descriptors of the whole process, the capture's included.
//! This loop bounds all three ([`HEADER_READ_TIMEOUT`],
//! [`WRITE_STALL_TIMEOUT`], [`Door::connections`]), lets one host hold half of
//! the connections at most ([`Places`]), and counts what it closes
//! ([`crate::listener_drops`]).
//!
//! HTTP/1.1 only, plain or over TLS through [`crate::tls_listener`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::listener_drops::{Listener, Reason, note};
use crate::tls_listener::{ClientIdentity, TlsListener, is_connection_error};

/// How long a connection may take to send a request's line and headers, and
/// may stay idle between requests. Any client that means to ask sends its
/// headers in one round trip; half a minute also covers a person typing a
/// request by hand, and is what the REST API gives a whole request.
pub(crate) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a client may take nothing of what is being sent to it. The time
/// starts when the socket is full and starts again with each byte the client
/// takes, so a slow link is not cut off and neither is an event stream with
/// nothing to say.
pub(crate) const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The most connections the REST API, and MCP over HTTP, each hold open.
/// More than the pollers, dashboards and event streams of one instance need
/// (`--api-max-conn`, the requests in flight, is 100 by default), and few
/// enough that both listeners together leave half of the usual 1024 file
/// descriptors to the capture.
pub(crate) const MAX_CONNECTIONS: usize = 256;

/// The most connections the fleet center holds open. Each member keeps a few;
/// the center has no capture to starve.
pub(crate) const MAX_FLEET_CONNECTIONS: usize = 4096;

/// What a listener allows its clients.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Door {
    /// The listener, for the counts and the log.
    pub(crate) listener: Listener,
    /// See [`HEADER_READ_TIMEOUT`].
    pub(crate) header_read: Duration,
    /// See [`WRITE_STALL_TIMEOUT`].
    pub(crate) write_stall: Duration,
    /// Connections held open at once, those in their TLS handshake included;
    /// one past it is closed as it arrives.
    pub(crate) connections: usize,
}

impl Door {
    /// The limits of `listener`, whose operator allows `in_flight` requests
    /// at once (0: no number was given).
    ///
    /// The cap on connections is never below `in_flight`, and never above
    /// the share of this process's file descriptors the listener may take: a
    /// quarter, or three quarters for the fleet center.
    pub(crate) fn of(listener: Listener, in_flight: usize) -> Self {
        let (most, quarters) = match listener {
            Listener::Fleet => (MAX_FLEET_CONNECTIONS, 3),
            _ => (MAX_CONNECTIONS, 1),
        };
        let (files, _) = crate::app::bootstrap::open_file_limits();
        let share = usize::try_from(files / 4 * quarters).unwrap_or(usize::MAX);
        Self {
            listener,
            header_read: HEADER_READ_TIMEOUT,
            write_stall: WRITE_STALL_TIMEOUT,
            connections: most.max(in_flight).min(share).max(1),
        }
    }
}

/// The places of a listener: how many connections it has at once, and how
/// many of them one host may hold.
///
/// Half of them for one host, so a client that takes all it can get leaves
/// the other half to everyone else. A host is an address as
/// [`crate::net::peer_key`] counts it. Loopback may hold them all: it
/// is the reverse proxy on this machine, behind which every client has one
/// address.
pub(crate) struct Places {
    /// Places there are.
    most: usize,
    /// Places in use.
    taken: Mutex<Taken>,
}

/// The places in use, of [`Places`].
#[derive(Default)]
struct Taken {
    /// All of them.
    all: usize,
    /// Those of each host that holds one, loopback left out.
    by_host: HashMap<IpAddr, usize>,
}

/// One place of a listener, given back when it is dropped.
pub(crate) struct Place {
    /// Where it goes back to.
    places: Arc<Places>,
    /// The host it counts against; `None` for loopback.
    host: Option<IpAddr>,
}

impl Places {
    /// `most` places, all free.
    pub(crate) fn new(most: usize) -> Arc<Self> {
        Arc::new(Self {
            most,
            taken: Mutex::default(),
        })
    }

    /// A place for `peer`, or `None` when none is free or its host holds
    /// half of them.
    pub(crate) fn take(self: &Arc<Self>, peer: IpAddr) -> Option<Place> {
        let host = (!crate::net::is_loopback(peer)).then(|| crate::net::peer_key(peer));
        let mut taken = self.taken.lock();
        if taken.all >= self.most {
            return None;
        }
        if let Some(host) = host {
            let held = taken.by_host.get(&host).copied().unwrap_or(0);
            if held >= (self.most / 2).max(1) {
                return None;
            }
            taken.by_host.insert(host, held + 1);
        }
        taken.all += 1;
        Some(Place {
            places: Arc::clone(self),
            host,
        })
    }

    /// [`Self::take`] for a connection of `listener` from `peer`.
    ///
    /// # Side effects
    ///
    /// Counts and logs a connection that finds no place, which the caller
    /// closes.
    pub(crate) fn take_for(
        self: &Arc<Self>,
        listener: Listener,
        peer: SocketAddr,
    ) -> Option<Place> {
        let place = self.take(peer.ip());
        if place.is_none() {
            note(listener, Reason::Full);
            tracing::debug!(
                "{listener:?} listener: {peer} closed, no place is free for it: there are {}, \
                 half of them for one address",
                self.most
            );
        }
        place
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.places.taken.lock();
        taken.all -= 1;
        if let Some(host) = self.host
            && let Some(held) = taken.by_host.get_mut(&host)
        {
            *held -= 1;
            if *held == 0 {
                taken.by_host.remove(&host);
            }
        }
    }
}

/// A connection's byte stream, plain or TLS.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Where connections come from.
enum Incoming {
    /// Plain HTTP.
    Plain(tokio::net::TcpListener),
    /// HTTPS: connections whose handshake is done.
    Tls(TlsListener),
}

impl Incoming {
    /// The next connection that has one of `places`: its stream, its peer, the
    /// client certificate its handshake verified, and its place. One that
    /// finds none is closed and counted. Safe to drop while it waits.
    async fn accept(
        &mut self,
        listener: Listener,
        places: &Arc<Places>,
    ) -> (Box<dyn Stream>, SocketAddr, Option<ClientIdentity>, Place) {
        match self {
            Self::Plain(tcp) => loop {
                match tcp.accept().await {
                    Ok((io, peer)) => {
                        if let Some(place) = places.take_for(listener, peer) {
                            return (Box::new(io), peer, None, place);
                        }
                    }
                    // One connection's failure is passed over. Any other, no
                    // file descriptor left above all, would spin.
                    Err(e) if is_connection_error(&e) => {}
                    Err(e) => {
                        tracing::warn!(
                            "{listener:?} listener: accept failed: {e}; trying again in a second"
                        );
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            },
            // It took its place before its handshake.
            Self::Tls(tls) => {
                let ready = tls.accept().await;
                let client = crate::tls_listener::verified_client(&ready.io);
                (Box::new(ready.io), ready.peer, client, ready.place)
            }
        }
    }
}

/// A connection that counts against [`Door::connections`] until it is
/// dropped, and that fails a write the client has taken nothing of for
/// [`Door::write_stall`].
///
/// Both live in the stream itself, so they stay with it when an upgrade (the
/// live audio WebSocket) takes the stream out of hyper's hands.
struct Held {
    /// The connection.
    io: Box<dyn Stream>,
    /// Whose it is, for the count.
    listener: Listener,
    /// See [`Door::write_stall`].
    limit: Duration,
    /// Runs while a write waits for the client.
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The connection's place.
    _place: Place,
}

impl Held {
    /// `done`, or a time-out when the client has let writes wait too long.
    fn bounded<T>(
        &mut self,
        cx: &mut Context<'_>,
        done: Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        if done.is_ready() {
            self.stalled = None;
            return done;
        }
        let limit = self.limit;
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if stalled.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.stalled = None;
        note(self.listener, Reason::Stalled);
        Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "the client takes nothing of what is sent",
        )))
    }
}

impl AsyncRead for Held {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let done = Pin::new(&mut self.io).poll_write(cx, buf);
        self.bounded(cx, done)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let done = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.bounded(cx, done)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let done = Pin::new(&mut self.io).poll_flush(cx);
        self.bounded(cx, done)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let done = Pin::new(&mut self.io).poll_shutdown(cx);
        self.bounded(cx, done)
    }
}

/// Serve `router` on `tcp`, over TLS with `tls`, until `stop` resolves; then
/// take no more connections, let each request being answered finish, and
/// return.
///
/// Each request carries `ConnectInfo<SocketAddr>` and, on a connection that
/// verified a client certificate, a [`ClientIdentity`]: the one way every
/// server hands handlers the verified client, so none can read it from
/// somewhere a client could write. An answer given before the request's body
/// is read ends the connection cleanly ([`crate::early_answer`]).
///
/// # Side effects
///
/// Spawns a task for each connection. Counts what it closes itself.
pub(crate) async fn serve(
    door: Door,
    tcp: tokio::net::TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    router: axum::Router,
    stop: impl Future<Output = ()>,
) {
    // Outermost: whichever layer or route gives the early answer.
    let router = crate::early_answer::close_after_early_answers(router);
    let places = Places::new(door.connections);
    let mut incoming = match tls {
        None => Incoming::Plain(tcp),
        Some(config) => Incoming::Tls(TlsListener::new(
            door.listener,
            tcp,
            config,
            crate::tls_listener::HANDSHAKE_TIMEOUT,
            crate::tls_listener::MAX_HANDSHAKES,
            Arc::clone(&places),
        )),
    };
    tracing::debug!(
        "{:?} listener holds at most {} connections",
        door.listener,
        door.connections
    );
    let (stopping, stopped) = tokio::sync::watch::channel(false);
    // Closes when the last connection's task has ended.
    let (open, mut all_closed) = tokio::sync::mpsc::channel::<()>(1);
    tokio::pin!(stop);
    loop {
        let (io, peer, client, place) = tokio::select! {
            accepted = incoming.accept(door.listener, &places) => accepted,
            () = stop.as_mut() => break,
        };
        let held = Held {
            io,
            listener: door.listener,
            limit: door.write_stall,
            stalled: None,
            _place: place,
        };
        let connection =
            serve_connection(door, held, peer, client, router.clone(), stopped.clone());
        let open = open.clone();
        tokio::spawn(async move {
            connection.await;
            drop(open);
        });
    }
    drop(incoming);
    drop(open);
    stopping.send_replace(true);
    let _ = all_closed.recv().await;
}

/// Serve the requests of one connection until it ends, or until the request
/// in progress is answered once `stopped` turns true.
async fn serve_connection(
    door: Door,
    io: Held,
    peer: SocketAddr,
    client: Option<ClientIdentity>,
    router: axum::Router,
    mut stopped: tokio::sync::watch::Receiver<bool>,
) {
    let asked = Arc::new(AtomicBool::new(false));
    let service = {
        let asked = Arc::clone(&asked);
        hyper::service::service_fn(
            move |mut request: axum::http::Request<hyper::body::Incoming>| {
                asked.store(true, Ordering::Relaxed);
                request
                    .extensions_mut()
                    .insert(axum::extract::ConnectInfo(peer));
                if let Some(client) = &client {
                    request.extensions_mut().insert(client.clone());
                }
                tower::ServiceExt::oneshot(router.clone(), request.map(axum::body::Body::new))
            },
        )
    };
    // Upgrades: the live audio route is a WebSocket.
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(door.header_read)
        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
        .with_upgrades();
    tokio::pin!(connection);
    // A serve loop that was dropped, not stopped, leaves its connections to
    // end by themselves.
    let stop = async {
        if stopped.wait_for(|stop| *stop).await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let served = tokio::select! {
        served = connection.as_mut() => served,
        () = stop => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(e) = served {
        // An idle connection that was served before ends this way as well,
        // and is no slow client.
        if e.is_timeout() && !asked.load(Ordering::Relaxed) {
            note(door.listener, Reason::Slow);
        }
        tracing::debug!("{:?} connection from {peer} ended: {e}", door.listener);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    /// The error a fallible test returns.
    type TestError = Box<dyn std::error::Error>;

    /// A limit no test waits for.
    const NEVER: Duration = Duration::from_secs(3600);

    /// How long a test waits for what must happen. Reached only when it does
    /// not.
    const CEILING: Duration = Duration::from_secs(30);

    /// A request the routers below answer.
    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

    /// Limits that do not end anything by themselves.
    fn door(connections: usize) -> Door {
        Door {
            listener: Listener::Fleet,
            header_read: NEVER,
            write_stall: NEVER,
            connections,
        }
    }

    /// Serve `router` within `door`, on a port of its own.
    async fn serving(
        door: Door,
        router: axum::Router,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), TestError> {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = tcp.local_addr()?;
        let served = serve(door, tcp, None, router, std::future::pending());
        Ok((addr, tokio::spawn(served)))
    }

    /// A router that answers every request with `ok`.
    fn answers() -> axum::Router {
        axum::Router::new().fallback(|| async { "ok" })
    }

    /// Everything the server sends on `sock` until it closes.
    async fn to_the_end(sock: &mut TcpStream) -> Result<String, TestError> {
        let mut raw = Vec::new();
        let read = tokio::time::timeout(CEILING, sock.read_to_end(&mut raw)).await;
        match read.map_err(|_| "the server kept the connection")? {
            Ok(_) => {}
            // A close with bytes unread is a reset.
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Err(e) => return Err(e.into()),
        }
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }

    /// Ask until a request is served, as it is once a place is free.
    async fn served_in_the_end(addr: SocketAddr) -> Result<(), TestError> {
        let asked = async {
            loop {
                let mut sock = TcpStream::connect(addr).await?;
                let _ = sock.write_all(REQUEST).await;
                if to_the_end(&mut sock).await?.contains(" 200 ") {
                    return Ok::<_, TestError>(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(CEILING, asked)
            .await
            .map_err(|_| "no place was given back")?
    }

    /// How many connections were closed for `reason` so far.
    fn closed(reason: &str) -> u64 {
        crate::listener_drops::rows()
            .iter()
            .filter(|d| d.listener == "fleet" && d.reason == reason)
            .map(|d| d.count)
            .sum()
    }

    /// Headers that stop half-way end the connection, and it is counted.
    #[tokio::test]
    async fn a_client_that_never_ends_its_headers_is_closed() -> Result<(), TestError> {
        let door = Door {
            header_read: Duration::from_millis(200),
            ..door(8)
        };
        let (addr, _serving) = serving(door, answers()).await?;
        let before = closed("slow");
        for sent in [&b""[..], b"GET / HTTP/1.1\r\nHost:"] {
            let mut sock = TcpStream::connect(addr).await?;
            sock.write_all(sent).await?;
            let got = to_the_end(&mut sock).await?;
            assert!(!got.contains(" 200 "), "the request never ended: {got}");
        }
        assert!(closed("slow") >= before + 2, "both are counted");
        Ok(())
    }

    /// The lines of a channel, as a body.
    struct Events(tokio::sync::mpsc::Receiver<Result<String, std::io::Error>>);

    impl futures_core::Stream for Events {
        type Item = Result<String, std::io::Error>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    /// The time for headers is not a time for the answer: an event stream
    /// goes on for longer than it.
    #[tokio::test]
    async fn an_answer_may_take_longer_than_the_headers_may() -> Result<(), TestError> {
        let door = Door {
            header_read: Duration::from_millis(100),
            write_stall: Duration::from_millis(100),
            ..door(8)
        };
        let router = axum::Router::new().fallback(|| async {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(1);
            tokio::spawn(async move {
                for n in 0..4 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let _ = tx.send(Ok(format!("event {n}\n"))).await;
                }
            });
            Body::from_stream(Events(rx))
        });
        let (addr, _serving) = serving(door, router).await?;
        let mut sock = TcpStream::connect(addr).await?;
        sock.write_all(REQUEST).await?;
        let answer = to_the_end(&mut sock).await?;
        assert!(answer.contains("event 3"), "{answer}");
        Ok(())
    }

    /// A connection past the cap is closed at once and counted; one that ends
    /// makes room.
    #[tokio::test]
    async fn a_connection_past_the_cap_is_closed() -> Result<(), TestError> {
        let (addr, _serving) = serving(door(1), answers()).await?;
        // Connections are taken in the order they were made, so this one has
        // the place.
        let holder = TcpStream::connect(addr).await?;
        let before = closed("full");
        let mut second = TcpStream::connect(addr).await?;
        assert_eq!(to_the_end(&mut second).await?, "", "closed unanswered");
        assert!(closed("full") > before, "it is counted");
        drop(holder);
        served_in_the_end(addr).await
    }

    /// SECURITY. A TLS handshake in progress is one of the listener's
    /// connections, so handshakes do not take files beside its share: with
    /// two places and two clients that never speak, a third is closed while
    /// they are still waited for.
    #[tokio::test]
    async fn a_tls_handshake_takes_one_of_the_places() -> Result<(), TestError> {
        let pki = crate::tls_files::tls_pki::test_pki("handshake-places")?;
        let config = crate::tls_files::server_config_with_clients(
            std::path::Path::new(&pki.cert),
            std::path::Path::new(&pki.key),
            "API TLS",
            crate::cli::API_TLS_FLAGS,
            Vec::new(),
            None,
        )?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = tcp.local_addr()?;
        let door = Door {
            listener: Listener::Api,
            ..door(2)
        };
        let served = serve(door, tcp, Some(config), answers(), std::future::pending());
        let serving = tokio::spawn(served);

        // Taken in the order they were made.
        let _first = TcpStream::connect(addr).await?;
        let mut second = TcpStream::connect(addr).await?;
        let mut third = TcpStream::connect(addr).await?;
        assert_eq!(to_the_end(&mut third).await?, "", "closed unanswered");
        let mut byte = [0u8; 1];
        let kept = tokio::time::timeout(Duration::from_millis(200), second.read(&mut byte)).await;
        assert!(kept.is_err(), "the second is still waited for: {kept:?}");
        serving.abort();
        Ok(())
    }

    /// One host gets half of the places and no more, however it writes its
    /// address, and the rest go to others. A place given back is free again.
    #[test]
    fn one_host_leaves_half_of_the_places_to_others() -> Result<(), TestError> {
        let places = Places::new(4);
        let take = |ip: &str| -> Result<_, TestError> { Ok(places.take(ip.parse()?)) };
        let first = take("192.0.2.1")?.ok_or("a first place")?;
        let _second = take("::ffff:192.0.2.1")?.ok_or("a second place")?;
        assert!(take("192.0.2.1")?.is_none(), "one host holds its half");
        let _other = take("2001:db8::1")?.ok_or("a place for another host")?;
        let last = take("2001:db8::2")?.ok_or("the last place")?;
        drop(first);
        assert!(
            take("2001:db8::3")?.is_none(),
            "an IPv6 host is its /64, and it holds its half"
        );
        let back = take("192.0.2.1")?;
        assert!(back.is_some(), "the place given back is free");
        assert!(take("192.0.2.9")?.is_none(), "all places are taken");
        drop((back, last));
        assert!(take("192.0.2.9")?.is_some(), "a new host finds a place");
        Ok(())
    }

    /// Loopback, where a reverse proxy brings every client, may take every
    /// place. A listener with one place gives it to anybody.
    #[test]
    fn a_proxy_on_this_machine_may_take_every_place() -> Result<(), TestError> {
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let places = Places::new(4);
            let held: Vec<_> = (0..5)
                .map_while(|_| places.take(ip.parse().ok()?))
                .collect();
            assert_eq!(held.len(), 4, "{ip}");
        }
        assert!(
            Places::new(1).take("192.0.2.1".parse()?).is_some(),
            "half of one place is one place"
        );
        Ok(())
    }

    /// A client that asks for a large answer and reads none of it loses its
    /// connection, and its place goes to another.
    #[tokio::test]
    async fn a_client_that_reads_nothing_is_closed() -> Result<(), TestError> {
        let door = Door {
            write_stall: Duration::from_millis(200),
            ..door(1)
        };
        let router = axum::Router::new()
            .route(
                "/large",
                axum::routing::get(|| async { vec![0u8; 32 * 1024 * 1024] }),
            )
            .fallback(|| async { "ok" });
        let (addr, _serving) = serving(door, router).await?;
        let before = closed("stalled");
        let mut deaf = TcpStream::connect(addr).await?;
        deaf.write_all(b"GET /large HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        served_in_the_end(addr).await?;
        assert!(closed("stalled") > before, "it is counted");
        drop(deaf);
        Ok(())
    }

    /// An upgraded connection, as the live audio route's is, keeps both
    /// limits: it holds its place, and it ends when its client reads nothing.
    #[tokio::test]
    async fn an_upgraded_connection_keeps_its_limits() -> Result<(), TestError> {
        let door = Door {
            write_stall: Duration::from_millis(200),
            ..door(1)
        };
        let (ended, mut end) = tokio::sync::mpsc::channel::<std::io::ErrorKind>(1);
        // Nothing is sent before this, so the place is held until then.
        let sound = Arc::new(tokio::sync::Notify::new());
        let start = Arc::clone(&sound);
        let router = axum::Router::new()
            .route(
                "/sound",
                axum::routing::get(move |mut request: axum::extract::Request| async move {
                    let upgraded = hyper::upgrade::on(&mut request);
                    tokio::spawn(async move {
                        let Ok(io) = upgraded.await else { return };
                        start.notified().await;
                        let mut io = hyper_util::rt::TokioIo::new(io);
                        let chunk = vec![0u8; 64 * 1024];
                        let why = loop {
                            if let Err(e) = io.write_all(&chunk).await {
                                break e.kind();
                            }
                        };
                        let _ = ended.send(why).await;
                    });
                    (
                        axum::http::StatusCode::SWITCHING_PROTOCOLS,
                        [("connection", "upgrade"), ("upgrade", "sound")],
                    )
                }),
            )
            .fallback(|| async { "ok" });
        let (addr, _serving) = serving(door, router).await?;
        let mut deaf = TcpStream::connect(addr).await?;
        deaf.write_all(
            b"GET /sound HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: sound\r\n\r\n",
        )
        .await?;
        let mut status = [0u8; 12];
        deaf.read_exact(&mut status).await?;
        assert_eq!(&status, b"HTTP/1.1 101", "the socket is upgraded");
        let mut second = TcpStream::connect(addr).await?;
        assert_eq!(to_the_end(&mut second).await?, "", "the place is taken");
        sound.notify_one();
        let why = tokio::time::timeout(CEILING, end.recv())
            .await
            .map_err(|_| "the writes never ended")?;
        assert_eq!(
            why,
            Some(std::io::ErrorKind::TimedOut),
            "a write ends at the limit"
        );
        served_in_the_end(addr).await
    }

    /// A stop lets the request in progress finish, and the loop then returns.
    #[tokio::test]
    async fn a_stop_waits_for_the_answer_in_progress() -> Result<(), TestError> {
        let (asked, mut in_progress) = tokio::sync::mpsc::channel::<()>(1);
        let router = axum::Router::new().fallback(move || async move {
            let _ = asked.send(()).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            "late"
        });
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = tcp.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(serve(door(8), tcp, None, router, async {
            let _ = stopped.await;
        }));
        let idle = TcpStream::connect(addr).await?;
        let mut sock = TcpStream::connect(addr).await?;
        sock.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
        in_progress.recv().await.ok_or("the request arrived")?;
        let _ = stop.send(());
        let got = to_the_end(&mut sock).await?;
        assert!(got.contains("late"), "the answer arrives whole: {got}");
        tokio::time::timeout(CEILING, served)
            .await
            .map_err(|_| "the loop did not end")??;
        drop(idle);
        Ok(())
    }

    /// The cap follows `--api-max-conn` up and stays within the process's
    /// file descriptors.
    #[test]
    fn the_cap_leaves_file_descriptors_to_the_capture() {
        let (files, _) = crate::app::bootstrap::open_file_limits();
        let share = usize::try_from(files / 4).unwrap_or(usize::MAX);
        assert_eq!(
            Door::of(Listener::Api, 0).connections,
            MAX_CONNECTIONS.min(share).max(1),
            "the default, within a quarter of {files} files"
        );
        assert_eq!(
            Door::of(Listener::Api, usize::MAX).connections,
            share.max(1),
            "more requests at once never pass a quarter of {files} files"
        );
    }
}
