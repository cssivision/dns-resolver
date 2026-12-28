use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use awak::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use bytes::Bytes;
use domain::base::iana::{OptRcode, Rcode};
use domain::base::message::Message;
use domain::base::message_builder::{AdditionalBuilder, MessageBuilder, StreamTarget};
use domain::base::name::{Name, ToName};
use domain::base::question::Question;
use futures_util::{AsyncReadExt, AsyncWriteExt};

mod cache;
mod conf;
mod host;

use cache::DnsCache;
pub use conf::{Error as ConfError, IpStrategy, ResolvConf, ResolvOptions, ServerConf, Transport};

/// Custom outbound socket factory (e.g. for binding sockets to a physical network interface).
pub trait Connector: Send + Sync + 'static {
    fn connect_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket>;
    fn connect_tcp(&self, addr: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultConnector;

impl Connector for DefaultConnector {
    fn connect_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        let local: SocketAddr = if addr.is_ipv4() {
            ([0u8; 4], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let sock = UdpSocket::bind(local)?;
        sock.connect(addr)?;
        Ok(sock)
    }

    fn connect_tcp(&self, addr: SocketAddr) -> impl Future<Output = io::Result<TcpStream>> + Send {
        TcpStream::connect(addr)
    }
}

//------------ Resolver ------------------------------------------------------

pub struct Resolver<C = DefaultConnector> {
    inner: Arc<ResolverInner<C>>,
}

impl<C> Clone for Resolver<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

struct ResolverInner<C> {
    preferred: ServerList,
    stream: ServerList,
    options: ResolvOptions,
    cache: DnsCache,
    connector: C,
}

impl Resolver<DefaultConnector> {
    pub fn new() -> Self {
        Self::from_conf(ResolvConf::default())
    }

    pub fn from_conf(conf: ResolvConf) -> Self {
        let preferred = ServerList::from_conf(&conf, |s| s.transport.is_preferred());
        let stream = ServerList::from_conf(&conf, |s| s.transport.is_stream());
        let cache = DnsCache::new(conf.options.cache_size);
        Resolver {
            inner: Arc::new(ResolverInner {
                preferred,
                stream,
                options: conf.options,
                cache,
                connector: DefaultConnector,
            }),
        }
    }
}

impl<C: Connector> Resolver<C> {
    pub fn with_connector<C2: Connector>(self, connector: C2) -> Resolver<C2> {
        let inner = match Arc::try_unwrap(self.inner) {
            Ok(inner) => ResolverInner {
                preferred: inner.preferred,
                stream: inner.stream,
                options: inner.options,
                cache: inner.cache,
                connector,
            },
            Err(arc) => ResolverInner {
                preferred: arc.preferred.clone(),
                stream: arc.stream.clone(),
                cache: DnsCache::new(arc.options.cache_size),
                options: arc.options.clone(),
                connector,
            },
        };
        Resolver {
            inner: Arc::new(inner),
        }
    }

    pub fn options(&self) -> &ResolvOptions {
        &self.inner.options
    }

    pub fn clear_cache(&self) {
        self.inner.cache.clear();
    }

    pub async fn query<N: ToName, Q: Into<Question<N>>>(&self, question: Q) -> io::Result<Answer> {
        self.query_inner(question.into(), true).await
    }

    pub(crate) async fn query_raw<N: ToName, Q: Into<Question<N>>>(
        &self,
        question: Q,
    ) -> io::Result<Answer> {
        self.query_inner(question.into(), false).await
    }

    async fn query_inner<N: ToName>(
        &self,
        question: Question<N>,
        adapt_wire: bool,
    ) -> io::Result<Answer> {
        let orig_qname: Name<Bytes> = question.qname().to_name();
        let qtype = question.qtype();
        let qclass = question.qclass();
        let resolver = self.clone();

        self.inner
            .cache
            .resolve_or_fetch(
                orig_qname.clone(),
                qclass,
                qtype,
                self.options(),
                adapt_wire,
                move || async move {
                    let q = Question::new(orig_qname, qtype, qclass);
                    Query::new(&resolver)?
                        .run(Query::<C>::create_message(q, resolver.options().recurse))
                        .await
                },
            )
            .await
    }

    pub async fn lookup_host<T: AsRef<str>>(&self, host: T) -> io::Result<Vec<IpAddr>> {
        host::lookup_host(self, host.as_ref()).await
    }

    pub async fn query_message(&self, message: QueryMessage) -> io::Result<Answer> {
        Query::new(self)?.run(message).await
    }
}

impl Default for Resolver<DefaultConnector> {
    fn default() -> Self {
        Self::new()
    }
}

//------------ Query ---------------------------------------------------------

struct Query<'a, C> {
    resolver: &'a Resolver<C>,
    preferred: bool,
    attempt: usize,
    counter: ServerListCounter,
    error: io::Result<Answer>,
}

impl<'a, C: Connector> Query<'a, C> {
    fn new(resolver: &'a Resolver<C>) -> io::Result<Self> {
        let (preferred, counter) =
            if resolver.options().use_vc || resolver.inner.preferred.is_empty() {
                if resolver.inner.stream.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "no servers available",
                    ));
                }
                (
                    false,
                    resolver.inner.stream.counter(resolver.options().rotate),
                )
            } else {
                (
                    true,
                    resolver.inner.preferred.counter(resolver.options().rotate),
                )
            };
        Ok(Self {
            resolver,
            preferred,
            attempt: 0,
            counter,
            error: Err(io::Error::new(io::ErrorKind::TimedOut, "all timed out")),
        })
    }

    async fn run(mut self, mut message: QueryMessage) -> io::Result<Answer> {
        let manage_edns = message.counts().arcount() == 0;
        loop {
            match self.run_query(&mut message, manage_edns).await {
                Ok(answer) => {
                    let rcode = answer.opt_rcode();
                    if matches!(rcode, OptRcode::FORMERR | OptRcode::BADVERS)
                        && manage_edns
                        && self.current_server().does_edns()
                    {
                        self.current_server().disable_edns();
                        continue;
                    }
                    if matches!(
                        rcode,
                        OptRcode::SERVFAIL | OptRcode::REFUSED | OptRcode::NOTIMP
                    ) {
                        self.error = Ok(answer);
                    } else if answer.header().tc()
                        && self.preferred
                        && !self.resolver.options().ign_tc
                        && self.switch_to_stream()
                    {
                        self.error = Ok(answer);
                        continue;
                    } else {
                        return Ok(answer);
                    }
                }
                Err(err) => self.update_error(err),
            }
            if !self.next_server() {
                return self.error;
            }
        }
    }

    fn create_message(question: Question<impl ToName>, recurse: bool) -> QueryMessage {
        let mut message = MessageBuilder::from_target(StreamTarget::new_vec()).unwrap();
        message.header_mut().set_random_id();
        message.header_mut().set_rd(recurse);
        let mut message = message.question();
        message.push(question).unwrap();
        message.additional()
    }

    async fn run_query(&self, message: &mut QueryMessage, manage_edns: bool) -> io::Result<Answer> {
        let server = self.current_server();
        server.prepare_message(message, manage_edns);
        server.query(message, &self.resolver.inner.connector).await
    }

    fn current_server(&self) -> &ServerInfo {
        let list = if self.preferred {
            &self.resolver.inner.preferred
        } else {
            &self.resolver.inner.stream
        };
        self.counter.info(list)
    }

    fn update_error(&mut self, err: io::Error) {
        if err.kind() != io::ErrorKind::TimedOut && self.error.is_err() {
            self.error = Err(err);
        }
    }

    fn switch_to_stream(&mut self) -> bool {
        if !self.preferred || self.resolver.inner.stream.is_empty() {
            return false;
        }
        self.preferred = false;
        self.attempt = 0;
        self.counter = self
            .resolver
            .inner
            .stream
            .counter(self.resolver.options().rotate);
        true
    }

    fn next_server(&mut self) -> bool {
        if self.counter.advance() {
            return true;
        }
        self.attempt += 1;
        if self.attempt >= self.resolver.options().attempts {
            return false;
        }
        self.counter = if self.preferred {
            self.resolver
                .inner
                .preferred
                .counter(self.resolver.options().rotate)
        } else {
            self.resolver
                .inner
                .stream
                .counter(self.resolver.options().rotate)
        };
        true
    }
}

pub type QueryMessage = AdditionalBuilder<StreamTarget<Vec<u8>>>;

//------------ Answer --------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Answer {
    message: Message<Bytes>,
}

impl Answer {
    pub fn is_final(&self) -> bool {
        matches!(
            self.message.opt_rcode(),
            OptRcode::NOERROR | OptRcode::NXDOMAIN
        ) && !self.message.header().tc()
    }

    pub fn is_truncated(&self) -> bool {
        self.message.header().tc()
    }

    pub fn into_message(self) -> Message<Bytes> {
        self.message
    }
}

impl From<Message<Bytes>> for Answer {
    fn from(message: Message<Bytes>) -> Self {
        Self { message }
    }
}

impl From<Message<Vec<u8>>> for Answer {
    fn from(message: Message<Vec<u8>>) -> Self {
        let bytes = Bytes::from(message.into_octets());
        Self {
            message: Message::from_octets(bytes).expect("valid Message<Vec<u8>> octets"),
        }
    }
}

impl Deref for Answer {
    type Target = Message<Bytes>;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl AsRef<Message<Bytes>> for Answer {
    fn as_ref(&self) -> &Message<Bytes> {
        &self.message
    }
}

//------------ ServerInfo & ServerList ---------------------------------------

#[derive(Debug)]
struct ServerInfo {
    conf: ServerConf,
    edns: AtomicBool,
}

impl Clone for ServerInfo {
    fn clone(&self) -> Self {
        Self {
            conf: self.conf.clone(),
            edns: AtomicBool::new(self.does_edns()),
        }
    }
}

impl ServerInfo {
    fn new(conf: ServerConf) -> Self {
        Self {
            conf,
            edns: AtomicBool::new(true),
        }
    }

    fn does_edns(&self) -> bool {
        self.edns.load(Ordering::Relaxed)
    }

    fn disable_edns(&self) {
        self.edns.store(false, Ordering::Relaxed);
    }

    fn prepare_message(&self, query: &mut QueryMessage, manage_edns: bool) {
        query.header_mut().set_random_id();
        if manage_edns {
            query.rewind();
            if self.does_edns() {
                query
                    .opt(|opt| {
                        opt.set_udp_payload_size(self.conf.udp_payload_size);
                        Ok(())
                    })
                    .unwrap();
            }
        }
    }

    async fn query<C: Connector>(&self, query: &QueryMessage, connector: &C) -> io::Result<Answer> {
        let res = match self.conf.transport {
            Transport::Udp => {
                timeout(
                    self.conf.request_timeout,
                    Self::udp_query(connector, query, self.conf.addr, self.conf.recv_size),
                )
                .await
            }
            Transport::Tcp => {
                timeout(
                    self.conf.request_timeout,
                    Self::tcp_query(connector, query, self.conf.addr),
                )
                .await
            }
        };
        match res {
            Ok(inner) => inner,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out")),
        }
    }

    async fn tcp_query<C: Connector>(
        connector: &C,
        query: &QueryMessage,
        addr: SocketAddr,
    ) -> io::Result<Answer> {
        let sock = &mut connector.connect_tcp(addr).await?;
        sock.write_all(query.as_target().as_stream_slice()).await?;
        let query_msg = query.as_message();

        loop {
            let mut len_buf = [0u8; 2];
            sock.read_exact(&mut len_buf).await?;
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            sock.read_exact(&mut buf).await?;
            if let Ok(answer) = Message::from_octets(Bytes::from(buf)) {
                if Self::is_valid_answer(&query_msg, answer.for_slice()) {
                    return Ok(answer.into());
                }
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short buf"));
            }
        }
    }

    async fn udp_query<C: Connector>(
        connector: &C,
        query: &QueryMessage,
        addr: SocketAddr,
        recv_size: usize,
    ) -> io::Result<Answer> {
        let sock = connector.connect_udp(addr)?;
        let dgram = query.as_target().as_dgram_slice();
        let sent = sock.send(dgram).await?;
        if sent != dgram.len() {
            return Err(io::Error::other("short UDP send"));
        }
        let query_msg = query.as_message();
        let mut buf = vec![0u8; recv_size];
        loop {
            let len = sock.recv(&mut buf).await?;
            let slice = &buf[..len];
            let Ok(parsed) = Message::from_octets(slice) else {
                continue;
            };
            if !Self::is_valid_answer(&query_msg, parsed.for_slice()) {
                continue;
            }
            let answer = Message::from_octets(Bytes::copy_from_slice(slice))
                .expect("validated slice octets");
            return Ok(answer.into());
        }
    }

    fn is_valid_answer(query: &Message<&[u8]>, answer: &Message<[u8]>) -> bool {
        let answer_header = answer.header();
        let answer_hcounts = answer.header_counts();

        if !answer_header.qr() || answer_header.id() != query.header().id() {
            return false;
        }

        // Servers rejecting malformed or EDNS queries (e.g. FORMERR, REFUSED, NOTIMP)
        // frequently reply with a 12-byte header-only packet (all section counts == 0).
        if answer_header.rcode() != Rcode::NOERROR
            && answer_hcounts.qdcount() == 0
            && answer_hcounts.ancount() == 0
            && answer_hcounts.nscount() == 0
            && answer_hcounts.arcount() == 0
        {
            return true;
        }

        answer.is_answer(query)
    }
}

#[derive(Debug)]
struct ServerList {
    servers: Vec<ServerInfo>,
    start: AtomicUsize,
}

impl Clone for ServerList {
    fn clone(&self) -> Self {
        Self {
            servers: self.servers.clone(),
            start: AtomicUsize::new(self.start.load(Ordering::Relaxed)),
        }
    }
}

impl ServerList {
    fn from_conf<F>(conf: &ResolvConf, filter: F) -> Self
    where
        F: Fn(&ServerConf) -> bool,
    {
        Self {
            servers: conf
                .servers
                .iter()
                .filter(|f| filter(f))
                .map(|s| {
                    let mut sc = s.clone();
                    sc.request_timeout = s.effective_timeout(&conf.options);
                    ServerInfo::new(sc)
                })
                .collect(),
            start: AtomicUsize::new(0),
        }
    }

    const fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    fn counter(&self, rotate: bool) -> ServerListCounter {
        let start = if rotate {
            self.start.fetch_add(1, Ordering::Relaxed)
        } else {
            self.start.load(Ordering::Relaxed)
        };
        ServerListCounter::new(self.servers.len(), start)
    }
}

#[derive(Clone, Copy, Debug)]
struct ServerListCounter {
    cur: usize,
    end: usize,
}

impl ServerListCounter {
    const fn new(len: usize, start: usize) -> Self {
        if len == 0 {
            return Self { cur: 0, end: 0 };
        }
        let cur = start % len;
        Self {
            cur,
            end: cur + len,
        }
    }

    const fn advance(&mut self) -> bool {
        let next = self.cur + 1;
        if next < self.end {
            self.cur = next;
            true
        } else {
            false
        }
    }

    fn info<'a>(&self, list: &'a ServerList) -> &'a ServerInfo {
        &list.servers[self.cur % list.servers.len()]
    }
}

//============ Testing =======================================================

#[cfg(test)]
mod tests {
    use super::*;
    use awak::net::TcpListener;
    use domain::base::iana::{Class, Rtype};
    use domain::base::{Serial, Ttl};
    use domain::rdata::{Aaaa, Cname, Soa, A};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;
    use std::time::Duration;

    fn build_dns_reply(
        req_bytes: &[u8],
        rcode: Rcode,
        tc: bool,
        aa: bool,
        ips: &[(IpAddr, u32)],
    ) -> Vec<u8> {
        let req = Message::from_octets(req_bytes).unwrap();
        let q = req.first_question().unwrap();

        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(req.header().id());
        builder.header_mut().set_qr(true);
        builder.header_mut().set_aa(aa);
        builder.header_mut().set_rd(req.header().rd());
        builder.header_mut().set_ra(true);
        builder.header_mut().set_tc(tc);
        builder.header_mut().set_rcode(rcode);

        let mut qb = builder.question();
        qb.push(q).unwrap();
        let mut ab = qb.answer();
        for &(ip, ttl) in ips {
            match (q.qtype(), ip) {
                (Rtype::A, IpAddr::V4(v4)) => {
                    ab.push((q.qname(), Class::IN, Ttl::from_secs(ttl), A::new(v4)))
                        .unwrap();
                }
                (Rtype::AAAA, IpAddr::V6(v6)) => {
                    ab.push((q.qname(), Class::IN, Ttl::from_secs(ttl), Aaaa::new(v6)))
                        .unwrap();
                }
                _ => {}
            }
        }
        ab.finish()
    }

    fn build_negative_soa_reply(
        req_bytes: &[u8],
        rcode: Rcode,
        soa_rr_ttl: u32,
        soa_minimum: u32,
    ) -> Vec<u8> {
        let req = Message::from_octets(req_bytes).unwrap();
        let q = req.first_question().unwrap();

        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(req.header().id());
        builder.header_mut().set_qr(true);
        builder.header_mut().set_aa(true);
        builder.header_mut().set_rd(req.header().rd());
        builder.header_mut().set_ra(true);
        builder.header_mut().set_rcode(rcode);

        let mut qb = builder.question();
        qb.push(q).unwrap();
        let mut auth = qb.authority();
        let zone = Name::<Vec<u8>>::from_str("example.").unwrap();
        let ns = Name::<Vec<u8>>::from_str("ns1.example.").unwrap();
        let mbox = Name::<Vec<u8>>::from_str("hostmaster.example.").unwrap();
        let soa = Soa::new(
            ns,
            mbox,
            Serial(1),
            Ttl::from_secs(3600),
            Ttl::from_secs(600),
            Ttl::from_secs(86400),
            Ttl::from_secs(soa_minimum),
        );
        auth.push((zone, Class::IN, Ttl::from_secs(soa_rr_ttl), soa))
            .unwrap();
        auth.finish()
    }

    #[test]
    fn udp_truncated_without_tcp_server_does_not_panic() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                let reply = build_dns_reply(&buf[..len], Rcode::NOERROR, true, false, &[]);
                server.send_to(&reply, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let qname = Name::<Bytes>::from_str("example.com").unwrap();
            let answer = resolver.query((&qname, Rtype::A)).await.unwrap();
            assert!(answer.is_truncated());
            server_task.await;
        });
    }

    #[test]
    fn udp_truncated_switches_to_tcp_and_resolves_dual_stack() {
        awak::block_on(async {
            let udp_server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let udp_addr = udp_server.local_addr().unwrap();
            let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();

            let v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
            let v6 = IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946,
            ));

            let udp_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                for _ in 0..2 {
                    let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::NOERROR, true, false, &[]);
                    udp_server.send_to(&reply, peer).await.unwrap();
                }
            });

            let tcp_task = awak::spawn(async move {
                for _ in 0..2 {
                    let (mut stream, _) = tcp_listener.accept().await.unwrap();
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await.unwrap();
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    let mut qbuf = vec![0u8; qlen];
                    stream.read_exact(&mut qbuf).await.unwrap();

                    let reply =
                        build_dns_reply(&qbuf, Rcode::NOERROR, false, true, &[(v4, 60), (v6, 60)]);
                    let rlen = (reply.len() as u16).to_be_bytes();
                    stream.write_all(&rlen).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.servers.push(ServerConf::new(udp_addr, Transport::Udp));
            conf.servers.push(ServerConf::new(tcp_addr, Transport::Tcp));
            let resolver = Resolver::from_conf(conf);

            // Default IpStrategy::Ipv6AndIpv4 returns IPv6 before IPv4.
            let ips = resolver.lookup_host("example.com").await.unwrap();
            assert_eq!(ips, vec![v6, v4]);

            // Canonical case-insensitive + trailing-dot cache hit (no extra upstream packets).
            let cached = resolver.lookup_host("EXAMPLE.COM.").await.unwrap();
            assert_eq!(cached, ips);

            udp_task.await;
            tcp_task.await;
        });
    }

    #[test]
    fn ip_strategy_variants_and_single_request() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                // 1) Ipv4AndIpv6 + single_request=true -> 2 queries
                // 2) Ipv4Only -> 1 query
                // 3) Ipv6Only -> 1 query
                for _ in 0..4 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(
                        &buf[..len],
                        Rcode::NOERROR,
                        false,
                        false,
                        &[(v4, 60), (v6, 60)],
                    );
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            // Ipv4AndIpv6 + single_request
            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4AndIpv6;
            conf.options.single_request = true;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver_v4_first = Resolver::from_conf(conf);
            assert_eq!(
                resolver_v4_first.lookup_host("dual.example").await.unwrap(),
                vec![v4, v6]
            );

            // Ipv4Only (only 1 packet sent)
            let mut conf_v4 = ResolvConf::new();
            conf_v4.options.attempts = 1;
            conf_v4.options.ip_strategy = IpStrategy::Ipv4Only;
            conf_v4.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver_v4 = Resolver::from_conf(conf_v4);
            assert_eq!(
                resolver_v4.lookup_host("v4only.example").await.unwrap(),
                vec![v4]
            );

            // Ipv6Only (only 1 packet sent)
            let mut conf_v6 = ResolvConf::new();
            conf_v6.options.attempts = 1;
            conf_v6.options.ip_strategy = IpStrategy::Ipv6Only;
            conf_v6.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver_v6 = Resolver::from_conf(conf_v6);
            assert_eq!(
                resolver_v6.lookup_host("v6only.example").await.unwrap(),
                vec![v6]
            );

            server_task.await;
        });
    }

    #[test]
    fn tcp_premature_eof_returns_error() {
        awak::block_on(async {
            let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();

            let tcp_task = awak::spawn(async move {
                for _ in 0..2 {
                    let (mut stream, _) = tcp_listener.accept().await.unwrap();
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await.unwrap();
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    let mut qbuf = vec![0u8; qlen];
                    stream.read_exact(&mut qbuf).await.unwrap();

                    let reply = build_dns_reply(&qbuf, Rcode::NOERROR, false, false, &[]);
                    stream.write_all(&200u16.to_be_bytes()).await.unwrap();
                    stream.write_all(&reply[..12]).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.use_vc = true;
            conf.servers.push(ServerConf::new(tcp_addr, Transport::Tcp));
            let resolver = Resolver::from_conf(conf);

            let err = resolver.lookup_host("example.com").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            tcp_task.await;
        });
    }

    #[test]
    fn servfail_and_nxdomain_without_soa_are_not_cached() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];

                // 1st lookup_host (A + AAAA): SERVFAIL
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::SERVFAIL, false, false, &[]);
                    server.send_to(&reply, peer).await.unwrap();
                }

                // 2nd lookup_host (A + AAAA): NXDOMAIN without SOA -> RFC 2308 §5 must NOT cache
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::NXDOMAIN, false, false, &[]);
                    server.send_to(&reply, peer).await.unwrap();
                }

                // 3rd lookup_host (A + AAAA): recovers with NOERROR
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(
                        &buf[..len],
                        Rcode::NOERROR,
                        false,
                        false,
                        &[(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 60)],
                    );
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            assert!(resolver.lookup_host("recover.example").await.is_err());

            let err = resolver.lookup_host("recover.example").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);

            let ips = resolver.lookup_host("recover.example").await.unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);

            server_task.await;
        });
    }

    #[test]
    fn ip_literal_bypass_and_zero_ttl_not_cached_even_with_min_ttl() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                for last_octet in [10u8, 20u8] {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(
                        &buf[..len],
                        Rcode::NOERROR,
                        false,
                        false,
                        &[(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)), 0)],
                    );
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.options.min_cache_ttl = Duration::from_secs(30);
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            assert_eq!(
                resolver.lookup_host("127.0.0.1").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
            );
            assert_eq!(
                resolver.lookup_host("::1").await.unwrap(),
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
            );

            // TTL=0 must never be cached even when min_cache_ttl > 0.
            let ips1 = resolver.lookup_host("dynamic.example").await.unwrap();
            let ips2 = resolver.lookup_host("dynamic.example").await.unwrap();
            assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))]);
            assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20))]);

            server_task.await;
        });
    }

    #[test]
    fn cname_chain_respects_shortest_cname_ttl() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                for last_octet in [1u8, 2u8] {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let req = Message::from_octets(&buf[..len]).unwrap();
                    let q = req.first_question().unwrap();

                    let mut builder = MessageBuilder::new_vec();
                    builder.header_mut().set_id(req.header().id());
                    builder.header_mut().set_qr(true);
                    builder.header_mut().set_rd(true);
                    builder.header_mut().set_ra(true);
                    let mut qb = builder.question();
                    qb.push(q).unwrap();

                    let target = Name::<Vec<u8>>::from_str("cdn.example.").unwrap();
                    let mut ab = qb.answer();
                    // Short CNAME TTL = 1s, long A TTL = 300s
                    ab.push((
                        q.qname(),
                        Class::IN,
                        Ttl::from_secs(1),
                        Cname::new(target.clone()),
                    ))
                    .unwrap();
                    ab.push((
                        &target,
                        Class::IN,
                        Ttl::from_secs(300),
                        A::new(Ipv4Addr::new(203, 0, 113, last_octet)),
                    ))
                    .unwrap();
                    let reply = ab.finish();
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let first = resolver.lookup_host("app.example").await.unwrap();
            let hit = resolver.lookup_host("app.example").await.unwrap();
            assert_eq!(first, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))]);
            assert_eq!(hit, first);

            // Wait for the 1s CNAME TTL to expire (would fail if 300s A TTL were used).
            awak::time::delay_for(Duration::from_millis(1100)).await;

            let refreshed = resolver.lookup_host("app.example").await.unwrap();
            assert_eq!(refreshed, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))]);

            server_task.await;
        });
    }

    #[test]
    fn cname_loop_returns_error() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                let req = Message::from_octets(&buf[..len]).unwrap();
                let q = req.first_question().unwrap();

                let mut builder = MessageBuilder::new_vec();
                builder.header_mut().set_id(req.header().id());
                builder.header_mut().set_qr(true);
                builder.header_mut().set_rd(true);
                builder.header_mut().set_ra(true);
                let mut qb = builder.question();
                qb.push(q).unwrap();

                let a_name = Name::<Vec<u8>>::from_str("loop-a.example.").unwrap();
                let b_name = Name::<Vec<u8>>::from_str("loop-b.example.").unwrap();
                let mut ab = qb.answer();
                ab.push((
                    &a_name,
                    Class::IN,
                    Ttl::from_secs(60),
                    Cname::new(b_name.clone()),
                ))
                .unwrap();
                ab.push((&b_name, Class::IN, Ttl::from_secs(60), Cname::new(a_name)))
                    .unwrap();
                let reply = ab.finish();
                server.send_to(&reply, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let err = resolver.lookup_host("loop-a.example").await.unwrap_err();
            assert!(err.to_string().contains("CNAME loop"));

            server_task.await;
        });
    }

    #[test]
    fn nxdomain_and_nodata_with_soa_negative_cache() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_srv = Arc::clone(&hits);

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                // 1) NXDOMAIN with SOA (rr_ttl=300, minimum=1 -> cached for 1s)
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let reply = build_negative_soa_reply(&buf[..len], Rcode::NXDOMAIN, 300, 1);
                server.send_to(&reply, peer).await.unwrap();

                // 2) NODATA (NOERROR empty answer + SOA minimum=60)
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let reply = build_negative_soa_reply(&buf[..len], Rcode::NOERROR, 300, 60);
                server.send_to(&reply, peer).await.unwrap();

                // 3) After 1.1s NXDOMAIN entry expires and recovers with A record
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let reply = build_dns_reply(
                    &buf[..len],
                    Rcode::NOERROR,
                    false,
                    false,
                    &[(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 60)],
                );
                server.send_to(&reply, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            // First NXDOMAIN hits upstream; second hits negative cache.
            assert_eq!(
                resolver
                    .lookup_host("missing.example")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                resolver
                    .lookup_host("missing.example")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            // First NODATA hits upstream; second hits negative cache.
            assert!(resolver
                .lookup_host("nodata.example")
                .await
                .unwrap()
                .is_empty());
            assert!(resolver
                .lookup_host("nodata.example")
                .await
                .unwrap()
                .is_empty());
            assert_eq!(hits.load(Ordering::SeqCst), 2);

            // Wait for SOA minimum=1s on missing.example to expire.
            awak::time::delay_for(Duration::from_millis(1100)).await;
            let recovered = resolver.lookup_host("missing.example").await.unwrap();
            assert_eq!(recovered, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]);
            assert_eq!(hits.load(Ordering::SeqCst), 3);

            server_task.await;
        });
    }

    #[test]
    fn cached_answer_clears_aa_and_decrements_ttl() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                let reply = build_dns_reply(
                    &buf[..len],
                    Rcode::NOERROR,
                    false,
                    true,
                    &[(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 30)],
                );
                server.send_to(&reply, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let q_upper = Name::<Bytes>::from_str("MixedCase.Example").unwrap();
            let ans1 = resolver.query((&q_upper, Rtype::A)).await.unwrap();
            assert!(!ans1.header().aa(), "cached answer must clear AA flag");
            assert_eq!(
                ans1.first_question().unwrap().qname().to_string(),
                "MixedCase.Example"
            );

            awak::time::delay_for(Duration::from_millis(1100)).await;

            let q_lower = Name::<Bytes>::from_str("mixedcase.example").unwrap();
            let ans2 = resolver.query((&q_lower, Rtype::A)).await.unwrap();
            assert!(!ans2.header().aa());
            assert_eq!(
                ans2.first_question().unwrap().qname().to_string(),
                "mixedcase.example"
            );
            let rr = ans2.answer().unwrap().next().unwrap().unwrap();
            assert!(
                rr.ttl().as_secs() <= 29,
                "expected decremented TTL <= 29, got {}",
                rr.ttl().as_secs()
            );

            server_task.await;
        });
    }

    #[test]
    fn singleflight_deduplicates_concurrent_queries_and_survives_cancel() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();
            let upstream_queries = Arc::new(AtomicUsize::new(0));
            let upstream_queries_srv = Arc::clone(&upstream_queries);

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                // Expect only 1 A + 1 AAAA packet despite 32 concurrent lookup_host calls!
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    upstream_queries_srv.fetch_add(1, Ordering::SeqCst);
                    let reply = build_dns_reply(
                        &buf[..len],
                        Rcode::NOERROR,
                        false,
                        false,
                        &[
                            (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 60),
                            (
                                IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1)),
                                60,
                            ),
                        ],
                    );
                    // Delay reply so all 32 callers join the inflight entry and task #0 times out.
                    awak::time::delay_for(Duration::from_millis(80)).await;
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let r0 = resolver.clone();
            let cancelled = awak::spawn(async move {
                timeout(
                    Duration::from_millis(15),
                    r0.lookup_host("stampede.example"),
                )
                .await
            });

            let mut tasks = Vec::new();
            for i in 0..31 {
                let r = resolver.clone();
                let name = if i % 2 == 0 {
                    "stampede.example"
                } else {
                    "STAMPEDE.EXAMPLE."
                };
                tasks.push(awak::spawn(async move { r.lookup_host(name).await }));
            }

            assert!(cancelled.await.is_err(), "first waiter should time out");
            for task in tasks {
                let ips = task.await.unwrap();
                assert_eq!(ips.len(), 2);
            }

            assert_eq!(
                upstream_queries.load(Ordering::SeqCst),
                2,
                "32 concurrent dual-stack lookups must coalesce into 1 A + 1 AAAA upstream query"
            );

            server_task.await;
        });
    }

    #[test]
    fn cname_loop_with_bogus_record_and_dangling_cname_are_not_cached() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];

                // 1) CNAME loop + unrelated A record -> must error AND must NOT enter positive cache
                {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let req = Message::from_octets(&buf[..len]).unwrap();
                    let q = req.first_question().unwrap();

                    let mut builder = MessageBuilder::new_vec();
                    builder.header_mut().set_id(req.header().id());
                    builder.header_mut().set_qr(true);
                    builder.header_mut().set_rd(true);
                    builder.header_mut().set_ra(true);
                    let mut qb = builder.question();
                    qb.push(q).unwrap();

                    let a_name = Name::<Vec<u8>>::from_str("loop2-a.example.").unwrap();
                    let b_name = Name::<Vec<u8>>::from_str("loop2-b.example.").unwrap();
                    let bogus = Name::<Vec<u8>>::from_str("unrelated.example.").unwrap();
                    let mut ab = qb.answer();
                    ab.push((
                        &a_name,
                        Class::IN,
                        Ttl::from_secs(300),
                        Cname::new(b_name.clone()),
                    ))
                    .unwrap();
                    ab.push((&b_name, Class::IN, Ttl::from_secs(300), Cname::new(a_name)))
                        .unwrap();
                    ab.push((
                        &bogus,
                        Class::IN,
                        Ttl::from_secs(300),
                        A::new(Ipv4Addr::new(192, 0, 2, 99)),
                    ))
                    .unwrap();
                    server.send_to(&ab.finish(), peer).await.unwrap();
                }

                // 2) Second query for loop2-a.example must hit upstream (not cached) and recover
                {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(
                        &buf[..len],
                        Rcode::NOERROR,
                        false,
                        false,
                        &[(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100)), 60)],
                    );
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            assert!(resolver.lookup_host("loop2-a.example").await.is_err());
            let recovered = resolver.lookup_host("loop2-a.example").await.unwrap();
            assert_eq!(recovered, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100))]);

            server_task.await;
        });
    }

    #[test]
    fn edns_badvers_header_only_formerr_and_refused_failover() {
        awak::block_on(async {
            let srv1 = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr1 = srv1.local_addr().unwrap();
            let srv2 = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr2 = srv2.local_addr().unwrap();

            // Server 1:
            // - 1st packet (EDNS): replies with 12-byte header-only FORMERR (qdcount == 0)
            // - 2nd packet (no EDNS): replies with REFUSED -> triggers failover to Server 2
            let task1 = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = srv1.recv_from(&mut buf).await.unwrap();
                let req1 = Message::from_octets(&buf[..len]).unwrap();
                assert_eq!(req1.header_counts().arcount(), 1);
                let mut hdr_only = MessageBuilder::new_vec();
                hdr_only.header_mut().set_id(req1.header().id());
                hdr_only.header_mut().set_qr(true);
                hdr_only.header_mut().set_rcode(Rcode::FORMERR);
                srv1.send_to(&hdr_only.finish(), peer).await.unwrap();

                let (len, peer) = srv1.recv_from(&mut buf).await.unwrap();
                let req2 = Message::from_octets(&buf[..len]).unwrap();
                assert_eq!(req2.header_counts().arcount(), 0);
                let refused = build_dns_reply(&buf[..len], Rcode::REFUSED, false, false, &[]);
                srv1.send_to(&refused, peer).await.unwrap();
            });

            // Server 2:
            // - 1st packet (EDNS): replies with EDNS OptRcode::BADVERS
            // - 2nd packet (no EDNS): replies with NOERROR + A record
            let task2 = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = srv2.recv_from(&mut buf).await.unwrap();
                let req1 = Message::from_octets(&buf[..len]).unwrap();
                assert_eq!(req1.header_counts().arcount(), 1);
                let q = req1.first_question().unwrap();
                let mut builder = MessageBuilder::new_vec();
                builder.header_mut().set_id(req1.header().id());
                builder.header_mut().set_qr(true);
                let mut qb = builder.question();
                qb.push(q).unwrap();
                let mut add = qb.additional();
                add.opt(|opt| {
                    opt.set_rcode(OptRcode::BADVERS);
                    Ok(())
                })
                .unwrap();
                srv2.send_to(&add.finish(), peer).await.unwrap();

                let (len, peer) = srv2.recv_from(&mut buf).await.unwrap();
                let req2 = Message::from_octets(&buf[..len]).unwrap();
                assert_eq!(req2.header_counts().arcount(), 0);
                let ok = build_dns_reply(
                    &buf[..len],
                    Rcode::NOERROR,
                    false,
                    false,
                    &[(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 60)],
                );
                srv2.send_to(&ok, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.servers.push(ServerConf::new(addr1, Transport::Udp));
            conf.servers.push(ServerConf::new(addr2, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let ips = resolver.lookup_host("edns-failover.example").await.unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);

            task1.await;
            task2.await;
        });
    }

    #[test]
    fn options_timeout_applies_without_finalize() {
        awak::block_on(async {
            let silent_server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = silent_server.local_addr().unwrap();

            let mut conf = ResolvConf::new();
            conf.options.timeout = Duration::from_millis(60);
            conf.options.attempts = 1;
            conf.options.ip_strategy = IpStrategy::Ipv4Only;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let started = std::time::Instant::now();
            let err = resolver.lookup_host("silent.example").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(
                started.elapsed() < Duration::from_millis(800),
                "expected ~60ms timeout without finalize(), took {:?}",
                started.elapsed()
            );
        });
    }

    #[test]
    fn ipv6_upstream_udp_tcp_and_dual_stack_aaaa_only() {
        awak::block_on(async {
            let Ok(udp_server) = UdpSocket::bind("[::1]:0") else {
                // Skip gracefully on environments where IPv6 loopback is disabled.
                return;
            };
            let udp_addr = udp_server.local_addr().unwrap();
            let tcp_listener = TcpListener::bind("[::1]:0").await.unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();

            let v6_udp = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10));
            let v6_tcp = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20));

            let udp_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                // 1) v6-udp.example (dual-stack: AAAA -> v6_udp, A -> NODATA empty NOERROR)
                for _ in 0..2 {
                    let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
                    let reply =
                        build_dns_reply(&buf[..len], Rcode::NOERROR, false, false, &[(v6_udp, 60)]);
                    udp_server.send_to(&reply, peer).await.unwrap();
                }
                // 2) v6-tcp.example (dual-stack: UDP truncated -> falls back to IPv6 TCP)
                for _ in 0..2 {
                    let (len, peer) = udp_server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::NOERROR, true, false, &[]);
                    udp_server.send_to(&reply, peer).await.unwrap();
                }
            });

            let tcp_task = awak::spawn(async move {
                for _ in 0..2 {
                    let (mut stream, _) = tcp_listener.accept().await.unwrap();
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await.unwrap();
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    let mut qbuf = vec![0u8; qlen];
                    stream.read_exact(&mut qbuf).await.unwrap();

                    let reply =
                        build_dns_reply(&qbuf, Rcode::NOERROR, false, false, &[(v6_tcp, 60)]);
                    let rlen = (reply.len() as u16).to_be_bytes();
                    stream.write_all(&rlen).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.servers.push(ServerConf::new(udp_addr, Transport::Udp));
            conf.servers.push(ServerConf::new(tcp_addr, Transport::Tcp));
            let resolver = Resolver::from_conf(conf);

            assert_eq!(
                resolver.lookup_host("v6-udp.example").await.unwrap(),
                vec![v6_udp]
            );
            assert_eq!(
                resolver.lookup_host("v6-tcp.example").await.unwrap(),
                vec![v6_tcp]
            );

            udp_task.await;
            tcp_task.await;
        });
    }

    #[test]
    fn custom_connector_and_truncated_udp_fallback_when_tcp_closed() {
        #[derive(Default)]
        struct CountingConnector {
            udp_calls: Arc<AtomicUsize>,
            tcp_calls: Arc<AtomicUsize>,
        }

        impl Connector for CountingConnector {
            fn connect_udp(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
                self.udp_calls.fetch_add(1, Ordering::Relaxed);
                DefaultConnector.connect_udp(addr)
            }

            fn connect_tcp(
                &self,
                addr: SocketAddr,
            ) -> impl Future<Output = io::Result<TcpStream>> + Send {
                self.tcp_calls.fetch_add(1, Ordering::Relaxed);
                DefaultConnector.connect_tcp(addr)
            }
        }

        awak::block_on(async {
            let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = udp_srv.local_addr().unwrap();
            let expected_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

            let udp_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
                // Reply with TC=1 while no TCP server is listening on `addr`.
                let reply = build_dns_reply(
                    &buf[..len],
                    Rcode::NOERROR,
                    true,
                    false,
                    &[(expected_ip, 60)],
                );
                udp_srv.send_to(&reply, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.options.timeout = Duration::from_millis(500);
            conf.options.attempts = 1;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            conf.servers.push(ServerConf::new(addr, Transport::Tcp));
            conf.finalize();

            let connector = CountingConnector::default();
            let udp_calls = Arc::clone(&connector.udp_calls);
            let tcp_calls = Arc::clone(&connector.tcp_calls);
            let resolver = Resolver::from_conf(conf).with_connector(connector);

            let qname = Name::<Bytes>::from_str("tc-fallback.example").unwrap();
            let ans = resolver.query((&qname, Rtype::A)).await.unwrap();
            assert!(ans.is_truncated());
            assert_eq!(udp_calls.load(Ordering::Relaxed), 1);
            assert_eq!(tcp_calls.load(Ordering::Relaxed), 1);
            assert!(ans.as_slice().len() >= 12);

            udp_task.await;
        });
    }
}
