use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use awak::{
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use domain::base::iana::{Rcode, Rtype};
use domain::base::message::Message;
use domain::base::message_builder::{AdditionalBuilder, MessageBuilder, StreamTarget};
use domain::base::name::{Name, ToName};
use domain::base::question::Question;
use domain::rdata::{Aaaa, A};
use futures_util::{AsyncReadExt, AsyncWriteExt};
use lru_time_cache::LruCache;

const DEFAULT_CACHE_EXPIRE: Duration = Duration::from_secs(10 * 60);
const DEFAULT_CACHE_CAPACITY: usize = 1024;

mod conf;

pub use conf::{ResolvConf, ResolvOptions};
use conf::{ServerConf, Transport};

pub struct Resolver {
    preferred: ServerList,
    stream: ServerList,
    options: ResolvOptions,
    lru_cache: Mutex<LruCache<String, (Vec<IpAddr>, Instant)>>,
}

impl Resolver {
    pub fn new() -> Self {
        Self::from_conf(ResolvConf::default())
    }

    pub fn from_conf(conf: ResolvConf) -> Self {
        Resolver {
            preferred: ServerList::from_conf(&conf, |s| s.transport.is_preferred()),
            stream: ServerList::from_conf(&conf, |s| s.transport.is_stream()),
            options: conf.options,
            lru_cache: Mutex::new(LruCache::with_expiry_duration_and_capacity(
                DEFAULT_CACHE_EXPIRE,
                DEFAULT_CACHE_CAPACITY,
            )),
        }
    }

    fn options(&self) -> &ResolvOptions {
        &self.options
    }

    pub async fn query<N: ToName, Q: Into<Question<N>>>(&self, question: Q) -> io::Result<Answer> {
        Query::new(self)?
            .run(Query::create_message(question.into(), self.options.recurse))
            .await
    }

    fn try_resolve_from_cache(&self, key: &str) -> Option<Vec<IpAddr>> {
        let mut cache = self.lru_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ips, expire_at)) = cache.get(key) {
            if Instant::now() < *expire_at {
                return Some(ips.clone());
            }
            cache.remove(key);
        }
        None
    }

    fn insert_into_cache(&self, key: &str, val: Vec<IpAddr>, ttl: Duration) {
        if val.is_empty() || ttl.is_zero() {
            return;
        }
        let ttl = ttl.min(DEFAULT_CACHE_EXPIRE);
        let expire_at = Instant::now() + ttl;
        let mut cache = self.lru_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(key.to_string(), (val, expire_at));
    }

    pub async fn lookup_host<T: AsRef<str>>(&self, host: T) -> io::Result<Vec<IpAddr>> {
        let host = host.as_ref();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let cache_key = normalize_cache_key(host);
        if let Some(v) = self.try_resolve_from_cache(&cache_key) {
            return Ok(v);
        }

        let qname = Name::<Vec<u8>>::from_str(host)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let (res_a, res_aaaa) = if self.options.single_request {
            let a = self.query((&qname, Rtype::A)).await;
            let aaaa = self.query((&qname, Rtype::AAAA)).await;
            (a, aaaa)
        } else {
            futures_util::future::join(
                self.query((&qname, Rtype::A)),
                self.query((&qname, Rtype::AAAA)),
            )
            .await
        };

        let v4 = eval_answer(res_a);
        let v6 = eval_answer(res_aaaa);

        let all_ok = v4.is_ok() && v6.is_ok();
        let (first, second) = if self.options.use_inet6 {
            (v6, v4)
        } else {
            (v4, v6)
        };

        let mut ips = Vec::new();
        let mut min_ttl: Option<Duration> = None;
        let mut non_not_found_err: Option<io::Error> = None;
        let mut last_err: Option<io::Error> = None;

        for res in [first, second] {
            match res {
                Ok((family_ips, family_ttl)) => {
                    ips.extend(family_ips);
                    if let Some(ttl) = family_ttl {
                        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                    }
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::NotFound && non_not_found_err.is_none() {
                        non_not_found_err = Some(err);
                    } else if last_err.is_none() {
                        last_err = Some(err);
                    }
                }
            }
        }

        if ips.is_empty() {
            if let Some(err) = non_not_found_err.or(last_err) {
                return Err(err);
            }
        } else if all_ok {
            if let Some(ttl) = min_ttl {
                self.insert_into_cache(&cache_key, ips.clone(), ttl);
            }
        }

        Ok(ips)
    }

    pub async fn query_message(&self, message: QueryMessage) -> io::Result<Answer> {
        Query::new(self)?.run(message).await
    }
}

fn eval_answer(res: io::Result<Answer>) -> io::Result<(Vec<IpAddr>, Option<Duration>)> {
    let answer = res?;
    match answer.header().rcode() {
        Rcode::NOERROR => {}
        Rcode::NXDOMAIN => return Err(io::Error::new(io::ErrorKind::NotFound, "no such host")),
        rcode => {
            return Err(io::Error::other(format!(
                "dns query failed with rcode: {}",
                rcode
            )));
        }
    }

    let msg = answer.for_slice();
    let name = msg.canonical_name();
    let records = msg
        .answer()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let mut ips = Vec::new();
    let mut min_ttl: Option<Duration> = None;
    for record in records.flatten() {
        if Some(record.owner()) != name {
            continue;
        }
        let ip = if let Ok(Some(rec)) = record.to_record::<A>() {
            IpAddr::V4(rec.data().addr())
        } else if let Ok(Some(rec)) = record.to_record::<Aaaa>() {
            IpAddr::V6(rec.data().addr())
        } else {
            continue;
        };
        ips.push(ip);
        let ttl = Duration::from_secs(u64::from(record.ttl().as_secs()));
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
    }
    Ok((ips, min_ttl))
}

fn normalize_cache_key(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Query<'a> {
    resolver: &'a Resolver,
    preferred: bool,
    attempt: usize,
    counter: ServerListCounter,
    error: io::Result<Answer>,
}

impl<'a> Query<'a> {
    pub fn new(resolver: &'a Resolver) -> io::Result<Self> {
        let (preferred, counter) = if resolver.options().use_vc || resolver.preferred.is_empty() {
            if resolver.stream.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no servers available",
                ));
            }
            (false, resolver.stream.counter(resolver.options().rotate))
        } else {
            (true, resolver.preferred.counter(resolver.options().rotate))
        };
        Ok(Query {
            resolver,
            preferred,
            attempt: 0,
            counter,
            error: Err(io::Error::new(io::ErrorKind::TimedOut, "all timed out")),
        })
    }

    pub async fn run(mut self, mut message: QueryMessage) -> io::Result<Answer> {
        let manage_edns = message.counts().arcount() == 0;
        loop {
            match self.run_query(&mut message, manage_edns).await {
                Ok(answer) => {
                    if answer.header().rcode() == Rcode::FORMERR
                        && manage_edns
                        && self.current_server().does_edns()
                    {
                        self.current_server().disable_edns();
                        continue;
                    } else if answer.header().rcode() == Rcode::SERVFAIL {
                        self.update_error_servfail(answer);
                    } else if answer.header().tc()
                        && self.preferred
                        && !self.resolver.options().ign_tc
                    {
                        if self.switch_to_stream() {
                            continue;
                        } else {
                            return Ok(answer);
                        }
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

    async fn run_query(
        &mut self,
        message: &mut QueryMessage,
        manage_edns: bool,
    ) -> io::Result<Answer> {
        let server = self.current_server();
        server.prepare_message(message, manage_edns);
        server.query(message).await
    }

    fn current_server(&self) -> &ServerInfo {
        let list = if self.preferred {
            &self.resolver.preferred
        } else {
            &self.resolver.stream
        };
        self.counter.info(list)
    }

    fn update_error(&mut self, err: io::Error) {
        if err.kind() != io::ErrorKind::TimedOut && self.error.is_err() {
            self.error = Err(err)
        }
    }

    fn update_error_servfail(&mut self, answer: Answer) {
        self.error = Ok(answer)
    }

    fn switch_to_stream(&mut self) -> bool {
        if !self.preferred || self.resolver.stream.is_empty() {
            return false;
        }
        self.preferred = false;
        self.attempt = 0;
        self.counter = self.resolver.stream.counter(self.resolver.options().rotate);
        true
    }

    fn next_server(&mut self) -> bool {
        if self.counter.next() {
            return true;
        }
        self.attempt += 1;
        if self.attempt >= self.resolver.options().attempts {
            return false;
        }
        self.counter = if self.preferred {
            self.resolver
                .preferred
                .counter(self.resolver.options().rotate)
        } else {
            self.resolver.stream.counter(self.resolver.options().rotate)
        };
        true
    }
}

pub type QueryMessage = AdditionalBuilder<StreamTarget<Vec<u8>>>;

#[derive(Clone)]
pub struct Answer {
    message: Message<Vec<u8>>,
}

impl Answer {
    pub fn is_final(&self) -> bool {
        (self.message.header().rcode() == Rcode::NOERROR
            || self.message.header().rcode() == Rcode::NXDOMAIN)
            && !self.message.header().tc()
    }

    pub fn is_truncated(&self) -> bool {
        self.message.header().tc()
    }

    pub fn into_message(self) -> Message<Vec<u8>> {
        self.message
    }
}

impl From<Message<Vec<u8>>> for Answer {
    fn from(message: Message<Vec<u8>>) -> Self {
        Answer { message }
    }
}

#[derive(Clone, Debug)]
struct ServerInfo {
    conf: ServerConf,
    edns: Arc<AtomicBool>,
}

impl ServerInfo {
    pub fn does_edns(&self) -> bool {
        self.edns.load(Ordering::Relaxed)
    }

    pub fn disable_edns(&self) {
        self.edns.store(false, Ordering::Relaxed);
    }

    pub fn prepare_message(&self, query: &mut QueryMessage, manage_edns: bool) {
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

    pub async fn query(&self, query: &QueryMessage) -> io::Result<Answer> {
        let res = match self.conf.transport {
            Transport::Udp => {
                timeout(
                    self.conf.request_timeout,
                    Self::udp_query(query, self.conf.addr, self.conf.recv_size),
                )
                .await
            }
            Transport::Tcp => {
                timeout(
                    self.conf.request_timeout,
                    Self::tcp_query(query, self.conf.addr),
                )
                .await
            }
        };
        match res {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "request timed out")),
        }
    }

    pub async fn tcp_query(query: &QueryMessage, addr: SocketAddr) -> io::Result<Answer> {
        let sock = &mut TcpStream::connect(addr).await?;
        sock.write_all(query.as_target().as_stream_slice()).await?;

        loop {
            let mut len_buf = [0u8; 2];
            sock.read_exact(&mut len_buf).await?;
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut buf = vec![0u8; len];
            sock.read_exact(&mut buf).await?;
            if let Ok(answer) = Message::from_octets(buf) {
                if answer.is_answer(&query.as_message()) {
                    return Ok(answer.into());
                }
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short buf"));
            }
        }
    }

    pub async fn udp_query(
        query: &QueryMessage,
        addr: SocketAddr,
        recv_size: usize,
    ) -> io::Result<Answer> {
        let sock = Self::udp_bind(addr.is_ipv4())?;
        sock.connect(addr)?;
        let dgram = query.as_target().as_dgram_slice();
        let sent = sock.send(dgram).await?;
        if sent != dgram.len() {
            return Err(io::Error::other("short UDP send"));
        }
        loop {
            let mut buf = vec![0; recv_size];
            let len = sock.recv(&mut buf).await?;
            buf.truncate(len);
            let answer = match Message::from_octets(buf) {
                Ok(answer) => answer,
                Err(_) => continue,
            };
            if !answer.is_answer(&query.as_message()) {
                continue;
            }
            return Ok(answer.into());
        }
    }

    fn udp_bind(v4: bool) -> io::Result<UdpSocket> {
        let local: SocketAddr = if v4 {
            ([0u8; 4], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        UdpSocket::bind(local)
    }
}

impl From<ServerConf> for ServerInfo {
    fn from(conf: ServerConf) -> Self {
        ServerInfo {
            conf,
            edns: Arc::new(AtomicBool::new(true)),
        }
    }
}

impl<'a> From<&'a ServerConf> for ServerInfo {
    fn from(conf: &'a ServerConf) -> Self {
        conf.clone().into()
    }
}

#[derive(Clone, Debug)]
struct ServerList {
    servers: Vec<ServerInfo>,
    start: Arc<AtomicUsize>,
}

impl ServerList {
    pub fn from_conf<F>(conf: &ResolvConf, filter: F) -> Self
    where
        F: Fn(&ServerConf) -> bool,
    {
        ServerList {
            servers: {
                conf.servers
                    .iter()
                    .filter(|f| filter(f))
                    .map(Into::into)
                    .collect()
            },
            start: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    pub fn counter(&self, rotate: bool) -> ServerListCounter {
        let res = ServerListCounter::new(self);
        if rotate {
            self.rotate()
        }
        res
    }

    pub fn iter(&self) -> ServerListIter<'_> {
        ServerListIter::new(self)
    }

    pub fn rotate(&self) {
        self.start.fetch_add(1, Ordering::SeqCst);
    }
}

impl<'a> IntoIterator for &'a ServerList {
    type Item = &'a ServerInfo;
    type IntoIter = ServerListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl Deref for ServerList {
    type Target = [ServerInfo];

    fn deref(&self) -> &Self::Target {
        self.servers.as_ref()
    }
}

#[derive(Clone, Debug)]
struct ServerListCounter {
    cur: usize,
    end: usize,
}

impl ServerListCounter {
    fn new(list: &ServerList) -> Self {
        if list.servers.is_empty() {
            return ServerListCounter { cur: 0, end: 0 };
        }

        let start = list.start.load(Ordering::Relaxed) % list.servers.len();
        ServerListCounter {
            cur: start,
            end: start + list.servers.len(),
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> bool {
        let next = self.cur + 1;
        if next < self.end {
            self.cur = next;
            true
        } else {
            false
        }
    }

    pub fn info<'a>(&self, list: &'a ServerList) -> &'a ServerInfo {
        &list[self.cur % list.servers.len()]
    }
}

#[derive(Clone, Debug)]
struct ServerListIter<'a> {
    servers: &'a ServerList,
    counter: ServerListCounter,
}

impl<'a> ServerListIter<'a> {
    fn new(list: &'a ServerList) -> Self {
        ServerListIter {
            servers: list,
            counter: ServerListCounter::new(list),
        }
    }
}

impl<'a> Iterator for ServerListIter<'a> {
    type Item = &'a ServerInfo;

    fn next(&mut self) -> Option<Self::Item> {
        if self.counter.cur < self.counter.end {
            let item = self.counter.info(self.servers);
            self.counter.cur += 1;
            Some(item)
        } else {
            None
        }
    }
}

impl Deref for Answer {
    type Target = Message<Vec<u8>>;

    fn deref(&self) -> &Self::Target {
        &self.message
    }
}

impl AsRef<Message<Vec<u8>>> for Answer {
    fn as_ref(&self) -> &Message<Vec<u8>> {
        &self.message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use awak::net::TcpListener;
    use domain::base::iana::Class;
    use domain::base::Ttl;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build_dns_reply(req_bytes: &[u8], rcode: Rcode, tc: bool, ips: &[(IpAddr, u32)]) -> Vec<u8> {
        let req = Message::from_octets(req_bytes).unwrap();
        let q = req.first_question().unwrap();

        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(req.header().id());
        builder.header_mut().set_qr(true);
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

    #[test]
    fn udp_truncated_without_tcp_server_does_not_panic() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                let reply = build_dns_reply(&buf[..len], Rcode::NOERROR, true, &[]);
                server.send_to(&reply, peer).await.unwrap();
            });

            let mut conf = ResolvConf::new();
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            let qname = Name::<Vec<u8>>::from_str("example.com").unwrap();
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
                    let reply = build_dns_reply(&buf[..len], Rcode::NOERROR, true, &[]);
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
                        build_dns_reply(&qbuf, Rcode::NOERROR, false, &[(v4, 60), (v6, 60)]);
                    let rlen = (reply.len() as u16).to_be_bytes();
                    stream.write_all(&rlen).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.servers.push(ServerConf::new(udp_addr, Transport::Udp));
            conf.servers.push(ServerConf::new(tcp_addr, Transport::Tcp));
            let resolver = Resolver::from_conf(conf);

            let ips = resolver.lookup_host("example.com").await.unwrap();
            assert_eq!(ips, vec![v4, v6]);

            // Normalized cache hit (no extra upstream calls needed)
            let cached = resolver.lookup_host("EXAMPLE.COM.").await.unwrap();
            assert_eq!(cached, ips);

            udp_task.await;
            tcp_task.await;
        });
    }

    #[test]
    fn ipv6_only_and_use_inet6_ordering() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                // 1st lookup_host (ipv6-only.example): A + AAAA
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::NOERROR, false, &[(v6, 60)]);
                    server.send_to(&reply, peer).await.unwrap();
                }
                // 2nd lookup_host (dual.example with use_inet6): A + AAAA
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply =
                        build_dns_reply(&buf[..len], Rcode::NOERROR, false, &[(v4, 60), (v6, 60)]);
                    server.send_to(&reply, peer).await.unwrap();
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.options.use_inet6 = true;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            assert_eq!(
                resolver.lookup_host("::1").await.unwrap(),
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
            );
            assert_eq!(
                resolver.lookup_host("ipv6-only.example").await.unwrap(),
                vec![v6]
            );
            assert_eq!(
                resolver.lookup_host("dual.example").await.unwrap(),
                vec![v6, v4]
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

                    // Advertise 200 bytes, but only send a valid 12-byte header before closing.
                    let reply = build_dns_reply(&qbuf, Rcode::NOERROR, false, &[]);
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
    fn servfail_and_nxdomain_are_not_cached_as_empty_success() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];

                // 1st lookup_host (A + AAAA): SERVFAIL
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::SERVFAIL, false, &[]);
                    server.send_to(&reply, peer).await.unwrap();
                }

                // 2nd lookup_host (A + AAAA): NXDOMAIN
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(&buf[..len], Rcode::NXDOMAIN, false, &[]);
                    server.send_to(&reply, peer).await.unwrap();
                }

                // 3rd lookup_host (A + AAAA): recovers with NOERROR
                for _ in 0..2 {
                    let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                    let reply = build_dns_reply(
                        &buf[..len],
                        Rcode::NOERROR,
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

            // SERVFAIL returns Err and must not poison cache
            assert!(resolver.lookup_host("recover.example").await.is_err());

            // NXDOMAIN returns NotFound and must not poison cache
            let err = resolver.lookup_host("recover.example").await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);

            // Subsequent query reaches upstream and succeeds
            let ips = resolver.lookup_host("recover.example").await.unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);

            server_task.await;
        });
    }

    #[test]
    fn ip_literal_bypass_and_zero_ttl_not_cached() {
        awak::block_on(async {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap();

            let server_task = awak::spawn(async move {
                let mut buf = [0u8; 512];
                for last_octet in [10u8, 20u8] {
                    for _ in 0..2 {
                        let (len, peer) = server.recv_from(&mut buf).await.unwrap();
                        let reply = build_dns_reply(
                            &buf[..len],
                            Rcode::NOERROR,
                            false,
                            &[(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)), 0)],
                        );
                        server.send_to(&reply, peer).await.unwrap();
                    }
                }
            });

            let mut conf = ResolvConf::new();
            conf.options.attempts = 1;
            conf.servers.push(ServerConf::new(addr, Transport::Udp));
            let resolver = Resolver::from_conf(conf);

            // IP literals resolve immediately without hitting DNS server
            assert_eq!(
                resolver.lookup_host("127.0.0.1").await.unwrap(),
                vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]
            );

            // TTL=0 must not be cached, so 2nd lookup queries upstream again
            let ips1 = resolver.lookup_host("dynamic.example").await.unwrap();
            let ips2 = resolver.lookup_host("dynamic.example").await.unwrap();
            assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))]);
            assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20))]);

            server_task.await;
        });
    }
}
