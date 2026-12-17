//! Resolver configuration.
//!
//! Models upstream server definitions and active resolver/cache options,
//! with `/etc/resolv.conf` parsing support.

use std::io::{self, BufRead, Read};
use std::net::{AddrParseError, IpAddr, Ipv4Addr, SocketAddr};
use std::num::ParseIntError;
use std::path::Path;
use std::str::SplitWhitespace;
use std::time::Duration;
use std::{error, fmt, fs};

//------------ IpStrategy ----------------------------------------------------

/// Address family lookup and ordering strategy for `Resolver::lookup_host`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum IpStrategy {
    /// Query only `A` records and return IPv4 addresses.
    Ipv4Only,

    /// Query only `AAAA` records and return IPv6 addresses.
    Ipv6Only,

    /// Query both `AAAA` and `A` records, returning IPv6 addresses before IPv4.
    #[default]
    Ipv6AndIpv4,

    /// Query both `A` and `AAAA` records, returning IPv4 addresses before IPv6.
    Ipv4AndIpv6,
}

//------------ ResolvOptions -------------------------------------------------

/// Options controlling DNS query behavior and response caching.
#[derive(Clone, Debug)]
pub struct ResolvOptions {
    /// Timeout to wait for a single request before retrying or failing.
    pub timeout: Duration,

    /// Number of full server-list retry rounds before giving up.
    pub attempts: usize,

    /// Always use TCP instead of UDP.
    pub use_vc: bool,

    /// Ignore truncation (`TC`) bit in UDP responses instead of retrying over TCP.
    pub ign_tc: bool,

    /// Set the Recursion Desired (`RD`) bit in outgoing queries.
    pub recurse: bool,

    /// Address family lookup and ordering strategy for `lookup_host`.
    pub ip_strategy: IpStrategy,

    /// Use round-robin selection of name servers.
    pub rotate: bool,

    /// Perform dual-stack (`A` and `AAAA`) lookups sequentially instead of in parallel.
    pub single_request: bool,

    /// Maximum number of DNS responses kept in the cache (`0` disables caching).
    pub cache_size: usize,

    /// Minimum TTL floor applied to cacheable positive DNS answers.
    pub min_cache_ttl: Duration,

    /// Maximum TTL ceiling applied to cacheable positive DNS answers.
    pub max_cache_ttl: Duration,

    /// Maximum TTL ceiling applied to RFC 2308 negative responses (`NXDOMAIN` /
    /// `NODATA` carrying an authority `SOA` record; `Duration::ZERO` disables negative caching).
    pub negative_cache_ttl: Duration,
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

impl Default for ResolvOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            attempts: 2,
            use_vc: false,
            ign_tc: false,
            recurse: true,
            ip_strategy: IpStrategy::Ipv6AndIpv4,
            rotate: false,
            single_request: false,
            cache_size: 1024,
            min_cache_ttl: Duration::ZERO,
            max_cache_ttl: Duration::from_secs(10 * 60),
            negative_cache_ttl: Duration::from_secs(60),
        }
    }
}

//------------ Transport -----------------------------------------------------

/// The transport protocol to be used for a server.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Transport {
    /// Unencrypted UDP transport.
    Udp,

    /// Unencrypted TCP transport.
    Tcp,
}

impl Transport {
    /// Returns whether the transport is tried first before streaming fallback.
    pub const fn is_preferred(self) -> bool {
        matches!(self, Self::Udp)
    }

    /// Returns whether the transport is a streaming protocol.
    pub const fn is_stream(self) -> bool {
        matches!(self, Self::Tcp)
    }
}

//------------ ServerConf ----------------------------------------------------

/// Configuration for one upstream DNS server.
#[derive(Clone, Debug)]
pub struct ServerConf {
    /// Server socket address.
    pub addr: SocketAddr,

    /// Transport protocol.
    pub transport: Transport,

    /// How long to wait for a response before returning a timeout error.
    pub request_timeout: Duration,

    /// Size of the message receive buffer in bytes for datagram transports.
    pub recv_size: usize,

    /// Advertised EDNS0 UDP payload size.
    pub udp_payload_size: u16,
}

impl ServerConf {
    /// Returns a new default server config for a given address and transport.
    pub const fn new(addr: SocketAddr, transport: Transport) -> Self {
        Self {
            addr,
            transport,
            request_timeout: DEFAULT_TIMEOUT,
            recv_size: 1232,
            udp_payload_size: 1232,
        }
    }

    pub(crate) fn effective_timeout(&self, options: &ResolvOptions) -> Duration {
        if self.request_timeout == DEFAULT_TIMEOUT && options.timeout != DEFAULT_TIMEOUT {
            options.timeout
        } else {
            self.request_timeout
        }
    }
}

//------------ ResolvConf ----------------------------------------------------

/// Resolver configuration containing upstream servers and options.
#[derive(Clone, Debug)]
pub struct ResolvConf {
    /// Upstream DNS servers to query.
    pub servers: Vec<ServerConf>,

    /// Resolver and cache options.
    pub options: ResolvOptions,
}

impl ResolvConf {
    /// Creates a new, empty configuration.
    ///
    /// Call [`Self::finalize`] after populating or parsing to ensure fallback
    /// servers and per-server timeouts are initialized.
    pub fn new() -> Self {
        Self {
            servers: Vec::new(),
            options: ResolvOptions::default(),
        }
    }

    /// Finalizes the configuration for actual use.
    ///
    /// If `servers` is empty, adds `127.0.0.1:53` over UDP and TCP, and
    /// propagates `options.timeout` to each server's `request_timeout`.
    pub fn finalize(&mut self) {
        if self.servers.is_empty() {
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
            self.servers.push(ServerConf::new(addr, Transport::Udp));
            self.servers.push(ServerConf::new(addr, Transport::Tcp));
        }
        for server in &mut self.servers {
            server.request_timeout = self.options.timeout;
        }
    }

    /// Parses the configuration from a `/etc/resolv.conf`-formatted file.
    pub fn parse_file<P: AsRef<Path>>(&mut self, path: P) -> Result<(), Error> {
        let mut file = fs::File::open(path)?;
        self.parse(&mut file)
    }

    /// Parses the configuration from a `/etc/resolv.conf`-formatted reader.
    pub fn parse<R: Read>(&mut self, reader: &mut R) -> Result<(), Error> {
        for line in io::BufReader::new(reader).lines() {
            let line = line?;
            let line = line.trim_end();

            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }

            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => self.parse_nameserver(words)?,
                Some("options") => self.parse_options(words)?,
                // Search domains and legacy sortlists are intentionally ignored.
                Some("domain" | "search" | "sortlist") => {}
                _ => return Err(Error::ParseError),
            }
        }
        Ok(())
    }

    fn parse_nameserver(&mut self, mut words: SplitWhitespace<'_>) -> Result<(), Error> {
        let ip: IpAddr = words.next().ok_or(Error::ParseError)?.parse()?;
        if words.next().is_some() {
            return Err(Error::ParseError);
        }
        let addr = SocketAddr::new(ip, 53);
        self.servers.push(ServerConf::new(addr, Transport::Udp));
        self.servers.push(ServerConf::new(addr, Transport::Tcp));
        Ok(())
    }

    fn parse_options(&mut self, words: SplitWhitespace<'_>) -> Result<(), Error> {
        for word in words {
            let (key, arg) = match word.split_once(':') {
                Some((k, v)) => (k, Some(v)),
                None => (word, None),
            };
            match (key, arg) {
                ("timeout", Some(arg)) => {
                    self.options.timeout = Duration::from_secs(arg.parse()?);
                }
                ("attempts", Some(arg)) => {
                    self.options.attempts = arg.parse()?;
                }
                ("rotate", None) => self.options.rotate = true,
                ("single-request", None) => self.options.single_request = true,
                ("use-vc" | "tcp", None) => self.options.use_vc = true,
                ("ign-tc", None) => self.options.ign_tc = true,
                ("no-recurse", None) => self.options.recurse = false,
                ("no-aaaa", None) => self.options.ip_strategy = IpStrategy::Ipv4Only,
                // Unknown or unused system options (e.g. ndots, edns0, inet6, trust-ad) are ignored.
                _ => {}
            }
        }
        Ok(())
    }
}

impl Default for ResolvConf {
    fn default() -> Self {
        let mut res = Self::new();
        let _ = res.parse_file("/etc/resolv.conf");
        res.finalize();
        res
    }
}

impl fmt::Display for ResolvConf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut seen = Vec::new();
        for server in &self.servers {
            let addr = server.addr;
            if seen.contains(&addr) {
                continue;
            }
            seen.push(addr);
            f.write_str("nameserver ")?;
            if addr.port() == 53 {
                addr.ip().fmt(f)?;
            } else {
                addr.fmt(f)?;
            }
            f.write_str("\n")?;
        }

        let mut options = Vec::new();
        if self.options.timeout != DEFAULT_TIMEOUT {
            options.push(format!("timeout:{}", self.options.timeout.as_secs()));
        }
        if self.options.attempts != 2 {
            options.push(format!("attempts:{}", self.options.attempts));
        }
        if self.options.use_vc {
            options.push("use-vc".into());
        }
        if self.options.ign_tc {
            options.push("ign-tc".into());
        }
        if !self.options.recurse {
            options.push("no-recurse".into());
        }
        if self.options.ip_strategy == IpStrategy::Ipv4Only {
            options.push("no-aaaa".into());
        }
        if self.options.rotate {
            options.push("rotate".into());
        }
        if self.options.single_request {
            options.push("single-request".into());
        }

        if !options.is_empty() {
            f.write_str("options")?;
            for option in options {
                write!(f, " {option}")?;
            }
            f.write_str("\n")?;
        }

        Ok(())
    }
}

//------------ Error ---------------------------------------------------------

/// Error returned while parsing `resolv.conf`.
#[derive(Debug)]
pub enum Error {
    /// The configuration syntax is invalid.
    ParseError,

    /// Reading the configuration failed.
    Io(io::Error),
}

impl error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ParseIntError> for Error {
    fn from(_: ParseIntError) -> Self {
        Self::ParseError
    }
}

impl From<AddrParseError> for Error {
    fn from(_: AddrParseError) -> Self {
        Self::ParseError
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError => f.write_str("error parsing configuration"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

//============ Testing =======================================================

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn parse_resolv_conf_and_ignore_unused_directives() {
        let mut conf = ResolvConf::new();
        let data = "nameserver 192.0.2.0\n\
                    nameserver 2001:db8::1\n\
                    nameserver ::1\n\
                    domain example.local\n\
                    search svc.cluster.local cluster.local\n\
                    sortlist 130.155.160.0/255.255.240.0\n\
                    options use-vc timeout:3 attempts:4 rotate single-request no-aaaa ndots:5 edns0 trust-ad\n";
        assert!(conf.parse(&mut io::Cursor::new(data)).is_ok());
        assert_eq!(conf.servers.len(), 6);
        assert!(conf.servers[2].addr.is_ipv6());
        assert!(conf.servers[4].addr.is_ipv6());
        assert!(conf.options.use_vc);
        assert_eq!(conf.options.timeout, Duration::from_secs(3));
        assert_eq!(conf.options.attempts, 4);
        assert!(conf.options.rotate);
        assert!(conf.options.single_request);
        assert_eq!(conf.options.ip_strategy, IpStrategy::Ipv4Only);

        // Display deduplicates UDP+TCP entries for the same server and round-trips cleanly.
        let rendered = conf.to_string();
        assert_eq!(rendered.matches("nameserver ").count(), 3);
        assert!(rendered.contains("nameserver 2001:db8::1\n"));
        assert!(rendered.contains("nameserver ::1\n"));
        let mut reparsed = ResolvConf::new();
        assert!(reparsed.parse(&mut io::Cursor::new(rendered)).is_ok());
        assert_eq!(reparsed.servers.len(), 6);
    }
}
