//! Host name lookup.

use std::io;
use std::net::IpAddr;
use std::str::FromStr;

use bytes::Bytes;
use domain::base::iana::{OptRcode, Rtype};
use domain::base::name::Name;
use domain::rdata::{Aaaa, A};

use crate::{Answer, Connector, IpStrategy, Resolver};

pub(crate) async fn lookup_host<C: Connector>(
    resolver: &Resolver<C>,
    host: &str,
) -> io::Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }

    let qname = Name::<Bytes>::from_str(host)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let strategy = resolver.options().ip_strategy;
    let single_request = resolver.options().single_request;

    match strategy {
        IpStrategy::Ipv4Only => {
            let ans = validate_answer(resolver.query_raw((&qname, Rtype::A)).await)?;
            let mut ips = Vec::new();
            extract_v4(&ans, &mut ips);
            Ok(ips)
        }
        IpStrategy::Ipv6Only => {
            let ans = validate_answer(resolver.query_raw((&qname, Rtype::AAAA)).await)?;
            let mut ips = Vec::new();
            extract_v6(&ans, &mut ips);
            Ok(ips)
        }
        IpStrategy::Ipv6AndIpv4 => {
            let (aaaa, a) = if single_request {
                let aaaa = resolver.query_raw((&qname, Rtype::AAAA)).await;
                let a = resolver.query_raw((&qname, Rtype::A)).await;
                (aaaa, a)
            } else {
                futures_util::future::join(
                    resolver.query_raw((&qname, Rtype::AAAA)),
                    resolver.query_raw((&qname, Rtype::A)),
                )
                .await
            };
            collect_dual(aaaa, a, true)
        }
        IpStrategy::Ipv4AndIpv6 => {
            let (a, aaaa) = if single_request {
                let a = resolver.query_raw((&qname, Rtype::A)).await;
                let aaaa = resolver.query_raw((&qname, Rtype::AAAA)).await;
                (a, aaaa)
            } else {
                futures_util::future::join(
                    resolver.query_raw((&qname, Rtype::A)),
                    resolver.query_raw((&qname, Rtype::AAAA)),
                )
                .await
            };
            collect_dual(aaaa, a, false)
        }
    }
}

fn collect_dual(
    aaaa: io::Result<Answer>,
    a: io::Result<Answer>,
    prefer_v6: bool,
) -> io::Result<Vec<IpAddr>> {
    let mut ips = Vec::new();
    let mut primary_err = None;
    let mut secondary_err = None;

    if prefer_v6 {
        match validate_answer(aaaa) {
            Ok(ans) => extract_v6(&ans, &mut ips),
            Err(err) => primary_err = Some(err),
        }
        match validate_answer(a) {
            Ok(ans) => extract_v4(&ans, &mut ips),
            Err(err) => secondary_err = Some(err),
        }
    } else {
        match validate_answer(a) {
            Ok(ans) => extract_v4(&ans, &mut ips),
            Err(err) => primary_err = Some(err),
        }
        match validate_answer(aaaa) {
            Ok(ans) => extract_v6(&ans, &mut ips),
            Err(err) => secondary_err = Some(err),
        }
    }

    if ips.is_empty() {
        if let Some(err) = merge_errors(primary_err, secondary_err) {
            return Err(err);
        }
    }
    Ok(ips)
}

fn extract_v4(answer: &Answer, out: &mut Vec<IpAddr>) {
    if let (Some(cname), Ok(records)) = (answer.canonical_name(), answer.answer()) {
        for record in records.limit_to::<A>().flatten() {
            if *record.owner() == cname {
                out.push(IpAddr::V4(record.data().addr()));
            }
        }
    }
}

fn extract_v6(answer: &Answer, out: &mut Vec<IpAddr>) {
    if let (Some(cname), Ok(records)) = (answer.canonical_name(), answer.answer()) {
        for record in records.limit_to::<Aaaa>().flatten() {
            if *record.owner() == cname {
                out.push(IpAddr::V6(record.data().addr()));
            }
        }
    }
}

fn validate_answer(res: io::Result<Answer>) -> io::Result<Answer> {
    let answer = res?;
    match answer.opt_rcode() {
        OptRcode::NOERROR => {
            if answer.first_question().is_none() {
                return Err(io::Error::other("no question present in the response"));
            }
            if answer.canonical_name().is_none() {
                return Err(io::Error::other("CNAME loop in response"));
            }
            Ok(answer)
        }
        OptRcode::NXDOMAIN => Err(io::Error::new(io::ErrorKind::NotFound, "no such host")),
        rcode => Err(io::Error::other(format!(
            "dns query failed with rcode: {rcode}"
        ))),
    }
}

fn error_rank(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::NotFound => 0,
        io::ErrorKind::TimedOut => 1,
        _ => 2,
    }
}

fn merge_errors(primary: Option<io::Error>, secondary: Option<io::Error>) -> Option<io::Error> {
    match (primary, secondary) {
        (Some(p), Some(s)) if error_rank(&s) > error_rank(&p) => Some(s),
        (Some(p), _) => Some(p),
        (None, s) => s,
    }
}
