//! Protocol-level DNS message cache with O(1) LRU eviction, `WeakShared`
//! singleflight deduplication, CNAME chain TTL tracking, and RFC 2308 negative caching.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use domain::base::iana::{Class, OptRcode, Rtype};
use domain::base::name::ToName;
use domain::base::{Message, MessageBuilder, Name, ParsedName, StaticCompressor, Ttl};
use domain::rdata::{AllRecordData, Soa};
use futures_util::future::{FutureExt, Shared, WeakShared};

use crate::{Answer, ResolvOptions};

//------------ CacheKey ------------------------------------------------------

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct CacheKey {
    qname: Name<Bytes>,
    qclass: Class,
    qtype: Rtype,
    rd: bool,
}

impl CacheKey {
    fn new<N: ToName>(qname: &N, qclass: Class, qtype: Rtype, rd: bool) -> Self {
        Self {
            qname: qname.to_canonical_name(),
            qclass,
            qtype,
            rd,
        }
    }
}

//------------ SharedIoError -------------------------------------------------

#[derive(Clone, Debug)]
struct SharedIoError {
    kind: io::ErrorKind,
    msg: Arc<str>,
}

impl From<&io::Error> for SharedIoError {
    fn from(err: &io::Error) -> Self {
        Self {
            kind: err.kind(),
            msg: Arc::from(err.to_string()),
        }
    }
}

impl From<SharedIoError> for io::Error {
    fn from(err: SharedIoError) -> Self {
        Self::new(err.kind, err.msg.to_string())
    }
}

//------------ DnsCache ------------------------------------------------------

type InflightOutput = Result<(Message<Bytes>, Instant), SharedIoError>;
type InflightBoxFuture = Pin<Box<dyn Future<Output = InflightOutput> + Send>>;

struct CacheState {
    entries: LruMap<CacheKey, Arc<CacheValue>>,
    inflight: HashMap<CacheKey, (u64, WeakShared<InflightBoxFuture>)>,
    next_gen: u64,
}

pub(crate) struct DnsCache {
    state: Arc<Mutex<CacheState>>,
}

impl DnsCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(CacheState {
                entries: LruMap::new(capacity),
                inflight: HashMap::new(),
                next_gen: 1,
            })),
        }
    }

    pub(crate) fn clear(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.entries.clear();
    }

    pub(crate) async fn resolve_or_fetch<F, Fut>(
        &self,
        orig_qname: Name<Bytes>,
        qclass: Class,
        qtype: Rtype,
        options: &ResolvOptions,
        adapt_wire: bool,
        fetch: F,
    ) -> io::Result<Answer>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<Answer>> + Send + 'static,
    {
        if options.cache_size == 0 || qclass != Class::IN || qtype == Rtype::ANY {
            return fetch().await;
        }

        let key = CacheKey::new(&orig_qname, qclass, qtype, options.recurse);

        let shared_fut = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

            if let Some(cached) = state.entries.get(&key).cloned() {
                let hit = if adapt_wire {
                    cached.get_response(&orig_qname)
                } else {
                    cached.get_raw_response()
                };
                if let Some(ans) = hit {
                    return Ok(ans);
                }
                state.entries.remove(&key);
            }

            if let Some(existing) = state.inflight.get(&key).and_then(|(_, w)| w.upgrade()) {
                existing
            } else {
                Self::insert_inflight(&self.state, &mut state, key, qtype, qclass, options, fetch)
            }
        };

        let (msg, completed_at) = shared_fut.await.map_err(io::Error::from)?;
        if !adapt_wire {
            return Ok(Answer::from(msg));
        }
        let elapsed = secs_u32(completed_at.elapsed());
        Ok(Answer::from(adapt_message(&orig_qname, &msg, elapsed)))
    }

    fn insert_inflight<F, Fut>(
        state_arc: &Arc<Mutex<CacheState>>,
        state: &mut CacheState,
        key: CacheKey,
        qtype: Rtype,
        qclass: Class,
        options: &ResolvOptions,
        fetch: F,
    ) -> Shared<InflightBoxFuture>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<Answer>> + Send + 'static,
    {
        let gen_id = state.next_gen;
        state.next_gen = state.next_gen.wrapping_add(1);

        let guard = InflightGuard {
            state: Arc::clone(state_arc),
            key: key.clone(),
            gen_id,
            disarmed: false,
        };
        let opts = options.clone();
        let fetch_fut = fetch();

        let fut: InflightBoxFuture = Box::pin(async move {
            let mut guard = guard;
            let res = fetch_fut.await;
            let now = Instant::now();
            let mut state = guard.state.lock().unwrap_or_else(PoisonError::into_inner);

            let out = match res {
                Ok(answer) => {
                    let msg = match CacheValue::try_from_message(
                        answer.as_ref(),
                        qtype,
                        qclass,
                        &opts,
                        now,
                    ) {
                        Some(entry) => {
                            let cached_msg = entry.message.clone();
                            state.entries.insert(guard.key.clone(), Arc::new(entry));
                            cached_msg
                        }
                        None => answer.into_message(),
                    };
                    Ok((msg, now))
                }
                Err(err) => Err(SharedIoError::from(&err)),
            };

            if let Some(&(cur_gen, _)) = state.inflight.get(&guard.key) {
                if cur_gen == guard.gen_id {
                    state.inflight.remove(&guard.key);
                }
            }
            drop(state);
            guard.disarmed = true;
            out
        });

        let shared = fut.shared();
        if let Some(weak) = shared.downgrade() {
            state.inflight.insert(key, (gen_id, weak));
        }
        shared
    }
}

struct InflightGuard {
    state: Arc<Mutex<CacheState>>,
    key: CacheKey,
    gen_id: u64,
    disarmed: bool,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(&(cur_gen, _)) = state.inflight.get(&self.key) {
                if cur_gen == self.gen_id {
                    state.inflight.remove(&self.key);
                }
            }
        }
    }
}

//------------ CacheValue & TTL Engine ---------------------------------------

struct CacheValue {
    created_at: Instant,
    valid_for: Duration,
    message: Message<Bytes>,
}

impl CacheValue {
    fn try_from_message(
        msg: &Message<Bytes>,
        qtype: Rtype,
        qclass: Class,
        options: &ResolvOptions,
        now: Instant,
    ) -> Option<Self> {
        let valid_for = compute_validity(msg, qtype, qclass, options)?;
        let message = if msg.header().aa() {
            let mut octets = msg.as_slice().to_vec();
            if let Ok(mut writable) = Message::<&mut [u8]>::from_octets(&mut octets) {
                writable.header_mut().set_aa(false);
            }
            Message::from_octets(Bytes::from(octets)).ok()?
        } else {
            msg.clone()
        };

        Some(Self {
            created_at: now,
            valid_for,
            message,
        })
    }

    fn get_response(&self, orig_qname: &Name<Bytes>) -> Option<Answer> {
        let elapsed = self.created_at.elapsed();
        if elapsed >= self.valid_for {
            return None;
        }
        Some(Answer::from(adapt_message(
            orig_qname,
            &self.message,
            secs_u32(elapsed),
        )))
    }

    fn get_raw_response(&self) -> Option<Answer> {
        if self.created_at.elapsed() >= self.valid_for {
            return None;
        }
        Some(Answer::from(self.message.clone()))
    }
}

fn secs_u32(d: Duration) -> u32 {
    u32::try_from(d.as_secs()).unwrap_or(u32::MAX)
}

fn compute_validity(
    msg: &Message<Bytes>,
    qtype: Rtype,
    qclass: Class,
    options: &ResolvOptions,
) -> Option<Duration> {
    if options.cache_size == 0 || msg.header().tc() || qtype == Rtype::ANY {
        return None;
    }

    let rcode = msg.opt_rcode();
    if rcode != OptRcode::NOERROR && rcode != OptRcode::NXDOMAIN {
        return None;
    }

    let question = msg.first_question()?;
    let target_owner = if qtype == Rtype::CNAME {
        question.into_qname()
    } else {
        msg.canonical_name()?
    };

    let mut has_target_answer = false;
    let mut min_rr_ttl: Option<u32> = None;

    let mut answer_sec = msg.answer().ok()?;
    for rr in &mut answer_sec {
        let rr = rr.ok()?;
        let ttl = rr.ttl().as_secs();
        if ttl == 0 {
            return None;
        }
        min_rr_ttl = Some(min_rr_ttl.map_or(ttl, |cur| cur.min(ttl)));
        if rr.class() == qclass && rr.rtype() == qtype && rr.owner() == target_owner {
            has_target_answer = true;
        }
    }

    let mut soa_ttl: Option<u32> = None;
    let mut auth_sec = answer_sec.next_section().ok()??;
    for rr in &mut auth_sec {
        let rr = rr.ok()?;
        let rr_ttl = rr.ttl().as_secs();
        if rr.class() == qclass && rr.rtype() == Rtype::SOA {
            let eff = match rr.into_record::<Soa<ParsedName<_>>>() {
                Ok(Some(soa_rec)) => rr_ttl.min(soa_rec.data().minimum().as_secs()),
                _ => rr_ttl,
            };
            if eff == 0 {
                return None;
            }
            soa_ttl = Some(soa_ttl.map_or(eff, |cur| cur.min(eff)));
        } else {
            if rr_ttl == 0 {
                return None;
            }
            min_rr_ttl = Some(min_rr_ttl.map_or(rr_ttl, |cur| cur.min(rr_ttl)));
        }
    }

    let add_sec = auth_sec.next_section().ok()??;
    for rr in add_sec {
        let rr = rr.ok()?;
        if rr.rtype() != Rtype::OPT {
            let rr_ttl = rr.ttl().as_secs();
            if rr_ttl == 0 {
                return None;
            }
            min_rr_ttl = Some(min_rr_ttl.map_or(rr_ttl, |cur| cur.min(rr_ttl)));
        }
    }

    match rcode {
        OptRcode::NOERROR if has_target_answer => {
            if options.max_cache_ttl.is_zero() {
                return None;
            }
            let raw = Duration::from_secs(u64::from(min_rr_ttl?));
            let floor = options.min_cache_ttl.min(options.max_cache_ttl);
            let valid_for = raw.clamp(floor, options.max_cache_ttl);
            (!valid_for.is_zero()).then_some(valid_for)
        }
        OptRcode::NOERROR | OptRcode::NXDOMAIN => {
            if options.negative_cache_ttl.is_zero() {
                return None;
            }
            let mut neg_secs = soa_ttl?;
            if let Some(cname_ttl) = min_rr_ttl {
                neg_secs = neg_secs.min(cname_ttl);
            }
            let valid_for =
                Duration::from_secs(u64::from(neg_secs)).min(options.negative_cache_ttl);
            (!valid_for.is_zero()).then_some(valid_for)
        }
        _ => None,
    }
}

fn adapt_message(
    orig_qname: &Name<Bytes>,
    msg: &Message<Bytes>,
    decrement_secs: u32,
) -> Message<Bytes> {
    if decrement_secs == 0 {
        if let Some(q) = msg.first_question() {
            if q.qname().as_flat_slice() == Some(orig_qname.as_slice()) {
                return msg.clone();
            }
        }
    }

    rebuild_message(orig_qname, msg, decrement_secs).unwrap_or_else(|| msg.clone())
}

fn rebuild_message(
    orig_qname: &Name<Bytes>,
    source: &Message<Bytes>,
    decrement_secs: u32,
) -> Option<Message<Bytes>> {
    let mut target = MessageBuilder::from_target(StaticCompressor::new(Vec::with_capacity(
        source.as_slice().len(),
    )))
    .ok()?;
    *target.header_mut() = source.header();

    let source_q = source.question();
    let mut target_q = target.question();
    for rr in source_q {
        let rr = rr.ok()?;
        target_q.push((orig_qname, rr.qtype(), rr.qclass())).ok()?;
    }

    let mut source_ans = source_q.answer().ok()?;
    let mut target_ans = target_q.answer();
    for rr in &mut source_ans {
        let mut rr = rr
            .ok()?
            .into_record::<AllRecordData<_, ParsedName<_>>>()
            .ok()??;
        rr.set_ttl(Ttl::from_secs(
            rr.ttl().as_secs().saturating_sub(decrement_secs),
        ));
        target_ans.push(rr).ok()?;
    }

    let mut source_auth = source_ans.next_section().ok()??;
    let mut target_auth = target_ans.authority();
    for rr in &mut source_auth {
        let mut rr = rr
            .ok()?
            .into_record::<AllRecordData<_, ParsedName<_>>>()
            .ok()??;
        rr.set_ttl(Ttl::from_secs(
            rr.ttl().as_secs().saturating_sub(decrement_secs),
        ));
        target_auth.push(rr).ok()?;
    }

    let source_add = source_auth.next_section().ok()??;
    let mut target_add = target_auth.additional();
    for rr in source_add {
        let mut rr = rr
            .ok()?
            .into_record::<AllRecordData<_, ParsedName<_>>>()
            .ok()??;
        if rr.rtype() != Rtype::OPT {
            rr.set_ttl(Ttl::from_secs(
                rr.ttl().as_secs().saturating_sub(decrement_secs),
            ));
        }
        target_add.push(rr).ok()?;
    }

    let vec = target_add.finish().into_target();
    Message::from_octets(Bytes::from(vec)).ok()
}

//------------ LruMap (100% safe O(1) arena LRU) -----------------------------

const NONE: usize = usize::MAX;

struct LruEntry<K, V> {
    key: K,
    val: V,
    prev: usize,
    next: usize,
}

struct LruMap<K, V> {
    map: HashMap<K, usize>,
    slots: Vec<Option<LruEntry<K, V>>>,
    free: Vec<usize>,
    head: usize,
    tail: usize,
    cap: usize,
}

impl<K: Clone + Eq + Hash, V> LruMap<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: NONE,
            tail: NONE,
            cap,
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.slots.clear();
        self.free.clear();
        self.head = NONE;
        self.tail = NONE;
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        let &idx = self.map.get(key)?;
        self.detach(idx);
        self.attach_head(idx);
        self.slots[idx].as_ref().map(|e| &e.val)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.map.remove(key)?;
        self.detach(idx);
        let entry = self.slots[idx].take()?;
        self.free.push(idx);
        Some(entry.val)
    }

    fn insert(&mut self, key: K, val: V) {
        if self.cap == 0 {
            return;
        }

        if let Some(&idx) = self.map.get(&key) {
            if let Some(slot) = self.slots[idx].as_mut() {
                slot.val = val;
            }
            self.detach(idx);
            self.attach_head(idx);
            return;
        }

        if self.map.len() >= self.cap && self.tail != NONE {
            let lru_idx = self.tail;
            self.detach(lru_idx);
            if let Some(evicted) = self.slots[lru_idx].take() {
                self.map.remove(&evicted.key);
                self.free.push(lru_idx);
            }
        }

        let entry = Some(LruEntry {
            key: key.clone(),
            val,
            prev: NONE,
            next: NONE,
        });
        let idx = if let Some(i) = self.free.pop() {
            self.slots[i] = entry;
            i
        } else {
            let i = self.slots.len();
            self.slots.push(entry);
            i
        };

        self.map.insert(key, idx);
        self.attach_head(idx);
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = match self.slots[idx].as_ref() {
            Some(e) => (e.prev, e.next),
            None => return,
        };

        if prev != NONE {
            if let Some(p) = self.slots[prev].as_mut() {
                p.next = next;
            }
        } else {
            self.head = next;
        }

        if next != NONE {
            if let Some(n) = self.slots[next].as_mut() {
                n.prev = prev;
            }
        } else {
            self.tail = prev;
        }

        if let Some(e) = self.slots[idx].as_mut() {
            e.prev = NONE;
            e.next = NONE;
        }
    }

    fn attach_head(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(e) = self.slots[idx].as_mut() {
            e.prev = NONE;
            e.next = old_head;
        }
        if old_head != NONE {
            if let Some(h) = self.slots[old_head].as_mut() {
                h.prev = idx;
            }
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_map_evicts_least_recently_used_and_reuses_slots() {
        let mut lru = LruMap::new(2);
        lru.insert("a", 1);
        lru.insert("b", 2);
        // Touch "a" so "b" becomes LRU.
        assert_eq!(lru.get(&"a"), Some(&1));

        lru.insert("c", 3);
        assert_eq!(lru.get(&"b"), None);
        assert_eq!(lru.get(&"a"), Some(&1));
        assert_eq!(lru.get(&"c"), Some(&3));

        assert_eq!(lru.remove(&"a"), Some(1));
        assert_eq!(lru.get(&"a"), None);

        lru.insert("d", 4);
        assert_eq!(lru.get(&"c"), Some(&3));
        assert_eq!(lru.get(&"d"), Some(&4));

        lru.clear();
        assert_eq!(lru.get(&"c"), None);
        assert_eq!(lru.get(&"d"), None);
    }
}
