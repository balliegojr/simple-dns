//! Collects the queries whose known answers span more than one packet, RFC 6762 §7.2
#![allow(unused)]

use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::{BuildHasher, Hasher},
    net::SocketAddr,
    time::{Duration, Instant},
};

use simple_dns::{Packet, PacketFlag, Question, ResourceRecord};

const MIN_WAIT: Duration = Duration::from_millis(400);
const WAIT_JITTER_MILLIS: u64 = 100;

// The limits keep a sender from growing the memory without bound
const MAX_TOTAL_WAIT: Duration = Duration::from_secs(2);
const MAX_PENDING_QUERIES: usize = 64;
/// Questions and known answers kept for each pending query
const MAX_STORED_RECORDS: usize = 256;

struct PendingQuery {
    id: u16,
    questions: Vec<Question<'static>>,
    known_answers: Vec<ResourceRecord<'static>>,
    received_at: Instant,
    deadline: Instant,
}

impl PendingQuery {
    fn new(id: u16, now: Instant) -> Self {
        Self {
            id,
            questions: Vec::new(),
            known_answers: Vec::new(),
            received_at: now,
            deadline: now,
        }
    }

    fn append(&mut self, packet: Packet, now: Instant) {
        let truncated = packet.has_flags(PacketFlag::TRUNCATION);

        let available = MAX_STORED_RECORDS - self.questions.len() - self.known_answers.len();
        let questions = packet.questions.into_iter().take(available);
        self.questions.extend(questions.map(Question::into_owned));

        let available = MAX_STORED_RECORDS - self.questions.len() - self.known_answers.len();
        let answers = packet.answers.into_iter().take(available);
        self.known_answers
            .extend(answers.map(ResourceRecord::into_owned));

        // More known answers follow, so wait for them
        if truncated {
            self.deadline = (now + random_wait()).min(self.received_at + MAX_TOTAL_WAIT);
        }
    }

    fn into_packet(self) -> Packet<'static> {
        let mut packet = Packet::new_query(self.id);
        packet.questions = self.questions;
        packet.answers = self.known_answers;
        packet
    }
}

/// Random time between 400 and 500 milliseconds
fn random_wait() -> Duration {
    // The keys of `RandomState` are random, which is enough to spread the replies
    let random = RandomState::new().build_hasher().finish();
    MIN_WAIT + Duration::from_millis(random % (WAIT_JITTER_MILLIS + 1))
}

#[derive(Default)]
pub(crate) struct QueryCollector {
    pending: HashMap<SocketAddr, PendingQuery>,
}

impl QueryCollector {
    /// Returns the query if it can be answered now. Truncated queries are kept, along with the
    /// known answers that follow them, until [`QueryCollector::take_due`] returns them
    pub fn receive<'a>(
        &mut self,
        packet: Packet<'a>,
        source: SocketAddr,
        now: Instant,
    ) -> Option<Packet<'a>> {
        let truncated = packet.has_flags(PacketFlag::TRUNCATION);
        let is_full = self.pending.len() >= MAX_PENDING_QUERIES;

        match self.pending.get_mut(&source) {
            Some(pending) if truncated || packet.questions.is_empty() => {
                pending.append(packet, now);
                None
            }
            None if truncated && !packet.questions.is_empty() && !is_full => {
                let mut pending = PendingQuery::new(packet.id(), now);
                pending.append(packet, now);
                self.pending.insert(source, pending);
                None
            }
            _ => Some(packet),
        }
    }

    /// Removes and returns the queries that finished waiting
    pub fn take_due(&mut self, now: Instant) -> Vec<(SocketAddr, Packet<'static>)> {
        let due: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(source, _)| *source)
            .collect();

        due.into_iter()
            .filter_map(|source| {
                let pending = self.pending.remove(&source)?;
                Some((source, pending.into_packet()))
            })
            .collect()
    }

    /// When the next query finishes waiting
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|pending| pending.deadline).min()
    }

    /// Read timeout for a blocking socket, so it returns in time for the next pending query
    pub fn read_timeout(&self, now: Instant) -> Option<Duration> {
        // A zero timeout is an error
        self.next_deadline().map(|deadline| {
            deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(1))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use simple_dns::{Name, CLASS, TYPE};

    use super::*;
    use crate::conversion_utils::ip_addr_to_resource_record;

    fn source(port: u16) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
    }

    fn query(questions: usize, known_answers: usize, truncated: bool) -> Packet<'static> {
        let name = Name::new_unchecked("host.local");
        let mut packet = Packet::new_query(0);
        for _ in 0..questions {
            packet.questions.push(Question::new(
                name.clone(),
                TYPE::A.into(),
                CLASS::IN.into(),
                false,
            ));
        }
        for _ in 0..known_answers {
            packet.answers.push(ip_addr_to_resource_record(
                &name,
                Ipv4Addr::LOCALHOST.into(),
                60,
            ));
        }
        if truncated {
            packet.set_flags(PacketFlag::TRUNCATION);
        }
        packet
    }

    #[test]
    fn complete_queries_are_not_kept() {
        let mut collector = QueryCollector::default();
        let now = Instant::now();

        assert!(collector
            .receive(query(1, 0, false), source(1), now)
            .is_some());
        assert_eq!(None, collector.next_deadline());
    }

    #[test]
    fn known_answers_are_appended_to_the_truncated_query() {
        let mut collector = QueryCollector::default();
        let now = Instant::now();

        assert!(collector
            .receive(query(1, 1, true), source(1), now)
            .is_none());
        let first_deadline = collector.next_deadline().unwrap();
        assert!(first_deadline >= now + MIN_WAIT);
        assert!(first_deadline <= now + Duration::from_millis(500));

        // Another source is not mixed in
        assert!(collector
            .receive(query(0, 1, false), source(2), now)
            .is_some());

        let later = now + Duration::from_millis(300);
        assert!(collector
            .receive(query(0, 2, true), source(1), later)
            .is_none());
        assert!(collector.next_deadline().unwrap() >= later + MIN_WAIT);
        assert!(collector
            .receive(query(0, 1, false), source(1), later)
            .is_none());

        assert!(collector.take_due(later).is_empty());
        let due = collector.take_due(later + Duration::from_millis(500));
        assert_eq!(1, due.len());
        assert_eq!(1, due[0].1.questions.len());
        assert_eq!(4, due[0].1.answers.len());
        assert_eq!(None, collector.next_deadline());
    }

    #[test]
    fn pending_queries_are_limited() {
        let mut collector = QueryCollector::default();
        let now = Instant::now();

        for port in 0..MAX_PENDING_QUERIES as u16 {
            assert!(collector
                .receive(query(1, 0, true), source(port), now)
                .is_none());
        }
        // Answered without waiting
        assert!(collector
            .receive(query(1, 0, true), source(1000), now)
            .is_some());

        for _ in 0..3 {
            collector.receive(query(0, 200, true), source(0), now);
        }
        let pending = &collector.pending[&source(0)];
        assert_eq!(
            MAX_STORED_RECORDS,
            pending.questions.len() + pending.known_answers.len()
        );
    }

    #[test]
    fn total_wait_is_limited() {
        let mut collector = QueryCollector::default();
        let start = Instant::now();
        collector.receive(query(1, 0, true), source(1), start);

        for step in 1..20 {
            let now = start + Duration::from_millis(300 * step);
            collector.receive(query(0, 0, true), source(1), now);
        }

        assert_eq!(Some(start + MAX_TOTAL_WAIT), collector.next_deadline());
    }
}
