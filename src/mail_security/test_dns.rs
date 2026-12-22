// Test-only fake DNS server answering TXT/A/AAAA/TLSA/MX from a fixed zone.

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};
use hickory_resolver::proto::rr::rdata::{A, AAAA, TLSA, TXT};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use tokio::net::UdpSocket;

/// Records keyed by lowercase owner name (with trailing dot) and type.
#[derive(Default, Clone)]
pub(crate) struct FakeZone {
    records: BTreeMap<(String, u16), Vec<RData>>,
    servfail: Vec<String>,
    servfail_types: Vec<(String, u16)>,
}

fn key(owner: &str) -> String {
    format!("{}.", owner.trim_end_matches('.').to_ascii_lowercase())
}

impl FakeZone {
    fn add(&mut self, owner: &str, record_type: RecordType, data: RData) {
        self.records
            .entry((key(owner), u16::from(record_type)))
            .or_default()
            .push(data);
    }

    pub(crate) fn txt(&mut self, owner: &str, parts: &[&str]) {
        let parts = parts.iter().map(|part| part.to_string()).collect();
        self.add(owner, RecordType::TXT, RData::TXT(TXT::new(parts)));
    }

    pub(crate) fn a(&mut self, owner: &str, ip: &str) {
        self.add(owner, RecordType::A, RData::A(A(ip.parse().unwrap())));
    }

    pub(crate) fn aaaa(&mut self, owner: &str, ip: &str) {
        self.add(
            owner,
            RecordType::AAAA,
            RData::AAAA(AAAA(ip.parse().unwrap())),
        );
    }

    pub(crate) fn tlsa(
        &mut self,
        owner: &str,
        usage: u8,
        selector: u8,
        matching: u8,
        data: Vec<u8>,
    ) {
        let tlsa = TLSA::new(
            CertUsage::from(usage),
            Selector::from(selector),
            Matching::from(matching),
            data,
        );
        self.add(owner, RecordType::TLSA, RData::TLSA(tlsa));
    }

    pub(crate) fn servfail(&mut self, owner: &str) {
        self.servfail.push(key(owner));
    }

    /// Answer SERVFAIL for one record type of `owner` only.
    pub(crate) fn servfail_type(&mut self, owner: &str, record_type: RecordType) {
        self.servfail_types
            .push((key(owner), u16::from(record_type)));
    }

    fn answer(&self, query: &Message) -> Message {
        let question = query.queries[0].clone();
        let owner = question.name().to_ascii().to_ascii_lowercase();
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.add_queries(query.queries.iter().cloned());
        let typed = (owner.clone(), u16::from(question.query_type()));
        if self.servfail.contains(&owner) || self.servfail_types.contains(&typed) {
            response.metadata.response_code = ResponseCode::ServFail;
            return response;
        }
        let records = self
            .records
            .get(&(owner, u16::from(question.query_type())))
            .cloned()
            .unwrap_or_default();
        for data in records {
            response.add_answer(Record::from_rdata(question.name().clone(), 300, data));
        }
        response
    }
}

/// Resolver pointed at a UDP server on 127.0.0.1:`port`.
pub(crate) fn resolver_for_port(port: u16) -> TokioResolver {
    let mut udp = ConnectionConfig::udp();
    udp.port = port;
    let config = ResolverConfig::from_parts(
        None,
        Vec::new(),
        vec![NameServerConfig::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            vec![udp],
        )],
    );
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .build()
        .unwrap()
}

/// Serve `zone` on an ephemeral UDP port; returns the port and the task.
pub(crate) async fn serve_fake_dns(zone: FakeZone) -> (u16, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            if let Ok(query) = Message::from_vec(&buffer[..len]) {
                let response = zone.answer(&query);
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        }
    });
    (port, server)
}

/// Serve `zone` and return a resolver pointed at it.
pub(crate) async fn spawn_fake_dns(zone: FakeZone) -> (TokioResolver, tokio::task::JoinHandle<()>) {
    let (port, server) = serve_fake_dns(zone).await;
    (resolver_for_port(port), server)
}
