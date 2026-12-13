use super::ClientSimulator;
use crate::utils::network::Target;

#[tokio::test]
async fn popular_client_simulation_visits_profiles_without_network_access() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    let results = ClientSimulator::new(target)
        .simulate_popular_clients()
        .await
        .expect("bundled client database should load");

    assert!(
        !results.is_empty(),
        "the bundled database should include popular families"
    );
    assert!(results.iter().all(|result| !result.success));
    assert!(results.iter().all(|result| {
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("No socket addresses"))
    }));
}
