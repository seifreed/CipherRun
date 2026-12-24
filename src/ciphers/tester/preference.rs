use super::CipherOrder;
use crate::ciphers::CipherSuite;

fn log_preference_classification(outcome: &str, reason: &str) {
    let event_name = "cipher.preference.classified";
    let message = "Cipher preference classified";
    tracing::debug!(event_name = event_name, outcome, reason, "{message}");
}

pub(crate) struct CipherPreferenceAnalyzer {
    first_choice: Option<u16>,
    second_choice: Option<u16>,
    third_choice: Option<u16>,
    cipher_hexcodes: Vec<u16>,
    reversed: Vec<u16>,
    rotated: Option<Vec<u16>>,
}

impl CipherPreferenceAnalyzer {
    pub(crate) fn new(
        first_choice: Option<u16>,
        second_choice: Option<u16>,
        third_choice: Option<u16>,
        cipher_hexcodes: Vec<u16>,
        reversed: Vec<u16>,
        rotated: Option<Vec<u16>>,
    ) -> Self {
        Self {
            first_choice,
            second_choice,
            third_choice,
            cipher_hexcodes,
            reversed,
            rotated,
        }
    }

    pub(crate) fn first_choice(&self) -> Option<u16> {
        self.first_choice
    }

    pub(crate) fn is_client_preference(&self) -> bool {
        let follows_original = self
            .first_choice
            .is_some_and(|c| self.cipher_hexcodes.first() == Some(&c));
        let follows_reversed = self
            .second_choice
            .is_some_and(|c| self.reversed.first() == Some(&c));
        let follows_rotated = match (&self.third_choice, &self.rotated) {
            (Some(third), Some(offered)) => offered.first() == Some(third),
            (None, None) => true, // Test not performed (e.g. only 2 ciphers) — don't penalize
            (None, Some(_)) => false, // Ciphers were offered but server didn't respond — can't confirm
            (Some(_), None) => false, // Malformed test data
        };

        follows_original && follows_reversed && follows_rotated
    }

    pub(crate) fn all_choices_same(&self) -> bool {
        match self.third_choice {
            Some(third) => {
                self.first_choice.is_some()
                    && self.first_choice == self.second_choice
                    && self.second_choice == Some(third)
            }
            None => self.first_choice.is_some() && self.first_choice == self.second_choice,
        }
    }

    pub(crate) fn mostly_same_different_positions(&self) -> bool {
        let (Some(second), Some(third)) = (self.second_choice, self.third_choice) else {
            return false;
        };

        if second != third {
            return false;
        }

        let pos_in_reversed = self.reversed.iter().position(|&c| c == second);
        let pos_in_rotated = self
            .rotated
            .as_ref()
            .and_then(|offered| offered.iter().position(|&c| c == second));

        matches!((pos_in_reversed, pos_in_rotated), (Some(pos2), Some(pos3)) if pos2 != pos3)
    }

    /// Classify the probe results. Choices that neither follow the client
    /// nor stay stable are `Undetermined`, not client preference: SSL Labs
    /// reports such a server's preference as unknown (`null`).
    pub(crate) fn classify(&self) -> CipherOrder {
        if self.is_client_preference() {
            log_preference_classification("client_preference", "selected_first_offered");
            return CipherOrder::Client;
        }

        if self.all_choices_same() {
            log_preference_classification("server_preference", "same_cipher_across_orders");
            return CipherOrder::Server;
        }

        if self.mostly_same_different_positions() {
            log_preference_classification(
                "server_preference",
                "same_choice_from_different_positions",
            );
            return CipherOrder::Server;
        }

        log_preference_classification("undetermined", "mixed_choices");
        CipherOrder::Undetermined
    }

    /// Build an approximate server preference order.
    ///
    /// **Important:** Only positions 1-3 are determined by server probing.
    /// Remaining positions are in arbitrary client-offered order and do NOT
    /// reflect the server's actual preference. Full server preference detection
    /// would require iterative elimination probing.
    pub(crate) fn build_preference_order(&self, supported_ciphers: &[CipherSuite]) -> Vec<String> {
        let mut preference_order = Vec::new();

        // Place known server preferences first (from our probe results)
        if let Some(first) = self.first_choice {
            preference_order.push(format!("{:04x}", first));
        }
        if let Some(second) = self.second_choice {
            let hex = format!("{:04x}", second);
            if !preference_order.contains(&hex) {
                preference_order.push(hex);
            }
        }
        if let Some(third) = self.third_choice {
            let hex = format!("{:04x}", third);
            if !preference_order.contains(&hex) {
                preference_order.push(hex);
            }
        }

        // Append remaining supported ciphers (order is client-provided, not server preference)
        for cipher in supported_ciphers {
            let hex = cipher.hexcode.to_lowercase();
            if !preference_order
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&hex))
            {
                preference_order.push(cipher.hexcode.to_lowercase());
            }
        }

        preference_order
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{CipherOrder, CipherPreferenceAnalyzer};
    use crate::ciphers::CipherSuite;

    fn analyzer(
        first: Option<u16>,
        second: Option<u16>,
        third: Option<u16>,
        offered: &[u16],
        reversed: &[u16],
        rotated: Option<&[u16]>,
    ) -> CipherPreferenceAnalyzer {
        CipherPreferenceAnalyzer::new(
            first,
            second,
            third,
            offered.to_vec(),
            reversed.to_vec(),
            rotated.map(<[u16]>::to_vec),
        )
    }

    fn cipher(hexcode: &str) -> CipherSuite {
        CipherSuite {
            hexcode: hexcode.to_string(),
            openssl_name: String::new(),
            iana_name: String::new(),
            protocol: String::new(),
            key_exchange: String::new(),
            authentication: String::new(),
            encryption: String::new(),
            mac: String::new(),
            bits: 0,
            export: false,
        }
    }

    #[test]
    fn client_preference_requires_every_performed_order_to_match() {
        assert!(
            analyzer(
                Some(0x002f),
                Some(0x003c),
                Some(0x0035),
                &[0x002f, 0x0035, 0x003c],
                &[0x003c, 0x0035, 0x002f],
                Some(&[0x0035, 0x003c, 0x002f]),
            )
            .is_client_preference()
        );

        assert!(
            analyzer(
                Some(0x002f),
                Some(0x0035),
                None,
                &[0x002f, 0x0035],
                &[0x0035, 0x002f],
                None,
            )
            .is_client_preference()
        );

        assert!(
            !analyzer(
                Some(0x002f),
                Some(0x0035),
                None,
                &[0x002f, 0x0035],
                &[0x0035, 0x002f],
                Some(&[0x0035, 0x002f]),
            )
            .is_client_preference()
        );
        assert!(
            !analyzer(
                Some(0x0035),
                Some(0x003c),
                Some(0x002f),
                &[0x002f, 0x0035, 0x003c],
                &[0x003c, 0x0035, 0x002f],
                Some(&[0x002f, 0x003c, 0x0035]),
            )
            .is_client_preference()
        );
        assert!(
            !analyzer(
                Some(0x002f),
                Some(0x002f),
                Some(0x0035),
                &[0x002f, 0x0035, 0x003c],
                &[0x003c, 0x0035, 0x002f],
                Some(&[0x0035, 0x003c, 0x002f]),
            )
            .is_client_preference()
        );
        assert!(
            !analyzer(
                Some(0x002f),
                Some(0x0035),
                Some(0x0035),
                &[0x002f, 0x0035],
                &[0x0035, 0x002f],
                None,
            )
            .is_client_preference()
        );
    }

    #[test]
    fn preference_choice_helpers_classify_equal_and_positioned_choices() {
        assert!(analyzer(Some(7), Some(7), Some(7), &[1, 7], &[2, 7], None).all_choices_same());
        assert!(analyzer(Some(7), Some(7), None, &[1, 7], &[2, 7], None).all_choices_same());
        assert!(!analyzer(None, Some(7), None, &[1, 7], &[2, 7], None).all_choices_same());
        assert!(!analyzer(Some(7), None, None, &[1, 7], &[2, 7], None).all_choices_same());
        assert!(!analyzer(Some(7), Some(7), Some(8), &[1, 7], &[2, 7], None).all_choices_same());

        assert!(
            analyzer(Some(1), Some(7), Some(7), &[1, 7], &[2, 7], Some(&[7, 2]))
                .mostly_same_different_positions()
        );
        assert!(
            !analyzer(Some(1), Some(7), Some(7), &[1, 7], &[2, 7], Some(&[2, 7]))
                .mostly_same_different_positions()
        );
        assert!(
            !analyzer(Some(1), Some(7), Some(8), &[1, 7], &[2, 7], Some(&[7, 2]))
                .mostly_same_different_positions()
        );
        assert!(
            !analyzer(Some(1), Some(7), None, &[1, 7], &[2, 7], Some(&[7, 2]))
                .mostly_same_different_positions()
        );
        assert!(
            !analyzer(Some(1), Some(7), Some(7), &[1, 7], &[2, 7], None)
                .mostly_same_different_positions()
        );
        assert!(
            !analyzer(Some(1), Some(7), Some(7), &[1, 7], &[2], Some(&[7]))
                .mostly_same_different_positions()
        );
    }

    #[test]
    fn server_preference_uses_stable_choices_and_builds_a_deduplicated_order() {
        let client = analyzer(
            Some(1),
            Some(3),
            Some(2),
            &[1, 2, 3],
            &[3, 2, 1],
            Some(&[2, 1, 3]),
        );
        assert_eq!(client.classify(), CipherOrder::Client);

        let stable = analyzer(
            Some(2),
            Some(2),
            Some(2),
            &[1, 2, 3],
            &[3, 2, 1],
            Some(&[1, 2, 3]),
        );
        assert_eq!(stable.classify(), CipherOrder::Server);
        assert_eq!(
            stable.build_preference_order(&[cipher("0002"), cipher("0003")]),
            ["0002", "0003"]
        );

        let positioned = analyzer(
            Some(1),
            Some(2),
            Some(2),
            &[1, 2, 3],
            &[3, 2, 1],
            Some(&[2, 3, 1]),
        );
        assert_eq!(positioned.classify(), CipherOrder::Server);

        let mixed = analyzer(
            Some(1),
            Some(2),
            Some(3),
            &[1, 2, 3],
            &[3, 2, 1],
            Some(&[2, 1, 3]),
        );
        assert_eq!(mixed.classify(), CipherOrder::Undetermined);

        let order = analyzer(Some(0x002f), Some(0x002f), Some(0x0035), &[], &[], None)
            .build_preference_order(&[cipher("002F"), cipher("c02b")]);
        assert_eq!(order, ["002f", "0035", "c02b"]);

        let sparse = analyzer(None, Some(0x0035), None, &[], &[], None)
            .build_preference_order(&[cipher("0035"), cipher("c02b")]);
        assert_eq!(sparse, ["0035", "c02b"]);

        let client_only =
            analyzer(None, None, None, &[], &[], None).build_preference_order(&[cipher("c02b")]);
        assert_eq!(client_only, ["c02b"]);
    }

    #[test]
    fn preference_classification_events_run_with_debug_enabled() {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            assert_eq!(
                analyzer(Some(1), Some(2), None, &[1, 2], &[2, 1], None).classify(),
                CipherOrder::Client
            );
            assert_eq!(
                analyzer(Some(2), Some(2), None, &[1, 2], &[2, 1], None).classify(),
                CipherOrder::Server
            );
            assert_eq!(
                analyzer(Some(1), Some(2), Some(2), &[1, 2], &[2, 1], Some(&[1, 2])).classify(),
                CipherOrder::Server
            );
            assert_eq!(
                analyzer(
                    Some(1),
                    Some(2),
                    Some(3),
                    &[1, 2, 3],
                    &[3, 2, 1],
                    Some(&[2, 1, 3]),
                )
                .classify(),
                CipherOrder::Undetermined
            );
        });
    }
}
