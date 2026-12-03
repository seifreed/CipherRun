// WebSocket Module

pub mod progress;
pub mod tickets;

pub use progress::handle_websocket;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_module_reexport() {
        let _handler = handle_websocket;
        let _ = _handler;
    }
}
