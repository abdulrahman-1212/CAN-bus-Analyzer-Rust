# CAN Bus Analyzer

A Rust-based CAN bus analyzer for security monitoring and anomaly detection.

## Features

- Parses CAN frames using [`socketcan`](https://crates.io/crates/socketcan)
- Tracks message statistics and intervals
- Detects:
  - Unknown CAN IDs
  - Anomalous message frequency
  - Suspicious payloads
  - Replay attacks
  - Flooding
  - Invalid data lengths
  - Masquerading attempts
- Periodic analysis and alert reporting
- Configurable known CAN IDs (via JSON file)

## Usage

### Build

```sh
cargo build --release
```

### Run (example)

```sh
cargo run --release
```

### Read CAN frames from an interface

You can use the provided helper function in your code:

```rust
use can_analyzer::read_from_can_interface;

let messages = read_from_can_interface("can0")?;
```

### Analyze messages

```rust
use can_analyzer::{CanAnalyzer, CanMessage};

let mut analyzer = CanAnalyzer::new(None);
for msg in messages {
    analyzer.process_message(msg);
}

println!("{}", analyzer.get_statistics());
for alert in analyzer.export_alerts() {
    println!("{:?}", alert);
}
```

### Configuration

To use a custom known CAN IDs file, pass the path when creating the analyzer:

```rust
let mut analyzer = CanAnalyzer::new(Some("known_ids.json".to_string()));
```

The JSON file should be a map of CAN IDs to names, e.g.:

```json
{
    "256": "Engine RPM",
    "512": "Door Status"
}
```

### Testing

Run unit tests:

```sh
cargo test
```

## Dependencies

- [socketcan](https://crates.io/crates/socketcan)
- [serde](https://crates.io/crates/serde)
- [log](https://crates.io/crates/log)
- [env_logger](https://crates.io/crates/env_logger)
- [clap](https://crates.io/crates/clap)
- [rand](https://crates.io/crates/rand)

## License

MIT