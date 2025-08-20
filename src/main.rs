use std::io::{self, Write};
use std::thread::sleep;
use std::time::Duration;
use clap::Parser;
use log::info;
use rand::Rng;
use can_analyzer::{CanAnalyzer, CanMessage, read_from_can_interface};

#[derive(Parser)]
#[command(version = "1.0", about = "CAN Bus Security Analyzer")]
struct Args {
    #[arg(long, help = "Path to known IDs JSON config")]
    config: Option<String>,

    #[arg(long, help = "CAN interface name for live capture (e.g., can0)")]
    interface: Option<String>,

    #[arg(long, default_value_t = false, help = "Run simulation")]
    simulate: bool,
}

fn main() {
    env_logger::init();
    let args = Args::parse();

    info!("CAN Bus Security Analyzer v1.0");
    info!("==============================");

    let mut analyzer = CanAnalyzer::new(args.config);

    if let Some(interface) = args.interface {
        match read_from_can_interface(&interface) {
            Ok(messages) => {
                info!("Processing {} live messages from {}", messages.len(), interface);
                for message in messages {
                    analyzer.process_message(message);
                    sleep(Duration::from_millis(10));
                }
            }
            Err(e) => info!("Error reading from CAN interface: {}", e),
        }
    } else if args.simulate {
        let test_messages = simulate_can_traffic();
        info!("Processing {} simulated messages...", test_messages.len());
        for message in test_messages {
            info!("Processing CAN message: ID=0x{:X}, Data={:02X?}", message.id, message.data);
            analyzer.process_message(message);
            sleep(Duration::from_millis(rand::thread_rng().gen_range(50..200))); // Realistic delays
        }
    }

    info!("\n{}", analyzer.get_statistics());

    // Interactive mode
    info!("\n=== Interactive Mode ===");
    info!("Enter CAN messages in format: ID DATA (e.g., '100 12 34 56 78')");
    info!("Type 'stats' for statistics, 'alerts' for alert history, 'quit' to exit");

    loop {
        print!("> ");
        io::stdout().flush().unwrap();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_ok() {
            let input = input.trim();

            match input {
                "quit" => break,
                "stats" => info!("{}", analyzer.get_statistics()),
                "alerts" => {
                    let alerts = analyzer.export_alerts();
                    if alerts.is_empty() {
                        info!("No alerts recorded.");
                    } else {
                        info!("Alert history ({} total):", alerts.len());
                        for (i, alert) in alerts.iter().rev().take(10).enumerate() {
                            info!("{}. [{:?}] 0x{:X}: {}", i + 1, alert.severity, alert.message_id, alert.description);
                        }
                    }
                },
                _ => {
                    let parts: Vec<&str> = input.split_whitespace().collect();
                    if parts.len() >= 2 {
                        if let Ok(id) = u32::from_str_radix(parts[0], 16) {
                            let data: Result<Vec<u8>, _> = parts[1..].iter().map(|s| u8::from_str_radix(s, 16)).collect();
                            if let Ok(data) = data {
                                let message = CanMessage { id, data, timestamp: 0, is_extended: false };
                                analyzer.process_message(message);
                            } else {
                                info!("Invalid data format. Use hex bytes.");
                            }
                        } else {
                            info!("Invalid ID format. Use hex (e.g., 100).");
                        }
                    } else {
                        info!("Invalid format. Use: ID DATA (e.g., '100 12 34 56 78')");
                    }
                }
            }
        }
    }

    info!("CAN Bus Analyzer terminated.");
}

fn simulate_can_traffic() -> Vec<CanMessage> {
    let mut rng = rand::thread_rng();
    let mut messages = Vec::new();

    // Normal traffic
    for _ in 0..10 {
        messages.push(CanMessage { id: 0x100, data: vec![rng.gen(), rng.gen()], timestamp: 0, is_extended: false });
        messages.push(CanMessage { id: 0x200, data: vec![rng.gen()], timestamp: 0, is_extended: false });
    }

    // Suspicious
    messages.push(CanMessage { id: 0x999, data: vec![0xFF; 4], timestamp: 0, is_extended: false });
    messages.push(CanMessage { id: 0x400, data: vec![0x00; 4], timestamp: 0, is_extended: false });
    messages.push(CanMessage { id: 0x500, data: vec![0x02, 0x01, 0x00], timestamp: 0, is_extended: false });
    messages.push(CanMessage { id: 0x100, data: vec![0x12], timestamp: 0, is_extended: false }); // For replay
    messages.push(CanMessage { id: 0x100, data: vec![0x12], timestamp: 5, is_extended: false });

    // Invalid length
    messages.push(CanMessage { id: 0x300, data: vec![0; 10], timestamp: 0, is_extended: false });

    // Masquerading
    messages.push(CanMessage { id: 0x100, data: vec![0xAA, 0xAA], timestamp: 0, is_extended: false });

    messages
}