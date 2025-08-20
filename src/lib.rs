use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::time::{Duration, Instant};
use log::{info, warn};
use serde::{Deserialize, Serialize};
use socketcan::{CanFrame, CanSocket, Socket, EmbeddedFrame, Frame};
use socketcan::Id;

#[derive(Debug, Clone)]
pub struct CanMessage {
    pub id: u32,
    pub data: Vec<u8>,
    pub timestamp: u64, // milliseconds since start
    pub is_extended: bool,
}

#[derive(Debug)]
pub struct MessageStats {
    pub count: u32,
    pub last_seen: u64,
    pub average_interval: f64,
    pub intervals: Vec<u64>,
    pub recent_messages: VecDeque<(Vec<u8>, u64)>, // For replay detection
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub alert_type: AlertType,
    pub message_id: u32,
    pub description: String,
    pub timestamp: u64,
    pub severity: Severity,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum AlertType {
    UnknownId, // Fixed syntax error: removed "Unknown?):"
    AnomalousFrequency,
    SuspiciousPayload,
    ReplayAttack,
    FloodingDetected,
    InvalidDataLength,
    Masquerading,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

pub struct CanAnalyzer {
    message_stats: HashMap<u32, MessageStats>,
    known_ids: HashMap<u32, String>,
    alerts: Vec<SecurityAlert>,
    analysis_window: Duration,
    last_analysis: Instant,
    start_time: Instant,
    message_buffer: VecDeque<CanMessage>, // For flooding detection
    config_path: Option<String>,
}

impl CanAnalyzer {
    pub fn new(config_path: Option<String>) -> Self {
        let mut known_ids = HashMap::new();
        if let Some(path) = &config_path {
            if let Ok(file) = File::open(path) {
                if let Ok(loaded_ids) = serde_json::from_reader(file) {
                    known_ids = loaded_ids;
                    info!("Loaded {} known IDs from config", known_ids.len());
                }
            }
        } else {
            // Default known IDs
            known_ids.insert(0x100, "Engine RPM".to_string());
            known_ids.insert(0x200, "Vehicle Speed".to_string());
            known_ids.insert(0x300, "Fuel Level".to_string());
            known_ids.insert(0x400, "Brake Status".to_string());
            known_ids.insert(0x500, "Door Status".to_string());
            known_ids.insert(0x600, "Climate Control".to_string());
            known_ids.insert(0x7DF, "OBD-II Functional Request".to_string());
            known_ids.insert(0x7E0, "Engine ECU Response".to_string());
        }

        Self {
            message_stats: HashMap::new(),
            known_ids,
            alerts: Vec::new(),
            analysis_window: Duration::from_secs(5),
            last_analysis: Instant::now(),
            start_time: Instant::now(),
            message_buffer: VecDeque::new(),
            config_path,
        }
    }

    pub fn process_message(&mut self, mut message: CanMessage) {
        message.timestamp = self.start_time.elapsed().as_millis() as u64;
        self.message_buffer.push_back(message.clone());

        // Clean old messages for flooding check (keep last 1s)
        while let Some(first) = self.message_buffer.front() {
            if message.timestamp - first.timestamp > 1000 {
                self.message_buffer.pop_front();
            } else {
                break;
            }
        }

        let stats = self.message_stats.entry(message.id).or_insert(MessageStats {
            count: 0,
            last_seen: message.timestamp,
            average_interval: 0.0,
            intervals: Vec::new(),
            recent_messages: VecDeque::with_capacity(5),
        });

        if stats.count > 0 {
            let interval = message.timestamp.saturating_sub(stats.last_seen);
            stats.intervals.push(interval);
            if stats.intervals.len() > 10 {
                stats.intervals.remove(0);
            }
            stats.average_interval = stats.intervals.iter().sum::<u64>() as f64 / stats.intervals.len() as f64;
        }

        stats.recent_messages.push_back((message.data.clone(), message.timestamp));
        if stats.recent_messages.len() > 5 {
            stats.recent_messages.pop_front();
        }

        stats.count += 1;
        stats.last_seen = message.timestamp;

        self.check_unknown_id(&message);
        self.check_anomalous_frequency(&message);
        self.check_suspicious_payload(&message);
        self.check_replay_attack(&message);
        self.check_flooding();
        self.check_invalid_data_length(&message);
        self.check_masquerading(&message);

        if self.last_analysis.elapsed() >= self.analysis_window {
            self.perform_periodic_analysis();
            self.last_analysis = Instant::now();
        }
    }

    fn check_unknown_id(&mut self, message: &CanMessage) {
        if !self.known_ids.contains_key(&message.id) && message.id < 0x700 {
            self.add_alert(SecurityAlert {
                alert_type: AlertType::UnknownId,
                message_id: message.id,
                description: format!("Unknown CAN ID detected: 0x{:X}", message.id),
                timestamp: message.timestamp,
                severity: Severity::Medium,
            });
        }
    }

    fn check_anomalous_frequency(&mut self, message: &CanMessage) {
        if let Some(stats) = self.message_stats.get(&message.id) {
            if stats.intervals.len() >= 3 {
                let recent_interval = *stats.intervals.last().unwrap();
                let avg_interval = stats.average_interval;
                if (recent_interval as f64) < avg_interval * 0.1 || (recent_interval as f64) > avg_interval * 5.0 {
                    self.add_alert(SecurityAlert {
                        alert_type: AlertType::AnomalousFrequency,
                        message_id: message.id,
                        description: format!(
                            "Anomalous frequency for ID 0x{:X}: interval {}ms vs avg {}ms",
                            message.id, recent_interval, avg_interval as u64
                        ),
                        timestamp: message.timestamp,
                        severity: Severity::High,
                    });
                }
            }
        }
    }

    fn check_suspicious_payload(&mut self, message: &CanMessage) {
        let data = &message.data;
        if data.iter().all(|&x| x == 0x00) || data.iter().all(|&x| x == 0xFF) {
            self.add_alert(SecurityAlert {
                alert_type: AlertType::SuspiciousPayload,
                message_id: message.id,
                description: format!("Suspicious payload pattern for ID 0x{:X}: {:02X?}", message.id, data),
                timestamp: message.timestamp,
                severity: Severity::Medium,
            });
        }
        if message.id != 0x7DF && data.len() >= 2 && data[0] == 0x02 && data[1] == 0x01 {
            self.add_alert(SecurityAlert {
                alert_type: AlertType::SuspiciousPayload,
                message_id: message.id,
                description: format!("Diagnostic command in non-diagnostic ID 0x{:X}", message.id),
                timestamp: message.timestamp,
                severity: Severity::High,
            });
        }
    }

    fn check_replay_attack(&mut self, message: &CanMessage) {
        if let Some(stats) = self.message_stats.get(&message.id) {
            for (prev_data, prev_ts) in &stats.recent_messages {
                if *prev_data == message.data && message.timestamp - prev_ts < 10 && prev_ts != &message.timestamp {
                    self.add_alert(SecurityAlert {
                        alert_type: AlertType::ReplayAttack,
                        message_id: message.id,
                        description: format!("Potential replay attack detected for ID 0x{:X}", message.id),
                        timestamp: message.timestamp,
                        severity: Severity::High,
                    });
                    break;
                }
            }
        }
    }

    fn check_flooding(&mut self) {
        if self.message_buffer.len() > 500 { // Threshold for 1s window
            self.add_alert(SecurityAlert {
                alert_type: AlertType::FloodingDetected,
                message_id: 0,
                description: format!("CAN flooding detected: {} messages in last second", self.message_buffer.len()),
                timestamp: self.message_buffer.back().unwrap().timestamp,
                severity: Severity::Critical,
            });
        }
    }

    fn check_invalid_data_length(&mut self, message: &CanMessage) {
        if message.data.len() > 8 || (message.is_extended && message.data.len() > 64) {
            self.add_alert(SecurityAlert {
                alert_type: AlertType::InvalidDataLength,
                message_id: message.id,
                description: format!("Invalid data length for ID 0x{:X}: {} bytes", message.id, message.data.len()),
                timestamp: message.timestamp,
                severity: Severity::Medium,
            });
        }
    }

    fn check_masquerading(&mut self, message: &CanMessage) {
        // Example: Detect if a control ID has unexpected data patterns
        if self.known_ids.contains_key(&message.id) && message.data.iter().all(|&x| x == 0xAA) {
            self.add_alert(SecurityAlert {
                alert_type: AlertType::Masquerading,
                message_id: message.id,
                description: format!("Potential masquerading for known ID 0x{:X}", message.id),
                timestamp: message.timestamp,
                severity: Severity::High,
            });
        }
    }

    fn perform_periodic_analysis(&mut self) {
        info!("\n=== Periodic Security Analysis ===");
        info!("Active CAN IDs: {}", self.message_stats.len());

        let mut sorted_stats: Vec<_> = self.message_stats.iter().collect();
        sorted_stats.sort_by(|a, b| b.1.count.cmp(&a.1.count));

        info!("Most active IDs:");
        for (id, stats) in sorted_stats.iter().take(5) {
            let name = self.known_ids.get(id).map(|s| s.as_str()).unwrap_or("Unknown");
            info!("  0x{:X} ({}): {} messages, avg interval: {:.1}ms", id, name, stats.count, stats.average_interval);
        }

        let recent_alerts: Vec<_> = self.alerts.iter().rev().take(5).collect();
        if !recent_alerts.is_empty() {
            info!("Recent security alerts:");
            for alert in recent_alerts {
                info!("  [{:?}] 0x{:X}: {}", alert.severity, alert.message_id, alert.description);
            }
        }
    }

    fn add_alert(&mut self, alert: SecurityAlert) {
        warn!("[SECURITY ALERT] [{:?}] {}", alert.severity, alert.description);
        self.alerts.push(alert);
        if self.alerts.len() > 100 {
            self.alerts.remove(0);
        }
    }

    pub fn get_statistics(&self) -> String {
        format!(
            "CAN Bus Analysis Statistics:\n\
             - Total unique IDs: {}\n\
             - Total alerts generated: {}\n\
             - Known IDs in traffic: {}\n",
            self.message_stats.len(),
            self.alerts.len(),
            self.message_stats.keys().filter(|id| self.known_ids.contains_key(id)).count()
        )
    }

    pub fn export_alerts(&self) -> Vec<&SecurityAlert> {
        self.alerts.iter().collect()
    }
}

// Helper to read from real CAN interface
pub fn read_from_can_interface(interface: &str) -> Result<Vec<CanMessage>, socketcan::Error> {
    let sock = CanSocket::open(interface)?;
    let mut messages = Vec::new();
    for _ in 0..100 { // Read 100 frames for example
        if let Ok(frame) = sock.read_frame() {
            if let CanFrame::Data(data_frame) = frame {
                let id = match data_frame.id() {
                    Id::Standard(id) => id.as_raw() as u32,
                    Id::Extended(id) => id.as_raw(),
                };
                messages.push(CanMessage {
                    id,
                    data: data_frame.data().to_vec(),
                    timestamp: 0, // Will be set in process
                    is_extended: data_frame.is_extended(),
                });
            }
        }
    }
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_unknown_id() {
        let mut analyzer = CanAnalyzer::new(None);
        let message = CanMessage { id: 0x999, data: vec![], timestamp: 0, is_extended: false };
        analyzer.check_unknown_id(&message);
        assert_eq!(analyzer.alerts.len(), 1);
        assert_eq!(analyzer.alerts[0].alert_type, AlertType::UnknownId);
    }

    #[test]
    fn test_check_invalid_data_length() {
        let mut analyzer = CanAnalyzer::new(None);
        let message = CanMessage { id: 0x100, data: vec![0; 9], timestamp: 0, is_extended: false };
        analyzer.check_invalid_data_length(&message);
        assert_eq!(analyzer.alerts.len(), 1);
        assert_eq!(analyzer.alerts[0].alert_type, AlertType::InvalidDataLength);
    }

    #[test]
    fn test_check_replay_attack() {
        let mut analyzer = CanAnalyzer::new(None);
        let mut message1 = CanMessage { id: 0x100, data: vec![0x12], timestamp: 0, is_extended: false };
        analyzer.process_message(message1.clone());
        message1.timestamp = 5;
        analyzer.process_message(message1);
        assert_eq!(analyzer.alerts.len(), 1); // Replay detected
        assert_eq!(analyzer.alerts[0].alert_type, AlertType::ReplayAttack);
    }
}