CREATE DATABASE IF NOT EXISTS darktracex;

USE darktracex;

-- ============================================================
-- THREAT LOGS
-- Stores detected cybersecurity threats
-- ============================================================

CREATE TABLE IF NOT EXISTS threat_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    threat_type VARCHAR(100) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45),
    protocol VARCHAR(20),
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
    status VARCHAR(30) DEFAULT 'DETECTED',
    time_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- ============================================================
-- PROTECTED DEVICES
-- Stores monitored/protected endpoints
-- ============================================================

CREATE TABLE IF NOT EXISTS devices (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    status VARCHAR(30) DEFAULT 'Protected',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- ============================================================
-- MITIGATION LOGS
-- Stores simulated mitigation actions
-- ============================================================

CREATE TABLE IF NOT EXISTS mitigation_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    threat_type VARCHAR(100) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    action VARCHAR(100) NOT NULL,
    mode VARCHAR(30) DEFAULT 'SIMULATION',
    message TEXT,
    time_executed TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


-- ============================================================
-- SAMPLE THREAT DATA
-- ============================================================

INSERT INTO threat_logs
(threat_type, source_ip, destination_ip, protocol, severity, status)
VALUES
('Port Scan', '192.168.1.105', '192.168.1.10', 'TCP', 'MEDIUM', 'DETECTED'),

('Brute Force Attack', '185.220.101.45', '192.168.1.10', 'SSH', 'HIGH', 'DETECTED'),

('SQL Injection', '45.142.212.10', '192.168.1.20', 'HTTP', 'CRITICAL', 'DETECTED'),

('DDoS Attempt', '103.75.201.18', '192.168.1.15', 'TCP', 'HIGH', 'DETECTED'),

('Suspicious HTTP Request', '91.92.134.25', '192.168.1.20', 'HTTP', 'LOW', 'DETECTED');


-- ============================================================
-- SAMPLE PROTECTED DEVICES
-- ============================================================

INSERT INTO devices
(name, ip_address, status)
VALUES
('Security Server', '192.168.1.10', 'Protected'),

('Database Server', '192.168.1.20', 'Protected'),

('Admin Workstation', '192.168.1.15', 'Protected'),

('Monitoring Laptop', '192.168.1.25', 'Protected');


-- ============================================================
-- SAMPLE MITIGATION LOG
-- ============================================================

INSERT INTO mitigation_logs
(threat_type, source_ip, severity, action, mode, message)
VALUES
(
    'Brute Force Attack',
    '185.220.101.45',
    'HIGH',
    'IP BLOCK SIMULATION',
    'SIMULATION',
    'Mitigation action executed successfully.'
);