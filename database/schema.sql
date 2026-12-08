
CREATE DATABASE IF NOT EXISTS adpurity_db
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE adpurity_db;

-- 1. USERS
CREATE TABLE users (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(150) NOT NULL,
    email VARCHAR(190) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('user', 'admin') DEFAULT 'user',
    status ENUM('active', 'suspended', 'pending') DEFAULT 'active',
    email_verified_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 2. WEBSITES
CREATE TABLE websites (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    name VARCHAR(150) NOT NULL,
    domain VARCHAR(255) NOT NULL,
    tracking_key VARCHAR(100) NOT NULL UNIQUE,
    status ENUM('active', 'paused') DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    CONSTRAINT fk_websites_user
        FOREIGN KEY (user_id) REFERENCES users(id)
        ON DELETE CASCADE,

    INDEX idx_website_domain (domain),
    INDEX idx_website_user (user_id)
) ENGINE=InnoDB;

-- 3. AD PLATFORMS
CREATE TABLE ad_platforms (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    slug VARCHAR(100) NOT NULL UNIQUE,
    status ENUM('active', 'inactive') DEFAULT 'active'
) ENGINE=InnoDB;

INSERT INTO ad_platforms (name, slug) VALUES
('Google Ads', 'google'),
('Meta Ads', 'meta'),
('Microsoft Ads', 'microsoft');

-- 4. WEBSITE PLATFORM CONNECTIONS
CREATE TABLE platform_connections (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    website_id BIGINT UNSIGNED NOT NULL,
    platform_id BIGINT UNSIGNED NOT NULL,
    account_name VARCHAR(190) NULL,
    external_account_id VARCHAR(190) NULL,
    access_token TEXT NULL,
    refresh_token TEXT NULL,
    token_expires_at DATETIME NULL,
    status ENUM('connected', 'disconnected', 'pending') DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    FOREIGN KEY (platform_id) REFERENCES ad_platforms(id) ON DELETE CASCADE,

    UNIQUE KEY unique_website_platform (website_id, platform_id)
) ENGINE=InnoDB;

-- 5. TRACKED CLICKS
CREATE TABLE tracked_clicks (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    website_id BIGINT UNSIGNED NOT NULL,
    platform_id BIGINT UNSIGNED NULL,

    visitor_id VARCHAR(100) NULL,
    ip_hash CHAR(64) NOT NULL,
    ip_address_encrypted TEXT NULL,

    user_agent VARCHAR(500) NULL,
    device_type VARCHAR(50) NULL,
    browser VARCHAR(100) NULL,
    operating_system VARCHAR(100) NULL,

    landing_page TEXT NULL,
    referrer TEXT NULL,
    campaign_id VARCHAR(190) NULL,
    click_id VARCHAR(255) NULL,

    risk_score TINYINT UNSIGNED DEFAULT 0,
    traffic_status ENUM('clean', 'suspicious', 'invalid', 'pending')
        DEFAULT 'pending',

    engagement_seconds INT UNSIGNED DEFAULT 0,
    converted TINYINT(1) DEFAULT 0,

    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,
    FOREIGN KEY (platform_id) REFERENCES ad_platforms(id) ON DELETE SET NULL,

    INDEX idx_click_website_date (website_id, created_at),
    INDEX idx_click_ip_hash (ip_hash),
    INDEX idx_click_status (traffic_status),
    INDEX idx_click_risk (risk_score)
) ENGINE=InnoDB;

-- 6. FRAUD SIGNALS
CREATE TABLE fraud_signals (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    click_id BIGINT UNSIGNED NOT NULL,

    signal_type VARCHAR(100) NOT NULL,
    severity ENUM('low', 'medium', 'high', 'critical') DEFAULT 'low',
    description TEXT NULL,
    score_contribution TINYINT UNSIGNED DEFAULT 0,

    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (click_id) REFERENCES tracked_clicks(id) ON DELETE CASCADE,

    INDEX idx_signal_type (signal_type),
    INDEX idx_signal_severity (severity)
) ENGINE=InnoDB;

-- 7. BLOCKED IP ADDRESSES
CREATE TABLE blocked_ips (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    website_id BIGINT UNSIGNED NOT NULL,
    ip_hash CHAR(64) NOT NULL,
    reason TEXT NULL,
    risk_score TINYINT UNSIGNED DEFAULT 0,

    block_source ENUM('manual', 'automatic', 'imported') DEFAULT 'manual',
    status ENUM('active', 'removed', 'expired') DEFAULT 'active',

    blocked_until DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,

    UNIQUE KEY unique_website_ip (website_id, ip_hash),
    INDEX idx_block_status (status)
) ENGINE=InnoDB;

-- 8. FRAUD DETECTION RULES
CREATE TABLE fraud_rules (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    website_id BIGINT UNSIGNED NOT NULL,

    rule_name VARCHAR(150) NOT NULL,
    rule_type VARCHAR(100) NOT NULL,
    threshold_value INT UNSIGNED NOT NULL,
    risk_points TINYINT UNSIGNED DEFAULT 0,

    enabled TINYINT(1) DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    FOREIGN KEY (website_id) REFERENCES websites(id) ON DELETE CASCADE,

    INDEX idx_rule_website (website_id, enabled)
) ENGINE=InnoDB;

-- 9. SUBSCRIPTION PLANS
CREATE TABLE subscription_plans (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    slug VARCHAR(100) NOT NULL UNIQUE,
    price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    billing_cycle ENUM('monthly', 'yearly') DEFAULT 'monthly',
    click_limit BIGINT UNSIGNED DEFAULT 1000,
    website_limit INT UNSIGNED DEFAULT 1,
    features JSON NULL,
    status ENUM('active', 'inactive') DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 10. USER SUBSCRIPTIONS
CREATE TABLE subscriptions (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    plan_id BIGINT UNSIGNED NOT NULL,

    status ENUM('trial', 'active', 'past_due', 'cancelled', 'expired')
        DEFAULT 'trial',

    starts_at DATETIME NULL,
    ends_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (plan_id) REFERENCES subscription_plans(id),

    INDEX idx_subscription_user (user_id, status)
) ENGINE=InnoDB;

-- 11. PAYMENTS
CREATE TABLE payments (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    subscription_id BIGINT UNSIGNED NULL,

    amount DECIMAL(10,2) NOT NULL,
    currency VARCHAR(10) DEFAULT 'USD',
    payment_method VARCHAR(50) NULL,
    transaction_reference VARCHAR(190) UNIQUE,
    status ENUM('pending', 'successful', 'failed', 'refunded')
        DEFAULT 'pending',

    paid_at DATETIME NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(id)
        ON DELETE SET NULL,

    INDEX idx_payment_user (user_id, status)
) ENGINE=InnoDB;

-- 12. ACTIVITY LOGS
CREATE TABLE activity_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NULL,
    action VARCHAR(150) NOT NULL,
    description TEXT NULL,
    ip_hash CHAR(64) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,

    INDEX idx_activity_user (user_id),
    INDEX idx_activity_date (created_at)
) ENGINE=InnoDB;

-- DEFAULT FRAUD DETECTION RULES WILL BE CREATED
-- WHEN A USER REGISTERS A WEBSITE.
