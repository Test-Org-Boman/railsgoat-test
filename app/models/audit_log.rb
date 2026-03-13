# frozen_string_literal: true
# FEATURE: Security Audit Log Model
# Demonstrates A09:2021 – Security Logging and Monitoring Failures
#
# INTENTIONAL VULNERABILITIES for training:
# - Logs are stored in plaintext with full PII details (A02: Sensitive Data Exposure)
# - No log integrity protection — logs can be tampered in the DB (A09)
# - Log injection is possible via unsanitized description field (A03: Injection)
class AuditLog < ApplicationRecord
  belongs_to :user, optional: true

  SEVERITY_LEVELS = %w[info warning critical].freeze
  EVENT_TYPES = %w[
    login_success
    login_failure
    logout
    password_reset_request
    password_reset_complete
    admin_action
    data_access
    data_modify
    file_upload
    file_download
    privilege_escalation
    api_access
    suspicious_activity
  ].freeze

  validates :event_type, presence: true
  validates :severity, inclusion: { in: SEVERITY_LEVELS }

  scope :critical, -> { where(severity: "critical") }
  scope :warnings, -> { where(severity: "warning") }
  scope :recent,   -> { order(created_at: :desc) }
  scope :today,    -> { where("created_at >= ?", Date.today) }

  # VULNERABILITY: Log injection — description is stored and rendered without sanitization
  # An attacker can inject newlines or HTML to forge log entries
  def self.log(event_type:, description:, user_id: nil, ip_address: nil,
               severity: "info", target_type: nil, target_id: nil)
    create!(
      event_type: event_type,
      description: description,  # VULNERABLE: not sanitized
      user_id: user_id,
      ip_address: ip_address,
      severity: severity,
      target_type: target_type,
      target_id: target_id
    )
  rescue => e
    Rails.logger.error "[AuditLog] Failed to write log: #{e.message}"
  end

  def severity_badge_class
    case severity
    when "critical" then "danger"
    when "warning"  then "warning"
    else "secondary"
    end
  end

  def severity_icon
    case severity
    when "critical" then "bi-exclamation-octagon-fill"
    when "warning"  then "bi-exclamation-triangle-fill"
    else "bi-info-circle-fill"
    end
  end

  def actor_name
    if user_id
      user = User.find_by(id: user_id)
      user ? user.full_name : "User ##{user_id} (deleted)"
    else
      "Anonymous"
    end
  end
end