# frozen_string_literal: true
# FEATURE: Security Audit Log
# Demonstrates OWASP A09:2021 – Security Logging and Monitoring Failures
# The audit log is intentionally accessible without proper authorization
# to demonstrate missing function-level access control.
class AuditLogsController < ApplicationController
  skip_before_action :has_info

  def index
    # VULNERABILITY: No admin check — any authenticated user can view all audit logs
    # This demonstrates A07: Identification and Authentication Failures +
    # A01: Broken Access Control
    @audit_logs = AuditLog.order(created_at: :desc).limit(200)
    @stats = {
      total: AuditLog.count,
      failed_logins: AuditLog.where(event_type: "login_failure").count,
      admin_actions: AuditLog.where(event_type: "admin_action").count,
      today: AuditLog.where("created_at >= ?", Date.today).count
    }
  end

  def create
    # Called internally — logs a security event
    AuditLog.log(
      event_type: params[:event_type],
      user_id: current_user&.id,
      ip_address: request.remote_ip,
      description: params[:description],
      severity: params[:severity] || "info"
    )
    render json: { status: "logged" }
  end

  # VULNERABILITY: Export dumps ALL audit data with no rate limiting or access check
  # Demonstrates sensitive data exposure (A02)
  def export
    @audit_logs = AuditLog.all.order(created_at: :desc)
    respond_to do |format|
      format.json { render json: @audit_logs.as_json }
      format.html { redirect_to audit_logs_path }
    end
  end
end